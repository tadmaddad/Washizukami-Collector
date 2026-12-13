//! Pure decision logic for resuming and verifying uploads. S3 calls happen
//! elsewhere; their results are fed in as plain values so every rule here is
//! unit-testable.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use sha2::{Digest, Sha256};

use crate::state::{FileState, MultipartState, PartStatus, Status};

// ── Checksums ─────────────────────────────────────────────────────────────────

#[cfg(test)]
pub fn hex_to_b64(hex: &str) -> Option<String> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect();
    Some(B64.encode(bytes?))
}

pub fn b64_digest(data: &[u8]) -> String {
    B64.encode(Sha256::digest(data))
}

/// S3's COMPOSITE checksum for SHA-256: `base64(sha256(d1 || d2 || ...))-N`
/// where `dN` are the raw part digests.
pub fn composite_sha256(part_b64: &[String]) -> Option<String> {
    let mut h = Sha256::new();
    for p in part_b64 {
        h.update(B64.decode(p).ok()?);
    }
    Some(format!("{}-{}", B64.encode(h.finalize()), part_b64.len()))
}

/// The COMPOSITE checksum implied by the part SHA-256s recorded in state, if
/// every part has one.
pub fn recorded_composite(mp: &MultipartState) -> Option<String> {
    let sums: Option<Vec<String>> = mp.parts.iter().map(|p| p.sha256.clone()).collect();
    composite_sha256(&sums?)
}

/// Drop a `-N` part-count suffix (HeadObject includes it, GetObjectAttributes
/// does not).
fn strip_part_suffix(s: &str) -> &str {
    match s.rsplit_once('-') {
        Some((head, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => head,
        _ => s,
    }
}

/// What S3 reports about an object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteObject {
    pub size: Option<u64>,
    pub checksum_sha256: Option<String>,
    pub checksum_type: Option<String>,
    pub version_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectMatch {
    /// S3's whole-object SHA-256 equals the reference hash.
    FullObject,
    /// S3's COMPOSITE checksum equals the one computed from our part hashes,
    /// which were taken in the same read pass as the reference hash.
    Composite,
    /// S3 returned no SHA-256 checksum at all.
    NoChecksum,
    Mismatch(String),
}

/// Compare a remote object with what we expect.
pub fn check_object(
    remote: &RemoteObject,
    expected_size: u64,
    expected_full_b64: &str,
    expected_composite: Option<&str>,
) -> ObjectMatch {
    if let Some(sz) = remote.size
        && sz != expected_size
    {
        return ObjectMatch::Mismatch(format!("size {sz} != expected {expected_size}"));
    }
    let Some(remote_sum) = remote.checksum_sha256.as_deref() else {
        return ObjectMatch::NoChecksum;
    };
    let is_composite = remote
        .checksum_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("COMPOSITE"))
        || strip_part_suffix(remote_sum) != remote_sum;
    if !is_composite && remote_sum == expected_full_b64 {
        return ObjectMatch::FullObject;
    }
    if let Some(comp) = expected_composite
        && strip_part_suffix(remote_sum) == strip_part_suffix(comp)
    {
        return ObjectMatch::Composite;
    }
    ObjectMatch::Mismatch(format!("S3 checksum {remote_sum} does not match"))
}

// ── Per-file resume action ────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// `--verify`, recorded as verified: confirm the object still matches the
    /// reference, don't resend.
    CheckVerified,
    /// `--verify`, uploaded earlier but not verified: verify only.
    VerifyUploaded,
    /// No verification for this file, already uploaded (or verified by an
    /// earlier `--verify` run): confirm the object exists, don't resend.
    CheckExists,
    /// A multipart upload was in flight: work out what happened.
    RecoverInFlight,
    /// Start (or restart) the upload.
    Fresh,
}

/// Does this run verify a file? Only with `--verify`, and only when the file
/// has a collection.log reference (正本). Everything else is uploaded without
/// any local hashing or comparison.
pub fn collates(verify: bool, has_reference: bool) -> bool {
    verify && has_reference
}

/// `collate` is true when this run verifies this file (see [`collates`]).
pub fn action_for(f: &FileState, collate: bool) -> Action {
    let has_upload_id = f.multipart.as_ref().is_some_and(|m| m.upload_id.is_some());
    match f.status {
        Status::Verified if collate => Action::CheckVerified,
        Status::Uploaded if collate => Action::VerifyUploaded,
        Status::Verified | Status::Uploaded => Action::CheckExists,
        Status::Uploading | Status::Failed if has_upload_id => Action::RecoverInFlight,
        _ => Action::Fresh,
    }
}

/// Without verification, an earlier upload counts as present when S3 has an
/// object of the recorded size at the key.
pub fn object_present(remote: Option<&RemoteObject>, expected_size: u64) -> Result<(), String> {
    match remote {
        None => Err("missing on S3".into()),
        Some(o) => match o.size {
            Some(sz) if sz != expected_size => {
                Err(format!("size on S3 {sz} != expected {expected_size}"))
            }
            _ => Ok(()),
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InFlight {
    /// Upload ID still open, no object yet: reconcile parts and continue.
    ResumeParts,
    /// Upload ID gone and the object matches: Complete succeeded before the
    /// crash. Mark verified without re-uploading.
    RecoveredVerified(ObjectMatch),
    /// Same, without verification: the object has the expected size (and,
    /// when the part SHA-256s are recorded, the expected COMPOSITE checksum).
    /// Mark uploaded without re-uploading.
    RecoveredUploaded,
    /// Upload ID gone and no object: start a new multipart upload.
    Restart,
    /// Inconsistent; a human has to look.
    ManualCheck(String),
}

/// Decide how to recover a multipart upload left `uploading`.
pub fn decide_inflight(
    upload_id_listed: bool,
    object: Option<&RemoteObject>,
    expected_size: u64,
    expected_full_b64: &str,
    expected_composite: Option<&str>,
) -> InFlight {
    match (upload_id_listed, object) {
        (true, None) => InFlight::ResumeParts,
        (true, Some(_)) => InFlight::ManualCheck(
            "both the multipart upload ID and an object at the key exist; check manually".into(),
        ),
        (false, None) => InFlight::Restart,
        (false, Some(obj)) => {
            match check_object(obj, expected_size, expected_full_b64, expected_composite) {
                m @ (ObjectMatch::FullObject | ObjectMatch::Composite) => {
                    InFlight::RecoveredVerified(m)
                }
                ObjectMatch::NoChecksum => InFlight::ManualCheck(
                    "upload ID is gone and an object exists, but S3 returned no checksum to \
                     confirm it; check manually"
                        .into(),
                ),
                ObjectMatch::Mismatch(why) => InFlight::ManualCheck(format!(
                    "upload ID is gone and the object at the key does not match ({why}); \
                     check manually"
                )),
            }
        }
    }
}

/// `decide_inflight` for a run that does not verify this file: no local hash
/// exists, so the object is judged by size and, if every part's SHA-256 was
/// recorded, by the COMPOSITE checksum those imply.
pub fn decide_inflight_unverified(
    upload_id_listed: bool,
    object: Option<&RemoteObject>,
    expected_size: u64,
    recorded_composite: Option<&str>,
) -> InFlight {
    match (upload_id_listed, object) {
        (true, None) => InFlight::ResumeParts,
        (true, Some(_)) => InFlight::ManualCheck(
            "both the multipart upload ID and an object at the key exist; check manually".into(),
        ),
        (false, None) => InFlight::Restart,
        (false, Some(obj)) => {
            if let Err(why) = object_present(Some(obj), expected_size) {
                return InFlight::ManualCheck(format!(
                    "upload ID is gone and the object at the key does not match ({why}); \
                     check manually"
                ));
            }
            if let (Some(comp), Some(remote)) = (recorded_composite, obj.checksum_sha256.as_deref())
                && strip_part_suffix(remote) != strip_part_suffix(comp)
            {
                return InFlight::ManualCheck(format!(
                    "upload ID is gone and the object at the key does not match (S3 checksum \
                     {remote} differs from the recorded parts); check manually"
                ));
            }
            InFlight::RecoveredUploaded
        }
    }
}

// ── Part reconciliation ───────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemotePart {
    pub number: u32,
    pub etag: Option<String>,
    pub checksum_sha256: Option<String>,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PartsReconcile {
    pub done: u32,
    pub pending: u32,
    /// Parts that S3 has but whose checksum differs (will be re-sent).
    pub mismatched: u32,
    /// Parts state said were done but S3 does not have.
    pub missing_remote: u32,
    /// Parts accepted on size alone because S3 returned no checksum.
    pub unchecked: u32,
}

/// Expected byte length of part `number` (1-based).
pub fn part_len(file_size: u64, part_size: u64, number: u32) -> u64 {
    let start = (number as u64 - 1) * part_size;
    file_size.saturating_sub(start).min(part_size)
}

/// Make the state agree with S3 — S3 is authoritative. A part counts as done
/// only if S3 has it with our SHA-256 (or, when S3 gives no checksum, with the
/// expected size). A part whose SHA-256 is not yet known (no `--verify`, and
/// the upload response was lost) is accepted on size and takes S3's value.
pub fn reconcile_parts(
    mp: &mut MultipartState,
    file_size: u64,
    remote: &[RemotePart],
) -> PartsReconcile {
    let mut r = PartsReconcile::default();
    for p in mp.parts.iter_mut() {
        let was_done = p.status == PartStatus::Done;
        let hit = remote.iter().find(|rp| rp.number == p.number);
        let ok = match hit {
            None => {
                if was_done {
                    r.missing_remote += 1;
                }
                false
            }
            Some(rp) => match (rp.checksum_sha256.as_deref(), p.sha256.as_deref()) {
                (Some(sum), Some(ours)) => {
                    if sum == ours {
                        true
                    } else {
                        r.mismatched += 1;
                        false
                    }
                }
                (Some(sum), None) => {
                    let want = part_len(file_size, mp.part_size, p.number);
                    if rp.size.is_none_or(|s| s == want) {
                        p.sha256 = Some(sum.to_owned());
                        true
                    } else {
                        r.mismatched += 1;
                        false
                    }
                }
                (None, _) => {
                    let want = part_len(file_size, mp.part_size, p.number);
                    if rp.size == Some(want) {
                        r.unchecked += 1;
                        true
                    } else {
                        r.mismatched += 1;
                        false
                    }
                }
            },
        };
        if ok {
            p.status = PartStatus::Done;
            p.etag = hit.and_then(|h| h.etag.clone()).or(p.etag.take());
            r.done += 1;
        } else {
            p.status = PartStatus::Pending;
            p.etag = None;
            r.pending += 1;
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{HashSource, PartState};

    fn file(status: Status, upload_id: Option<&str>) -> FileState {
        FileState {
            relative_path: "memory.dmp".into(),
            key: "k".into(),
            size: 20,
            sha256_expected: None,
            sha256_source: Some(HashSource::None),
            mode: "multipart".into(),
            status,
            s3_checksum_sha256: None,
            s3_checksum_type: None,
            version_id: None,
            verification: None,
            multipart: Some(MultipartState {
                upload_id: upload_id.map(Into::into),
                part_size: 8,
                parts_total: 3,
                checksum_type: None,
                parts: vec![],
            }),
            error: None,
        }
    }

    fn mp(parts: &[(&str, PartStatus)]) -> MultipartState {
        MultipartState {
            upload_id: Some("u".into()),
            part_size: 8,
            parts_total: parts.len() as u32,
            checksum_type: Some("COMPOSITE".into()),
            parts: parts
                .iter()
                .enumerate()
                .map(|(i, (h, s))| PartState {
                    number: i as u32 + 1,
                    etag: (*s == PartStatus::Done).then(|| format!("\"old{}\"", i + 1)),
                    sha256: (!h.is_empty()).then(|| (*h).into()),
                    status: *s,
                })
                .collect(),
        }
    }

    fn rp(n: u32, sum: Option<&str>, size: u64) -> RemotePart {
        RemotePart {
            number: n,
            etag: Some(format!("\"s3-{n}\"")),
            checksum_sha256: sum.map(Into::into),
            size: Some(size),
        }
    }

    #[test]
    fn hex_b64_and_composite() {
        let full = b64_digest(b"hello");
        let hex = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert_eq!(hex_to_b64(hex).unwrap(), full);
        assert!(hex_to_b64("abc").is_none());
        let parts = vec![b64_digest(b"he"), b64_digest(b"llo")];
        let c = composite_sha256(&parts).unwrap();
        assert!(c.ends_with("-2"));
        let mut h = Sha256::new();
        h.update(Sha256::digest(b"he"));
        h.update(Sha256::digest(b"llo"));
        assert_eq!(c, format!("{}-2", B64.encode(h.finalize())));
    }

    #[test]
    fn object_checks() {
        let full = b64_digest(b"x");
        let comp = composite_sha256(&[b64_digest(b"x")]).unwrap();
        let mut o = RemoteObject {
            size: Some(1),
            checksum_sha256: Some(full.clone()),
            checksum_type: Some("FULL_OBJECT".into()),
            version_id: None,
        };
        assert_eq!(check_object(&o, 1, &full, None), ObjectMatch::FullObject);
        assert!(matches!(
            check_object(&o, 2, &full, None),
            ObjectMatch::Mismatch(_)
        ));
        // Composite, with and without the -N suffix.
        o.checksum_type = Some("COMPOSITE".into());
        o.checksum_sha256 = Some(comp.clone());
        assert_eq!(
            check_object(&o, 1, &full, Some(&comp)),
            ObjectMatch::Composite
        );
        o.checksum_sha256 = Some(comp.trim_end_matches("-1").into());
        assert_eq!(
            check_object(&o, 1, &full, Some(&comp)),
            ObjectMatch::Composite
        );
        // Composite never satisfies a full-object comparison by accident.
        assert!(matches!(
            check_object(&o, 1, &full, None),
            ObjectMatch::Mismatch(_)
        ));
        o.checksum_sha256 = None;
        assert_eq!(
            check_object(&o, 1, &full, Some(&comp)),
            ObjectMatch::NoChecksum
        );
    }

    #[test]
    fn verification_is_opt_in() {
        assert!(
            !collates(false, true),
            "default: no comparison even with a reference"
        );
        assert!(!collates(false, false));
        assert!(collates(true, true));
        assert!(
            !collates(true, false),
            "--verify: no reference, not verified"
        );
    }

    #[test]
    fn actions_with_verify() {
        let a = |s, id| action_for(&file(s, id), true);
        assert_eq!(a(Status::Verified, Some("u")), Action::CheckVerified);
        assert_eq!(a(Status::Uploaded, None), Action::VerifyUploaded);
        assert_eq!(a(Status::Uploading, Some("u")), Action::RecoverInFlight);
        assert_eq!(a(Status::Failed, Some("u")), Action::RecoverInFlight);
        assert_eq!(a(Status::Uploading, None), Action::Fresh);
        assert_eq!(a(Status::Pending, None), Action::Fresh);
        assert_eq!(a(Status::Failed, None), Action::Fresh);
    }

    #[test]
    fn actions_without_verify() {
        // Default run: finished files are only checked for presence; the
        // verified-skip rule applies to --verify runs only.
        let a = |s, id| action_for(&file(s, id), false);
        assert_eq!(a(Status::Verified, None), Action::CheckExists);
        assert_eq!(a(Status::Uploaded, None), Action::CheckExists);
        assert_eq!(a(Status::Uploading, Some("u")), Action::RecoverInFlight);
        assert_eq!(a(Status::Pending, None), Action::Fresh);
    }

    #[test]
    fn presence_check() {
        let o = RemoteObject {
            size: Some(20),
            ..Default::default()
        };
        assert!(object_present(Some(&o), 20).is_ok());
        assert!(object_present(Some(&o), 21).is_err());
        assert!(object_present(None, 20).is_err());
        let unknown = RemoteObject::default();
        assert!(object_present(Some(&unknown), 20).is_ok());
    }

    #[test]
    fn inflight_without_verify() {
        let comp = composite_sha256(&[b64_digest(b"a"), b64_digest(b"b")]).unwrap();
        let obj = RemoteObject {
            size: Some(2),
            checksum_sha256: Some(comp.clone()),
            checksum_type: Some("COMPOSITE".into()),
            version_id: None,
        };
        assert_eq!(
            decide_inflight_unverified(true, None, 2, None),
            InFlight::ResumeParts
        );
        assert_eq!(
            decide_inflight_unverified(false, None, 2, None),
            InFlight::Restart
        );
        assert_eq!(
            decide_inflight_unverified(false, Some(&obj), 2, Some(&comp)),
            InFlight::RecoveredUploaded
        );
        // Part sums not all recorded: size decides.
        assert_eq!(
            decide_inflight_unverified(false, Some(&obj), 2, None),
            InFlight::RecoveredUploaded
        );
        assert!(matches!(
            decide_inflight_unverified(false, Some(&obj), 3, None),
            InFlight::ManualCheck(_)
        ));
        let other = composite_sha256(&[b64_digest(b"x"), b64_digest(b"y")]).unwrap();
        assert!(matches!(
            decide_inflight_unverified(false, Some(&obj), 2, Some(&other)),
            InFlight::ManualCheck(_)
        ));
    }

    #[test]
    fn recorded_composite_needs_every_part() {
        use PartStatus::*;
        let a = b64_digest(b"a");
        let b = b64_digest(b"b");
        let m = mp(&[(&a, Done), (&b, Done)]);
        assert_eq!(
            recorded_composite(&m),
            composite_sha256(&[a.clone(), b.clone()])
        );
        let m = mp(&[(&a, Done), ("", Pending)]);
        assert_eq!(recorded_composite(&m), None);
    }

    #[test]
    fn inflight_decisions() {
        let full = b64_digest(b"x");
        let good = RemoteObject {
            size: Some(1),
            checksum_sha256: Some(full.clone()),
            checksum_type: Some("FULL_OBJECT".into()),
            version_id: Some("v".into()),
        };
        let bad = RemoteObject {
            checksum_sha256: Some(b64_digest(b"y")),
            ..good.clone()
        };
        let nosum = RemoteObject {
            checksum_sha256: None,
            ..good.clone()
        };
        assert_eq!(
            decide_inflight(true, None, 1, &full, None),
            InFlight::ResumeParts
        );
        assert!(matches!(
            decide_inflight(true, Some(&good), 1, &full, None),
            InFlight::ManualCheck(_)
        ));
        // Crash right after CompleteMultipartUpload: recover without resending.
        assert_eq!(
            decide_inflight(false, Some(&good), 1, &full, None),
            InFlight::RecoveredVerified(ObjectMatch::FullObject)
        );
        assert!(matches!(
            decide_inflight(false, Some(&bad), 1, &full, None),
            InFlight::ManualCheck(_)
        ));
        assert!(matches!(
            decide_inflight(false, Some(&nosum), 1, &full, None),
            InFlight::ManualCheck(_)
        ));
        assert_eq!(
            decide_inflight(false, None, 1, &full, None),
            InFlight::Restart
        );
    }

    #[test]
    fn s3_is_authoritative_for_parts() {
        use PartStatus::*;
        // file size 20, part size 8 → parts of 8, 8, 4.
        let mut m = mp(&[("h1", Done), ("h2", Done), ("h3", Pending)]);
        let remote = [
            rp(1, Some("h1"), 8), // agrees
            rp(3, Some("h3"), 4), // S3 has a part state didn't know about
            rp(4, Some("zz"), 1), // beyond parts_total: ignored
        ];
        let r = reconcile_parts(&mut m, 20, &remote);
        assert_eq!(m.parts[0].status, Done);
        assert_eq!(m.parts[0].etag.as_deref(), Some("\"s3-1\""));
        assert_eq!(m.parts[1].status, Pending, "state said done, S3 lacks it");
        assert_eq!(m.parts[1].etag, None);
        assert_eq!(m.parts[2].status, Done);
        assert_eq!(
            r,
            PartsReconcile {
                done: 2,
                pending: 1,
                mismatched: 0,
                missing_remote: 1,
                unchecked: 0
            }
        );
    }

    #[test]
    fn mismatched_and_unchecked_parts() {
        use PartStatus::*;
        let mut m = mp(&[("h1", Done), ("h2", Pending), ("h3", Pending)]);
        let remote = [rp(1, Some("other"), 8), rp(2, None, 8), rp(3, None, 3)];
        let r = reconcile_parts(&mut m, 20, &remote);
        assert_eq!(m.parts[0].status, Pending);
        assert_eq!(m.parts[1].status, Done);
        assert_eq!(m.parts[2].status, Pending, "size 3 != expected 4");
        assert_eq!(r.mismatched, 2);
        assert_eq!(r.unchecked, 1);
    }

    #[test]
    fn unknown_part_sums_take_s3_value() {
        use PartStatus::*;
        // Default run: part SHA-256s are learnt from S3, not computed locally.
        let mut m = mp(&[("", Done), ("", Pending), ("", Pending)]);
        let remote = [rp(1, Some("s1"), 8), rp(2, Some("s2"), 7), rp(3, None, 4)];
        let r = reconcile_parts(&mut m, 20, &remote);
        assert_eq!(m.parts[0].status, Done);
        assert_eq!(m.parts[0].sha256.as_deref(), Some("s1"));
        assert_eq!(m.parts[1].status, Pending, "size 7 != expected 8");
        assert_eq!(m.parts[1].sha256, None);
        assert_eq!(m.parts[2].status, Done);
        assert_eq!(r.unchecked, 1);
        assert_eq!(r.mismatched, 1);
    }

    #[test]
    fn part_lengths() {
        assert_eq!(part_len(20, 8, 1), 8);
        assert_eq!(part_len(20, 8, 3), 4);
        assert_eq!(part_len(16, 8, 2), 8);
    }
}
