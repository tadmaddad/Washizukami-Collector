//! `upload-report.json`: the machine-readable record of a run. The copy
//! uploaded to S3 as the last object is the authoritative evidence record for
//! the data files.

use serde::Serialize;

use crate::state::{Destination, FileState, HashSource, Status};

#[derive(Debug, Clone, Serialize)]
pub struct Times {
    pub utc: String,
    pub local: String,
}

impl Times {
    pub fn now() -> Self {
        Self {
            utc: crate::state::now_utc(),
            local: chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
        }
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct BucketChecks {
    /// `Enabled`, `Suspended`, `NotEnabled`, or `unknown`.
    pub versioning: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub versioning_error: Option<String>,
    /// `true` / `false`, or `null` if it could not be determined.
    pub object_lock_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_lock_error: Option<String>,
    pub strict: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileEntry {
    pub relative_path: String,
    pub key: Option<String>,
    pub size: Option<u64>,
    pub mode: Option<String>,
    /// Collection-time SHA-256 from collection.log (transcribed; compared only
    /// when `verify_performed`).
    pub sha256_expected: Option<String>,
    /// `collection_log` or `none`.
    pub sha256_source: Option<HashSource>,
    /// S3's checksum of the stored object, always recorded so the receiving
    /// side can check downloads against it.
    pub s3_checksum_sha256: Option<String>,
    pub s3_checksum_type: Option<String>,
    pub version_id: Option<String>,
    /// `full_object`, `composite_parts`, `parts_listparts`,
    /// `parts_upload_ack`, `put_response`, or null.
    pub verification: Option<String>,
    pub full_object_verified: bool,
    pub verified: bool,
    pub status: String,
    pub note: Option<String>,
    pub error: Option<String>,
}

pub fn verification_note(method: Option<&str>) -> Option<String> {
    match method? {
        "full_object" | "put_response" => None,
        "composite_parts" => Some(
            "Full-object SHA-256 was not available from S3 (verified via S3's COMPOSITE \
             checksum of the part SHA-256s, which were computed in the same read pass as the \
             reference hash). フルオブジェクト照合は未実施（パート照合で代替）"
                .into(),
        ),
        "parts_listparts" => Some(
            "Full-object verification not performed: every part's SHA-256 was matched against \
             ListParts. フルオブジェクト照合は未実施（パート照合で代替）"
                .into(),
        ),
        "parts_upload_ack" => Some(
            "Full-object verification not performed: S3 returned no checksums; relying on each \
             UploadPart being accepted with its SHA-256 header. \
             フルオブジェクト照合は未実施（パート照合で代替）"
                .into(),
        ),
        _ => None,
    }
}

/// Note for a file a `--verify` run could not verify for lack of a reference.
pub const NO_REFERENCE_NOTE: &str = "No collection.log reference for this file: not verified \
     (uploaded as is). 正本なし・照合対象外";

impl FileEntry {
    /// `verify_run`: this run was started with `--verify`.
    pub fn from_state(f: &FileState, verify_run: bool) -> Self {
        let verified = f.status == Status::Verified;
        let no_reference = f.sha256_source != Some(HashSource::CollectionLog);
        let note = if verify_run && no_reference && f.status != Status::Failed {
            Some(NO_REFERENCE_NOTE.to_owned())
        } else if verified {
            verification_note(f.verification.as_deref())
        } else {
            None
        };
        Self {
            relative_path: f.relative_path.clone(),
            key: Some(f.key.clone()),
            size: Some(f.size),
            mode: Some(f.mode.clone()),
            sha256_expected: f.sha256_expected.clone(),
            sha256_source: f.sha256_source,
            s3_checksum_sha256: f.s3_checksum_sha256.clone(),
            s3_checksum_type: f.s3_checksum_type.clone(),
            version_id: f.version_id.clone(),
            verification: f.verification.clone(),
            full_object_verified: verified
                && matches!(
                    f.verification.as_deref(),
                    Some("full_object" | "put_response")
                ),
            verified,
            status: serde_json::to_value(f.status)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default(),
            note,
            error: f.error.clone(),
        }
    }

    pub fn issue(relative: &str, reason: &str) -> Self {
        Self {
            relative_path: relative.to_owned(),
            key: None,
            size: None,
            mode: None,
            sha256_expected: None,
            sha256_source: None,
            s3_checksum_sha256: None,
            s3_checksum_type: None,
            version_id: None,
            verification: None,
            full_object_verified: false,
            verified: false,
            status: "failed".into(),
            note: None,
            error: Some(reason.to_owned()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Totals {
    pub files: usize,
    /// Uploaded and not verified (default run, or no reference).
    pub uploaded: usize,
    /// Uploaded and verified (`--verify`).
    pub verified: usize,
    pub failed: usize,
    /// Not finished, including uploads `--verify` could not verify.
    pub incomplete: usize,
    pub bytes_total: u64,
    /// Bytes of files that are uploaded or verified.
    pub bytes_uploaded: u64,
    pub bytes_verified: u64,
    pub sha256_from_collection_log: usize,
    pub sha256_source_none: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tool: String,
    pub tool_version: String,
    /// Source commit of this build (`-dirty` if the tree had changes), or
    /// `unknown`.
    pub build_commit: String,
    pub started: Times,
    pub finished: Times,
    pub host: String,
    /// 0 = all files uploaded (and, with `--verify`, verified where a reference
    /// exists), 1 = run could not proceed, 2 = some files failed or incomplete.
    pub exit_code: i32,
    /// True when the run was started with `--verify`: files with a
    /// collection.log reference were hashed, compared with it, and checked
    /// against S3's checksum after upload. False: no hash comparison at all.
    pub verify_performed: bool,
    pub result: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fatal_error: Option<String>,
    pub destination: Destination,
    /// `standard_chain` or `interactive`. Never the credentials themselves.
    pub auth_method: Option<String>,
    pub aws_profile: Option<String>,
    pub bucket_checks: Option<BucketChecks>,
    pub collection_log: CollectionLogInfo,
    pub totals: Totals,
    pub files: Vec<FileEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CollectionLogInfo {
    pub present: bool,
    pub ok_lines: usize,
    pub mapped_entries: usize,
    pub unmapped_lines: usize,
    pub note: Option<String>,
}

pub fn totals(entries: &[FileEntry]) -> Totals {
    let mut t = Totals::default();
    for e in entries {
        t.files += 1;
        t.bytes_total += e.size.unwrap_or(0);
        match e.status.as_str() {
            "verified" => {
                t.verified += 1;
                t.bytes_verified += e.size.unwrap_or(0);
                t.bytes_uploaded += e.size.unwrap_or(0);
            }
            "uploaded" if e.error.is_none() => {
                t.uploaded += 1;
                t.bytes_uploaded += e.size.unwrap_or(0);
            }
            "failed" => t.failed += 1,
            _ => t.incomplete += 1,
        }
        match e.sha256_source {
            Some(HashSource::CollectionLog) => t.sha256_from_collection_log += 1,
            Some(HashSource::None) => t.sha256_source_none += 1,
            None => {}
        }
    }
    t
}

/// The per-file counts as `key=value` pairs, for upload.log's END line. The
/// console summary prints the same four categories from the same [`Totals`]
/// (see `print_summary`), so both always show the same numbers. The categories
/// are disjoint and add up to `files`: `uploaded` means uploaded and not
/// verified, `verified` means uploaded and verified.
pub fn count_fields(t: &Totals) -> String {
    format!(
        "files={} uploaded={} verified={} failed={} incomplete={}",
        t.files, t.uploaded, t.verified, t.failed, t.incomplete
    )
}

/// A file counts as finished when it is verified, or uploaded with nothing
/// left to do (an upload `--verify` could not verify carries an error).
pub fn is_finished(f: &FileState) -> bool {
    match f.status {
        Status::Verified => true,
        Status::Uploaded => f.error.is_none(),
        _ => false,
    }
}

pub fn hostname() -> String {
    for var in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(h) = std::env::var(var)
            && !h.trim().is_empty()
        {
            return h.trim().to_owned();
        }
    }
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{FileState, HashSource, Status};

    fn file(status: Status, source: HashSource, error: Option<&str>) -> FileState {
        FileState {
            relative_path: "a".into(),
            key: "k/a".into(),
            size: 10,
            sha256_expected: None,
            sha256_source: Some(source),
            mode: "single".into(),
            status,
            s3_checksum_sha256: Some("sum".into()),
            s3_checksum_type: Some("FULL_OBJECT".into()),
            version_id: None,
            verification: None,
            multipart: None,
            error: error.map(Into::into),
        }
    }

    #[test]
    fn totals_and_finished() {
        let files = [
            file(Status::Uploaded, HashSource::None, None),
            file(Status::Verified, HashSource::CollectionLog, None),
            file(
                Status::Uploaded,
                HashSource::CollectionLog,
                Some("no checksum"),
            ),
            file(Status::Failed, HashSource::CollectionLog, Some("changed")),
        ];
        assert!(is_finished(&files[0]));
        assert!(is_finished(&files[1]));
        assert!(!is_finished(&files[2]));
        assert!(!is_finished(&files[3]));
        let e: Vec<FileEntry> = files
            .iter()
            .map(|f| FileEntry::from_state(f, true))
            .collect();
        let t = totals(&e);
        assert_eq!(
            (t.uploaded, t.verified, t.incomplete, t.failed),
            (1, 1, 1, 1)
        );
        assert_eq!(t.bytes_uploaded, 20);
        assert_eq!(t.sha256_from_collection_log, 3);
        assert_eq!(t.sha256_source_none, 1);
        // The S3 checksum is reported whether or not anything was verified.
        assert_eq!(e[0].s3_checksum_sha256.as_deref(), Some("sum"));
    }

    /// Real-S3 run S3: one file verified, two uploaded without a reference,
    /// two failed. The console used to say "Uploaded: 3" (uploaded + verified)
    /// while the END line said "uploaded=2 verified=1".
    #[test]
    fn count_fields_categories_are_disjoint() {
        let files = [
            file(Status::Uploaded, HashSource::None, None),
            file(Status::Uploaded, HashSource::None, None),
            file(Status::Verified, HashSource::CollectionLog, None),
            file(Status::Failed, HashSource::CollectionLog, Some("changed")),
            file(Status::Failed, HashSource::CollectionLog, Some("timeout")),
        ];
        let e: Vec<FileEntry> = files
            .iter()
            .map(|f| FileEntry::from_state(f, true))
            .collect();
        let t = totals(&e);
        assert_eq!(
            count_fields(&t),
            "files=5 uploaded=2 verified=1 failed=2 incomplete=0"
        );
        assert_eq!(t.uploaded + t.verified + t.failed + t.incomplete, t.files);
    }

    #[test]
    fn no_reference_note_only_on_verify_runs() {
        let f = file(Status::Uploaded, HashSource::None, None);
        assert_eq!(
            FileEntry::from_state(&f, true).note.as_deref(),
            Some(NO_REFERENCE_NOTE)
        );
        assert_eq!(FileEntry::from_state(&f, false).note, None);
        let json = serde_json::to_string(&FileEntry::from_state(&f, false)).unwrap();
        assert!(json.contains("\"sha256_source\":\"none\""));
    }
}
