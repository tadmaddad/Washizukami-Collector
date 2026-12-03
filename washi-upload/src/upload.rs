//! Per-file pipeline: hash → compare with the reference → upload (single or
//! multipart, resuming where possible) → verify against S3's checksum.
//!
//! Local files are only ever opened for reading.

use aws_sdk_s3::Client;
use bytes::Bytes;
use sha2::{Digest, Sha256};
use std::io::{IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

use crate::collog::LogEntry;
use crate::plan::{self, Mode, human_bytes};
use crate::resume::{self, Action, InFlight, ObjectMatch};
use crate::s3::{self, DonePart, ErrClass, S3Error};
use crate::state::{
    self, FileState, HashSource, MultipartState, PartState, PartStatus, Status, UploadState,
};
use crate::uplog::UploadLog;

/// Stops the whole run.
#[derive(Debug)]
pub enum Fatal {
    S3(S3Error),
    State(anyhow::Error),
}

impl std::fmt::Display for Fatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fatal::S3(e) => write!(f, "{e}"),
            Fatal::State(e) => write!(f, "cannot save upload state: {e:#}"),
        }
    }
}

pub struct Engine<'a> {
    pub client: Client,
    pub bucket: String,
    pub source: PathBuf,
    pub log: &'a UploadLog,
    pub concurrency: usize,
    /// Cleared after S3 rejects ChecksumType=FULL_OBJECT with SHA-256.
    pub full_object_supported: bool,
    tty: bool,
    last_save: Instant,
}

/// Minimum interval between state saves while parts are completing. S3 is
/// authoritative for parts on resume (ListParts), so a part finished in the
/// last second and not yet recorded is simply re-discovered.
const PART_SAVE_INTERVAL: Duration = Duration::from_secs(1);

struct Hashed {
    full_hex: String,
    full_b64: String,
    /// Per-part base64 SHA-256 (multipart only).
    parts_b64: Vec<String>,
    /// The exact bytes that were hashed (single-put only).
    data: Option<Bytes>,
}

fn hash_file(path: &Path, size: u64, part_size: Option<u64>) -> std::io::Result<Hashed> {
    let mut f = std::fs::File::open(path)?;
    match part_size {
        None => {
            let mut buf = Vec::with_capacity(size as usize);
            f.read_to_end(&mut buf)?;
            if buf.len() as u64 != size {
                return Err(std::io::Error::other(format!(
                    "file size changed while reading ({} -> {})",
                    size,
                    buf.len()
                )));
            }
            let d = Sha256::digest(&buf);
            Ok(Hashed {
                full_hex: hex(&d),
                full_b64: b64(&d),
                parts_b64: vec![],
                data: Some(Bytes::from(buf)),
            })
        }
        Some(ps) => {
            let mut full = Sha256::new();
            let mut part = Sha256::new();
            let mut in_part = 0u64;
            let mut parts = Vec::new();
            let mut total = 0u64;
            let mut buf = vec![0u8; 1024 * 1024];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                let mut chunk = &buf[..n];
                full.update(chunk);
                total += n as u64;
                while !chunk.is_empty() {
                    let take = ((ps - in_part) as usize).min(chunk.len());
                    part.update(&chunk[..take]);
                    in_part += take as u64;
                    chunk = &chunk[take..];
                    if in_part == ps {
                        parts.push(b64(&std::mem::take(&mut part).finalize()));
                        in_part = 0;
                    }
                }
            }
            if in_part > 0 {
                parts.push(b64(&part.finalize()));
            }
            if total != size {
                return Err(std::io::Error::other(format!(
                    "file size changed while reading ({size} -> {total})"
                )));
            }
            let d = full.finalize();
            Ok(Hashed {
                full_hex: hex(&d),
                full_b64: b64(&d),
                parts_b64: parts,
                data: None,
            })
        }
    }
}

fn read_part(path: &Path, offset: u64, len: u64) -> std::io::Result<Vec<u8>> {
    let mut f = std::fs::File::open(path)?;
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; len as usize];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn b64(d: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(d)
}

enum PartErr {
    S3(S3Error),
    Local(String),
}

/// Outcome of trying to verify an uploaded object.
enum Verify {
    Ok,
    /// S3 gave nothing to verify with.
    Unverifiable,
    Mismatch(String),
}

impl<'a> Engine<'a> {
    pub fn new(client: Client, bucket: String, source: PathBuf, log: &'a UploadLog) -> Self {
        Self {
            client,
            bucket,
            source,
            log,
            concurrency: 4,
            full_object_supported: true,
            tty: std::io::stdout().is_terminal(),
            last_save: Instant::now(),
        }
    }

    pub fn save(&mut self, st: &mut UploadState) -> Result<(), Fatal> {
        self.last_save = Instant::now();
        state::save(&self.source, st).map_err(Fatal::State)
    }

    fn save_throttled(&mut self, st: &mut UploadState) -> Result<(), Fatal> {
        if self.last_save.elapsed() >= PART_SAVE_INTERVAL {
            self.save(st)?;
        }
        Ok(())
    }

    fn fail(&mut self, st: &mut UploadState, i: usize, why: String) -> Result<(), Fatal> {
        let f = &mut st.files[i];
        f.status = Status::Failed;
        self.log
            .line(&format!("FAILED    {}  reason: {why}", f.relative_path));
        f.error = Some(why);
        self.save(st)
    }

    fn uri(&self, key: &str) -> String {
        format!("s3://{}/{}", self.bucket, key)
    }

    /// Process file `i` of the state. Non-fatal problems are recorded on the
    /// file and return `Ok`.
    pub async fn process(
        &mut self,
        st: &mut UploadState,
        i: usize,
        reference: Option<&LogEntry>,
    ) -> Result<(), Fatal> {
        let rel = st.files[i].relative_path.clone();
        let size = st.files[i].size;
        let path = self.source.join(&rel);
        let mode = Mode::for_size(size);

        // ── Hash ──────────────────────────────────────────────────────────────
        let prev = st.files[i].clone();
        let had_record = prev.sha256_expected.is_some();
        let part_size = match mode {
            Mode::Single => None,
            Mode::Multipart => Some(
                prev.multipart
                    .as_ref()
                    .map(|m| m.part_size)
                    .unwrap_or_else(|| plan::part_size_for(size)),
            ),
        };
        if !matches!(
            prev.status,
            Status::Verified | Status::Uploading | Status::Uploaded
        ) {
            st.files[i].status = Status::Hashing;
        }
        if mode == Mode::Multipart {
            println!("            hashing {} ...", human_bytes(size));
        }
        let hashed = {
            let p = path.clone();
            match tokio::task::spawn_blocking(move || hash_file(&p, size, part_size)).await {
                Ok(Ok(h)) => h,
                Ok(Err(e)) => return self.fail(st, i, format!("cannot read local file: {e}")),
                Err(e) => return self.fail(st, i, format!("hashing task failed: {e}")),
            }
        };

        // ── Compare with the reference ───────────────────────────────────────
        if let Some(r) = reference
            && (r.bytes != size || !r.sha256.eq_ignore_ascii_case(&hashed.full_hex))
        {
            return self.fail(
                st,
                i,
                "local change suspected: SHA-256/size differs from collection.log; not uploaded"
                    .into(),
            );
        }
        if had_record && let Err(why) = resume::check_local(&prev, size, &hashed.full_hex) {
            return self.fail(st, i, format!("{why}; not uploaded"));
        }
        {
            let f = &mut st.files[i];
            if !had_record {
                f.sha256_expected = Some(hashed.full_hex.clone());
                f.sha256_source = Some(if reference.is_some() {
                    HashSource::CollectionLog
                } else {
                    HashSource::ComputedAtUpload
                });
            }
            if let Some(ps) = part_size {
                let fresh_parts = || MultipartState {
                    upload_id: None,
                    part_size: ps,
                    parts_total: hashed.parts_b64.len() as u32,
                    checksum_type: None,
                    parts: hashed
                        .parts_b64
                        .iter()
                        .enumerate()
                        .map(|(n, h)| PartState {
                            number: n as u32 + 1,
                            etag: None,
                            sha256: h.clone(),
                            status: PartStatus::Pending,
                        })
                        .collect(),
                };
                match &f.multipart {
                    Some(m)
                        if m.parts.len() == hashed.parts_b64.len()
                            && m.parts
                                .iter()
                                .zip(&hashed.parts_b64)
                                .all(|(p, h)| &p.sha256 == h) => {}
                    Some(_) if had_record => {
                        // Whole-file hash matched but parts didn't: corrupt state.
                        return self.fail(
                            st,
                            i,
                            "part hashes in upload-state.json disagree with the file; check manually"
                                .into(),
                        );
                    }
                    _ => f.multipart = Some(fresh_parts()),
                }
            }
            if f.status == Status::Hashing || f.status == Status::Pending {
                f.status = Status::Ready;
            }
            if f.status == Status::Failed
                && !f.multipart.as_ref().is_some_and(|m| m.upload_id.is_some())
            {
                f.status = Status::Ready;
            }
            f.error = None;
        }
        self.save(st)?;

        let expected_composite = (!hashed.parts_b64.is_empty())
            .then(|| resume::composite_sha256(&hashed.parts_b64))
            .flatten();

        // ── Decide what to do ────────────────────────────────────────────────
        let key = st.files[i].key.clone();
        match resume::action_for(&st.files[i]) {
            Action::CheckVerified => {
                let facts = s3::object_facts(&self.client, &self.bucket, &key)
                    .await
                    .map_err(fatal_or(self, st, i))?;
                if let Some(obj) = facts {
                    match resume::check_object(
                        &obj,
                        size,
                        &hashed.full_b64,
                        expected_composite.as_deref(),
                    ) {
                        ObjectMatch::FullObject | ObjectMatch::Composite => {
                            self.log.line(&format!(
                                "SKIP      {rel}  already verified at {}",
                                self.uri(&key)
                            ));
                            println!("            already verified on S3 - not re-sent");
                            return Ok(());
                        }
                        ObjectMatch::NoChecksum
                            if matches!(
                                st.files[i].verification.as_deref(),
                                Some("parts_listparts" | "parts_upload_ack" | "put_response")
                            ) && obj.size == Some(size) =>
                        {
                            // Verified earlier from upload-time evidence (put
                            // response / part checks); S3 still has an object
                            // of the right size and offers no checksum on read.
                            self.log.line(&format!(
                                "SKIP      {rel}  already verified (upload-time checksum) at {}",
                                self.uri(&key)
                            ));
                            println!("            already verified on S3 - not re-sent");
                            return Ok(());
                        }
                        other => {
                            self.log.line(&format!(
                                "WARN      {rel}  recorded as verified but S3 object no longer matches ({other:?}); re-uploading"
                            ));
                        }
                    }
                } else {
                    self.log.line(&format!(
                        "WARN      {rel}  recorded as verified but missing on S3; re-uploading"
                    ));
                }
                reset_for_fresh(&mut st.files[i]);
            }
            Action::VerifyUploaded => {
                match self
                    .verify(st, i, &hashed, expected_composite.as_deref(), None)
                    .await?
                {
                    Verify::Ok => return Ok(()),
                    Verify::Unverifiable => {
                        return self.mark_unverifiable(st, i);
                    }
                    Verify::Mismatch(why) => {
                        self.log
                            .line(&format!("WARN      {rel}  {why}; re-uploading"));
                        reset_for_fresh(&mut st.files[i]);
                    }
                }
            }
            Action::RecoverInFlight => {
                let upload_id = st.files[i]
                    .multipart
                    .as_ref()
                    .and_then(|m| m.upload_id.clone())
                    .unwrap_or_default();
                let listed = s3::upload_id_exists(&self.client, &self.bucket, &key, &upload_id)
                    .await
                    .map_err(fatal_or(self, st, i))?;
                let obj = s3::object_facts(&self.client, &self.bucket, &key)
                    .await
                    .map_err(fatal_or(self, st, i))?;
                match resume::decide_inflight(
                    listed,
                    obj.as_ref(),
                    size,
                    &hashed.full_b64,
                    expected_composite.as_deref(),
                ) {
                    InFlight::ResumeParts => {
                        self.log
                            .line(&format!("RESUME    {rel}  multipart upload in progress"));
                        st.files[i].status = Status::Uploading;
                    }
                    InFlight::RecoveredVerified(m) => {
                        let obj = obj.unwrap_or_default();
                        let f = &mut st.files[i];
                        f.status = Status::Verified;
                        f.verification = Some(
                            match m {
                                ObjectMatch::FullObject => "full_object",
                                _ => "composite_parts",
                            }
                            .into(),
                        );
                        f.s3_checksum_sha256 = obj.checksum_sha256;
                        f.s3_checksum_type = obj.checksum_type;
                        f.version_id = obj.version_id;
                        f.error = None;
                        self.log.line(&format!(
                            "RECOVER   {rel}  completed before the interruption; verified without re-sending"
                        ));
                        println!(
                            "            completed before interruption - verified, not re-sent"
                        );
                        return self.save(st);
                    }
                    InFlight::Restart => {
                        self.log.line(&format!(
                            "RESTART   {rel}  previous multipart upload no longer exists; starting over"
                        ));
                        reset_for_fresh(&mut st.files[i]);
                    }
                    InFlight::ManualCheck(why) => {
                        return self.fail(st, i, why);
                    }
                }
            }
            Action::Fresh => {}
        }

        match mode {
            Mode::Single => self.upload_single(st, i, &hashed).await,
            Mode::Multipart => {
                self.upload_multipart(st, i, &hashed, expected_composite.as_deref())
                    .await
            }
        }
    }

    fn mark_unverifiable(&mut self, st: &mut UploadState, i: usize) -> Result<(), Fatal> {
        let f = &mut st.files[i];
        f.status = Status::Uploaded;
        f.error = Some("uploaded, but S3 returned no checksum to verify against".into());
        self.log.line(&format!(
            "UNVERIFIED {}  S3 returned no checksum",
            f.relative_path
        ));
        self.save(st)
    }

    async fn upload_single(
        &mut self,
        st: &mut UploadState,
        i: usize,
        hashed: &Hashed,
    ) -> Result<(), Fatal> {
        let key = st.files[i].key.clone();
        let rel = st.files[i].relative_path.clone();
        let data = hashed.data.clone().unwrap_or_default();
        for attempt in 0..2 {
            st.files[i].status = Status::Uploading;
            self.save(st)?;
            let put = match s3::put_object(
                &self.client,
                &self.bucket,
                &key,
                data.clone(),
                &hashed.full_b64,
            )
            .await
            {
                Ok(p) => p,
                Err(e) if e.is_fatal() => return Err(self.fatal(st, i, e)),
                Err(e) => return self.fail(st, i, e.to_string()),
            };
            {
                let f = &mut st.files[i];
                f.status = Status::Uploaded;
                f.s3_checksum_sha256 = put.checksum_sha256.clone();
                f.s3_checksum_type = put.checksum_type.clone();
                f.version_id = put.version_id.clone();
            }
            self.save(st)?;
            let echo = put.checksum_sha256.as_deref() == Some(hashed.full_b64.as_str());
            match self
                .verify(st, i, hashed, None, echo.then_some("put_response"))
                .await?
            {
                Verify::Ok => return Ok(()),
                Verify::Unverifiable => return self.mark_unverifiable(st, i),
                Verify::Mismatch(why) if attempt == 0 => {
                    self.log
                        .line(&format!("WARN      {rel}  {why}; resending once"));
                }
                Verify::Mismatch(why) => return self.fail(st, i, format!("{why} (after resend)")),
            }
        }
        Ok(())
    }

    async fn upload_multipart(
        &mut self,
        st: &mut UploadState,
        i: usize,
        hashed: &Hashed,
        expected_composite: Option<&str>,
    ) -> Result<(), Fatal> {
        let key = st.files[i].key.clone();
        let rel = st.files[i].relative_path.clone();
        let size = st.files[i].size;

        let mut attempts = 0;
        loop {
            attempts += 1;
            if attempts > 3 {
                return self.fail(
                    st,
                    i,
                    "multipart upload did not converge after resend".into(),
                );
            }

            // ── Create or reconcile ───────────────────────────────────────────
            let existing = st.files[i]
                .multipart
                .as_ref()
                .and_then(|m| m.upload_id.clone());
            let upload_id = match existing {
                None => {
                    let (id, ty) = match self.create(&key).await {
                        Ok(v) => v,
                        Err(e) if e.is_fatal() => return Err(self.fatal(st, i, e)),
                        Err(e) => return self.fail(st, i, e.to_string()),
                    };
                    let f = &mut st.files[i];
                    let m = f.multipart.as_mut().expect("multipart state");
                    m.upload_id = Some(id.clone());
                    m.checksum_type = Some(ty.into());
                    for p in m.parts.iter_mut() {
                        p.status = PartStatus::Pending;
                        p.etag = None;
                    }
                    f.status = Status::Uploading;
                    self.log.line(&format!(
                        "START     {rel}  multipart, {} parts of {}, checksum SHA256/{ty}",
                        m.parts_total,
                        human_bytes(m.part_size)
                    ));
                    self.save(st)?;
                    id
                }
                Some(id) => match s3::list_parts(&self.client, &self.bucket, &key, &id).await {
                    Ok(remote) => {
                        let m = st.files[i].multipart.as_mut().expect("multipart state");
                        let r = resume::reconcile_parts(m, size, &remote);
                        self.log.line(&format!(
                                "RESUME    {rel}  S3 has {} of {} parts (re-send: {}, state said done but missing: {}, mismatched: {})",
                                r.done, m.parts_total, r.pending, r.missing_remote, r.mismatched
                            ));
                        println!(
                            "            resuming: {}/{} parts already on S3",
                            r.done, m.parts_total
                        );
                        st.files[i].status = Status::Uploading;
                        self.save(st)?;
                        id
                    }
                    Err(e) if e.is_fatal() => return Err(self.fatal(st, i, e)),
                    Err(e)
                        if e.class == ErrClass::NoSuchUpload || e.class == ErrClass::NotFound =>
                    {
                        self.log.line(&format!(
                            "RESTART   {rel}  upload ID no longer exists; starting over"
                        ));
                        reset_for_fresh(&mut st.files[i]);
                        continue;
                    }
                    Err(e) => return self.fail(st, i, e.to_string()),
                },
            };

            // ── Send missing parts ───────────────────────────────────────────
            match self.send_parts(st, i, &upload_id).await? {
                None => {}
                Some(why) => return self.fail(st, i, why),
            }

            // ── Part check (S3 is authoritative) ─────────────────────────────
            let remote = match s3::list_parts(&self.client, &self.bucket, &key, &upload_id).await {
                Ok(r) => r,
                Err(e) if e.is_fatal() => return Err(self.fatal(st, i, e)),
                Err(e) => return self.fail(st, i, e.to_string()),
            };
            let m = st.files[i].multipart.as_mut().expect("multipart state");
            let r = resume::reconcile_parts(m, size, &remote);
            if r.pending > 0 {
                self.log.line(&format!(
                    "WARN      {rel}  {} part(s) missing or mismatched on S3 before completion; re-sending",
                    r.pending
                ));
                self.save(st)?;
                continue;
            }
            let part_check = if r.unchecked == 0 {
                "parts_listparts"
            } else {
                "parts_upload_ack"
            };
            let full_object = m.checksum_type.as_deref() == Some("FULL_OBJECT");
            let done: Vec<DonePart> = m
                .parts
                .iter()
                .map(|p| DonePart {
                    number: p.number,
                    etag: p.etag.clone().unwrap_or_default(),
                    sha256: p.sha256.clone(),
                })
                .collect();
            self.save(st)?;

            // ── Complete ─────────────────────────────────────────────────────
            let full_sum = full_object.then_some(hashed.full_b64.as_str());
            match s3::complete_multipart(
                &self.client,
                &self.bucket,
                &key,
                &upload_id,
                &done,
                full_sum,
            )
            .await
            {
                Ok(c) => {
                    let f = &mut st.files[i];
                    f.status = Status::Uploaded;
                    f.s3_checksum_sha256 = c.checksum_sha256.clone();
                    f.s3_checksum_type = c.checksum_type.clone();
                    f.version_id = c.version_id.clone();
                    self.save(st)?;
                }
                Err(e) if e.is_fatal() => return Err(self.fatal(st, i, e)),
                Err(e) if e.class == ErrClass::NoSuchUpload => {
                    // Probably completed by an earlier attempt whose response
                    // was lost; verification below decides.
                    st.files[i].status = Status::Uploaded;
                    self.save(st)?;
                }
                Err(e) => {
                    return self.fail(st, i, format!("{e} (upload ID kept for resume)"));
                }
            }

            // ── Verify ───────────────────────────────────────────────────────
            match self
                .verify(st, i, hashed, expected_composite, Some(part_check))
                .await?
            {
                Verify::Ok => return Ok(()),
                Verify::Unverifiable => return self.mark_unverifiable(st, i),
                Verify::Mismatch(why) if attempts < 2 => {
                    self.log
                        .line(&format!("WARN      {rel}  {why}; resending once"));
                    reset_for_fresh(&mut st.files[i]);
                }
                Verify::Mismatch(why) => return self.fail(st, i, format!("{why} (after resend)")),
            }
        }
    }

    /// CreateMultipartUpload, preferring FULL_OBJECT; falls back to COMPOSITE
    /// if the service rejects FULL_OBJECT for SHA-256.
    async fn create(&mut self, key: &str) -> Result<(String, &'static str), S3Error> {
        if self.full_object_supported {
            match s3::create_multipart(&self.client, &self.bucket, key, true).await {
                Ok(id) => return Ok((id, "FULL_OBJECT")),
                Err(e) if e.class == ErrClass::InvalidRequest => {
                    self.full_object_supported = false;
                    self.log.line(&format!(
                        "WARN      ChecksumType=FULL_OBJECT with SHA256 rejected ({e}); using COMPOSITE \
                         for the rest of this run (verified via part SHA-256s)"
                    ));
                    println!(
                        "            note: S3 rejected FULL_OBJECT SHA-256; using COMPOSITE (part-based) checksums"
                    );
                }
                Err(e) => return Err(e),
            }
        }
        s3::create_multipart(&self.client, &self.bucket, key, false)
            .await
            .map(|id| (id, "COMPOSITE"))
    }

    /// Upload every pending part with bounded concurrency. Returns
    /// `Ok(Some(reason))` if the file must be marked failed.
    async fn send_parts(
        &mut self,
        st: &mut UploadState,
        i: usize,
        upload_id: &str,
    ) -> Result<Option<String>, Fatal> {
        let (key, size, path) = {
            let f = &st.files[i];
            (f.key.clone(), f.size, self.source.join(&f.relative_path))
        };
        let m = st.files[i].multipart.as_ref().expect("multipart state");
        let part_size = m.part_size;
        let total = m.parts_total;
        let pending: Vec<(u32, String)> = m
            .parts
            .iter()
            .filter(|p| p.status == PartStatus::Pending)
            .map(|p| (p.number, p.sha256.clone()))
            .collect();
        let mut done = total - pending.len() as u32;
        let mut queue = pending.into_iter();
        let mut set: JoinSet<(u32, Result<s3::PartResult, PartErr>)> = JoinSet::new();
        let mut failure: Option<String> = None;
        let mut last_pct = u32::MAX;
        self.progress(done, total, &mut last_pct);

        loop {
            while failure.is_none() && set.len() < self.concurrency {
                let Some((n, sum)) = queue.next() else { break };
                let client = self.client.clone();
                let (bucket, key, uid, path) = (
                    self.bucket.clone(),
                    key.clone(),
                    upload_id.to_owned(),
                    path.clone(),
                );
                let offset = (n as u64 - 1) * part_size;
                let len = resume::part_len(size, part_size, n);
                set.spawn(async move {
                    let data = match tokio::task::spawn_blocking(move || read_part(&path, offset, len)).await {
                        Ok(Ok(d)) => d,
                        Ok(Err(e)) => return (n, Err(PartErr::Local(format!("cannot read part {n}: {e}")))),
                        Err(e) => return (n, Err(PartErr::Local(format!("read task failed: {e}")))),
                    };
                    if b64(&Sha256::digest(&data)) != sum {
                        return (
                            n,
                            Err(PartErr::Local(format!(
                                "local file changed during upload (part {n} SHA-256 differs); not uploaded"
                            ))),
                        );
                    }
                    let r = s3::upload_part(&client, &bucket, &key, &uid, n, Bytes::from(data), &sum).await;
                    (n, r.map_err(PartErr::S3))
                });
            }
            let Some(joined) = set.join_next().await else {
                break;
            };
            let (n, res) = match joined {
                Ok(v) => v,
                Err(e) => {
                    failure.get_or_insert(format!("part task failed: {e}"));
                    continue;
                }
            };
            match res {
                Ok(pr) => {
                    let m = st.files[i].multipart.as_mut().expect("multipart state");
                    if let Some(p) = m.parts.iter_mut().find(|p| p.number == n) {
                        p.status = PartStatus::Done;
                        p.etag = Some(pr.etag);
                    }
                    done += 1;
                    self.progress(done, total, &mut last_pct);
                    self.save_throttled(st)?;
                }
                Err(PartErr::S3(e)) if e.is_fatal() => {
                    set.abort_all();
                    if self.tty {
                        println!();
                    }
                    return Err(self.fatal(st, i, e));
                }
                Err(PartErr::S3(e)) => {
                    self.log.line(&format!(
                        "WARN      {}  part {n} failed: {e}",
                        st.files[i].relative_path
                    ));
                    failure.get_or_insert(format!("part {n}: {e} (upload ID kept for resume)"));
                }
                Err(PartErr::Local(why)) => {
                    failure.get_or_insert(why);
                }
            }
        }
        if self.tty {
            println!();
        }
        self.save(st)?;
        Ok(failure)
    }

    fn progress(&self, done: u32, total: u32, last_pct: &mut u32) {
        if self.tty {
            print!("\r            parts {done}/{total}");
            let _ = std::io::stdout().flush();
        } else {
            let pct = done * 10 / total.max(1);
            if pct != *last_pct {
                *last_pct = pct;
                println!("            parts {done}/{total}");
            }
        }
    }

    /// Check the uploaded object against the reference hash. `fallback` is the
    /// method to claim when S3 offers no object checksum but the upload path
    /// already proved integrity (PutObject echo, or part checks).
    async fn verify(
        &mut self,
        st: &mut UploadState,
        i: usize,
        hashed: &Hashed,
        expected_composite: Option<&str>,
        fallback: Option<&'static str>,
    ) -> Result<Verify, Fatal> {
        let key = st.files[i].key.clone();
        let rel = st.files[i].relative_path.clone();
        let size = st.files[i].size;
        let facts = s3::object_facts(&self.client, &self.bucket, &key)
            .await
            .map_err(fatal_or(self, st, i))?;
        let Some(obj) = facts else {
            return Ok(Verify::Mismatch(
                "object not found on S3 after upload".into(),
            ));
        };
        let method = match resume::check_object(&obj, size, &hashed.full_b64, expected_composite) {
            ObjectMatch::FullObject => "full_object",
            ObjectMatch::Composite => "composite_parts",
            ObjectMatch::Mismatch(why) => {
                return Ok(Verify::Mismatch(format!("verification failed: {why}")));
            }
            ObjectMatch::NoChecksum => {
                // Completion/put response may still carry a full checksum.
                let f = &st.files[i];
                if f.s3_checksum_sha256.as_deref() == Some(hashed.full_b64.as_str())
                    && f.s3_checksum_type.as_deref() != Some("COMPOSITE")
                {
                    "full_object"
                } else if let Some(fb) = fallback {
                    if obj.size.is_some_and(|s| s != size) {
                        return Ok(Verify::Mismatch(format!(
                            "verification failed: size {:?} != {size}",
                            obj.size
                        )));
                    }
                    fb
                } else {
                    return Ok(Verify::Unverifiable);
                }
            }
        };
        let f = &mut st.files[i];
        f.status = Status::Verified;
        f.verification = Some(method.into());
        if obj.checksum_sha256.is_some() {
            f.s3_checksum_sha256 = obj.checksum_sha256;
            f.s3_checksum_type = obj.checksum_type;
        }
        if obj.version_id.is_some() {
            f.version_id = obj.version_id;
        }
        f.error = None;
        let vid = f
            .version_id
            .as_deref()
            .map(|v| format!("  version_id={v}"))
            .unwrap_or_default();
        self.log.line(&format!(
            "VERIFIED  {rel} -> {}  ({}, {}){vid}",
            self.uri(&key),
            human_bytes(size),
            method
        ));
        self.save(st)?;
        Ok(Verify::Ok)
    }

    /// Record a fatal error on the file (keeping resume information) and turn
    /// it into a run-stopping error.
    fn fatal(&mut self, st: &mut UploadState, i: usize, e: S3Error) -> Fatal {
        let f = &mut st.files[i];
        f.error = Some(e.to_string());
        self.log
            .line(&format!("ERROR     {}  {e}", f.relative_path));
        if let Err(se) = self.save(st) {
            return se;
        }
        Fatal::S3(e)
    }
}

/// Map an S3 error from a check call: fatal errors stop the run; anything
/// else is also returned as fatal-to-this-file by the caller via `?`, so we
/// wrap it as S3 so the caller marks the file failed.
fn fatal_or<'e, 'a>(
    eng: &'e mut Engine<'a>,
    st: &'e mut UploadState,
    i: usize,
) -> impl FnOnce(S3Error) -> Fatal + 'e {
    move |e| {
        if e.is_fatal() {
            eng.fatal(st, i, e)
        } else {
            // Non-fatal check failure: record on the file; the run continues
            // (see Engine::process callers, which treat FileError specially).
            let f = &mut st.files[i];
            f.status = Status::Failed;
            f.error = Some(e.to_string());
            eng.log
                .line(&format!("FAILED    {}  reason: {e}", f.relative_path));
            let _ = eng.save(st);
            Fatal::S3(S3Error {
                class: ErrClass::Other,
                op: "file",
                code: Some(FILE_ONLY.into()),
                detail: e.to_string(),
            })
        }
    }
}

/// Marker code: the error only failed the current file (already recorded).
pub const FILE_ONLY: &str = "washi-upload:file-only";

impl Fatal {
    /// True when the run must stop (vs. only the current file failed).
    pub fn stops_run(&self) -> bool {
        !matches!(self, Fatal::S3(e) if e.code.as_deref() == Some(FILE_ONLY))
    }
}

fn reset_for_fresh(f: &mut FileState) {
    f.status = Status::Ready;
    f.verification = None;
    f.s3_checksum_sha256 = None;
    f.s3_checksum_type = None;
    f.version_id = None;
    if let Some(m) = f.multipart.as_mut() {
        m.upload_id = None;
        m.checksum_type = None;
        for p in m.parts.iter_mut() {
            p.status = PartStatus::Pending;
            p.etag = None;
        }
    }
}
