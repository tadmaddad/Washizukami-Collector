//! Per-file pipeline.
//!
//! Default: upload (single or multipart, resuming where possible) with SHA-256
//! checksums the SDK calculates on the bytes sent; S3 checks them on receipt.
//! No local hashing and no verification; S3's checksum is recorded.
//!
//! `--verify`, for files with a collection.log reference: hash → compare with
//! the reference → upload with the local checksums → verify S3's checksum.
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
    /// `--verify`: hash files that have a collection.log reference, compare
    /// them with it before upload, and check S3's checksum afterwards.
    pub verify: bool,
    tty: bool,
    last_save: Instant,
}

/// Minimum interval between state saves while parts are completing. S3 is
/// authoritative for parts on resume (ListParts), so a part finished in the
/// last second and not yet recorded is simply re-discovered.
const PART_SAVE_INTERVAL: Duration = Duration::from_secs(1);

/// Local hashes of a file (`--verify` only).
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
            let buf = read_whole(&mut f, size)?;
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

fn read_whole(f: &mut std::fs::File, size: u64) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(size as usize);
    f.read_to_end(&mut buf)?;
    if buf.len() as u64 != size {
        return Err(std::io::Error::other(format!(
            "file size changed while reading ({} -> {})",
            size,
            buf.len()
        )));
    }
    Ok(buf)
}

fn read_file(path: &Path, size: u64) -> std::io::Result<Vec<u8>> {
    read_whole(&mut std::fs::File::open(path)?, size)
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

/// How an upload attempt ended, before any verification.
enum Sent {
    /// Uploaded. For multipart, how the parts were checked before completion
    /// (`parts_listparts` / `parts_upload_ack`).
    Done(Option<&'static str>),
    /// The file was marked failed (or the caller must stop).
    Stop,
}

impl<'a> Engine<'a> {
    pub fn new(
        client: Client,
        bucket: String,
        source: PathBuf,
        log: &'a UploadLog,
        verify: bool,
    ) -> Self {
        Self {
            client,
            bucket,
            source,
            log,
            concurrency: 4,
            verify,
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
    ///
    /// `reference` is the file's collection.log entry, if it could be mapped.
    /// It is always transcribed into the state/report; it is compared with the
    /// file only when the engine runs with `--verify`.
    pub async fn process(
        &mut self,
        st: &mut UploadState,
        i: usize,
        reference: Option<&LogEntry>,
    ) -> Result<(), Fatal> {
        {
            let f = &mut st.files[i];
            f.sha256_expected = reference.map(|r| r.sha256.to_ascii_lowercase());
            f.sha256_source = Some(if reference.is_some() {
                HashSource::CollectionLog
            } else {
                HashSource::None
            });
        }
        match reference {
            Some(r) if resume::collates(self.verify, true) => self.process_verified(st, i, r).await,
            _ => self.process_unverified(st, i).await,
        }
    }

    fn part_size(st: &UploadState, i: usize) -> Option<u64> {
        let f = &st.files[i];
        match Mode::for_size(f.size) {
            Mode::Single => None,
            Mode::Multipart => Some(
                f.multipart
                    .as_ref()
                    .map(|m| m.part_size)
                    .unwrap_or_else(|| plan::part_size_for(f.size)),
            ),
        }
    }

    /// Make a file that is not finished ready to (re)start.
    fn mark_ready(f: &mut FileState) {
        if matches!(f.status, Status::Hashing | Status::Pending) {
            f.status = Status::Ready;
        }
        if f.status == Status::Failed
            && !f.multipart.as_ref().is_some_and(|m| m.upload_id.is_some())
        {
            f.status = Status::Ready;
        }
        f.error = None;
    }

    // ── Default: no local hashing, no verification ──────────────────────────

    async fn process_unverified(&mut self, st: &mut UploadState, i: usize) -> Result<(), Fatal> {
        let rel = st.files[i].relative_path.clone();
        let size = st.files[i].size;
        let key = st.files[i].key.clone();
        let part_size = Self::part_size(st, i);
        {
            let f = &mut st.files[i];
            if let Some(ps) = part_size
                && f.multipart.is_none()
            {
                f.multipart = Some(fresh_parts(ps, size, None));
            }
            Self::mark_ready(f);
        }
        self.save(st)?;

        match resume::action_for(&st.files[i], false) {
            Action::CheckExists => {
                let facts = s3::object_facts(&self.client, &self.bucket, &key)
                    .await
                    .map_err(fatal_or(self, st, i))?;
                match resume::object_present(facts.as_ref(), size) {
                    Ok(()) => {
                        let obj = facts.unwrap_or_default();
                        record_remote(&mut st.files[i], &obj);
                        self.log.line(&format!(
                            "SKIP      {rel}  already uploaded at {}",
                            self.uri(&key)
                        ));
                        println!("            already on S3 - not re-sent");
                        return self.save(st);
                    }
                    Err(why) => {
                        self.log.line(&format!(
                            "WARN      {rel}  recorded as uploaded but {why}; re-uploading"
                        ));
                        reset_for_fresh(&mut st.files[i]);
                    }
                }
            }
            Action::RecoverInFlight => {
                let upload_id = upload_id_of(&st.files[i]);
                let listed = s3::upload_id_exists(&self.client, &self.bucket, &key, &upload_id)
                    .await
                    .map_err(fatal_or(self, st, i))?;
                let obj = s3::object_facts(&self.client, &self.bucket, &key)
                    .await
                    .map_err(fatal_or(self, st, i))?;
                let recorded = st.files[i]
                    .multipart
                    .as_ref()
                    .and_then(resume::recorded_composite);
                match resume::decide_inflight_unverified(
                    listed,
                    obj.as_ref(),
                    size,
                    recorded.as_deref(),
                ) {
                    InFlight::ResumeParts => {
                        self.log
                            .line(&format!("RESUME    {rel}  multipart upload in progress"));
                        st.files[i].status = Status::Uploading;
                    }
                    InFlight::RecoveredUploaded | InFlight::RecoveredVerified(_) => {
                        let f = &mut st.files[i];
                        f.status = Status::Uploaded;
                        f.error = None;
                        record_remote(f, &obj.unwrap_or_default());
                        self.log.line(&format!(
                            "RECOVER   {rel}  completed before the interruption; not re-sent"
                        ));
                        println!("            completed before interruption - not re-sent");
                        return self.save(st);
                    }
                    InFlight::Restart => {
                        self.log.line(&format!(
                            "RESTART   {rel}  previous multipart upload no longer exists; starting over"
                        ));
                        reset_for_fresh(&mut st.files[i]);
                    }
                    InFlight::ManualCheck(why) => return self.fail(st, i, why),
                }
            }
            Action::CheckVerified | Action::VerifyUploaded | Action::Fresh => {}
        }

        let sent = match part_size {
            None => {
                let data = {
                    let p = self.source.join(&rel);
                    match tokio::task::spawn_blocking(move || read_file(&p, size)).await {
                        Ok(Ok(d)) => Bytes::from(d),
                        Ok(Err(e)) => {
                            return self.fail(st, i, format!("cannot read local file: {e}"));
                        }
                        Err(e) => return self.fail(st, i, format!("read task failed: {e}")),
                    }
                };
                self.put_single(st, i, data, None).await?
            }
            Some(_) => self.send_multipart(st, i, false).await?,
        };
        if let Sent::Stop = sent {
            return Ok(());
        }
        self.finish_unverified(st, i).await
    }

    /// Record an upload that is not verified: status `uploaded`, with S3's
    /// checksum (fetched if the upload response lacked it) for the report.
    async fn finish_unverified(&mut self, st: &mut UploadState, i: usize) -> Result<(), Fatal> {
        let key = st.files[i].key.clone();
        let rel = st.files[i].relative_path.clone();
        let size = st.files[i].size;
        if st.files[i].s3_checksum_sha256.is_none() || st.files[i].version_id.is_none() {
            match s3::object_facts(&self.client, &self.bucket, &key).await {
                Ok(Some(obj)) => record_remote(&mut st.files[i], &obj),
                Ok(None) => {
                    return self.fail(st, i, "object not found on S3 after upload".into());
                }
                Err(e) if e.is_fatal() => return Err(self.fatal(st, i, e)),
                Err(e) => {
                    self.log.line(&format!(
                        "WARN      {rel}  uploaded, but could not read its S3 checksum: {e}"
                    ));
                }
            }
        }
        let f = &mut st.files[i];
        f.status = Status::Uploaded;
        f.verification = None;
        f.error = None;
        let vid = f
            .version_id
            .as_deref()
            .map(|v| format!("  version_id={v}"))
            .unwrap_or_default();
        self.log.line(&format!(
            "UPLOADED  {rel} -> {}  ({}, s3_checksum={} {}, not verified){vid}",
            self.uri(&key),
            human_bytes(size),
            f.s3_checksum_type.as_deref().unwrap_or("-"),
            f.s3_checksum_sha256.as_deref().unwrap_or("none"),
        ));
        self.save(st)
    }

    // ── --verify with a collection.log reference ────────────────────────────

    async fn process_verified(
        &mut self,
        st: &mut UploadState,
        i: usize,
        reference: &LogEntry,
    ) -> Result<(), Fatal> {
        let rel = st.files[i].relative_path.clone();
        let size = st.files[i].size;
        let path = self.source.join(&rel);
        let mode = Mode::for_size(size);
        let part_size = Self::part_size(st, i);

        // ── Hash ──────────────────────────────────────────────────────────────
        if !matches!(
            st.files[i].status,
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
        if !reference_matches(reference, size, &hashed.full_hex) {
            return self.fail(
                st,
                i,
                "local change suspected: SHA-256/size differs from collection.log; not uploaded"
                    .into(),
            );
        }
        {
            let f = &mut st.files[i];
            if let Some(ps) = part_size {
                match f.multipart.as_mut() {
                    Some(m) if m.parts.len() == hashed.parts_b64.len() => {
                        // Local sums are authoritative; a part on S3 with a
                        // different sum is re-sent by reconcile_parts.
                        for (p, h) in m.parts.iter_mut().zip(&hashed.parts_b64) {
                            p.sha256 = Some(h.clone());
                        }
                    }
                    _ => f.multipart = Some(fresh_parts(ps, size, Some(&hashed.parts_b64))),
                }
            }
            Self::mark_ready(f);
        }
        self.save(st)?;

        let expected_composite = (!hashed.parts_b64.is_empty())
            .then(|| resume::composite_sha256(&hashed.parts_b64))
            .flatten();

        // ── Decide what to do ────────────────────────────────────────────────
        let key = st.files[i].key.clone();
        match resume::action_for(&st.files[i], true) {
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
                let upload_id = upload_id_of(&st.files[i]);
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
                        let f = &mut st.files[i];
                        f.status = Status::Verified;
                        f.verification = Some(
                            match m {
                                ObjectMatch::FullObject => "full_object",
                                _ => "composite_parts",
                            }
                            .into(),
                        );
                        record_remote(f, &obj.unwrap_or_default());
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
                    InFlight::RecoveredUploaded => unreachable!("decide_inflight never says so"),
                    InFlight::ManualCheck(why) => {
                        return self.fail(st, i, why);
                    }
                }
            }
            Action::CheckExists | Action::Fresh => {}
        }

        // ── Upload, then verify ──────────────────────────────────────────────
        for attempt in 0..2 {
            let sent = match mode {
                Mode::Single => {
                    let data = hashed.data.clone().unwrap_or_default();
                    self.put_single(st, i, data, Some(&hashed.full_b64)).await?
                }
                Mode::Multipart => self.send_multipart(st, i, true).await?,
            };
            let fallback = match sent {
                Sent::Stop => return Ok(()),
                Sent::Done(Some(part_check)) => Some(part_check),
                Sent::Done(None) => (st.files[i].s3_checksum_sha256.as_deref()
                    == Some(hashed.full_b64.as_str()))
                .then_some("put_response"),
            };
            match self
                .verify(st, i, &hashed, expected_composite.as_deref(), fallback)
                .await?
            {
                Verify::Ok => return Ok(()),
                Verify::Unverifiable => return self.mark_unverifiable(st, i),
                Verify::Mismatch(why) if attempt == 0 => {
                    self.log
                        .line(&format!("WARN      {rel}  {why}; resending once"));
                    reset_for_fresh(&mut st.files[i]);
                }
                Verify::Mismatch(why) => return self.fail(st, i, format!("{why} (after resend)")),
            }
        }
        Ok(())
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

    // ── Sending ──────────────────────────────────────────────────────────────

    /// One PutObject. `sum` is the locally computed SHA-256 (`--verify`), or
    /// `None` to let the SDK calculate it on the bytes sent.
    async fn put_single(
        &mut self,
        st: &mut UploadState,
        i: usize,
        data: Bytes,
        sum: Option<&str>,
    ) -> Result<Sent, Fatal> {
        let key = st.files[i].key.clone();
        st.files[i].status = Status::Uploading;
        self.save(st)?;
        let put = match s3::put_object(&self.client, &self.bucket, &key, data, sum).await {
            Ok(p) => p,
            Err(e) if e.is_fatal() => return Err(self.fatal(st, i, e)),
            Err(e) => {
                self.fail(st, i, e.to_string())?;
                return Ok(Sent::Stop);
            }
        };
        let f = &mut st.files[i];
        f.status = Status::Uploaded;
        f.s3_checksum_sha256 = put.checksum_sha256;
        f.s3_checksum_type = put.checksum_type;
        f.version_id = put.version_id;
        self.save(st)?;
        Ok(Sent::Done(None))
    }

    /// Create or resume a COMPOSITE multipart upload, send the missing parts,
    /// check them against ListParts and complete; the file is then `uploaded`.
    /// `local_sums` (`--verify`): the parts' SHA-256s in state were computed
    /// locally; each part is re-hashed before sending and the sum attached.
    /// Otherwise the SDK calculates each part's SHA-256 and S3's value is kept.
    async fn send_multipart(
        &mut self,
        st: &mut UploadState,
        i: usize,
        local_sums: bool,
    ) -> Result<Sent, Fatal> {
        let key = st.files[i].key.clone();
        let rel = st.files[i].relative_path.clone();
        let size = st.files[i].size;

        let mut attempts = 0;
        loop {
            attempts += 1;
            if attempts > 3 {
                self.fail(
                    st,
                    i,
                    "multipart upload did not converge after resend".into(),
                )?;
                return Ok(Sent::Stop);
            }

            // ── Create or reconcile ───────────────────────────────────────────
            let existing = st.files[i]
                .multipart
                .as_ref()
                .and_then(|m| m.upload_id.clone());
            let upload_id = match existing {
                None => {
                    let id = match s3::create_multipart(&self.client, &self.bucket, &key).await {
                        Ok(v) => v,
                        Err(e) if e.is_fatal() => return Err(self.fatal(st, i, e)),
                        Err(e) => {
                            self.fail(st, i, e.to_string())?;
                            return Ok(Sent::Stop);
                        }
                    };
                    let f = &mut st.files[i];
                    let m = f.multipart.as_mut().expect("multipart state");
                    m.upload_id = Some(id.clone());
                    m.checksum_type = Some("COMPOSITE".into());
                    for p in m.parts.iter_mut() {
                        p.status = PartStatus::Pending;
                        p.etag = None;
                    }
                    f.status = Status::Uploading;
                    self.log.line(&format!(
                        "START     {rel}  multipart, {} parts of {}, checksum SHA256/COMPOSITE",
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
                    Err(e) => {
                        self.fail(st, i, e.to_string())?;
                        return Ok(Sent::Stop);
                    }
                },
            };

            // ── Send missing parts ───────────────────────────────────────────
            if let Some(why) = self.send_parts(st, i, &upload_id, local_sums).await? {
                self.fail(st, i, why)?;
                return Ok(Sent::Stop);
            }

            // ── Part check (S3 is authoritative) ─────────────────────────────
            let remote = match s3::list_parts(&self.client, &self.bucket, &key, &upload_id).await {
                Ok(r) => r,
                Err(e) if e.is_fatal() => return Err(self.fatal(st, i, e)),
                Err(e) => {
                    self.fail(st, i, e.to_string())?;
                    return Ok(Sent::Stop);
                }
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
            match s3::complete_multipart(&self.client, &self.bucket, &key, &upload_id, &done).await
            {
                Ok(c) => {
                    let f = &mut st.files[i];
                    f.status = Status::Uploaded;
                    f.s3_checksum_sha256 = c.checksum_sha256;
                    f.s3_checksum_type = c.checksum_type;
                    f.version_id = c.version_id;
                }
                Err(e) if e.is_fatal() => return Err(self.fatal(st, i, e)),
                Err(e) if e.class == ErrClass::NoSuchUpload => {
                    // Probably completed by an earlier attempt whose response
                    // was lost; what follows (verification, or reading the
                    // object's checksum) decides.
                    st.files[i].status = Status::Uploaded;
                }
                Err(e) => {
                    self.fail(st, i, format!("{e} (upload ID kept for resume)"))?;
                    return Ok(Sent::Stop);
                }
            }
            self.save(st)?;
            return Ok(Sent::Done(Some(part_check)));
        }
    }

    /// Upload every pending part with bounded concurrency. Returns
    /// `Ok(Some(reason))` if the file must be marked failed.
    async fn send_parts(
        &mut self,
        st: &mut UploadState,
        i: usize,
        upload_id: &str,
        local_sums: bool,
    ) -> Result<Option<String>, Fatal> {
        let (key, size, path) = {
            let f = &st.files[i];
            (f.key.clone(), f.size, self.source.join(&f.relative_path))
        };
        let m = st.files[i].multipart.as_ref().expect("multipart state");
        let part_size = m.part_size;
        let total = m.parts_total;
        let pending: Vec<(u32, Option<String>)> = m
            .parts
            .iter()
            .filter(|p| p.status == PartStatus::Pending)
            .map(|p| (p.number, p.sha256.clone().filter(|_| local_sums)))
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
                    // --verify only: the part must still hash to what was
                    // checked against collection.log.
                    if let Some(sum) = &sum
                        && &b64(&Sha256::digest(&data)) != sum
                    {
                        return (
                            n,
                            Err(PartErr::Local(format!(
                                "local file changed during upload (part {n} SHA-256 differs); not uploaded"
                            ))),
                        );
                    }
                    let r = s3::upload_part(&client, &bucket, &key, &uid, n, Bytes::from(data), sum.as_deref()).await;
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
                        if !local_sums {
                            p.sha256 = pr.checksum_sha256;
                        }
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

/// `--verify`: does the file on disk still match its collection-time record?
fn reference_matches(reference: &LogEntry, size: u64, sha256_hex: &str) -> bool {
    reference.bytes == size && reference.sha256.eq_ignore_ascii_case(sha256_hex)
}

fn upload_id_of(f: &FileState) -> String {
    f.multipart
        .as_ref()
        .and_then(|m| m.upload_id.clone())
        .unwrap_or_default()
}

/// Copy what S3 reports about the object into the record (keeping earlier
/// values where S3 says nothing).
fn record_remote(f: &mut FileState, obj: &resume::RemoteObject) {
    if obj.checksum_sha256.is_some() {
        f.s3_checksum_sha256 = obj.checksum_sha256.clone();
        f.s3_checksum_type = obj.checksum_type.clone();
    }
    if obj.version_id.is_some() {
        f.version_id = obj.version_id.clone();
    }
}

/// Fresh multipart state. `local` holds the parts' SHA-256s when they were
/// computed locally (`--verify`).
fn fresh_parts(part_size: u64, size: u64, local: Option<&[String]>) -> MultipartState {
    let total = plan::parts_count(size, part_size) as u32;
    MultipartState {
        upload_id: None,
        part_size,
        parts_total: total,
        checksum_type: None,
        parts: (1..=total)
            .map(|n| PartState {
                number: n,
                etag: None,
                sha256: local.and_then(|l| l.get(n as usize - 1).cloned()),
                status: PartStatus::Pending,
            })
            .collect(),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpfile(tag: &str, data: &[u8]) -> PathBuf {
        let p = std::env::temp_dir().join(format!("washi-upload-{tag}-{}", std::process::id()));
        std::fs::write(&p, data).unwrap();
        p
    }

    fn entry(data: &[u8]) -> LogEntry {
        LogEntry {
            relative: "f".into(),
            bytes: data.len() as u64,
            sha256: hex(&Sha256::digest(data)).to_ascii_uppercase(),
        }
    }

    #[test]
    fn verify_detects_change_since_collection() {
        let original = b"collected bytes";
        let reference = entry(original);
        let p = tmpfile("same", original);
        let h = hash_file(&p, original.len() as u64, None).unwrap();
        assert!(reference_matches(
            &reference,
            original.len() as u64,
            &h.full_hex
        ));
        assert_eq!(
            h.data.as_deref(),
            Some(&original[..]),
            "uploads the hashed bytes"
        );

        // Same size, different content.
        let tampered = b"collected bytez";
        std::fs::write(&p, tampered).unwrap();
        let h = hash_file(&p, tampered.len() as u64, None).unwrap();
        assert!(!reference_matches(
            &reference,
            tampered.len() as u64,
            &h.full_hex
        ));
        // Different size.
        assert!(!reference_matches(
            &reference,
            3,
            &hex(&Sha256::digest(original))
        ));
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn multipart_hash_matches_parts_and_whole() {
        let data: Vec<u8> = (0..20u8).collect();
        let p = tmpfile("parts", &data);
        let h = hash_file(&p, 20, Some(8)).unwrap();
        assert_eq!(h.full_hex, hex(&Sha256::digest(&data)));
        assert_eq!(
            h.parts_b64,
            vec![
                b64(&Sha256::digest(&data[..8])),
                b64(&Sha256::digest(&data[8..16])),
                b64(&Sha256::digest(&data[16..])),
            ]
        );
        assert!(h.data.is_none());
        // The size the caller expects must match what is read.
        assert!(hash_file(&p, 21, Some(8)).is_err());
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn default_parts_carry_no_local_hash() {
        // Without --verify nothing is hashed locally: part sums start empty
        // and are filled from S3's responses.
        let m = fresh_parts(8, 20, None);
        assert_eq!(m.parts_total, 3);
        assert!(m.parts.iter().all(|p| p.sha256.is_none()));
        let local = vec!["a".to_string(), "b".into(), "c".into()];
        let m = fresh_parts(8, 20, Some(&local));
        assert_eq!(m.parts[2].sha256.as_deref(), Some("c"));
    }

    #[test]
    fn plain_read_checks_size() {
        let p = tmpfile("read", b"12345");
        assert_eq!(read_file(&p, 5).unwrap(), b"12345");
        assert!(read_file(&p, 4).is_err());
        std::fs::remove_file(&p).unwrap();
    }
}
