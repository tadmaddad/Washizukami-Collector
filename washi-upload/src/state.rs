//! `upload-state.json`: schema, atomic save, strict load.
//!
//! The file holds relative paths, keys, hashes and S3 identifiers only. No
//! absolute paths, credentials or presigned URLs are ever written.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use crate::plan::{STATE_BAK_FILE, STATE_FILE, STATE_TMP_FILE};

pub const SCHEMA_VERSION: u32 = 1;

/// Held for the whole of [`save`]. The Ctrl+C handler takes it before the
/// process exits, so an interrupt never stops a save between its steps
/// (`.tmp` written, renamed, `.bak` removed).
static SAVE_LOCK: Mutex<()> = Mutex::new(());

/// Wait until no save is in progress and keep further saves from starting
/// for as long as the guard lives.
pub fn hold_saves() -> MutexGuard<'static, ()> {
    SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Destination {
    pub bucket: String,
    pub prefix: String,
    pub region: String,
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pending,
    Hashing,
    Ready,
    Uploading,
    Uploaded,
    Verified,
    Failed,
}

/// Where `sha256_expected` came from. The only reference (正本) is the
/// collection-time SHA-256 recorded in collection.log; washi-upload never
/// establishes one of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashSource {
    /// Taken from an `[OK]` line in collection.log.
    CollectionLog,
    /// No collection.log reference for this file. (`computed_at_upload`, written
    /// by earlier beta builds, is read as `none`: such hashes are not a
    /// reference.)
    #[serde(alias = "computed_at_upload")]
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartStatus {
    Pending,
    Done,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartState {
    pub number: u32,
    pub etag: Option<String>,
    /// Base64 SHA-256 of this part's bytes. With `--verify` it is computed
    /// locally in the same read pass as the whole-file hash; otherwise it is
    /// the value S3 returned for the part (calculated by the SDK on the bytes
    /// sent). `None` until known.
    #[serde(default)]
    pub sha256: Option<String>,
    pub status: PartStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartState {
    pub upload_id: Option<String>,
    pub part_size: u64,
    pub parts_total: u32,
    /// Checksum type requested at CreateMultipartUpload (always `COMPOSITE`;
    /// state from earlier beta builds may say `FULL_OBJECT`).
    #[serde(default)]
    pub checksum_type: Option<String>,
    pub parts: Vec<PartState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileState {
    pub relative_path: String,
    pub key: String,
    pub size: u64,
    /// Collection-time SHA-256 from collection.log (hex), when the file could
    /// be mapped to an `[OK]` line. Transcribed every run; compared only with
    /// `--verify`.
    pub sha256_expected: Option<String>,
    pub sha256_source: Option<HashSource>,
    pub mode: String,
    pub status: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_checksum_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_checksum_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
    /// How the upload was verified (`full_object`, `composite_parts`, ...).
    /// Set only by `--verify` runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multipart: Option<MultipartState>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadState {
    pub schema_version: u32,
    pub tool: String,
    pub tool_version: String,
    pub created_utc: String,
    pub updated_utc: String,
    pub destination: Destination,
    pub files: Vec<FileState>,
}

pub fn now_utc() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

impl UploadState {
    pub fn new(destination: Destination) -> Self {
        let now = now_utc();
        Self {
            schema_version: SCHEMA_VERSION,
            tool: "washi-upload".into(),
            tool_version: env!("CARGO_PKG_VERSION").into(),
            created_utc: now.clone(),
            updated_utc: now,
            destination,
            files: Vec::new(),
        }
    }

    pub fn find(&self, relative: &str) -> Option<usize> {
        self.files.iter().position(|f| f.relative_path == relative)
    }
}

/// Outcome of looking for an existing state file.
pub enum Loaded {
    None,
    Found(Box<UploadState>),
}

/// Load `<dir>/upload-state.json`. Any doubt (unreadable, invalid JSON, wrong
/// schema, or leftovers of an interrupted save without the main file) is an
/// error: we never guess.
pub fn load(dir: &Path) -> Result<Loaded> {
    let path = dir.join(STATE_FILE);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if dir.join(STATE_BAK_FILE).exists() {
                bail!(
                    "{STATE_FILE} is missing but {STATE_BAK_FILE} exists: a previous save was \
                     interrupted. The upload state is unknown."
                );
            }
            return Ok(Loaded::None);
        }
        Err(e) => return Err(e).with_context(|| format!("cannot read {STATE_FILE}")),
    };
    let state: UploadState = serde_json::from_slice(&bytes)
        .with_context(|| format!("{STATE_FILE} is not valid upload state JSON"))?;
    if state.schema_version != SCHEMA_VERSION {
        bail!(
            "{STATE_FILE} has schema_version {} (this build understands {SCHEMA_VERSION})",
            state.schema_version
        );
    }
    if state.tool != "washi-upload" {
        bail!("{STATE_FILE} was not written by washi-upload");
    }
    Ok(Loaded::Found(Box::new(state)))
}

/// Atomically replace `<dir>/upload-state.json`:
/// write `.tmp` → fsync → rename over the original. If the direct rename
/// fails (Windows can refuse to replace a file that another process — e.g. an
/// AV scanner — has open), move the original to `.bak`, rename `.tmp` into
/// place, then delete `.bak`. At every instant either the main file or the
/// `.bak` holds a complete state; `load` refuses to guess if only `.bak` is
/// present.
pub fn save(dir: &Path, state: &mut UploadState) -> Result<()> {
    let _saving = hold_saves();
    state.updated_utc = now_utc();
    let json = serde_json::to_vec_pretty(state)?;
    let tmp = dir.join(STATE_TMP_FILE);
    let dst = dir.join(STATE_FILE);
    let bak = dir.join(STATE_BAK_FILE);
    {
        let mut f = std::fs::File::create(&tmp)
            .with_context(|| format!("cannot create {}", tmp.display()))?;
        f.write_all(&json)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    let mut last_err = None;
    for attempt in 0..5 {
        match std::fs::rename(&tmp, &dst) {
            Ok(()) => {
                sync_dir(dir);
                return Ok(());
            }
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(std::time::Duration::from_millis(50 * (attempt + 1)));
            }
        }
    }
    // Fallback: two-step replace via .bak.
    if dst.exists() {
        let _ = std::fs::remove_file(&bak);
        std::fs::rename(&dst, &bak).with_context(|| {
            format!(
                "cannot replace {STATE_FILE} (rename failed: {})",
                last_err.map(|e| e.to_string()).unwrap_or_default()
            )
        })?;
    }
    std::fs::rename(&tmp, &dst).with_context(|| {
        format!("cannot move {STATE_TMP_FILE} into place; previous state kept as {STATE_BAK_FILE}")
    })?;
    let _ = std::fs::remove_file(&bak);
    sync_dir(dir);
    Ok(())
}

#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d =
            std::env::temp_dir().join(format!("washi-upload-state-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// While the interrupt handler holds the save lock, a save does not
    /// start; it completes once the lock is released.
    #[test]
    fn save_waits_while_saves_are_held() {
        let d = tmpdir("hold");
        let guard = hold_saves();
        let dir = d.clone();
        let t = std::thread::spawn(move || save(&dir, &mut sample()).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(!d.join(STATE_FILE).exists());
        assert!(!d.join(STATE_TMP_FILE).exists());
        drop(guard);
        t.join().unwrap();
        assert!(matches!(load(&d).unwrap(), Loaded::Found(_)));
    }

    fn sample() -> UploadState {
        let mut s = UploadState::new(Destination {
            bucket: "evidence".into(),
            prefix: "cases/2026-INC-0142".into(),
            region: "ap-northeast-1".into(),
            endpoint: None,
        });
        s.files.push(FileState {
            relative_path: "Registry/C/Windows/System32/config/SAM".into(),
            key: "cases/2026-INC-0142/H/Registry/C/Windows/System32/config/SAM".into(),
            size: 262144,
            sha256_expected: Some("ab".repeat(32)),
            sha256_source: Some(HashSource::CollectionLog),
            mode: "single".into(),
            status: Status::Verified,
            s3_checksum_sha256: Some("q6urq6s=".into()),
            s3_checksum_type: Some("FULL_OBJECT".into()),
            version_id: Some("v1".into()),
            verification: Some("full_object".into()),
            multipart: None,
            error: None,
        });
        s.files.push(FileState {
            relative_path: "memory.dmp".into(),
            key: "cases/2026-INC-0142/H/memory.dmp".into(),
            size: 40 * 1024 * 1024,
            sha256_expected: None,
            sha256_source: Some(HashSource::None),
            mode: "multipart".into(),
            status: Status::Uploading,
            s3_checksum_sha256: None,
            s3_checksum_type: None,
            version_id: None,
            verification: None,
            multipart: Some(MultipartState {
                upload_id: Some("uid".into()),
                part_size: 8 * 1024 * 1024,
                parts_total: 5,
                checksum_type: Some("COMPOSITE".into()),
                parts: (1..=5)
                    .map(|n| PartState {
                        number: n,
                        etag: (n == 1).then(|| "\"e1\"".into()),
                        sha256: (n == 1).then(|| format!("p{n}")),
                        status: if n == 1 {
                            PartStatus::Done
                        } else {
                            PartStatus::Pending
                        },
                    })
                    .collect(),
            }),
            error: None,
        });
        s
    }

    #[test]
    fn save_then_load_roundtrip() {
        let d = tmpdir("rt");
        let mut s = sample();
        save(&d, &mut s).unwrap();
        // Second save exercises the replace-existing path.
        save(&d, &mut s).unwrap();
        let Loaded::Found(back) = load(&d).unwrap() else {
            panic!("state not found")
        };
        assert_eq!(*back, s);
        assert!(!d.join(STATE_TMP_FILE).exists());
        assert!(!d.join(STATE_BAK_FILE).exists());
        let text = std::fs::read_to_string(d.join(STATE_FILE)).unwrap();
        assert!(text.contains("\"sha256_source\": \"collection_log\""));
        assert!(text.contains("\"sha256_source\": \"none\""));
        assert!(!text.contains("computed_at_upload"));
        assert!(text.contains("\"schema_version\": 1"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn earlier_beta_state_still_loads() {
        // State written before computed_at_upload was dropped: the old value
        // reads as `none` and a part hash given as a plain string still loads.
        let d = tmpdir("old");
        let mut s = sample();
        save(&d, &mut s).unwrap();
        let text = std::fs::read_to_string(d.join(STATE_FILE))
            .unwrap()
            .replace("\"none\"", "\"computed_at_upload\"");
        std::fs::write(d.join(STATE_FILE), text).unwrap();
        let Loaded::Found(back) = load(&d).unwrap() else {
            panic!("state not found")
        };
        assert_eq!(back.files[1].sha256_source, Some(HashSource::None));
        assert_eq!(
            back.files[1].multipart.as_ref().unwrap().parts[0]
                .sha256
                .as_deref(),
            Some("p1")
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn missing_state_is_none() {
        let d = tmpdir("none");
        assert!(matches!(load(&d).unwrap(), Loaded::None));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn broken_state_is_an_error() {
        let d = tmpdir("broken");
        std::fs::write(d.join(STATE_FILE), b"{ \"schema_version\": 1, ").unwrap();
        assert!(load(&d).is_err());
        std::fs::write(d.join(STATE_FILE), b"{\"schema_version\": 99}").unwrap();
        assert!(load(&d).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn bak_without_main_is_an_error() {
        let d = tmpdir("bak");
        std::fs::write(d.join(STATE_BAK_FILE), b"{}").unwrap();
        assert!(load(&d).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
