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
    pub sha256_expected: Option<String>,
    pub sha256_source: Option<HashSource>,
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

impl FileEntry {
    pub fn from_state(f: &FileState) -> Self {
        let verified = f.status == Status::Verified;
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
            note: verification_note(f.verification.as_deref()),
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
    pub verified: usize,
    pub failed: usize,
    pub incomplete: usize,
    pub bytes_total: u64,
    pub bytes_verified: u64,
    pub sha256_from_collection_log: usize,
    pub sha256_computed_at_upload: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tool: String,
    pub tool_version: String,
    pub started: Times,
    pub finished: Times,
    pub host: String,
    /// 0 = all verified, 1 = run could not proceed, 2 = some files incomplete.
    pub exit_code: i32,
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
            }
            "failed" => t.failed += 1,
            _ => t.incomplete += 1,
        }
        match e.sha256_source {
            Some(HashSource::CollectionLog) => t.sha256_from_collection_log += 1,
            Some(HashSource::ComputedAtUpload) => t.sha256_computed_at_upload += 1,
            None => {}
        }
    }
    t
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
