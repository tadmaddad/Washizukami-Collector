//! Thin wrappers over aws-sdk-s3: error classification, retries and the few
//! calls washi-upload makes. Credentials never pass through this module's
//! messages.

use aws_sdk_s3::Client;
use aws_sdk_s3::config::http::HttpResponse;
use aws_sdk_s3::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{
    BucketVersioningStatus, ChecksumAlgorithm, ChecksumMode, ChecksumType,
    CompletedMultipartUpload, CompletedPart, ObjectAttributes, ObjectLockEnabled,
};
use bytes::Bytes;
use std::fmt;
use std::time::Duration;

use crate::resume::{RemoteObject, RemotePart};

/// Retries after the first attempt (so at most 6 attempts).
pub const MAX_RETRIES: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrClass {
    /// Credentials invalid / expired / signature wrong. Stop the whole run.
    Auth,
    /// Credentials fine but not allowed. Stop the whole run.
    AccessDenied,
    /// Network, timeout, throttling, 5xx. Retry with backoff.
    Transient,
    /// S3 rejected our checksum (data changed in transit). Resend.
    BadChecksum,
    NotFound,
    NoSuchUpload,
    /// Request rejected as invalid (e.g. unsupported checksum type).
    InvalidRequest,
    Other,
}

#[derive(Debug, Clone)]
pub struct S3Error {
    pub class: ErrClass,
    pub op: &'static str,
    /// S3 error code, when the service returned one.
    pub code: Option<String>,
    pub detail: String,
}

impl fmt::Display for S3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.op, self.detail)
    }
}

impl std::error::Error for S3Error {}

impl S3Error {
    pub fn is_fatal(&self) -> bool {
        matches!(self.class, ErrClass::Auth | ErrClass::AccessDenied)
    }
}

const AUTH_CODES: &[&str] = &[
    "ExpiredToken",
    "ExpiredTokenException",
    "InvalidAccessKeyId",
    "InvalidToken",
    "SignatureDoesNotMatch",
    "TokenRefreshRequired",
    "InvalidClientTokenId",
    "UnrecognizedClientException",
    "AuthorizationHeaderMalformed",
    "InvalidSecurity",
];

const TRANSIENT_CODES: &[&str] = &[
    "RequestTimeout",
    "RequestTimeTooSkewed",
    "SlowDown",
    "InternalError",
    "ServiceUnavailable",
    "Throttling",
    "ThrottlingException",
    "RequestLimitExceeded",
];

const CHECKSUM_CODES: &[&str] = &["BadDigest", "InvalidDigest", "XAmzContentChecksumMismatch"];

/// Classify by code / HTTP status. Pure so it can be tested.
pub fn classify(code: Option<&str>, status: Option<u16>) -> ErrClass {
    if let Some(c) = code {
        if AUTH_CODES.contains(&c) {
            return ErrClass::Auth;
        }
        if c == "AccessDenied" || c == "AllAccessDisabled" || c == "AccountProblem" {
            return ErrClass::AccessDenied;
        }
        if CHECKSUM_CODES.contains(&c) {
            return ErrClass::BadChecksum;
        }
        if TRANSIENT_CODES.contains(&c) {
            return ErrClass::Transient;
        }
        if c == "NoSuchUpload" {
            return ErrClass::NoSuchUpload;
        }
        if c == "NoSuchKey" || c == "NotFound" || c == "NoSuchBucket" {
            return ErrClass::NotFound;
        }
        if c == "InvalidRequest" || c == "InvalidArgument" || c == "NotImplemented" {
            return ErrClass::InvalidRequest;
        }
    }
    match status {
        Some(401) => ErrClass::Auth,
        Some(403) => ErrClass::AccessDenied,
        Some(404) => ErrClass::NotFound,
        Some(408 | 429) => ErrClass::Transient,
        Some(s) if s >= 500 => ErrClass::Transient,
        Some(400 | 501) => ErrClass::InvalidRequest,
        _ => ErrClass::Other,
    }
}

fn convert<E>(op: &'static str, err: SdkError<E, HttpResponse>) -> S3Error
where
    E: ProvideErrorMetadata + std::error::Error + 'static,
{
    match &err {
        SdkError::ServiceError(se) => {
            let e = se.err();
            let code = e.code();
            let status = Some(se.raw().status().as_u16());
            let class = classify(code, status);
            let detail = format!(
                "{}{} (HTTP {})",
                code.unwrap_or("error"),
                e.message().map(|m| format!(": {m}")).unwrap_or_default(),
                status.map(|s| s.to_string()).unwrap_or_else(|| "?".into())
            );
            S3Error {
                class,
                op,
                code: code.map(str::to_owned),
                detail,
            }
        }
        SdkError::TimeoutError(_) => S3Error {
            class: ErrClass::Transient,
            op,
            code: None,
            detail: "timed out".into(),
        },
        SdkError::DispatchFailure(df) => {
            // A credentials-provider failure surfaces here too; it is not
            // transient.
            let class = if df.is_user() {
                ErrClass::Auth
            } else {
                ErrClass::Transient
            };
            S3Error {
                class,
                op,
                code: None,
                detail: format!("connection failed: {}", source_chain(&err)),
            }
        }
        SdkError::ResponseError(_) => S3Error {
            class: ErrClass::Transient,
            op,
            code: None,
            detail: format!("bad response: {}", source_chain(&err)),
        },
        _ => S3Error {
            class: ErrClass::Other,
            op,
            code: None,
            detail: source_chain(&err),
        },
    }
}

fn source_chain(err: &dyn std::error::Error) -> String {
    let mut out = err.to_string();
    let mut cur = err.source();
    while let Some(e) = cur {
        out.push_str(": ");
        out.push_str(&e.to_string());
        cur = e.source();
    }
    out
}

/// Exponential backoff: 1, 2, 4, 8, 16 s (+ up to 250 ms jitter).
pub fn backoff(attempt: u32) -> Duration {
    let base = 1000u64 << attempt.min(4);
    let jitter = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0)
        % 250) as u64;
    Duration::from_millis(base + jitter)
}

/// Run `f` with retries for transient/checksum errors.
pub async fn with_retry<T, F, Fut>(mut f: F) -> Result<T, S3Error>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, S3Error>>,
{
    let mut attempt = 0;
    loop {
        match f().await {
            Ok(v) => return Ok(v),
            Err(e)
                if matches!(e.class, ErrClass::Transient | ErrClass::BadChecksum)
                    && attempt < MAX_RETRIES =>
            {
                tokio::time::sleep(backoff(attempt)).await;
                attempt += 1;
            }
            Err(e) => {
                let mut e = e;
                if attempt > 0 {
                    e.detail = format!("{} (after {} retries)", e.detail, attempt);
                }
                return Err(e);
            }
        }
    }
}

// ── Bucket pre-checks ─────────────────────────────────────────────────────────

pub enum Probe<T> {
    Ok(T),
    /// The call failed (permissions, unsupported...). Not fatal by itself.
    Unknown(S3Error),
}

pub async fn bucket_versioning(c: &Client, bucket: &str) -> Result<Probe<String>, S3Error> {
    let r = with_retry(|| async {
        c.get_bucket_versioning()
            .bucket(bucket)
            .send()
            .await
            .map_err(|e| convert("GetBucketVersioning", e))
    })
    .await;
    match r {
        Ok(out) => Ok(Probe::Ok(match out.status() {
            Some(BucketVersioningStatus::Enabled) => "Enabled".into(),
            Some(BucketVersioningStatus::Suspended) => "Suspended".into(),
            Some(other) => other.as_str().to_owned(),
            None => "NotEnabled".into(),
        })),
        Err(e) if e.class == ErrClass::Auth => Err(e),
        Err(e) => Ok(Probe::Unknown(e)),
    }
}

/// `Ok(Probe::Ok(true))` when Object Lock is enabled on the bucket.
pub async fn bucket_object_lock(c: &Client, bucket: &str) -> Result<Probe<bool>, S3Error> {
    let r = with_retry(|| async {
        c.get_object_lock_configuration()
            .bucket(bucket)
            .send()
            .await
            .map_err(|e| convert("GetObjectLockConfiguration", e))
    })
    .await;
    match r {
        Ok(out) => Ok(Probe::Ok(
            out.object_lock_configuration()
                .and_then(|c| c.object_lock_enabled())
                == Some(&ObjectLockEnabled::Enabled),
        )),
        Err(e) if e.class == ErrClass::Auth => Err(e),
        Err(e) if e.code.as_deref() == Some("ObjectLockConfigurationNotFoundError") => {
            Ok(Probe::Ok(false))
        }
        Err(e) => Ok(Probe::Unknown(e)),
    }
}

// ── Objects ───────────────────────────────────────────────────────────────────

fn attempt_timeout(bytes: u64) -> Duration {
    // Generous: 60 s + 128 KiB/s for the payload.
    Duration::from_secs(60 + bytes / (128 * 1024))
}

fn timeout_override(bytes: u64) -> aws_sdk_s3::config::Builder {
    aws_sdk_s3::config::Builder::default().timeout_config(
        aws_sdk_s3::config::timeout::TimeoutConfig::builder()
            .connect_timeout(Duration::from_secs(10))
            .operation_attempt_timeout(attempt_timeout(bytes))
            .build(),
    )
}

pub struct PutResult {
    pub checksum_sha256: Option<String>,
    pub checksum_type: Option<String>,
    pub version_id: Option<String>,
}

/// Single PutObject with a SHA-256 checksum. With `Some(sum)` (a value
/// computed locally from `data`) that value is sent; with `None` the SDK
/// calculates the SHA-256 of the bytes it sends. Either way S3 checks the
/// checksum on receipt and stores it with the object.
pub async fn put_object(
    c: &Client,
    bucket: &str,
    key: &str,
    data: Bytes,
    sha256_b64: Option<&str>,
) -> Result<PutResult, S3Error> {
    let len = data.len() as u64;
    with_retry(|| {
        let data = data.clone();
        async move {
            let out = c
                .put_object()
                .bucket(bucket)
                .key(key)
                .content_length(len as i64)
                .checksum_algorithm(ChecksumAlgorithm::Sha256)
                .set_checksum_sha256(sha256_b64.map(str::to_owned))
                .body(ByteStream::from(data))
                .customize()
                .config_override(timeout_override(len))
                .send()
                .await
                .map_err(|e| convert("PutObject", e))?;
            Ok(PutResult {
                checksum_sha256: out.checksum_sha256().map(str::to_owned),
                checksum_type: out.checksum_type().map(|t| t.as_str().to_owned()),
                version_id: out.version_id().map(str::to_owned),
            })
        }
    })
    .await
}

/// GetObjectAttributes (Checksum + ObjectSize); falls back to HeadObject with
/// checksum mode when the server does not implement GetObjectAttributes.
/// `Ok(None)` when the object does not exist.
pub async fn object_facts(
    c: &Client,
    bucket: &str,
    key: &str,
) -> Result<Option<RemoteObject>, S3Error> {
    let attrs = with_retry(|| async {
        c.get_object_attributes()
            .bucket(bucket)
            .key(key)
            .object_attributes(ObjectAttributes::Checksum)
            .object_attributes(ObjectAttributes::ObjectSize)
            .send()
            .await
            .map_err(|e| convert("GetObjectAttributes", e))
    })
    .await;
    match attrs {
        Ok(out) => {
            let sum = out.checksum();
            let facts = RemoteObject {
                size: out.object_size().map(|s| s as u64),
                checksum_sha256: sum.and_then(|s| s.checksum_sha256()).map(str::to_owned),
                checksum_type: sum
                    .and_then(|s| s.checksum_type())
                    .map(|t| t.as_str().to_owned()),
                version_id: out.version_id().map(str::to_owned),
            };
            if facts.checksum_sha256.is_some() {
                return Ok(Some(facts));
            }
            // Fall through to HeadObject: some S3-compatible servers only
            // return checksums there.
        }
        Err(e) if e.class == ErrClass::NotFound => return Ok(None),
        Err(e) if e.is_fatal() => return Err(e),
        Err(_) => {}
    }
    head_object(c, bucket, key).await
}

pub async fn head_object(
    c: &Client,
    bucket: &str,
    key: &str,
) -> Result<Option<RemoteObject>, S3Error> {
    let r = with_retry(|| async {
        c.head_object()
            .bucket(bucket)
            .key(key)
            .checksum_mode(ChecksumMode::Enabled)
            .send()
            .await
            .map_err(|e| convert("HeadObject", e))
    })
    .await;
    match r {
        Ok(out) => Ok(Some(RemoteObject {
            size: out.content_length().map(|s| s as u64),
            checksum_sha256: out.checksum_sha256().map(str::to_owned),
            checksum_type: out.checksum_type().map(|t| t.as_str().to_owned()),
            version_id: out.version_id().map(str::to_owned),
        })),
        Err(e) if e.class == ErrClass::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

// ── Multipart ─────────────────────────────────────────────────────────────────

/// CreateMultipartUpload with SHA-256, ChecksumType=COMPOSITE. (S3 does not
/// support FULL_OBJECT for SHA-256.)
pub async fn create_multipart(c: &Client, bucket: &str, key: &str) -> Result<String, S3Error> {
    let out = with_retry(|| async {
        c.create_multipart_upload()
            .bucket(bucket)
            .key(key)
            .checksum_algorithm(ChecksumAlgorithm::Sha256)
            .checksum_type(ChecksumType::Composite)
            .send()
            .await
            .map_err(|e| convert("CreateMultipartUpload", e))
    })
    .await?;
    out.upload_id().map(str::to_owned).ok_or(S3Error {
        class: ErrClass::Other,
        op: "CreateMultipartUpload",
        code: None,
        detail: "response had no UploadId".into(),
    })
}

pub struct PartResult {
    pub etag: String,
    /// The part's SHA-256 as S3 echoed it.
    pub checksum_sha256: Option<String>,
}

/// UploadPart with a SHA-256 checksum: `Some(sum)` sends a locally computed
/// value (and the echo must match it); `None` lets the SDK calculate it on
/// the bytes sent.
pub async fn upload_part(
    c: &Client,
    bucket: &str,
    key: &str,
    upload_id: &str,
    number: u32,
    data: Bytes,
    sha256_b64: Option<&str>,
) -> Result<PartResult, S3Error> {
    let len = data.len() as u64;
    with_retry(|| {
        let data = data.clone();
        async move {
            let out = c
                .upload_part()
                .bucket(bucket)
                .key(key)
                .upload_id(upload_id)
                .part_number(number as i32)
                .content_length(len as i64)
                .checksum_algorithm(ChecksumAlgorithm::Sha256)
                .set_checksum_sha256(sha256_b64.map(str::to_owned))
                .body(ByteStream::from(data))
                .customize()
                .config_override(timeout_override(len))
                .send()
                .await
                .map_err(|e| convert("UploadPart", e))?;
            let etag = out.e_tag().map(str::to_owned).ok_or(S3Error {
                class: ErrClass::Transient,
                op: "UploadPart",
                code: None,
                detail: "response had no ETag".into(),
            })?;
            if let (Some(sum), Some(ours)) = (out.checksum_sha256(), sha256_b64)
                && sum != ours
            {
                return Err(S3Error {
                    class: ErrClass::BadChecksum,
                    op: "UploadPart",
                    code: None,
                    detail: format!("part {number}: S3 echoed a different SHA-256"),
                });
            }
            Ok(PartResult {
                etag,
                checksum_sha256: out.checksum_sha256().map(str::to_owned),
            })
        }
    })
    .await
}

/// ListParts with pagination (max 1,000 per page).
pub async fn list_parts(
    c: &Client,
    bucket: &str,
    key: &str,
    upload_id: &str,
) -> Result<Vec<RemotePart>, S3Error> {
    let mut out = Vec::new();
    let mut marker: Option<String> = None;
    loop {
        let m = marker.clone();
        let page = with_retry(|| {
            let m = m.clone();
            async move {
                c.list_parts()
                    .bucket(bucket)
                    .key(key)
                    .upload_id(upload_id)
                    .max_parts(1000)
                    .set_part_number_marker(m)
                    .send()
                    .await
                    .map_err(|e| convert("ListParts", e))
            }
        })
        .await?;
        for p in page.parts() {
            if let Some(n) = p.part_number() {
                out.push(RemotePart {
                    number: n as u32,
                    etag: p.e_tag().map(str::to_owned),
                    checksum_sha256: p.checksum_sha256().map(str::to_owned),
                    size: p.size().map(|s| s as u64),
                });
            }
        }
        let next = page.next_part_number_marker().map(str::to_owned);
        if page.is_truncated() == Some(true) && next.is_some() && next != marker {
            marker = next;
        } else {
            break;
        }
    }
    Ok(out)
}

/// Is `upload_id` still listed as an in-progress upload for `key`?
pub async fn upload_id_exists(
    c: &Client,
    bucket: &str,
    key: &str,
    upload_id: &str,
) -> Result<bool, S3Error> {
    let mut key_marker: Option<String> = None;
    let mut id_marker: Option<String> = None;
    loop {
        let (km, im) = (key_marker.clone(), id_marker.clone());
        let page = with_retry(|| {
            let (km, im) = (km.clone(), im.clone());
            async move {
                c.list_multipart_uploads()
                    .bucket(bucket)
                    .prefix(key)
                    .set_key_marker(km)
                    .set_upload_id_marker(im)
                    .send()
                    .await
                    .map_err(|e| convert("ListMultipartUploads", e))
            }
        })
        .await?;
        if page
            .uploads()
            .iter()
            .any(|u| u.key() == Some(key) && u.upload_id() == Some(upload_id))
        {
            return Ok(true);
        }
        if page.is_truncated() == Some(true) {
            let nk = page.next_key_marker().map(str::to_owned);
            let ni = page.next_upload_id_marker().map(str::to_owned);
            if nk.is_none() || (nk == key_marker && ni == id_marker) {
                return Ok(false);
            }
            key_marker = nk;
            id_marker = ni;
        } else {
            return Ok(false);
        }
    }
}

pub struct CompleteResult {
    pub checksum_sha256: Option<String>,
    pub checksum_type: Option<String>,
    pub version_id: Option<String>,
}

pub struct DonePart {
    pub number: u32,
    pub etag: String,
    pub sha256: Option<String>,
}

/// CompleteMultipartUpload (COMPOSITE: each part's SHA-256 is listed).
pub async fn complete_multipart(
    c: &Client,
    bucket: &str,
    key: &str,
    upload_id: &str,
    parts: &[DonePart],
) -> Result<CompleteResult, S3Error> {
    let completed: Vec<CompletedPart> = parts
        .iter()
        .map(|p| {
            CompletedPart::builder()
                .part_number(p.number as i32)
                .e_tag(&p.etag)
                .set_checksum_sha256(p.sha256.clone())
                .build()
        })
        .collect();
    let body = CompletedMultipartUpload::builder()
        .set_parts(Some(completed))
        .build();
    let out = with_retry(|| {
        let body = body.clone();
        async move {
            c.complete_multipart_upload()
                .bucket(bucket)
                .key(key)
                .upload_id(upload_id)
                .multipart_upload(body)
                .send()
                .await
                .map_err(|e| convert("CompleteMultipartUpload", e))
        }
    })
    .await?;
    Ok(CompleteResult {
        checksum_sha256: out.checksum_sha256().map(str::to_owned),
        checksum_type: out.checksum_type().map(|t| t.as_str().to_owned()),
        version_id: out.version_id().map(str::to_owned),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        assert_eq!(classify(Some("ExpiredToken"), Some(400)), ErrClass::Auth);
        assert_eq!(
            classify(Some("InvalidAccessKeyId"), Some(403)),
            ErrClass::Auth
        );
        assert_eq!(
            classify(Some("SignatureDoesNotMatch"), Some(403)),
            ErrClass::Auth
        );
        assert_eq!(
            classify(Some("AccessDenied"), Some(403)),
            ErrClass::AccessDenied
        );
        assert_eq!(classify(None, Some(403)), ErrClass::AccessDenied);
        assert_eq!(classify(Some("SlowDown"), Some(503)), ErrClass::Transient);
        assert_eq!(classify(None, Some(500)), ErrClass::Transient);
        assert_eq!(
            classify(Some("BadDigest"), Some(400)),
            ErrClass::BadChecksum
        );
        assert_eq!(
            classify(Some("NoSuchUpload"), Some(404)),
            ErrClass::NoSuchUpload
        );
        assert_eq!(classify(None, Some(404)), ErrClass::NotFound);
        assert_eq!(
            classify(Some("InvalidRequest"), Some(400)),
            ErrClass::InvalidRequest
        );
    }

    #[test]
    fn backoff_grows() {
        assert!(backoff(0) >= Duration::from_secs(1));
        assert!(backoff(4) >= Duration::from_secs(16));
        assert!(backoff(9) < Duration::from_secs(17));
    }
}
