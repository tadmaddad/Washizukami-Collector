/// Artifact collection engine.
///
/// Defines the [`Collector`] trait, two concrete implementations
/// ([`StandardCollector`] and [`RawCollector`]), and the top-level
/// [`collect_artifact`] dispatcher that applies the File → NTFS fallback
/// strategy described in `CLAUDE.md`.
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf, Prefix};

use crate::config::{ArtifactDefinition, CollectionMethod};
use crate::netpath;
use crate::ntfs_reader::NtfsReader;
use crate::safename;
use crate::vss;

// ── Result types ─────────────────────────────────────────────────────────────

/// Outcome of a single artifact collection attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollectionStatus {
    /// File was copied successfully (check [`CollectionResult::fell_back`] for
    /// whether the NTFS fallback was used).
    Success,
    /// The source file was not present at collection time; not an error.
    Skipped(String),
    /// Collection failed even after any applicable fallback.
    Failed(String),
    /// The source is a network path and was not opened (see
    /// [`crate::netpath`]); recorded as unverified. Holds the reason.
    Unverified(String),
}

/// Metadata produced by a single artifact collection attempt.
#[derive(Debug, Clone)]
pub struct CollectionResult {
    /// Absolute path on the source system.
    pub source_path: PathBuf,
    /// Where the artifact was written.
    pub dest_path: PathBuf,
    /// Number of bytes written (0 when not Success).
    pub bytes_copied: u64,
    /// Lowercase hex SHA-256 digest of the extracted bytes.
    /// Empty when status is Skipped or Failed.
    pub sha256: String,
    /// Collection method that produced the data.
    pub method_used: CollectionMethod,
    /// True when a `File`-method artifact fell back to NTFS raw read
    /// due to an access/sharing error.
    pub fell_back: bool,
    pub status: CollectionStatus,
}

// ── Collector trait ───────────────────────────────────────────────────────────

/// Abstraction over how a single file is transferred from `source` to `dest`.
///
/// Implementations must:
/// - Create all parent directories of `dest` before writing.
/// - Never modify `source` (forensic read-only constraint).
/// - Return an `Err` that carries the original [`std::io::Error`] so that the
///   dispatcher can inspect the OS error code for the fallback decision.
pub trait Collector {
    fn collect(&mut self, source: &Path, dest: &Path) -> Result<CollectionResult>;
}

// ── StandardCollector ─────────────────────────────────────────────────────────

/// Copies files through the normal OS file-system API.
///
/// Will fail with a sharing violation (`ERROR_SHARING_VIOLATION`, OS error 32)
/// or permission denied error for actively locked files such as registry hives
/// and event logs.  The dispatcher treats these as trigger conditions for the
/// [`RawCollector`] fallback.
pub struct StandardCollector;

impl StandardCollector {
    fn collect_open_path(
        &mut self,
        source: &Path,
        open_path: &Path,
        dest: &Path,
    ) -> Result<CollectionResult> {
        ensure_parent(dest)?;

        let mut src = File::open(open_path)
            .with_context(|| format!("cannot open '{}'", open_path.display()))?;

        let out =
            File::create(dest).with_context(|| format!("cannot create '{}'", dest.display()))?;
        let mut writer = BufWriter::new(out);

        let (bytes, sha256) = hash_and_copy(&mut src, &mut writer)?;
        writer.flush().context("flush error")?;

        Ok(CollectionResult {
            source_path: source.to_owned(),
            dest_path: dest.to_owned(),
            bytes_copied: bytes,
            sha256,
            method_used: CollectionMethod::File,
            fell_back: false,
            status: CollectionStatus::Success,
        })
    }
}

impl Collector for StandardCollector {
    fn collect(&mut self, source: &Path, dest: &Path) -> Result<CollectionResult> {
        self.collect_open_path(source, source, dest)
    }
}

// ── RawCollector ──────────────────────────────────────────────────────────────

/// Extracts files via direct MFT traversal, bypassing OS file locks entirely.
///
/// [`NtfsReader`] instances are cached by volume string (e.g. `"\\.\C:"`) so
/// the MFT boot-sector parse only happens once per volume per run.
pub struct RawCollector {
    readers: HashMap<String, NtfsReader>,
}

impl RawCollector {
    pub fn new() -> Self {
        Self {
            readers: HashMap::new(),
        }
    }
}

impl Collector for RawCollector {
    fn collect(&mut self, source: &Path, dest: &Path) -> Result<CollectionResult> {
        let (volume, relative) = extract_volume(source)?;

        // Get or open the volume reader (cached).
        let reader = match self.readers.entry(volume.clone()) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                let r = NtfsReader::open(&volume)
                    .with_context(|| format!("cannot open NTFS volume '{volume}'"))?;
                e.insert(r)
            }
        };

        ensure_parent(dest)?;

        let (bytes, sha256) = reader
            .extract_file(&relative, None, dest)
            .with_context(|| format!("NTFS extract failed for '{}'", source.display()))?;

        Ok(CollectionResult {
            source_path: source.to_owned(),
            dest_path: dest.to_owned(),
            bytes_copied: bytes,
            sha256,
            method_used: CollectionMethod::NTFS,
            fell_back: false,
            status: CollectionStatus::Success,
        })
    }
}

impl RawCollector {
    /// Extract a named Alternate Data Stream via NTFS raw read.
    ///
    /// Used for `$SECURE:$SDS`, `$UsnJrnl:$J`, and any other ADS artifacts.
    /// There is no `File`-method fallback for ADS — they are only reachable
    /// through the raw NTFS path.
    pub fn collect_with_stream(
        &mut self,
        source: &Path,
        stream: &str,
        dest: &Path,
    ) -> Result<CollectionResult> {
        let (volume, relative) = extract_volume(source)?;

        let reader = match self.readers.entry(volume.clone()) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                let r = NtfsReader::open(&volume)
                    .with_context(|| format!("cannot open NTFS volume '{volume}'"))?;
                e.insert(r)
            }
        };

        ensure_parent(dest)?;

        let (bytes, sha256) = reader
            .extract_file(&relative, Some(stream), dest)
            .with_context(|| {
                format!(
                    "NTFS stream extract failed for '{}:{}'",
                    source.display(),
                    stream
                )
            })?;

        Ok(CollectionResult {
            source_path: source.to_owned(),
            dest_path: dest.to_owned(),
            bytes_copied: bytes,
            sha256,
            method_used: CollectionMethod::NTFS,
            fell_back: false,
            status: CollectionStatus::Success,
        })
    }
}

// ── Dispatcher ────────────────────────────────────────────────────────────────

/// Collect a single resolved file path according to its artifact definition.
///
/// Fallback behaviour:
/// - `CollectionMethod::NTFS` → [`RawCollector`] directly; no fallback.
/// - `CollectionMethod::File` → [`StandardCollector`] first.  On any
///   access/sharing error, automatically retries with [`RawCollector`] and
///   sets [`CollectionResult::fell_back`] to `true`.
///
/// A network source path is never opened, whatever the method: the result is
/// [`CollectionStatus::Unverified`] with no destination.
///
/// This function **never panics**.  All errors are surfaced through
/// [`CollectionResult::status`].
pub fn collect_artifact(
    def: &ArtifactDefinition,
    source_path: &Path,
    output_base: &Path,
    raw_collector: &mut RawCollector,
) -> CollectionResult {
    if let Some(reason) = netpath::check(&source_path.to_string_lossy()) {
        return CollectionResult {
            source_path: source_path.to_owned(),
            dest_path: PathBuf::new(),
            bytes_copied: 0,
            sha256: String::new(),
            method_used: def.method.clone(),
            fell_back: false,
            status: CollectionStatus::Unverified(reason.to_owned()),
        };
    }

    let Dest {
        path: mut dest,
        renamed,
    } = build_dest(
        output_base,
        &def.category,
        source_path,
        def.stream.as_deref(),
    );

    // Second line of defence: every element of the destination was converted
    // to a plain name, so it must lie below the output directory. If it does
    // not, nothing is written.
    if !safename::is_within(output_base, &dest) {
        return CollectionResult {
            source_path: source_path.to_owned(),
            dest_path: dest.clone(),
            bytes_copied: 0,
            sha256: String::new(),
            method_used: def.method.clone(),
            fell_back: false,
            status: CollectionStatus::Skipped(format!(
                "destination '{}' is outside the output directory, not written",
                dest.display()
            )),
        };
    }

    // A converted name may coincide with a file already collected in this
    // run: never overwrite it. The [OK] line records source -> destination.
    if renamed {
        dest = unused_dest(dest);
    }

    // Alternate Data Stream artifacts can only be read via NTFS raw access.
    if let Some(stream) = &def.stream {
        return raw_collector
            .collect_with_stream(source_path, stream, &dest)
            .unwrap_or_else(|e| into_failed_result(source_path, &dest, CollectionMethod::NTFS, e));
    }

    match def.method {
        CollectionMethod::NTFS => raw_collector
            .collect(source_path, &dest)
            .unwrap_or_else(|e| into_failed_result(source_path, &dest, CollectionMethod::NTFS, e)),

        CollectionMethod::File => {
            let mut std_col = StandardCollector;

            // VSS snapshot paths are collected via standard file API.
            if vss::is_snapshot_path(source_path) {
                return std_col.collect(source_path, &dest).unwrap_or_else(|e| {
                    into_failed_result(source_path, &dest, CollectionMethod::File, e)
                });
            }

            match std_col.collect(source_path, &dest) {
                Ok(r) => r,

                // Access denied or sharing violation: try NTFS raw read.
                Err(ref e) if is_access_error(e) => {
                    match raw_collector.collect(source_path, &dest) {
                        Ok(mut r) => {
                            r.fell_back = true;
                            r
                        }
                        Err(e2) => {
                            into_failed_result(source_path, &dest, CollectionMethod::NTFS, e2)
                        }
                    }
                }

                Err(e) => into_failed_result(source_path, &dest, CollectionMethod::File, e),
            }
        }
    }
}

// ── Path helpers ──────────────────────────────────────────────────────────────

/// A destination path, and whether any element had to be converted by
/// [`safename`] (category, drive, folder, file or stream name).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Dest {
    path: PathBuf,
    renamed: bool,
}

/// Path element used when a source element converts to nothing.
const FALLBACK_ELEMENT: &str = "_";

/// Push one source path element onto `out` as a safe name.
///
/// Ordinary names are pushed unchanged (as the original `OsStr`).
fn push_safe(out: &mut PathBuf, name: &OsStr, renamed: &mut bool) {
    let text = name.to_string_lossy();
    match safename::sanitize_component(&text) {
        Some(safe) if name.to_str() == Some(safe.as_str()) => out.push(name),
        Some(safe) => {
            *renamed = true;
            out.push(safe);
        }
        None => {
            *renamed = true;
            out.push(FALLBACK_ELEMENT);
        }
    }
}

/// Build the destination path: `{output_base}/{category}/{drive}/{path_without_drive}`.
///
/// `C:\Windows\System32\config\SAM` with category `Registry`
/// → `output/HOST/Registry/C/Windows/System32/config/SAM`
///
/// Every element below `output_base` goes through [`safename`]: the category
/// with [`safename::category_folder`], the drive letter and every path
/// element with [`safename::sanitize_component`]. Ordinary names are kept as
/// they are; `..`, `.`, roots and non-drive prefixes are dropped.
fn build_dest_path(output_base: &Path, category: &str, source_path: &Path) -> Dest {
    let safe_category = safename::category_folder(category);
    let mut renamed = safe_category != category;
    let mut out = output_base.join(safe_category);

    if let Some((snapshot_no, relative)) = vss_dest_parts(source_path) {
        out.push("VSS");
        out.push(format!("VSS{}", snapshot_no));
        for component in relative.components() {
            if let Component::Normal(name) = component {
                push_safe(&mut out, name, &mut renamed);
            }
        }
        return Dest { path: out, renamed };
    }

    for c in source_path.components() {
        match c {
            Component::Prefix(p) => match p.kind() {
                Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
                    let letter = (d as char).to_ascii_uppercase().to_string();
                    push_safe(&mut out, OsStr::new(&letter), &mut renamed);
                }
                _ => {}
            },
            Component::Normal(s) => push_safe(&mut out, s, &mut renamed),
            _ => {}
        }
    }

    Dest { path: out, renamed }
}

/// Build the destination path, appending the stream name suffix when the
/// artifact targets an Alternate Data Stream.
///
/// `C:\$Extend\$UsnJrnl` with stream `"$J"`
/// → `output/HOST/NTFS/$Extend/$UsnJrnl_J`
///
/// The stream name is converted with [`safename::sanitize_component`], so the
/// output is always an ordinary file, never a stream.
fn build_dest(
    output_base: &Path,
    category: &str,
    source_path: &Path,
    stream: Option<&str>,
) -> Dest {
    if let Some(s) = stream {
        let base = source_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        // Strip leading '$' from stream name to keep the suffix readable
        // while remaining a valid Windows filename component.
        let raw_suffix = s.trim_start_matches('$');
        let (suffix, suffix_renamed) = match safename::sanitize_component(raw_suffix) {
            Some(safe) => {
                let changed = safe != raw_suffix;
                (safe, changed)
            }
            None => ("stream".to_owned(), true),
        };
        let new_name = format!("{}_{}", base, suffix);
        let modified = source_path.with_file_name(new_name);
        let mut dest = build_dest_path(output_base, category, &modified);
        dest.renamed |= suffix_renamed;
        dest
    } else {
        build_dest_path(output_base, category, source_path)
    }
}

/// `dest` if nothing exists there yet, otherwise the first free
/// `<name>_2`, `<name>_3`, ... beside it.
fn unused_dest(dest: PathBuf) -> PathBuf {
    if fs::symlink_metadata(&dest).is_err() {
        return dest;
    }
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    for n in 2u32.. {
        let candidate = dest.with_file_name(format!("{name}_{n}"));
        if fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
    }
    dest
}

/// Split a Windows absolute path into `(volume_string, relative_path)`.
///
/// `"C:\Windows\System32\config\SAM"` → `("\\.\C:", "Windows\System32\config\SAM")`
fn extract_volume(path: &Path) -> Result<(String, PathBuf)> {
    if let Some((volume, relative)) = extract_snapshot_volume(path) {
        return Ok((volume, relative));
    }

    let mut comps = path.components();

    let drive_char = match comps.next() {
        Some(Component::Prefix(p)) => match p.kind() {
            Prefix::Disk(c) | Prefix::VerbatimDisk(c) => c as char,
            _ => bail!("unsupported path prefix in '{}'", path.display()),
        },
        _ => bail!(
            "path '{}' has no drive-letter prefix — cannot determine NTFS volume",
            path.display()
        ),
    };

    // Skip the root-directory separator if present.
    let mut rest = comps.peekable();
    if matches!(rest.peek(), Some(Component::RootDir)) {
        let _ = rest.next();
    }

    let relative: PathBuf = rest.collect();
    let volume = format!("\\\\.\\{}:", drive_char.to_ascii_uppercase());

    Ok((volume, relative))
}

fn extract_snapshot_volume(path: &Path) -> Option<(String, PathBuf)> {
    let path_text = path.to_string_lossy().replace('/', "\\");
    let upper = path_text.to_ascii_uppercase();
    let marker = r"\\?\GLOBALROOT\DEVICE\HARDDISKVOLUMESHADOWCOPY";

    if !upper.starts_with(marker) {
        return None;
    }

    let mut volume_end = marker.len();
    for ch in upper[marker.len()..].chars() {
        if ch.is_ascii_digit() {
            volume_end += ch.len_utf8();
        } else {
            break;
        }
    }

    if volume_end == marker.len() {
        return None;
    }

    let volume = path_text[..volume_end].to_owned();
    let rel_text = path_text[volume_end..].trim_start_matches('\\');
    let relative = PathBuf::from(rel_text);
    Some((volume, relative))
}

/// Snapshot number and path inside the snapshot, for a VSS source path.
fn vss_dest_parts(path: &Path) -> Option<(String, PathBuf)> {
    let (volume, relative) = extract_snapshot_volume(path)?;

    let marker = "HARDDISKVOLUMESHADOWCOPY";
    let upper = volume.to_ascii_uppercase();
    let marker_pos = upper.find(marker)? + marker.len();
    let snapshot_no: String = volume[marker_pos..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();

    if snapshot_no.is_empty() {
        return None;
    }

    Some((snapshot_no, relative))
}

// ── IO / hashing helpers ──────────────────────────────────────────────────────

/// Create the parent directory tree of `dest` (no-op if it already exists).
fn ensure_parent(dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create directory '{}'", parent.display()))?;
    }
    Ok(())
}

/// Stream `reader` → `writer`, computing SHA-256 in a single pass.
/// Returns `(bytes_written, lowercase_hex_digest)`.
fn hash_and_copy<R: Read, W: Write>(reader: &mut R, writer: &mut W) -> Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 65_536];
    let mut total: u64 = 0;

    loop {
        let n = reader.read(&mut buf).context("read error")?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n]).context("write error")?;
        total += n as u64;
    }

    let hex = hex_string(&hasher.finalize());
    Ok((total, hex))
}

/// SHA-256 of everything `reader` yields, read in fixed-size blocks (memory
/// use does not depend on the size). Returns `(bytes_read, lowercase_hex)`.
pub fn hash_reader<R: Read>(reader: &mut R) -> Result<(u64, String)> {
    hash_and_copy(reader, &mut std::io::sink())
}

/// Format a byte slice as a lowercase hexadecimal string.
fn hex_string(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            s.push_str(&format!("{:02x}", b));
            s
        })
}

// ── Error classification ──────────────────────────────────────────────────────

/// True when `e` contains a Windows access-denied or sharing-violation error.
///
/// These are the conditions under which we attempt the NTFS raw-read fallback.
fn is_access_error(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            matches!(io.kind(), std::io::ErrorKind::PermissionDenied)
                || io.raw_os_error() == Some(32) // ERROR_SHARING_VIOLATION
        } else {
            false
        }
    })
}

/// True when `e` represents a "file not found" condition.
fn is_not_found_error(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .map(|io| io.kind() == std::io::ErrorKind::NotFound)
            .unwrap_or(false)
    })
}

/// Convert an `anyhow::Error` into a failed/skipped `CollectionResult`.
fn into_failed_result(
    source: &Path,
    dest: &Path,
    method: CollectionMethod,
    e: anyhow::Error,
) -> CollectionResult {
    let status = if is_not_found_error(&e) {
        CollectionStatus::Skipped(format!("file not found: {}", source.display()))
    } else {
        CollectionStatus::Failed(format!("{:#}", e))
    };

    CollectionResult {
        source_path: source.to_owned(),
        dest_path: dest.to_owned(),
        bytes_copied: 0,
        sha256: String::new(),
        method_used: method,
        fell_back: false,
        status,
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_dest_includes_drive_letter() {
        let base = Path::new("output/HOST");
        let src = Path::new(r"C:\Windows\System32\config\SAM");
        let dest = build_dest_path(base, "Registry", src).path;
        assert_eq!(
            dest,
            PathBuf::from("output/HOST/Registry/C/Windows/System32/config/SAM")
        );
    }

    #[test]
    fn extract_volume_parses_c_drive() {
        let (vol, rel) = extract_volume(Path::new(r"C:\Windows\System32\config\SAM")).unwrap();
        assert_eq!(vol, "\\\\.\\C:");
        assert_eq!(rel, PathBuf::from(r"Windows\System32\config\SAM"));
    }

    #[test]
    fn extract_volume_requires_drive_letter() {
        assert!(extract_volume(Path::new(r"relative\path")).is_err());
    }

    #[test]
    fn extract_volume_parses_vss_snapshot_path() {
        let (vol, rel) = extract_volume(Path::new(
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Windows\System32\config\SAM",
        ))
        .unwrap();
        assert_eq!(vol, r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3");
        assert_eq!(rel, PathBuf::from(r"Windows\System32\config\SAM"));
    }

    #[test]
    fn extract_volume_parses_vss_snapshot_root_meta_file() {
        let (vol, rel) = extract_volume(Path::new(
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2\$MFT",
        ))
        .unwrap();
        assert_eq!(vol, r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2");
        assert_eq!(rel, PathBuf::from(r"$MFT"));
    }

    #[test]
    fn build_dest_uses_vss_prefix_for_snapshot_path() {
        let base = Path::new("output/HOST");
        let src = Path::new(
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Windows\System32\config\SAM",
        );
        let dest = build_dest_path(base, "Registry", src).path;
        assert_eq!(
            dest,
            PathBuf::from("output/HOST/Registry/VSS/VSS3/Windows/System32/config/SAM")
        );
    }

    #[test]
    fn build_dest_stream_keeps_vss_prefix_and_suffix() {
        let base = Path::new("output/HOST");
        let src = Path::new(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12\$Extend\$UsnJrnl");
        let dest = build_dest(base, "NTFS", src, Some("$J")).path;
        assert_eq!(
            dest,
            PathBuf::from("output/HOST/NTFS/VSS/VSS12/$Extend/$UsnJrnl_J")
        );
    }

    #[test]
    fn build_dest_ordinary_names_are_not_renamed() {
        let base = Path::new("output/HOST");
        for (cat, src, want) in [
            (
                "Registry",
                r"C:\Windows\System32\config\SAM",
                "output/HOST/Registry/C/Windows/System32/config/SAM",
            ),
            (
                "EventLogs",
                r"C:\Windows\System32\winevt\Logs\Security.evtx",
                "output/HOST/EventLogs/C/Windows/System32/winevt/Logs/Security.evtx",
            ),
            ("NTFS", r"D:\$MFT", "output/HOST/NTFS/D/$MFT"),
            (
                "Custom/Browser",
                r"C:\Users\alice\AppData\Local\x.db",
                "output/HOST/Custom/Browser/C/Users/alice/AppData/Local/x.db",
            ),
        ] {
            let d = build_dest_path(base, cat, Path::new(src));
            assert_eq!(d.path, PathBuf::from(want), "{src}");
            assert!(!d.renamed, "{src}");
        }
        let d = build_dest(base, "NTFS", Path::new(r"C:\$Extend\$UsnJrnl"), Some("$J"));
        assert_eq!(
            d.path,
            PathBuf::from("output/HOST/NTFS/C/$Extend/$UsnJrnl_J")
        );
        assert!(!d.renamed);
    }

    #[test]
    fn build_dest_converts_colon_reserved_and_trailing_dot() {
        let base = Path::new("output/HOST");
        for (src, want) in [
            (r"C:\data\file:ads", "output/HOST/Custom/C/data/file_ads"),
            (r"C:\data\CON", "output/HOST/Custom/C/data/_CON"),
            (r"C:\data\con.txt", "output/HOST/Custom/C/data/_con.txt"),
            (r"C:\data\name.", "output/HOST/Custom/C/data/name"),
            (r"C:\data\name ", "output/HOST/Custom/C/data/name"),
            (r"C:\NUL\x", "output/HOST/Custom/C/_NUL/x"),
        ] {
            let d = build_dest_path(base, "Custom", Path::new(src));
            assert_eq!(d.path, PathBuf::from(want), "{src}");
            assert!(d.renamed, "{src}");
            assert!(safename::is_within(base, &d.path), "{src}");
        }
    }

    #[test]
    fn build_dest_category_cannot_leave_output() {
        let base = Path::new("output/HOST");
        let src = Path::new(r"C:\data\a.txt");
        for (cat, want) in [
            (r"..\..\out", "output/HOST/out/C/data/a.txt"),
            (r"D:\x", "output/HOST/x/C/data/a.txt"),
            (r"C:\evil", "output/HOST/evil/C/data/a.txt"),
            ("/abs/dir", "output/HOST/abs/dir/C/data/a.txt"),
            (r"Custom\CON", "output/HOST/Custom/_CON/C/data/a.txt"),
            (r"..\..", "output/HOST/Custom/C/data/a.txt"),
        ] {
            let d = build_dest_path(base, cat, src);
            assert_eq!(d.path, PathBuf::from(want), "{cat}");
            assert!(d.renamed, "{cat}");
            assert!(safename::is_within(base, &d.path), "{cat}");
        }
    }

    #[test]
    fn build_dest_stream_name_never_makes_a_stream() {
        let base = Path::new("output/HOST");
        let d = build_dest(
            base,
            "NTFS",
            Path::new(r"C:\$Extend\$UsnJrnl"),
            Some(r"$J:x\..\..\y"),
        );
        assert_eq!(
            d.path,
            PathBuf::from("output/HOST/NTFS/C/$Extend/$UsnJrnl_J_x_.._.._y")
        );
        assert!(d.renamed);
        assert!(safename::is_within(base, &d.path));
    }

    #[test]
    fn unused_dest_never_returns_an_existing_file() {
        let dir = std::env::temp_dir().join(format!("washi_unused_dest_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let first = dir.join("a_b");
        assert_eq!(unused_dest(first.clone()), first);
        fs::write(&first, b"1").unwrap();
        assert_eq!(unused_dest(first.clone()), dir.join("a_b_2"));
        fs::write(dir.join("a_b_2"), b"2").unwrap();
        assert_eq!(unused_dest(first.clone()), dir.join("a_b_3"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hash_and_copy_round_trip() {
        let data = b"hello forensics";
        let mut src = std::io::Cursor::new(data);
        let mut dst = Vec::new();
        let (bytes, hex) = hash_and_copy(&mut src, &mut dst).unwrap();

        assert_eq!(bytes, data.len() as u64);
        assert_eq!(dst, data);
        assert_eq!(hex.len(), 64); // SHA-256 = 32 bytes = 64 hex chars
    }

    #[test]
    fn hex_string_correctness() {
        assert_eq!(hex_string(&[0x0a, 0xff, 0x00]), "0aff00");
    }

    #[test]
    fn network_source_is_unverified_and_not_opened() {
        let def = ArtifactDefinition {
            name: "Net".into(),
            category: "Custom".into(),
            target_path: String::new(),
            method: CollectionMethod::NTFS,
            stream: None,
        };
        let mut raw = RawCollector::new();
        for src in [r"\\server\share\a.log", r"\\?\UNC\server\share\a.log"] {
            let r = collect_artifact(&def, Path::new(src), Path::new("out"), &mut raw);
            assert_eq!(
                r.status,
                CollectionStatus::Unverified(netpath::REASON_UNC.to_owned()),
                "{src}"
            );
            assert_eq!(r.dest_path, PathBuf::new());
            assert!(raw.readers.is_empty());
        }
    }
}
