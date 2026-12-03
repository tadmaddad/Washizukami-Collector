//! Pure planning logic: which files are uploaded, under which key, in how many
//! parts. Nothing in this module touches the network.

use anyhow::{Result, bail};
use std::path::Path;

pub const MIB: u64 = 1024 * 1024;

/// Files at or above this size are sent with a multipart upload.
pub const MULTIPART_THRESHOLD: u64 = 32 * MIB;

/// Part-size candidates, smallest first.
pub const PART_SIZE_CANDIDATES_MIB: [u64; 8] = [8, 16, 32, 64, 128, 256, 512, 1024];

/// Our own ceiling on the number of parts (AWS allows 10,000).
pub const MAX_PARTS_TARGET: u64 = 9_500;

/// Files written by washi-upload itself inside the source folder.
pub const STATE_FILE: &str = "upload-state.json";
pub const STATE_TMP_FILE: &str = "upload-state.json.tmp";
pub const STATE_BAK_FILE: &str = "upload-state.json.bak";
pub const UPLOAD_LOG_FILE: &str = "upload.log";
pub const REPORT_FILE: &str = "upload-report.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Single,
    Multipart,
}

impl Mode {
    pub fn for_size(size: u64) -> Self {
        if size < MULTIPART_THRESHOLD {
            Mode::Single
        } else {
            Mode::Multipart
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Single => "single",
            Mode::Multipart => "multipart",
        }
    }
}

/// Pick the part size for a multipart upload: the smallest candidate for
/// which `ceil(size / part) <= 9,500`; 1 GiB if none qualifies.
pub fn part_size_for(file_size: u64) -> u64 {
    for mib in PART_SIZE_CANDIDATES_MIB {
        let part = mib * MIB;
        if file_size.div_ceil(part) <= MAX_PARTS_TARGET {
            return part;
        }
    }
    PART_SIZE_CANDIDATES_MIB[PART_SIZE_CANDIDATES_MIB.len() - 1] * MIB
}

/// Number of parts for a file of `file_size` bytes cut into `part_size` pieces.
/// A zero-byte file still needs one part (never multipart in practice).
pub fn parts_count(file_size: u64, part_size: u64) -> u64 {
    file_size.div_ceil(part_size).max(1)
}

/// Normalise `--prefix`: trim leading/trailing `/`, reject `..` segments,
/// backslashes and empty segments.
pub fn normalize_prefix(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.contains('\\') {
        bail!("--prefix must use '/' as separator: {raw:?}");
    }
    for seg in trimmed.split('/') {
        if seg == ".." {
            bail!("--prefix must not contain '..': {raw:?}");
        }
        if seg.is_empty() {
            bail!("--prefix must not contain empty segments ('//'): {raw:?}");
        }
        if seg == "." {
            bail!("--prefix must not contain '.' segments: {raw:?}");
        }
    }
    Ok(trimmed.to_owned())
}

/// Build the S3 key `[<prefix>/]<folder>/<relative>` with `\` → `/`.
pub fn object_key(prefix: &str, folder_name: &str, relative: &str) -> String {
    let rel = relative.replace('\\', "/");
    let rel = rel.trim_start_matches('/');
    if prefix.is_empty() {
        format!("{folder_name}/{rel}")
    } else {
        format!("{prefix}/{folder_name}/{rel}")
    }
}

/// Is this relative path one of washi-upload's own files, handled separately?
pub fn is_own_file(relative: &str) -> bool {
    matches!(
        relative,
        STATE_FILE | STATE_TMP_FILE | STATE_BAK_FILE | UPLOAD_LOG_FILE | REPORT_FILE
    )
}

/// One file found in the source folder.
#[derive(Debug, Clone)]
pub struct LocalFile {
    /// Relative path with `/` separators.
    pub relative: String,
    pub size: u64,
}

/// Problems found while walking the folder; not fatal, recorded per entry.
#[derive(Debug, Clone)]
pub struct ScanIssue {
    pub relative: String,
    pub reason: String,
}

/// Walk `root` and return every regular file (sorted by relative path) plus
/// entries that could not be included. Symlinks / reparse points are not
/// followed. washi-upload's own files are excluded.
pub fn scan_folder(root: &Path) -> Result<(Vec<LocalFile>, Vec<ScanIssue>)> {
    let mut files = Vec::new();
    let mut issues = Vec::new();
    walk(root, root, &mut files, &mut issues)?;
    files.sort_by(|a, b| a.relative.cmp(&b.relative));
    issues.sort_by(|a, b| a.relative.cmp(&b.relative));
    Ok((files, issues))
}

fn walk(
    root: &Path,
    dir: &Path,
    files: &mut Vec<LocalFile>,
    issues: &mut Vec<ScanIssue>,
) -> Result<()> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if dir == root => bail!("cannot read '{}': {e}", dir.display()),
        Err(e) => {
            issues.push(ScanIssue {
                relative: rel_string(root, dir).unwrap_or_else(|| dir.display().to_string()),
                reason: format!("cannot list directory: {e}"),
            });
            return Ok(());
        }
    };
    for entry in rd {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                issues.push(ScanIssue {
                    relative: rel_string(root, dir).unwrap_or_default(),
                    reason: format!("cannot read directory entry: {e}"),
                });
                continue;
            }
        };
        let path = entry.path();
        let Some(relative) = rel_string(root, &path) else {
            issues.push(ScanIssue {
                relative: path.to_string_lossy().into_owned(),
                reason: "file name is not valid Unicode; cannot form an S3 key".into(),
            });
            continue;
        };
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                issues.push(ScanIssue {
                    relative,
                    reason: format!("cannot read metadata: {e}"),
                });
                continue;
            }
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            issues.push(ScanIssue {
                relative,
                reason: "symbolic link / reparse point not followed".into(),
            });
        } else if ft.is_dir() {
            walk(root, &path, files, issues)?;
        } else if ft.is_file() {
            if !is_own_file(&relative) {
                files.push(LocalFile {
                    relative,
                    size: meta.len(),
                });
            }
        } else {
            issues.push(ScanIssue {
                relative,
                reason: "not a regular file".into(),
            });
        }
    }
    Ok(())
}

/// Relative path of `path` under `root`, `/`-separated. `None` if a component
/// is not valid Unicode.
fn rel_string(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let mut parts = Vec::new();
    for c in rel.components() {
        parts.push(c.as_os_str().to_str()?.to_owned());
    }
    Some(parts.join("/"))
}

/// Human-readable byte count.
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * MIB;
    /// The AWS hard limit on parts per multipart upload.
    const AWS_MAX_PARTS: u64 = 10_000;

    #[test]
    fn mode_threshold_is_32_mib() {
        assert_eq!(Mode::for_size(0), Mode::Single);
        assert_eq!(Mode::for_size(32 * MIB - 1), Mode::Single);
        assert_eq!(Mode::for_size(32 * MIB), Mode::Multipart);
    }

    #[test]
    fn part_size_examples() {
        assert_eq!(part_size_for(32 * MIB), 8 * MIB);
        assert_eq!(part_size_for(50 * GIB), 8 * MIB);
        assert_eq!(part_size_for(100 * GIB), 16 * MIB);
    }

    #[test]
    fn part_size_candidate_boundaries() {
        // For each candidate, 9,500 parts exactly fits; one more byte moves up.
        let cands = PART_SIZE_CANDIDATES_MIB;
        for w in cands.windows(2) {
            let (this, next) = (w[0] * MIB, w[1] * MIB);
            assert_eq!(part_size_for(this * MAX_PARTS_TARGET), this);
            assert_eq!(part_size_for(this * MAX_PARTS_TARGET + 1), next);
        }
        let top = 1024 * MIB;
        assert_eq!(part_size_for(top * MAX_PARTS_TARGET), top);
    }

    #[test]
    fn part_size_huge_stays_under_limits() {
        for size in [
            1024 * GIB,
            5 * 1024 * GIB,
            9 * 1024 * GIB,
            1024 * MIB * MAX_PARTS_TARGET,
        ] {
            let p = part_size_for(size);
            let n = parts_count(size, p);
            assert!(n <= MAX_PARTS_TARGET, "{size}: {n} parts");
            assert!(n < AWS_MAX_PARTS);
        }
        // Beyond the largest candidate the function still returns 1 GiB.
        let beyond = 1024 * MIB * MAX_PARTS_TARGET + 1;
        assert_eq!(part_size_for(beyond), 1024 * MIB);
        // ...and AWS's 10,000-part ceiling is still respected up to ~9.7 TiB.
        assert!(parts_count(1024 * MIB * AWS_MAX_PARTS, part_size_for(beyond)) <= AWS_MAX_PARTS);
    }

    #[test]
    fn parts_count_rounds_up() {
        assert_eq!(parts_count(32 * MIB, 8 * MIB), 4);
        assert_eq!(parts_count(32 * MIB + 1, 8 * MIB), 5);
    }

    #[test]
    fn prefix_normalisation() {
        assert_eq!(normalize_prefix("").unwrap(), "");
        assert_eq!(normalize_prefix("/").unwrap(), "");
        assert_eq!(
            normalize_prefix("/cases/2026-INC-0142/").unwrap(),
            "cases/2026-INC-0142"
        );
        assert_eq!(normalize_prefix("cases").unwrap(), "cases");
        assert!(normalize_prefix("cases/../x").is_err());
        assert!(normalize_prefix("..").is_err());
        assert!(normalize_prefix("/../").is_err());
        assert!(normalize_prefix("a//b").is_err());
        assert!(normalize_prefix("a\\b").is_err());
        // ".." only as a whole segment is rejected; dots inside names are fine.
        assert_eq!(normalize_prefix("v1..2").unwrap(), "v1..2");
    }

    #[test]
    fn key_with_prefix_and_backslashes() {
        assert_eq!(
            object_key(
                "cases/2026-INC-0142",
                "HOSTNAME_ALL_20261203103000",
                r"Registry\C\Windows\System32\config\SAM"
            ),
            "cases/2026-INC-0142/HOSTNAME_ALL_20261203103000/Registry/C/Windows/System32/config/SAM"
        );
    }

    #[test]
    fn key_without_prefix() {
        assert_eq!(
            object_key(
                "",
                "HOSTNAME_ALL_20261203103000",
                "Registry/C/Windows/System32/config/SAM"
            ),
            "HOSTNAME_ALL_20261203103000/Registry/C/Windows/System32/config/SAM"
        );
    }

    #[test]
    fn own_files_are_recognised() {
        assert!(is_own_file("upload-state.json"));
        assert!(is_own_file("upload-state.json.tmp"));
        assert!(is_own_file("upload.log"));
        assert!(is_own_file("upload-report.json"));
        assert!(!is_own_file("collection.log"));
        assert!(!is_own_file("sub/upload-state.json"));
    }

    #[test]
    fn scan_sorts_and_excludes_own_files() {
        let dir = std::env::temp_dir().join(format!("washi-upload-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("b/c")).unwrap();
        std::fs::create_dir_all(dir.join("empty")).unwrap();
        std::fs::write(dir.join("b/c/z.bin"), b"zz").unwrap();
        std::fs::write(dir.join("a.txt"), b"a").unwrap();
        std::fs::write(dir.join("collection.log"), b"log").unwrap();
        std::fs::write(dir.join(STATE_FILE), b"{}").unwrap();
        std::fs::write(dir.join(UPLOAD_LOG_FILE), b"").unwrap();
        let (files, issues) = scan_folder(&dir).unwrap();
        let names: Vec<_> = files.iter().map(|f| f.relative.as_str()).collect();
        assert_eq!(names, ["a.txt", "b/c/z.bin", "collection.log"]);
        assert!(issues.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
