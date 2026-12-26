//! Read-only parser for the collector's `collection.log`.
//!
//! Only `[OK   ]` lines carry a SHA-256 (see the collector's `src/logger.rs`):
//!
//! ```text
//! [2026-03-21T10:30:00+09:00] [OK   ] [NTFS        ] C:\Windows\System32\config\SAM -> <dest> (262144 bytes, SHA256: <hex>)
//! ```
//!
//! The destination path is whatever the collector printed: normally an
//! absolute path on the machine that ran the collection, e.g.
//! `E:\washi\HOST_ALL_20261203103000\Registry\C\...\SAM`. By the time
//! washi-upload runs, the disk is usually mounted on another machine and the
//! drive letter / parent directories differ, so the destination is mapped as
//! follows (no fuzzy matching):
//!
//! 1. If it starts with the source folder's own path, the rest is the
//!    relative path.
//! 2. Otherwise, the source folder's name (e.g. `HOST_ALL_20261203103000`) must
//!    appear **exactly once** as a path component; the components after it are
//!    the relative path.
//! 3. Anything else (folder name absent, or present more than once) is ignored
//!    and the file is treated as having no reference hash.
//!
//! The file is never written to.

use std::collections::BTreeMap;
use std::path::Path;

/// A reference hash recovered from one `[OK]` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// Relative path under the source folder, `/`-separated.
    pub relative: String,
    pub bytes: u64,
    /// Lower-case hex.
    pub sha256: String,
}

/// One `[OK]` line, before mapping to a relative path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OkLine {
    pub dest: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Default)]
pub struct ParsedLog {
    /// Relative path → reference entry. If a path appears more than once the
    /// last line wins (the collector overwrote the file).
    pub entries: BTreeMap<String, LogEntry>,
    pub ok_lines: usize,
    pub unmapped_lines: usize,
}

/// Parse one log line. Returns `Some` only for well-formed `[OK]` lines.
pub fn parse_ok_line(line: &str) -> Option<OkLine> {
    let line = line.trim_end_matches(['\r', '\n']);
    // [timestamp]
    let rest = line.strip_prefix('[')?;
    let (_, rest) = rest.split_once("] ")?;
    // [STATUS]
    let rest = rest.strip_prefix('[')?;
    let (status, rest) = rest.split_once("] ")?;
    if status.trim() != "OK" {
        return None;
    }
    // [method]
    let rest = rest.strip_prefix('[')?;
    let (_, rest) = rest.split_once("] ")?;
    // <source> -> <dest> (<n> bytes, SHA256: <hex>)
    let body = rest.strip_suffix(')')?;
    let open = body.rfind(" (")?;
    let (paths, tail) = (&body[..open], &body[open + 2..]);
    let (bytes_s, hash_s) = tail.split_once(" bytes, SHA256: ")?;
    let bytes: u64 = bytes_s.trim().parse().ok()?;
    let sha = hash_s.trim().to_ascii_lowercase();
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let (_, dest) = paths.split_once(" -> ")?;
    let dest = dest.trim();
    if dest.is_empty() {
        return None;
    }
    Some(OkLine {
        dest: dest.to_owned(),
        bytes,
        sha256: sha,
    })
}

fn split_components(p: &str) -> Vec<&str> {
    p.split(['\\', '/']).filter(|s| !s.is_empty()).collect()
}

/// Map a logged destination path to a relative path under the source folder.
///
/// `source_abs` is the source folder as given/resolved on this machine;
/// `folder_name` is its final component.
pub fn map_dest(dest: &str, source_abs: &str, folder_name: &str) -> Option<String> {
    let dest_c = split_components(dest);
    let src_c = split_components(source_abs);

    let rel: Vec<&str> =
        if !src_c.is_empty() && dest_c.len() > src_c.len() && eq_components(&dest_c, &src_c) {
            dest_c[src_c.len()..].to_vec()
        } else {
            let hits: Vec<usize> = dest_c
                .iter()
                .enumerate()
                .filter(|(_, c)| c.eq_ignore_ascii_case(folder_name))
                .map(|(i, _)| i)
                .collect();
            if hits.len() != 1 {
                return None;
            }
            dest_c[hits[0] + 1..].to_vec()
        };
    if rel.is_empty() || rel.iter().any(|c| *c == ".." || *c == ".") {
        return None;
    }
    Some(rel.join("/"))
}

/// Case-insensitive prefix compare (Windows paths are case-insensitive).
fn eq_components(dest: &[&str], src: &[&str]) -> bool {
    src.iter()
        .zip(dest.iter())
        .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// Parse a whole log text.
pub fn parse_log(text: &str, source_abs: &str, folder_name: &str) -> ParsedLog {
    let mut out = ParsedLog::default();
    for line in text.lines() {
        let Some(ok) = parse_ok_line(line) else {
            continue;
        };
        out.ok_lines += 1;
        match map_dest(&ok.dest, source_abs, folder_name) {
            Some(relative) => {
                out.entries.insert(
                    relative.clone(),
                    LogEntry {
                        relative,
                        bytes: ok.bytes,
                        sha256: ok.sha256,
                    },
                );
            }
            None => out.unmapped_lines += 1,
        }
    }
    out
}

/// Read `<source>/collection.log` if present. `Ok(None)` when absent.
pub fn load(source: &Path, folder_name: &str) -> std::io::Result<Option<ParsedLog>> {
    let path = source.join("collection.log");
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let text = String::from_utf8_lossy(&bytes);
    let src = source.to_string_lossy();
    let src = src.strip_prefix(r"\\?\").unwrap_or(&src);
    Ok(Some(parse_log(&text, src, folder_name)))
}

/// Find the reference entry for `relative`, case-insensitively as a fallback
/// (NTFS is case-insensitive; the log may differ in case from the listing).
pub fn lookup<'a>(log: &'a ParsedLog, relative: &str) -> Option<&'a LogEntry> {
    log.entries.get(relative).or_else(|| {
        let mut hits = log
            .entries
            .values()
            .filter(|e| e.relative.eq_ignore_ascii_case(relative));
        let first = hits.next()?;
        if hits.next().is_some() {
            None
        } else {
            Some(first)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const FOLDER: &str = "HOSTNAME_ALL_20261203103000";

    fn ok_line(dest: &str) -> String {
        format!(
            "[2026-03-21T10:30:00+09:00] [OK   ] [NTFS        ] C:\\Windows\\System32\\config\\SAM -> {dest} (262144 bytes, SHA256: {H})"
        )
    }

    #[test]
    fn parses_ok_line() {
        let l =
            ok_line(r"E:\washi\HOSTNAME_ALL_20261203103000\Registry\C\Windows\System32\config\SAM");
        let p = parse_ok_line(&l).unwrap();
        assert_eq!(
            p.dest,
            r"E:\washi\HOSTNAME_ALL_20261203103000\Registry\C\Windows\System32\config\SAM"
        );
        assert_eq!(p.bytes, 262144);
        assert_eq!(p.sha256, H);
    }

    #[test]
    fn parses_fallback_method_and_crlf() {
        let l = format!(
            "[2026-03-21T10:30:00+0900] [OK   ] [NTFS-fallback] C:\\a -> D:\\out\\{FOLDER}\\x\\a (1 bytes, SHA256: {})\r\n",
            H.to_uppercase()
        );
        let p = parse_ok_line(&l).unwrap();
        assert_eq!(p.sha256, H);
        assert_eq!(p.bytes, 1);
    }

    #[test]
    fn skip_tool_fail_lines_are_not_references() {
        let lines = [
            r"[2026-03-21T10:30:01+09:00] [SKIP ] [-           ] C:\path\missing — file not found",
            r"[2026-03-21T10:30:02+09:00] [FAIL ] [File        ] C:\path\locked — access denied",
            r"[2026-03-21T10:30:03+09:00] [TOOL ] [winpmem     ] Starting: E:\tools\winpmem.exe -> E:\out\memory.dmp",
            r"[2026-03-21T10:30:04+09:00] [TOOL ] [winpmem     ] Success (exit 0): E:\tools\winpmem.exe",
            r"[2026-03-21T10:30:05+09:00] [INFO ] [-           ] Complete — OK: 1  Skipped: 0  Failed: 0",
        ];
        for l in lines {
            assert!(parse_ok_line(l).is_none(), "{l}");
        }
    }

    /// `washi --mem` logs the hash of memory.dmp as an `[OK]` line, which makes
    /// it a reference like any collected file.
    #[test]
    fn memory_dump_ok_line_is_a_reference() {
        let l = format!(
            r"[2026-03-21T10:30:04+0900] [OK   ] [winpmem_x64 ] physical memory -> E:\washi\{FOLDER}\memory.dmp (5000 bytes, SHA256: {H})"
        );
        let p = parse_log(&l, r"F:\HOSTNAME_ALL_20261203103000", FOLDER);
        let e = lookup(&p, "memory.dmp").unwrap();
        assert_eq!((e.bytes, e.sha256.as_str()), (5000, H));

        // A dump winpmem did not finish is only a warning, not a reference.
        let l = format!(
            "[2026-03-21T10:30:04+0900] [WARN ] [-           ] memory.dmp may be incomplete: winpmem_x64 ended with exit code 1 (5000 bytes, SHA256: {H})"
        );
        assert!(parse_ok_line(&l).is_none());
    }

    #[test]
    fn malformed_ok_lines_are_ignored() {
        let bad_hash = "[t] [OK   ] [NTFS        ] C:\\a -> E:\\o\\a (1 bytes, SHA256: xyz)";
        assert!(parse_ok_line(bad_hash).is_none());
        let no_arrow = format!("[t] [OK   ] [NTFS        ] C:\\a (1 bytes, SHA256: {H})");
        assert!(parse_ok_line(&no_arrow).is_none());
    }

    #[test]
    fn maps_same_absolute_path() {
        let src = r"E:\washi\HOSTNAME_ALL_20261203103000";
        let dest = r"E:\washi\HOSTNAME_ALL_20261203103000\Registry\C\Windows\System32\config\SAM";
        assert_eq!(
            map_dest(dest, src, FOLDER).as_deref(),
            Some("Registry/C/Windows/System32/config/SAM")
        );
    }

    #[test]
    fn maps_moved_disk_by_unique_folder_name() {
        // Collected on E:, uploaded from F: on another machine.
        let src = r"F:\HOSTNAME_ALL_20261203103000";
        let dest = r"E:\washi\HOSTNAME_ALL_20261203103000\EventLogs\C\Windows\System32\winevt\Logs\Security.evtx";
        assert_eq!(
            map_dest(dest, src, FOLDER).as_deref(),
            Some("EventLogs/C/Windows/System32/winevt/Logs/Security.evtx")
        );
        // Linux mount point of the same disk.
        let src = "/media/usb/HOSTNAME_ALL_20261203103000";
        assert!(map_dest(dest, src, FOLDER).is_some());
    }

    #[test]
    fn unmappable_lines_are_ignored() {
        let src = r"F:\HOSTNAME_ALL_20261203103000";
        // Folder name absent (renamed folder, other collection).
        assert!(map_dest(r"E:\out\OTHERHOST_C_20260101000000\Registry\x", src, FOLDER).is_none());
        // Folder name appears twice: ambiguous.
        assert!(
            map_dest(
                r"E:\HOSTNAME_ALL_20261203103000\HOSTNAME_ALL_20261203103000\x",
                r"F:\elsewhere\HOSTNAME_ALL_20261203103000",
                FOLDER
            )
            .is_none()
        );
        // Points at the folder itself.
        assert!(map_dest(r"E:\HOSTNAME_ALL_20261203103000", src, FOLDER).is_none());
    }

    #[test]
    fn parse_log_collects_and_counts() {
        let text = [
            ok_line(r"E:\w\HOSTNAME_ALL_20261203103000\Registry\C\Windows\System32\config\SAM"),
            ok_line(r"E:\w\OTHER\Registry\x"),
            r"[2026-03-21T10:30:01+09:00] [SKIP ] [-           ] C:\x — file not found".into(),
        ]
        .join("\n");
        let p = parse_log(&text, r"F:\HOSTNAME_ALL_20261203103000", FOLDER);
        assert_eq!(p.ok_lines, 2);
        assert_eq!(p.unmapped_lines, 1);
        assert_eq!(p.entries.len(), 1);
        let e = lookup(&p, "registry/c/windows/system32/config/sam").unwrap();
        assert_eq!(e.sha256, H);
        assert_eq!(e.bytes, 262144);
    }
}
