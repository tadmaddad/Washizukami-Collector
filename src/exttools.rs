//! External tool integration.
//!
//! Locates and invokes third-party binaries (e.g. winpmem) placed in the
//! `tools/` subdirectory alongside the executable.  All invocations are
//! logged to the audit log via [`AuditLogger`].

use anyhow::{Context, Result};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::collector::hash_reader;
use crate::logger::{AuditLogger, tool_name};

/// Search priority for winpmem binary names (case-insensitive stem match).
/// Earlier entries win when multiple candidates are found.
const WINPMEM_PRIORITY: &[&str] = &["winpmem_x64", "winpmem_x32", "winpmem"];

/// Find a winpmem binary in `<exe_dir>/tools/`.
///
/// Accepts any filename whose stem starts with `winpmem` (case-insensitive).
/// When multiple candidates exist, the one whose stem appears earliest in
/// [`WINPMEM_PRIORITY`] is preferred; otherwise the first found is used.
fn find_winpmem(exe_dir: &Path) -> Option<PathBuf> {
    let tools_dir = exe_dir.join("tools");

    let mut candidates: Vec<PathBuf> = std::fs::read_dir(&tools_dir)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("exe"))
                .unwrap_or(false)
                && p.file_stem()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_ascii_lowercase().starts_with("winpmem"))
                    .unwrap_or(false)
        })
        .collect();

    if candidates.is_empty() {
        return None;
    }

    // Sort by priority list; unknown names go last.
    candidates.sort_by_key(|p| {
        let stem = p
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        WINPMEM_PRIORITY
            .iter()
            .position(|&prio| stem == prio)
            .unwrap_or(WINPMEM_PRIORITY.len())
    });

    candidates.into_iter().next()
}

/// Run the winpmem binary found in `<exe_dir>/tools/` to produce a memory
/// dump under `output_base`, and record its SHA-256 unless `hash` is false.
///
/// If no `winpmem*.exe` is found, a warning is logged and the function
/// returns `Ok(())` so the rest of the collection run is unaffected. The only
/// error is a winpmem that cannot be launched.
///
/// The dump is written to `<output_base>/memory.dmp`. Whatever happens, the
/// log says whether its hash was recorded and, if not, why.
pub fn run_winpmem(
    exe_dir: &Path,
    output_base: &Path,
    hash: bool,
    audit: &mut AuditLogger,
) -> Result<()> {
    let winpmem = match find_winpmem(exe_dir) {
        Some(p) => p,
        None => {
            let msg = format!(
                "--mem specified but no winpmem*.exe found in '{}' — skipping memory dump",
                exe_dir.join("tools").display()
            );
            eprintln!("[WARN] {msg}");
            audit.log_warn(&msg);
            log_not_hashed(audit, "no memory dump was taken");
            return Ok(());
        }
    };

    let dump_path = output_base.join("memory.dmp");
    let before = FileStamp::of(&dump_path);
    audit.log_tool_start(&winpmem, &dump_path);
    println!(
        "[*] Memory dump : {} -> {}",
        winpmem.display(),
        dump_path.display()
    );

    let status = match std::process::Command::new(&winpmem)
        .arg(&dump_path)
        .status()
    {
        Ok(status) => status,
        Err(e) => {
            let msg = format!("failed to launch '{}'", winpmem.display());
            audit.log_warn(&format!("{msg}: {e}"));
            log_not_hashed(audit, "no memory dump was taken");
            return Err(e).context(msg);
        }
    };

    let code = status.code().unwrap_or(-1);
    if status.success() {
        println!("[OK][winpmem] memory dump complete (exit {code})");
        audit.log_tool_ok(&winpmem, code);
    } else {
        eprintln!("[FAIL] winpmem exited with code {code}");
        audit.log_tool_fail(&winpmem, code);
    }

    record_dump_hash(&winpmem, code, &dump_path, before, hash, audit);
    Ok(())
}

/// Size and modification time, to tell a dump written by this run from one
/// that was already in the output directory.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
}

impl FileStamp {
    fn of(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        Some(Self {
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }
}

fn log_not_hashed(audit: &mut AuditLogger, reason: &str) {
    audit.log_warn(&format!("memory.dmp SHA256 not recorded: {reason}"));
}

/// Record the SHA-256 of the dump, or why there is none. Never fails: the
/// artifact collection continues whatever happened to the dump.
///
/// `before` is the state of `dump` before winpmem ran.
fn record_dump_hash(
    winpmem: &Path,
    exit_code: i32,
    dump: &Path,
    before: Option<FileStamp>,
    hash: bool,
    audit: &mut AuditLogger,
) {
    let Some(after) = FileStamp::of(dump) else {
        eprintln!("[WARN] memory.dmp was not created");
        log_not_hashed(audit, "the file does not exist");
        return;
    };
    if before.as_ref() == Some(&after) {
        eprintln!("[WARN] memory.dmp is from an earlier run");
        log_not_hashed(
            audit,
            "the file is from an earlier run, not written by this one",
        );
        return;
    }
    if !hash {
        audit.log_info(&format!(
            "memory.dmp SHA256 not recorded: skipped by --no-mem-hash ({} bytes)",
            after.len
        ));
        return;
    }

    println!("[*] Hashing memory dump (SHA-256)...");
    let result = File::open(dump)
        .context("cannot open")
        .and_then(|mut file| hash_reader(&mut file));
    match result {
        Ok((bytes, sha256)) if exit_code == 0 => {
            println!("[OK] memory.dmp SHA256: {sha256}");
            audit.log_memory_ok(winpmem, dump, bytes, &sha256);
        }
        // The file is there but winpmem reported a problem: keep the hash of
        // what was written without calling the dump complete.
        Ok((bytes, sha256)) => audit.log_warn(&format!(
            "memory.dmp may be incomplete: {} ended with exit code {exit_code} ({bytes} bytes, SHA256: {sha256})",
            tool_name(winpmem),
        )),
        Err(e) => {
            eprintln!("[WARN] memory.dmp could not be hashed: {e:#}");
            log_not_hashed(audit, &format!("{e:#}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // `printf 'washi generated dump' | sha256sum`
    const DATA: &[u8] = b"washi generated dump";
    const DATA_SHA256: &str = "ae3c4632ccf2863c86254b97a2942278240dd18d8bb72035ff41edcbd598a662";

    /// Run `record_dump_hash` on a generated file and return the log.
    fn record(name: &str, data: Option<&[u8]>, exit_code: i32, stale: bool, hash: bool) -> String {
        let dir = std::env::temp_dir().join(format!("washi_mem_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut audit = AuditLogger::new(&dir).unwrap();
        let dump = dir.join("memory.dmp");
        if let Some(data) = data {
            std::fs::write(&dump, data).unwrap();
        }
        let before = if stale { FileStamp::of(&dump) } else { None };
        let tool = Path::new("winpmem_x64.exe");
        record_dump_hash(tool, exit_code, &dump, before, hash, &mut audit);
        let log = std::fs::read_to_string(dir.join("collection.log")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(log.lines().count(), 1, "{log}");
        log
    }

    #[test]
    fn dump_hash_is_recorded_as_a_collected_file() {
        let log = record("ok", Some(DATA), 0, false, true);
        assert!(log.contains("[OK   ] [winpmem_x64 ] physical memory -> "));
        let tail = format!("memory.dmp (20 bytes, SHA256: {DATA_SHA256})");
        assert!(log.trim_end().ends_with(&tail), "{log}");
    }

    #[test]
    fn skipped_hash_is_recorded_with_the_reason() {
        let log = record("skip", Some(DATA), 0, false, false);
        assert!(log.contains("not recorded: skipped by --no-mem-hash (20 bytes)"));
        assert!(!log.contains(DATA_SHA256), "{log}");
    }

    #[test]
    fn missing_dump_is_recorded() {
        for hash in [true, false] {
            let log = record("missing", None, 1, false, hash);
            assert!(
                log.contains("not recorded: the file does not exist"),
                "{log}"
            );
        }
    }

    #[test]
    fn dump_of_a_failed_winpmem_is_hashed_but_not_ok() {
        let log = record("failed", Some(DATA), 1, false, true);
        assert!(log.contains("[WARN ]") && !log.contains("[OK   ]"), "{log}");
        assert!(log.contains("may be incomplete: winpmem_x64 ended with exit code 1"));
        assert!(log.contains(DATA_SHA256), "{log}");
    }

    #[test]
    fn dump_of_an_earlier_run_is_not_hashed() {
        let log = record("stale", Some(DATA), 1, true, true);
        assert!(log.contains("not recorded: the file is from an earlier run"));
    }

    #[test]
    fn missing_winpmem_is_recorded_and_not_an_error() {
        let dir = std::env::temp_dir().join(format!("washi_mem_none_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut audit = AuditLogger::new(&dir).unwrap();
        run_winpmem(&dir, &dir, true, &mut audit).unwrap();
        let log = std::fs::read_to_string(dir.join("collection.log")).unwrap();
        assert!(
            log.contains("not recorded: no memory dump was taken"),
            "{log}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
