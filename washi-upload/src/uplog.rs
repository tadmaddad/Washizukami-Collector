//! `upload.log`: human-readable, append-only. One line per event:
//!
//! ```text
//! [2026-12-03T21:41:07+09:00] [S3  ] verified  Registry/C/Windows/System32/config/SAM -> s3://bucket/key
//! ```
//!
//! Nothing secret is ever passed to this logger.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

/// Written when the run is stopped with Ctrl+C (SIGINT on Unix, CTRL_C_EVENT
/// on Windows). Every later run appends its own START, so the marker shows
/// where an earlier run ended without an END line.
pub const INTERRUPTED_MSG: &str = "INTERRUPTED  Ctrl+C received; stopped with exit=130. Progress so far, if any, \
     is in upload-state.json: run the same command again to resume.";

pub struct UploadLog {
    file: Mutex<Option<File>>,
}

impl UploadLog {
    /// Open `<dir>/upload.log` for appending. If it can't be opened, logging is
    /// disabled (with a console warning) rather than stopping the upload.
    pub fn open(dir: &Path) -> Self {
        let path = dir.join(crate::plan::UPLOAD_LOG_FILE);
        let file = match OpenOptions::new().create(true).append(true).open(&path) {
            Ok(f) => Some(f),
            Err(e) => {
                eprintln!("warning: cannot open {}: {e}", path.display());
                None
            }
        };
        Self {
            file: Mutex::new(file),
        }
    }

    pub fn line(&self, msg: &str) {
        if let Ok(mut g) = self.file.lock()
            && let Some(f) = g.as_mut()
        {
            let _ = writeln!(f, "{}", format_line(&timestamp(), msg));
            let _ = f.flush();
        }
    }

    /// Write `msg`, flush it to disk, and keep the log locked: no other line
    /// can follow it while the guard lives. For the last line before the
    /// process exits.
    pub fn last_line(&self, msg: &str) -> std::sync::MutexGuard<'_, Option<File>> {
        let mut g = self.file.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = g.as_mut() {
            let _ = writeln!(f, "{}", format_line(&timestamp(), msg));
            let _ = f.sync_all();
        }
        g
    }

    pub fn sync(&self) {
        if let Ok(g) = self.file.lock()
            && let Some(f) = g.as_ref()
        {
            let _ = f.sync_all();
        }
    }
}

fn timestamp() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
}

fn format_line(ts: &str, msg: &str) -> String {
    format!("[{ts}] [S3  ] {msg}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_line_format() {
        let line = format_line("2026-12-13T16:30:00+09:00", INTERRUPTED_MSG);
        assert!(line.starts_with("[2026-12-13T16:30:00+09:00] [S3  ] INTERRUPTED  "));
        assert!(line.contains("exit=130"));
        assert!(line.contains("upload-state.json"));
        assert!(!line.contains('\n'));
    }

    #[test]
    fn last_line_is_written_with_a_timestamp_and_blocks_later_lines() {
        let d = std::env::temp_dir().join(format!("washi-upload-uplog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let log = std::sync::Arc::new(UploadLog::open(&d));
        log.line("START     test");
        let guard = log.last_line(INTERRUPTED_MSG);
        let other = std::sync::Arc::clone(&log);
        let t = std::thread::spawn(move || other.line("LATER     after the marker"));
        std::thread::sleep(std::time::Duration::from_millis(100));
        let text = std::fs::read_to_string(d.join(crate::plan::UPLOAD_LOG_FILE)).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains("] [S3  ] INTERRUPTED  "));
        // "[<rfc3339>] " - the timestamp parses.
        let ts = &lines[1][1..lines[1].find(']').unwrap()];
        assert!(chrono::DateTime::parse_from_rfc3339(ts).is_ok());
        drop(guard);
        t.join().unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }
}
