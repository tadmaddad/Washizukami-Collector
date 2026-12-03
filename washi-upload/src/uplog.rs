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
        let ts = chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false);
        if let Ok(mut g) = self.file.lock()
            && let Some(f) = g.as_mut()
        {
            let _ = writeln!(f, "[{ts}] [S3  ] {msg}");
            let _ = f.flush();
        }
    }

    pub fn sync(&self) {
        if let Ok(g) = self.file.lock()
            && let Some(f) = g.as_ref()
        {
            let _ = f.sync_all();
        }
    }
}
