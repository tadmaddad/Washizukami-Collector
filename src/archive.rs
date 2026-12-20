//! ZIP output shared by `--zip` and `infected.zip`.
//!
//! Every entry goes through [`EvidenceZip`]: the source is copied in fixed-size
//! blocks (memory use does not depend on the file size) and entries are opened
//! with ZIP64 sizes so a file may be larger than 4 GiB.
//!
//! A failure never passes for success and never ends the run:
//!
//! - the source cannot be opened or read: that entry is left out (no truncated
//!   entry stays in the archive) and the next file is processed;
//! - the archive cannot be written (e.g. disk full): nothing more is added.
//!
//! Both are recorded as `[FAIL ]` in `collection.log`, followed by a line that
//! the ZIP is incomplete. The ZIP itself is kept.

use anyhow::{Context, Result};
use std::fs::File;
use std::io::{ErrorKind, Read, Seek, Write};
use std::path::{Path, PathBuf};

use crate::logger::AuditLogger;
use crate::ui;

/// Size of the copy buffer.
const COPY_BUFFER: usize = 128 * 1024;

/// Why an entry was not stored.
enum EntryError {
    /// The source or the entry itself is the problem; the archive is usable.
    Entry(String),
    /// The archive could not be written.
    Archive(String),
}

/// A ZIP file being written, with a record of what could not be stored.
pub struct EvidenceZip<W: Write + Seek = File> {
    path: PathBuf,
    zip: zip::ZipWriter<W>,
    buffer: Vec<u8>,
    /// Files that were tried and are not in the archive.
    failed: usize,
    /// Files not tried because the archive could no longer be written.
    not_added: usize,
    stopped: bool,
    /// Name of the last entry stored. Its final bytes are written when the
    /// next entry starts, so an error there concerns this one too.
    last_entry: Option<String>,
}

impl EvidenceZip<File> {
    /// Create (or overwrite) the ZIP file at `path`.
    pub fn create(path: &Path) -> Result<Self> {
        let file =
            File::create(path).with_context(|| format!("cannot create '{}'", path.display()))?;
        Ok(Self::new(path, file))
    }
}

impl<W: Write + Seek> EvidenceZip<W> {
    fn new(path: &Path, writer: W) -> Self {
        Self {
            path: path.to_owned(),
            zip: zip::ZipWriter::new(writer),
            buffer: vec![0; COPY_BUFFER],
            failed: 0,
            not_added: 0,
            stopped: false,
            last_entry: None,
        }
    }

    /// Store `source` as `entry_name`. Returns whether it was stored; a
    /// failure is logged here.
    pub fn add_file(&mut self, source: &Path, entry_name: &str, audit: &mut AuditLogger) -> bool {
        if self.stopped {
            self.not_added += 1;
            return false;
        }
        match File::open(source) {
            Ok(file) => self.add_reader(source, file, entry_name, audit),
            Err(e) => {
                self.record_failure(source, &format!("cannot open: {e}"), audit);
                false
            }
        }
    }

    /// Record a source that could not be stored.
    fn record_failure(&mut self, source: &Path, reason: &str, audit: &mut AuditLogger) {
        self.failed += 1;
        let reason = format!("{reason}; not in '{}'", self.path.display());
        ui::print_warn(&format!("{}: {reason}", source.display()));
        audit.log_zip_fail(source, &reason);
    }

    fn add_reader(
        &mut self,
        source: &Path,
        reader: impl Read,
        entry_name: &str,
        audit: &mut AuditLogger,
    ) -> bool {
        match self.copy_entry(reader, entry_name) {
            Ok(()) => {
                self.last_entry = Some(entry_name.to_owned());
                true
            }
            Err(EntryError::Entry(reason)) => {
                self.record_failure(source, &reason, audit);
                false
            }
            Err(EntryError::Archive(reason)) => {
                self.stopped = true;
                self.record_failure(source, &reason, audit);
                false
            }
        }
    }

    fn copy_entry(&mut self, mut reader: impl Read, entry_name: &str) -> Result<(), EntryError> {
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .large_file(true);
        self.zip
            .start_file(entry_name, options)
            .map_err(|e| match e {
                zip::result::ZipError::Io(e) => {
                    let previous = match &self.last_entry {
                        Some(name) => format!(" (entry '{name}' before it may be damaged)"),
                        None => String::new(),
                    };
                    EntryError::Archive(format!(
                        "cannot write archive entry '{entry_name}'{previous}: {e}"
                    ))
                }
                e => EntryError::Entry(format!("cannot add archive entry '{entry_name}': {e}")),
            })?;

        let mut copied: u64 = 0;
        loop {
            let n = match reader.read(&mut self.buffer) {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    let reason = format!("read failed after {copied} bytes: {e}");
                    // Take the truncated entry out of the archive.
                    return Err(match self.zip.abort_file() {
                        Ok(()) => EntryError::Entry(reason),
                        Err(abort) => EntryError::Archive(format!(
                            "{reason}; cannot remove the partial entry: {abort}"
                        )),
                    });
                }
            };
            if let Err(e) = self.zip.write_all(&self.buffer[..n]) {
                // Best effort: keep the truncated entry out of the index.
                let _ = self.zip.abort_file();
                return Err(EntryError::Archive(format!(
                    "archive write failed after {copied} bytes: {e}"
                )));
            }
            copied += n as u64;
        }
    }

    /// Write the ZIP index. Returns `true` only when the archive is complete;
    /// otherwise the log says that it is not.
    pub fn finish(self, audit: &mut AuditLogger) -> bool {
        let finished = self.zip.finish();
        if finished.is_ok() && self.failed == 0 && self.not_added == 0 {
            return true;
        }
        let mut reason = format!(
            "ZIP is incomplete: {} file(s) failed, {} not attempted",
            self.failed, self.not_added
        );
        if let Err(e) = finished {
            reason.push_str(&format!("; index not written: {e}"));
        }
        ui::print_warn(&format!("{}: {reason}", self.path.display()));
        audit.log_zip_fail(&self.path, &reason);
        false
    }
}

/// Compress the entire `output_base` directory into `<output_base>.zip`,
/// placed in the same parent directory.
///
/// Returns the path of the ZIP file, or an error when it could not be created
/// or is incomplete. Either way the details are in the log.
pub fn zip_directory(output_base: &Path, audit: &mut AuditLogger) -> Result<PathBuf> {
    let zip_path = output_base.with_extension("zip");
    let mut zip = match EvidenceZip::create(&zip_path) {
        Ok(zip) => zip,
        Err(e) => {
            audit.log_zip_fail(&zip_path, &format!("ZIP was not created: {e:#}"));
            return Err(e);
        }
    };

    // Walk every file under output_base and add it with a path relative to
    // output_base's *parent* so the archive contains e.g. HOSTNAME/Registry/...
    let base_parent = output_base.parent().unwrap_or(output_base);

    let mut files = Vec::new();
    let mut unreadable = Vec::new();
    collect_files(output_base, &mut files, &mut unreadable);
    files.sort();

    for (dir, reason) in &unreadable {
        zip.record_failure(dir, reason, audit);
    }
    for file in &files {
        let rel = file.strip_prefix(base_parent).unwrap_or(file);
        // Use forward slashes inside the archive (ZIP spec).
        let entry_name = rel.to_string_lossy().replace('\\', "/");
        zip.add_file(file, &entry_name, audit);
    }

    if !zip.finish(audit) {
        anyhow::bail!(
            "'{}' is incomplete (see collection.log); the collected files are kept in '{}'",
            zip_path.display(),
            output_base.display()
        );
    }
    Ok(zip_path)
}

/// Recursively collect all *file* paths under `dir`. Directories that cannot
/// be listed are returned in `unreadable` with the reason.
fn collect_files(dir: &Path, files: &mut Vec<PathBuf>, unreadable: &mut Vec<(PathBuf, String)>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            unreadable.push((dir.to_owned(), format!("cannot read directory: {e}")));
            return;
        }
    };
    for entry in entries {
        match entry {
            Ok(entry) => {
                let path = entry.path();
                if path.is_dir() {
                    collect_files(&path, files, unreadable);
                } else {
                    files.push(path);
                }
            }
            Err(e) => unreadable.push((
                dir.to_owned(),
                format!("error reading directory entry: {e}"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor, SeekFrom};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("washi_archive_{name}_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn log_of(dir: &Path) -> String {
        std::fs::read_to_string(dir.join("collection.log")).unwrap()
    }

    fn entry(zip: &Path, name: &str) -> Vec<u8> {
        let mut archive = zip::ZipArchive::new(File::open(zip).unwrap()).unwrap();
        let mut data = Vec::new();
        let mut file = archive.by_name(name).unwrap();
        file.read_to_end(&mut data).unwrap();
        assert_eq!(file.size(), data.len() as u64);
        data
    }

    fn names(zip: &Path) -> Vec<String> {
        let archive = zip::ZipArchive::new(File::open(zip).unwrap()).unwrap();
        archive.file_names().map(str::to_owned).collect()
    }

    /// Pseudo-random (incompressible) data.
    fn sample(len: usize) -> Vec<u8> {
        let mut x = 0x2545_f491_4f6c_dd1d_u64;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 32) as u8
            })
            .collect()
    }

    /// Yields `left` bytes, then fails.
    struct FailingReader {
        left: usize,
    }

    impl Read for FailingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.left == 0 {
                return Err(io::Error::other("simulated read error"));
            }
            let n = buf.len().min(self.left);
            buf[..n].fill(0x5a);
            self.left -= n;
            Ok(n)
        }
    }

    /// Fails every write that would go past `limit` (a full disk).
    struct FullDisk {
        inner: Cursor<Vec<u8>>,
        limit: u64,
    }

    impl Write for FullDisk {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.inner.position() + buf.len() as u64 > self.limit {
                return Err(io::Error::other("simulated disk full"));
            }
            self.inner.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Seek for FullDisk {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    #[test]
    fn zip_directory_round_trips_small_empty_and_multi_block_files() {
        let tmp = TempDir::new("roundtrip");
        let base = tmp.0.join("HOST_C_1");
        std::fs::create_dir_all(base.join("Registry")).unwrap();
        let small = sample(5_000);
        let large = sample(COPY_BUFFER * 3 + 17);
        std::fs::write(base.join("Registry").join("SAM"), &small).unwrap();
        std::fs::write(base.join("empty"), b"").unwrap();
        std::fs::write(base.join("large"), &large).unwrap();

        let mut audit = AuditLogger::new(&base).unwrap();
        audit.log_info("before zip");
        let zip = zip_directory(&base, &mut audit).unwrap();

        assert_eq!(zip, tmp.0.join("HOST_C_1.zip"));
        assert_eq!(entry(&zip, "HOST_C_1/Registry/SAM"), small);
        assert_eq!(entry(&zip, "HOST_C_1/empty"), b"");
        assert_eq!(entry(&zip, "HOST_C_1/large"), large);
        assert_eq!(names(&zip).len(), 4); // and collection.log
        assert!(!log_of(&base).contains("[FAIL ]"));
    }

    #[test]
    fn read_failure_midway_is_logged_and_leaves_no_partial_entry() {
        let tmp = TempDir::new("midway");
        let zip_path = tmp.0.join("out.zip");
        let good = tmp.0.join("good");
        std::fs::write(&good, sample(5_000)).unwrap();

        let mut audit = AuditLogger::new(&tmp.0).unwrap();
        let mut zip = EvidenceZip::create(&zip_path).unwrap();
        assert!(zip.add_file(&good, "first", &mut audit));
        let failing = FailingReader {
            left: COPY_BUFFER * 4,
        };
        assert!(!zip.add_reader(Path::new("bad.bin"), failing, "bad", &mut audit));
        // The remaining files are still processed.
        assert!(zip.add_file(&good, "last", &mut audit));
        assert!(!zip.finish(&mut audit));

        assert_eq!(names(&zip_path), ["first", "last"]);
        assert_eq!(entry(&zip_path, "first"), sample(5_000));
        assert_eq!(entry(&zip_path, "last"), sample(5_000));
        let log = log_of(&tmp.0);
        let fails: Vec<&str> = log.lines().filter(|l| l.contains("[FAIL ]")).collect();
        assert_eq!(fails.len(), 2, "{log}");
        assert!(fails[0].contains("bad.bin"), "{log}");
        assert!(
            fails[0].contains("read failed after 524288 bytes: simulated read error"),
            "{log}"
        );
        assert!(
            fails[1].contains("ZIP is incomplete: 1 file(s) failed, 0 not attempted"),
            "{log}"
        );
    }

    #[test]
    fn archive_write_failure_stops_adding_and_is_logged() {
        let tmp = TempDir::new("full");
        let good = tmp.0.join("good");
        std::fs::write(&good, sample(COPY_BUFFER * 4)).unwrap();

        let mut audit = AuditLogger::new(&tmp.0).unwrap();
        let disk = FullDisk {
            inner: Cursor::new(Vec::new()),
            limit: 50_000,
        };
        let mut zip = EvidenceZip::new(Path::new("full.zip"), disk);
        assert!(!zip.add_file(&good, "a", &mut audit));
        assert!(!zip.add_file(&good, "b", &mut audit));
        assert!(!zip.finish(&mut audit));

        let log = log_of(&tmp.0);
        assert!(log.contains("archive write failed after"), "{log}");
        assert!(log.contains("simulated disk full"), "{log}");
        assert!(
            log.contains("ZIP is incomplete: 1 file(s) failed, 1 not attempted"),
            "{log}"
        );
    }

    /// The end of an entry is written when the next one starts: the error then
    /// names both.
    #[test]
    fn late_write_failure_names_the_previous_entry() {
        let tmp = TempDir::new("late");
        let good = tmp.0.join("good");
        std::fs::write(&good, sample(5_000)).unwrap();

        let mut audit = AuditLogger::new(&tmp.0).unwrap();
        let disk = FullDisk {
            inner: Cursor::new(Vec::new()),
            limit: 2_000,
        };
        let mut zip = EvidenceZip::new(Path::new("late.zip"), disk);
        assert!(zip.add_file(&good, "a", &mut audit));
        assert!(!zip.add_file(&good, "b", &mut audit));
        assert!(!zip.finish(&mut audit));

        let log = log_of(&tmp.0);
        assert!(log.contains("entry 'a' before it may be damaged"), "{log}");
        assert!(log.contains("ZIP is incomplete"), "{log}");
        assert!(log.contains("index not written"), "{log}");
    }

    #[test]
    fn zip_that_cannot_be_created_is_logged() {
        let tmp = TempDir::new("nocreate");
        let base = tmp.0.join("HOST_C_1");
        // A directory is in the way of the ZIP file.
        std::fs::create_dir_all(tmp.0.join("HOST_C_1.zip")).unwrap();
        let mut audit = AuditLogger::new(&base).unwrap();
        assert!(zip_directory(&base, &mut audit).is_err());
        let log = log_of(&base);
        assert!(log.contains("[FAIL ] [zip         ]"), "{log}");
        assert!(log.contains("ZIP was not created"), "{log}");
    }

    /// On Windows another handle's lock makes reads fail after a successful
    /// open, as happens with files in use.
    #[cfg(windows)]
    #[test]
    fn zip_directory_records_a_locked_file_and_keeps_the_rest() {
        let tmp = TempDir::new("locked");
        let base = tmp.0.join("HOST_C_1");
        let mut audit = AuditLogger::new(&base).unwrap();
        std::fs::write(base.join("good"), sample(5_000)).unwrap();
        std::fs::write(base.join("locked"), sample(5_000)).unwrap();
        let holder = File::open(base.join("locked")).unwrap();
        holder.lock().unwrap();

        assert!(zip_directory(&base, &mut audit).is_err());
        drop(holder);

        let zip = tmp.0.join("HOST_C_1.zip");
        assert_eq!(entry(&zip, "HOST_C_1/good"), sample(5_000));
        assert!(!names(&zip).contains(&"HOST_C_1/locked".to_owned()));
        let log = log_of(&base);
        assert!(log.contains("read failed after 0 bytes"), "{log}");
        assert!(log.contains("ZIP is incomplete: 1 file(s) failed"), "{log}");
    }
}
