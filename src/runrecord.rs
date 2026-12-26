//! Run record: which build ran, where and with which conditions.
//!
//! Written as `[INFO ] [run         ] <key>: <value>` lines at the top of
//! `collection.log`, with the end time at the bottom, so that a collection
//! can be explained from its log alone.
//!
//! The command line is never copied as it is. Callers pass the options they
//! want recorded one by one, so an option that could hold a secret is not
//! logged unless someone adds it here on purpose.

use chrono::{DateTime, Local, SecondsFormat};
use std::time::Instant;

use crate::logger::AuditLogger;
use crate::privileges;

/// Identity of a build, set by `build.rs`.
pub struct BuildInfo {
    pub version: &'static str,
    /// Short commit hash (`-dirty` if the tree had changes), or `unknown`.
    pub commit: &'static str,
    pub target: &'static str,
}

/// This build.
pub const BUILD: BuildInfo = BuildInfo {
    version: env!("CARGO_PKG_VERSION"),
    commit: env!("WASHI_BUILD_COMMIT"),
    target: env!("WASHI_BUILD_TARGET"),
};

/// A run whose start has been recorded; [`RunRecord::finish`] records its end.
/// A log without the end line belongs to a run that was interrupted.
pub struct RunRecord {
    clock: Instant,
}

impl RunRecord {
    /// Write the header. Call it before anything else is logged.
    ///
    /// `conditions` are the mode-specific lines (options, configuration).
    pub fn start(
        audit: &mut AuditLogger,
        build: &BuildInfo,
        conditions: &[(&str, String)],
    ) -> Self {
        let clock = Instant::now();
        audit.log_run("Run started", &rfc3339(Local::now()));
        audit.log_run("Tool", &format!("washi {}", build.version));
        audit.log_run("Build commit", build.commit);
        audit.log_run("Build target", build.target);
        let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".to_owned());
        audit.log_run("Host", &host);
        audit.log_run("OS", &os_version());
        audit.log_run("Administrator", yes_no(privileges::is_elevated()));
        for (key, value) in conditions {
            audit.log_run(key, value);
        }
        Self { clock }
    }

    /// Record the end of collection when a ZIP is made afterwards: the log
    /// inside the ZIP is copied before the run ends and stops here.
    pub fn collection_finished(&self, audit: &mut AuditLogger) {
        self.end_line(audit, "Collection finished (ZIP follows)");
    }

    /// Record the end of the run.
    pub fn finish(&self, audit: &mut AuditLogger) {
        self.end_line(audit, "Run finished");
    }

    fn end_line(&self, audit: &mut AuditLogger, key: &str) {
        let elapsed = self.clock.elapsed().as_secs_f64();
        audit.log_run(
            key,
            &format!("{} (elapsed {elapsed:.1} s)", rfc3339(Local::now())),
        );
    }
}

pub fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn rfc3339(time: DateTime<Local>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Secs, false)
}

// ── OS version ────────────────────────────────────────────────────────────────

/// Windows edition, release and build from the registry (read-only).
#[cfg(windows)]
fn os_version() -> String {
    use windows::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, REG_ROUTINE_FLAGS, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW,
    };
    use windows::core::{HSTRING, w};

    /// Read a value into `buf`; returns the number of bytes stored.
    fn read(name: &str, kind: REG_ROUTINE_FLAGS, buf: &mut [u16]) -> Option<usize> {
        let mut len = std::mem::size_of_val(buf) as u32;
        let res = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"),
                &HSTRING::from(name),
                kind,
                None,
                Some(buf.as_mut_ptr().cast()),
                Some(&mut len),
            )
        };
        res.is_ok().then_some(len as usize)
    }
    let text = |name: &str| {
        let mut buf = [0u16; 256];
        let len = read(name, RRF_RT_REG_SZ, &mut buf)? / 2;
        let value = String::from_utf16_lossy(&buf[..len]);
        Some(value.trim_end_matches('\0').to_owned()).filter(|v| !v.is_empty())
    };
    let revision = || {
        let mut buf = [0u16; 2];
        read("UBR", RRF_RT_REG_DWORD, &mut buf)?;
        Some(u32::from(buf[0]) | u32::from(buf[1]) << 16)
    };
    format_os(
        text("ProductName"),
        text("DisplayVersion"),
        text("CurrentBuildNumber"),
        revision(),
    )
}

#[cfg(not(windows))]
fn os_version() -> String {
    format_os(None, None, None, None)
}

fn format_os(
    product: Option<String>,
    release: Option<String>,
    build: Option<String>,
    revision: Option<u32>,
) -> String {
    let mut os = product.unwrap_or_else(|| "unknown".to_owned());
    // Windows 11 still calls itself "Windows 10" in ProductName; its builds
    // start at 22000.
    if let Some(edition) = os.strip_prefix("Windows 10")
        && build
            .as_deref()
            .and_then(|b| b.parse::<u32>().ok())
            .is_some_and(|b| b >= 22000)
    {
        os = format!("Windows 11{edition}");
    }
    if let Some(release) = release {
        os.push_str(&format!(" {release}"));
    }
    if let Some(build) = build {
        let revision = revision.map(|r| format!(".{r}")).unwrap_or_default();
        os.push_str(&format!(" (build {build}{revision})"));
    }
    os
}

#[cfg(test)]
#[path = "../build_support/commit.rs"]
#[allow(dead_code)]
mod commit;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("washi_run_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn commit_is_unknown_without_git_or_outside_a_checkout() {
        let here = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert_eq!(commit::commit_id("washi-no-such-git", here), "unknown");

        let dir = temp_dir("nogit");
        std::fs::write(dir.join("Cargo.toml"), "").unwrap();
        assert_eq!(commit::commit_id("git", &dir), "unknown");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn header_comes_first_and_records_an_unknown_commit() {
        let dir = temp_dir("header");
        let mut audit = AuditLogger::new(&dir).unwrap();
        let build = BuildInfo {
            version: "1.2.3",
            commit: commit::UNKNOWN,
            target: "test-target",
        };
        let conditions = [("Categories", "Registry\r\n[fake] line".to_owned())];
        let run = RunRecord::start(&mut audit, &build, &conditions);
        audit.log_warn("something");
        run.finish(&mut audit);

        let log = std::fs::read_to_string(dir.join("collection.log")).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 10, "{log}");
        assert!(lines[0].contains("[INFO ] [run         ] Run started: "));
        assert!(lines[1].ends_with("Tool: washi 1.2.3"), "{log}");
        assert!(lines[2].ends_with("Build commit: unknown"), "{log}");
        assert!(lines[3].ends_with("Build target: test-target"), "{log}");
        // A value cannot start a line of its own.
        assert!(lines[7].ends_with("Categories: Registry??[fake] line"));
        assert!(lines[9].contains("Run finished: ") && lines[9].contains("(elapsed "));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn os_version_is_formatted() {
        let s = |v: &str| Some(v.to_owned());
        assert_eq!(
            format_os(s("Windows 10 Pro"), s("22H2"), s("19045"), Some(5011)),
            "Windows 10 Pro 22H2 (build 19045.5011)"
        );
        assert_eq!(
            format_os(s("Windows 10 Pro"), s("24H2"), s("26100"), Some(1)),
            "Windows 11 Pro 24H2 (build 26100.1)"
        );
        assert_eq!(format_os(None, None, None, None), "unknown");
    }
}
