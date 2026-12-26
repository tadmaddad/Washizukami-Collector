//! Runs the real `washi.exe` on generated data only: a sample file, a
//! `config.yaml` that points at it, and a stand-in for winpmem that writes a
//! generated `memory.dmp`. Checks what `collection.log` says about the run.
//!
//! washi needs administrator rights. Without them the test is skipped, except
//! on CI, where the rights are expected and their absence is a failure.
#![cfg(windows)]

use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// Stand-in for winpmem: writes 3 MiB + 17 bytes to its first argument and
/// ends with the exit code in `exit_code.txt` beside it.
const FAKE_WINPMEM: &str = r#"
fn main() {
    let dump = std::env::args_os().nth(1).unwrap();
    std::fs::write(dump, vec![0xA5u8; 3 * 1024 * 1024 + 17]).unwrap();
    let me = std::env::current_exe().unwrap();
    let code = std::fs::read_to_string(me.with_file_name("exit_code.txt")).unwrap();
    std::process::exit(code.trim().parse().unwrap());
}
"#;

struct Kit {
    root: PathBuf,
}

impl Kit {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("washi_it_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let tools = root.join("kit").join("tools");
        std::fs::create_dir_all(&tools).unwrap();
        std::fs::copy(env!("CARGO_BIN_EXE_washi"), root.join("kit/washi.exe")).unwrap();

        let sample = root.join("sample.txt");
        std::fs::write(&sample, "generated sample\n").unwrap();
        let config = format!(
            "artifacts:\n  - name: Generated sample\n    category: Generated\n    target_path: '{}'\n    method: File\n",
            sample.display()
        );
        std::fs::write(root.join("kit/config.yaml"), config).unwrap();

        let source = root.join("fake_winpmem.rs");
        std::fs::write(&source, FAKE_WINPMEM).unwrap();
        let status = Command::new("rustc")
            .args(["--edition", "2021", "-C", "linker=gcc", "-o"])
            .arg(tools.join("winpmem_x64.exe"))
            .arg(&source)
            .status()
            .unwrap();
        assert!(status.success());
        Self { root }
    }

    /// Run washi with `-o <name>` and return its output, or `None` when it
    /// refused to run for lack of administrator rights.
    fn run(&self, name: &str, winpmem_exit: i32, args: &[&str]) -> Option<Output> {
        std::fs::write(
            self.root.join("kit/tools/exit_code.txt"),
            winpmem_exit.to_string(),
        )
        .unwrap();
        let mut child = Command::new(self.root.join("kit/washi.exe"))
            .args([
                "--category",
                "Generated",
                "--allow-same-volume-output",
                "-o",
            ])
            .arg(self.out(name))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // washi may already have ended; its output tells why.
        let _ = child.stdin.take().unwrap().write_all(b"y\n");
        let output = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("must be run as Administrator") {
            assert!(std::env::var_os("CI").is_none(), "not elevated on CI");
            return None;
        }
        assert!(output.status.success(), "{output:?}");
        Some(output)
    }

    fn out(&self, name: &str) -> PathBuf {
        self.root.join("out").join(name)
    }

    fn log(&self, name: &str) -> String {
        let log = std::fs::read_to_string(self.out(name).join("collection.log")).unwrap();
        // Written directly, so that it shows in the CI output of a passing
        // test (println! would be captured).
        let _ = write!(
            std::io::stderr(),
            "\n--- {name}: collection.log\n{log}---\n"
        );
        log
    }
}

impl Drop for Kit {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn sha256_of(path: &Path) -> String {
    let digest = Sha256::digest(std::fs::read(path).unwrap());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn collection_log_explains_the_run_and_the_memory_dump() {
    let kit = Kit::new();

    // ── Default: the dump is hashed; --zip ───────────────────────────────────
    if kit.run("HASHED", 0, &["--mem", "--zip"]).is_none() {
        let _ = writeln!(std::io::stderr(), "skipped: not running as Administrator");
        return;
    }
    let log = kit.log("HASHED");
    let header: Vec<&str> = log.lines().take(13).collect();
    let config = format!(
        "config.yaml (SHA256: {})",
        sha256_of(&kit.root.join("kit/config.yaml"))
    );
    for (line, expected) in header.iter().zip([
        "Run started: ",
        concat!("Tool: washi ", env!("CARGO_PKG_VERSION")),
        "Build commit: ",
        "Build target: x86_64-pc-windows-gnu",
        "Host: ",
        "OS: Windows ",
        "Administrator: yes",
        "Mode: collect",
        "Categories: only Generated",
        "Options: zip=yes mem=yes no-mem-hash=no vss=no volume=(not set) verbose=no allow-same-volume-output=yes",
        "Output: ",
        &config,
        "Artifact definitions: 1",
    ]) {
        assert!(line.contains("[INFO ] [run         ] "), "{line}");
        assert!(line.contains(expected), "{expected:?} not in {line:?}");
    }

    let dump = kit.out("HASHED").join("memory.dmp");
    let hash_line = format!("(3145745 bytes, SHA256: {})", sha256_of(&dump));
    let recorded = log.lines().find(|l| l.contains(&hash_line)).unwrap();
    assert!(recorded.contains("[OK   ] [winpmem_x64 ] physical memory -> "));
    assert!(log.lines().last().unwrap().contains("Run finished: "));

    // The log inside the ZIP has the header, the hash and an end time too.
    let file = std::fs::File::open(kit.root.join("out/HASHED.zip")).unwrap();
    let mut zip = zip::ZipArchive::new(file).unwrap();
    let mut zipped = String::new();
    zip.by_name("HASHED/collection.log")
        .unwrap()
        .read_to_string(&mut zipped)
        .unwrap();
    assert!(zipped.contains("Build commit: ") && zipped.contains(&hash_line));
    let last = zipped.lines().last().unwrap();
    assert!(
        last.contains("Collection finished (ZIP follows): "),
        "{last}"
    );

    // ── --no-mem-hash ────────────────────────────────────────────────────────
    kit.run("SKIPPED", 0, &["--mem", "--no-mem-hash"]).unwrap();
    let log = kit.log("SKIPPED");
    assert!(log.contains("no-mem-hash=yes"));
    assert!(log.contains("SHA256 not recorded: skipped by --no-mem-hash (3145745 bytes)"));
    assert!(!log.contains("physical memory -> "));

    // ── winpmem fails: collection still completes ────────────────────────────
    kit.run("FAILED", 3, &["--mem"]).unwrap();
    let log = kit.log("FAILED");
    assert!(log.contains("may be incomplete: winpmem_x64 ended with exit code 3"));
    assert!(log.contains("Complete — OK: 1"));
}
