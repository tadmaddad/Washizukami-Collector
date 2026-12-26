// Source commit lookup, shared by the build scripts of `washi` and
// `washi-upload` (and compiled into washi's unit tests).
//
// Nothing here may fail a build: without git, or outside a checkout, the
// commit is recorded as `unknown`.

use std::path::Path;
use std::process::Command;

pub const UNKNOWN: &str = "unknown";

/// Run git in `dir` and return its trimmed output, or `None` on any failure.
fn git_output(git: &str, dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new(git)
        // Do not refresh (write) the index just to look at it.
        .arg("--no-optional-locks")
        .args(args)
        .current_dir(dir)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8(out.stdout).ok()?.trim().to_owned())
}

/// Short hash of the commit checked out in `dir`, with `-dirty` appended when
/// a tracked file of the repository differs from it. `unknown` when any of
/// this cannot be determined.
pub fn commit_id(git: &str, dir: &Path) -> String {
    lookup(git, dir).unwrap_or_else(|| UNKNOWN.to_owned())
}

fn lookup(git: &str, dir: &Path) -> Option<String> {
    // Sources unpacked inside some other repository must not be labelled with
    // that repository's commit: Cargo.toml has to be tracked.
    git_output(git, dir, &["ls-files", "--error-unmatch", "Cargo.toml"])?;
    let hash = git_output(git, dir, &["rev-parse", "--short=12", "HEAD"])?;
    if hash.is_empty() {
        return None;
    }
    let changes = git_output(git, dir, &["status", "--porcelain", "--untracked-files=no"])?;
    Some(if changes.is_empty() {
        hash
    } else {
        format!("{hash}-dirty")
    })
}

/// Tell cargo to pass the commit and the target to the crate as
/// `WASHI_BUILD_COMMIT` / `WASHI_BUILD_TARGET`, and to look again when HEAD
/// moves. The caller adds the source paths, so that an edit updates `-dirty`.
pub fn emit(dir: &Path) {
    println!(
        "cargo:rustc-env=WASHI_BUILD_COMMIT={}",
        commit_id("git", dir)
    );
    println!(
        "cargo:rustc-env=WASHI_BUILD_TARGET={}",
        std::env::var("TARGET").unwrap_or_else(|_| UNKNOWN.to_owned())
    );
    // logs/HEAD changes with every commit, HEAD only when switching branches.
    for name in ["HEAD", "logs/HEAD"] {
        if let Some(path) = git_output("git", dir, &["rev-parse", "--git-path", name])
            && dir.join(&path).exists()
        {
            println!("cargo:rerun-if-changed={path}");
        }
    }
}
