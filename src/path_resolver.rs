/// Path resolution: environment variable expansion and wildcard glob expansion.
///
/// Supports:
/// - `%VAR%` style environment variable references (Windows convention)
/// - `$VAR` and `${VAR}` style environment variable references (Unix convention)
/// - `*` and `**` glob wildcards via the `glob` crate
///
/// ## Multi-user wildcard patterns
///
/// Use `*` as a single-level directory wildcard to collect artifacts across all
/// user profiles, for example:
///
/// ```text
/// C:\Users\*\NTUSER.DAT
/// C:\Users\*\AppData\Local\Microsoft\Windows\UsrClass.dat
/// ```
///
/// Each matching path is returned as a separate entry.  Because
/// `collector::build_dest_path` preserves the full path structure beneath the
/// drive letter, each file lands in a unique destination:
///
/// ```text
/// output/HOST/Registry/Users/Alice/NTUSER.DAT
/// output/HOST/Registry/Users/Bob/NTUSER.DAT
/// ```
///
/// No extra handling is needed in the caller — just pass the wildcard path to
/// `resolve_path` and iterate the results.
use anyhow::{Context, Result};
use glob::{MatchOptions, Pattern};
use std::path::PathBuf;

use crate::netpath::{self, BlockedPath};

/// Expand `%VAR%`, `$VAR`, and `${VAR}` style environment variable references
/// in a path string.
///
/// Unknown variables are left unexpanded (the original `%VAR%` / `$VAR` token
/// is kept in place) so the caller can detect unresolvable paths.
pub fn expand_env_vars(path: &str) -> String {
    let mut result = path.to_owned();

    // --- %VAR% style (Windows) ---
    while let Some(start) = result.find('%') {
        if let Some(end) = result[start + 1..].find('%') {
            let end = start + 1 + end;
            let var_name = &result[start + 1..end];
            if var_name.is_empty() {
                // `%%` — literal percent; skip to avoid infinite loop
                break;
            }
            match std::env::var(var_name) {
                Ok(val) => {
                    result.replace_range(start..=end, &val);
                }
                Err(_) => {
                    // Leave unknown variable in place; stop to avoid infinite loop.
                    break;
                }
            }
        } else {
            break;
        }
    }

    // --- ${VAR} style ---
    while let Some(start) = result.find("${") {
        if let Some(end) = result[start + 2..].find('}') {
            let end = start + 2 + end;
            let var_name = &result[start + 2..end];
            match std::env::var(var_name) {
                Ok(val) => {
                    result.replace_range(start..=end, &val);
                }
                Err(_) => break,
            }
        } else {
            break;
        }
    }

    // --- $VAR style (greedy word boundary: alphanumeric + '_') ---
    let mut i = 0;
    let bytes = result.as_bytes();
    let mut out = String::with_capacity(result.len());
    while i < bytes.len() {
        if bytes[i] == b'$'
            && i + 1 < bytes.len()
            && (bytes[i + 1].is_ascii_alphanumeric() || bytes[i + 1] == b'_')
        {
            // Already handled ${} above; skip if followed by `{`
            if bytes[i + 1] == b'{' {
                out.push(bytes[i] as char);
                i += 1;
                continue;
            }
            let start = i + 1;
            let end = bytes[start..]
                .iter()
                .position(|&b| !b.is_ascii_alphanumeric() && b != b'_')
                .map(|p| start + p)
                .unwrap_or(bytes.len());
            let var_name = &result[start..end];
            match std::env::var(var_name) {
                Ok(val) => {
                    out.push_str(&val);
                    i = end;
                }
                Err(_) => {
                    out.push(bytes[i] as char);
                    i += 1;
                }
            }
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

/// Resolve a path string (which may contain environment variables and glob
/// wildcards) to a list of concrete, existing filesystem paths.
///
/// - Environment variables are expanded first.
/// - If the expanded path contains no glob metacharacters it is returned as-is
///   (existence is not checked — the collector will handle missing files).
/// - If it contains glob metacharacters (`*`, `?`, `[`), the glob is expanded
///   and only paths that actually exist on the filesystem are returned.
///
/// ### Glob semantics
///
/// - `*` matches any sequence of characters **within a single path component**
///   (it will not cross a directory separator).  Use `**` for recursive descent.
/// - `**` descends through any number of directory levels, e.g.
///   `%USERPROFILE%\.codex\sessions\**\rollout-*.jsonl`.  Note that a *trailing*
///   `**` matches directories only — to sweep an entire subtree write `**\*`.
/// - Matching is **case-insensitive** so that patterns work correctly on NTFS
///   regardless of how the filename was originally cased.
/// - Backslashes are normalised to forward slashes before matching so that
///   Windows-style paths (e.g. `C:\Users\*\NTUSER.DAT`) are handled uniformly.
/// - Directories are **never** returned from a glob expansion: collectors copy
///   file contents, so a directory match could only ever produce a failure.
///   This lets recursive patterns like `...\attachments\**\*` be written
///   without polluting the results with the intermediate directories.
///
/// ### Network paths
///
/// Network paths are never opened (see [`crate::netpath`]). The expanded
/// path is checked *before* any glob expansion, so a network pattern is never
/// enumerated; every expanded result is checked again. Blocked paths are
/// returned in [`Resolved::blocked`] for the caller to log as unverified.
pub fn resolve_path(raw_path: &str) -> Result<Resolved> {
    let expanded = expand_env_vars(raw_path);

    if let Some(reason) = netpath::check(&expanded) {
        return Ok(Resolved {
            paths: Vec::new(),
            blocked: vec![BlockedPath {
                path: expanded,
                reason,
            }],
        });
    }

    let mut out = Resolved::default();
    for path in expand_local_path(&expanded)? {
        match netpath::check(&path.to_string_lossy()) {
            Some(reason) => out.blocked.push(BlockedPath {
                path: path.to_string_lossy().into_owned(),
                reason,
            }),
            None => out.paths.push(path),
        }
    }
    Ok(out)
}

/// Result of [`resolve_path`].
#[derive(Debug, Default)]
pub struct Resolved {
    /// Local paths to collect.
    pub paths: Vec<PathBuf>,
    /// Network paths that were not opened (logged as unverified).
    pub blocked: Vec<BlockedPath>,
}

/// Expand an already env-expanded, already network-checked path.
fn expand_local_path(expanded: &str) -> Result<Vec<PathBuf>> {
    let has_glob = contains_glob_metacharacters(expanded);

    if !has_glob {
        return Ok(vec![PathBuf::from(expanded)]);
    }

    // Windows device-namespace paths (e.g. \\?\GLOBALROOT\...) do not play
    // well with glob crate's UNC-oriented prefix handling. Expand them by
    // traversing directories component-by-component.
    if is_device_namespace_path(expanded) {
        let mut results = resolve_device_glob_path(expanded)?;
        results.retain(|p| !p.is_dir());
        return Ok(results);
    }

    // Normalise Windows backslashes to forward slashes so the glob engine
    // treats them as path separators rather than escape characters.
    let pattern = glob_pattern(expanded);

    let opts = glob::MatchOptions {
        // NTFS is case-insensitive; honour that in pattern matching.
        case_sensitive: false,
        // Prevent `*` from crossing a directory boundary.
        // Use `**` explicitly when recursive descent is intended.
        require_literal_separator: true,
        // Allow `*` to match names that begin with `.` (e.g. `.bash_history`).
        require_literal_leading_dot: false,
    };

    let mut results = Vec::new();
    for entry in glob::glob_with(&pattern, opts)
        .with_context(|| format!("invalid glob pattern: {expanded}"))?
    {
        match entry {
            // Directories are not collectable artifacts; drop them so that
            // recursive patterns (`**\*`) yield files only.
            Ok(path) if path.is_dir() => {}
            Ok(path) => results.push(path),
            Err(e) => {
                // Log but do not abort on permission errors for individual entries.
                eprintln!("warn: glob entry error: {e}");
            }
        }
    }

    Ok(results)
}

fn contains_glob_metacharacters(path: &str) -> bool {
    let scan = path.strip_prefix(r"\\?\").unwrap_or(path);
    scan.contains('*') || scan.contains('?') || scan.contains('[')
}

fn glob_pattern(path: &str) -> String {
    let pattern = path.replace('\\', "/");
    if let Some(rest) = pattern.strip_prefix("//?/") {
        format!("//[?]/{rest}")
    } else {
        pattern
    }
}

fn is_device_namespace_path(path: &str) -> bool {
    path.to_ascii_uppercase().starts_with(r"\\?\GLOBALROOT\")
}

fn resolve_device_glob_path(path: &str) -> Result<Vec<PathBuf>> {
    let (base, segments) = parse_device_glob_pattern(path)
        .with_context(|| format!("invalid device path pattern: {path}"))?;
    expand_device_segments(base, &segments)
}

fn parse_device_glob_pattern(path: &str) -> Result<(PathBuf, Vec<String>)> {
    let normalized = path.replace('/', "\\");
    let tail = normalized
        .strip_prefix(r"\\?\")
        .ok_or_else(|| anyhow::anyhow!("not an extended path"))?;

    let parts: Vec<&str> = tail.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Err(anyhow::anyhow!("empty extended path"));
    }

    let first_glob = parts
        .iter()
        .position(|p| contains_glob_metacharacters(p))
        .ok_or_else(|| anyhow::anyhow!("no glob metacharacters"))?;

    if first_glob == 0 {
        return Err(anyhow::anyhow!("cannot glob within device prefix root"));
    }

    let base = PathBuf::from(format!(r"\\?\{}", parts[..first_glob].join("\\")));
    let segments = parts[first_glob..]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();

    Ok((base, segments))
}

fn expand_device_segments(base: PathBuf, segments: &[String]) -> Result<Vec<PathBuf>> {
    if segments.is_empty() {
        if base.exists() {
            return Ok(vec![base]);
        }
        return Ok(vec![]);
    }

    let head = &segments[0];
    let tail = &segments[1..];

    if contains_glob_metacharacters(head) {
        let pattern = Pattern::new(head)
            .with_context(|| format!("invalid glob component in device path: {head}"))?;
        let opts = MatchOptions {
            case_sensitive: false,
            require_literal_separator: true,
            require_literal_leading_dot: false,
        };

        let entries = match std::fs::read_dir(&base) {
            Ok(v) => v,
            Err(e) => {
                // Missing/inaccessible branches are expected in user-profile
                // wildcard expansion on VSS snapshots; skip only that branch.
                if e.kind() != std::io::ErrorKind::NotFound {
                    eprintln!("warn: device glob cannot read '{}': {e}", base.display());
                }
                return Ok(vec![]);
            }
        };

        let mut out = Vec::new();
        for entry in entries {
            match entry {
                Ok(de) => {
                    let name = de.file_name();
                    let name = name.to_string_lossy();
                    if pattern.matches_with(&name, opts) {
                        match expand_device_segments(base.join(&*name), tail) {
                            Ok(paths) => out.extend(paths),
                            Err(e) => {
                                eprintln!(
                                    "warn: device glob branch failed for '{}\\{}': {e:#}",
                                    base.display(),
                                    name,
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("warn: device glob entry error: {e}");
                }
            }
        }
        Ok(out)
    } else {
        expand_device_segments(base.join(head), tail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_percent_style() {
        unsafe { std::env::set_var("TEST_CDIR_VAR", "C:\\Windows") };
        let result = expand_env_vars("%TEST_CDIR_VAR%\\System32");
        assert_eq!(result, "C:\\Windows\\System32");
    }

    #[test]
    fn expand_dollar_brace_style() {
        unsafe { std::env::set_var("TEST_CDIR_HOME", "/home/user") };
        let result = expand_env_vars("${TEST_CDIR_HOME}/logs");
        assert_eq!(result, "/home/user/logs");
    }

    #[test]
    fn expand_dollar_style() {
        unsafe { std::env::set_var("TEST_CDIR_DIR", "/tmp") };
        let result = expand_env_vars("$TEST_CDIR_DIR/file.log");
        assert_eq!(result, "/tmp/file.log");
    }

    #[test]
    fn unknown_var_left_in_place() {
        let input = "%__NONEXISTENT_VAR_XYZ__%\\path";
        let result = expand_env_vars(input);
        assert_eq!(result, input);
    }

    // ── Literal '%' and '$' in artifact target paths ──────────────────────────
    //
    // Event log channel names encode '/' as '%4', and NTFS metadata files begin
    // with '$'.  Both collide with the environment-variable syntax, so these
    // tests pin the behaviour the Core definitions rely on.

    /// `Microsoft-Windows-PowerShell%4Operational.evtx` must survive expansion
    /// of the `%SystemRoot%` that precedes it.  The trailing `%` is unpaired,
    /// so the `%VAR%` scanner must leave it alone rather than consuming it.
    #[test]
    fn percent4_in_evtx_filename_survives_env_expansion() {
        unsafe { std::env::set_var("TEST_CDIR_WINROOT", "C:\\Windows") };
        let result = expand_env_vars(
            "%TEST_CDIR_WINROOT%\\System32\\winevt\\Logs\\Microsoft-Windows-PowerShell%4Operational.evtx",
        );
        assert_eq!(
            result,
            "C:\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-PowerShell%4Operational.evtx"
        );
    }

    /// A channel filename containing a space as well as `%4`
    /// (`Microsoft-Windows-Windows Defender%4Operational.evtx`).
    #[test]
    fn percent4_with_space_in_channel_name_is_preserved() {
        let input = "C:\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-Windows Defender%4Operational.evtx";
        assert_eq!(expand_env_vars(input), input);
    }

    /// `$MFT`, `$Secure` and `$Extend\$UsnJrnl` must not be eaten by the
    /// `$VAR` scanner.  They survive because no environment variable of that
    /// name exists, and an unresolvable `$NAME` is emitted verbatim.
    #[test]
    fn ntfs_metadata_dollar_names_are_preserved() {
        for input in [
            "C:\\$MFT",
            "C:\\$Secure",
            "C:\\$Extend\\$UsnJrnl",
            "C:\\$Extend\\$RmMetadata\\$TxfLog",
        ] {
            assert_eq!(expand_env_vars(input), input, "mangled: {input}");
        }
    }

    /// The Recycle Bin metadata pattern mixes `%VAR%` expansion with two
    /// literal `$` names (`$Recycle.Bin` and the `$I*` glob).
    #[test]
    fn recycle_bin_metadata_pattern_is_preserved() {
        unsafe { std::env::set_var("TEST_CDIR_SYSDRIVE", "C:") };
        let result = expand_env_vars("%TEST_CDIR_SYSDRIVE%\\$Recycle.Bin\\*\\$I*");
        assert_eq!(result, "C:\\$Recycle.Bin\\*\\$I*");
    }

    #[test]
    fn no_glob_returns_single_path() {
        let paths = resolve_path("C:\\Windows\\System32\\notepad.exe")
            .unwrap()
            .paths;
        assert_eq!(paths.len(), 1);
        assert_eq!(
            paths[0],
            std::path::PathBuf::from("C:\\Windows\\System32\\notepad.exe")
        );
    }

    #[test]
    fn glob_expands_existing_paths() {
        // Use a dedicated subdirectory so parallel tests cannot interfere.
        let tmp = std::env::temp_dir().join("washi_glob_test");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("a.txt"), b"a").unwrap();
        std::fs::write(tmp.join("b.txt"), b"b").unwrap();

        // Verify both backslash-style (Windows) and forward-slash patterns work.
        let pattern = format!("{}\\*.txt", tmp.to_string_lossy());
        let paths = resolve_path(&pattern).unwrap().paths;

        assert_eq!(paths.len(), 2, "expected 2 .txt files");
        for p in &paths {
            assert!(
                p.exists(),
                "glob returned non-existent path: {}",
                p.display()
            );
        }

        std::fs::remove_dir_all(&tmp).unwrap();
    }

    /// Simulate collecting NTUSER.DAT from multiple "user profile" directories,
    /// mirroring the real `C:\Users\*\NTUSER.DAT` pattern.
    #[test]
    fn glob_multi_user_profile_pattern() {
        let tmp = std::env::temp_dir().join("washi_users_test");

        // Create two fake user profile directories, each with NTUSER.DAT.
        let alice = tmp.join("Alice");
        let bob = tmp.join("Bob");
        std::fs::create_dir_all(&alice).unwrap();
        std::fs::create_dir_all(&bob).unwrap();
        std::fs::write(alice.join("NTUSER.DAT"), b"alice").unwrap();
        std::fs::write(bob.join("NTUSER.DAT"), b"bob").unwrap();
        // A file at the wrong depth should NOT be matched.
        std::fs::write(tmp.join("NTUSER.DAT"), b"root").unwrap();

        let pattern = format!("{}\\*\\NTUSER.DAT", tmp.to_string_lossy());
        let mut paths = resolve_path(&pattern).unwrap().paths;
        paths.sort();

        assert_eq!(
            paths.len(),
            2,
            "should match exactly Alice and Bob, not the root-level file"
        );
        assert!(
            paths
                .iter()
                .any(|p| p.ends_with("Alice\\NTUSER.DAT") || p.ends_with("Alice/NTUSER.DAT"))
        );
        assert!(
            paths
                .iter()
                .any(|p| p.ends_with("Bob\\NTUSER.DAT") || p.ends_with("Bob/NTUSER.DAT"))
        );

        std::fs::remove_dir_all(&tmp).unwrap();
    }

    /// `*` must not cross a directory separator (require_literal_separator=true).
    #[test]
    fn glob_star_does_not_cross_separator() {
        let tmp = std::env::temp_dir().join("washi_sep_test");
        let nested = tmp.join("a").join("b");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("file.txt"), b"x").unwrap();

        // `*` should NOT descend into `a/b/file.txt` — only `**` would do that.
        let pattern = format!("{}\\*\\file.txt", tmp.to_string_lossy());
        let paths = resolve_path(&pattern).unwrap().paths;
        assert!(
            paths.is_empty(),
            "`*` should not match two levels deep: {:?}",
            paths
        );

        std::fs::remove_dir_all(&tmp).unwrap();
    }

    /// `**` must descend through an arbitrary number of directory levels.
    ///
    /// This backs artifact patterns such as
    /// `%USERPROFILE%\.codex\sessions\**\rollout-*.jsonl`, where the depth
    /// below `sessions` (year/month/day) is not fixed by the tool that writes
    /// the files.
    #[test]
    fn glob_double_star_descends_recursively() {
        let tmp = std::env::temp_dir().join("washi_recursive_test");
        if tmp.exists() {
            std::fs::remove_dir_all(&tmp).unwrap();
        }

        // Mirror the Codex CLI layout: sessions\YYYY\MM\DD\rollout-*.jsonl
        let deep = tmp.join("2026").join("03").join("28");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("rollout-a.jsonl"), b"a").unwrap();

        let shallow = tmp.join("2025").join("12");
        std::fs::create_dir_all(&shallow).unwrap();
        std::fs::write(shallow.join("rollout-b.jsonl"), b"b").unwrap();

        // A non-matching name at the same depth must be excluded.
        std::fs::write(deep.join("notes.txt"), b"x").unwrap();

        let pattern = format!("{}\\**\\rollout-*.jsonl", tmp.to_string_lossy());
        let mut paths = resolve_path(&pattern).unwrap().paths;
        paths.sort();

        assert_eq!(
            paths.len(),
            2,
            "`**` should match at any depth, got: {:?}",
            paths
        );
        assert!(paths.iter().all(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("rollout-")
        }));

        std::fs::remove_dir_all(&tmp).unwrap();
    }

    /// `**\*` must enumerate every *file* beneath the root, at any depth, and
    /// must not return the intermediate directories.
    ///
    /// This backs `%USERPROFILE%\.codex\attachments\**\*`.  A bare trailing
    /// `**` would match directories only, which is why the artifact definition
    /// spells out the `\*` tail.
    #[test]
    fn glob_double_star_tail_collects_whole_subtree() {
        let tmp = std::env::temp_dir().join("washi_recursive_tail_test");
        if tmp.exists() {
            std::fs::remove_dir_all(&tmp).unwrap();
        }

        let nested = tmp.join("session-1").join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(tmp.join("top.bin"), b"t").unwrap();
        std::fs::write(nested.join("deep.bin"), b"d").unwrap();

        let pattern = format!("{}\\**\\*", tmp.to_string_lossy());
        let paths = resolve_path(&pattern).unwrap().paths;

        assert_eq!(
            paths.len(),
            2,
            "expected exactly the 2 files, got: {:?}",
            paths
        );
        assert!(
            paths.iter().all(|p| p.is_file()),
            "directories must be filtered out: {:?}",
            paths
        );

        std::fs::remove_dir_all(&tmp).unwrap();
    }

    /// Regression guard for the directory filter: a plain `*` pattern over a
    /// directory that contains subdirectories must return only the files.
    #[test]
    fn glob_excludes_directories() {
        let tmp = std::env::temp_dir().join("washi_dir_filter_test");
        if tmp.exists() {
            std::fs::remove_dir_all(&tmp).unwrap();
        }

        std::fs::create_dir_all(tmp.join("subdir")).unwrap();
        std::fs::write(tmp.join("file.txt"), b"f").unwrap();

        let pattern = format!("{}\\*", tmp.to_string_lossy());
        let paths = resolve_path(&pattern).unwrap().paths;

        assert_eq!(
            paths.len(),
            1,
            "only the file should be returned: {:?}",
            paths
        );
        assert!(paths[0].ends_with("file.txt"));

        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn extended_prefix_question_mark_is_not_treated_as_glob() {
        assert!(!contains_glob_metacharacters(
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Windows\System32\config\SAM"
        ));
    }

    #[test]
    fn extended_prefix_is_escaped_for_glob_engine() {
        assert_eq!(
            glob_pattern(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Users\*\NTUSER.DAT"),
            "//[?]/GLOBALROOT/Device/HarddiskVolumeShadowCopy3/Users/*/NTUSER.DAT"
        );
    }

    #[test]
    fn parse_device_glob_pattern_extracts_base_and_segments() {
        let (base, segments) = parse_device_glob_pattern(
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12\Windows\Prefetch\*.pf",
        )
        .unwrap();

        assert_eq!(
            base,
            PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12\Windows\Prefetch")
        );
        assert_eq!(segments, vec!["*.pf"]);
    }

    #[test]
    fn device_glob_tolerates_missing_branches() {
        let tmp = std::env::temp_dir().join("washi_vss_branch_tolerant");
        let alice_recent = tmp
            .join("Alice")
            .join("AppData")
            .join("Roaming")
            .join("Microsoft")
            .join("Windows")
            .join("Recent");
        let bob_root = tmp.join("Bob");

        std::fs::create_dir_all(&alice_recent).unwrap();
        std::fs::create_dir_all(&bob_root).unwrap();
        std::fs::write(alice_recent.join("a.lnk"), b"x").unwrap();

        let segments = vec![
            "*".to_owned(),
            "AppData".to_owned(),
            "Roaming".to_owned(),
            "Microsoft".to_owned(),
            "Windows".to_owned(),
            "Recent".to_owned(),
            "*.lnk".to_owned(),
        ];

        let paths = expand_device_segments(tmp.clone(), &segments).unwrap();
        assert_eq!(paths.len(), 1);
        assert!(paths[0].ends_with("a.lnk"));

        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn device_glob_nonexistent_base_returns_empty() {
        let tmp = std::env::temp_dir().join("washi_vss_nonexistent_base");
        if tmp.exists() {
            std::fs::remove_dir_all(&tmp).unwrap();
        }

        let paths = expand_device_segments(tmp, &["*".to_owned()]).unwrap();
        assert!(paths.is_empty());
    }

    #[test]
    fn network_path_is_blocked_before_glob() {
        for raw in [
            r"\\server\share\logs\*.log",
            "//server/share/app.log",
            r"\\?\UNC\server\share\**\*",
            r"\/server\share\x",
        ] {
            let r = resolve_path(raw).unwrap();
            assert!(r.paths.is_empty(), "{raw}");
            assert_eq!(r.blocked.len(), 1, "{raw}");
            assert_eq!(r.blocked[0].path, raw);
            assert_eq!(r.blocked[0].reason, netpath::REASON_UNC);
        }
    }

    #[test]
    fn env_var_expanding_to_unc_is_blocked() {
        unsafe { std::env::set_var("TEST_CDIR_NETHOME", r"\\fileserver\home\alice") };
        let r = resolve_path(r"%TEST_CDIR_NETHOME%\NTUSER.DAT").unwrap();
        assert!(r.paths.is_empty());
        assert_eq!(r.blocked[0].path, r"\\fileserver\home\alice\NTUSER.DAT");
    }

    #[test]
    fn local_and_snapshot_paths_are_not_blocked() {
        for raw in [
            r"C:\Windows\System32\config\SAM",
            r"\\?\C:\Windows\x.exe",
            r"relative\file.txt",
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Windows\System32\config\SAM",
        ] {
            let r = resolve_path(raw).unwrap();
            assert!(r.blocked.is_empty(), "{raw}");
            assert_eq!(r.paths, vec![std::path::PathBuf::from(raw)]);
        }
    }
}
