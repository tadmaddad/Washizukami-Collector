use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::archive::EvidenceZip;
use crate::netpath;
use crate::runrecord::{self, RunRecord, yes_no};
use crate::volume;

/// Task Scheduler's task folder (read by `scan`).
const TASKS_DIR: &str = r"C:\Windows\System32\Tasks";

// ── Public types ──────────────────────────────────────────────────────────────

/// Arguments for the `scan` subcommand.
pub struct ScanArgs {
    pub yara_path: PathBuf,
    pub rules: PathBuf,
    pub output: PathBuf,
    /// `--allow-same-volume-output`: write the scan output even when it is on
    /// a volume the scan reads.
    pub allow_same_volume_output: bool,
}

/// A scan target and where it was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistenceTarget {
    pub path: PathBuf,
    /// e.g. `HKLM Run key`, `Task C:\Windows\System32\Tasks\Foo`.
    pub origin: String,
}

/// What [`collect_persistence_targets`] found.
#[derive(Debug, Default)]
pub struct PersistenceScan {
    /// Paths to scan, with their origin.
    pub targets: Vec<PersistenceTarget>,
    /// Symbolic links / reparse points met while walking the task folder.
    /// They were not followed and nothing behind them was read.
    pub links: Vec<PersistenceTarget>,
}

/// A single file that matched one or more YARA rules.
pub struct ScanMatch {
    /// Absolute path of the matched file.
    pub path: PathBuf,
    /// Names of the rules that fired (YARA-X `identifier` field).
    pub rules: Vec<String>,
}

// ── Entry point ───────────────────────────────────────────────────────────────

/// Entry point for `washi.exe scan`.
///
/// Returns an error only when the scan refuses to write its output (the
/// output directory is on a volume the scan reads); every other problem is
/// reported on screen as before.
pub fn run_scan(args: ScanArgs) -> Result<()> {
    crate::ui::print_scan_header(&args.yara_path, &args.rules, &args.output);

    // ── Confirmation prompt ───────────────────────────────────────────────────
    if !crate::ui::confirm("Start YARA scan? [y/N]:") {
        crate::ui::print_info("Aborted.");
        return Ok(());
    }
    println!();

    // ── Collect targets ───────────────────────────────────────────────────────
    crate::ui::print_info("Collecting persistence targets…");
    let PersistenceScan { targets, links } = collect_persistence_targets();
    if targets.is_empty() && links.is_empty() {
        crate::ui::print_info("No persistence targets found.");
        return Ok(());
    }

    // Network paths are never opened — not by yr.exe, not by washi. They are
    // recorded as unverified below. Relative / bare names cannot be scanned.
    let mut scannable: Vec<&PathBuf> = Vec::new();
    let mut network: Vec<(&PersistenceTarget, &'static str)> = Vec::new();
    for t in &targets {
        if let Some(reason) = netpath::check(&t.path.to_string_lossy()) {
            network.push((t, reason));
        } else if t.path.is_absolute() {
            scannable.push(&t.path);
        } else {
            crate::ui::print_warn(&format!("Not an absolute path: {}", t.path.display()));
        }
    }

    // ── Same-volume guard (before anything is written) ────────────────────────
    // The scan reads the task folder and every scannable target.
    let target_volumes = volume::target_volumes(
        scannable
            .iter()
            .map(|p| p.to_str().unwrap_or(""))
            .chain(std::iter::once(TASKS_DIR)),
    );
    let same_volume_warning = match volume::guard_output(
        &args.output,
        &target_volumes,
        args.allow_same_volume_output,
        true,
    ) {
        volume::Action::Proceed => None,
        volume::Action::Warn(msg) => {
            crate::ui::print_warn(&msg);
            Some(msg)
        }
        volume::Action::Refuse(msg) => return Err(volume::Refused(msg).into()),
    };

    // ── Open audit log ────────────────────────────────────────────────────────
    if let Err(e) = std::fs::create_dir_all(&args.output) {
        crate::ui::print_warn(&format!("Cannot create output directory: {e}"));
        return Ok(());
    }
    let mut audit = match crate::logger::AuditLogger::new(&args.output) {
        Ok(a) => a,
        Err(e) => {
            crate::ui::print_warn(&format!("Cannot open audit log: {e:#}"));
            return Ok(());
        }
    };
    let run_record = RunRecord::start(
        &mut audit,
        &runrecord::BUILD,
        &[
            ("Mode", "scan".to_owned()),
            (
                "Options",
                format!(
                    "yara-path={} rules={} allow-same-volume-output={}",
                    args.yara_path.display(),
                    args.rules.display(),
                    yes_no(args.allow_same_volume_output),
                ),
            ),
            ("Output", args.output.display().to_string()),
        ],
    );
    if let Some(msg) = &same_volume_warning {
        audit.log_warn(msg);
    }
    crate::ui::print_info(&format!(
        "Audit log: {}",
        args.output.join("collection.log").display()
    ));

    // The output directory may be on the network: the operator chose it.
    if let Some(reason) = netpath::check(&args.output.to_string_lossy()) {
        let msg = format!(
            "output directory is a network location ({reason}): {} — allowed; input paths on the network are never opened",
            args.output.display()
        );
        crate::ui::print_warn(&msg);
        audit.log_warn(&msg);
    }

    for (t, reason) in &network {
        crate::ui::print_warn(&format!(
            "Network path not opened (unverified): {}  [{}]",
            t.path.display(),
            t.origin
        ));
        audit.log_unverified(&t.origin, &t.path.display().to_string(), reason);
    }

    for l in &links {
        crate::ui::print_warn(&format!(
            "Link not followed (unverified): {}  [{}]",
            l.path.display(),
            l.origin
        ));
        audit.log_link_not_followed(&l.origin, &l.path.display().to_string());
    }

    if scannable.is_empty() {
        crate::ui::print_info("No scannable targets after filtering.");
        run_record.finish(&mut audit);
        return Ok(());
    }
    crate::ui::print_info(&format!("{} target(s) to scan", scannable.len()));

    // ── YARA scan ─────────────────────────────────────────────────────────────
    crate::ui::print_info("Running YARA scan…");
    audit.log_scan_start(&args.yara_path, &args.rules, scannable.len(), network.len());

    let matches = run_yara_scan(&args.yara_path, &args.rules, &scannable);

    for m in &matches {
        crate::ui::print_scan_match(&m.path, &m.rules);
        audit.log_scan_match(&m.path, &m.rules);
    }

    // ── Archive matched files ─────────────────────────────────────────────────
    let zip_path = args.output.join("infected.zip");
    let zip_result = if matches.is_empty() {
        None
    } else {
        match create_infected_zip(&zip_path, &matches, &mut audit) {
            Ok(true) => Some(zip_path.as_path()),
            // Incomplete: already shown and logged, not reported as a result.
            Ok(false) => None,
            Err(e) => {
                crate::ui::print_warn(&format!("infected.zip: {e:#}"));
                audit.log_zip_fail(&zip_path, &format!("ZIP was not created: {e:#}"));
                None
            }
        }
    };

    crate::ui::print_scan_summary(scannable.len(), matches.len(), network.len(), zip_result);
    audit.log_scan_summary(matches.len(), zip_result);
    run_record.finish(&mut audit);
    Ok(())
}

// ── Persistence target collection ─────────────────────────────────────────────

/// Collect executable paths referenced by Windows persistence mechanisms.
///
/// Sources:
///   - HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
///   - HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
///   - C:\Windows\System32\Tasks (Task Scheduler XML, `<Command>` elements)
///
/// Each value is:
///   1. Stripped of command-line arguments (keep executable path only).
///   2. Environment-variable–expanded (`%SystemRoot%` → `C:\Windows`, etc.).
///   3. Deduplicated (case-sensitive path comparison, first-seen wins).
///
/// Returns the targets with their origin. Nothing is opened here except the
/// registry and the local task folder; the caller filters network paths.
/// Symbolic links and other reparse points in the task folder are not
/// followed; they are returned in [`PersistenceScan::links`].
pub fn collect_persistence_targets() -> PersistenceScan {
    const RUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";

    let tagged = |paths: Vec<PathBuf>, origin: &str| {
        paths
            .into_iter()
            .map(|path| PersistenceTarget {
                path,
                origin: origin.to_owned(),
            })
            .collect::<Vec<_>>()
    };

    let mut raw: Vec<PersistenceTarget> = Vec::new();
    raw.extend(tagged(collect_run_key_hklm(RUN_KEY), "HKLM Run key"));
    raw.extend(tagged(collect_run_key_hkcu(RUN_KEY), "HKCU Run key"));
    let tasks = collect_tasks(TASKS_DIR);
    raw.extend(tasks.targets);

    // Deduplicate while preserving insertion order.
    let mut seen: HashSet<PathBuf> = HashSet::new();
    raw.retain(|t| seen.insert(t.path.clone()));
    PersistenceScan {
        targets: raw,
        links: tasks.links,
    }
}

// ── Registry — thin platform wrappers ────────────────────────────────────────

fn collect_run_key_hklm(subkey: &str) -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        collect_run_key_windows(windows::Win32::System::Registry::HKEY_LOCAL_MACHINE, subkey)
    }
    #[cfg(not(windows))]
    {
        let _ = subkey;
        Vec::new()
    }
}

fn collect_run_key_hkcu(subkey: &str) -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        collect_run_key_windows(windows::Win32::System::Registry::HKEY_CURRENT_USER, subkey)
    }
    #[cfg(not(windows))]
    {
        let _ = subkey;
        Vec::new()
    }
}

// ── Registry — Windows implementation ────────────────────────────────────────

#[cfg(windows)]
fn collect_run_key_windows(
    hive: windows::Win32::System::Registry::HKEY,
    subkey: &str,
) -> Vec<PathBuf> {
    use windows::Win32::Foundation::ERROR_NO_MORE_ITEMS;
    use windows::Win32::System::Registry::*;
    use windows::core::{PCWSTR, PWSTR};

    let mut paths = Vec::new();

    // Open the registry key (read-only).
    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = HKEY::default();
    let res = unsafe {
        RegOpenKeyExW(
            hive,
            PCWSTR(subkey_w.as_ptr()),
            None, // uloptions — Option<u32> in windows 0.61
            KEY_READ,
            &mut hkey,
        )
    };
    if res.ok().is_err() {
        return paths;
    }

    // Enumerate every value entry.
    let mut index = 0u32;
    loop {
        // name_len is in UTF-16 code units, NOT bytes.
        let mut name_buf = vec![0u16; 16_384];
        let mut name_len = name_buf.len() as u32;
        // lpType is *mut u32 in windows 0.61 (REG_VALUE_TYPE is a u32 newtype).
        let mut data_type_raw: u32 = 0;
        // Data buffer sized for the largest practical Run key value.
        let mut data_buf = vec![0u8; 65_536];
        let mut data_len = data_buf.len() as u32;

        let res = unsafe {
            RegEnumValueW(
                hkey,
                index,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
                None,
                Some(&mut data_type_raw as *mut u32),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            )
        };

        if res == ERROR_NO_MORE_ITEMS {
            break;
        }
        if res.ok().is_err() {
            index += 1;
            continue;
        }

        // Only process string values (REG_SZ == 1, REG_EXPAND_SZ == 2).
        if REG_VALUE_TYPE(data_type_raw) == REG_SZ || REG_VALUE_TYPE(data_type_raw) == REG_EXPAND_SZ
        {
            // data_len is in bytes; convert to UTF-16 code units.
            let wchar_count = data_len as usize / 2;
            let wchars: Vec<u16> = data_buf[..wchar_count * 2]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| u16::from_le_bytes(*b))
                .collect();
            let value_str = String::from_utf16_lossy(&wchars);
            let value_str = value_str.trim_end_matches('\0');

            if let Some(exe) = extract_exe_path(value_str) {
                let expanded = expand_env_vars(&exe);
                if !expanded.is_empty() {
                    paths.push(PathBuf::from(expanded));
                }
            }
        }

        index += 1;
    }

    unsafe {
        let _ = RegCloseKey(hkey);
    }
    paths
}

// ── Task Scheduler XML ────────────────────────────────────────────────────────

/// Walk `C:\Windows\System32\Tasks` recursively and extract `<Command>` paths.
///
/// Task Scheduler stores tasks as XML files with no file extension.
/// Each `<Exec>` action contains a `<Command>` element with the executable.
///
/// Every entry is examined with `symlink_metadata` before it is opened. A
/// symbolic link, junction or other reparse point (the task folder itself
/// included) is neither opened nor walked into: it is returned in
/// [`PersistenceScan::links`] with the folder it was found in.
fn collect_tasks(tasks_dir: &str) -> PersistenceScan {
    let mut found = PersistenceScan::default();
    let dir = Path::new(tasks_dir);
    match std::fs::symlink_metadata(dir) {
        Ok(md) if volume::is_reparse_point(&md) => found.links.push(PersistenceTarget {
            path: dir.to_owned(),
            origin: "Task Scheduler folder".to_owned(),
        }),
        Ok(md) if md.is_dir() => collect_tasks_recursive(dir, &mut found),
        _ => {}
    }
    found
}

fn collect_tasks_recursive(dir: &Path, found: &mut PersistenceScan) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // Look at the entry itself, never at what a link points to.
        let Ok(md) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if volume::is_reparse_point(&md) {
            found.links.push(PersistenceTarget {
                path,
                origin: format!("Task folder {}", dir.display()),
            });
        } else if md.is_dir() {
            collect_tasks_recursive(&path, found);
        } else {
            // Task Scheduler XML files are UTF-16 LE with BOM (0xFF 0xFE).
            // read_to_string() assumes UTF-8 and silently fails on them,
            // so read raw bytes and decode manually.
            if let Ok(bytes) = std::fs::read(&path)
                && let Some(content) = decode_task_xml(&bytes)
            {
                let mut commands = Vec::new();
                extract_commands_from_xml(&content, &mut commands);
                let origin = format!("Task {}", path.display());
                found
                    .targets
                    .extend(commands.into_iter().map(|p| PersistenceTarget {
                        path: p,
                        origin: origin.clone(),
                    }));
            }
        }
    }
}

/// Decode a Task Scheduler XML file.
///
/// Returns `Some(String)` for both UTF-16 LE (BOM `FF FE`) and UTF-8 content.
/// Returns `None` if the bytes cannot be interpreted as either encoding.
fn decode_task_xml(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        // UTF-16 LE with BOM — skip the 2-byte BOM, then decode.
        let words: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b))
            .collect();
        Some(String::from_utf16_lossy(&words).to_string())
    } else {
        // Fall back to UTF-8 (covers ASCII task files and future UTF-8 tasks).
        String::from_utf8(bytes.to_vec()).ok()
    }
}

/// Extract every `<Command>…</Command>` value from a Task Scheduler XML string.
///
/// Unlike Run key values, `<Command>` contains only the executable path —
/// arguments live in a separate `<Arguments>` element.  We therefore do NOT
/// split on whitespace here; we only strip surrounding quotes if present.
fn extract_commands_from_xml(xml: &str, out: &mut Vec<PathBuf>) {
    let mut rest = xml;
    while let Some(start) = rest.find("<Command>") {
        rest = &rest[start + "<Command>".len()..];
        if let Some(end) = rest.find("</Command>") {
            let cmd = rest[..end].trim();
            if !cmd.is_empty() {
                // Strip surrounding quotes only — do NOT split on spaces.
                let unquoted = cmd.trim_matches('"');
                if !unquoted.is_empty() {
                    let expanded = expand_env_vars(unquoted);
                    if !expanded.is_empty() {
                        out.push(PathBuf::from(expanded));
                    }
                }
            }
            rest = &rest[end + "</Command>".len()..];
        } else {
            break;
        }
    }
}

// ── Path helpers ──────────────────────────────────────────────────────────────

/// Extract the executable path from a Run-key value or `<Command>` string.
///
/// Run key values often carry arguments after the path:
///   - `"C:\Program Files\App\app.exe" --silent`  →  `C:\Program Files\App\app.exe`
///   - `C:\Windows\system32\ctfmon.exe`            →  `C:\Windows\system32\ctfmon.exe`
///   - `%SystemRoot%\system32\foo.exe /arg`        →  `%SystemRoot%\system32\foo.exe`
#[cfg(windows)]
fn extract_exe_path(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let path = if let Some(rest) = value.strip_prefix('"') {
        // Quoted path: take everything up to the closing quote.
        &rest[..rest.find('"')?]
    } else {
        // Unquoted: take up to the first whitespace character.
        value.split_ascii_whitespace().next()?
    };
    if path.is_empty() {
        None
    } else {
        Some(path.to_owned())
    }
}

/// Expand environment variable references (`%VAR%`) to their current values.
///
/// Falls back to the original string on failure.
fn expand_env_vars(s: &str) -> String {
    #[cfg(windows)]
    {
        expand_env_vars_windows(s)
    }
    #[cfg(not(windows))]
    {
        s.to_owned()
    }
}

#[cfg(windows)]
fn expand_env_vars_windows(s: &str) -> String {
    use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
    use windows::core::PCWSTR;

    // windows 0.61: ExpandEnvironmentStringsW(src, lpdst: Option<&mut [u16]>) -> u32
    // Passing None returns the required buffer size (including NUL).
    let src_w: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();

    let needed = unsafe { ExpandEnvironmentStringsW(PCWSTR(src_w.as_ptr()), None) } as usize;
    if needed == 0 {
        return s.to_owned();
    }

    let mut dst_w = vec![0u16; needed];
    let written =
        unsafe { ExpandEnvironmentStringsW(PCWSTR(src_w.as_ptr()), Some(&mut dst_w)) } as usize;
    if written == 0 {
        return s.to_owned();
    }

    // `written` includes the NUL terminator — exclude it.
    let len = written.saturating_sub(1);
    String::from_utf16_lossy(&dst_w[..len])
}

// ── YARA execution ────────────────────────────────────────────────────────────

/// Invoke `yr scan --json <rules> <targets…>` and parse the results.
///
/// YARA-X exit codes:
///   0 — scan complete, no matches
///   1 — scan complete, one or more matches found
///   other — error (missing rules file, I/O error, etc.)
///
/// Only files that matched appear in the JSON output; files with no match
/// are absent.  An empty `Vec` is returned on error or when nothing matched.
fn run_yara_scan(yara_path: &Path, rules: &Path, targets: &[&PathBuf]) -> Vec<ScanMatch> {
    use std::process::Command;

    // yr scan accepts only a single TARGET_PATH, so write all paths to a temp
    // file and pass it via --scan-list (one absolute path per line).
    let list_path = std::env::temp_dir().join("washi_scan_list.txt");
    {
        let content = targets
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("\n");
        if let Err(e) = std::fs::write(&list_path, content) {
            eprintln!("[FAIL] Could not write scan list: {e}");
            return Vec::new();
        }
    }

    let output = Command::new(yara_path)
        .arg("scan")
        .arg("--output-format")
        .arg("json")
        .arg("--scan-list")
        .arg(rules)
        .arg(&list_path)
        .output();

    // Clean up temp file regardless of outcome.
    let _ = std::fs::remove_file(&list_path);

    let output = match output {
        Ok(o) => o,
        Err(e) => {
            eprintln!("[FAIL] Could not launch yr.exe: {e}");
            return Vec::new();
        }
    };

    // Exit code 0 = no matches, 1 = matches found — both are successes.
    let code = output.status.code().unwrap_or(-1);
    if code != 0 && code != 1 {
        eprintln!("[FAIL] yr.exe exited with code {code}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stderr.trim().is_empty() {
            eprintln!("[FAIL] yr.exe stderr: {}", stderr.trim());
        }
        return Vec::new();
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.trim().is_empty() {
        return Vec::new();
    }

    match parse_yara_json(&stdout) {
        Some(results) => results,
        None => {
            let snippet: String = stdout.chars().take(300).collect();
            eprintln!("[WARN] yr.exe output could not be parsed, snippet: {snippet}");
            Vec::new()
        }
    }
}

// ── infected.zip ──────────────────────────────────────────────────────────────

/// Compress all matched files into `infected.zip`.
///
/// NOTE: AES-256 password encryption is not applied here because the `aes`
/// crate's build script is blocked by the WDAC policy on this build machine.
/// The archive follows the `infected.zip` naming convention used by malware
/// repositories; password protection can be layered on later once the WDAC
/// exemption is in place.
///
/// The yr.exe output is not trusted: a matched path on the network is not
/// opened, and every entry name is built by [`zip_entry_name`] (no `..`, `.`,
/// root or drive colon) and made unique by [`unique_entry_name`]. Each
/// path → entry mapping is written to the audit log.
///
/// Returns whether every file was stored; failures are logged by
/// [`EvidenceZip`].
fn create_infected_zip(
    zip_path: &Path,
    matches: &[ScanMatch],
    audit: &mut crate::logger::AuditLogger,
) -> Result<bool> {
    let mut zip = EvidenceZip::create(zip_path)?;
    let mut used: HashSet<String> = HashSet::new();

    for m in matches {
        let path_text = m.path.to_string_lossy();
        if let Some(reason) = netpath::check(&path_text) {
            eprintln!("[WARN] Network path not opened: {}", m.path.display());
            audit.log_unverified("yr.exe output (infected.zip)", &path_text, reason);
            continue;
        }

        let Some(base_name) = zip_entry_name(&path_text) else {
            eprintln!("[WARN] No usable archive name for '{}'", m.path.display());
            audit.log_warn(&format!(
                "infected.zip: skipped '{}' (no usable entry name)",
                m.path.display()
            ));
            continue;
        };
        let entry_name = unique_entry_name(&base_name, &mut used);
        if zip.add_file(&m.path, &entry_name, audit) {
            audit.log_scan_archive_entry(&m.path, &entry_name);
        }
    }

    Ok(zip.finish(audit))
}

/// Build a safe in-archive name from a matched file path.
///
/// Components are normalised lexically: `\` and `/` both separate, `.` is
/// dropped, `..` cancels the previous component but never climbs above the
/// root (the drive letter, or `server/share` of a UNC path), the verbatim
/// prefixes `\\?\`, `\\.\` and `\\?\UNC\` are removed, the drive colon is
/// dropped (`C:` → `C`) and any other `:` becomes `_`. Returns `None` when
/// nothing is left.
///
///   `C:\Windows\system32\foo.exe`  →  `C/Windows/system32/foo.exe`
fn zip_entry_name(path: &str) -> Option<String> {
    let norm = path.replace('/', "\\");
    let upper = norm.to_ascii_uppercase();

    let mut rest: &str = &norm;
    let mut unc = false;
    if upper.starts_with(r"\\?\") || upper.starts_with(r"\\.\") || upper.starts_with(r"\??\") {
        rest = &norm[4..];
        if rest.to_ascii_uppercase().starts_with(r"UNC\") {
            rest = &rest[4..];
            unc = true;
        }
    } else if norm.starts_with(r"\\") {
        unc = true;
    }

    // Components that form the root and can never be cancelled by `..`.
    let root_target = if unc { 2 } else { 1 };
    let mut root_len = 0usize;
    let mut parts: Vec<String> = Vec::new();
    let mut first = true;

    for comp in rest.split('\\').filter(|c| !c.is_empty()) {
        let is_first = std::mem::replace(&mut first, false);
        match comp {
            "." => continue,
            ".." => {
                if parts.len() > root_len {
                    parts.pop();
                }
                continue;
            }
            _ => {}
        }

        let b = comp.as_bytes();
        let is_drive =
            !unc && is_first && b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
        let name = if is_drive {
            comp[..1].to_owned()
        } else {
            comp.replace(':', "_")
        };
        if name.is_empty() {
            continue;
        }
        parts.push(name);

        // The drive letter / UNC server+share are the root.
        if (unc || is_drive) && root_len < root_target && parts.len() == root_len + 1 {
            root_len += 1;
        }
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Make `name` unique within the archive (case-insensitively, as Windows
/// extracts it): the second `a/b.exe` becomes `a/b~2.exe`, and so on.
fn unique_entry_name(name: &str, used: &mut HashSet<String>) -> String {
    if used.insert(name.to_ascii_lowercase()) {
        return name.to_owned();
    }
    let (dir, file) = match name.rfind('/') {
        Some(i) => (&name[..=i], &name[i + 1..]),
        None => ("", name),
    };
    let (stem, ext) = match file.rfind('.') {
        Some(i) if i > 0 => (&file[..i], &file[i..]),
        _ => (file, ""),
    };
    let mut n = 2usize;
    loop {
        let candidate = format!("{dir}{stem}~{n}{ext}");
        if used.insert(candidate.to_ascii_lowercase()) {
            return candidate;
        }
        n += 1;
    }
}

// ── YARA-X JSON parser ────────────────────────────────────────────────────────

/// Parse the YARA-X 1.14.0 `--output-format json` output into `ScanMatch` entries.
///
/// Actual format (one object, not an array):
/// ```json
/// { "version": "1.14.0", "matches": [{"rule": "rule_name", "file": "C:\\..."}, ...] }
/// ```
/// Each entry in `matches` is one (rule, file) pair.
/// Multiple entries sharing the same `"file"` are grouped into one `ScanMatch`.
///
/// Returns `Some(vec)` on a valid YARA-X response (vec may be empty when no rules fired).
/// Returns `None` when the output does not look like a YARA-X JSON response at all.
fn parse_yara_json(json: &str) -> Option<Vec<ScanMatch>> {
    // A valid YARA-X response always contains the "matches" key.
    // Absence of this key means unexpected output (error message, wrong tool, etc.).
    if !json.contains("\"matches\"") {
        return None;
    }

    // Collect all (file, rule) pairs by scanning for "rule" then "file" in sequence.
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut cursor = json;

    while let Some((rule_name, after_rule)) = extract_json_string_for_key(cursor, "\"rule\"") {
        cursor = after_rule;
        if let Some((file_path, after_file)) = extract_json_string_for_key(cursor, "\"file\"") {
            pairs.push((file_path, rule_name));
            cursor = after_file;
        }
    }

    // Group by file, preserving order of first appearance.
    let mut seen: HashSet<String> = HashSet::new();
    let mut results: Vec<ScanMatch> = Vec::new();

    for (file, _) in &pairs {
        if seen.insert(file.clone()) {
            let rules: Vec<String> = pairs
                .iter()
                .filter(|(f, _)| f == file)
                .map(|(_, r)| r.clone())
                .collect();
            results.push(ScanMatch {
                path: PathBuf::from(file),
                rules,
            });
        }
    }

    Some(results)
}

/// Find `key` in `json`, then extract and return the JSON string value that
/// follows it, along with the remaining input after the closing quote.
fn extract_json_string_for_key<'a>(json: &'a str, key: &str) -> Option<(String, &'a str)> {
    let key_pos = json.find(key)?;
    let after_key = &json[key_pos + key.len()..];
    // Skip whitespace and the colon separator.
    let after_colon = after_key.trim_start_matches(|c: char| c == ':' || c.is_ascii_whitespace());
    // Expect an opening double-quote.
    let after_open = after_colon.strip_prefix('"')?;
    scan_json_string(after_open)
}

/// Scan a JSON string starting just after the opening `"`.
///
/// Returns the decoded string and a reference to the input after the closing `"`.
fn scan_json_string(s: &str) -> Option<(String, &str)> {
    let mut result = String::new();
    let mut chars = s.char_indices();
    loop {
        let (i, ch) = chars.next()?;
        match ch {
            '"' => return Some((result, &s[i + 1..])),
            '\\' => match chars.next()?.1 {
                '"' => result.push('"'),
                '\\' => result.push('\\'),
                '/' => result.push('/'),
                'n' => result.push('\n'),
                'r' => result.push('\r'),
                't' => result.push('\t'),
                c => result.push(c),
            },
            c => result.push(c),
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_quoted_path_strips_args() {
        let v = r#""C:\Program Files\App\app.exe" --silent"#;
        assert_eq!(
            extract_exe_path(v).as_deref(),
            Some(r"C:\Program Files\App\app.exe")
        );
    }

    #[test]
    fn extract_unquoted_path_strips_args() {
        let v = r"C:\Windows\system32\ctfmon.exe /arg";
        assert_eq!(
            extract_exe_path(v).as_deref(),
            Some(r"C:\Windows\system32\ctfmon.exe")
        );
    }

    #[test]
    fn extract_path_no_args() {
        let v = r"C:\Windows\system32\ctfmon.exe";
        assert_eq!(
            extract_exe_path(v).as_deref(),
            Some(r"C:\Windows\system32\ctfmon.exe")
        );
    }

    #[test]
    fn extract_empty_returns_none() {
        assert_eq!(extract_exe_path(""), None);
        assert_eq!(extract_exe_path("   "), None);
    }

    #[test]
    fn extract_commands_from_xml_basic() {
        let xml = r#"
            <Task>
              <Actions>
                <Exec>
                  <Command>C:\Windows\system32\foo.exe</Command>
                  <Arguments>/silent</Arguments>
                </Exec>
              </Actions>
            </Task>
        "#;
        let mut out = Vec::new();
        extract_commands_from_xml(xml, &mut out);
        assert_eq!(out, vec![PathBuf::from(r"C:\Windows\system32\foo.exe")]);
    }

    #[test]
    fn extract_commands_from_xml_multiple() {
        let xml = r#"
            <Command>C:\a.exe</Command>
            <Command>C:\b.exe</Command>
        "#;
        let mut out = Vec::new();
        extract_commands_from_xml(xml, &mut out);
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn collect_persistence_targets_deduplicates() {
        // Smoke-test: must not panic, and the result must have no duplicates.
        // (On a real system this may return entries; on CI it returns an empty vec.)
        let targets = collect_persistence_targets().targets;
        let deduped: HashSet<_> = targets.iter().map(|t| &t.path).collect();
        assert_eq!(targets.len(), deduped.len());
    }

    fn task_xml(command: &str) -> String {
        format!("<Task><Actions><Exec><Command>{command}</Command></Exec></Actions></Task>")
    }

    fn temp_tasks_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("washi_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("Sub")).unwrap();
        dir
    }

    #[test]
    fn collect_tasks_reads_ordinary_task_files() {
        let dir = temp_tasks_dir("tasks_plain");
        std::fs::write(dir.join("A"), task_xml(r"C:\Tools\a.exe")).unwrap();
        std::fs::write(dir.join("Sub").join("B"), task_xml(r"C:\Tools\b.exe")).unwrap();

        let found = collect_tasks(dir.to_str().unwrap());
        let mut paths: Vec<_> = found.targets.iter().map(|t| t.path.clone()).collect();
        paths.sort();
        assert_eq!(
            paths,
            vec![
                PathBuf::from(r"C:\Tools\a.exe"),
                PathBuf::from(r"C:\Tools\b.exe")
            ]
        );
        assert!(found.links.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn collect_tasks_does_not_follow_links() {
        use std::os::unix::fs::symlink;
        let dir = temp_tasks_dir("tasks_links");
        let outside = temp_tasks_dir("tasks_links_outside");
        std::fs::write(outside.join("Evil"), task_xml(r"C:\Evil\x.exe")).unwrap();
        std::fs::write(dir.join("A"), task_xml(r"C:\Tools\a.exe")).unwrap();
        symlink(outside.join("Evil"), dir.join("FileLink")).unwrap();
        symlink(&outside, dir.join("Sub").join("DirLink")).unwrap();

        let found = collect_tasks(dir.to_str().unwrap());
        let paths: Vec<_> = found.targets.iter().map(|t| t.path.clone()).collect();
        assert_eq!(paths, vec![PathBuf::from(r"C:\Tools\a.exe")]);
        let mut links: Vec<_> = found.links.iter().map(|l| l.path.clone()).collect();
        links.sort();
        assert_eq!(
            links,
            vec![dir.join("FileLink"), dir.join("Sub").join("DirLink")]
        );
        assert!(
            found
                .links
                .iter()
                .all(|l| l.origin.starts_with("Task folder "))
        );

        // A linked task folder is not walked at all.
        let root_link = dir.join("RootLink");
        symlink(&outside, &root_link).unwrap();
        let found = collect_tasks(root_link.to_str().unwrap());
        assert!(found.targets.is_empty());
        assert_eq!(found.links.len(), 1);
        assert_eq!(found.links[0].origin, "Task Scheduler folder");

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn zip_entry_name_expected_examples() {
        // `..` cancels the previous component and never climbs above the
        // drive root: Windows opens C:\Users\Public\evil.exe for this path.
        assert_eq!(
            zip_entry_name(r"C:\Windows\..\..\..\Users\Public\evil.exe").as_deref(),
            Some("C/Users/Public/evil.exe")
        );
        assert_eq!(
            zip_entry_name(r"\\server\share\x.exe").as_deref(),
            Some("server/share/x.exe")
        );
        assert_eq!(zip_entry_name(r"\\?\C:\x.exe").as_deref(), Some("C/x.exe"));
        assert_eq!(zip_entry_name("/etc/passwd").as_deref(), Some("etc/passwd"));
    }

    #[test]
    fn zip_entry_name_never_contains_dot_segments_root_or_colon() {
        for p in [
            r"C:\Windows\..\..\..\Users\Public\evil.exe",
            r"C:\a\.\b\..\..\..\c.exe",
            r"..\..\x.exe",
            r"\\server\share\..\..\..\x.exe",
            r"\\?\UNC\server\share\..\x.exe",
            r"\\.\C:\x\..\y.exe",
            "C:/Windows/../../x.exe",
            r"\/server\share/./x.exe",
            r"C:\dir\file.exe:stream",
            r"C:\Windows\system32\foo.exe",
        ] {
            let name = zip_entry_name(p).unwrap();
            assert!(!name.starts_with('/'), "{p} -> {name}");
            assert!(!name.contains(':'), "{p} -> {name}");
            assert!(!name.contains('\\'), "{p} -> {name}");
            assert!(
                name.split('/')
                    .all(|c| !c.is_empty() && c != "." && c != ".."),
                "{p} -> {name}"
            );
        }
    }

    #[test]
    fn zip_entry_name_keeps_unc_root_and_drops_colons() {
        assert_eq!(
            zip_entry_name(r"\\server\share\..\..\..\x.exe").as_deref(),
            Some("server/share/x.exe")
        );
        assert_eq!(
            zip_entry_name(r"\\?\UNC\server\share\a\..\x.exe").as_deref(),
            Some("server/share/x.exe")
        );
        assert_eq!(
            zip_entry_name(r"C:\Windows\system32\foo.exe").as_deref(),
            Some("C/Windows/system32/foo.exe")
        );
        assert_eq!(
            zip_entry_name(r"C:\dir\file.exe:stream").as_deref(),
            Some("C/dir/file.exe_stream")
        );
        assert_eq!(zip_entry_name(r"..\..\x.exe").as_deref(), Some("x.exe"));
    }

    #[test]
    fn zip_entry_name_empty_results_are_none() {
        for p in ["", r"\", "/", r"\\?\", r"..\..", ".", r"\\.\"] {
            assert_eq!(zip_entry_name(p), None, "{p:?}");
        }
    }

    #[test]
    fn unique_entry_name_numbers_duplicates() {
        let mut used = HashSet::new();
        assert_eq!(unique_entry_name("C/a/evil.exe", &mut used), "C/a/evil.exe");
        assert_eq!(
            unique_entry_name("C/a/evil.exe", &mut used),
            "C/a/evil~2.exe"
        );
        assert_eq!(
            unique_entry_name("c/A/EVIL.exe", &mut used),
            "c/A/EVIL~3.exe"
        );
        assert_eq!(unique_entry_name("noext", &mut used), "noext");
        assert_eq!(unique_entry_name("noext", &mut used), "noext~2");
        assert_eq!(unique_entry_name(".hidden", &mut used), ".hidden");
        assert_eq!(unique_entry_name(".hidden", &mut used), ".hidden~2");
    }

    #[test]
    fn infected_zip_numbers_duplicates_and_logs_unreadable_files() {
        let dir = temp_tasks_dir("infected");
        let file = dir.join("x.exe");
        std::fs::write(&file, b"generated sample").unwrap();
        // Opening (Windows) or reading (Unix) a directory as a file fails.
        let unreadable = dir.join("unreadable");
        std::fs::create_dir_all(&unreadable).unwrap();
        let zip_path = dir.join("infected.zip");
        let hit = |path: &Path| ScanMatch {
            path: path.to_owned(),
            rules: vec!["r".to_owned()],
        };

        let mut audit = crate::logger::AuditLogger::new(&dir).unwrap();
        assert!(create_infected_zip(&zip_path, &[hit(&file), hit(&file)], &mut audit).unwrap());
        let base = zip_entry_name(&file.to_string_lossy()).unwrap();
        let second = format!("{}~2.exe", base.strip_suffix(".exe").unwrap());
        let names = |zip: &Path| -> Vec<String> {
            let archive = zip::ZipArchive::new(std::fs::File::open(zip).unwrap()).unwrap();
            archive.file_names().map(str::to_owned).collect()
        };
        assert_eq!(names(&zip_path), [base.clone(), second.clone()]);

        let matches = [hit(&unreadable), hit(&file)];
        assert!(!create_infected_zip(&zip_path, &matches, &mut audit).unwrap());
        assert_eq!(names(&zip_path), [base]);

        let log = std::fs::read_to_string(dir.join("collection.log")).unwrap();
        assert!(log.contains(&format!("-> infected.zip:{second}")), "{log}");
        assert!(!log.contains(&format!("{} -> ", unreadable.display())));
        assert!(log.contains("[FAIL ] [zip         ]"), "{log}");
        assert!(log.contains("ZIP is incomplete: 1 file(s) failed"), "{log}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
