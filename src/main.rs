mod archive;
mod collector;
mod config;
mod exttools;
mod logger;
mod netpath;
mod ntfs_reader;
mod path_resolver;
mod privileges;
mod runrecord;
mod safename;
mod scan;
mod ui;
mod volume;
mod vss;

use anyhow::{Context, Result};
use chrono::Local;
use clap::{Parser, Subcommand};
use collector::{CollectionStatus, RawCollector, collect_artifact};
use config::CollectionFilter;
use netpath::BlockedPath;
use ntfs_reader::NtfsReader;
use runrecord::{RunRecord, yes_no};
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

// ── CLI definition ────────────────────────────────────────────────────────────

/// Fast forensic artifact collector for Windows.
///
/// Collects artifacts (event logs, registry hives, filesystem items)
/// using raw NTFS access to bypass OS file locks.
/// Must be run as Administrator.
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Output directory.
    /// Defaults to <exe_dir>/output/<COMPUTERNAME>.
    #[arg(short, long, value_name = "DIR")]
    output: Option<PathBuf>,

    /// Filter by category (repeatable, case-insensitive).
    /// Without prefix: collect only these categories.
    /// With '!' prefix: exclude these categories.
    /// Examples:
    ///   --category Registry
    ///   --category Registry --category EventLogs
    ///   --category '!EventLogs' --category '!WMI'
    /// Available: EventLogs, Registry, NTFS, Filesystem, WMI, SRUM, Web
    /// Unknown category names are rejected.
    #[arg(short, long = "category", value_name = "CATEGORY")]
    categories: Vec<String>,

    /// List matching artifacts and their resolved paths, then exit without
    /// collecting anything.
    #[arg(long)]
    dry_run: bool,

    /// After collection, compress the output directory into a ZIP archive
    /// alongside it: <output_dir>.zip
    #[arg(long)]
    zip: bool,

    /// Override the source drive letter used for NTFS raw access.
    /// Defaults to the drive letter in each artifact's target_path.
    /// Example: --volume D
    #[arg(long, value_name = "LETTER")]
    volume: Option<char>,

    /// Capture a full memory dump using tools/winpmem.exe (must be present).
    /// The dump is written to <output_dir>/memory.dmp.
    #[arg(long)]
    mem: bool,

    /// With --mem: do not compute the SHA-256 of memory.dmp. The omission is
    /// recorded in the log. By default the hash is computed and recorded.
    #[arg(long, requires = "mem")]
    no_mem_hash: bool,

    /// Collect from all discovered Volume Shadow Copy snapshots and always
    /// include the live volume paths.
    #[arg(long)]
    vss: bool,

    /// Show every collected file instead of one summary line per category.
    #[arg(short, long)]
    verbose: bool,

    /// Write the output even when the output directory is on a volume that
    /// is being collected (or scanned). Without it, washi stops before
    /// writing anything. The run is recorded as same-volume in the log.
    #[arg(long, global = true)]
    allow_same_volume_output: bool,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan collected artifacts with a YARA engine.
    Scan {
        /// Path to the YARA engine executable.
        #[arg(long, value_name = "PATH", default_value = "./tools/yr.exe")]
        yara_path: PathBuf,

        /// Path to the YARA rules file to use for scanning.
        #[arg(long, value_name = "FILE")]
        rules: PathBuf,

        /// Directory where scan results will be written.
        #[arg(long, value_name = "DIR")]
        output: PathBuf,
    },
}

const ALL_NTFS_DRIVES_TOKEN: &str = "%AllNtfsDrives%";

#[derive(Debug, Default, Clone)]
struct NtfsDriveDiscovery {
    ntfs: Vec<char>,
    skipped: Vec<char>,
    /// Drive letters mapped to a network location: never accessed.
    network: Vec<char>,
    /// NTFS drives left out because the output directory is on them.
    excluded: Vec<char>,
}

impl NtfsDriveDiscovery {
    /// Why `%AllNtfsDrives%` has no drive to collect: none was detected, or
    /// every detected one was excluded as the output volume.
    fn no_drives_message(&self) -> String {
        if self.excluded.is_empty() {
            return format!("no NTFS drives detected for {ALL_NTFS_DRIVES_TOKEN}");
        }
        let list = self
            .excluded
            .iter()
            .map(|d| format!("{d}:"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "no NTFS drives left for {ALL_NTFS_DRIVES_TOKEN}: every detected NTFS drive was excluded as the output volume ({list})"
        )
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────

fn main() {
    // Detect double-click launch (no arguments passed by the user).
    let no_args = std::env::args_os().len() == 1;

    if let Err(ref e) = run(no_args) {
        eprintln!("\nError: {e:#}");
        // The elevation hint does not apply when washi refused to write
        // onto a volume it collects.
        if no_args && e.downcast_ref::<volume::Refused>().is_none() {
            eprintln!("\n  Right-click washi.exe and select \"Run as administrator\".");
        }

        if !no_args {
            std::process::exit(1);
        }
    }

    // When launched without arguments (e.g. double-click), keep the window
    // open after completion so the user can read the output.
    if no_args {
        eprintln!("\nPress Enter to exit...");
        let _ = std::io::stdin().read_line(&mut String::new());
    }
}

fn run(no_args: bool) -> Result<()> {
    ui::init();

    // When no arguments are given (double-click), skip Clap parsing and use
    // sensible defaults: collect everything, no ZIP, no dry-run.
    let cli = if no_args {
        Cli {
            command: None,
            output: None,
            categories: vec![],
            dry_run: false,
            zip: false,
            volume: None,
            mem: false,
            no_mem_hash: false,
            vss: false,
            verbose: false,
            allow_same_volume_output: false,
        }
    } else {
        Cli::parse()
    };

    // ── Subcommand dispatch ───────────────────────────────────────────────────
    if let Some(Commands::Scan {
        yara_path,
        rules,
        output,
    }) = cli.command
    {
        scan::run_scan(scan::ScanArgs {
            yara_path,
            rules,
            output,
            allow_same_volume_output: cli.allow_same_volume_output,
        })?;
        return Ok(());
    }

    // ── Pre-flight checks ────────────────────────────────────────────────────
    privileges::require_elevation()?;

    // Hostname → top-level output subdirectory. COMPUTERNAME is converted to
    // a single safe folder-name element; a conversion is shown and logged.
    let raw_hostname = std::env::var("COMPUTERNAME").ok();
    let (hostname, hostname_note) = safename::host_folder_name(raw_hostname.as_deref());

    // Resolve paths relative to the executable so the tool works correctly
    // regardless of the current working directory.
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_owned()))
        .unwrap_or_else(|| PathBuf::from("."));

    // ── Build CLI filter ─────────────────────────────────────────────────────
    let (include_cats, exclude_cats): (Vec<String>, Vec<String>) = cli
        .categories
        .into_iter()
        .partition(|c| !c.starts_with('!'));
    let exclude_cats: Vec<String> = exclude_cats
        .into_iter()
        .map(|c| c.trim_start_matches('!').to_owned())
        .collect();

    if !include_cats.is_empty() && !exclude_cats.is_empty() {
        eprintln!(
            "error: --category cannot mix include and exclude (with '!') in the same invocation"
        );
        std::process::exit(1);
    }

    let cli_filter = CollectionFilter {
        enabled_categories: include_cats,
        enabled_artifacts: vec![],
        disabled_categories: exclude_cats,
    };
    let cli_filter_opt = if cli_filter.is_empty() {
        None
    } else {
        Some(&cli_filter)
    };

    // ── Load artifact definitions ────────────────────────────────────────────
    let (definitions, config_file) = config::load_artifacts(&exe_dir, cli_filter_opt)?;

    let uses_all_ntfs_token = definitions
        .iter()
        .any(|def| def.target_path.contains(ALL_NTFS_DRIVES_TOKEN));
    let mut drive_discovery = if uses_all_ntfs_token && cli.volume.is_none() {
        Some(discover_ntfs_drives())
    } else {
        None
    };

    // Build default output folder name:
    // - HOSTNAME_<DRIVE>_YYYYMMDDHHMMSS when --volume is used (single-drive mode)
    // - HOSTNAME_ALL_YYYYMMDDHHMMSS when %AllNtfsDrives% is active without --volume
    // - HOSTNAME_C_YYYYMMDDHHMMSS for legacy/default single-drive behavior.
    let source_label = default_source_label(cli.volume, uses_all_ntfs_token);
    let timestamp = Local::now().format("%Y%m%d%H%M%S");
    let default_folder = format!("{hostname}_{source_label}_{timestamp}");

    let output_base = match cli.output.clone() {
        Some(dir) => dir,
        None => {
            let dir = exe_dir.join(&default_folder);
            // default_folder is one plain element: it must stay below exe_dir.
            if !safename::is_within(&exe_dir, &dir) || dir.parent() != Some(exe_dir.as_path()) {
                anyhow::bail!(
                    "default output folder '{}' is not inside '{}'; nothing was written",
                    dir.display(),
                    exe_dir.display()
                );
            }
            dir
        }
    };

    // Category names that had to be converted for use as folder names.
    let category_notes: Vec<String> = {
        let mut seen = HashSet::new();
        definitions
            .iter()
            .filter(|d| seen.insert(d.category.clone()))
            .filter_map(|d| safename::category_note(&d.category))
            .collect()
    };

    // ── Header ───────────────────────────────────────────────────────────────
    ui::print_header(
        &hostname,
        cli.volume,
        cli.vss,
        cli.dry_run,
        cli.verbose,
        definitions.len(),
        &output_base,
        &output_base.join("collection.log"),
    );

    // The output directory is the one path allowed on the network: the
    // operator chose it. Say so on screen and in the log.
    let output_network_warning = netpath::check(&output_base.to_string_lossy()).map(|reason| {
        format!(
            "output directory is a network location ({reason}): {} — allowed; input paths on the network are never opened",
            output_base.display()
        )
    });
    if let Some(msg) = &output_network_warning {
        ui::print_warn(msg);
    }
    for note in hostname_note.iter().chain(category_notes.iter()) {
        ui::print_warn(note);
    }

    // ── %AllNtfsDrives%: leave out the output volume ────────────────────────
    // Drives found automatically never include the output volume (unless
    // --allow-same-volume-output asks to collect it too). Explicit targets
    // are not touched: an output on one of them is refused below.
    let excluded_drives = match drive_discovery.as_mut() {
        Some(discovery) => {
            let (kept, excluded) = volume::exclude_output_volume(
                &discovery.ntfs,
                &volume::output_volume(&output_base),
                cli.allow_same_volume_output,
            );
            discovery.ntfs = kept;
            discovery.excluded = excluded.clone();
            excluded
        }
        None => Vec::new(),
    };
    let exclusion_note = volume::exclusion_note(&excluded_drives, cli.dry_run);

    // ── Same-volume guard: before the output directory is created ────────────
    // A real run writes evidence (and --mem / --zip output) under output_base;
    // a dry run writes nothing and only warns. The drives kept above are part
    // of the targets.
    let target_volumes =
        collection_target_volumes(&definitions, cli.volume, drive_discovery.as_ref());
    let guard = |dir: &Path| {
        volume::guard_output(
            dir,
            &target_volumes,
            cli.allow_same_volume_output,
            !cli.dry_run,
        )
    };
    let mut action = guard(&output_base);
    // --zip writes <output_base>.zip beside the folder, i.e. into its parent,
    // which may be elsewhere if the folder itself is a link.
    if cli.zip
        && let Some(parent) = output_base.parent().filter(|p| !p.as_os_str().is_empty())
    {
        action = volume::stricter(action, guard(parent));
    }
    let same_volume_warning = match action {
        volume::Action::Proceed => None,
        volume::Action::Warn(msg) => {
            ui::print_warn(&msg);
            Some(msg)
        }
        volume::Action::Refuse(msg) => return Err(volume::Refused(msg).into()),
    };
    if let Some(note) = &exclusion_note {
        ui::print_warn(note);
    }

    // ── Dry-run path: resolve and print, then exit ───────────────────────────
    if cli.dry_run {
        report_drive_discovery(drive_discovery.as_ref(), false, None);
        run_dry(&definitions, cli.volume, drive_discovery.as_ref(), cli.vss);
        return Ok(());
    }

    // ── Confirmation prompt ──────────────────────────────────────────────────
    if !ui::confirm("Start collection? [y/N]:") {
        ui::print_info("Aborted.");
        return Ok(());
    }
    println!();

    // ── Open audit log ───────────────────────────────────────────────────────
    let mut audit = logger::AuditLogger::new(&output_base)?;
    let run_record = RunRecord::start(
        &mut audit,
        &runrecord::BUILD,
        &[
            ("Mode", "collect".to_owned()),
            ("Categories", describe_categories(&cli_filter)),
            (
                "Options",
                format!(
                    "zip={} mem={} no-mem-hash={} vss={} volume={} verbose={} allow-same-volume-output={}",
                    yes_no(cli.zip),
                    yes_no(cli.mem),
                    yes_no(cli.no_mem_hash),
                    yes_no(cli.vss),
                    cli.volume
                        .map_or_else(|| "(not set)".to_owned(), |v| v.to_string()),
                    yes_no(cli.verbose),
                    yes_no(cli.allow_same_volume_output),
                ),
            ),
            (
                "Output",
                format!(
                    "{} ({})",
                    output_base.display(),
                    if cli.output.is_some() {
                        "--output"
                    } else {
                        "default"
                    }
                ),
            ),
            (
                "Config file",
                match &config_file {
                    Some(c) => format!("{} (SHA256: {})", c.path.display(), c.sha256),
                    None => "none (built-in definitions only)".to_owned(),
                },
            ),
            ("Artifact definitions", definitions.len().to_string()),
        ],
    );
    if let Some(msg) = &output_network_warning {
        audit.log_warn(msg);
    }
    if let Some(msg) = &same_volume_warning {
        audit.log_warn(msg);
    }
    if let Some(note) = &exclusion_note {
        audit.log_warn(note);
    }
    for note in hostname_note.iter().chain(category_notes.iter()) {
        audit.log_warn(note);
    }

    report_drive_discovery(drive_discovery.as_ref(), true, Some(&mut audit));

    // ── Memory dump (winpmem) — runs before artifact collection ───────────────
    if cli.mem
        && let Err(e) = exttools::run_winpmem(&exe_dir, &output_base, !cli.no_mem_hash, &mut audit)
    {
        run_record.finish(&mut audit);
        return Err(e.context("memory dump failed"));
    }

    // ── Collection loop ──────────────────────────────────────────────────────
    // RawCollector is shared across all artifacts so that volume handles
    // (\\.\\C: etc.) are only opened and parsed once per run.
    let mut raw_collector = RawCollector::new();

    let mut n_ok: usize = 0;
    let mut n_skip: usize = 0;
    let mut n_fail: usize = 0;
    // Network paths not opened (included in n_skip).
    let mut n_network: usize = 0;

    // Category-level accumulators (used in default / non-verbose mode).
    let mut current_cat: Option<String> = None;
    let mut cat_ok: usize = 0;
    let mut cat_skip: usize = 0;
    let mut cat_bytes: u64 = 0;

    // Categories that had at least one failure — reported together at the end.
    let mut failed_cats: Vec<String> = Vec::new();
    let mut seen_failed: HashSet<String> = HashSet::new();

    for def in &definitions {
        // ── Category change: flush previous line, print "Collecting…" ────────
        let cat_changed = current_cat.as_deref() != Some(def.category.as_str());
        if cat_changed {
            if !cli.verbose {
                // Flush previous category summary (only if something was collected).
                if let Some(ref cat) = current_cat
                    && (cat_ok > 0 || cat_skip > 0)
                {
                    ui::print_category_line(cat, cat_ok, cat_skip, cat_bytes);
                }
                cat_ok = 0;
                cat_skip = 0;
                cat_bytes = 0;
            }
            current_cat = Some(def.category.clone());
            ui::print_collecting(&def.category);
        }

        let target_paths =
            expand_target_paths(&def.target_path, cli.volume, drive_discovery.as_ref());
        if target_paths.is_empty() {
            let reason = drive_discovery
                .as_ref()
                .map(NtfsDriveDiscovery::no_drives_message)
                .unwrap_or_else(|| "no NTFS drives available for %AllNtfsDrives%".to_owned());
            if cli.verbose {
                ui::print_skip(&def.category, &def.name, &reason);
            }
            audit.log_warn(&reason);
            n_skip += 1;
            cat_skip += 1;
            continue;
        }

        for target_path in target_paths {
            let SourceResolution {
                paths: resolved,
                pattern_count,
                expanded: expanded_target_path,
                blocked,
            } = match resolve_source_paths_with_patterns(&target_path, cli.vss) {
                Ok(value) => value,
                Err(e) => {
                    if cli.verbose {
                        ui::print_warn(&format!(
                            "path resolution failed for '{}': {:#}",
                            def.name, e
                        ));
                    }
                    audit.log_warn(&format!(
                        "path resolution failed for '{}': {:#}",
                        def.name, e
                    ));
                    n_fail += 1;
                    if seen_failed.insert(def.category.clone()) {
                        failed_cats.push(def.category.clone());
                    }
                    continue;
                }
            };

            for b in &blocked {
                if cli.verbose {
                    ui::print_skip(
                        &def.category,
                        &def.name,
                        &format!("unverified: {}, not opened: {}", b.reason, b.path),
                    );
                }
                audit.log_unverified(&artifact_origin(def), &b.path, b.reason);
                n_skip += 1;
                cat_skip += 1;
                n_network += 1;
            }

            if cli.vss && pattern_count > 0 {
                let msg = format!(
                    "VSS enabled: '{}' expanded to {} pattern(s) [all snapshots + live]",
                    expanded_target_path, pattern_count
                );
                audit.log_info(&msg);
                if cli.verbose {
                    ui::print_info(&msg);
                }
            }

            if resolved.is_empty() {
                if !blocked.is_empty() {
                    // Already recorded above as unverified network paths.
                    continue;
                }
                if cli.verbose {
                    ui::print_skip(
                        &def.category,
                        &def.name,
                        &format!("no files matched '{}'", expanded_target_path),
                    );
                }
                audit.log_warn(&format!("no paths matched: {}", expanded_target_path));
                n_skip += 1;
                cat_skip += 1;
                continue;
            }

            for source_path in &resolved {
                let result = collect_artifact(def, source_path, &output_base, &mut raw_collector);

                match &result.status {
                    CollectionStatus::Success => {
                        if cli.verbose {
                            let method_tag = match (result.method_used.clone(), result.fell_back) {
                                (_, true) => "NTFS-fallback",
                                (config::CollectionMethod::NTFS, _) => "NTFS",
                                (config::CollectionMethod::File, _) => "File",
                            };
                            ui::print_ok(
                                &def.category,
                                &def.name,
                                method_tag,
                                result.bytes_copied,
                                &result.sha256[..16],
                                &result.dest_path,
                            );
                        }
                        audit.log_ok(&result);
                        n_ok += 1;
                        cat_ok += 1;
                        cat_bytes += result.bytes_copied;
                    }

                    CollectionStatus::Skipped(reason) => {
                        if cli.verbose {
                            ui::print_skip(&def.category, &def.name, reason);
                        }
                        audit.log_skip(&result);
                        n_skip += 1;
                        cat_skip += 1;
                    }

                    CollectionStatus::Unverified(reason) => {
                        if cli.verbose {
                            ui::print_skip(
                                &def.category,
                                &def.name,
                                &format!("unverified: {reason}, not opened"),
                            );
                        }
                        audit.log_unverified(
                            &artifact_origin(def),
                            &result.source_path.display().to_string(),
                            reason,
                        );
                        n_skip += 1;
                        cat_skip += 1;
                        n_network += 1;
                    }

                    CollectionStatus::Failed(reason) => {
                        if cli.verbose {
                            ui::print_fail(&def.category, &def.name, reason);
                        }
                        audit.log_fail(&result);
                        n_fail += 1;
                        if seen_failed.insert(def.category.clone()) {
                            failed_cats.push(def.category.clone());
                        }
                    }
                }
            }
        }
    }

    // Flush the last category line (default mode).
    if !cli.verbose
        && let Some(ref cat) = current_cat
        && (cat_ok > 0 || cat_skip > 0)
    {
        ui::print_category_line(cat, cat_ok, cat_skip, cat_bytes);
    }

    // ── Summary ──────────────────────────────────────────────────────────────
    ui::print_summary(
        n_ok,
        n_skip,
        n_fail,
        n_network,
        &output_base,
        &output_base.join("collection.log"),
    );
    audit.log_summary(n_ok, n_skip, n_fail, n_network);

    // ── Per-category failure warning ─────────────────────────────────────────
    if !failed_cats.is_empty() {
        ui::print_collection_warnings(&failed_cats, &output_base.join("collection.log"));
    }

    // ── ZIP archive ──────────────────────────────────────────────────────────
    if cli.zip {
        // Everything collected is already on disk and logged; a ZIP failure is
        // logged by zip_directory and only turns the exit code into an error.
        run_record.collection_finished(&mut audit);
        let zipped = archive::zip_directory(&output_base, &mut audit);
        run_record.finish(&mut audit);
        let zip_path = zipped.context("failed to create ZIP archive")?;
        ui::print_info(&format!("Archive: {}", zip_path.display()));
    } else {
        run_record.finish(&mut audit);
    }

    Ok(())
}

// ── Dry-run ───────────────────────────────────────────────────────────────────

fn run_dry(
    definitions: &[config::ArtifactDefinition],
    volume: Option<char>,
    drive_discovery: Option<&NtfsDriveDiscovery>,
    vss_enabled: bool,
) {
    let mut total_paths: usize = 0;
    let mut total_bytes: u64 = 0;
    let mut unknown_size_count: usize = 0;
    let mut network_count: usize = 0;

    for def in definitions {
        let target_paths = expand_target_paths(&def.target_path, volume, drive_discovery);
        if target_paths.is_empty() {
            ui::print_dry_no_match(&def.category, &def.name, &def.target_path);
            continue;
        }

        for target_path in target_paths {
            let SourceResolution {
                paths: resolved,
                pattern_count,
                expanded: expanded_target_path,
                blocked,
            } = match resolve_source_paths_with_patterns(&target_path, vss_enabled) {
                Ok(value) => value,
                Err(e) => {
                    ui::print_warn(&format!(
                        "path resolution failed for '{}': {:#}",
                        def.name, e
                    ));
                    SourceResolution {
                        paths: vec![],
                        pattern_count: 0,
                        expanded: target_path.clone(),
                        blocked: vec![],
                    }
                }
            };

            for b in &blocked {
                ui::print_dry_network(&def.category, &def.name, b.reason, &b.path);
                network_count += 1;
            }

            if vss_enabled && pattern_count > 0 {
                ui::print_info(&format!(
                    "VSS expanded '{}' to {} pattern(s) [all snapshots + live]",
                    expanded_target_path, pattern_count
                ));
            }

            if resolved.is_empty() {
                if blocked.is_empty() {
                    ui::print_dry_no_match(&def.category, &def.name, &expanded_target_path);
                }
            } else {
                for path in &resolved {
                    // Never stat a network path, even in a dry run.
                    if let Some(reason) = netpath::check(&path.to_string_lossy()) {
                        ui::print_dry_network(
                            &def.category,
                            &def.name,
                            reason,
                            &path.display().to_string(),
                        );
                        network_count += 1;
                        continue;
                    }
                    let size_str = match std::fs::metadata(path) {
                        Ok(m) => {
                            let bytes = m.len();
                            total_bytes += bytes;
                            ui::format_size(bytes)
                        }
                        Err(_) => {
                            unknown_size_count += 1;
                            "?".to_owned()
                        }
                    };
                    ui::print_dry_collect(&def.category, &def.name, &size_str, path);
                    total_paths += 1;
                }
            }
        }
    }

    ui::print_dry_summary(
        definitions.len(),
        total_paths,
        total_bytes,
        unknown_size_count,
        network_count,
    );
}

/// Paths resolved from one target path.
struct SourceResolution {
    paths: Vec<PathBuf>,
    pattern_count: usize,
    expanded: String,
    /// Network paths that were not opened (logged as unverified).
    blocked: Vec<BlockedPath>,
}

/// Expand env vars, VSS patterns and globs for one target path.
///
/// Network paths are rejected right after env-var expansion, before VSS
/// lookup or glob expansion touches them, and again on every resolved path
/// (inside [`path_resolver::resolve_path`]).
fn resolve_source_paths_with_patterns(
    target_path: &str,
    vss_enabled: bool,
) -> Result<SourceResolution> {
    let expanded_target_path = path_resolver::expand_env_vars(target_path);
    if let Some(reason) = netpath::check(&expanded_target_path) {
        return Ok(SourceResolution {
            paths: Vec::new(),
            pattern_count: 0,
            blocked: vec![BlockedPath {
                path: expanded_target_path.clone(),
                reason,
            }],
            expanded: expanded_target_path,
        });
    }

    let patterns = vss::expand_shadow_patterns(&expanded_target_path, vss_enabled)?;
    let pattern_count = patterns.len();
    let mut resolved = Vec::new();
    let mut blocked = Vec::new();
    let mut seen = HashSet::new();

    for pattern in patterns {
        let r = path_resolver::resolve_path(&pattern)?;
        blocked.extend(r.blocked);
        for path in r.paths {
            if seen.insert(path.clone()) {
                resolved.push(path);
            }
        }
    }

    Ok(SourceResolution {
        paths: resolved,
        pattern_count,
        expanded: expanded_target_path,
        blocked,
    })
}

/// Drive letters of the local volumes this run reads: every target path after
/// `--volume`, `%AllNtfsDrives%` and environment-variable expansion. Network
/// targets are left out (they are never opened); a path without a drive
/// letter counts for the drive it resolves to.
fn collection_target_volumes(
    definitions: &[config::ArtifactDefinition],
    volume: Option<char>,
    drive_discovery: Option<&NtfsDriveDiscovery>,
) -> BTreeSet<char> {
    let mut paths: Vec<String> = Vec::new();
    for def in definitions {
        for target_path in expand_target_paths(&def.target_path, volume, drive_discovery) {
            let expanded = path_resolver::expand_env_vars(&target_path);
            if netpath::check(&expanded).is_some() {
                continue;
            }
            if netpath::drive_letter(&expanded).is_none()
                && let Ok(abs) = std::path::absolute(&expanded)
            {
                paths.push(abs.to_string_lossy().into_owned());
            } else {
                paths.push(expanded);
            }
        }
    }
    volume::target_volumes(paths.iter().map(String::as_str))
}

/// Where a collection path came from, for `collection.log`.
fn artifact_origin(def: &config::ArtifactDefinition) -> String {
    format!("artifact '{}' [{}]", def.name, def.category)
}

/// The `--category` selection, for `collection.log`.
fn describe_categories(filter: &CollectionFilter) -> String {
    if !filter.enabled_categories.is_empty() {
        format!("only {}", filter.enabled_categories.join(", "))
    } else if !filter.disabled_categories.is_empty() {
        format!("all except {}", filter.disabled_categories.join(", "))
    } else {
        "all (no --category)".to_owned()
    }
}

// ── Volume override ───────────────────────────────────────────────────────────

/// Replace the drive letter in a Windows-style path with `drive`.
///
/// `"C:\\Windows\\System32"` with `Some('D')` → `"D:\\Windows\\System32"`.
/// Paths that have no leading `X:` prefix, or when `drive` is `None`,
/// are returned unchanged.
fn apply_volume_override(path: &str, drive: Option<char>) -> String {
    let d = match drive {
        Some(c) => c.to_ascii_uppercase(),
        None => return path.to_owned(),
    };
    let b = path.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        format!("{}:{}", d, &path[2..])
    } else {
        path.to_owned()
    }
}

fn default_source_label(volume: Option<char>, uses_all_ntfs_token: bool) -> String {
    if let Some(letter) = volume {
        return letter.to_ascii_uppercase().to_string();
    }
    if uses_all_ntfs_token {
        return "ALL".to_owned();
    }
    "C".to_owned()
}

fn expand_target_paths(
    target_path: &str,
    volume: Option<char>,
    drive_discovery: Option<&NtfsDriveDiscovery>,
) -> Vec<String> {
    if volume.is_some() {
        return vec![apply_volume_override(target_path, volume)];
    }

    if !target_path.contains(ALL_NTFS_DRIVES_TOKEN) {
        return vec![target_path.to_owned()];
    }

    let Some(discovery) = drive_discovery else {
        return Vec::new();
    };

    discovery
        .ntfs
        .iter()
        .map(|drive| target_path.replace(ALL_NTFS_DRIVES_TOKEN, &format!("{}:", drive)))
        .collect()
}

fn discover_ntfs_drives() -> NtfsDriveDiscovery {
    let mut discovery = NtfsDriveDiscovery::default();

    for drive in 'A'..='Z' {
        let root = format!("{}:\\", drive);
        // A drive letter mapped to a network location is never accessed,
        // not even to test whether it exists.
        if netpath::check(&root).is_some() {
            discovery.network.push(drive);
            continue;
        }
        if !Path::new(&root).exists() {
            continue;
        }

        let volume = format!("\\\\.\\{}:", drive);
        match NtfsReader::open(&volume) {
            Ok(_) => discovery.ntfs.push(drive),
            Err(_) => discovery.skipped.push(drive),
        }
    }

    discovery
}

fn report_drive_discovery(
    discovery: Option<&NtfsDriveDiscovery>,
    with_ui: bool,
    mut audit: Option<&mut logger::AuditLogger>,
) {
    let Some(discovery) = discovery else {
        return;
    };

    let network_list = discovery
        .network
        .iter()
        .map(|d| format!("{}:", d))
        .collect::<Vec<_>>()
        .join(", ");

    // Shown in dry runs too (with_ui is false there).
    if !discovery.network.is_empty() && (with_ui || audit.is_none()) {
        ui::print_warn(&format!(
            "skipping network drives (not opened, unverified): {network_list}"
        ));
    }

    if with_ui {
        if discovery.ntfs.is_empty() {
            ui::print_warn(&discovery.no_drives_message());
        } else {
            let list = discovery
                .ntfs
                .iter()
                .map(|d| format!("{}:", d))
                .collect::<Vec<_>>()
                .join(", ");
            ui::print_info(&format!("NTFS drives for %AllNtfsDrives%: {list}"));
        }

        if !discovery.skipped.is_empty() {
            let skipped = discovery
                .skipped
                .iter()
                .map(|d| format!("{}:", d))
                .collect::<Vec<_>>()
                .join(", ");
            ui::print_warn(&format!(
                "skipping non-NTFS or inaccessible drives: {skipped}"
            ));
        }
    }

    if let Some(ref mut logger) = audit {
        for d in &discovery.network {
            logger.log_unverified(
                "%AllNtfsDrives% drive enumeration",
                &format!("{d}:\\"),
                netpath::REASON_MAPPED_DRIVE,
            );
        }
        if discovery.ntfs.is_empty() {
            logger.log_warn(&discovery.no_drives_message());
        } else {
            let list = discovery
                .ntfs
                .iter()
                .map(|d| format!("{}:", d))
                .collect::<Vec<_>>()
                .join(", ");
            logger.log_info(&format!("NTFS drives for %AllNtfsDrives%: {list}"));
        }

        if !discovery.skipped.is_empty() {
            let skipped = discovery
                .skipped
                .iter()
                .map(|d| format!("{}:", d))
                .collect::<Vec<_>>()
                .join(", ");
            logger.log_warn(&format!(
                "skipping non-NTFS or inaccessible drives: {skipped}"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_drives_message_tells_undetected_from_excluded() {
        let none = NtfsDriveDiscovery::default();
        assert_eq!(
            none.no_drives_message(),
            "no NTFS drives detected for %AllNtfsDrives%"
        );

        let all_excluded = NtfsDriveDiscovery {
            excluded: vec!['E'],
            ..Default::default()
        };
        assert_eq!(
            all_excluded.no_drives_message(),
            "no NTFS drives left for %AllNtfsDrives%: every detected NTFS drive was excluded as the output volume (E:)"
        );
    }

    #[test]
    fn excluded_drive_is_written_to_the_log_as_the_reason() {
        let dir = std::env::temp_dir().join(format!("washi_main_excluded_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut audit = logger::AuditLogger::new(&dir).unwrap();
        let discovery = NtfsDriveDiscovery {
            excluded: vec!['E'],
            ..Default::default()
        };
        report_drive_discovery(Some(&discovery), false, Some(&mut audit));
        let log = std::fs::read_to_string(dir.join("collection.log")).unwrap();
        assert!(log.contains("excluded as the output volume (E:)"), "{log}");
        assert!(!log.contains("no NTFS drives detected"), "{log}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
