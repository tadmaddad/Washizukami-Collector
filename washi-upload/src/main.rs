//! washi-upload — upload a Washizukami collection folder to Amazon S3 (beta).
//!
//! Run on a *safe* machine after the collection disk has been moved there.
//! Collected files are only read; washi-upload writes nothing but its own
//! `upload-state.json`, `upload.log` and `upload-report.json`.

mod auth;
mod collog;
mod plan;
mod report;
mod resume;
mod s3;
mod state;
mod upload;
mod uplog;

use anyhow::{Context, Result, bail};
use clap::Parser;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use plan::{Mode, human_bytes};
use report::{BucketChecks, CollectionLogInfo, FileEntry, Report, Times};
use state::{Destination, FileState, Status, UploadState};
use upload::{Engine, Fatal};
use uplog::UploadLog;

/// Upload a Washizukami collection folder to Amazon S3 (beta).
///
/// Run this on a safe, networked machine — never on the machine the evidence
/// was collected from. Files are uploaded one-to-one with SHA-256 checksums
/// that S3 checks on receipt; S3's checksum of each object is recorded in
/// upload-report.json. Comparing the files with the collection-time hashes in
/// collection.log happens only with --verify; otherwise that is left to the
/// receiving side. Interrupted runs resume from <SOURCE_DIR>/upload-state.json:
/// just run the same command again.
///
/// Exit codes: 0 = every file uploaded (and, with --verify, verified where
/// collection.log has its hash); 1 = the run could not proceed (credentials,
/// connection, --strict, bad arguments or state); 2 = some files are not
/// finished or failed verification (run again to resume).
#[derive(Parser, Debug)]
#[command(name = "washi-upload", version, about, long_about)]
struct Cli {
    /// Collection output folder (e.g. HOSTNAME_ALL_20261203103000).
    #[arg(value_name = "SOURCE_DIR")]
    source_dir: PathBuf,

    /// Destination bucket. Asked interactively if omitted.
    #[arg(long, value_name = "NAME")]
    bucket: Option<String>,

    /// AWS region.
    #[arg(long, value_name = "REGION", default_value = "ap-northeast-1")]
    region: String,

    /// Key prefix. Keys are [<PREFIX>/]<folder name>/<relative path>.
    #[arg(long, value_name = "PREFIX")]
    prefix: Option<String>,

    /// AWS profile name (shared config/credentials files).
    #[arg(long, value_name = "NAME")]
    profile: Option<String>,

    /// Custom S3 endpoint (MinIO or other S3-compatible storage, for testing).
    #[arg(long, value_name = "URL")]
    endpoint: Option<String>,

    /// Abort (exit 1) unless the bucket has Versioning enabled and Object Lock
    /// configured.
    #[arg(long)]
    strict: bool,

    /// Verify against the collection-time SHA-256 hashes in collection.log:
    /// re-hash each file that collection.log lists before uploading it (a
    /// mismatch is not uploaded) and check S3's checksum afterwards. Files
    /// collection.log does not list are uploaded unverified. Without this
    /// flag no hashes are compared.
    #[arg(long)]
    verify: bool,

    /// Show files, keys, total size and part plan, then exit. No network
    /// access, no credentials, nothing written.
    #[arg(long)]
    dry_run: bool,

    /// Do not ask for confirmation before starting.
    #[arg(long)]
    yes: bool,
}

fn main() {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 1 } else { 0 };
            let _ = e.print();
            std::process::exit(code);
        }
    };
    let code = match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("\nError: {e:#}");
            1
        }
    };
    std::process::exit(code);
}

/// Everything known before any network access.
struct Prepared {
    source: PathBuf,
    folder_name: String,
    destination: Destination,
    files: Vec<plan::LocalFile>,
    issues: Vec<plan::ScanIssue>,
    collection_log: Option<collog::ParsedLog>,
    collection_log_error: Option<String>,
    existing_state: Option<UploadState>,
}

fn run(cli: Cli) -> Result<i32> {
    let started = Times::now();
    println!("washi-upload {} (beta)", env!("CARGO_PKG_VERSION"));

    // ── Source folder ─────────────────────────────────────────────────────────
    let source = resolve_source(&cli.source_dir)?;
    let folder_name = source
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .context("SOURCE_DIR has no usable folder name")?;
    let prefix = plan::normalize_prefix(cli.prefix.as_deref().unwrap_or(""))?;
    if let Some(ep) = &cli.endpoint
        && !(ep.starts_with("http://") || ep.starts_with("https://"))
    {
        bail!("--endpoint must start with http:// or https://");
    }

    // ── Existing state (read only at this point) ─────────────────────────────
    let existing_state = match state::load(&source) {
        Ok(state::Loaded::Found(s)) => Some(*s),
        Ok(state::Loaded::None) => None,
        Err(e) if cli.dry_run => {
            eprintln!("warning: {e:#}");
            None
        }
        Err(e) => {
            eprintln!("\nError: upload state is unknown: {e:#}");
            eprintln!(
                "\n  washi-upload will not guess. Move {0} (and any {0}.tmp / .bak) out of\n  \
                 the folder, e.g. to {0}.broken, then run again. Without a state file every\n  \
                 file is uploaded again (on a versioned bucket earlier versions are kept).",
                plan::STATE_FILE
            );
            return Ok(1);
        }
    };

    // ── Bucket ────────────────────────────────────────────────────────────────
    let bucket = match cli.bucket.clone() {
        Some(b) => b.trim().to_owned(),
        None if cli.dry_run => String::new(),
        None => prompt_line("Destination bucket: ")?,
    };
    if !cli.dry_run && bucket.is_empty() {
        bail!("no bucket given");
    }
    let destination = Destination {
        bucket: bucket.clone(),
        prefix: prefix.clone(),
        region: cli.region.clone(),
        endpoint: cli.endpoint.clone(),
    };
    if let Some(s) = &existing_state
        && s.destination != destination
        && !(cli.dry_run && bucket.is_empty())
    {
        let d = &s.destination;
        let msg = format!(
            "{} in this folder belongs to a different destination:\n    \
             bucket={} prefix={:?} region={} endpoint={}\n  \
             Run with the same --bucket/--prefix/--region/--endpoint to resume, or move {} \
             aside to start a separate upload.",
            plan::STATE_FILE,
            d.bucket,
            d.prefix,
            d.region,
            d.endpoint.as_deref().unwrap_or("(default)"),
            plan::STATE_FILE
        );
        if cli.dry_run {
            eprintln!("warning: {msg}");
        } else {
            eprintln!("\nError: {msg}");
            return Ok(1);
        }
    }

    // ── Scan + collection.log ────────────────────────────────────────────────
    let (files, issues) = plan::scan_folder(&source)?;
    let (collection_log, collection_log_error) = match collog::load(&source, &folder_name) {
        Ok(l) => (l, None),
        Err(e) => (None, Some(format!("cannot read collection.log: {e}"))),
    };

    let prep = Prepared {
        source,
        folder_name,
        destination,
        files,
        issues,
        collection_log,
        collection_log_error,
        existing_state,
    };

    print_plan(&prep, cli.dry_run, cli.verify);

    if cli.dry_run {
        println!("\nDry run: nothing was uploaded and nothing was written.");
        return Ok(0);
    }

    if !cli.yes && !confirm("Start upload? [y/N]: ") {
        println!("Aborted.");
        return Ok(0);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot start async runtime")?;
    rt.block_on(run_upload(cli, prep, started))
}

fn resolve_source(p: &Path) -> Result<PathBuf> {
    let meta = std::fs::metadata(p)
        .with_context(|| format!("cannot access SOURCE_DIR '{}'", p.display()))?;
    if !meta.is_dir() {
        bail!("SOURCE_DIR '{}' is not a folder", p.display());
    }
    let abs =
        std::fs::canonicalize(p).with_context(|| format!("cannot resolve '{}'", p.display()))?;
    // Drop the \\?\ verbatim prefix Windows adds, for readable output.
    let s = abs.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\")
        && !rest.starts_with("UNC\\")
    {
        return Ok(PathBuf::from(rest));
    }
    Ok(abs)
}

fn prompt_line(prompt: &str) -> Result<String> {
    eprint!("  {prompt}");
    std::io::stderr().flush().ok();
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    Ok(s.trim().to_owned())
}

fn confirm(prompt: &str) -> bool {
    print!("\n  {prompt}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn part_plan(f: &plan::LocalFile, st: Option<&UploadState>) -> Option<(u64, u64)> {
    if Mode::for_size(f.size) != Mode::Multipart {
        return None;
    }
    let ps = st
        .and_then(|s| s.find(&f.relative).map(|i| &s.files[i]))
        .and_then(|r| r.multipart.as_ref())
        .map(|m| m.part_size)
        .unwrap_or_else(|| plan::part_size_for(f.size));
    Some((ps, plan::parts_count(f.size, ps)))
}

fn print_plan(p: &Prepared, verbose_list: bool, verify: bool) {
    let d = &p.destination;
    let total: u64 = p.files.iter().map(|f| f.size).sum();
    let mut n_multi = 0u64;
    let mut n_parts = 0u64;
    for f in &p.files {
        match part_plan(f, p.existing_state.as_ref()) {
            Some((_, n)) => {
                n_multi += 1;
                n_parts += n;
            }
            None => n_parts += 1,
        }
    }
    let example_key = plan::object_key(&d.prefix, &p.folder_name, "<relative path>");
    println!();
    println!("  Source      : {}", p.source.display());
    println!(
        "  Destination : s3://{}/{}",
        if d.bucket.is_empty() {
            "(bucket not specified)"
        } else {
            &d.bucket
        },
        example_key
    );
    println!("  Region      : {}", d.region);
    println!(
        "  Endpoint    : {}",
        d.endpoint.as_deref().unwrap_or("(AWS default)")
    );
    println!(
        "  Files       : {}  ({} single PUT, {} multipart)",
        p.files.len(),
        p.files.len() as u64 - n_multi,
        n_multi
    );
    println!("  Total size  : {} ({} bytes)", human_bytes(total), total);
    println!(
        "  Requests    : ~{n_parts} PUT/part uploads (+ upload.log and upload-report.json last)"
    );
    match (&p.collection_log, &p.collection_log_error) {
        (Some(l), _) => println!(
            "  collection.log: {} [OK] lines, {} mapped to files here, {} not mapped",
            l.ok_lines,
            l.entries.len(),
            l.unmapped_lines
        ),
        (None, Some(e)) => println!("  collection.log: {e}"),
        (None, None) => println!("  collection.log: not found - no reference hashes"),
    }
    if verify {
        println!(
            "  Verification: --verify - files listed in collection.log are re-hashed and compared\n  \
             {:14}before upload, and checked against S3's checksum after; others are not verified",
            ""
        );
    } else {
        println!(
            "  Verification: off - no hashes are compared (use --verify to check against\n  \
             {:14}collection.log); S3's checksums are recorded in {}",
            "",
            plan::REPORT_FILE
        );
    }
    if let Some(s) = &p.existing_state {
        let done = s.files.iter().filter(|f| report::is_finished(f)).count();
        println!(
            "  Resume state: {} ({} of {} recorded files already uploaded)",
            plan::STATE_FILE,
            done,
            s.files.len()
        );
    }
    if !p.issues.is_empty() {
        println!("  Not uploadable: {} entries (see below)", p.issues.len());
    }

    if verbose_list {
        println!();
        println!(
            "  {:<10} {:>12}  {:<28} {:<15} KEY",
            "MODE", "SIZE", "PARTS", "SHA-256 REF"
        );
        for f in &p.files {
            let key = plan::object_key(&d.prefix, &p.folder_name, &f.relative);
            let parts = match part_plan(f, p.existing_state.as_ref()) {
                Some((ps, n)) => format!("{n} x {}", human_bytes(ps)),
                None => "1".into(),
            };
            let reference = match &p.collection_log {
                Some(l) if collog::lookup(l, &f.relative).is_some() => "collection_log",
                _ => "none",
            };
            println!(
                "  {:<10} {:>12}  {:<28} {:<15} {}",
                Mode::for_size(f.size).as_str(),
                human_bytes(f.size),
                parts,
                reference,
                key
            );
        }
    }
    for i in &p.issues {
        println!("  ! {}: {}", i.relative, i.reason);
    }
}

async fn run_upload(cli: Cli, prep: Prepared, started: Times) -> Result<i32> {
    let log = std::sync::Arc::new(UploadLog::open(&prep.source));
    watch_ctrl_c(std::sync::Arc::clone(&log));
    let dest = prep.destination.clone();
    let d = &dest;
    log.line(&format!(
        "START     washi-upload {} on host {}",
        env!("CARGO_PKG_VERSION"),
        report::hostname()
    ));
    log.line(&format!(
        "DEST      s3://{}/{}  region={}  endpoint={}",
        d.bucket,
        plan::object_key(&d.prefix, &prep.folder_name, ""),
        d.region,
        d.endpoint.as_deref().unwrap_or("(AWS default)")
    ));
    log.line(if cli.verify {
        "VERIFY    on: files with a collection.log hash are compared with it and with S3's checksum"
    } else {
        "VERIFY    off: no hash comparison (S3's checksums are recorded)"
    });
    let mut ctx = RunCtx {
        cli,
        prep,
        started,
        log: &log,
        auth_kind: None,
        checks: None,
    };

    // ── Credentials ───────────────────────────────────────────────────────────
    println!("\n  Resolving credentials ...");
    let resolved = match auth::resolve(
        &ctx.cli.region,
        ctx.cli.profile.as_deref(),
        ctx.cli.endpoint.as_deref(),
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            log.line(&format!("ERROR     credentials: {e:#}"));
            eprintln!("\nError: {e:#}");
            return Ok(ctx.finish_fatal(None, Some(format!("credentials: {e:#}"))));
        }
    };
    ctx.auth_kind = Some(resolved.kind);
    log.line(&format!(
        "AUTH      method={}{}",
        resolved.kind.as_str(),
        ctx.cli
            .profile
            .as_deref()
            .map(|p| format!(" profile={p}"))
            .unwrap_or_default()
    ));
    println!("  Credentials: {}", resolved.kind.as_str());
    let client = resolved.client;

    // ── Bucket pre-checks ────────────────────────────────────────────────────
    let checks = match bucket_checks(&client, &d.bucket, ctx.cli.strict).await {
        Ok(c) => c,
        Err(e) => {
            log.line(&format!("ERROR     {e}"));
            auth_stop_message(&e);
            return Ok(ctx.finish_fatal(None, Some(e.to_string())));
        }
    };
    log.line(&format!(
        "CHECK     versioning={} object_lock={} strict={}",
        checks.versioning,
        match checks.object_lock_enabled {
            Some(true) => "enabled",
            Some(false) => "not configured",
            None => "unknown",
        },
        checks.strict
    ));
    println!(
        "  Bucket      : versioning={}, object lock={}",
        checks.versioning,
        match checks.object_lock_enabled {
            Some(true) => "enabled",
            Some(false) => "not configured",
            None => "unknown",
        }
    );
    for w in &checks.warnings {
        log.line(&format!("WARN      {w}"));
        println!("  warning: {w}");
    }
    let lacking = checks.versioning != "Enabled" || checks.object_lock_enabled != Some(true);
    ctx.checks = Some(checks);
    if ctx.cli.strict && lacking {
        let msg = "--strict: the bucket must have Versioning enabled and Object Lock configured; \
                   nothing was uploaded";
        log.line(&format!("ERROR     {msg}"));
        eprintln!("\nError: {msg}");
        return Ok(ctx.finish_fatal(None, Some(msg.into())));
    }

    // ── State ─────────────────────────────────────────────────────────────────
    let mut st = ctx
        .prep
        .existing_state
        .take()
        .unwrap_or_else(|| UploadState::new(ctx.prep.destination.clone()));
    for f in &ctx.prep.files {
        let key = plan::object_key(&d.prefix, &ctx.prep.folder_name, &f.relative);
        match st.find(&f.relative) {
            Some(i) => {
                // Size is re-checked against the record during processing.
                st.files[i].key = key;
            }
            None => st.files.push(FileState {
                relative_path: f.relative.clone(),
                key,
                size: f.size,
                sha256_expected: None,
                sha256_source: None,
                mode: Mode::for_size(f.size).as_str().into(),
                status: Status::Pending,
                s3_checksum_sha256: None,
                s3_checksum_type: None,
                version_id: None,
                verification: None,
                multipart: None,
                error: None,
            }),
        }
    }
    st.files
        .sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    let mut engine = Engine::new(
        client.clone(),
        d.bucket.clone(),
        ctx.prep.source.clone(),
        &log,
        ctx.cli.verify,
    );
    if let Err(e) = engine.save(&mut st) {
        eprintln!("\nError: {e}");
        return Ok(ctx.finish_fatal(None, Some(e.to_string())));
    }

    // ── Files ─────────────────────────────────────────────────────────────────
    let present: std::collections::HashSet<&str> =
        ctx.prep.files.iter().map(|f| f.relative.as_str()).collect();
    let n = ctx.prep.files.len();
    let mut fatal: Option<Fatal> = None;
    for (idx, lf) in ctx.prep.files.iter().enumerate() {
        let i = st.find(&lf.relative).expect("record exists");
        // A file whose size differs from its record starts over at the new
        // size. Whether that is acceptable is decided against collection.log
        // (with --verify), not against an earlier run.
        if st.files[i].size != lf.size {
            let f = &mut st.files[i];
            if f.status != Status::Pending {
                log.line(&format!(
                    "WARN      {}  size changed since previous run ({} -> {}); starting over",
                    lf.relative, f.size, lf.size
                ));
            }
            f.size = lf.size;
            f.mode = Mode::for_size(lf.size).as_str().into();
            f.status = Status::Ready;
            f.multipart = None;
            f.verification = None;
            f.s3_checksum_sha256 = None;
            f.s3_checksum_type = None;
            f.version_id = None;
            f.error = None;
        }
        println!(
            "[{:>5}/{n}] {}  {}{}",
            idx + 1,
            lf.relative,
            human_bytes(lf.size),
            match part_plan(lf, Some(&st)) {
                Some((_, p)) => format!("  ({p} parts)"),
                None => String::new(),
            }
        );
        let reference = ctx
            .prep
            .collection_log
            .as_ref()
            .and_then(|l| collog::lookup(l, &lf.relative));
        match engine.process(&mut st, i, reference).await {
            Ok(()) => {}
            Err(e) if !e.stops_run() => {}
            Err(e) => {
                fatal = Some(e);
                break;
            }
        }
        let f = &st.files[i];
        match f.status {
            Status::Verified => println!(
                "            verified ({})",
                f.verification.as_deref().unwrap_or("-")
            ),
            Status::Uploaded if f.error.is_none() => println!(
                "            uploaded{}",
                if ctx.cli.verify && f.sha256_source != Some(state::HashSource::CollectionLog) {
                    " (no collection.log hash - not verified)"
                } else {
                    ""
                }
            ),
            _ => {
                if let Some(e) = &f.error {
                    println!("            {}: {e}", status_word(f.status));
                }
            }
        }
    }
    // Files recorded earlier but gone from disk.
    if fatal.is_none() {
        for f in st.files.iter_mut() {
            if !present.contains(f.relative_path.as_str()) && f.status != Status::Failed {
                let why = "local file missing (recorded in upload-state.json)".to_string();
                log.line(&format!("FAILED    {}  reason: {why}", f.relative_path));
                f.status = Status::Failed;
                f.error = Some(why);
            }
        }
    }
    let _ = engine.save(&mut st);

    match fatal {
        Some(Fatal::S3(e)) => {
            auth_stop_message(&e);
            let any_done = st.files.iter().any(report::is_finished);
            let code = if e.class == s3::ErrClass::AccessDenied && any_done {
                2
            } else {
                1
            };
            Ok(ctx.finish_fatal_with(Some(&st), Some(e.to_string()), code))
        }
        Some(Fatal::State(e)) => {
            eprintln!("\nError: cannot save {}: {e:#}", plan::STATE_FILE);
            Ok(ctx.finish_fatal(Some(&st), Some(format!("state: {e:#}"))))
        }
        None => Ok(ctx.finish(&st, &client).await),
    }
}

/// On Ctrl+C (SIGINT on Unix, CTRL_C_EVENT on Windows), mark upload.log and
/// exit with 130, as an unhandled SIGINT would. The handler first waits for
/// any upload-state.json save in progress to finish and keeps new ones from
/// starting, so the state file is left exactly as the last completed save
/// wrote it; resume works from it as before. Not covered: signals that cannot
/// be caught (SIGKILL, power loss), SIGTERM/SIGHUP, and on Windows
/// CTRL_BREAK or closing the console window.
fn watch_ctrl_c(log: std::sync::Arc<UploadLog>) {
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_err() {
            return; // could not listen: Ctrl+C keeps its default behaviour
        }
        // Blocking waits (save lock, log lock, fsync): off the async workers.
        let _ = tokio::task::spawn_blocking(move || {
            let _saves = state::hold_saves();
            let _log = log.last_line(uplog::INTERRUPTED_MSG);
            eprintln!(
                "\n  Interrupted (Ctrl+C). Progress so far, if any, is in {}: run the same\n  \
                 command again to resume.",
                plan::STATE_FILE
            );
            std::process::exit(130);
        })
        .await;
    });
}

fn status_word(s: Status) -> &'static str {
    match s {
        Status::Failed => "FAILED",
        Status::Uploaded => "UNVERIFIED",
        _ => "INCOMPLETE",
    }
}

fn auth_stop_message(e: &s3::S3Error) {
    eprintln!("\nError: {e}");
    match e.class {
        s3::ErrClass::Auth => eprintln!(
            "\n  The credentials were rejected or have expired. Re-authenticate and run the\n  \
             same command again: the upload resumes from {}.",
            plan::STATE_FILE
        ),
        s3::ErrClass::AccessDenied => eprintln!(
            "\n  Access denied: these credentials lack permission for the bucket/prefix\n  \
             (see README for the required actions). Fix the permissions and run the same\n  \
             command again: the upload resumes from {}.",
            plan::STATE_FILE
        ),
        _ => {}
    }
}

async fn bucket_checks(
    client: &aws_sdk_s3::Client,
    bucket: &str,
    strict: bool,
) -> Result<BucketChecks, s3::S3Error> {
    let mut c = BucketChecks {
        strict,
        ..Default::default()
    };
    match s3::bucket_versioning(client, bucket).await? {
        s3::Probe::Ok(v) => c.versioning = v,
        s3::Probe::Unknown(e) => {
            c.versioning = "unknown".into();
            c.versioning_error = Some(e.to_string());
            c.warnings
                .push(format!("could not check bucket versioning: {e}"));
        }
    }
    match s3::bucket_object_lock(client, bucket).await? {
        s3::Probe::Ok(v) => c.object_lock_enabled = Some(v),
        s3::Probe::Unknown(e) => {
            c.object_lock_error = Some(e.to_string());
            c.warnings
                .push(format!("could not check Object Lock configuration: {e}"));
        }
    }
    if c.versioning_error.is_none() && c.versioning != "Enabled" {
        c.warnings.push(format!(
            "bucket versioning is {}: an object could be overwritten without a trace",
            c.versioning
        ));
    }
    if c.object_lock_enabled == Some(false) {
        c.warnings.push(
            "Object Lock is not configured on the bucket: uploaded objects are not WORM-protected"
                .into(),
        );
    }
    Ok(c)
}

struct RunCtx<'a> {
    cli: Cli,
    prep: Prepared,
    started: Times,
    log: &'a UploadLog,
    auth_kind: Option<auth::AuthKind>,
    checks: Option<BucketChecks>,
}

impl RunCtx<'_> {
    fn build_report(&self, st: Option<&UploadState>, code: i32, fatal: Option<String>) -> Report {
        let verify = self.cli.verify;
        let mut files: Vec<FileEntry> = match st {
            Some(s) => s
                .files
                .iter()
                .map(|f| FileEntry::from_state(f, verify))
                .collect(),
            None => self
                .prep
                .files
                .iter()
                .map(|f| {
                    let mut e = FileEntry::issue(&f.relative, "not processed");
                    e.status = "pending".into();
                    e.size = Some(f.size);
                    e.key = Some(plan::object_key(
                        &self.prep.destination.prefix,
                        &self.prep.folder_name,
                        &f.relative,
                    ));
                    e
                })
                .collect(),
        };
        for i in &self.prep.issues {
            files.push(FileEntry::issue(&i.relative, &i.reason));
        }
        let totals = report::totals(&files);
        let log_info = match &self.prep.collection_log {
            Some(l) => CollectionLogInfo {
                present: true,
                ok_lines: l.ok_lines,
                mapped_entries: l.entries.len(),
                unmapped_lines: l.unmapped_lines,
                note: (l.unmapped_lines > 0).then(|| {
                    format!(
                        "{} [OK] line(s) could not be mapped to this folder and were ignored",
                        l.unmapped_lines
                    )
                }),
            },
            None => CollectionLogInfo {
                present: false,
                ok_lines: 0,
                mapped_entries: 0,
                unmapped_lines: 0,
                note: Some(self.prep.collection_log_error.clone().unwrap_or_else(|| {
                    "collection.log not found in SOURCE_DIR: no file has a reference hash \
                     (sha256_source=none)"
                        .into()
                })),
            },
        };
        Report {
            tool: "washi-upload".into(),
            tool_version: env!("CARGO_PKG_VERSION").into(),
            build_commit: env!("WASHI_BUILD_COMMIT").into(),
            started: self.started.clone(),
            finished: Times::now(),
            host: report::hostname(),
            exit_code: code,
            verify_performed: verify,
            result: match (code, verify) {
                (0, false) => {
                    "complete: all files uploaded (no hash verification; --verify not given)"
                }
                (0, true) => {
                    "complete: all files uploaded; files with a collection.log hash verified"
                }
                (2, _) => "incomplete: some files failed or are not finished; run again to resume",
                _ => "stopped: the run could not proceed",
            }
            .into(),
            fatal_error: fatal,
            destination: self.prep.destination.clone(),
            auth_method: self.auth_kind.map(|k| k.as_str().to_owned()),
            aws_profile: self.cli.profile.clone(),
            bucket_checks: self.checks.clone(),
            collection_log: log_info,
            totals,
            files,
        }
    }

    fn write_report(&self, r: &Report) -> bool {
        let path = self.prep.source.join(plan::REPORT_FILE);
        let res = serde_json::to_vec_pretty(r)
            .map_err(std::io::Error::other)
            .and_then(|mut b| {
                b.push(b'\n');
                std::fs::write(&path, b)
            });
        match res {
            Ok(()) => true,
            Err(e) => {
                eprintln!("warning: cannot write {}: {e}", path.display());
                self.log.line(&format!(
                    "ERROR     cannot write {}: {e}",
                    plan::REPORT_FILE
                ));
                false
            }
        }
    }

    fn finish_fatal(&self, st: Option<&UploadState>, fatal: Option<String>) -> i32 {
        self.finish_fatal_with(st, fatal, 1)
    }

    fn finish_fatal_with(&self, st: Option<&UploadState>, fatal: Option<String>, code: i32) -> i32 {
        let r = self.build_report(st, code, fatal);
        self.write_report(&r);
        self.log.line(&format!(
            "END       exit={code}  {}  (report kept locally only; not uploaded)",
            report::count_fields(&r.totals)
        ));
        self.log.sync();
        print_summary(&r);
        code
    }

    async fn finish(&self, st: &UploadState, client: &aws_sdk_s3::Client) -> i32 {
        let all_ok = st.files.iter().all(report::is_finished) && self.prep.issues.is_empty();
        let code = if all_ok { 0 } else { 2 };
        let r = self.build_report(Some(st), code, None);
        let report_ok = self.write_report(&r);
        self.log.line(&format!(
            "END       exit={code}  {} bytes={}",
            report::count_fields(&r.totals),
            r.totals.bytes_total
        ));
        self.log.sync();
        print_summary(&r);

        // ── Upload the records last ──────────────────────────────────────────
        println!(
            "\n  Uploading {} and {} ...",
            plan::REPORT_FILE,
            plan::UPLOAD_LOG_FILE
        );
        let d = &self.prep.destination;
        let mut records_ok = report_ok;
        for name in [plan::REPORT_FILE, plan::UPLOAD_LOG_FILE] {
            if name == plan::REPORT_FILE && !report_ok {
                continue;
            }
            let key = plan::object_key(&d.prefix, &self.prep.folder_name, name);
            let result = match std::fs::read(self.prep.source.join(name)) {
                Ok(data) => {
                    let sum = resume::b64_digest(&data);
                    match s3::put_object(
                        client,
                        &d.bucket,
                        &key,
                        bytes::Bytes::from(data),
                        Some(&sum),
                    )
                    .await
                    {
                        Ok(p) => {
                            let vid = p
                                .version_id
                                .map(|v| format!(" version_id={v}"))
                                .unwrap_or_default();
                            match p.checksum_sha256 {
                                Some(c) if c == sum => Ok(format!("ok, SHA-256 confirmed{vid}")),
                                Some(c) => Err(format!("S3 returned checksum {c} != {sum}")),
                                None => Ok(format!("ok (S3 returned no checksum){vid}")),
                            }
                        }
                        Err(e) => Err(e.to_string()),
                    }
                }
                Err(e) => Err(format!("cannot read: {e}")),
            };
            match result {
                Ok(msg) => {
                    println!("  {name}: uploaded to s3://{}/{key} ({msg})", d.bucket);
                    self.log.line(&format!(
                        "RECORD    {name} -> s3://{}/{key}  {msg}",
                        d.bucket
                    ));
                }
                Err(msg) => {
                    records_ok = false;
                    eprintln!("  {name}: upload FAILED: {msg}");
                    self.log
                        .line(&format!("RECORD    {name} upload FAILED: {msg}"));
                }
            }
        }
        self.log.sync();
        if !records_ok && code == 0 {
            eprintln!(
                "\n  The data files are uploaded, but the report could not be uploaded. Run the\n  \
                 same command again to upload it."
            );
            return 2;
        }
        code
    }
}

/// The count lines of the console summary. The file categories are the ones
/// upload.log's END line uses (`report::count_fields`): disjoint, adding up to
/// Files. "Uploaded" is uploaded and not verified; "Verified" is uploaded and
/// verified.
fn summary_count_lines(t: &report::Totals, verify: bool) -> Vec<String> {
    vec![
        format!(
            "  Files      : {}  ({})",
            t.files,
            human_bytes(t.bytes_total)
        ),
        format!("  Uploaded   : {}  (not verified)", t.uploaded),
        if verify {
            format!(
                "  Verified   : {}  ({})",
                t.verified,
                human_bytes(t.bytes_verified)
            )
        } else {
            format!("  Verified   : {}  (--verify not given)", t.verified)
        },
        format!("  Failed     : {}", t.failed),
        format!("  Incomplete : {}", t.incomplete),
        format!(
            "  On S3      : {} of {}  (uploaded + verified)",
            human_bytes(t.bytes_uploaded),
            human_bytes(t.bytes_total)
        ),
    ]
}

fn print_summary(r: &Report) {
    let t = &r.totals;
    println!();
    println!("  ── Summary ──────────────────────────────────────────");
    for line in summary_count_lines(t, r.verify_performed) {
        println!("{line}");
    }
    println!(
        "  SHA-256 reference: {} from collection.log, {} none",
        t.sha256_from_collection_log, t.sha256_source_none
    );
    if r.verify_performed {
        if t.sha256_source_none > 0 {
            println!(
                "  Note: {} file(s) have no collection.log hash and were not verified",
                t.sha256_source_none
            );
        }
    } else {
        println!("  Verification: not performed (--verify not given)");
    }
    let partial: Vec<&FileEntry> = r
        .files
        .iter()
        .filter(|f| f.verified && !f.full_object_verified)
        .collect();
    if !partial.is_empty() {
        println!(
            "  Note: {} file(s) verified by part checksums; full-object SHA-256 not available from S3",
            partial.len()
        );
    }
    for f in r
        .files
        .iter()
        .filter(|f| !(f.verified || (f.status == "uploaded" && f.error.is_none())))
    {
        println!(
            "  ! {}  [{}] {}",
            f.relative_path,
            f.status,
            f.error.as_deref().unwrap_or("")
        );
    }
    println!("  Result     : {} (exit {})", r.result, r.exit_code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn verify_flag_is_off_by_default_and_independent_of_strict() {
        let c = Cli::try_parse_from(["washi-upload", "DIR"]).unwrap();
        assert!(!c.verify && !c.strict);
        let c = Cli::try_parse_from(["washi-upload", "DIR", "--verify"]).unwrap();
        assert!(c.verify && !c.strict);
        let c = Cli::try_parse_from(["washi-upload", "DIR", "--strict"]).unwrap();
        assert!(!c.verify && c.strict);
    }

    /// The console summary and upload.log's END line give every category the
    /// same number (real-S3 run S3: console said Uploaded 3, log uploaded=2).
    #[test]
    fn summary_counts_match_end_line() {
        let t = report::Totals {
            files: 5,
            uploaded: 2,
            verified: 1,
            failed: 2,
            incomplete: 0,
            ..Default::default()
        };
        let end = report::count_fields(&t);
        let lines = summary_count_lines(&t, true);
        for (label, key) in [
            ("Files", "files"),
            ("Uploaded", "uploaded"),
            ("Verified", "verified"),
            ("Failed", "failed"),
            ("Incomplete", "incomplete"),
        ] {
            let console: usize = lines
                .iter()
                .find_map(|l| l.trim_start().strip_prefix(label))
                .and_then(|rest| rest.trim_start().strip_prefix(':'))
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|n| n.parse().ok())
                .unwrap_or_else(|| panic!("no {label} line in {lines:?}"));
            let logged: usize = end
                .split_whitespace()
                .find_map(|kv| kv.strip_prefix(&format!("{key}=")))
                .and_then(|n| n.parse().ok())
                .unwrap_or_else(|| panic!("no {key}= in {end}"));
            assert_eq!(console, logged, "{label} vs {key}=");
        }
        // The default run shows Verified as well, so the two never diverge.
        assert!(
            summary_count_lines(&t, false)
                .iter()
                .any(|l| l.contains("Verified   : 1"))
        );
    }

    #[test]
    fn verify_help_mentions_collection_log() {
        let help = Cli::command().render_long_help().to_string();
        let at = help.find("--verify").expect("--verify in help");
        assert!(help[at..].contains("collection.log"));
    }
}
