# Usage

## Artifact Collection Mode (Default)

```
washi.exe [OPTIONS]

Options:
  -o, --output <DIR>               Output directory
                                   [Default: <executable folder>\<COMPUTERNAME>_<SOURCE>_<YYYYMMDDHHMMSS>]
                                   Default naming uses SOURCE=ALL in all-drive mode, or SOURCE=C in
                                   legacy single-drive mode.
  -c, --category <CATEGORY>        Filter by category (repeatable, case-insensitive).
                                   Without prefix: collect only these categories.
                                   With '!' prefix: exclude these categories.
                                   Available: EventLogs, Registry, NTFS, Filesystem, WMI, SRUM, Web
                                   Custom definitions loaded via config.yaml add their own categories.
      --dry-run                    Display path resolution results only (no files are collected)
      --zip                        Generate a ZIP archive after collection
      --mem                        Capture memory dump with tools\winpmem*.exe (runs before collection)
      --no-mem-hash                With --mem: skip the SHA-256 of memory.dmp (the log records that it was skipped)
      --vss                        Collect from all discovered Volume Shadow Copy snapshots
                                   and always include the live volume.
      --volume <LETTER>            Override the source drive letter for all artifact collection.
                                   Useful when running washi.exe from a USB drive (e.g., D:) and
                                   targeting the system drive (C:) — default behavior collects from C:.
                                   Use --volume D to collect artifacts from D: instead.
                                   When NTFS artifacts use %AllNtfsDrives%, --volume takes precedence
                                   and forces collection from only the specified drive.
  -v, --verbose                    Show every collected file instead of one summary line per category
      --allow-same-volume-output   Write the output even when the output directory is on a volume
                                   that is being collected (stops before writing by default)
  -h, --help
  -V, --version
```

## YARA Scan Mode

```
washi.exe scan [OPTIONS] --rules <FILE> --output <DIR>

Options:
      --yara-path <PATH>           Path to YARA-X engine (yr.exe) [Default: ./tools/yr.exe]
      --rules <FILE>               Path to YARA rules file (required)
      --output <DIR>               Output directory for scan results (required)
      --allow-same-volume-output   Write the results even when the output directory is on a volume the scan reads
  -h, --help
```

**Prerequisites:** Place [YARA-X](https://github.com/VirusTotal/yara-x) (`yr.exe`) in the `tools\` folder alongside `washi.exe`, or specify its path with `--yara-path`.

### How it works

The scan mode targets executable paths registered in Windows **persistence mechanisms** — locations the OS uses to automatically launch programs. These are common hiding spots for malware that needs to survive reboots.

**Step 1 — Collect persistence targets**

Washi automatically enumerates the following sources and extracts the executable paths:

| Source                                               | What it covers                                                        |
| ---------------------------------------------------- | --------------------------------------------------------------------- |
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` | Programs launched at login for **all users** (system-wide)            |
| `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` | Programs launched at login for the **current user** only              |
| `C:\Windows\System32\Tasks` (Task Scheduler XML)     | Scheduled tasks — programs triggered by time, events, or system state |

For Run key entries, argument strings are stripped (e.g., `"C:\App\tool.exe" --silent` → `C:\App\tool.exe`) and environment variables are expanded (`%SystemRoot%` → `C:\Windows`). Entries without an absolute path (bare filenames like `sc.exe`) are skipped with a warning since they cannot be reliably located on disk.

**Step 2 — Scan with YARA-X**

Collected paths are written to a temporary list file and passed to `yr.exe` via `--scan-list`. yr.exe scans each file's content against your YARA rules.

**Step 3 — Archive matches**

Files that triggered a YARA rule are copied into `infected.zip` in the output directory. The audit log (`collection.log`) records every match with the rule name and file path.

### Sample output

```
·  Collecting persistence targets…
⚠  Not an absolute path: sc.exe              ← skipped (no absolute path)
·  48 target(s) to scan
·  Running YARA scan…
⚠  C:\Users\Public\malware.exe  —  Detect_Mimikatz
────────────────────────────────────────────────────
⚠  Scan complete  ·  1 of 48 target(s) matched
   Archive  E:\scan_out\infected.zip
```

## Confirmation Prompt

Before starting collection or a YARA scan, washi.exe displays a confirmation prompt:

```
[?] Start collection? [y/N]:
```

Type `y` or `yes` (case-insensitive) to proceed. Any other input, pressing Enter alone, or Ctrl+C will abort. `--dry-run` skips the prompt since no files are written.

## Examples

```powershell
# Collect all artifacts (with audit log)
washi.exe

# Generate a ZIP archive after collection
washi.exe --zip

# Capture memory dump → Collect all artifacts → Generate ZIP
washi.exe --mem --zip

# Collect Registry and EventLogs only
washi.exe --category Registry --category EventLogs

# Collect everything except EventLogs and WMI
washi.exe --category '!EventLogs' --category '!WMI'

# Show every collected file (verbose output)
washi.exe --verbose

# Collect from all discovered Volume Shadow Copy snapshots + live volume
washi.exe --vss

# Verify collection targets (no files are written)
washi.exe --dry-run

# Specify output directory
washi.exe --output D:\evidence\case001 --zip

# Collect from a different drive (e.g., forensic target mounted as D:)
washi.exe --volume D --output E:\evidence\case001

# Dry-run with VSS path expansion
washi.exe --vss --dry-run

# YARA scan (scan persistence paths and collect detected files into infected.zip)
washi.exe scan --rules C:\rules\malware.yar --output E:\scan_out
```

---

## Output Structure

```
<executable folder>\
├── HOSTNAME_ALL_YYYYMMDDHHMMSS\  ← Output folder (created next to washi.exe)
│   ├── collection.log          ← Audit log (timestamps, SHA-256, collection method)
│   ├── memory.dmp              ← Memory dump (only when --mem is specified)
│   ├── EventLogs\
│   │   ├── C\
│   │   │   ├── Windows\System32\winevt\Logs\Security.evtx
│   │   │   └── ...
│   ├── Registry\
│   │   ├── C\
│   │   │   ├── Windows\System32\config\SAM
│   │   │   └── ...
│   ├── NTFS\
│   │   ├── C\
│   │   │   ├── $MFT
│   │   │   ├── $Secure_SDS     ← $SECURE:$SDS stream
│   │   │   └── $UsnJrnl_J      ← $UsnJrnl:$J stream
│   │   └── D\
│   │       └── ...             ← additional NTFS drives when present
│   ├── Filesystem\
│   │   ├── C\
│   │   │   └── ...
│   │   └── D\
│   │       └── ...
│   ├── WMI\
│   │   └── C\
│   │       └── ...
│   ├── SRUM\
│   │   └── C\
│   │       └── Windows\System32\sru\SRUDB.dat
│   └── Web\
│        └── C\
│            └── ...
└── HOSTNAME_ALL_YYYYMMDDHHMMSS.zip ← ZIP archive (only when --zip is specified)
```

### Audit Log Format

```
[2026-03-21T10:29:58+0900] [INFO ] [run         ] Run started: 2026-03-21T10:29:58+09:00
[2026-03-21T10:29:58+0900] [INFO ] [run         ] Tool: washi 0.9.0
[2026-03-21T10:29:58+0900] [INFO ] [run         ] Build commit: 0123456789ab
[2026-03-21T10:29:58+0900] [INFO ] [run         ] Build target: x86_64-pc-windows-gnu
[2026-03-21T10:29:58+0900] [INFO ] [run         ] Host: HOSTNAME
[2026-03-21T10:29:58+0900] [INFO ] [run         ] OS: Windows 11 Pro 24H2 (build 26100.2314)
[2026-03-21T10:29:58+0900] [INFO ] [run         ] Administrator: yes
[2026-03-21T10:29:58+0900] [INFO ] [run         ] Mode: collect
[2026-03-21T10:29:58+0900] [INFO ] [run         ] Categories: all (no --category)
[2026-03-21T10:29:58+0900] [INFO ] [run         ] Options: zip=no mem=yes no-mem-hash=no vss=no volume=(not set) verbose=no allow-same-volume-output=no
[2026-03-21T10:29:58+0900] [INFO ] [run         ] Output: E:\washi\HOSTNAME_ALL_20260321102958 (default)
[2026-03-21T10:29:58+0900] [INFO ] [run         ] Config file: E:\washi\config.yaml (SHA256: abcd1234...)
[2026-03-21T10:29:58+0900] [INFO ] [run         ] Artifact definitions: 45
[2026-03-21T10:29:58+0900] [TOOL ] [winpmem_x64 ] Starting: tools\winpmem_x64.exe -> HOSTNAME_ALL_20260321102958\memory.dmp
[2026-03-21T10:29:59+0900] [TOOL ] [winpmem_x64 ] Success (exit 0): tools\winpmem_x64.exe
[2026-03-21T10:29:59+0900] [OK   ] [winpmem_x64 ] physical memory -> HOSTNAME_ALL_20260321102958\memory.dmp (17179869184 bytes, SHA256: abcd1234...)
[2026-03-21T10:30:00+0900] [OK   ] [NTFS        ] C:\Windows\System32\config\SAM -> HOSTNAME_ALL_20260418120000\Registry\C\Windows\System32\config\SAM (262144 bytes, SHA256: abcd1234...)
[2026-03-21T10:30:01+0900] [SKIP ] [-           ] C:\path\missing — file not found
[2026-03-21T10:30:01+0900] [SKIP ] [network     ] \\fileserver\share\app.log — unverified: network path (UNC), not opened (source: artifact 'App Log' [Custom])
[2026-03-21T10:30:02+0900] [FAIL ] [-           ] C:\path\locked — <error>
[2026-03-21T10:30:10+0900] [INFO ] [-           ] Complete — OK: 141  Skipped: 1  Failed: 0
[2026-03-21T10:30:10+0900] [INFO ] [run         ] Run finished: 2026-03-21T10:30:10+09:00 (elapsed 12.0 s)

# When running washi.exe scan
[2026-03-23T11:00:00+0900] [SCAN ] [yr          ] Starting scan — engine: ./tools/yr.exe  rules: malware.yar  targets: 59  network paths not opened: 0
[2026-03-23T11:00:02+0900] [MATCH] [yara        ] C:\Windows\System32\notepad.exe — test_notepad
[2026-03-23T11:00:02+0900] [SCAN ] [zip         ] C:\Windows\System32\notepad.exe -> infected.zip:C/Windows/System32/notepad.exe
[2026-03-23T11:00:02+0900] [SCAN ] [-           ] Complete — matched: 1  archive: scan_out\infected.zip
```

### Run Record

`collection.log` starts with the conditions of the run (`[INFO ] [run         ]` lines), so that a collection can be explained from its log alone:

| Item | Content |
| ---- | ------- |
| `Run started` | Start time with time zone |
| `Tool` / `Build commit` / `Build target` | Version, short hash of the source commit and target of this `washi.exe`. `-dirty` after the hash means the tracked files had uncommitted changes when it was built; `unknown` means it was built without git or outside a checkout |
| `Host` / `OS` / `Administrator` | `COMPUTERNAME`, Windows version and build, whether washi ran elevated |
| `Mode` / `Categories` / `Options` / `Output` | `collect` or `scan`, the `--category` selection, the main options and the output directory |
| `Config file` | Path and SHA-256 of the `config.yaml` that was used, or `none` |
| `Artifact definitions` | Number of definitions selected |

The last line is `Run finished` with the end time and the elapsed time. A log without it belongs to a run that was interrupted. With `--zip`, a `Collection finished (ZIP follows)` line is written before the ZIP is made: the log copy inside the ZIP ends there. `scan` writes the same record without the collection-only items. The command line is not copied as it is; only the items above are recorded.

### Network Paths

washi never opens an input path that is on the network: a UNC path (`\\server\share\...`) or a drive letter mapped to a network share. This applies to collection targets (including paths written in `config.yaml` and environment variables that expand to a network location), `--dry-run`, `%AllNtfsDrives%` drive discovery and YARA scan targets. Such a path is skipped and recorded in `collection.log` as unverified (`[SKIP ] [network     ] ... not opened`), and the summary shows how many of the skips were network paths.

The output directory (`-o` / `scan --output`) may be a network share: it is allowed and recorded as a warning.

Entry names in `infected.zip` are built from each file's path without `.` / `..`, root or drive colon (`C:\Windows\x.exe` → `C/Windows/x.exe`); a duplicate name gets a `~2` suffix. Every file → entry mapping is recorded in `collection.log`.

### ZIP Output

`--zip` and `infected.zip` are written as a stream, so memory use does not grow with the file size, and files larger than 4 GiB are supported, including `memory.dmp` from `--mem`.

If a file cannot be read, it is left out of the ZIP and the remaining files are still added. If the ZIP itself cannot be written (for example, the disk is full), nothing more is added. In both cases the ZIP is kept, and `collection.log` records the file and the reason as `[FAIL ] [zip         ]`, followed by a line saying `ZIP is incomplete`. With `--zip`, washi then ends with exit code 1; the collected files in the output folder are not affected. Check the `collection.log` in the output folder, not the copy inside the ZIP: that copy is made before the ZIP is finished.

### Output Folder Safety

Output folder, category and file names that contain characters Windows does not allow in a name (such as `\ / : * ? " < > |`), reserved device names (`CON`, `NUL`, `COM1`, ...) or trailing dots and spaces are converted (for example `:` → `_`, `CON` → `_CON`) and collection continues. Ordinary names are not changed. The conversion is recorded in `collection.log`: a `[WARN ]` line for a converted `COMPUTERNAME` or category name, and the usual `[OK   ]` line (`source -> destination`) for each file.

Write the output to an external disk or another volume. The volume of the output directory is automatically left out of `%AllNtfsDrives%` (used by the NTFS artifacts), so an NTFS-formatted external disk is not collected; this is shown on screen and recorded in `collection.log` (`Output volume E: excluded from %AllNtfsDrives% collection targets`). When a target you name explicitly (`--volume` or a concrete `target_path` in `config.yaml`) is on the same volume as the output directory (for example `-o C:\Evidence` while collecting `C:`), washi stops before writing anything. `--allow-same-volume-output` allows it explicitly: the output volume is then collected as well (also through `%AllNtfsDrives%`) and the same-volume output is recorded as a warning in `collection.log`. `--dry-run` only shows these messages. An output directory on a network share is not affected by this check.

---

## Memory Acquisition (WinPmem Integration)

Using the `--mem` option, you can capture a memory dump with [WinPmem](https://github.com/Velocidex/WinPmem) before artifact collection begins.

1. Download `winpmem_x64.exe` from the [WinPmem Releases page](https://github.com/Velocidex/WinPmem/releases)
2. Place it in the `tools\` folder alongside `washi.exe`
3. Run with the `--mem` flag

```
(Directory layout)
washi.exe
tools\
└── winpmem_x64.exe
```

> If `tools\winpmem*.exe` is not found, a warning is logged and artifact collection proceeds without memory acquisition.

washi then computes the SHA-256 of `memory.dmp` and records it in `collection.log` as an `[OK   ]` line. The file is read once more for this, in fixed-size blocks, so it takes extra time for a large dump but memory use does not grow with its size. The hash is recorded before artifact collection and before `--zip`, so the log copy inside the ZIP contains it as well. The dump is not counted in the `Complete — OK: ...` line.

Use `--no-mem-hash` to skip the hash. `collection.log` always says why there is no hash: skipped by `--no-mem-hash`, no `winpmem*.exe`, no `memory.dmp` written, or a read error. None of these stops the collection. If winpmem ends with an error code but leaves a `memory.dmp`, its hash is recorded in a `[WARN ]` line saying that the dump may be incomplete.
