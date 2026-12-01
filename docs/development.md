## Building from Source

**Prerequisites:**

- Rust stable toolchain (`x86_64-pc-windows-gnu`)
- MSYS2 + MinGW-w64 (GNU linker)

```powershell
git clone https://github.com/tadmaddad/Washizukami-Collector.git
cd Washizukami-Collector
cargo build --release
```

---

## Roadmap

The following feature enhancements are currently planned or under consideration. Implementation order is undecided.

### YARA Scan Enhancements

The `scan` subcommand was implemented in v0.4.0. The following enhancements are being considered:

- `--target` option for scanning arbitrary directories
- Password protection for `infected.zip` (AES-256) — currently unimplemented due to build environment constraints
- Expanded scan targets (Startup folders, service registration paths, etc.)

### Email Client Artifacts

#### Microsoft Outlook `.pst` — available now as a Custom definition

Classic Outlook `.pst` collection is already supported via [`artifacts/custom/outlook.yaml`](https://github.com/tadmaddad/Washizukami-Collector/blob/main/artifacts/custom/outlook.yaml). See [`custom/outlook.yaml` — Classic Outlook `.pst` files](customizing.md#customoutlookyaml-classic-outlook-pst-files) for details.

#### Planned Custom definitions

The following are planned as future Custom definitions:

| Client                  | Target Files                                                      |
| ----------------------- | ----------------------------------------------------------------- |
| **Microsoft Outlook**   | `.ost` files, attachment cache                                    |
| **Mozilla Thunderbird** | Mailboxes (`*.msf` / `INBOX`), address books, configuration files |

Since email data tends to be large, optimizations such as date-range filtering and differential collection are also being considered.

---

## Bug Fixes

### v0.6.1 — `$UsnJrnl:$J` sparse file over-collection

**Symptom:** The collected `$UsnJrnl:$J` was as large as the journal's full logical size (10 GB+) rather than the actual records size.

**Root cause:** `$UsnJrnl:$J` is a sparse file. Windows manages the USN Journal as a circular buffer: older records are deallocated, leaving a large sparse region (virtual zeros with no on-disk storage) at the beginning, and only the tail contains actual USN records. The previous implementation read the entire logical stream including sparse regions, which the ntfs crate fills with zeros, producing a file equal to the journal's maximum logical size.

**Fix:** `NtfsNonResidentAttributeValue::data_runs()` is now iterated directly. Sparse data runs (where `data_position()` returns `None`) are skipped without writing zeros. Only the allocated extents are written to the output file.

---

## AI-Assisted Development

Design decisions, review, and final judgement on this project rest with its maintainer. AI assistants are used as development tools, and this section is here for transparency about that.

- **Claude Code** — Repository-level implementation: Rust code changes, refactoring, tests, and Git / GitHub workflow execution.
- **ChatGPT** — Roadmap planning, architecture and design discussion, critical review, task decomposition, release planning, and working out design principles and project direction.

Every change is reviewed and accepted by the maintainer before it lands.

---

## License

Copyright (C) 2026 tadmaddad - Jawfish Lab

This software is released as open source under the GNU Affero General Public License v3.0 (AGPL-3.0).

---

## Libraries & Tools Used

- [ntfs](https://github.com/ColinFinck/ntfs) by Colin Finck — Pure Rust NTFS parser enabling direct MFT access
- [WinPmem](https://github.com/Velocidex/WinPmem) by Velocidex — Windows memory acquisition tool
