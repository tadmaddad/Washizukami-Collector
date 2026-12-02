## Requirements

| Item                          | Requirement                                                                    |
| ----------------------------- | ------------------------------------------------------------------------------ |
| **OS**                        | Windows 10 / Windows 11 (x64)                                                  |
| **Privileges**                | Must be run with **Administrator** privileges                                  |
| **Runtime**                   | Not required (statically built — no VC++ Redistributable or MinGW DLLs needed) |
| **Disk Space**                | At least equal to the total size of artifacts to be collected                  |
| **Memory Acquisition Option** | When using `--mem`, place `winpmem*.exe` in the `tools\` folder                |

> **Note:** Because NTFS Raw Read is used, the target volume must be NTFS-formatted. Files on FAT32/exFAT volumes are collected using the standard File collector.

---

## Quick Start — Double-Click Launch

The simplest way to use Washizukami is to **double-click `washi.exe`** in Explorer.

No configuration needed. Just right-click → **Run as administrator**, and collection starts immediately with default settings:

- Collects the entire **Core Set** (see [Collected Artifacts](artifacts.md))
- Output folder: **`HOSTNAME_ALL_YYYYMMDDHHMMSS\`** (created next to `washi.exe`, when NTFS uses `%AllNtfsDrives%`)
- Audit log: **`HOSTNAME_ALL_YYYYMMDDHHMMSS\collection.log`** (with SHA-256 hashes)

The console window stays open after collection completes so you can review the results. Press **Enter** to close it.

For more control — filtering by category, specifying an output directory, generating a ZIP, etc. — use the CLI options described below.
