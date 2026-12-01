# Collected Artifacts

Artifact definitions come in exactly two kinds. See [`artifacts/README.md`](https://github.com/tadmaddad/Washizukami-Collector/blob/main/artifacts/README.md) for the full classification rules.

| | Core | Custom |
| --- | --- | --- |
| Location | `artifacts/core/` | `artifacts/custom/` |
| Shipped | Embedded in `washi.exe` | Sample files in this repository |
| Collected | By default, with no configuration | Only after being loaded via `config.yaml` |
| Maintenance | Continuously verified and maintained | Provided as-is |

## Core Set

Collected by default. This is what you get by double-clicking `washi.exe`.

| Category       | Artifact                                                                                             | Collection Method |
| -------------- | ---------------------------------------------------------------------------------------------------- | ----------------- |
| **EventLogs**  | Security / System / Application Event Log                                                            | NTFS              |
| **Registry**   | SAM / SECURITY / SOFTWARE / SYSTEM hives (incl. transaction logs: .LOG1 / .LOG2)                    | NTFS              |
| **Registry**   | Amcache.hve (incl. .LOG1 / .LOG2)                                                                   | NTFS              |
| **Registry**   | NTUSER.DAT / UsrClass.dat (all users, incl. .LOG1 / .LOG2 and TxR files)                            | NTFS              |
| **NTFS**       | `$MFT` (Master File Table)                                                                           | NTFS              |
| **NTFS**       | `$SECURE:$SDS` (Security Descriptor Stream)                                                          | NTFS + ADS        |
| **NTFS**       | `$UsnJrnl:$J` (USN Journal) — only allocated extents are collected; sparse leading region is skipped | NTFS + ADS        |
| **Filesystem** | Prefetch files (`Prefetch\*.pf`)                                                                     | File              |
| **Filesystem** | Recent files (`Recent\*.lnk`)                                                                        | File              |
| **WMI**        | WMI Repository (OBJECTS.DATA / INDEX.BTR / MAPPING\*.MAP)                                            | NTFS              |
| **SRUM**       | SRUM Database (SRUDB.dat)                                                                            | NTFS              |
| **Web**        | Chrome History                                                                                       | File              |
| **Web**        | Firefox History & Cookies (places.sqlite / cookies.sqlite)                                           | File              |
| **Web**        | IE / Edge WebCache (WebCacheV01.dat)                                                                 | File              |
| **Web**        | Edge History                                                                                         | File              |

> **NTFS + ADS:** Alternate Data Streams are acquired via direct MFT reads. This enables access to streams that cannot be read through normal APIs.

> **All NTFS drives:** Core NTFS metadata artifacts use `%AllNtfsDrives%` and are expanded to every OS-recognized NTFS drive. Non-NTFS drives are skipped automatically.

## Custom Definitions

Not collected by default. Each file under `artifacts/custom/` is already shaped like a `config.yaml`, so you can either copy one next to `washi.exe` and rename it to `config.yaml`, or merge its `artifacts:` entries into an existing `config.yaml`.

| File | Category | Artifact | Why it is not Core |
| --- | --- | --- | --- |
| `custom/paging.yaml` | `Paging` | `pagefile.sys` / `swapfile.sys` / `hiberfil.sys` | Sized in proportion to installed RAM — commonly 20-30 GB together. Valuable, but incompatible with a fast triage default. |
| `custom/browsers-extra.yaml` | `Web` | Brave / Vivaldi / Opera / Yandex history | Chromium derivatives installed only deliberately. |
| `custom/ai-tools.yaml` | `AI Tools` | Claude Code / Codex CLI local data | On-disk layout changes on the tools' own release cycle, and prompt history is unusually privacy-sensitive. |
| `custom/outlook.yaml` | `Mail` | Classic Outlook `.pst` files | The path varies by Outlook edition, display language and OneDrive configuration. |

```powershell
# After copying artifacts\custom\paging.yaml next to washi.exe as config.yaml
washi.exe --dry-run --category Paging   # confirm sizes first
washi.exe --category Paging
```

> Until a Custom definition is loaded this way, its category is unknown to the CLI and `--category` will reject it.
