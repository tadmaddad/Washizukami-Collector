# Customizing Artifact Definitions

The Core Set covers Windows event logs, registry hives, and common filesystem artifacts. By placing a `config.yaml` in the same folder as `washi.exe`, you can narrow collection targets or add Custom artifacts.

**Priority:** CLI flags > `config.yaml` > Core Set (embedded)

## Filters

### `enabled_artifacts`

Whitelist of artifact names to collect. If empty or omitted, all artifacts are collected. Matching is case-insensitive.

<details markdown="1">
<summary>Core Set artifact names</summary>

| Category   | Name                           |
| ---------- | ------------------------------ |
| EventLogs  | `Security Event Log`           |
| EventLogs  | `System Event Log`             |
| EventLogs  | `Application Event Log`        |
| Registry   | `SAM Registry Hive`            |
| Registry   | `SECURITY Registry Hive`       |
| Registry   | `SOFTWARE Registry Hive`       |
| Registry   | `SYSTEM Registry Hive`         |
| Registry   | `Amcache.hve`                  |
| Registry   | `User NTUSER.DAT`              |
| Registry   | `User UsrClass.dat`            |
| NTFS       | `$MFT`                         |
| NTFS       | `$SECURE:$SDS`                 |
| NTFS       | `$UsnJrnl:$J`                  |
| Filesystem | `Prefetch Files`               |
| Filesystem | `Recent LNK Files`             |
| WMI        | `WMI Repository OBJECTS.DATA`  |
| WMI        | `WMI Repository INDEX.BTR`     |
| WMI        | `WMI Repository MAPPING Files` |
| SRUM       | `SRUM Database`                |
| Web        | `Chrome History`               |
| Web        | `Firefox places.sqlite`        |
| Web        | `Firefox cookies.sqlite`       |
| Web        | `IE/Edge WebCacheV01.dat`      |
| Web        | `Edge History`                 |

</details>

### `disabled_categories`

Excludes entire categories from collection. Valid values: `EventLogs` / `Registry` / `NTFS` / `Filesystem` / `WMI` / `SRUM` / `Web` (case-insensitive), plus any category introduced by Custom definitions in the same `config.yaml`.

> **Note:** `disabled_categories` is evaluated **after** `enabled_artifacts`. An artifact explicitly listed in `enabled_artifacts` will still be excluded if its category appears in `disabled_categories`.

## Custom Artifact Definitions

Use the `artifacts` key to add artifacts that are not part of the Core Set. If a custom entry shares the same `name` as a Core artifact, the custom definition takes priority.

Required fields:

| Field         | Description                                                                               |
| ------------- | ----------------------------------------------------------------------------------------- |
| `name`        | Unique display name. Referenced by `enabled_artifacts` in `config.yaml`.                  |
| `category`    | Group name. Also used as the output subfolder name.                                       |
| `target_path` | Path to collect. Supports `%VAR%` environment variables and glob wildcards (`*` and `?`). |
| `method`      | `File` — standard OS copy. `NTFS` — direct MFT read, bypasses file locks.                 |

## Example `config.yaml`

```yaml
# ── Filters ──────────────────────────────────────────────────────────────────
# Collect only these artifacts (comment out to collect all)
enabled_artifacts:
  - "SAM Registry Hive"
  - "Security Event Log"
  - "System Event Log"

# Exclude entire categories
disabled_categories:
  - Filesystem
  - Web

# ── Custom artifact definitions ───────────────────────────────────────────────
artifacts:
  - name: "My Application Log"
    category: "Custom"
    target_path: "C:\\MyApp\\logs\\app.log"
    method: File

  - name: "My Locked DB"
    category: "Custom"
    target_path: "%SystemDrive%\\MyApp\\data\\app.db"
    method: NTFS

  - name: "All XML Configs"
    category: "Custom"
    target_path: "C:\\MyApp\\config\\*.xml"
    method: File
```

## Loading a Custom Definition

Each file under [`artifacts/custom/`](https://github.com/tadmaddad/Washizukami-Collector/tree/main/artifacts/custom/) is already shaped like a `config.yaml`. To use one, copy it next to `washi.exe` and rename it to `config.yaml`, or merge its `artifacts:` entries into an existing `config.yaml`. Then confirm the result with `--dry-run` before collecting for real.

### `custom/paging.yaml` — Paging / hibernation files

`pagefile.sys` and `hiberfil.sys` are sized in proportion to installed RAM, so a 16 GB host commonly yields 20-30 GB in total. They can hold fragments of process memory (credentials, decrypted payloads, network buffers).

> **Size warning:** always run `--dry-run --category Paging` first. On a host with a large amount of RAM these three files alone can exceed the free space on the collection target.
>
> `hiberfil.sys` is absent when hibernation is disabled (`powercfg /h off`), and `swapfile.sys` is absent when no Store apps have been run.

### `custom/browsers-extra.yaml` — Chromium-derivative browsers

Brave, Vivaldi, Opera and Yandex. These entries use `category: Web`, so they are collected together with the Core browser artifacts and land in the same `Web\` output subtree. Each `History` file is a SQLite database readable with the same tooling used for Chrome.

### `custom/ai-tools.yaml` — Claude Code / Codex CLI

[Claude Code](https://claude.ai/code) stores its local data under `%USERPROFILE%\.claude\`, and [Codex CLI](https://github.com/openai/codex) under `%USERPROFILE%\.codex\`.

| Path | Contents |
| ---- | -------- |
| `.claude\history.jsonl` | Full record of all prompt inputs entered by the user |
| `.claude\paste-cache\*` | Large text pastes stored externally to keep `history.jsonl` compact |
| `.claude\image-cache\*` | Large image pastes (same reason as paste-cache) |
| `.claude\file-history\*` | Pre-edit snapshots of files modified by Claude Code |
| `.codex\history.jsonl` | Prompt history: prompt text, session ID, timestamp |
| `.codex\sessions\**\rollout-*.jsonl` | Per-session event log: session metadata, user/agent messages, reasoning, tool calls and results, task state, token usage, context compaction, errors |
| `.codex\attachments\**\*` | Files attached to a Codex CLI session |

All entries use `method: NTFS` because these tools may be running and holding file locks during collection — Codex CLI in particular appends to its rollout logs continuously throughout a session.

> **Why `**`?** Codex writes rollout logs into a dated tree (`sessions\YYYY\MM\DD\`). A fixed number of single-level `*` wildcards would silently miss files, so `**` recursive descent is required. Note that a *trailing* bare `**` matches directories only — write `**\*` to sweep every file in a subtree.
>
> **Not collected:** credentials (`auth.json`), configuration (`config.toml`), environment files, shell snapshots, SQLite databases, and internal caches are deliberately excluded from these definitions.
>
> **Note on `image-cache`:** if you have never pasted an image into Claude Code, the directory does not exist and will show `⚠ NO MATCH` in dry-run output — this is expected.

### `custom/outlook.yaml` — Classic Outlook `.pst` files

Classic Outlook (not the New Outlook app) stores `.pst` files in a location that varies by Outlook edition, Windows display language and OneDrive configuration. The shipped definition covers **Japanese Windows with OneDrive enabled**:

```
C:\Users\<username>\OneDrive\ドキュメント\Outlook ファイル\*.pst
```

Adjust `target_path` for other layouts, and verify with `--dry-run` before relying on it.

> **Why `method: NTFS`?** Classic Outlook holds an exclusive lock on `.pst` files while running. Using NTFS raw read bypasses the lock and allows collection without closing Outlook.
>
> **Size warning:** `.pst` files can be several GB. Run `--dry-run` first to check sizes before collecting.
