# washi-upload 0.1.0-beta.1 (Beta) — draft release notes

> Draft for the GitHub Release body. The maintainer publishes it.

## Overview

`washi-upload` is a new **companion tool** for Washizukami. It uploads a
collection output folder to Amazon S3: you collect offline on the target,
move the disk to a trusted machine, and upload from there. The collector
`washi.exe` is unchanged.

This is a **beta** for testers, released alongside the 2026-12-07 community
event. Feedback is very welcome.

## What's included

- `washi-upload-0.1.0-beta.1.zip`
  - `washi-upload.exe`: a single Windows x64 binary with no DLLs to install,
    and no administrator rights needed.
  - `README-beta.md`: a short guide.

Highlights:

- Mirrors the folder file by file to `[<prefix>/]<folder>/<relative path>`.
- Checks each file's SHA-256 against `collection.log`. Changed files are
  **never** uploaded silently.
- Attaches SHA-256 checksums to every upload, reads them back from S3
  afterwards, and records how each file was verified.
- Resumes after interruption from `upload-state.json`: verified files are
  skipped, and multipart uploads continue from the parts already in S3.
- Uploads `upload-report.json` and `upload.log` last. The S3 copy of the
  report is the authoritative record.
- Checks the bucket's Versioning and Object Lock settings, warning by default
  or stopping with `--strict`.
- Never saves credentials. Uses the AWS standard chain, with an interactive
  prompt as fallback.

## Usage summary

```powershell
# Preview (no network, nothing written)
washi-upload.exe E:\HOSTNAME_ALL_20261203103000 --bucket my-evidence --prefix cases/2026-INC-0142 --dry-run

# Upload
washi-upload.exe E:\HOSTNAME_ALL_20261203103000 --bucket my-evidence --prefix cases/2026-INC-0142
```

Exit codes: `0` means all verified. `1` means the run could not proceed.
`2` means some files are incomplete; run the same command again to resume.
Full documentation:
[docs/washi-upload.md](https://github.com/tadmaddad/Washizukami-Collector/blob/main/docs/washi-upload.md).

## Known limitations

- Not implemented: presigned URLs, generated or embedded configurations, a
  collect-and-upload kit mode, and settings files.
- No local deletion after upload.
- No retention on objects, and no bucket creation or bucket configuration.
- Multipart uploads (32 MiB and over) on AWS are expected to be verified
  through COMPOSITE part checksums, not a full-object SHA-256. This is
  reported as "Full-object verification not performed (part verification used
  instead)".
- Each run re-hashes every file. Do not run two instances on the same folder.
  Sized for collections of up to a few tens of GB.

## For testers

We'd especially like to hear about:

- Uploads to real AWS S3: the `verification` values in `upload-report.json`
  for both small and large files.
- Resuming after you pull the network cable, kill the process, or let
  credentials expire.
- Buckets with and without Object Lock and Versioning, with and without
  `--strict`.
- Collections from different drive letters or machines: check that
  `collection.log` is matched (`sha256_source: collection_log`).

Please report through
[Issues](https://github.com/tadmaddad/Washizukami-Collector/issues) or
[Discussions](https://github.com/tadmaddad/Washizukami-Collector/discussions).
Never include credentials.

## Checksums

| File | SHA-256 |
|---|---|
| `washi-upload-0.1.0-beta.1.zip` | `<fill in after build>` |
