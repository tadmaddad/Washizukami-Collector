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
- Attaches a SHA-256 checksum to every upload, which S3 checks on receipt. S3's
  checksum for every file is recorded in the report, next to the
  collection-time hash from `collection.log`.
- **Optional verification with `--verify`:** each file listed in
  `collection.log` is re-hashed and compared with its collection-time hash
  before upload (a changed file is not uploaded), and S3's checksum is checked
  afterwards. Files without a `collection.log` hash are uploaded unverified
  and marked "正本なし・照合対象外" (no reference, not verified). **Without
  `--verify`, no hashes are compared, and a file that changed after
  collection is uploaded as it is.** Detecting tampering or change is the
  receiving side's job: compare the downloaded files with `collection.log`.
- Resumes after interruption from `upload-state.json`: files already uploaded
  are confirmed on S3 and skipped, and multipart uploads continue from the
  parts already in S3.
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

# Upload, checking each file against collection.log
washi-upload.exe E:\HOSTNAME_ALL_20261203103000 --bucket my-evidence --prefix cases/2026-INC-0142 --verify
```

Exit codes: `0` means every file was uploaded (and, with `--verify`, verified
where `collection.log` has its hash). `1` means the run could not proceed.
`2` means some files are incomplete or failed verification; run the same
command again to resume.
Full documentation:
[docs/washi-upload.md](https://github.com/tadmaddad/Washizukami-Collector/blob/main/docs/washi-upload.md).

## Known limitations

- Not implemented: presigned URLs, generated or embedded configurations, a
  collect-and-upload kit mode, and settings files.
- No local deletion after upload.
- No retention on objects, and no bucket creation or bucket configuration.
- Without `--verify`, files changed after collection are not detected (see
  above).
- Multipart uploads (32 MiB and over) use COMPOSITE checksums: S3 does not
  offer full-object SHA-256 for multipart uploads. With `--verify` they are
  verified through the part checksums and reported as "Full-object
  verification not performed (part verification used instead)".
- With `--verify`, each run re-hashes every file that has a `collection.log`
  hash. Do not run two instances on the same folder. Sized for collections of
  up to a few tens of GB.

## For testers

We'd especially like to hear about:

- Uploads to real AWS S3, with and without `--verify`: the `s3_checksum_*`
  and `verification` values in `upload-report.json` for both small and large
  files.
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
