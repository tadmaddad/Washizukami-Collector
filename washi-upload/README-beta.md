# washi-upload 0.1.0-beta.1 (BETA)

`washi-upload.exe` uploads a Washizukami collection folder to Amazon S3.
It is a companion to `washi.exe`, not a replacement. **This is a beta
release.** Try it on test data first, and please send feedback (see the end
of this file).

The full documentation is at
https://github.com/tadmaddad/Washizukami-Collector/blob/main/docs/washi-upload.md
That page is the reference; if anything here differs, the page is correct.

## Basic flow

1. Collect on the target machine with `washi.exe` onto an external disk. The
   target stays offline and **no credentials are brought to it**.
2. Move the disk to a separate, trusted machine.
3. On that machine, run `washi-upload.exe` on the collected folder.

## Usage

```text
washi-upload.exe [OPTIONS] <SOURCE_DIR>

  <SOURCE_DIR>          collection output folder (required)
  --bucket <NAME>       destination bucket (asked for if omitted)
  --region <REGION>     region [default: ap-northeast-1]
  --prefix <PREFIX>     key prefix: keys are [<PREFIX>/]<folder name>/<relative path>
  --profile <NAME>      AWS profile (shared config / credentials files)
  --endpoint <URL>      S3-compatible endpoint (MinIO etc., for testing)
  --strict              stop unless Versioning is enabled AND Object Lock is configured
  --verify              check files against the collection-time hashes in collection.log
  --dry-run             show files / keys / sizes / part plan; no network, nothing written
  --yes                 skip the [y/N] confirmation
  -h, --help / -V, --version
```

Example:

```powershell
washi-upload.exe E:\HOSTNAME_ALL_20261203103000 --bucket my-evidence --prefix cases/2026-INC-0142 --dry-run
washi-upload.exe E:\HOSTNAME_ALL_20261203103000 --bucket my-evidence --prefix cases/2026-INC-0142
washi-upload.exe E:\HOSTNAME_ALL_20261203103000 --bucket my-evidence --prefix cases/2026-INC-0142 --verify
```

Exit codes: `0` means every file was uploaded (and, with `--verify`, every file
with a `collection.log` hash was verified). `1` means the run could not proceed
(credentials, connection, `--strict`, arguments or state file). `2` means some
files are unfinished or failed verification; run the same command again to
resume. `130` means the run was stopped with Ctrl+C (`upload.log` ends with an
`INTERRUPTED` line); run the same command again to resume.

## Credentials (never saved)

1. The AWS SDK standard chain: environment variables, `--profile` (including
   SSO), and roles.
2. If that finds nothing, you are asked for the access key ID, then the secret
   access key and an optional session token. The secret and the token are
   hidden as you type.

Credentials are kept in memory only. They are never written to the state
file, the logs, the report or the console. If S3 rejects or expires the
credentials, the run stops (exit 1). Re-authenticate and run the same command
again to resume.

## Required AWS permissions (guideline)

- On the destination prefix: `s3:PutObject`, `s3:GetObject`,
  `s3:GetObjectAttributes` (plus the `...Version...` variants on versioned
  buckets) and `s3:ListMultipartUploadParts`.
- On the bucket: `s3:ListBucketMultipartUploads`, `s3:GetBucketVersioning` and
  `s3:GetBucketObjectLockConfiguration` (the IAM action for the
  `GetObjectLockConfiguration` API).
- **No delete permission is needed.**

## Object Lock / Versioning

Before uploading, washi-upload checks and records the bucket's Versioning
status and whether Object Lock is configured. **It works without Object
Lock.** By default a missing setting only produces a warning. With `--strict`
it stops before uploading anything (exit 1) unless both are confirmed.
washi-upload never creates buckets, changes bucket settings or sets retention.

**You provide the bucket** in your own AWS account, configured before the
first upload. For WORM protection, enable Object Lock when you create the
bucket (this turns Versioning on automatically). Object Lock can also be
enabled later on an existing bucket once Versioning is enabled, but it never
protects objects already in the bucket, and neither setting can be turned off
again.

## Integrity and resume

- Every upload carries a SHA-256 checksum that S3 checks on receipt. S3's
  checksum for each file is always recorded in `upload-report.json`
  (multipart uploads of 32 MiB and over use COMPOSITE, part-based checksums).
- The only reference hash is the collection-time SHA-256 in `collection.log`.
  It is copied into the report as `sha256_expected` where the file can be
  matched (`sha256_source: collection_log`). Otherwise `sha256_source` is
  `none` (for example `memory.dmp` collected with `--no-mem-hash` or by an
  older washi). washi-upload never makes a reference hash of its own.
- **Hashes are compared only with `--verify`.** By default, a file that
  changed after collection is **not detected** and is uploaded as it is.
  Checking for tampering or change is the receiving side's job: after
  download, compare each file with the collection-time hash in
  `collection.log`.
- With `--verify`, each file with a `collection.log` hash is re-hashed before
  upload. A file that no longer matches is **not uploaded** and is reported
  as failed (exit 2). After upload, S3's checksum is checked and the file is
  marked `verified`. Files with `sha256_source: none` are not checked. They
  are uploaded as they are and reported as "正本なし・照合対象外" (no
  reference, not verified).
- Progress is kept in `upload-state.json` in the folder. If anything
  interrupts the run, run the same command again: files already uploaded are
  confirmed on S3 and skipped, and multipart uploads continue from the parts
  already in S3.
- `upload-report.json` records the washi-upload version (`tool_version`) and
  the source commit it was built from (`build_commit`).
- Collected files are only read. washi-upload writes only
  `upload-state.json`, `upload.log` and `upload-report.json`, and never
  touches `collection.log`.
- `upload-report.json` and `upload.log` are uploaded **last**. **The copy of
  `upload-report.json` in S3 is the authoritative record for the data files.**
  The result of uploading the report itself is written to the console and to
  the end of the local `upload.log`.

## Known limitations (beta)

- Not implemented: presigned URLs, generated or embedded configurations, a
  collect-and-upload kit mode, and settings files.
- No local deletion after upload.
- No retention on objects, and no bucket creation or bucket configuration.
- Without `--verify`, changed files are not detected (see above). With
  `--verify`, each run re-hashes every file that has a `collection.log` hash.
- Do not run two instances on the same folder.
- Sized for collections up to a few tens of GB.

## Feedback

Please use GitHub Issues or Discussions:

- https://github.com/tadmaddad/Washizukami-Collector/issues
- https://github.com/tadmaddad/Washizukami-Collector/discussions

Include the platform and storage you used, the command line **without
credentials**, and the relevant `upload.log` lines.
