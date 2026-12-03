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
  --dry-run             show files / keys / sizes / part plan; no network, nothing written
  --yes                 skip the [y/N] confirmation
  -h, --help / -V, --version
```

Example:

```powershell
washi-upload.exe E:\HOSTNAME_ALL_20261203103000 --bucket my-evidence --prefix cases/2026-INC-0142 --dry-run
washi-upload.exe E:\HOSTNAME_ALL_20261203103000 --bucket my-evidence --prefix cases/2026-INC-0142
```

Exit codes: `0` means everything was uploaded and verified. `1` means the run
could not proceed (credentials, connection, `--strict`, arguments or state
file). `2` means some files are unfinished or failed verification; run the
same command again to resume.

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
  buckets), `s3:AbortMultipartUpload` and `s3:ListMultipartUploadParts`.
- On the bucket: `s3:ListBucketMultipartUploads`, `s3:GetBucketVersioning` and
  `s3:GetBucketObjectLockConfiguration`.
- **No delete permission is needed.**

## Object Lock / Versioning

Before uploading, washi-upload checks and records the bucket's Versioning
status and whether Object Lock is configured. **It works without Object
Lock.** By default a missing setting only produces a warning. With `--strict`
it stops before uploading anything (exit 1) unless both are confirmed.
washi-upload never creates buckets, changes bucket settings or sets retention.

## Integrity and resume

- Every file is hashed (SHA-256) and compared with `collection.log`. A file
  that no longer matches is **not uploaded** and is reported as failed. Files
  without an `[OK]` line (for example `memory.dmp`) get a hash computed at
  upload. The source of each reference hash is recorded as `collection_log`
  or `computed_at_upload`.
- After each upload the checksum is read back from S3 and compared. For
  multipart uploads (32 MiB and over), AWS is expected to provide a COMPOSITE
  (part-based) checksum. That is recorded as "Full-object verification not
  performed (part verification used instead)" and is never silent.
- Progress is kept in `upload-state.json` in the folder. If anything
  interrupts the run, run the same command again: verified files are skipped
  and multipart uploads continue from the parts already in S3.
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
- Each run hashes every file again.
- Do not run two instances on the same folder.
- Sized for collections up to a few tens of GB.

## Feedback

Please use GitHub Issues or Discussions:

- https://github.com/tadmaddad/Washizukami-Collector/issues
- https://github.com/tadmaddad/Washizukami-Collector/discussions

Include the platform and storage you used, the command line **without
credentials**, and the relevant `upload.log` lines.
