# washi-upload (Beta)

> **Beta — version 0.1.0-beta.1.** Behaviour and file formats may change before
> 1.0. Please try it on test data first and tell us what you find (see
> [Feedback](#feedback)).

`washi-upload` is a companion tool that uploads a Washizukami collection folder
to Amazon S3. It is a **separate binary**: `washi.exe` itself is unchanged and
never touches the network.

---

## Overview

The intended flow keeps credentials away from the machine under investigation:

1. **Collect** on the target machine with `washi.exe`, writing to an external
   disk. The target stays isolated: no network, no credentials brought in.
   The result is an output folder such as `HOSTNAME_ALL_20261203103000`.
2. **Move** the external disk to a separate, trusted machine.
3. **Upload** from that trusted machine with `washi-upload.exe`. The bucket and
   credentials are resolved there and then.

What `washi-upload` does with the folder:

- Mirrors it file by file (no archive), in sorted path order.
- Hashes every file (SHA-256) and checks it against the hash `washi` recorded in
  `collection.log`. **A file whose hash no longer matches is not uploaded.** It
  is recorded as failed and the other files carry on.
- Attaches SHA-256 checksums to every upload, then reads the checksum back
  from S3 and compares it with the reference hash.
- Records progress in `upload-state.json` so that an interrupted upload
  (network loss, expired credentials, killed process, reboot) resumes where it
  stopped when you run the same command again.
- Writes `upload.log` and `upload-report.json`, then uploads both as the last
  objects.

The collected files are only ever **read**. `washi-upload` writes nothing to the
folder except its own `upload-state.json`, `upload.log` and
`upload-report.json`. It never writes to `collection.log`.

---

## Getting It

Download `washi-upload-0.1.0-beta.1.zip` from
[GitHub Releases](https://github.com/tadmaddad/Washizukami-Collector/releases).
The zip contains `washi-upload.exe` and `README-beta.md`. It is a single
executable with no DLLs to install, and it does not need administrator rights.

---

## Usage

```text
washi-upload.exe [OPTIONS] <SOURCE_DIR>
```

| Argument / option | Description |
|---|---|
| `<SOURCE_DIR>` | The collection output folder (required). |
| `--bucket <NAME>` | Destination bucket. If omitted, you are asked for it. |
| `--region <REGION>` | Region. Default `ap-northeast-1`. Overrides any region from the environment or profile. |
| `--prefix <PREFIX>` | Key prefix (see [Object keys](#object-keys)). |
| `--profile <NAME>` | AWS profile to use from the shared config/credentials files. |
| `--endpoint <URL>` | Custom endpoint for S3-compatible storage such as MinIO (for testing). Uses path-style addressing. |
| `--strict` | Stop (exit 1) unless the bucket has Versioning enabled **and** Object Lock configured. |
| `--dry-run` | Show the files, keys, total size and part plan, then exit. No network access, no credentials, nothing written. |
| `--yes` | Skip the `[y/N]` confirmation. |
| `-h`, `--help` | Help. |
| `-V`, `--version` | Version. |

The run goes through these steps:

1. Scan the folder.
2. Show the plan (destination, file count, total size, part count).
3. Ask for confirmation.
4. Resolve credentials.
5. Check the bucket (Versioning / Object Lock).
6. Upload and verify each file.
7. Write the report and upload the records.
8. Print a summary.

### Examples

```powershell
# Check what would be uploaded (no network, nothing written)
washi-upload.exe E:\HOSTNAME_ALL_20261203103000 --bucket my-evidence --prefix cases/2026-INC-0142 --dry-run

# Upload using a named profile
washi-upload.exe E:\HOSTNAME_ALL_20261203103000 --bucket my-evidence --prefix cases/2026-INC-0142 --profile ir

# Require a WORM-ready bucket
washi-upload.exe E:\HOSTNAME_ALL_20261203103000 --bucket my-evidence --strict
```

### Object keys

```text
[<prefix>/]<folder name>/<relative path>
```

Path separators become `/`. For example, `--prefix cases/2026-INC-0142` puts
`Registry\C\Windows\System32\config\SAM` at
`cases/2026-INC-0142/HOSTNAME_ALL_20261203103000/Registry/C/Windows/System32/config/SAM`.

The prefix has leading and trailing `/` removed. A prefix containing `..` is
rejected. Empty folders are not represented in S3.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Every file uploaded and verified, and the report uploaded. |
| `1` | The run could not proceed: credentials rejected or expired, connection impossible, `--strict` stop, bad arguments, unreadable or mismatched state file. |
| `2` | Some files are not finished or failed verification. Run the same command again to resume. |

---

## Credentials

Credentials are resolved in this order:

1. **The AWS SDK standard chain.** This covers environment variables
   (`AWS_ACCESS_KEY_ID`, etc.), the shared config/credentials files (with
   `--profile`, including SSO profiles and `credential_process`), and
   container/instance roles.
2. **Interactive prompt.** Used only if the chain finds nothing. You are asked
   for the access key ID, then the secret access key and an optional session
   token. The secret and the token are not echoed.

**Credentials are never saved or printed.** They do not appear in
`upload-state.json`, `upload.log`, `upload-report.json`, console output or
error messages. The report records only *how* credentials were obtained
(`standard_chain` or `interactive`) and the profile name, if one was given.

If S3 rejects the credentials (for example `ExpiredToken`,
`InvalidAccessKeyId` or `SignatureDoesNotMatch`), the run stops at once with
exit code 1. Re-authenticate and run the same command again: the upload
resumes from `upload-state.json`.

### Required AWS permissions (guideline)

On the destination prefix (`arn:aws:s3:::BUCKET/PREFIX/*`):

- `s3:PutObject`
- `s3:GetObject`, `s3:GetObjectAttributes` (and `s3:GetObjectVersion`,
  `s3:GetObjectVersionAttributes` on versioned buckets). These are used to read
  back object size and checksum.
- `s3:AbortMultipartUpload`
- `s3:ListMultipartUploadParts`

On the bucket (`arn:aws:s3:::BUCKET`):

- `s3:ListBucketMultipartUploads`
- `s3:GetBucketVersioning`
- `s3:GetBucketObjectLockConfiguration`

No delete permission is needed. `washi-upload` never deletes objects and never
aborts multipart uploads itself.

---

## Upload, Verification and Resume

### Reference hash

For every file, the SHA-256 that the upload is checked against comes from one
of two sources. The source is recorded in both `upload-state.json` and
`upload-report.json`:

| `sha256_source` | When |
|---|---|
| `collection_log` | `collection.log` has an `[OK]` line for the file. The file is re-hashed before upload, and **if the hash differs the file is not uploaded** (recorded as failed: local change suspected). |
| `computed_at_upload` | There is no `[OK]` line, for example `memory.dmp` from `--mem` (only `[TOOL]` lines), `collection.log` itself, or a folder without `collection.log`. The hash computed by `washi-upload` becomes the reference. |

`collection.log` records absolute destination paths from the collection
machine. A line is matched to a file here as follows:

- If the logged path starts with the source folder's path, the rest of the
  path is used.
- Otherwise the folder's own name (for example
  `HOSTNAME_ALL_20261203103000`) must appear exactly once in the logged path,
  and the part after it is used. This covers the usual case where the disk has
  a different drive letter on the upload machine.
- Lines that match neither way are ignored rather than guessed at. The report
  counts them.

If the folder has no `collection.log`, every file is processed as
`computed_at_upload` and the report says so.

### Single and multipart uploads

- **Under 32 MiB:** one `PutObject`, with the file's SHA-256 attached. The
  bytes uploaded are the bytes that were hashed.
- **32 MiB and over:** a multipart upload. The part size is the smallest of
  8 / 16 / 32 / 64 / 128 / 256 / 512 / 1024 MiB that keeps the file at
  9,500 parts or fewer. Up to 4 parts are sent at a time, each with its own
  SHA-256. Each part is re-read and re-hashed just before it is sent, and if
  it no longer matches the hash taken during the first pass, the file is
  failed. A part that fails is retried up to 5 times with exponential
  backoff. The part size recorded for a file never changes on resume.

### Verification

After each upload, `washi-upload` reads the object's checksum back
(`GetObjectAttributes`, falling back to `HeadObject`) and compares it with the
reference hash. The method used is recorded per file as `verification`:

| `verification` | Meaning |
|---|---|
| `full_object` | S3's whole-object SHA-256 equals the reference hash. |
| `put_response` | Small file: S3 returned the matching SHA-256 when it accepted the `PutObject`, but it does not return checksums on read. |
| `composite_parts` | Multipart: S3's composite checksum matches the part SHA-256s, which were taken in the same read pass as the reference hash. |
| `parts_listparts` / `parts_upload_ack` | Multipart on storage that returns no object checksum: every part was checked against `ListParts` (or accepted with its SHA-256 header). |

The last three are marked in the report with **"Full-object verification not
performed (part verification used instead)"**. A file is never marked verified
without saying how. ETags are not used as proof of integrity.

> **FULL_OBJECT vs COMPOSITE for multipart uploads**
>
> `washi-upload` asks S3 for a full-object SHA-256 on multipart uploads
> (`ChecksumType=FULL_OBJECT`), so that the whole file's hash can be compared
> directly. If S3 rejects that combination, it switches to `COMPOSITE`
> for the rest of the run, logs that it did, and verifies through the
> composite checksum instead. According to the AWS documentation,
> full-object multipart checksums are offered for the CRC algorithms only,
> so `composite_parts` is the expected result for large files on AWS. This
> has not yet been confirmed against real S3 in the beta.

### Resume (`upload-state.json`)

The state file lives in the source folder. It records relative paths, keys,
sizes, reference hashes, the status of each file, and the upload ID and parts
of multipart uploads. It contains no absolute paths, credentials or presigned
URLs. It is replaced atomically (written to `.tmp`, flushed, then renamed).

When you run the same command again:

1. The destination (bucket, prefix, region, endpoint) must match the state
   file. If it does not, the run stops.
2. Every file is re-hashed and compared with its record. Changed files are
   failed, not uploaded.
3. Files already `verified` are confirmed against S3 and not re-sent.
4. For interrupted multipart uploads, the parts already on S3 are listed
   (`ListParts`, paged), and S3 is treated as the authority. Only missing
   parts are sent.
5. If the run was interrupted just after a multipart upload completed (the
   upload ID is gone and the object exists with the right size and checksum),
   the file is marked verified without re-sending. If both the upload ID and
   the object exist, the file is left for a person to check.
6. Interrupted multipart uploads are never aborted automatically. Consider an
   S3 lifecycle rule to clean up abandoned uploads.

If `upload-state.json` cannot be read or is not valid, `washi-upload` does not
guess. It stops with exit code 1. Move the file aside (for example rename it
to `upload-state.json.broken`) and run again. Without a state file every file
is uploaded again (on a versioned bucket, the earlier versions are kept).

### Records: `upload.log` and `upload-report.json`

- `upload.log` is a human-readable log that is only ever appended to, in the
  same style as `collection.log`
  (`[2026-12-03T21:41:07+09:00] [S3  ] VERIFIED  ...`). It records the start,
  destination, bucket checks, the result for each file, warnings, errors and
  the summary.
- `upload-report.json` is the machine-readable report. It contains:
    - the tool version, start and end times (UTC and local), the host and the
      exit code;
    - the destination and the authentication method (no secrets);
    - the bucket check results and the `collection.log` statistics;
    - for every file: key, size, reference SHA-256 and its source, S3 checksum
      and type, VersionId, verification method, and status and reason;
    - totals.

Both are uploaded **last**, under the same prefix. **The copy of
`upload-report.json` in S3 is the authoritative record for the data files.**
The result of uploading the report itself can only appear afterwards, so it
is written to the console and to the end of the local `upload.log`.

---

## Object Lock, Versioning and `--strict`

Before uploading, `washi-upload` checks the bucket's Versioning status and
whether Object Lock is configured, and records the result in both
`upload.log` and the report.

- **Default:** if either is missing, or the check itself fails (for example
  for lack of permission), it prints a warning and continues. Uploads work on
  ordinary buckets.
- **`--strict`:** if Versioning is not enabled, Object Lock is not configured,
  or either cannot be confirmed, it stops before uploading anything (exit 1).

`washi-upload` does not create buckets, enable Versioning or Object Lock, or
set retention on objects. Those are bucket-owner decisions; configure them
beforehand if you need WORM protection.

---

## Safety Notes

- **Never bring credentials to the target machine.** Collect offline, move
  the disk, and upload from a trusted machine.
- Upload from a machine you trust. It reads the evidence and holds the
  credentials in memory during the run.
- Every failure leaves the collected files untouched. Recovery is always
  "run the same command again".
- Prefer short-lived credentials (SSO or STS) scoped to the destination prefix.

---

## Known Limitations (Beta)

- Not implemented: presigned-URL uploads, generated or embedded upload
  configurations, a collect-and-upload kit mode, and settings files.
- No local deletion after upload, with or without a flag.
- No Object Lock retention on objects, and no bucket creation or bucket
  configuration.
- Multipart verification on AWS is expected to use `composite_parts`
  (see the note above). Full-object SHA-256 verification applies to files
  under 32 MiB.
- Each run hashes every file again (needed to detect local changes), so a
  resumed run starts by reading the whole folder.
- Do not run two `washi-upload` processes on the same folder at the same time.
- Sized for collections up to a few tens of GB. Up to four parts are held in
  memory at once.

---

## Feedback

This beta is for testers. Please report bugs and send suggestions through
[GitHub Issues](https://github.com/tadmaddad/Washizukami-Collector/issues) or
[GitHub Discussions](https://github.com/tadmaddad/Washizukami-Collector/discussions).
It helps to know the platform and storage you used (AWS S3 region, MinIO
version, etc.), the command line **without credentials**, and the relevant
`upload.log` lines.
