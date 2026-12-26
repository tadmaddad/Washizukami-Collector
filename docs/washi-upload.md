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
- Sends every upload with a SHA-256 checksum, which S3 checks when it receives
  the data and then stores with the object. S3's checksum for every file is
  recorded in `upload-report.json`.
- Copies the collection-time SHA-256 that `washi` recorded in `collection.log`
  into the report for each file it can match.
- **Compares hashes only with `--verify`.** With `--verify`, every file that
  `collection.log` lists is re-hashed before upload and checked against the
  collection-time hash, and a file that no longer matches is not uploaded.
  Without `--verify` (the default) nothing is compared, so a file that changed
  after collection is uploaded as it is. See
  [Who checks the hashes](#who-checks-the-hashes).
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
| `--verify` | Check files against the collection-time hashes in `collection.log`: re-hash each listed file before upload (a mismatch is not uploaded), then check S3's checksum after upload. Files without a `collection.log` hash are uploaded unverified. Independent of `--strict`. See [Verification (`--verify`)](#verification-verify). |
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
6. Upload each file (and, with `--verify`, check it against `collection.log`
   before upload and against S3's checksum after).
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

# Also check every file against the collection-time hashes in collection.log
washi-upload.exe E:\HOSTNAME_ALL_20261203103000 --bucket my-evidence --verify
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
| `0` | Every file uploaded (with `--verify`: every file with a `collection.log` hash also verified), and the report uploaded. |
| `1` | The run could not proceed: credentials rejected or expired, connection impossible, `--strict` stop, bad arguments, unreadable or mismatched state file. |
| `2` | Some files are not finished, or (with `--verify`) failed verification. Run the same command again to resume. |
| `130` | Stopped with Ctrl+C. No report is written. Run the same command again to resume. |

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
- `s3:ListMultipartUploadParts`

On the bucket (`arn:aws:s3:::BUCKET`):

- `s3:ListBucketMultipartUploads`
- `s3:GetBucketVersioning`
- `s3:GetBucketObjectLockConfiguration` (the IAM action for the
  `GetObjectLockConfiguration` API; without it the Object Lock check reports
  `unknown` and `--strict` stops)

No delete permission is needed. `washi-upload` never deletes objects and never
aborts multipart uploads itself.

---

## Upload, Verification and Resume

### Who checks the hashes

The only reference hash (正本) for a file is the SHA-256 that `washi` recorded
in `collection.log` when it collected the file. `washi-upload` never creates a
reference hash of its own. Establishing a new hash for data is the job of
whoever receives it.

So the work is split this way:

- **`washi-upload` (always):** gets the bytes to S3 intact. Every upload carries
  a SHA-256 checksum that S3 checks on receipt. S3's stored checksum is recorded
  in the report, next to the collection-time hash from `collection.log`.
- **The receiving side:** checks for tampering or change. After downloading,
  compare each file with the collection-time hash in `collection.log` (the
  report's `sha256_expected`). Files with no `collection.log` hash
  (`sha256_source: none`) have no reference, so they cannot be checked this
  way.
- **`--verify` (optional):** runs the same comparison before upload, on the
  upload machine. It is a convenience. It does not replace the check on the
  receiving side.

> **Without `--verify`, a file that changed after collection is not detected.**
> It is uploaded as it is, and `washi-upload` reports success. The change shows
> up only when the receiving side compares the file with `collection.log`.

### Reference hash (`sha256_source`)

Whether or not `--verify` is given, `washi-upload` reads `collection.log` and
copies each file's collection-time hash into `sha256_expected`. This is done on
a best-effort basis. The value of `sha256_source` is recorded in both
`upload-state.json` and `upload-report.json`:

| `sha256_source` | When |
|---|---|
| `collection_log` | `collection.log` has an `[OK]` line for the file. `sha256_expected` is that collection-time hash. |
| `none` | No reference. There is no `[OK]` line, for example `collection.log` itself, `memory.dmp` collected with `--no-mem-hash` or by a washi version that did not hash it, or any file in a folder without `collection.log`. The file is uploaded as it is, and is never verified, even with `--verify`. |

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

State files written by earlier beta builds may contain
`sha256_source: computed_at_upload`. That value is read as `none`.

### Single and multipart uploads

- **Under 32 MiB:** one `PutObject` with a SHA-256 checksum.
- **32 MiB and over:** a multipart upload with `ChecksumType=COMPOSITE`. The
  part size is the smallest of 8 / 16 / 32 / 64 / 128 / 256 / 512 / 1024 MiB
  that keeps the file at 9,500 parts or fewer. Up to 4 parts are sent at a
  time, each with its own SHA-256. A part that fails is retried up to 5 times
  with exponential backoff. The part size recorded for a file never changes on
  resume.

By default the SHA-256 for each `PutObject` or part is calculated by the AWS
SDK over the bytes being sent. `washi-upload` does no hashing of its own. S3
rejects the request if the data it received does not match. S3's checksum for
each object is recorded in the report (`s3_checksum_sha256`,
`s3_checksum_type`). For a multipart object this is S3's composite checksum
over the part SHA-256s (`<base64>-<part count>`).

`COMPOSITE` is used from the start because S3 does not offer full-object
(`FULL_OBJECT`) multipart checksums for SHA-256.

### Verification (`--verify`)

`--verify` is off by default. When it is given, each file whose
`sha256_source` is `collection_log` goes through these steps:

1. **Before upload:** the whole file is re-hashed and compared with the
   collection-time hash. **If it differs, the file is not uploaded.** It is
   recorded as failed ("local change suspected") and the run ends with exit
   code 2. The other files carry on. For a multipart file, each part is hashed
   again just before it is sent. If a part no longer matches, the file is
   failed.
2. **Upload:** the SHA-256s computed in step 1 are attached to the upload.
3. **After upload:** the object's checksum is read back from S3
   (`GetObjectAttributes`, falling back to `HeadObject`) and compared. A file
   that passes is marked `verified`.

Files with `sha256_source: none` are not part of the check. They are uploaded
as they are, and the report marks them **"No collection.log reference for this
file: not verified (uploaded as is). 正本なし・照合対象外"**.

The method used in step 3 is recorded per file as `verification`:

| `verification` | Meaning |
|---|---|
| `full_object` | S3's whole-object SHA-256 equals the collection-time hash. |
| `put_response` | Small file: S3 returned the matching SHA-256 when it accepted the `PutObject`, but it does not return checksums on read. |
| `composite_parts` | Multipart: S3's composite checksum matches the part SHA-256s, which were taken in the same read pass as the hash compared with `collection.log`. |
| `parts_listparts` / `parts_upload_ack` | Multipart on storage that returns no object checksum: every part was checked against `ListParts` (or accepted with its SHA-256 header). |

The last three are marked in the report with **"Full-object verification not
performed (part verification used instead)"**. A file is never marked verified
without saying how. ETags are not used as proof of integrity. On AWS,
`composite_parts` is the expected result for files of 32 MiB and over.

### File status

| `status` | Meaning |
|---|---|
| `uploaded` | On S3, not verified. This is the normal result without `--verify`, and the result for `sha256_source: none` files with `--verify`. If an `uploaded` file has an error (with `--verify`: S3 gave nothing to check against), it is counted as incomplete. |
| `verified` | On S3 and verified (`--verify` only). |
| `failed` | Not uploaded, or failed. The reason is recorded. |

The report's top-level `verify_performed` says whether the run used
`--verify`.

### Resume (`upload-state.json`)

The state file lives in the source folder. It records relative paths, keys,
sizes, collection-time hashes, the status of each file, and the upload ID and
parts of multipart uploads. It contains no absolute paths, credentials or
presigned URLs. It is replaced atomically (written to `.tmp`, flushed, then
renamed).

When you run the same command again:

1. The destination (bucket, prefix, region, endpoint) must match the state
   file. If it does not, the run stops.
2. Files already `uploaded` are confirmed to exist on S3 with the recorded size
   (`GetObjectAttributes` / `HeadObject`) and are not re-sent. A file missing
   from S3 is uploaded again.
3. With `--verify`, files already `verified` are confirmed against S3 and the
   collection-time hash as before, and not re-sent. Files that an earlier run
   left `uploaded` are re-hashed and verified against S3 without being
   re-sent. Without `--verify`, `verified` files are only checked for
   existence, like `uploaded` ones.
4. A file whose size changed since the previous run starts over.
5. For interrupted multipart uploads, the parts already on S3 are listed
   (`ListParts`, paged), and S3 is treated as the authority. Only missing
   parts are sent.
6. If the run was interrupted just after a multipart upload completed (the
   upload ID is gone and the object exists with the right size, and with the
   expected checksum where that is known), the file is marked done without
   re-sending. If both the upload ID and the object exist, the file is left
   for a person to check.
7. Interrupted multipart uploads are never aborted automatically. Consider an
   S3 lifecycle rule to clean up abandoned uploads.

If `upload-state.json` cannot be read or is not valid, `washi-upload` does not
guess. It stops with exit code 1. Move the file aside (for example rename it
to `upload-state.json.broken`) and run again. Without a state file every file
is uploaded again (on a versioned bucket, the earlier versions are kept).

### Records: `upload.log` and `upload-report.json`

- `upload.log` is a human-readable log that is only ever appended to, in the
  same style as `collection.log`
  (`[2026-12-03T21:41:07+09:00] [S3  ] UPLOADED  ...`). It records the start,
  destination, whether `--verify` was used, bucket checks, the result for each
  file, warnings, errors and the summary. A run stopped with Ctrl+C ends
  with a timestamped `INTERRUPTED` line instead of `END`; run the same command
  again to resume. A run killed outright (SIGKILL, power loss) leaves no
  marker: the log simply stops.
- `upload-report.json` is the machine-readable report. It contains:
    - the tool version and the source commit of the build (`build_commit`;
      `-dirty` if the tree had uncommitted changes, `unknown` if it was built
      without git), start and end times (UTC and local), the host, the
      exit code and `verify_performed`;
    - the destination and the authentication method (no secrets);
    - the bucket check results and the `collection.log` statistics;
    - for every file: key, size, collection-time SHA-256 and its source, S3
      checksum and type (always recorded), VersionId, verification method
      (`--verify` only), and status and reason;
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

**The bucket is yours to provide.** Create it in your own AWS account and
configure it before the first upload. For WORM protection, enable Object Lock
when you create the bucket: Versioning is then turned on automatically.
Object Lock can also be enabled later on an existing bucket once Versioning
is enabled, but it does not protect objects already in the bucket, and
neither Object Lock nor Versioning can be turned off again.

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
- Without `--verify`, files that changed after collection are uploaded without
  warning. Checking them against `collection.log` is left to the receiving
  side (see [Who checks the hashes](#who-checks-the-hashes)).
- With `--verify`, multipart verification on AWS uses `composite_parts`.
  Full-object SHA-256 verification applies to files under 32 MiB. Each
  `--verify` run re-hashes every file that has a `collection.log` hash, so a
  resumed run starts by reading those files in full.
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
