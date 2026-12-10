# Backups

Uplance Mail backs up its whole data directory to an S3-compatible bucket once a day: encrypted with
[age](https://age-encryption.org), streamed (nothing is staged on disk except the database snapshot), and pruned by
a daily / weekly / monthly retention policy. Code: `internal/backup`; admin page: **Admin → Backups**
(`/admin/backup`); CLI: `uplancemail backup run | list | restore`.

## What is in an archive

One object per run, `<prefix><UTC time>-<host>.tar.gz.age` (e.g. `uplance-mail/20261125T023000Z-mail.example.com.tar.gz.age`),
plus `<same>.manifest.json` next to it (sizes, file and blob counts, sha256 of the database snapshot and of the
encrypted object, app version). Inside (tar → gzip → age):

The bucket manifest is **not encrypted**: whoever can read the bucket sees the host name (it is in the object name
too), the app version, the time of the run, file and blob counts, sizes and the sha256 of the plaintext database
snapshot. That hash only confirms a guess at the exact database file, which nobody outside the server has; no mail,
address or key is in the manifest. The archive itself carries the same manifest inside the encryption, and that copy
is the one restore checks against.

| Entry | What |
|---|---|
| `uplancemail.db` | consistent snapshot of the SQLite database made with `VACUUM INTO` (a read transaction only; the live file and its WAL are never copied, writers are not blocked) |
| `blobs/ab/cd/<sha256>` | every message (content-addressed) |
| `acme/…`, everything else | ACME account and certificates, keys and other files modules keep under the data dir |
| `MANIFEST.json` | the manifest, last entry (integrity-protected by the encryption, but see *Origin* below) |

Excluded: `uplancemail.db-wal/-shm`, `tmp/` (staged uploads), `backup/` (our own temp space: the snapshot lives in
`backup/tmp` during a run), `webmail/uploads/` (pending attachment uploads, deleted after a few hours anyway).

**Origin.** age encryption to a public key proves nothing about who made an archive: the recipient key is public
(it sits in the server's environment), so anyone with write access to the bucket can upload an archive that decrypts
and verifies — e.g. with an admin account of their choosing. The bucket manifest is no help either (it is just as
writable). What proves origin is the sha256 of the encrypted archive that the server records when it uploads: in
the `backup.succeeded` event (`archiveSha256`), the run history (`archiveSha256` in `GET /api/admin/backup`), the
`backup: uploaded … sha256=…` log line and the output of `uplancemail backup run`. Pass it to
`backup restore -sha256 <hex>`, which refuses any other archive. In passphrase mode only passphrase holders can make
an archive, so the check is optional there.

Mail keeps flowing during a backup: the snapshot is taken first, then blobs are read. Mail that arrives after the
snapshot is in the next backup; a message expunged in between may be referenced by the snapshot but missing from the
archive (restore reports it as a warning). The archive is compressed and encrypted on a separate goroutine whose OS
thread runs at nice 10 and idle I/O priority; the upload holds one 16 MiB part buffer and no store lock.

## Setup

1. **Bucket.** Any S3-compatible store (Garage, MinIO, AWS S3, …), ideally on another machine at another provider.
   Create a bucket and a key that may read, write, list and delete in it, e.g. on Garage (path-style, region
   `garage`):

   ```sh
   garage bucket create uplance-mail
   garage key create uplance-mail-backup
   garage bucket allow --read --write uplance-mail --key uplance-mail-backup
   ```

   Only PutObject (multipart), ListObjectsV2, GetObject and DeleteObject are used — no object lock, ACLs or versioning.

2. **Encryption key.** On a machine that is *not* the mail server: `age-keygen -pq -o backup.key` (age 1.3+). This is
   a hybrid post-quantum key (ML-KEM-768 + X25519): a backup copied today stays closed even to a future quantum
   computer. Keep the file (it holds `AGE-SECRET-KEY-PQ-1…`) in the password manager and offline; it is the only way to
   read the backups. Put the printed public key (`age1pq1…`) on the server. Several public keys may be given (comma
   separated), e.g. one per admin, but post-quantum and classic keys can't be mixed (age refuses it, so no file is left
   quantum-weak). Classic keys (`age-keygen`, `age1…`) still work for existing setups; restoring needs the key the
   archive was made for, so keep old keys as long as their archives exist.
   Alternatively set a passphrase (age scrypt, 16+ characters) — then it must be on the server, so public keys are
   preferred.

3. **Environment** (the server reads it at start; restart after changing):

   | Variable | Default | |
   |---|---|---|
   | `UPLANCEMAIL_BACKUP_S3_ENDPOINT` | — | e.g. `https://s3.example.net` (`http://` is refused except for `localhost` / loopback, i.e. a local test store) |
   | `UPLANCEMAIL_BACKUP_S3_BUCKET` | — | `uplance-mail` |
   | `UPLANCEMAIL_BACKUP_S3_ACCESS_KEY`, `_S3_SECRET_KEY` | — | the bucket key |
   | `UPLANCEMAIL_BACKUP_S3_REGION` | empty | `garage` for Garage |
   | `UPLANCEMAIL_BACKUP_S3_PATH_STYLE` | `true` | path-style URLs (Garage needs them) |
   | `UPLANCEMAIL_BACKUP_S3_PREFIX` | `uplance-mail/` | key prefix in the bucket |
   | `UPLANCEMAIL_BACKUP_AGE_RECIPIENTS` | — | age public keys, comma separated |
   | `UPLANCEMAIL_BACKUP_PASSPHRASE` | — | only if no public key is set |
   | `UPLANCEMAIL_BACKUP_SCHEDULE` | `03:30` | daily time in server time (`TZ`; containers are usually UTC), or `off` |
   | `UPLANCEMAIL_BACKUP_KEEP_DAILY` / `_WEEKLY` / `_MONTHLY` | `7` / `4` / `6` | retention; all `0` keeps everything |

   Until endpoint, bucket, both keys and an encryption key are set, backups are disabled and the admin page lists
   what is missing. Nothing is ever uploaded unencrypted.

4. **Check.** Admin → Backups → *Back up now*, or `uplancemail backup run` in the container. The run appears in the
   history; admins get a `backup.succeeded` / `backup.failed` event. Then do a test restore (below).

Retention runs after each successful upload: for each rule the newest archive of each of the last N days / ISO weeks
/ months is kept, the newest archive always. Only archives of this host (by name) are pruned; other objects under the
prefix are left alone. An archive without its manifest (upload died) is removed after a day.

## Restore runbook

The restore never touches the live data: it extracts into a **new, empty directory**, verifies it, and only then
is that directory swapped in.

1. **Find the archive:** `uplancemail backup list` (or Admin → Backups → In the bucket). Pick the newest with
   COMPLETE = yes, unless you need an older state. Look up its sha256 where the server recorded it (see *Origin*
   above), not in the bucket.
2. **Restore into a new volume.** Create a new, empty volume (a new Docker volume or a host
   directory) and mount it into a one-off container of the same image, e.g. at `/restore`, together with the age key
   file (copy it in for the duration, delete afterwards):

   ```sh
   uplancemail backup restore -from 20261125T023000Z-mail.example.com.tar.gz.age -to /restore -identity /tmp/backup.key -sha256 <archiveSha256>
   ```

   `-identity -` reads the key from stdin instead, so it never has to be copied onto the server: e.g.
   `ssh root@host uplancemail backup restore -from <key> -to /data/mail -identity - < backup.key`
   (the RAM-only host, docs/RAMOS.md). The key is held in memory only.
   `-from` is an object key (with or without the prefix) or a local `.tar.gz.age` file (e.g. downloaded with
   `aws s3 cp` / `garage`). With a passphrase use `-passphrase -` (reads it from stdin) or
   `UPLANCEMAIL_BACKUP_PASSPHRASE`; a passphrase given on the command line is refused (other users see it in `ps`). The command downloads, checks the object against the bucket manifest, decrypts,
   extracts and verifies: database checksum, `PRAGMA integrity_check`, file and blob counts against the archive
   manifest, every blob's sha256, and that every blob the database references is present. It exits non-zero and says
   `PROBLEM` if anything is wrong — then do not use that directory. Without `-sha256` (public-key mode) it says
   `origin NOT checked` and prints the archive's sha256: compare it by hand before using the directory.
   Until a restore verified, the directory holds a `RESTORE-INCOMPLETE` file. Extraction is bounded: at most the
   free space of the target (`-max-bytes` to override), 20 million entries (`-max-files`), names up to 4096 bytes.
3. **Swap.** Stop the mail server. Point its data volume at the restored one (change the volume's source,
   or on the host `mv /data /data.broken && mv /restore /data`). Ownership must match the server user
   (`chown -R` to the uid the image runs as).
4. **Start** the server. It applies any newer migrations on start. Check login, a few mailboxes, and sending/receiving.
   Mail that arrived after the backup was made is lost from the server, but remote senders retry for days: mail sent
   while the server was down is delivered after the start.
5. Keep the broken volume until you are sure, then remove it. Delete the copied key file from the container.

## Testing a restore

Do this after setup and then every few months — an untested backup is a hope, not a backup.

```sh
# anywhere with the binary and the bucket env (no running server needed):
uplancemail backup list
uplancemail backup restore -from <newest key> -to /tmp/restore-test -identity ./backup.key
# expect "Verified." — then look inside:
UPLANCEMAIL_DATA_DIR=/tmp/restore-test uplancemail user list
rm -rf /tmp/restore-test
```

For a full drill, start a second server on the restored directory with its own ports
(`UPLANCEMAIL_ENV=dev uplancemail serve -data-dir /tmp/restore-test`: dev mode binds 127.0.0.1 only) and sign in to the webmail.

Automated tests (`go test ./internal/backup/ ./cmd/uplancemail/`) cover snapshot consistency under concurrent writes,
encryption round trips (key and passphrase, wrong key, truncated archive), retention, the not-configured path, and a
full server backup → restore with an in-memory bucket.
