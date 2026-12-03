# Back up the live Testnews replica set

The `backup-quorum` script is for the dedicated three-member `testnews` replica set after cutover. It runs a full `mongodump --oplog` with majority reads and checks that the same primary and term survived the dump. A MongoDB majority must commit the oplog boundary after the dump completes. Both web containers can keep serving requests. Run schema changes and collection renames separately from a dump.

## Setup and verification

- Run on one pilot host with Docker Compose, Python 3, `age`, and the existing `mongo-client` service available. Pin the image containing `mongodump`. The script reuses protected pilot MongoDB credentials and TLS CA, reads the three aliases from `PILOT_MONGO_SEEDS`, and uses `PILOT_BACKUP_RECIPIENT` and the existing age identity configured through the pilot transport. It confirms exactly the two Testnews application databases are present before attempting a full dump.
- Set `PILOT_QUORUM_BACKUP_DIR` in the pilot transport to a private path on independent backup storage. The directory must be absolute, owned by the backup operator and mode `0700`. The default under `state/quorum-backups` is useful for staging. Independently retain the age recovery identity, TLS/SSH material, and application configuration. The archive contains full dedicated MongoDB data, including the replicated crawler checkpoint and MongoDB user and role definitions. Serve-only cache files, original deployment secrets, and checkpoints predating the MongoDB publisher require separate recovery copies.
- `./backup-quorum create` streams the dump into an encrypted candidate. Its output path becomes usable only after the MongoDB checks, age decryption, and streaming checksum verification all succeed. No plaintext dump is written to disk.
- Run `./backup-quorum verify /absolute/path/to/candidate-*.tar.age`, passing one explicit filename. Confirm an isolated restore before the first cutover or backup-format change. Then run `./backup-quorum commit /absolute/path/to/candidate-*.tar.age` with that filename. Commit verifies the candidate again, rejects an older or equal snapshot, and atomically replaces `latest.tar.age` after the candidate is flushed to disk. A failed candidate leaves the previous committed backup available. Other archives are independent of this retention policy. Schedule acquisition and explicit commit, and alert on failures or old snapshots.

## Keep one off-host copy

Install `receive-quorum-backup` as a root-owned executable on the recovery host. Give the backup host a dedicated SSH key that uses that forced command, a source-address restriction, and `restrict`. Keep the pinned receiver host key and the sender's private key in `private/backup-offsite-known-hosts` and `private/backup-offsite-ssh`. Set `PILOT_QUORUM_OFFSITE` to the restricted account and host. Run `backup-quorum-offsite` as the service's `ExecStartPost` after a verified local commit. The receiver replaces its copy only after the encrypted bytes match the expected SHA-256 digest. Keep the age recovery identity separately.

## Test a restore

Use a clean, disposable MongoDB replica member on an isolated recovery host, with matching MongoDB and Database Tools versions. The example assumes it listens only on loopback port `37117`, has no application user traffic, and accepts local restore commands. Verify that address belongs to the disposable deployment before restoring.

```bash
set -o pipefail
./backup-quorum verify /absolute/private/backup/path/latest.tar.age
./backup-quorum stream /absolute/private/backup/path/latest.tar.age |
  mongorestore --uri 'mongodb://127.0.0.1:37117/?directConnection=true' \
    --archive --gzip --oplogReplay --stopOnError
```

Use the full archive with `--oplogReplay`. Compare the expected application collections, document counts at a known checkpoint, and sample application records. Confirm a saved report can be opened and the crawler checkpoint can be read. If restore reports any error, discard that isolated target and start again with an empty one. The replay command must never use a production MongoDB URI.
