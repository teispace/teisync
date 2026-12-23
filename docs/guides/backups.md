# Backups and restore

teisync keeps its state in the database and the file store; the server itself is stateless. Back up both with
their own tools.

| What | How |
|---|---|
| Postgres | continuous archiving with point-in-time recovery (`pg_basebackup` and WAL archiving), or your provider's snapshots |
| MySQL | binary-log based backups |
| SQLite (one node) | `sqlite3 data.db ".backup backup.db"` |
| Files | bucket versioning or replication (S3), a filesystem snapshot (`fs`) |
| Configuration and secrets | your secret manager: without the session key and webhook secrets a restored server can't serve the same clients |
| Field keys (`[field_keys]`) | apart from the database, kept only as long as a destroyed key may linger |

A backup of a private space holds only ciphertext, sealed keys and signed key logs. A backup of a readable space
holds the app's data in the clear: protect it like the live database.

## Restoring

1. Restore the database, then the file store from the same point or later.
2. Delete the stored epoch, so devices can tell the restored database from the old one:
   `DELETE FROM meta WHERE key = 'backend_epoch';` (the server makes a new one at start).
3. If you restored a field key directory or OpenBao, run `teisync-server destroy-field-keys teisync.toml` before
   starting the nodes.
4. Start the nodes.

Devices that synced after the backup hold changes the restored server lacks. Re-pushing them automatically is
tracked in [#184](https://github.com/teispace/teisync/issues/184) and not complete yet, so prefer point-in-time
recovery to the latest moment you can.

Upgrades take a backup first and roll back by restoring it: [Running in production § Upgrades and
migrations](../operations.md#upgrades-and-migrations). The full procedure, field keys included, is
[§ Backups and restore](../operations.md#backups-and-restore).
