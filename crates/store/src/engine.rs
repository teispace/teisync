//! The engine's own tables (design §8b) and opening a database for a schema.

use rusqlite::Connection;
use teisync_schema::{CollectionKind, Schema, sqlite};

use crate::StoreError;

const ENGINE_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS _ts_sub (id INTEGER PRIMARY KEY AUTOINCREMENT, stream TEXT NOT NULL, params BLOB NOT NULL, \
     space BLOB, list_version INTEGER NOT NULL DEFAULT 0, ids BLOB, updated_ms INTEGER NOT NULL DEFAULT 0, error TEXT, \
     UNIQUE (stream, params))",
    "CREATE TABLE IF NOT EXISTS _ts_blob (blob BLOB PRIMARY KEY NOT NULL, space BLOB NOT NULL, size INTEGER NOT NULL, \
     objects TEXT NOT NULL, staged TEXT NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, \
     next_at_ms INTEGER NOT NULL DEFAULT 0, error TEXT, created_ms INTEGER NOT NULL) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS _ts_blob_due ON _ts_blob (state, next_at_ms)",
    // When the server stops keeping a file this device downloaded (its field's retention, design §9): its cached
    // copy goes then.
    "CREATE TABLE IF NOT EXISTS _ts_blob_expiry (blob BLOB PRIMARY KEY NOT NULL, expires_ms INTEGER NOT NULL) \
     WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS _ts_blob_expiry_at ON _ts_blob_expiry (expires_ms)",
    // Transfers the host runs (background sessions, design §9): one task per object file. `dest` is set for a
    // download (with the file's value), NULL for an upload.
    "CREATE TABLE IF NOT EXISTS _ts_blob_task (id INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL, \
     path TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0, value BLOB, dest TEXT)",
    "CREATE INDEX IF NOT EXISTS _ts_blob_task_blob ON _ts_blob_task (blob)",
    // Files a space no longer needs, waiting to tell the server (design §9, garbage collection).
    "CREATE TABLE IF NOT EXISTS _ts_blob_release (blob BLOB NOT NULL, space BLOB NOT NULL, \
     attempts INTEGER NOT NULL DEFAULT 0, next_at_ms INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (blob, space)) WITHOUT ROWID",
    // When each window record was last in a window the server sent, so records no window lists are evicted later.
    "CREATE TABLE IF NOT EXISTS _ts_listed (space BLOB NOT NULL, coll INTEGER NOT NULL, id BLOB NOT NULL, \
     at_ms INTEGER NOT NULL, PRIMARY KEY (space, coll, id)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS _ts_listed_at ON _ts_listed (at_ms)",
    // Sync-rule subscriptions (design §6.3): the bucket each reads per space and how far, the records each holds,
    // and its time window.
    "CREATE TABLE IF NOT EXISTS _ts_rule_pos (sub INTEGER NOT NULL, space BLOB NOT NULL, bucket BLOB NOT NULL, \
     pos BLOB NOT NULL, PRIMARY KEY (sub, space)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS _ts_held (sub INTEGER NOT NULL, space BLOB NOT NULL, coll INTEGER NOT NULL, \
     id BLOB NOT NULL, PRIMARY KEY (sub, space, coll, id)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS _ts_held_rec ON _ts_held (space, coll, id)",
    "CREATE TABLE IF NOT EXISTS _ts_rule_sub (sub INTEGER PRIMARY KEY NOT NULL, since_field INTEGER, \
     since_window_ms INTEGER)",
    // Records this device wrote in a space that syncs by rules: kept for the window TTL unless a subscription
    // holds them (a bucket that lets go of one drops it at once).
    "CREATE TABLE IF NOT EXISTS _ts_own (space BLOB NOT NULL, coll INTEGER NOT NULL, id BLOB NOT NULL, \
     at_ms INTEGER NOT NULL, PRIMARY KEY (space, coll, id)) WITHOUT ROWID",
    // Records a person pinned: time never evicts them (design §6.3).
    "CREATE TABLE IF NOT EXISTS _ts_pin (space BLOB NOT NULL, coll INTEGER NOT NULL, id BLOB NOT NULL, \
     PRIMARY KEY (space, coll, id)) WITHOUT ROWID",
    // Records let go of for their age (load by recency, design §6.3): their `by` field and value, whether in Trash,
    // the highest seq of a change skipped for them since, and whether they are due to come back unasked.
    "CREATE TABLE IF NOT EXISTS _ts_evicted (space BLOB NOT NULL, coll INTEGER NOT NULL, id BLOB NOT NULL, \
     by_tag INTEGER NOT NULL, by_ms INTEGER NOT NULL, deleted INTEGER NOT NULL, seq INTEGER NOT NULL, due INTEGER NOT NULL, \
     PRIMARY KEY (space, coll, id)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS _ts_evicted_due ON _ts_evicted (due) WHERE due = 1",
    // Private spaces (load by recency, design §6.3): whether every change this device applied to a record since its
    // create named its month (`ok` 1), so the server can hand them all back and the record may be evicted; 0 once
    // one didn't. Those changes of a record that may be evicted or is, by the first 16 bytes of the digest of their
    // contents (not the one that created it: its `created_by`): a month's answer must hold each. `lost` 1: a server
    // restore may have lost it, so not until the log brings it again; 2: and the record came back without it, so it
    // applies to it then (sixteen zero bytes: chunks of its series, which nothing counts). And the changes that didn't
    // name it that came for a record already evicted, by the digest of their contents, merged in when it is back; `seq`
    // 0: a server restore took it back, and the log hasn't brought the change again.
    "CREATE TABLE IF NOT EXISTS _ts_bucketed (space BLOB NOT NULL, coll INTEGER NOT NULL, id BLOB NOT NULL, \
     ok INTEGER NOT NULL, PRIMARY KEY (space, coll, id)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS _ts_owed (space BLOB NOT NULL, coll INTEGER NOT NULL, id BLOB NOT NULL, \
     change BLOB NOT NULL, lost INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (space, coll, id, change)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS _ts_owed_missing ON _ts_owed (lost) WHERE lost = 2",
    "CREATE TABLE IF NOT EXISTS _ts_stash (space BLOB NOT NULL, coll INTEGER NOT NULL, id BLOB NOT NULL, \
     digest BLOB NOT NULL, seq INTEGER NOT NULL, change BLOB NOT NULL, PRIMARY KEY (space, coll, id, digest)) \
     WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS _ts_meta (k TEXT PRIMARY KEY NOT NULL, v BLOB) WITHOUT ROWID",
    // The heads of each space's log and key log the last account-feed handshakes listed (design §6.3): a space
    // behind them is pulled, after a restart too.
    "CREATE TABLE IF NOT EXISTS _ts_head (space BLOB PRIMARY KEY NOT NULL, head INTEGER NOT NULL, keys INTEGER NOT NULL) \
     WITHOUT ROWID",
    // The account's spaces at the last handshake.
    "CREATE TABLE IF NOT EXISTS _ts_grant (space BLOB PRIMARY KEY NOT NULL, kind TEXT NOT NULL, mode INTEGER NOT NULL, \
     status INTEGER NOT NULL, role INTEGER NOT NULL, parent BLOB) WITHOUT ROWID",
    // Spaces the account lost access to, whose data this device dropped, until the app dismisses them or the account
    // is back in the space: its kind, when, and how many pending changes went to "Couldn't sync".
    "CREATE TABLE IF NOT EXISTS _ts_left (space BLOB PRIMARY KEY NOT NULL, kind TEXT NOT NULL, left_ms INTEGER NOT NULL, \
     couldnt_sync INTEGER NOT NULL) WITHOUT ROWID",
    // Per space: the device's last device_seq and the highest server seq applied. `cursor` is unused (nothing ever
    // set it; whether a space syncs in full comes from its grant, `Store::syncs_in_full`), kept so the layout stays.
    "CREATE TABLE IF NOT EXISTS _ts_space (space BLOB PRIMARY KEY NOT NULL, device_seq INTEGER NOT NULL DEFAULT 0, \
     cursor BLOB, applied_seq INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID",
    // A bootstrap snapshot in progress (design §6.5): its seq and where the next page starts; and the records its
    // pages named, so the last page can drop what the device holds that the server no longer has.
    "CREATE TABLE IF NOT EXISTS _ts_boot (space BLOB PRIMARY KEY NOT NULL, upto INTEGER NOT NULL, pos BLOB NOT NULL) \
     WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS _ts_boot_seen (space BLOB NOT NULL, coll INTEGER NOT NULL, id BLOB NOT NULL, \
     PRIMARY KEY (space, coll, id)) WITHOUT ROWID",
    // Spaces due a snapshot bootstrap although their log is there: a schema lifted a visibility restriction
    // (design §6.3.2), and the log this device read left that collection's records out.
    "CREATE TABLE IF NOT EXISTS _ts_resnap (space BLOB PRIMARY KEY NOT NULL) WITHOUT ROWID",
    // Change sets waiting for upload, FIFO per space.
    "CREATE TABLE IF NOT EXISTS _ts_outbox (n INTEGER PRIMARY KEY AUTOINCREMENT, change_id BLOB UNIQUE NOT NULL, \
     space BLOB NOT NULL, body BLOB NOT NULL)",
    "CREATE INDEX IF NOT EXISTS _ts_outbox_space ON _ts_outbox(space, n)",
    // Own change sets the server accepted, kept 14 days to push again after a server restore (design §6.5), and
    // those queued to go again, ahead of the outbox.
    "CREATE TABLE IF NOT EXISTS _ts_acked (change_id BLOB PRIMARY KEY NOT NULL, space BLOB NOT NULL, \
     device_seq INTEGER NOT NULL, body BLOB NOT NULL, acked_ms INTEGER NOT NULL) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS _ts_acked_at ON _ts_acked (acked_ms)",
    "CREATE TABLE IF NOT EXISTS _ts_repush (change_id BLOB PRIMARY KEY NOT NULL, space BLOB NOT NULL, \
     device_seq INTEGER NOT NULL, body BLOB NOT NULL) WITHOUT ROWID",
    // Spaces read again after a server restore: a snapshot that reads one forgets which changes it had applied.
    "CREATE TABLE IF NOT EXISTS _ts_restored (space BLOB PRIMARY KEY NOT NULL) WITHOUT ROWID",
    // Confirmed merge state of each record (only for records the server has confirmed changes to).
    "CREATE TABLE IF NOT EXISTS _ts_base (space BLOB NOT NULL, coll INTEGER NOT NULL, id BLOB NOT NULL, \
     state BLOB NOT NULL, PRIMARY KEY (space, coll, id)) WITHOUT ROWID",
    // Series chunks (append collections with a parent): one immutable row per chunk, in series order, with the
    // chunk's first and last key so a range read decodes only the chunks it overlaps.
    "CREATE TABLE IF NOT EXISTS _ts_series (space BLOB NOT NULL, coll INTEGER NOT NULL, parent BLOB NOT NULL, \
     seq INTEGER NOT NULL, id BLOB NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL, points BLOB NOT NULL, \
     PRIMARY KEY (space, coll, parent, seq, id)) WITHOUT ROWID",
    // Series deleted on this device or by another: a chunk ordered before the delete but applied after it stays out.
    "CREATE TABLE IF NOT EXISTS _ts_series_deleted (space BLOB NOT NULL, coll INTEGER NOT NULL, parent BLOB NOT NULL, \
     PRIMARY KEY (space, coll, parent)) WITHOUT ROWID",
    // Spaces that live only on this device (design §8b, local-only data): nothing written in them syncs.
    "CREATE TABLE IF NOT EXISTS _ts_local_space (space BLOB PRIMARY KEY NOT NULL, kind TEXT NOT NULL, \
     created_ms INTEGER NOT NULL) WITHOUT ROWID",
    // Fields marked `local = true`: their merge state, kept on this device across merges and rebuilds.
    "CREATE TABLE IF NOT EXISTS _ts_local_field (space BLOB NOT NULL, coll INTEGER NOT NULL, id BLOB NOT NULL, \
     tag INTEGER NOT NULL, state BLOB NOT NULL, PRIMARY KEY (space, coll, id, tag)) WITHOUT ROWID",
    // Record history (`history_days`, #172): each change's diff of a record as this device saw it, by stamp.
    "CREATE TABLE IF NOT EXISTS _ts_history (space BLOB NOT NULL, coll INTEGER NOT NULL, id BLOB NOT NULL, \
     change_id BLOB NOT NULL, hlc INTEGER NOT NULL, device BLOB NOT NULL, diff BLOB NOT NULL, \
     PRIMARY KEY (space, coll, id, change_id)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS _ts_history_change ON _ts_history (change_id)",
    "CREATE INDEX IF NOT EXISTS _ts_history_at ON _ts_history (coll, hlc)",
    // Changes this device undid, and the change that undid each: a counter isn't taken back twice for one change.
    "CREATE TABLE IF NOT EXISTS _ts_undone (change_id BLOB PRIMARY KEY NOT NULL, undo BLOB NOT NULL) WITHOUT ROWID",
    // kv entries: visible and confirmed state.
    "CREATE TABLE IF NOT EXISTS _ts_kv (space BLOB NOT NULL, coll INTEGER NOT NULL, key BLOB NOT NULL, \
     entry BLOB NOT NULL, base BLOB, PRIMARY KEY (space, coll, key)) WITHOUT ROWID",
    // Ops the confirmed state couldn't take, kept for a build that can (design §4.3): an op of a newer kind, or a
    // write a field state of a newer kind held off, with the change, seq and stamp, in the order they came, and the
    // record when this build can tell it (NULL for an op of a newer kind). `k` counts the equal ops before it in the
    // change, so equal ops stay apart and a change met again (whatever copy of it) notes nothing twice.
    "CREATE TABLE IF NOT EXISTS _ts_unknown (n INTEGER PRIMARY KEY, space BLOB NOT NULL, change_id BLOB NOT NULL, \
     k INTEGER NOT NULL, seq INTEGER NOT NULL, hlc INTEGER NOT NULL, device BLOB NOT NULL, coll INTEGER, id BLOB, \
     op BLOB NOT NULL, UNIQUE (change_id, op, k))",
    "CREATE INDEX IF NOT EXISTS _ts_unknown_rec ON _ts_unknown (space, coll, id)",
    // Records whose confirmed state holds a field state of a newer kind.
    "CREATE TABLE IF NOT EXISTS _ts_unknown_state (space BLOB NOT NULL, coll INTEGER NOT NULL, id BLOB NOT NULL, \
     PRIMARY KEY (space, coll, id)) WITHOUT ROWID",
    // Records a snapshot of a readable or server space replaced while ops of a newer kind up to its seq were kept:
    // such an op, once read, isn't applied to them again (the server folded it in).
    "CREATE TABLE IF NOT EXISTS _ts_unknown_snap (space BLOB NOT NULL, coll INTEGER NOT NULL, id BLOB NOT NULL, \
     upto INTEGER NOT NULL, PRIMARY KEY (space, coll, id)) WITHOUT ROWID",
    // What each change of a move brought to a record's counters and sets, as the ops that did ([`crate::brought`]); an
    // all-zero change is what the copy was found to have when that wasn't known.
    "CREATE TABLE IF NOT EXISTS _ts_brought (space BLOB NOT NULL, coll INTEGER NOT NULL, id BLOB NOT NULL, \
     change_id BLOB NOT NULL, ops BLOB NOT NULL, PRIMARY KEY (space, coll, id, change_id)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS _ts_brought_change ON _ts_brought (change_id)",
    // How often a waiting part of a move or an import went again after a refusal ([`crate::again`]).
    "CREATE TABLE IF NOT EXISTS _ts_again (change_id BLOB PRIMARY KEY NOT NULL, times INTEGER NOT NULL) WITHOUT ROWID",
    // Changes already applied (dedupe), with their server seq.
    "CREATE TABLE IF NOT EXISTS _ts_applied (change_id BLOB PRIMARY KEY NOT NULL, space BLOB NOT NULL, \
     seq INTEGER NOT NULL) WITHOUT ROWID",
    // `first_wins` claims of this device's changes that lost to earlier ones (design §4.2), until the app dismisses
    // them: the claimed value and the winner's, encoded.
    "CREATE TABLE IF NOT EXISTS _ts_lost_claim (change_id BLOB NOT NULL, coll INTEGER NOT NULL, id BLOB NOT NULL, \
     tag INTEGER NOT NULL, space BLOB NOT NULL, claimed BLOB NOT NULL, winner BLOB NOT NULL, at_ms INTEGER NOT NULL, \
     PRIMARY KEY (change_id, coll, id, tag)) WITHOUT ROWID",
    // Changes the server refused, with the reason, shown to the user.
    "CREATE TABLE IF NOT EXISTS _ts_couldnt_sync (change_id BLOB PRIMARY KEY NOT NULL, space BLOB NOT NULL, \
     code TEXT NOT NULL, message TEXT NOT NULL, body BLOB NOT NULL) WITHOUT ROWID",
    // Remote changes this device couldn't open (no key yet, or a bad signature), kept as the envelope bytes.
    "CREATE TABLE IF NOT EXISTS _ts_quarantine (change_id BLOB PRIMARY KEY NOT NULL, space BLOB NOT NULL, \
     seq INTEGER NOT NULL, reason TEXT NOT NULL, body BLOB NOT NULL) WITHOUT ROWID",
    // The keyring (design §7.3): secrets are sealed by the caller before they get here.
    "CREATE TABLE IF NOT EXISTS _ts_key_space (space BLOB PRIMARY KEY NOT NULL, private INTEGER NOT NULL DEFAULT 0, \
     cursor INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS _ts_key_epoch (space BLOB NOT NULL, epoch INTEGER NOT NULL, sealed BLOB NOT NULL, \
     PRIMARY KEY (space, epoch)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS _ts_key_member (space BLOB NOT NULL, idx INTEGER NOT NULL, entry BLOB NOT NULL, \
     PRIMARY KEY (space, idx)) WITHOUT ROWID",
    // A member device's signing key and the account that certified it (NULL: stored before it was kept).
    "CREATE TABLE IF NOT EXISTS _ts_key_device (space BLOB NOT NULL, device BLOB NOT NULL, sign BLOB NOT NULL, \
     account BLOB, PRIMARY KEY (space, device)) WITHOUT ROWID",
    // A space's MLS group on this device (#186), by kind: its state (sealed by the caller), its ratchet tree in pages
    // (public), key packages members posted (public), this device's own key package secret (sealed), bookkeeping.
    "CREATE TABLE IF NOT EXISTS _ts_key_mls (space BLOB NOT NULL, kind INTEGER NOT NULL, id BLOB NOT NULL, \
     bytes BLOB NOT NULL, PRIMARY KEY (space, kind, id)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS _ts_franking (space BLOB NOT NULL, id BLOB NOT NULL, commitment BLOB NOT NULL, \
     tag BLOB NOT NULL, PRIMARY KEY (space, id)) WITHOUT ROWID",
    // The account each device that wrote a record here writes for, in readable and server spaces (design §14.1,
    // G1): NULL until the server named it, empty when the server knows none.
    "CREATE TABLE IF NOT EXISTS _ts_author (space BLOB NOT NULL, device BLOB NOT NULL, author BLOB, \
     PRIMARY KEY (space, device)) WITHOUT ROWID",
];

/// Columns added to engine tables after they first shipped: (table, column, type). A database made before gets
/// them when it opens; rows it holds read NULL there.
/// What a column of [`ENGINE_COLUMNS`] holds for the rows there when it is added.
const ENGINE_BACKFILL: &[(&str, &str, &str)] = &[
    // Outbox changes from before: they may have gone up already, with no answer back (#445).
    ("_ts_outbox", "sent", "UPDATE _ts_outbox SET sent = 1"),
];

const ENGINE_COLUMNS: &[(&str, &str, &str)] = &[
    ("_ts_key_device", "account", "BLOB"),
    // An outbox change's pushes: NULL never pushed; 1 pushed to this server; 2 pushed before a server restore, so
    // the old server may have taken it without its answer coming back (design §6.5, #445).
    ("_ts_outbox", "sent", "INTEGER"),
    // The blob field a queued upload is for and its media type (design §9, upload policies).
    ("_ts_blob", "field", "TEXT"),
    ("_ts_blob", "media_type", "TEXT"),
    // A query stream's next page (design §6.4).
    ("_ts_sub", "next_cursor", "BLOB"),
    // 1: the applied change has no counter in it, so applying it again changes nothing and its row can go once the
    // log is past it (#385). NULL (rows from before) stays.
    ("_ts_applied", "again", "INTEGER"),
    // The stamps that set an evicted record's `by` value and its Trash state: a change applied again after a server
    // restore doesn't undo a newer one (#385). NULL: any write counts.
    ("_ts_evicted", "by_stamp", "BLOB"),
    ("_ts_evicted", "deleted_stamp", "BLOB"),
    // In a private space, the digest of the contents of the change whose `Create` was a record's first here, carried
    // to its marker when it is evicted: that change creates the record whenever it is judged again, and any other's
    // `Create` is an update (design §6.3). NULL: not known (a record from before, or from a snapshot): every `Create`
    // is an update.
    ("_ts_base", "created_by", "BLOB"),
    ("_ts_evicted", "created_by", "BLOB"),
    // Where a record's confirmed state is from when the server sent it (see `asof`): the number of the server's log,
    // and the seq in it up to which the state holds every change (NULL: the server didn't say). Both NULL: made here
    // from the log (or from before this was kept). And the last such log each change was met in (0: from before).
    ("_ts_base", "as_log", "INTEGER"),
    ("_ts_base", "as_seq", "INTEGER"),
    ("_ts_applied", "log", "INTEGER NOT NULL DEFAULT 0"),
    // The highest seq of the server's log this device applied out of turn (its own changes, as the server takes them).
    ("_ts_space", "own_seq", "INTEGER NOT NULL DEFAULT 0"),
    // The highest seq of the server's log a record's state sent here was as of.
    ("_ts_space", "sent_seq", "INTEGER NOT NULL DEFAULT 0"),
    // Where a change going again after a server restore may be in the restored log: at the seq it had in the log before
    // (`gone` 1: another is there), or, once it is pushed again, past `sent`, the furthest this device knew of the log
    // then.
    ("_ts_repush", "seq", "INTEGER"),
    ("_ts_repush", "gone", "INTEGER NOT NULL DEFAULT 0"),
    ("_ts_repush", "sent", "INTEGER"),
    // The furthest this device knew of the server's log as it first pushed an outbox change to this server (`sent` 1):
    // if the server took it, it is past there. NULL: not known.
    ("_ts_outbox", "known", "INTEGER"),
    // The empty copy of a change listed in "Couldn't sync" (design §8b): how often it went up, and 1 more when the
    // change itself never did. While it is at most 1, a server that has the change already has the change itself; past
    // that it may be the copy. NULL: any other change.
    ("_ts_outbox", "turn", "INTEGER"),
    ("_ts_repush", "turn", "INTEGER"),
];

/// Indexes on [`ENGINE_COLUMNS`], made once those are there.
const ENGINE_COLUMN_INDEXES: &[&str] = &[
    // Each change of a restored log looks for one going again that had its seq (`restore::another_there`). Not by space
    // first: the queue is mostly of one space, and an index on that slows the queries that name only the space.
    "CREATE INDEX IF NOT EXISTS _ts_repush_seq ON _ts_repush (seq) WHERE gone = 0",
];

/// The columns `table` has.
fn columns(conn: &Connection, table: &str) -> Result<Vec<String>, StoreError> {
    Ok(conn
        .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?)
}

/// Prepares a connection: pragmas, engine tables (with the columns added since), collection tables, columns a newer
/// schema renamed (from a field's alias) or added, indexes, and search indexes.
pub(crate) fn prepare(conn: &Connection, schema: &Schema) -> Result<(), StoreError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = OFF; \
         PRAGMA busy_timeout = 5000;",
    )?;
    let tx = conn.unchecked_transaction()?;
    for s in ENGINE_DDL {
        tx.execute(s, [])?;
    }
    for (table, column, ty) in ENGINE_COLUMNS {
        if !columns(&tx, table)?.iter().any(|c| c == column) {
            tx.execute(&format!("ALTER TABLE {table} ADD COLUMN {column} {ty}"), [])?;
            for (t, c, fill) in ENGINE_BACKFILL {
                if t == table && c == column {
                    tx.execute(fill, [])?;
                }
            }
        }
    }
    for s in ENGINE_COLUMN_INDEXES {
        tx.execute(s, [])?;
    }
    for c in schema.collections.values() {
        // The table first, then the columns renamed or added since it was made, then its indexes, which may name
        // them.
        let mut ddl = sqlite::collection_ddl(c).into_iter();
        if let Some(table) = ddl.next() {
            tx.execute(&table, [])?;
            // Tables made before redirects (design §4.3) get the header column; their rows hold none.
            let t = sqlite::table_name(c);
            if !columns(&tx, &t)?.iter().any(|e| e == "_redirect") {
                tx.execute(&format!("ALTER TABLE {t} ADD COLUMN _redirect BLOB"), [])?;
            }
        }
        if c.kind == CollectionKind::Table {
            let table = sqlite::table_name(c);
            for s in sqlite::renamed_columns(c, &columns(&tx, &table)?) {
                tx.execute(&s, [])?;
            }
            let existing = columns(&tx, &table)?;
            for f in c.live_fields() {
                if !existing.iter().any(|e| e == &f.name) {
                    tx.execute(
                        &format!(
                            "ALTER TABLE {table} ADD COLUMN {} {}",
                            sqlite::quote(&f.name),
                            sqlite::column_type(&f.ty)
                        ),
                        [],
                    )?;
                }
            }
        }
        for s in ddl {
            tx.execute(&s, [])?;
        }
    }
    crate::fts::prepare(&tx, schema)?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// Each change of a restored log looks for one going again that had its seq: by an index, however many are queued,
    /// also in a database from before devices kept those seqs.
    #[test]
    fn a_change_going_again_is_found_by_its_seq() {
        let conn = Connection::open_in_memory().unwrap();
        let schema = Schema::from_toml("version = 1").unwrap();
        prepare(&conn, &schema).unwrap();
        conn.execute_batch(
            "DROP INDEX _ts_repush_seq; ALTER TABLE _ts_repush DROP COLUMN seq; \
             ALTER TABLE _ts_repush DROP COLUMN gone; ALTER TABLE _ts_repush DROP COLUMN sent;",
        )
        .unwrap();
        prepare(&conn, &schema).unwrap();
        let plan: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {}", crate::restore::ANOTHER_THERE))
            .unwrap()
            .query_map(rusqlite::params![[1u8; 16], 1, [2u8; 16]], |r| r.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(plan, ["SEARCH _ts_repush USING INDEX _ts_repush_seq (seq=?)"]);
    }

    #[test]
    fn a_renamed_field_keeps_its_column_and_a_new_one_its_index() {
        let conn = Connection::open_in_memory().unwrap();
        let v1 = Schema::from_toml(
            "version = 1\n[collections.ride]\nid = 1\nfields = { distance = { tag = 1, type = \"i64\" } }\n\
             [collections.ride.indexes]\nby_distance = [\"distance\"]",
        )
        .unwrap();
        prepare(&conn, &v1).unwrap();
        conn.execute("INSERT INTO c_ride (id, _space, distance) VALUES (x'01', x'02', 42)", []).unwrap();
        let v2 = Schema::from_toml(
            "version = 2\n[collections.ride]\nid = 1\nfields = { distance_m = { tag = 1, type = \"i64\", aliases = \
             [\"distance\"] }, climb = { tag = 2, type = \"i64\" } }\n[collections.ride.indexes]\n\
             by_distance = [\"distance_m\"]\nby_climb = [\"climb\"]",
        )
        .unwrap();
        prepare(&conn, &v2).unwrap();
        prepare(&conn, &v2).unwrap();
        let cols = columns(&conn, "c_ride").unwrap();
        assert!(cols.iter().any(|c| c == "distance_m") && !cols.iter().any(|c| c == "distance"), "{cols:?}");
        let d: i64 = conn.query_row("SELECT distance_m FROM c_ride", [], |r| r.get(0)).unwrap();
        assert_eq!(d, 42, "the value stays in the renamed column");
        let plan: String = conn
            .query_row("EXPLAIN QUERY PLAN SELECT id FROM c_ride WHERE _space = x'02' AND climb = 1", [], |r| r.get(3))
            .unwrap();
        assert!(plan.contains("c_ride_by_climb"), "an index on a field the table didn't have: {plan}");
    }

    #[test]
    fn a_database_made_before_gets_the_added_columns_and_keeps_its_rows() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute(
            "CREATE TABLE _ts_key_device (space BLOB NOT NULL, device BLOB NOT NULL, sign BLOB NOT NULL, \
             PRIMARY KEY (space, device)) WITHOUT ROWID",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO _ts_key_device (space, device, sign) VALUES (x'01', x'02', x'03')", []).unwrap();
        let schema = Schema::from_toml("version = 1").unwrap();
        prepare(&conn, &schema).unwrap();
        prepare(&conn, &schema).unwrap();
        assert!(columns(&conn, "_ts_key_device").unwrap().iter().any(|c| c == "account"));
        let account: Option<Vec<u8>> = conn.query_row("SELECT account FROM _ts_key_device", [], |r| r.get(0)).unwrap();
        assert_eq!(account, None, "the old row stays, with no account");
    }
}
