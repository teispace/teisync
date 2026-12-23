change: §8.2: prune leaves the change each key of a `log = "latest"` kv collection keeps (and its `kv_latest` row and bytes) below the floor, by a new index on the change (migrations 0031 on Postgres and SQLite, 0027 on MySQL); `SyncStore::kv_page` reads them by key digest
why: Bootstrap snapshots can carry kv entries, so spaces with latest kv collections can keep a bounded log (#299, part 1)
