change: §8.1, §8.2: `SyncStore::storage_size` (the database's bytes, and rows and bytes of the tables that grow with use) sampled into `teisync_storage_*` gauges; field classes for logs, metrics and spans
why: Dashboards must show storage growth, and what may reach a log store or a collector must be written down and tested (#193)
