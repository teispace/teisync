change: §8b: the store is keyed on open: `Store::open_keyed`, `Config::store_key`, `OpenRequest.store_key` (11), Swift and Kotlin `storeKey`; fails closed without a codec
why: Apps keep the store encrypted at rest without a SQLite auto extension (#217)
