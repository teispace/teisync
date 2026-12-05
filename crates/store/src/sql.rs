//! Statements through the connection's prepared-statement cache.
//!
//! `Connection::execute` and `query_row` parse and plan their SQL on every call; on the write and apply paths that
//! parsing cost more than the work itself. These run the same SQL through `prepare_cached`, so each distinct
//! statement is prepared once per connection.

use rusqlite::{Connection, Params, Row};

/// How many prepared statements a connection keeps (the engine's own plus a few per collection).
pub(crate) const CACHE_CAPACITY: usize = 256;

pub(crate) trait Cached {
    /// [`Connection::execute`], with the statement cached.
    fn exec<P: Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize>;

    /// [`Connection::query_row`], with the statement cached.
    fn row<T, P: Params, F: FnOnce(&Row<'_>) -> rusqlite::Result<T>>(
        &self,
        sql: &str,
        params: P,
        f: F,
    ) -> rusqlite::Result<T>;
}

impl Cached for Connection {
    fn exec<P: Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize> {
        self.prepare_cached(sql)?.execute(params)
    }

    fn row<T, P: Params, F: FnOnce(&Row<'_>) -> rusqlite::Result<T>>(
        &self,
        sql: &str,
        params: P,
        f: F,
    ) -> rusqlite::Result<T> {
        self.prepare_cached(sql)?.query_row(params, f)
    }
}
