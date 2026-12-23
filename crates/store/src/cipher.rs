//! Keying the database for encryption at rest (design §7.5): the store applies the app's key to its connection
//! before any statement reads or writes the file.
//!
//! The codec itself (SQLCipher, or SQLite3 Multiple Ciphers in SQLCipher v4 mode) comes from the SQLite the app
//! links; the store only keys it. `teisync-sqlite-sys`'s `cipher` feature links SQLite3 Multiple Ciphers. A key
//! given to a SQLite without a codec fails the open instead of leaving the data in the clear.

use rusqlite::{Connection, ErrorCode, OptionalExtension};
// Linked even when nothing names it: with its `cipher` feature it provides the SQLite symbols rusqlite calls.
use teisync_sqlite_sys as _;
use zeroize::Zeroizing;

use crate::StoreError;

/// The raw 32-byte key that encrypts a store at rest. Keep it in the platform's key store (Keychain, Keystore) and
/// pass it at every open; the store keeps it in memory only, zeroes it on drop, and never prints it.
#[derive(Clone)]
pub struct StoreKey(Zeroizing<[u8; 32]>);

impl StoreKey {
    /// A key from its 32 bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

impl std::fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoreKey(..)")
    }
}

/// Keys `conn`, which nothing has used yet. Fails with [`StoreError::NoCipher`] when the linked SQLite has no codec
/// and with [`StoreError::WrongKey`] when the key doesn't open the file.
pub(crate) fn apply(conn: &Connection, key: &StoreKey) -> Result<(), StoreError> {
    match codec(conn)? {
        None => return Err(StoreError::NoCipher),
        // SQLite3 Multiple Ciphers defaults to another scheme: pick SQLCipher v4's (design §7.5) before the key.
        Some(Codec::MultipleCiphers) => conn.execute_batch("PRAGMA cipher = 'sqlcipher'; PRAGMA legacy = 4;")?,
        Some(Codec::SqlCipher) => {}
    }
    // A raw key, used as is (no passphrase derivation). The statement holds the key, so it lives in a buffer that is
    // zeroed on drop and sized up front so it never reallocates; SQLite's error text is dropped in case it quotes it.
    let mut sql = Zeroizing::new(String::with_capacity(96));
    sql.push_str("PRAGMA key = \"x'");
    for b in key.0.iter() {
        sql.push(hex(b >> 4));
        sql.push(hex(b & 0xf));
    }
    sql.push_str("'\";");
    conn.execute_batch(&sql).map_err(|e| match e {
        rusqlite::Error::SqliteFailure(f, _) => StoreError::Db(rusqlite::Error::SqliteFailure(f, None)),
        _ => StoreError::Invalid("the store key couldn't be applied".into()),
    })?;
    // The codec reads the first page only now: a wrong key, or a file that isn't encrypted, fails here.
    match conn.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get::<_, i64>(0)) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(f, _)) if f.code == ErrorCode::NotADatabase => Err(StoreError::WrongKey),
        Err(e) => Err(e.into()),
    }
}

/// An encryption codec in the linked SQLite.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Codec {
    /// SQLCipher (answers `PRAGMA cipher_version`, not `PRAGMA cipher`).
    SqlCipher,
    /// SQLite3 Multiple Ciphers (answers `PRAGMA cipher` with its current scheme).
    MultipleCiphers,
}

/// The linked SQLite's codec, if any. Plain SQLite ignores both pragmas and returns no row.
fn codec(conn: &Connection) -> Result<Option<Codec>, StoreError> {
    let answers = |pragma: &str| -> Result<bool, StoreError> {
        let row = conn.query_row(pragma, [], |r| r.get::<_, Option<String>>(0)).optional()?;
        Ok(row.flatten().is_some_and(|v| !v.is_empty()))
    };
    Ok(if answers("PRAGMA cipher")? {
        Some(Codec::MultipleCiphers)
    } else if answers("PRAGMA cipher_version")? {
        Some(Codec::SqlCipher)
    } else {
        None
    })
}

fn hex(nibble: u8) -> char {
    char::from(b"0123456789abcdef"[usize::from(nibble & 0xf)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_shows_the_key() {
        let key = StoreKey::from_bytes([0xab; 32]);
        let shown = format!("{key:?}");
        assert_eq!(shown, "StoreKey(..)");
        assert!(!shown.contains("ab"));
    }

    #[test]
    fn plain_sqlite_has_no_codec() {
        // The tests link plain bundled SQLite.
        let conn = Connection::open_in_memory().unwrap();
        assert_eq!(codec(&conn).unwrap(), None);
        assert!(matches!(apply(&conn, &StoreKey::from_bytes([1; 32])), Err(StoreError::NoCipher)));
    }
}
