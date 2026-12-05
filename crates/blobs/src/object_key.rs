//! Object-store keys. Blobs are keyed by blob id, not space (design §14.1, G17): `{tenant}/b/{blob_id}/…`, so
//! moving or copying a record between spaces never re-uploads. Ids and addresses are lowercase hex.

use teisync_foundation::TenantId;

use crate::blob_ref::{Addr, BlobId, hex};
use crate::error::{BlobError, Result};

/// What an object holds.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ObjectKind<'a> {
    /// A sealed chunk at its address: `…/c/{addr}`.
    Chunk(Addr),
    /// A sealed manifest at its address: `…/m/{addr}`.
    Manifest(Addr),
    /// A server-made variant by name: `…/v/{name}`. Names are 1–64 of `a-z`, `0-9`, `-`, `_`, `.`.
    Variant(&'a str),
    /// The bytes of a `direct` blob: `…/d`.
    Direct,
}

/// The prefix every object of a blob shares, `{tenant}/b/{blob_id}`: deleting it deletes the file.
pub fn blob_prefix(tenant: TenantId, blob_id: BlobId) -> String {
    format!("{}/b/{}", hex(tenant.as_bytes()), blob_id.to_hex())
}

/// The object key `{tenant}/b/{blob_id}/{c|m|v|d}/…`.
pub fn object_key(tenant: TenantId, blob_id: BlobId, kind: ObjectKind<'_>) -> Result<String> {
    let prefix = blob_prefix(tenant, blob_id);
    Ok(match kind {
        ObjectKind::Chunk(addr) => format!("{prefix}/c/{}", addr.to_hex()),
        ObjectKind::Manifest(addr) => format!("{prefix}/m/{}", addr.to_hex()),
        ObjectKind::Variant(name) => {
            let ok = !name.is_empty()
                && name.len() <= 64
                && !name.starts_with('.')
                && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b));
            if !ok {
                return Err(BlobError::Invalid(format!("bad variant name {name:?}")));
            }
            format!("{prefix}/v/{name}")
        }
        ObjectKind::Direct => format!("{prefix}/d"),
    })
}
