//! 16-byte identifiers (UUID layout) and the schema's numeric ids. Design §3.

use std::fmt;
use std::str::FromStr;

/// A string that isn't a valid 16-byte id.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a valid id: {0}")]
pub struct IdParseError(String);

macro_rules! id16 {
    ($(#[$doc:meta])* $name:ident, $new:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, serde::Serialize, serde::Deserialize)]
        pub struct $name([u8; 16]);

        impl $name {
            /// The id from its 16 bytes.
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            /// The 16 bytes, in UUID byte order.
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }

            /// The id from a byte slice; `None` unless it is exactly 16 bytes.
            pub fn from_slice(bytes: &[u8]) -> Option<Self> {
                <[u8; 16]>::try_from(bytes).ok().map(Self)
            }

            /// The all-zero id, used only as a placeholder in tests and defaults.
            pub const fn nil() -> Self {
                Self([0; 16])
            }

            id16!(@new $new);
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                uuid::Uuid::from_bytes(self.0).hyphenated().fmt(f)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({self})", stringify!($name))
            }
        }

        impl FromStr for $name {
            type Err = IdParseError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                uuid::Uuid::parse_str(s).map(|u| Self(u.into_bytes())).map_err(|_| IdParseError(s.to_owned()))
            }
        }
    };
    (@new v7) => {
        /// A new time-ordered id (UUIDv7) for `unix_ms`. Ids made on devices are globally unique, so records can
        /// move between spaces without coordination.
        pub fn new_v7(unix_ms: u64) -> Self {
            let ts = uuid::Timestamp::from_unix(uuid::NoContext, unix_ms / 1000, ((unix_ms % 1000) * 1_000_000) as u32);
            Self(uuid::Uuid::new_v7(ts).into_bytes())
        }
    };
    (@new v4) => {
        /// A new random id (UUIDv4). Random so it reveals no creation time in private headers.
        pub fn new_random() -> Self {
            Self(uuid::Uuid::new_v4().into_bytes())
        }
    };
    (@new none) => {};
}

id16!(
    /// An app or organisation using one server. Leads every server key.
    TenantId,
    v4
);
id16!(
    /// The unit of sharing, ordering, keys, authority and quota (UUIDv7).
    SpaceId,
    v7
);
id16!(
    /// A person, assigned by the server from the auth subject.
    AccountId,
    v4
);
id16!(
    /// A record. Opaque 16 bytes: UUIDv7 by default, [`RecordId::derived`] for rows that must exist once,
    /// and any unique 16 bytes for imported data.
    RecordId,
    v7
);

impl RecordId {
    /// The id of the one record for `key` in a collection of a space (settings rows, one metric per ride, one-to-one
    /// chats): the first 16 bytes of `SHA-256("teisync/v1/rid" ‖ space ‖ collection ‖ key)`. Every device derives
    /// the same id, so concurrent creates merge into one record. Design §14.1.
    pub fn derived(space: SpaceId, coll: CollectionId, key: &[u8]) -> Self {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"teisync/v1/rid");
        h.update(space.as_bytes());
        h.update(coll.0.to_be_bytes());
        h.update(key);
        let d = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        Self(out)
    }
}
id16!(
    /// One install of an app (random).
    DeviceId,
    v4
);
id16!(
    /// One change set; the idempotency key (random).
    ChangeId,
    v4
);

/// A collection's number in the schema. Never reused.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, serde::Serialize, serde::Deserialize)]
pub struct CollectionId(pub u32);

/// A field's number in its collection. Never reused or renumbered; a retired tag stays retired.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, serde::Serialize, serde::Deserialize)]
pub struct FieldTag(pub u32);

impl fmt::Display for CollectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Display for FieldTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v7_ids_sort_by_time_and_round_trip() {
        let a = RecordId::new_v7(1_700_000_000_000);
        let b = RecordId::new_v7(1_700_000_000_001);
        assert!(a < b);
        let parsed: RecordId = a.to_string().parse().unwrap();
        assert_eq!(parsed, a);
        assert_eq!(RecordId::from_slice(a.as_bytes()), Some(a));
        assert_eq!(RecordId::from_slice(&[1, 2]), None);
    }

    #[test]
    fn random_ids_differ_and_reject_garbage() {
        assert_ne!(ChangeId::new_random(), ChangeId::new_random());
        assert!("nope".parse::<DeviceId>().is_err());
        let s = SpaceId::from_bytes([1; 16]);
        assert_eq!(RecordId::derived(s, CollectionId(1), b"k"), RecordId::derived(s, CollectionId(1), b"k"));
        assert_ne!(RecordId::derived(s, CollectionId(1), b"k"), RecordId::derived(s, CollectionId(2), b"k"));
        assert_eq!(format!("{:?}", SpaceId::nil()), "SpaceId(00000000-0000-0000-0000-000000000000)");
    }
}
