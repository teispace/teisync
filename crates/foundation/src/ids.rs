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

/// The first 16 bytes of SHA-256 over `parts`, in order.
fn derive16(parts: &[&[u8]]) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

impl RecordId {
    /// The id of the one record for `key` in a collection of a space (settings rows, one metric per day, one-to-one
    /// chats): the first 16 bytes of `SHA-256("teisync/v1/rid" ‖ space ‖ collection ‖ key)`. Every device derives
    /// the same id, so concurrent creates merge into one record. Design §14.1.
    pub fn derived(space: SpaceId, coll: CollectionId, key: &[u8]) -> Self {
        Self(derive16(&[b"teisync/v1/rid", space.as_bytes(), &coll.0.to_be_bytes(), key]))
    }
}

impl AccountId {
    /// The account for `subject` at `issuer` in `tenant`: the first 16 bytes of
    /// `SHA-256("teisync/v1/account" ‖ tenant ‖ issuer ‖ 0x00 ‖ subject)`. Servers and devices derive the same id.
    ///
    /// **Frozen.** Stored data is keyed by this id; changing it would orphan every account.
    pub fn derived(tenant: TenantId, issuer: &str, subject: &str) -> Self {
        Self(derive16(&[b"teisync/v1/account", tenant.as_bytes(), issuer.as_bytes(), &[0], subject.as_bytes()]))
    }
}

impl SpaceId {
    /// The account's personal space: the first 16 bytes of `SHA-256("teisync/v1/personal" ‖ tenant ‖ account)`.
    /// A device can write into it before it ever connects; a server with personal spaces turned on creates it at the
    /// account's first handshake.
    ///
    /// **Frozen**, like [`AccountId::derived`].
    pub fn personal(tenant: TenantId, account: AccountId) -> Self {
        Self(derive16(&[b"teisync/v1/personal", tenant.as_bytes(), account.as_bytes()]))
    }

    /// The one space of `kind` that two accounts share (a direct-message thread, a shared ride): the first 16 bytes
    /// of `SHA-256("teisync/v1/direct" ‖ tenant ‖ kind ‖ 0 ‖ min(a, b) ‖ max(a, b))`. Either side gets the same id
    /// without asking the server, so two devices that open the thread at once meet in one space. The order of
    /// `a` and `b` doesn't matter.
    ///
    /// **Frozen**, like [`SpaceId::personal`].
    pub fn direct(tenant: TenantId, kind: &str, a: AccountId, b: AccountId) -> Self {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        Self(derive16(&[b"teisync/v1/direct", tenant.as_bytes(), kind.as_bytes(), &[0], lo.as_bytes(), hi.as_bytes()]))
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

    #[test]
    fn derived_account_and_personal_space_are_frozen() {
        // Golden vectors: if these change, every stored account and personal space changes. Don't.
        let t = TenantId::from_bytes([7; 16]);
        let a = AccountId::derived(t, "https://issuer.example", "user-1");
        assert_eq!(a.to_string(), "112755ff-a20d-02e9-6b73-3d5c1908d2bb");
        assert_eq!(SpaceId::personal(t, a).to_string(), PERSONAL);
        assert_ne!(SpaceId::personal(TenantId::from_bytes([8; 16]), a), SpaceId::personal(t, a));
    }

    #[test]
    fn direct_spaces_are_frozen_and_symmetric() {
        let t = TenantId::from_bytes([7; 16]);
        let (a, b) = (AccountId::from_bytes([1; 16]), AccountId::from_bytes([2; 16]));
        let dm = SpaceId::direct(t, "dm", a, b);
        assert_eq!(dm, SpaceId::direct(t, "dm", b, a));
        assert_eq!(dm.to_string(), DIRECT);
        assert_ne!(SpaceId::direct(t, "ride", a, b), dm);
        assert_ne!(SpaceId::direct(TenantId::from_bytes([8; 16]), "dm", a, b), dm);
        // The separator keeps a kind's last byte from passing for an account's first.
        assert_ne!(SpaceId::direct(t, "d", a, b), SpaceId::direct(t, "dm", a, b));
    }

    const DIRECT: &str = "4e04e1fc-f0c8-ae2e-60a9-f256af2bede3";
    const PERSONAL: &str = "cf85faa9-4198-5136-f97f-5e99290a7e5b";
}
