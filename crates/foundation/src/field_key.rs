//! Whose key the server seals a field's value with (design §5.1), and which one of them.

use crate::{SpaceId, TenantId};

/// Whose data a server-side field key covers.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum FieldKeyScope {
    /// One space (`server_encrypt = "space_key"`).
    Space(SpaceId),
    /// One person, across a tenant's spaces (`server_encrypt = "subject_key"`): an account's id, or any id the app
    /// gives a person.
    Subject([u8; 16]),
    /// No data: a key the server opens at start, to know it reaches the key service its database was written with.
    Check,
}

impl FieldKeyScope {
    /// Its code and id, as stored and as bound into what its keys seal.
    pub const fn to_parts(self) -> (u8, [u8; 16]) {
        match self {
            Self::Check => (0, [0; 16]),
            Self::Space(s) => (1, *s.as_bytes()),
            Self::Subject(id) => (2, id),
        }
    }

    /// From [`FieldKeyScope::to_parts`]; `None` for a code this version doesn't know.
    pub const fn from_parts(code: u8, id: [u8; 16]) -> Option<Self> {
        match code {
            0 => Some(Self::Check),
            1 => Some(Self::Space(SpaceId::from_bytes(id))),
            2 => Some(Self::Subject(id)),
            _ => None,
        }
    }
}

/// One field key: whose it is, and which generation. A scope's keys are numbered from 1; a new one is made only
/// after the one before it was destroyed.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct FieldKeyName {
    /// The tenant.
    pub tenant: TenantId,
    /// Whose key it is.
    pub scope: FieldKeyScope,
    /// Its generation, from 1.
    pub generation: u32,
}

impl FieldKeyName {
    /// Its canonical bytes: tenant (16), scope code (1), scope id (16), generation (4, big-endian).
    pub fn to_bytes(&self) -> [u8; 37] {
        let (code, id) = self.scope.to_parts();
        let mut out = [0; 37];
        out[..16].copy_from_slice(self.tenant.as_bytes());
        out[16] = code;
        out[17..33].copy_from_slice(&id);
        out[33..].copy_from_slice(&self.generation.to_be_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_round_trip_and_names_differ() {
        let (t, id) = (TenantId::from_bytes([1; 16]), [2; 16]);
        let scopes = [FieldKeyScope::Check, FieldKeyScope::Space(SpaceId::from_bytes(id)), FieldKeyScope::Subject(id)];
        for s in scopes {
            let (code, id) = s.to_parts();
            assert_eq!(FieldKeyScope::from_parts(code, id), Some(s));
        }
        assert_eq!(FieldKeyScope::from_parts(9, id), None);
        // A space and a person with the same id have different keys.
        let name = |scope, generation| FieldKeyName { tenant: t, scope, generation }.to_bytes();
        assert_ne!(name(scopes[1], 1), name(scopes[2], 1));
        assert_ne!(name(scopes[2], 1), name(scopes[2], 2));
    }
}
