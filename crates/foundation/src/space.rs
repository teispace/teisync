//! A space's mode and lifecycle, shared by devices and servers.

/// Who can read a space's values and who merges (design §2) **[frozen per space]**.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum SpaceMode {
    /// End-to-end encrypted: the server orders ciphertext only.
    Private,
    /// The server can read values and materialises records.
    Readable,
    /// Server-owned: devices send intents.
    Server,
}

impl SpaceMode {
    /// The stored number.
    pub const fn code(self) -> i16 {
        match self {
            Self::Private => 0,
            Self::Readable => 1,
            Self::Server => 2,
        }
    }

    /// The mode for a stored number.
    pub const fn from_code(code: i16) -> Option<Self> {
        match code {
            0 => Some(Self::Private),
            1 => Some(Self::Readable),
            2 => Some(Self::Server),
            _ => None,
        }
    }
}

/// A space's lifecycle state (design §14.1, G9).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum SpaceStatus {
    /// Accepts writes.
    Active,
    /// Readable, no writes.
    ReadOnly,
    /// Locked by an admin.
    Frozen,
    /// Kept for history only.
    Archived,
}

impl SpaceStatus {
    /// The stored number.
    pub const fn code(self) -> i16 {
        match self {
            Self::Active => 0,
            Self::ReadOnly => 1,
            Self::Frozen => 2,
            Self::Archived => 3,
        }
    }

    /// The status for a stored number.
    pub const fn from_code(code: i16) -> Option<Self> {
        match code {
            0 => Some(Self::Active),
            1 => Some(Self::ReadOnly),
            2 => Some(Self::Frozen),
            3 => Some(Self::Archived),
            _ => None,
        }
    }
}

/// A space an account belongs to, as the server granted it at the last handshake.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpaceGrant {
    /// The space.
    pub space: crate::SpaceId,
    /// The app-defined kind.
    pub kind: String,
    /// Its mode.
    pub mode: SpaceMode,
    /// Its lifecycle state.
    pub status: SpaceStatus,
    /// The account's role in it (declared per space kind).
    pub role: u32,
    /// The parent space.
    pub parent: Option<crate::SpaceId>,
}
