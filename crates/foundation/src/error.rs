//! The small, stable error vocabulary every crate maps its errors to, and that the wire and every SDK expose as
//! codes. Design §10.

use std::fmt;

/// What a caller can do about an error. Stable: the wire and every SDK use [`ErrorKind::code`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Temporary: try again (with backoff).
    Retry,
    /// Lost a race with another writer; re-read and try again.
    Conflict,
    /// The thing doesn't exist (or isn't visible to the caller).
    NotFound,
    /// Not signed in, or the token expired.
    Unauthorized,
    /// Signed in but not allowed.
    Forbidden,
    /// A quota or rate limit was reached.
    Quota,
    /// The input breaks a rule (with details in the message).
    Invalid,
    /// Over a size limit.
    TooLarge,
    /// The device clock is too far ahead of the server's.
    ClockAhead,
    /// The device must re-download this space (history window passed, server restored).
    MustResync,
    /// This app version is too old for the server or the data.
    UpgradeRequired,
    /// Stored data is damaged.
    Corrupt,
    /// Disk or network failure.
    Io,
    /// Not supported by this build or backend.
    Unsupported,
    /// A bug; report it.
    Internal,
}

impl ErrorKind {
    /// The stable code, as sent on the wire and shown to SDKs.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Retry => "retry",
            Self::Conflict => "conflict",
            Self::NotFound => "not_found",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::Quota => "quota",
            Self::Invalid => "invalid",
            Self::TooLarge => "too_large",
            Self::ClockAhead => "clock_ahead",
            Self::MustResync => "must_resync",
            Self::UpgradeRequired => "upgrade_required",
            Self::Corrupt => "corrupt",
            Self::Io => "io",
            Self::Unsupported => "unsupported",
            Self::Internal => "internal",
        }
    }

    /// Every kind, in declaration order.
    pub const ALL: [Self; 15] = [
        Self::Retry,
        Self::Conflict,
        Self::NotFound,
        Self::Unauthorized,
        Self::Forbidden,
        Self::Quota,
        Self::Invalid,
        Self::TooLarge,
        Self::ClockAhead,
        Self::MustResync,
        Self::UpgradeRequired,
        Self::Corrupt,
        Self::Io,
        Self::Unsupported,
        Self::Internal,
    ];

    /// The kind for a stable code; `None` for codes this build doesn't know.
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.code() == code)
    }

    /// Whether retrying the same request later can succeed.
    pub const fn is_retryable(self) -> bool {
        matches!(self, Self::Retry | Self::Conflict | Self::Io | Self::Quota)
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

#[cfg(test)]
mod tests {
    use super::ErrorKind;

    #[test]
    fn codes_round_trip() {
        for k in ErrorKind::ALL {
            assert_eq!(ErrorKind::from_code(k.code()), Some(k));
        }
        assert_eq!(ErrorKind::from_code("nope"), None);
    }
}
