//! Server and device sequence numbers. Design §3.

use std::fmt;

/// A space's delivery order: gap-free and commit-ordered, assigned by the server, starting at 1 (0 = nothing yet).
/// It is the cursor, the unit of acknowledgement, the checksum basis and the compaction floor. It never decides a
/// field value; stamps do.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, serde::Serialize, serde::Deserialize)]
pub struct Seq(pub u64);

/// A device's own count of change sets in one space: 1, 2, 3… The server refuses gaps and answers duplicates.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, serde::Serialize, serde::Deserialize)]
pub struct DeviceSeq(pub u64);

macro_rules! counter {
    ($name:ident) => {
        impl $name {
            /// Nothing yet.
            pub const ZERO: Self = Self(0);

            /// The next number.
            #[must_use]
            pub const fn next(self) -> Self {
                Self(self.0 + 1)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }
    };
}

counter!(Seq);
counter!(DeviceSeq);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_and_order() {
        assert_eq!(Seq::ZERO.next(), Seq(1));
        assert!(DeviceSeq(2) > DeviceSeq(1));
        assert_eq!(format!("{:?}", Seq(4)), "Seq(4)");
    }
}
