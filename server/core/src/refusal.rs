//! A change refused for good, in the words the device is told. The store remembers them, so the device gets the same
//! ones when it asks again because the answer was lost (design §4.2, §4.5).

use teisync_foundation::ErrorKind;
use teisync_schema::Schema;
use teisync_storage::MAX_REFUSAL_MESSAGE;

/// Why a change is refused for good.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Refused {
    pub(crate) kind: ErrorKind,
    /// At most [`MAX_REFUSAL_MESSAGE`] bytes, as every backend can store it: the first answer is cut the same way as
    /// the remembered one.
    pub(crate) why: String,
    /// Written by the app's own code (a mutation handler, an access policy), which sees the change in clear and may
    /// quote it.
    by_app: bool,
}

impl Refused {
    /// Refused by one of the server's rules. Their messages name ids, collections, fields and counts, never values.
    pub(crate) fn new(kind: ErrorKind, why: impl Into<String>) -> Self {
        Self { kind, why: storable(why.into()), by_app: false }
    }

    /// Refused by the app's own code.
    pub(crate) fn by_app((kind, why): (ErrorKind, String)) -> Self {
        Self { by_app: true, ..Self::new(kind, why) }
    }

    /// The message to remember, if it may be stored in clear. The app's own words may repeat a value the schema wants
    /// encrypted (which fields a handler would have written isn't known once it refused), so with such a schema only
    /// the code is kept.
    pub(crate) fn remembered(&self, schema: Option<&Schema>) -> Option<String> {
        (!self.by_app || !schema.is_some_and(Schema::server_encrypts)).then(|| self.why.clone())
    }
}

impl From<(ErrorKind, String)> for Refused {
    fn from((kind, why): (ErrorKind, String)) -> Self {
        Self::new(kind, why)
    }
}

/// `why` cut to [`MAX_REFUSAL_MESSAGE`] bytes on a character boundary, and without NULs, which Postgres can't store:
/// a mutation's name, from the device, may hold one, and would fail every push that carries it.
fn storable(why: String) -> String {
    const CUT: &str = "…";
    let mut why = if why.contains('\0') { why.replace('\0', "\u{fffd}") } else { why };
    if why.len() > MAX_REFUSAL_MESSAGE {
        let mut end = MAX_REFUSAL_MESSAGE - CUT.len();
        while !why.is_char_boundary(end) {
            end -= 1;
        }
        why.truncate(end);
        why.push_str(CUT);
    }
    why
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_cut_on_a_character_boundary() {
        for fits in [String::new(), "missing_ref: …".into(), "x".repeat(MAX_REFUSAL_MESSAGE)] {
            assert_eq!(storable(fits.clone()), fits);
        }
        // One to four bytes a character, so the cut falls inside one for some offset.
        for c in ["x", "é", "क", "🙂"] {
            for pad in 0..4 {
                let long = "a".repeat(pad) + &c.repeat(MAX_REFUSAL_MESSAGE + 1);
                let cut = storable(long.clone());
                assert!(cut.len() <= MAX_REFUSAL_MESSAGE && cut.len() > MAX_REFUSAL_MESSAGE - 4, "{}", cut.len());
                assert!(long.starts_with(cut.strip_suffix('…').unwrap()));
            }
        }
        assert_eq!(storable("no handler for a\0b@1".into()), "no handler for a\u{fffd}b@1");
        // Replacing NULs makes a message longer: it still fits.
        assert!(storable("\0".repeat(MAX_REFUSAL_MESSAGE)).len() <= MAX_REFUSAL_MESSAGE);
    }
}
