//! Codes people type: random bytes shown as Crockford base32 in groups of four (recovery and invite codes).

use crate::CryptoError;

/// What every code type shares, for a tuple struct over `[u8; $len]`: its bytes are zeroised on drop and never
/// printed (`Debug` shows only the type's name), and `generate` makes a new random code.
macro_rules! secret_code {
    ($name:ident, $len:literal) => {
        impl Drop for $name {
            fn drop(&mut self) {
                zeroize::Zeroize::zeroize(&mut self.0);
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "(…)"))
            }
        }

        impl $name {
            /// A new random code.
            pub fn generate() -> Result<Self, $crate::CryptoError> {
                $crate::prim::random::<$len>().map(Self)
            }
        }
    };
}
pub(crate) use secret_code;

/// Crockford base32: no I, L, O or U.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// `bits` (the code's value, right-aligned) as `chars` characters in groups of four joined by dashes.
pub(crate) fn display(mut bits: u128, chars: usize) -> String {
    let mut out = vec![b'0'; chars];
    for c in out.iter_mut().rev() {
        *c = ALPHABET[(bits & 31) as usize];
        bits >>= 5;
    }
    out.chunks(4).map(|g| String::from_utf8_lossy(g).into_owned()).collect::<Vec<_>>().join("-")
}

/// Reads a typed code of exactly `chars` characters holding `bits` bits: case, spaces and dashes don't matter; I
/// and L read as 1, O as 0. The first character can't carry more than the bits left over (`what` names the code in
/// the error).
pub(crate) fn parse(s: &str, chars: u32, bits: u32, what: &'static str) -> Result<u128, CryptoError> {
    let spare = chars * 5 - bits;
    let mut value: u128 = 0;
    let mut n = 0;
    for ch in s.chars().filter(|c| !matches!(c, '-' | ' ')) {
        let c = match ch.to_ascii_uppercase() {
            'I' | 'L' => '1',
            'O' => '0',
            c => c,
        };
        let v = ALPHABET.iter().position(|a| *a as char == c).ok_or(CryptoError::Malformed(what))?;
        if (n == 0 && v >> (5 - spare) != 0) || n == chars {
            return Err(CryptoError::Malformed(what));
        }
        value = (value << 5) | v as u128;
        n += 1;
    }
    if n != chars {
        return Err(CryptoError::Malformed(what));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip_and_refuse_what_does_not_fit() {
        let v = u128::from_be_bytes([0xa5; 16]);
        let shown = display(v, 26);
        assert_eq!(shown.len(), 26 + 6);
        assert_eq!(parse(&shown.to_lowercase(), 26, 128, "code").unwrap(), v);
        assert!(parse("8", 1, 3, "code").is_err(), "the first character carries only the bits left");
        assert!(parse(&"0".repeat(27), 26, 128, "code").is_err(), "too long");
        assert!(parse(&"0".repeat(25), 26, 128, "code").is_err(), "too short");
        assert!(parse("U", 1, 5, "code").is_err(), "not in the alphabet");
        assert_eq!(parse("o-I-l", 3, 15, "code").unwrap(), 0b00000_00001_00001);
        // The format people already wrote down stays the same.
        assert_eq!(display(u128::MAX >> 48, 16), "ZZZZ-ZZZZ-ZZZZ-ZZZZ");
        assert_eq!(display(1, 26), "0000-0000-0000-0000-0000-0000-01");
    }
}
