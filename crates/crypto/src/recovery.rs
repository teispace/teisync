//! Recovery codes (design §7.4): 128 random bits shown as 26 Crockford base32 characters in groups. The
//! envelope seals the account root key under a key derived from the code, and is signed by the account
//! identity so a server can't swap it. Other recovery methods (passkey PRF, device link, security key) are
//! envelopes of the same shape with a different key source.

use serde::{Deserialize, Serialize};

use crate::CryptoError;
use crate::keys::{AccountKeys, SignPublic, sig_serde, verify};
use crate::prim::{Secret32, derive, open, random, seal};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A recovery code. Zeroised on drop; printed only through [`RecoveryCode::display`].
pub struct RecoveryCode([u8; 16]);

impl Drop for RecoveryCode {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl std::fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryCode(…)")
    }
}

impl RecoveryCode {
    /// A new random code.
    pub fn generate() -> Result<Self, CryptoError> {
        random::<16>().map(Self)
    }

    /// The code as the user writes it down: `XXXX-XXXX-…` (26 characters in groups of 4).
    pub fn display(&self) -> String {
        let mut bits: u128 = u128::from_be_bytes(self.0);
        let mut chars = [b'0'; 26];
        for c in chars.iter_mut().rev() {
            *c = ALPHABET[(bits & 31) as usize];
            bits >>= 5;
        }
        chars.chunks(4).map(|g| String::from_utf8_lossy(g).into_owned()).collect::<Vec<_>>().join("-")
    }

    /// Reads a typed code: case, spaces and dashes don't matter; I and L read as 1, O as 0.
    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        let mut bits: u128 = 0;
        let mut n = 0;
        for ch in s.chars().filter(|c| !matches!(c, '-' | ' ')) {
            let c = match ch.to_ascii_uppercase() {
                'I' | 'L' => '1',
                'O' => '0',
                c => c,
            };
            let v = ALPHABET.iter().position(|a| *a as char == c).ok_or(CryptoError::Malformed("recovery code"))?;
            if n == 0 && v > 7 {
                return Err(CryptoError::Malformed("recovery code"));
            }
            bits = (bits << 5) | v as u128;
            n += 1;
        }
        if n != 26 {
            return Err(CryptoError::Malformed("recovery code"));
        }
        Ok(Self(bits.to_be_bytes()))
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct Body {
    account: SignPublic,
    salt: [u8; 16],
    nonce: [u8; 24],
    ct: Vec<u8>,
}

/// The account root key sealed under a recovery code. Stored by the server; useless without the code.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Envelope {
    body: Body,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

fn aad(account: &SignPublic) -> Vec<u8> {
    [b"teisync/v1/recovery".as_slice(), &account.0].concat()
}

impl Envelope {
    /// Seals the account's root key under `code`.
    pub fn seal(keys: &AccountKeys, code: &RecoveryCode) -> Result<Self, CryptoError> {
        let salt = random::<16>()?;
        let nonce = random::<24>()?;
        let k = derive(&code.0, "recovery", &salt);
        let account = keys.identity_public();
        let ct = seal(&k, &nonce, &aad(&account), keys.root().expose())?;
        let body = Body { account, salt, nonce, ct };
        let bytes = postcard::to_stdvec(&body).map_err(|_| CryptoError::Malformed("envelope"))?;
        Ok(Self { sig: keys.sign("recovery", &bytes), body })
    }

    /// The envelope's bytes, to store on a server.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        postcard::to_stdvec(self).map_err(|_| CryptoError::Malformed("envelope"))
    }

    /// An envelope from its bytes, its signature checked.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let env: Self = postcard::from_bytes(bytes).map_err(|_| CryptoError::Malformed("envelope"))?;
        env.verify()?;
        Ok(env)
    }

    /// The account this envelope recovers.
    pub fn account(&self) -> SignPublic {
        self.body.account
    }

    /// Checks the envelope is signed by the account it names (what a server can check without the secret).
    pub fn verify(&self) -> Result<(), CryptoError> {
        let bytes = postcard::to_stdvec(&self.body).map_err(|_| CryptoError::Malformed("envelope"))?;
        verify(&self.body.account, "recovery", &bytes, &self.sig)
    }

    /// Opens with the code and returns the account keys, checking they match the signed account.
    pub fn open(&self, code: &RecoveryCode) -> Result<AccountKeys, CryptoError> {
        let bytes = postcard::to_stdvec(&self.body).map_err(|_| CryptoError::Malformed("envelope"))?;
        verify(&self.body.account, "recovery", &bytes, &self.sig)?;
        let k = derive(&code.0, "recovery", &self.body.salt);
        let root = open(&k, &self.body.nonce, &aad(&self.body.account), &self.body.ct)?;
        let arr = <[u8; 32]>::try_from(root.as_slice()).map_err(|_| CryptoError::Malformed("root key"))?;
        let keys = AccountKeys::from_root(Secret32::from_bytes(arr));
        if keys.identity_public() != self.body.account {
            return Err(CryptoError::Decrypt);
        }
        Ok(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_round_trip_and_recovery() {
        let code = RecoveryCode::generate().unwrap();
        let shown = code.display();
        assert_eq!(shown.len(), 26 + 6);
        let typed = shown.to_lowercase().replace('1', "l").replace('-', " ");
        assert_eq!(RecoveryCode::parse(&typed).unwrap().0, code.0);
        assert!(RecoveryCode::parse("abc").is_err());

        let keys = AccountKeys::generate().unwrap();
        let env = Envelope::seal(&keys, &code).unwrap();
        let back = env.open(&RecoveryCode::parse(&shown).unwrap()).unwrap();
        assert_eq!(back.identity_public(), keys.identity_public());
        assert_eq!(env.open(&RecoveryCode::generate().unwrap()).unwrap_err(), CryptoError::Decrypt);
        env.verify().unwrap();
        assert_eq!(Envelope::from_bytes(&env.to_bytes().unwrap()).unwrap(), env);
        let mut forged = env.clone();
        forged.body.account = AccountKeys::generate().unwrap().identity_public();
        assert!(forged.verify().is_err(), "another account's name on it");
        assert!(!format!("{code:?}").contains(&shown));
    }
}
