//! Share links (#173): a snapshot sealed under a random link secret that travels only in the URL's fragment, so
//! a browser opens it without an account and the server, which stores the sealed body, never can.
//!
//! ```text
//! secret     32 random bytes, in the fragment only (base64url)
//! id         HKDF(secret, "teisync/v1/link/id")[..16]       the server files the link under it
//! key        HKDF(secret, "teisync/v1/link/body")
//! pin_check  HMAC-SHA256(HKDF(secret, "teisync/v1/link/pin"), PIN)
//! body       0x01 ‖ nonce (12) ‖ AES-256-GCM(key, nonce, payload, aad)
//! aad        "teisync/v1/link" ‖ id (16)
//! ```
//!
//! A browser opens it with WebCrypto alone (HKDF-SHA256, HMAC-SHA256, AES-256-GCM): the reader ships no crypto
//! code. Each link has a fresh secret that seals one body, so a random 96-bit nonce is safe. The id is one-way from
//! the secret. The server can't learn the key from the id, and it can't brute-force a PIN from the check without
//! the secret. The id is bound as associated data, so a body moved to another link fails to open.
//!
//! A link may follow an ephemeral channel (its live part). Each device that sends on the channel while the link
//! lives also seals a copy of each message for the link's holders, under a key of its own ([`LiveKey`]):
//!
//! ```text
//! live key   HKDF(secret, "teisync/v1/link/live")
//! copy       0x01 ‖ nonce (12) ‖ AES-256-GCM(live key, nonce, plaintext, aad)
//! aad        "teisync/v1/link/live" ‖ id (16) ‖ channel ‖ 0 ‖ device (16) ‖ seq (8, big-endian)
//! ```
//!
//! The holder never gets a key that opens anything else: not the space's, not another channel's (the channel is
//! bound), not another link's. The server stamps the sending device and passes the `seq` on, as for the message
//! itself, and can't move a copy to another link, channel or device, or change its order. One key seals many copies
//! with random nonces: a link lasts 30 days at most, far inside AES-GCM's bounds for random 96-bit nonces even at
//! several messages a second from several devices.
//!
//! A link may carry files (a photo, papers). The device copies each one for the link, sealed under a key of its own
//! ([`FileKey`]), in chunks a browser opens one at a time as they arrive:
//!
//! ```text
//! file key   HKDF(secret, "teisync/v1/link/file")
//! copy       0x01 ‖ chunk_0 ‖ … ‖ chunk_{n-1}       n = max(1, ⌈size / 64 KiB⌉)
//! chunk_i    nonce (12) ‖ AES-256-GCM(file key, nonce, plain_i, aad_i)      plain_i 64 KiB, the last 0 to 64 KiB
//! aad_i      "teisync/v1/link/file" ‖ id (16) ‖ blob (16) ‖ i (4, big-endian) ‖ last (1)
//! ```
//!
//! `blob` is the copy's own random file id, which the link's sealed body names with the file's size. A chunk can't
//! move to another link or file or place in the file, and a copy can't be cut short or run on (`last`). The copy is
//! the link's own: its key opens nothing else, and the file's own key never leaves the device. A link seals at most
//! a few million chunks under its file key, with random nonces, far inside AES-GCM's bounds.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use teisync_foundation::DeviceId;

use crate::CryptoError;
use crate::prim::{Secret32, derive, random, unreachable_hmac};
use crate::share_proof::LIVE_LABEL;

/// The body's format version.
const VERSION: u8 = 1;
/// The associated data's label.
const AAD_LABEL: &[u8] = b"teisync/v1/link";
/// What a sealed body adds to the payload: version, nonce and tag.
pub const SHARE_OVERHEAD: usize = 1 + NONCE_LEN + 16;

/// What a sealed live copy adds to its plaintext: version, nonce and tag.
pub const LIVE_OVERHEAD: usize = 1 + NONCE_LEN + 16;

/// The plaintext bytes of each chunk of a link's file copy but the last ([`FileKey`]).
pub const FILE_CHUNK: usize = 64 << 10;
/// What each sealed chunk of a file copy adds: its nonce and tag.
pub const FILE_CHUNK_OVERHEAD: usize = NONCE_LEN + 16;
/// The label a file copy's chunks' associated data starts with.
const FILE_LABEL: &[u8] = b"teisync/v1/link/file";

/// A link's secret. Zeroised on drop; never printed.
pub struct ShareSecret(Secret32);

impl std::fmt::Debug for ShareSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShareSecret(…)")
    }
}

impl ShareSecret {
    /// A new random secret.
    pub fn generate() -> Result<Self, CryptoError> {
        Secret32::random().map(Self)
    }

    /// From the bytes a link's fragment carries.
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(Secret32::from_bytes(b))
    }

    /// The bytes, for the link's fragment only.
    pub fn expose(&self) -> &[u8; 32] {
        self.0.expose()
    }

    /// The id the server files the link under.
    pub fn id(&self) -> [u8; 16] {
        let full = derive(self.0.expose(), "link/id", b"");
        let mut id = [0u8; 16];
        id.copy_from_slice(&full.expose()[..16]);
        id
    }

    /// What a reader who knows `pin` sends to open the link; the server only compares it.
    pub fn pin_check(&self, pin: &str) -> [u8; 32] {
        let key = derive(self.0.expose(), "link/pin", b"");
        let mut m =
            <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key.expose()).unwrap_or_else(|_| unreachable_hmac());
        m.update(pin.as_bytes());
        m.finalize().into_bytes().into()
    }

    fn key(&self) -> Result<LessSafeKey, CryptoError> {
        let key = derive(self.0.expose(), "link/body", b"");
        UnboundKey::new(&AES_256_GCM, key.expose()).map(LessSafeKey::new).map_err(|_| CryptoError::Malformed("key"))
    }

    fn aad(&self) -> Vec<u8> {
        [AAD_LABEL, &self.id()[..]].concat()
    }

    /// Seals `payload` for this link.
    pub fn seal(&self, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce = random::<NONCE_LEN>()?;
        let mut sealed = Vec::with_capacity(SHARE_OVERHEAD + payload.len());
        sealed.push(VERSION);
        sealed.extend_from_slice(&nonce);
        let mut ct = payload.to_vec();
        self.key()?
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(self.aad()), &mut ct)
            .map_err(|_| CryptoError::Malformed("payload"))?;
        sealed.extend_from_slice(&ct);
        Ok(sealed)
    }

    /// The key this link's live copies are sealed with.
    pub fn live_key(&self) -> Result<LiveKey, CryptoError> {
        let key = derive(self.0.expose(), "link/live", b"");
        let key = UnboundKey::new(&AES_256_GCM, key.expose())
            .map(LessSafeKey::new)
            .map_err(|_| CryptoError::Malformed("key"))?;
        Ok(LiveKey { id: self.id(), key })
    }

    /// The key this link's file copies are sealed with.
    pub fn file_key(&self) -> Result<FileKey, CryptoError> {
        let key = derive(self.0.expose(), "link/file", b"");
        let key = UnboundKey::new(&AES_256_GCM, key.expose())
            .map(LessSafeKey::new)
            .map_err(|_| CryptoError::Malformed("key"))?;
        Ok(FileKey { id: self.id(), key })
    }

    /// Opens a body sealed for this link. `Decrypt` for a wrong secret or any change.
    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let (&version, rest) = sealed.split_first().ok_or(CryptoError::Malformed("share body"))?;
        if version != VERSION {
            return Err(CryptoError::Malformed("share body version"));
        }
        if rest.len() < NONCE_LEN + 16 {
            return Err(CryptoError::Malformed("share body"));
        }
        let (nonce, ct) = rest.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::Malformed("nonce"))?;
        let mut buf = ct.to_vec();
        let plain =
            self.key()?.open_in_place(nonce, Aad::from(self.aad()), &mut buf).map_err(|_| CryptoError::Decrypt)?;
        Ok(plain.to_vec())
    }
}

/// The key a link's live copies are sealed with ([`ShareSecret::live_key`]), derived once for the many messages a
/// sending device seals. Never printed.
pub struct LiveKey {
    id: [u8; 16],
    key: LessSafeKey,
}

impl std::fmt::Debug for LiveKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LiveKey(…)")
    }
}

fn live_aad(id: &[u8; 16], channel: &str, device: DeviceId, seq: u64) -> Vec<u8> {
    let mut a = Vec::with_capacity(LIVE_LABEL.len() + 16 + channel.len() + 1 + 16 + 8);
    a.extend_from_slice(LIVE_LABEL);
    a.extend_from_slice(id);
    a.extend_from_slice(channel.as_bytes());
    a.push(0);
    a.extend_from_slice(device.as_bytes());
    a.extend_from_slice(&seq.to_be_bytes());
    a
}

impl LiveKey {
    /// The link's id.
    pub fn id(&self) -> [u8; 16] {
        self.id
    }

    /// Seals a copy of the message `device` sends on `channel` with `seq`, for the link's holders.
    pub fn seal(&self, channel: &str, device: DeviceId, seq: u64, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce = random::<NONCE_LEN>()?;
        let mut sealed = Vec::with_capacity(LIVE_OVERHEAD + plaintext.len());
        sealed.push(VERSION);
        sealed.extend_from_slice(&nonce);
        let mut ct = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(live_aad(&self.id, channel, device, seq)),
                &mut ct,
            )
            .map_err(|_| CryptoError::Malformed("live copy"))?;
        sealed.extend_from_slice(&ct);
        Ok(sealed)
    }

    /// Opens a copy `device` sealed on `channel` with `seq`. `Decrypt` for another link, channel, device or seq,
    /// or any change.
    pub fn open(&self, channel: &str, device: DeviceId, seq: u64, sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let (&version, rest) = sealed.split_first().ok_or(CryptoError::Malformed("live copy"))?;
        if version != VERSION {
            return Err(CryptoError::Malformed("live copy version"));
        }
        if rest.len() < NONCE_LEN + 16 {
            return Err(CryptoError::Malformed("live copy"));
        }
        let (nonce, ct) = rest.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::Malformed("nonce"))?;
        let mut buf = ct.to_vec();
        let aad = Aad::from(live_aad(&self.id, channel, device, seq));
        let plain = self.key.open_in_place(nonce, aad, &mut buf).map_err(|_| CryptoError::Decrypt)?;
        Ok(plain.to_vec())
    }
}

/// The key a link's file copies are sealed with ([`ShareSecret::file_key`]). Never printed.
pub struct FileKey {
    id: [u8; 16],
    key: LessSafeKey,
}

impl std::fmt::Debug for FileKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FileKey(…)")
    }
}

fn file_aad(id: &[u8; 16], blob: &[u8; 16], index: u32, last: bool) -> Vec<u8> {
    [FILE_LABEL, id, blob, &index.to_be_bytes(), &[u8::from(last)]].concat()
}

impl FileKey {
    /// How many chunks a file of `size` plaintext bytes has: at least one (an empty file has one empty chunk).
    pub fn chunks(size: u64) -> u64 {
        size.div_ceil(FILE_CHUNK as u64).max(1)
    }

    /// The bytes of the copy of a file of `size` plaintext bytes.
    pub fn sealed_len(size: u64) -> u64 {
        1 + size + Self::chunks(size) * FILE_CHUNK_OVERHEAD as u64
    }

    /// The version byte a copy starts with, before its chunks.
    pub const VERSION: u8 = VERSION;

    /// Seals chunk `index` of copy `blob` (`last` for its last chunk): [`FILE_CHUNK`] bytes but the last.
    pub fn seal_chunk(&self, blob: &[u8; 16], index: u32, last: bool, plain: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if plain.len() > FILE_CHUNK || (!last && plain.len() != FILE_CHUNK) {
            return Err(CryptoError::Malformed("file chunk size"));
        }
        let nonce = random::<NONCE_LEN>()?;
        let mut sealed = Vec::with_capacity(FILE_CHUNK_OVERHEAD + plain.len());
        sealed.extend_from_slice(&nonce);
        let mut ct = plain.to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(file_aad(&self.id, blob, index, last)),
                &mut ct,
            )
            .map_err(|_| CryptoError::Malformed("file chunk"))?;
        sealed.extend_from_slice(&ct);
        Ok(sealed)
    }

    /// Opens chunk `index` of copy `blob`. `Decrypt` for another link, file, place or end, or any change.
    pub fn open_chunk(&self, blob: &[u8; 16], index: u32, last: bool, sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if sealed.len() < FILE_CHUNK_OVERHEAD || sealed.len() > FILE_CHUNK + FILE_CHUNK_OVERHEAD {
            return Err(CryptoError::Malformed("file chunk"));
        }
        let (nonce, ct) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::Malformed("nonce"))?;
        let mut buf = ct.to_vec();
        let aad = Aad::from(file_aad(&self.id, blob, index, last));
        let plain = self.key.open_in_place(nonce, aad, &mut buf).map_err(|_| CryptoError::Decrypt)?;
        Ok(plain.to_vec())
    }

    /// The whole copy of `plain` as copy `blob`, in memory (small files and tests; devices seal chunk by chunk).
    pub fn seal(&self, blob: &[u8; 16], plain: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let n = Self::chunks(plain.len() as u64);
        let mut out = Vec::with_capacity(usize::try_from(Self::sealed_len(plain.len() as u64)).unwrap_or(0));
        out.push(VERSION);
        for i in 0..n {
            let at = usize::try_from(i).map_err(|_| CryptoError::Malformed("file size"))? * FILE_CHUNK;
            let part = &plain[at.min(plain.len())..(at + FILE_CHUNK).min(plain.len())];
            let index = u32::try_from(i).map_err(|_| CryptoError::Malformed("file size"))?;
            out.extend(self.seal_chunk(blob, index, i + 1 == n, part)?);
        }
        Ok(out)
    }

    /// Opens the whole copy `blob` of a file of `size` bytes (as the link's body says), in memory.
    pub fn open(&self, blob: &[u8; 16], size: u64, copy: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if copy.len() as u64 != Self::sealed_len(size) || copy.first() != Some(&VERSION) {
            return Err(CryptoError::Malformed("file copy"));
        }
        let n = Self::chunks(size);
        let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        for (i, chunk) in copy[1..].chunks(FILE_CHUNK + FILE_CHUNK_OVERHEAD).enumerate() {
            let index = u32::try_from(i).map_err(|_| CryptoError::Malformed("file size"))?;
            out.extend(self.open_chunk(blob, index, i as u64 + 1 == n, chunk)?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_link_opens_with_its_secret_only() {
        let s = ShareSecret::generate().unwrap();
        let body = s.seal(b"crash at km 12").unwrap();
        assert_eq!(body.len(), SHARE_OVERHEAD + 14);
        assert_eq!(s.open(&body).unwrap(), b"crash at km 12");
        let same = ShareSecret::from_bytes(*s.expose());
        assert_eq!(same.open(&body).unwrap(), b"crash at km 12", "the fragment's bytes are enough");

        let other = ShareSecret::generate().unwrap();
        assert_eq!(other.open(&body), Err(CryptoError::Decrypt), "a wrong key fails");
        assert_ne!(body, s.seal(b"crash at km 12").unwrap(), "a fresh nonce each time");
    }

    #[test]
    fn any_change_fails() {
        let s = ShareSecret::generate().unwrap();
        let body = s.seal(b"insurance papers").unwrap();
        for i in 0..body.len() {
            let mut bad = body.clone();
            bad[i] ^= 0x01;
            assert!(s.open(&bad).is_err(), "byte {i} changed");
        }
        assert!(s.open(&body[..body.len() - 1]).is_err(), "cut short");
        assert!(s.open(&[]).is_err());
        assert!(s.open(&body[..SHARE_OVERHEAD - 1]).is_err());
    }

    #[test]
    fn what_the_server_gets_holds_no_secret() {
        let s = ShareSecret::generate().unwrap();
        let (id, check, body) = (s.id(), s.pin_check("4821"), s.seal(b"secret ride").unwrap());
        let key = derive(s.expose(), "link/body", b"");
        for (what, bytes) in [("id", &id[..]), ("pin check", &check[..]), ("body", &body[..])] {
            for needle in [&s.expose()[..], &key.expose()[..]] {
                assert!(!bytes.windows(16).any(|w| needle.windows(16).any(|n| n == w)), "{what} leaks the secret");
            }
        }
        assert!(!body.windows(6).any(|w| w == b"secret"), "the payload is encrypted");
        assert_eq!(s.id(), ShareSecret::from_bytes(*s.expose()).id(), "the id is stable");
        assert_ne!(s.id(), ShareSecret::generate().unwrap().id());
        assert_ne!(s.pin_check("4821"), s.pin_check("4822"));
        assert_ne!(s.pin_check("4821"), ShareSecret::generate().unwrap().pin_check("4821"), "needs the secret");
        assert!(format!("{s:?}").contains('…'), "never printed");
    }

    /// Fixed values, computed apart from this code (Python's `hmac` and `hashlib`), that a reader in another
    /// language must match.
    #[test]
    fn known_answer() {
        let s = ShareSecret::from_bytes(std::array::from_fn(|i| u8::try_from(i).unwrap()));
        assert_eq!(hex(&s.id()), "7c93f9c26b2fb7bf1e7cacb6dc8d0fb3");
        assert_eq!(hex(&s.pin_check("1234")), "bddc4b5a5f937009a83a1bd4b7ad22e4cdee9cf694515b7abb3ac1874a327d93");
        let key = derive(s.expose(), "link/body", b"");
        assert_eq!(hex(key.expose()), "38adb0a3adb1b54547420ddb8526fcbde9c2e78d119fbf84bfccc966e45e0ef2");
        let live = derive(s.expose(), "link/live", b"");
        assert_eq!(hex(live.expose()), "facc3cd953d9c70f48ba030ec65f3af1d8e28029a141e7f8c731131b33ef4cc3");
        let file = derive(s.expose(), "link/file", b"");
        assert_eq!(hex(file.expose()), "226daaccd80c41f305aaa61af749088f8f37c77807568132e02f34336a8bc881");
    }

    #[test]
    fn a_file_copy_opens_only_whole_and_for_its_link_and_file() {
        let s = ShareSecret::generate().unwrap();
        let k = s.file_key().unwrap();
        let blob = [7u8; 16];
        for size in [0, 1, FILE_CHUNK - 1, FILE_CHUNK, FILE_CHUNK + 1, 3 * FILE_CHUNK + 5] {
            let plain: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let copy = k.seal(&blob, &plain).unwrap();
            assert_eq!(copy.len() as u64, FileKey::sealed_len(size as u64), "size {size}");
            assert_eq!(k.open(&blob, size as u64, &copy).unwrap(), plain, "size {size}");
            assert!(k.open(&[8; 16], size as u64, &copy).is_err(), "another file");
            assert!(s.file_key().unwrap().open(&blob, size as u64, &copy).is_ok(), "the secret is enough");
            assert!(ShareSecret::generate().unwrap().file_key().unwrap().open(&blob, size as u64, &copy).is_err());
        }
        assert_eq!(
            (FileKey::chunks(0), FileKey::chunks(FILE_CHUNK as u64), FileKey::chunks(1 + FILE_CHUNK as u64)),
            (1, 1, 2)
        );

        let plain = vec![5u8; 2 * FILE_CHUNK + 10];
        let copy = k.seal(&blob, &plain).unwrap();
        let full = FILE_CHUNK + FILE_CHUNK_OVERHEAD;
        let (version, chunks) = copy.split_at(1);
        let (first, second) = (&chunks[..full], &chunks[full..2 * full]);
        // Cut short at a chunk's end: the new last chunk was sealed as not last.
        let cut = [version, first, second].concat();
        assert!(k.open(&blob, 2 * FILE_CHUNK as u64, &cut).is_err(), "cut short");
        // Chunks swapped: each is bound to its place.
        let swapped = [version, second, first, &chunks[2 * full..]].concat();
        assert!(k.open(&blob, plain.len() as u64, &swapped).is_err(), "reordered");
        for i in [0, 1, 13, full, copy.len() - 1] {
            let mut bad = copy.clone();
            bad[i] ^= 1;
            assert!(k.open(&blob, plain.len() as u64, &bad).is_err(), "byte {i} changed");
        }
        assert!(k.seal_chunk(&blob, 0, false, &[1; 10]).is_err(), "only the last chunk is short");
        assert!(k.open_chunk(&blob, 0, true, &[0; 5]).is_err());
        let live = s.live_key().unwrap();
        assert!(live.open("x", DeviceId::new_random(), 0, first).is_err(), "the live key doesn't open it");
        assert!(format!("{k:?}").contains('…'), "never printed");
    }

    #[test]
    fn a_live_copy_opens_only_for_its_link_channel_device_and_seq() {
        let s = ShareSecret::generate().unwrap();
        let k = s.live_key().unwrap();
        assert_eq!(k.id(), s.id());
        let me = DeviceId::new_random();
        let copy = k.seal("location", me, 1_700, b"{\"lat\":27.7}").unwrap();
        assert_eq!(copy.len(), LIVE_OVERHEAD + 12);
        assert_eq!(k.open("location", me, 1_700, &copy).unwrap(), b"{\"lat\":27.7}");
        assert_eq!(
            ShareSecret::from_bytes(*s.expose()).live_key().unwrap().open("location", me, 1_700, &copy).unwrap().len(),
            12
        );
        assert_eq!(k.open("typing", me, 1_700, &copy), Err(CryptoError::Decrypt), "another channel");
        assert_eq!(
            k.open("location", DeviceId::new_random(), 1_700, &copy),
            Err(CryptoError::Decrypt),
            "another device"
        );
        assert_eq!(k.open("location", me, 1_701, &copy), Err(CryptoError::Decrypt), "another seq");
        let other = ShareSecret::generate().unwrap().live_key().unwrap();
        assert_eq!(other.open("location", me, 1_700, &copy), Err(CryptoError::Decrypt), "another link");
        assert!(s.open(&copy).is_err(), "the body key doesn't open it");
        for i in 0..copy.len() {
            let mut bad = copy.clone();
            bad[i] ^= 0x01;
            assert!(k.open("location", me, 1_700, &bad).is_err(), "byte {i} changed");
        }
        assert!(k.open("location", me, 1_700, &copy[..LIVE_OVERHEAD - 1]).is_err());
        assert!(format!("{k:?}").contains('…'), "never printed");
    }

    fn hex(b: &[u8]) -> String {
        use std::fmt::Write;
        b.iter().fold(String::new(), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
    }
}
