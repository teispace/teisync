//! Buckets of sync rules (design §6.3): their ids and a device's position in one.

use crate::ids::{CollectionId, RecordId};
use crate::seq::Seq;

/// One bucket of a sync rule: the records whose key fields hold one set of values. Derived by
/// `teisync_schema::Stream` **[frozen]**.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct BucketId(pub [u8; 16]);

impl BucketId {
    /// The id as 32 lowercase hex digits (bus topics, scopes on the wire).
    pub fn hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(32);
        for b in self.0 {
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 15)]));
        }
        out
    }

    /// An id from [`BucketId::hex`].
    pub fn from_hex(s: &str) -> Option<Self> {
        if s.len() != 32 || !s.is_ascii() {
            return None;
        }
        let mut out = [0u8; 16];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
        }
        Some(Self(out))
    }
}

/// A position in a bucket: every row up to `(seq, key)` in `(seq, collection, record)` order has been read. `key`
/// is `None` at a whole commit; a page may stop inside one, since one commit can put many records in a bucket.
///
/// Positions order by how much they cover: `(seq, None)` comes after every `(seq, Some(_))`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct BucketPos {
    /// The commit.
    pub seq: Seq,
    /// The last record read within it, if the page stopped inside it.
    pub key: Option<(CollectionId, RecordId)>,
    /// While a bucket is read from the start: the space's head when that read began (zero otherwise). Such a read
    /// sends only records that are in the bucket, so the device holds nothing that left it before `base`, and needs
    /// only the removals after it.
    pub base: Seq,
}

impl BucketPos {
    /// The start of a bucket: nothing read.
    pub const START: Self = Self { seq: Seq::ZERO, key: None, base: Seq::ZERO };

    /// After every row of commit `seq`.
    pub const fn at(seq: Seq) -> Self {
        Self { seq, key: None, base: Seq::ZERO }
    }

    /// After record `rec` of collection `coll` within commit `seq`.
    pub const fn inside(seq: Seq, coll: CollectionId, rec: RecordId) -> Self {
        Self { seq, key: Some((coll, rec)), base: Seq::ZERO }
    }

    /// The same position, within a read from the start that began at head `base`.
    #[must_use]
    pub const fn based(self, base: Seq) -> Self {
        Self { base, ..self }
    }

    /// The first commit whose removals the device still needs: a log pruned past it lost some, and the device
    /// reads the bucket again from the start.
    pub const fn needs_from(&self) -> Seq {
        if self.base.0 > 0 {
            Seq(self.base.0 + 1)
        } else if self.key.is_some() {
            self.seq
        } else {
            Seq(self.seq.0 + 1)
        }
    }

    /// Whether nothing has been read.
    pub const fn is_start(&self) -> bool {
        self.seq.0 == 0 && self.key.is_none() && self.base.0 == 0
    }

    /// The opaque wire form **[frozen]**: the commit (8 bytes, big-endian), then the record when inside one (4 + 16
    /// bytes), then the base when there is one (8 bytes): 8, 16, 28 or 36 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(36);
        out.extend_from_slice(&self.seq.0.to_be_bytes());
        if let Some((c, r)) = self.key {
            out.extend_from_slice(&c.0.to_be_bytes());
            out.extend_from_slice(r.as_bytes());
        }
        if self.base.0 > 0 {
            out.extend_from_slice(&self.base.0.to_be_bytes());
        }
        out
    }

    /// Reads [`BucketPos::encode`]; `None` for anything else.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let u64_at = |i: usize| b.get(i..i + 8).and_then(|s| s.try_into().ok()).map(u64::from_be_bytes);
        let seq = Seq(u64_at(0)?);
        let key = || -> Option<(CollectionId, RecordId)> {
            let c = CollectionId(u32::from_be_bytes(b.get(8..12)?.try_into().ok()?));
            Some((c, RecordId::from_slice(b.get(12..28)?)?))
        };
        let (key, base) = match b.len() {
            8 => (None, Seq::ZERO),
            16 => (None, Seq(u64_at(8)?)),
            28 => (Some(key()?), Seq::ZERO),
            36 => (Some(key()?), Seq(u64_at(28)?)),
            _ => return None,
        };
        // A zero base is written as none, so it has one form only.
        if matches!(b.len(), 16 | 36) && base.0 == 0 {
            return None;
        }
        Some(Self { seq, key, base })
    }
}

impl Ord for BucketPos {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.seq
            .cmp(&other.seq)
            .then_with(|| match (self.key, other.key) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(a), Some(b)) => a.cmp(&b),
            })
            .then_with(|| self.base.cmp(&other.base))
    }
}

impl PartialOrd for BucketPos {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_positions_round_trip() {
        let b = BucketId([0xab; 16]);
        assert_eq!(BucketId::from_hex(&b.hex()), Some(b));
        assert_eq!(BucketId::from_hex("zz"), None);
        let inside = BucketPos::inside(Seq(3), CollectionId(2), RecordId::from_bytes([7; 16]));
        for p in
            [BucketPos::START, BucketPos::at(Seq(9)), inside, inside.based(Seq(8)), BucketPos::at(Seq(9)).based(Seq(9))]
        {
            assert_eq!(BucketPos::decode(&p.encode()), Some(p));
        }
        assert_eq!(inside.encode().len(), 28);
        assert_eq!(BucketPos::decode(&[1, 2]), None);
        assert_eq!(BucketPos::decode(&[0; 16]), None, "a zero base has one form");
        // What a device still needs after each kind of position.
        assert_eq!(BucketPos::at(Seq(4)).needs_from(), Seq(5));
        assert_eq!(inside.needs_from(), Seq(3));
        assert_eq!(inside.based(Seq(8)).needs_from(), Seq(9));
        // A whole commit covers every row inside it.
        let inside = BucketPos::inside(Seq(2), CollectionId(0), RecordId::nil());
        assert!(BucketPos::at(Seq(2)) > inside);
        assert!(BucketPos::at(Seq(1)) < inside);
        assert!(BucketPos::START < BucketPos::at(Seq(1)));
    }
}
