//! The stored records a write reads, under its space's lock (design §8.4). They are sized in the database before a
//! body is read, bodies come a few MiB at a time, and one record at a time is decoded: a list of tiny values takes
//! dozens of times its stored size in memory.

use std::collections::{BTreeMap, HashMap};

use teisync_foundation::Stamp;
use teisync_merge::Record;
use teisync_storage::{PAGE_BYTES, RecordHead, RecordKey, SpaceWrite, StoreCaps};

use crate::CoreError;
use crate::materialise::stored_record;

/// What the records one pass over a space touches are without their bodies, as far as it had to ask. The space is
/// locked, so it holds until the pass ends.
pub(crate) struct Stored {
    /// Each record asked about; `None` for one the space doesn't hold.
    heads: HashMap<RecordKey, Option<RecordHead>>,
    /// The most a record can take: what an unknown one counts as.
    max_record: u64,
}

/// More than a record that nothing created or gave a field takes: ids, stamps and a redirect.
const BARE_RECORD_BYTES: u64 = 1024;

impl Stored {
    /// For one pass over a space of a store with `caps`.
    pub(crate) fn new(caps: &StoreCaps) -> Self {
        Self { heads: HashMap::new(), max_record: caps.max_value_bytes as u64 }
    }

    /// What the record under `key` takes: its size, or the most it could when that isn't known.
    pub(crate) fn size(&self, key: &RecordKey) -> u64 {
        self.heads.get(key).map_or(self.max_record, |h| h.map_or(0, |h| h.bytes))
    }

    /// What the records under `keys` (each once) take at most, as far as known.
    fn total(&self, keys: &[RecordKey]) -> u64 {
        keys.iter().map(|k| self.size(k)).fold(0, u64::saturating_add)
    }

    /// Whether the space holds the record under `key`, once it was asked about.
    pub(crate) fn holds(&self, key: &RecordKey) -> bool {
        self.heads.get(key).is_some_and(Option::is_some)
    }

    /// Whether it was asked about all of `keys`, and learned of them.
    pub(crate) fn knows(&self, keys: &[RecordKey]) -> bool {
        keys.iter().all(|k| self.heads.contains_key(k))
    }

    /// Whether the records under `keys` (each once) take at most `bytes`. Asks for their sizes only when they could
    /// take more, so a write to a record or two costs no query.
    pub(crate) async fn within<W: SpaceWrite + Send>(
        &mut self,
        w: &mut W,
        keys: &[RecordKey],
        bytes: u64,
    ) -> Result<bool, CoreError> {
        if self.total(keys) <= bytes {
            return Ok(true);
        }
        self.ask(w, keys, bytes).await?;
        Ok(self.total(keys) <= bytes)
    }

    /// Asks about those of `keys` (each once) not known yet, in their order, at least until the ones asked about
    /// take more than `bytes`: a database may read a whole record to size it, so the rest can stay unknown.
    pub(crate) async fn ask<W: SpaceWrite + Send>(
        &mut self,
        w: &mut W,
        keys: &[RecordKey],
        bytes: u64,
    ) -> Result<(), CoreError> {
        let unknown: Vec<RecordKey> = keys.iter().filter(|k| !self.heads.contains_key(k)).copied().collect();
        if !unknown.is_empty() {
            let heads = w.record_heads(&unknown, bytes).await?;
            self.heads.extend(unknown.into_iter().zip(heads));
        }
        Ok(())
    }

    /// Reads the records under `keys` (any order, repeats allowed) and gives each to `each` in key order, decoded;
    /// `None` for a key with no record yet. Bodies come [`PAGE_BYTES`] at a time (a larger record alone).
    pub(crate) async fn each<W: SpaceWrite + Send>(
        &mut self,
        w: &mut W,
        mut keys: Vec<RecordKey>,
        mut each: impl FnMut(RecordKey, Option<Record>) -> Result<(), CoreError> + Send,
    ) -> Result<(), CoreError> {
        keys.sort_unstable();
        keys.dedup();
        let page = u64::from(PAGE_BYTES);
        let mut left = keys.as_slice();
        while !left.is_empty() {
            self.within(w, left, page).await?;
            let mut bytes = 0_u64;
            let fit = left
                .iter()
                .take_while(|k| {
                    bytes = bytes.saturating_add(self.size(k));
                    bytes <= page
                })
                .count()
                .max(1);
            let (now, rest) = left.split_at(fit);
            for (key, row) in now.iter().zip(w.read_records(now).await?) {
                let rec = row.map(|r| stored_record(&r.body).ok_or(CoreError::Corrupt(r.seq))).transpose()?;
                each(*key, rec)?;
            }
            left = rest;
        }
        Ok(())
    }

    /// The outlines ([`Record::outline`]) of the records under `keys`: whether each is there, deleted or redirected,
    /// now and after the changes of the pass. `None` for a key with no record yet.
    pub(crate) async fn outlines<W: SpaceWrite + Send>(
        &mut self,
        w: &mut W,
        keys: Vec<RecordKey>,
    ) -> Result<BTreeMap<RecordKey, Option<Record>>, CoreError> {
        let mut out = BTreeMap::new();
        self.each(w, keys, |key, rec| {
            out.insert(key, rec.map(Record::outline));
            Ok(())
        })
        .await?;
        Ok(out)
    }

    /// Whether each of the records under `keys` is there, deleted or redirected, for records the pass doesn't write:
    /// what the stored columns say, as a record created and without fields. `None` for a key with no record yet.
    /// Only rows small enough to hold neither a create nor a field are read, and come as [`Stored::outlines`].
    pub(crate) async fn standing<W: SpaceWrite + Send>(
        &mut self,
        w: &mut W,
        mut keys: Vec<RecordKey>,
    ) -> Result<BTreeMap<RecordKey, Option<Record>>, CoreError> {
        keys.sort_unstable();
        keys.dedup();
        self.ask(w, &keys, u64::MAX).await?;
        let (mut out, mut small) = (BTreeMap::new(), Vec::new());
        for key in keys {
            match self.heads.get(&key).copied().flatten() {
                Some(h) if h.bytes <= BARE_RECORD_BYTES => small.push(key),
                Some(h) => {
                    let mut rec = Record::new(key.coll, key.rec);
                    rec.created = Some(Stamp::default());
                    rec.deleted.0 = h.deleted;
                    rec.redirect = h.redirect_to;
                    out.insert(key, Some(rec));
                }
                None => {
                    out.insert(key, None);
                }
            }
        }
        out.extend(self.outlines(w, small).await?);
        Ok(out)
    }
}
