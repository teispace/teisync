//! The stored records a write reads, under its space's lock (design §8.4). They are sized in the database before a
//! body is read, bodies come a few MiB at a time, and one record at a time is decoded: a list of tiny values takes
//! dozens of times its stored size in memory.

use std::collections::{BTreeMap, HashMap};

use teisync_merge::Record;
use teisync_storage::{PAGE_BYTES, RecordKey, SpaceWrite, StoreCaps};

use crate::CoreError;
use crate::materialise::stored_record;

/// The sizes of the records one pass over a space touches, as far as it had to ask. The space is locked, so they
/// hold until the pass ends.
pub(crate) struct Stored {
    /// Bytes per record asked about; `None` for one the space doesn't hold.
    sizes: HashMap<RecordKey, Option<u64>>,
    /// The most a record can take: what an unknown one counts as.
    max_record: u64,
}

impl Stored {
    /// For one pass over a space of a store with `caps`.
    pub(crate) fn new(caps: &StoreCaps) -> Self {
        Self { sizes: HashMap::new(), max_record: caps.max_value_bytes as u64 }
    }

    /// What the record under `key` takes: its size, or the most it could when it wasn't asked for.
    pub(crate) fn size(&self, key: &RecordKey) -> u64 {
        self.sizes.get(key).map_or(self.max_record, |s| s.unwrap_or(0))
    }

    /// Whether the space holds the record under `key`, once it was sized.
    pub(crate) fn holds(&self, key: &RecordKey) -> bool {
        self.sizes.get(key).is_some_and(Option::is_some)
    }

    /// Whether the records under `keys` (each once) take at most `bytes`. Asks for their sizes only when they could
    /// take more, so a write to a record or two costs no query.
    pub(crate) async fn within<W: SpaceWrite + Send>(
        &mut self,
        w: &mut W,
        keys: &[RecordKey],
        bytes: u64,
    ) -> Result<bool, CoreError> {
        let total = |s: &Self| keys.iter().map(|k| s.size(k)).fold(0, u64::saturating_add);
        if total(self) <= bytes {
            return Ok(true);
        }
        self.ask(w, keys).await?;
        Ok(total(self) <= bytes)
    }

    /// Asks for the sizes of those of `keys` (each once) not known yet.
    pub(crate) async fn ask<W: SpaceWrite + Send>(&mut self, w: &mut W, keys: &[RecordKey]) -> Result<(), CoreError> {
        let unknown: Vec<RecordKey> = keys.iter().filter(|k| !self.sizes.contains_key(k)).copied().collect();
        if !unknown.is_empty() {
            let sizes = w.record_sizes(&unknown).await?;
            self.sizes.extend(unknown.into_iter().zip(sizes));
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
        self.within(w, &keys, page).await?;
        let mut left = keys.as_slice();
        while !left.is_empty() {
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
}
