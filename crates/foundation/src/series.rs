//! Series points (design §2, §4.3): the numeric rows of an `append` collection's chunk, packed small.
//!
//! A series is a run of points (a ride track, an OBD log) that belongs to one parent record. Each point is a row
//! of `columns` 64-bit integers; apps scale real numbers to integers first (degrees × 10⁷ for latitude and
//! longitude, centimetres for altitude, milliseconds for time), as FIT and Google's encoded polyline do. Column
//! 0 is the series key: non-decreasing within a chunk (a timestamp, a distance), so ranges can be read by it.
//!
//! **Packed form (version 1)**, column by column:
//!
//! ```text
//! 0x01  varint columns  varint points  { order byte, then `points` zigzag varints } per column
//! ```
//!
//! Each column is stored as plain values (order 0), deltas (order 1, as in an encoded polyline) or deltas of
//! deltas (order 2, as Gorilla stores timestamps), whichever is smallest for that column. The encoder works the
//! three sizes out in one pass, without allocating. Smooth columns sampled at a steady rate (time, position)
//! become one or two bytes a value; noisy ones (speed, altitude) keep first-order deltas. Arithmetic wraps, so
//! any `i64` round-trips exactly.

use crate::{CollectionId, RecordId};

/// One series: the points of an `append` collection that belong to one parent record. The parent's collection is
/// the one the schema declares for the append collection.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, serde::Serialize, serde::Deserialize)]
pub struct SeriesKey {
    /// The append collection.
    pub coll: CollectionId,
    /// The parent record.
    pub parent: RecordId,
}

/// The most columns a point may have.
pub const MAX_COLUMNS: usize = 64;
/// The most values (points × columns) one chunk may hold.
pub const MAX_VALUES: usize = 1 << 16;

const VERSION: u8 = 1;

/// Why points couldn't be made or read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SeriesError {
    /// The shape is wrong: no columns, too many, values not a whole number of rows, or too many values.
    #[error("bad series shape: {0}")]
    Shape(&'static str),
    /// Column 0 (the key) goes down within the chunk.
    #[error("the key column must not go down within a chunk")]
    KeyOrder,
    /// The packed bytes are damaged or of an unknown version.
    #[error("malformed series chunk: {0}")]
    Malformed(&'static str),
}

/// Points of one chunk: `columns` integers per point, row after row.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Points {
    columns: usize,
    values: Vec<i64>,
}

impl Points {
    /// Points from row-major `values` (`columns` per point). Column 0 must not go down.
    pub fn new(columns: usize, values: Vec<i64>) -> Result<Self, SeriesError> {
        if columns == 0 || columns > MAX_COLUMNS {
            return Err(SeriesError::Shape("columns must be 1 to 64"));
        }
        if values.is_empty() || !values.len().is_multiple_of(columns) {
            return Err(SeriesError::Shape("values must fill whole points"));
        }
        if values.len() > MAX_VALUES {
            return Err(SeriesError::Shape("at most 65,536 values per chunk"));
        }
        let p = Self { columns, values };
        if p.keys().zip(p.keys().skip(1)).any(|(a, b)| b < a) {
            return Err(SeriesError::KeyOrder);
        }
        Ok(p)
    }

    /// Integers per point.
    pub fn columns(&self) -> usize {
        self.columns
    }

    /// How many points.
    pub fn len(&self) -> usize {
        self.values.len().checked_div(self.columns).unwrap_or(0)
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// The values, row-major.
    pub fn values(&self) -> &[i64] {
        &self.values
    }

    /// Takes the values out, row-major.
    pub fn into_values(self) -> Vec<i64> {
        self.values
    }

    /// The points, one slice per row.
    pub fn rows(&self) -> impl Iterator<Item = &[i64]> {
        self.values.chunks_exact(self.columns.max(1))
    }

    /// Column 0 of each point.
    pub fn keys(&self) -> impl Iterator<Item = i64> + '_ {
        self.values.iter().step_by(self.columns.max(1)).copied()
    }

    /// The first and last key (`None` when empty).
    pub fn key_range(&self) -> Option<(i64, i64)> {
        Some((*self.values.first()?, self.keys().last()?))
    }

    /// The packed form.
    pub fn encode(&self) -> Vec<u8> {
        let n = self.len();
        let mut out = Vec::with_capacity(4 + self.columns * (1 + 2 * n));
        out.push(VERSION);
        put_varint(&mut out, self.columns as u64);
        put_varint(&mut out, n as u64);
        let column = |c: usize| self.values.iter().skip(c).step_by(self.columns).copied();
        for c in 0..self.columns {
            let order = best_order(column(c));
            out.push(order);
            for v in Residuals::new(column(c), order) {
                put_varint(&mut out, zigzag(v));
            }
        }
        out
    }

    /// Reads [`Points::encode`]. Refuses anything malformed, truncated, too large or with bytes left over.
    pub fn decode(bytes: &[u8]) -> Result<Self, SeriesError> {
        let mut r = Reader { b: bytes };
        if r.byte()? != VERSION {
            return Err(SeriesError::Malformed("unknown version"));
        }
        let columns = usize::try_from(r.varint()?).map_err(|_| SeriesError::Malformed("columns"))?;
        let points = usize::try_from(r.varint()?).map_err(|_| SeriesError::Malformed("points"))?;
        if columns == 0 || columns > MAX_COLUMNS || points == 0 {
            return Err(SeriesError::Malformed("shape"));
        }
        let total = columns.checked_mul(points).filter(|t| *t <= MAX_VALUES).ok_or(SeriesError::Malformed("size"))?;
        let mut values = vec![0i64; total];
        for c in 0..columns {
            let order = r.byte()?;
            if order > 2 {
                return Err(SeriesError::Malformed("column order"));
            }
            // Undo the residuals: running sums, once per order.
            let (mut prev, mut step) = (0i64, 0i64);
            for i in 0..points {
                let res = unzigzag(r.varint()?);
                let v = match (order, i) {
                    (0, _) | (_, 0) => res,
                    (1, _) | (2, 1) => prev.wrapping_add(res),
                    _ => prev.wrapping_add(step.wrapping_add(res)),
                };
                step = v.wrapping_sub(prev);
                prev = v;
                values[i * columns + c] = v;
            }
        }
        if !r.b.is_empty() {
            return Err(SeriesError::Malformed("trailing bytes"));
        }
        Self::new(columns, values).map_err(|_| SeriesError::Malformed("key order"))
    }
}

/// The residuals of a column at an order: plain values, deltas, or deltas of deltas (the first values of a
/// column stay as they are, the second is a delta).
struct Residuals<I> {
    it: I,
    order: u8,
    i: usize,
    prev: i64,
    step: i64,
}

impl<I: Iterator<Item = i64>> Residuals<I> {
    fn new(it: I, order: u8) -> Self {
        Self { it, order, i: 0, prev: 0, step: 0 }
    }
}

impl<I: Iterator<Item = i64>> Iterator for Residuals<I> {
    type Item = i64;

    fn next(&mut self) -> Option<i64> {
        let v = self.it.next()?;
        let step = v.wrapping_sub(self.prev);
        let out = match (self.order, self.i) {
            (0, _) | (_, 0) => v,
            (1, _) | (2, 1) => step,
            _ => step.wrapping_sub(self.step),
        };
        (self.i, self.prev, self.step) = (self.i + 1, v, step);
        Some(out)
    }
}

/// The order (0, 1 or 2) whose residuals take the fewest bytes, worked out in one pass; ties go to the lower order.
fn best_order(column: impl Iterator<Item = i64>) -> u8 {
    let mut sizes = [0usize; 3];
    let (mut prev, mut step) = (0i64, 0i64);
    for (i, v) in column.enumerate() {
        let d = v.wrapping_sub(prev);
        let first = if i == 0 { v } else { d };
        let second = if i < 2 { first } else { d.wrapping_sub(step) };
        for (size, r) in sizes.iter_mut().zip([v, first, second]) {
            *size += varint_len(zigzag(r));
        }
        (prev, step) = (v, d);
    }
    let mut best = 0;
    for order in 1..3 {
        if sizes[order] < sizes[best] {
            best = order;
        }
    }
    best as u8
}

fn zigzag(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

fn unzigzag(u: u64) -> i64 {
    ((u >> 1) as i64) ^ -((u & 1) as i64)
}

fn varint_len(mut u: u64) -> usize {
    let mut n = 1;
    while u >= 0x80 {
        u >>= 7;
        n += 1;
    }
    n
}

fn put_varint(out: &mut Vec<u8>, mut u: u64) {
    while u >= 0x80 {
        out.push((u as u8) | 0x80);
        u >>= 7;
    }
    out.push(u as u8);
}

struct Reader<'a> {
    b: &'a [u8],
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, SeriesError> {
        let (&first, rest) = self.b.split_first().ok_or(SeriesError::Malformed("truncated"))?;
        self.b = rest;
        Ok(first)
    }

    /// An LEB128 varint of at most 10 bytes; overlong forms are refused, so each value has one encoding.
    fn varint(&mut self) -> Result<u64, SeriesError> {
        let mut out = 0u64;
        for i in 0..10 {
            let b = self.byte()?;
            if i == 9 && b > 1 {
                return Err(SeriesError::Malformed("varint overflow"));
            }
            out |= u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                if b == 0 && i > 0 {
                    return Err(SeriesError::Malformed("overlong varint"));
                }
                return Ok(out);
            }
        }
        Err(SeriesError::Malformed("varint overflow"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ride at 1 Hz: time (ms), latitude and longitude (degrees × 10⁷), altitude (cm), speed (cm/s).
    fn ride(n: usize) -> Points {
        let mut v = Vec::with_capacity(n * 5);
        let (mut lat, mut lon, mut alt) = (277_172_000i64, 853_240_000i64, 140_000i64);
        for i in 0..n as i64 {
            let wiggle = (i * 7919) % 23 - 11;
            lat += 1_500 + wiggle * 3;
            lon += 900 - wiggle * 2;
            alt += wiggle;
            v.extend([1_764_900_000_000 + i * 1_000, lat, lon, alt, 1_500 + wiggle * 20]);
        }
        Points::new(5, v).unwrap()
    }

    #[test]
    fn round_trips_and_packs_small() {
        let p = ride(600);
        let b = p.encode();
        assert_eq!(Points::decode(&b).unwrap(), p);
        // 600 points of 5 columns: 24,000 bytes as raw i64; packed to under 2 bytes a value.
        assert!(b.len() < 600 * 5 * 2, "{} bytes", b.len());
    }

    #[test]
    fn extremes_round_trip() {
        let v = vec![i64::MIN, i64::MAX, 0, i64::MIN, i64::MAX, i64::MAX, i64::MAX, -1, i64::MIN];
        let p = Points::new(1, vec![i64::MIN, -5, 0, 0, i64::MAX]).unwrap();
        assert_eq!(Points::decode(&p.encode()).unwrap(), p);
        let p = Points::new(3, v).unwrap();
        assert_eq!(Points::decode(&p.encode()).unwrap(), p);
    }

    #[test]
    fn picks_the_order_per_column() {
        // Steady time: deltas of deltas are all zero.
        let b = Points::new(1, (0..100).map(|i| i * 1_000).collect()).unwrap().encode();
        assert_eq!(b[3], 2);
        assert!(b.len() < 110);
        // A constant column stays plain or delta; either way one byte a value.
        let b = Points::new(1, vec![7; 50]).unwrap().encode();
        assert!(b.len() <= 4 + 50);
    }

    #[test]
    fn refuses_bad_shapes() {
        assert_eq!(Points::new(0, vec![1]), Err(SeriesError::Shape("columns must be 1 to 64")));
        assert!(matches!(Points::new(2, vec![1, 2, 3]), Err(SeriesError::Shape(_))));
        assert!(matches!(Points::new(1, Vec::new()), Err(SeriesError::Shape(_))));
        assert_eq!(Points::new(1, vec![2, 1]), Err(SeriesError::KeyOrder));
        assert!(Points::new(65, vec![0; 65]).is_err());
        assert!(Points::new(1, vec![0; MAX_VALUES + 1]).is_err());
    }

    #[test]
    fn refuses_damaged_bytes() {
        let b = ride(10).encode();
        for cut in 0..b.len() {
            assert!(Points::decode(&b[..cut]).is_err(), "cut at {cut}");
        }
        let mut extra = b.clone();
        extra.push(0);
        assert!(Points::decode(&extra).is_err());
        let mut v2 = b.clone();
        v2[0] = 2;
        assert!(Points::decode(&v2).is_err());
        // Too many values for one chunk.
        let mut huge = vec![1u8];
        put_varint(&mut huge, 64);
        put_varint(&mut huge, 1 << 20);
        assert!(Points::decode(&huge).is_err());
        // Overlong varints.
        assert!(Points::decode(&[1, 0x81, 0x00, 1, 0, 0]).is_err());
        assert!(Points::decode(&[1, 1, 1, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]).is_err());
    }

    #[test]
    fn key_range_and_rows() {
        let p = Points::new(2, vec![10, 1, 20, 2, 20, 3]).unwrap();
        assert_eq!(p.key_range(), Some((10, 20)));
        assert_eq!(p.len(), 3);
        assert_eq!(p.rows().nth(1), Some(&[20, 2][..]));
    }
}
