//! A page of the read API as JSON text, written one record at a time: a tree of the whole page takes many times its
//! records' size (a bytes field is an array of numbers), and its text up to four times.

use serde_json::Value as Json;
use teisync_foundation::CollectionId;
use teisync_schema::Schema;

use crate::read::record_json;
use crate::{RecordsPage, SearchPage};

/// Writes `{"as_of", "collection", "<name>": [items…]`, left open, with the items that fit `most` bytes (the first one
/// always); returns how many those are.
fn open_page(
    out: &mut Vec<u8>,
    (schema, coll, as_of): (&Schema, CollectionId, u64),
    name: &str,
    items: impl Iterator<Item = Json>,
    most: usize,
) -> usize {
    let coll = schema.by_id(coll).map_or_else(|| coll.0.to_string(), |c| c.name.clone());
    out.extend_from_slice(format!("{{\"as_of\":{as_of},\"collection\":{},\"{name}\":[", Json::from(coll)).as_bytes());
    let mut written = 0;
    for item in items {
        let before = out.len();
        if written > 0 {
            out.push(b',');
        }
        // Writing JSON to a Vec can't fail.
        let _ = serde_json::to_writer(&mut *out, &item);
        if written > 0 && out.len() > most {
            out.truncate(before);
            break;
        }
        written += 1;
    }
    out.push(b']');
    written
}

impl RecordsPage {
    /// The page as [`RecordsPage::json`] has it, as text, and how many records it holds: those that fit `most` bytes
    /// (the first one always), with `next` where they end when that leaves some out.
    pub fn write_json(&self, schema: &Schema, most: usize) -> (Vec<u8>, usize) {
        let coll = schema.by_id(self.coll);
        let mut out = Vec::new();
        let page = (schema, self.coll, self.as_of.0);
        let written = open_page(&mut out, page, "records", self.records.iter().map(|r| record_json(coll, r)), most);
        let cut = self.records.get(..written).filter(|w| w.len() < self.records.len()).and_then(<[_]>::last);
        let next = cut.map(|r| r.record.id).or(self.next);
        out.extend_from_slice(format!(",\"next\":{}}}", Json::from(next.map(|n| n.to_string()))).as_bytes());
        (out, written)
    }
}

impl SearchPage {
    /// The page as [`SearchPage::json`] has it, as text, and how many hits it holds: the best ones that fit `most`
    /// bytes (the first always).
    pub fn write_json(&self, schema: &Schema, most: usize) -> (Vec<u8>, usize) {
        let coll = schema.by_id(self.coll);
        let mut out = Vec::new();
        let hits =
            self.hits.iter().map(|h| serde_json::json!({ "score": h.score, "record": record_json(coll, &h.record) }));
        let written = open_page(&mut out, (schema, self.coll, self.as_of.0), "hits", hits, most);
        out.push(b'}');
        (out, written)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use teisync_foundation::{ChangeId, DeviceId, FieldTag, Hlc, RecordId, Seq, Stamp, Value};
    use teisync_merge::{DeletePolicy, Op, Record};

    use super::*;
    use crate::{ReadRecord, SearchHit};

    fn page(sizes: &[usize]) -> (Schema, RecordsPage) {
        let schema = Schema::from_toml(
            "version = 1\n[collections.note]\nid = 1\n\
             [collections.note.fields]\nbody = { tag = 1, type = \"text\" }\nraw = { tag = 2, type = \"bytes\" }\n",
        )
        .unwrap();
        let records = sizes.iter().enumerate().map(|(i, size)| {
            let id = RecordId::from_bytes([u8::try_from(i).unwrap() + 1; 16]);
            let fields = [
                (FieldTag(1), Value::Text(format!("it's \"{i}\"\n\u{915}"))),
                (FieldTag(2), Value::Bytes(vec![200; *size])),
            ];
            let op = Op::Create { coll: CollectionId(1), rec: id, fields: fields.into() };
            let stamp = Stamp::new(Hlc::new(1000, 0), DeviceId::from_bytes([1; 16]));
            let mut record = Record::new(CollectionId(1), id);
            record.apply(&op, stamp, ChangeId::from_bytes([1; 16]), &|_| None, DeletePolicy::default()).unwrap();
            ReadRecord { seq: Seq(i as u64 + 1), record, created_by: None, updated_by: None }
        });
        let page = RecordsPage {
            coll: CollectionId(1),
            as_of: Seq(9),
            records: records.collect(),
            next: Some(RecordId::from_bytes([0xff; 16])),
        };
        (schema, page)
    }

    #[test]
    fn the_text_says_what_the_tree_does() {
        let (schema, page) = page(&[0, 3, 100]);
        let (text, written) = page.write_json(&schema, usize::MAX);
        assert_eq!(written, 3);
        assert_eq!(serde_json::from_slice::<Json>(&text).unwrap(), page.json(&schema));
        let last = RecordsPage { records: Vec::new(), next: None, ..page.clone() };
        let (text, _) = last.write_json(&schema, 0);
        assert_eq!(serde_json::from_slice::<Json>(&text).unwrap(), last.json(&schema));
        let hits = page.records.into_iter().map(|record| SearchHit { score: 1.5, record }).collect();
        let found = SearchPage { coll: page.coll, as_of: page.as_of, hits };
        let (text, written) = found.write_json(&schema, usize::MAX);
        assert_eq!((serde_json::from_slice::<Json>(&text).unwrap(), written), (found.json(&schema), 3));
    }

    #[test]
    fn a_text_past_its_size_stops_with_a_cursor() {
        let (schema, page) = page(&[1000, 1000, 1000]);
        // Each byte takes four characters.
        let (text, written) = page.write_json(&schema, 9000);
        assert_eq!(written, 2);
        let got: Json = serde_json::from_slice(&text).unwrap();
        assert_eq!(got["records"].as_array().unwrap().len(), 2);
        assert_eq!(got["next"], page.records[1].record.id.to_string());
        // The first goes whatever its size.
        let (text, written) = page.write_json(&schema, 10);
        let got: Json = serde_json::from_slice(&text).unwrap();
        assert_eq!((written, &got["next"]), (1, &Json::from(page.records[0].record.id.to_string())));
    }
}
