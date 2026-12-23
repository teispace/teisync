# Search, Nepali and Hindi included

Devices search their own data with SQLite FTS5, inside the device database. A search never asks the server, so it
works offline and in private spaces, and it finds only what the device holds.

## Declare the fields

```toml
[collections.note]
id = 1
fts = ["body", "tags"]          # live text, list<text> or set<text> fields
```

The index is kept in step with the records in the same transaction as every write, remote change, snapshot or
eviction. Records in Trash aren't indexed. Changing `fts` in a new schema rebuilds the index when the store opens.

## Search

```rust,ignore
// Notes in one space (or None for every space) holding every word; the last word as a prefix while typing.
let hits = client.search(Some(space), "note", "kathmandu", 20)?;
// With an excerpt of the best-matching field, matches marked.
let hits = client.search_snippets(None, "note", "namaste", 20, &teisync::Snippet::default())?;
for hit in hits {
    let row = client.read(|s| s.get(hit.space, "note", hit.id))?;
}
```

Hits come best first (BM25). FTS5 syntax typed by a person is taken as words, not operators. The Swift and Kotlin
packages have the same call (`search`).

## Nepali and Hindi

Next to each word the index holds a search key: a loose phonetic spelling in ASCII, made the same way from
Devanagari and from Latin letters. So a person can type in either script and find the other:

| Typed | Finds |
|---|---|
| `kathmandu` | काठमाडौं |
| `नमस्ते` | namaste, नमस्ते |
| `hindi` | हिन्दी |

The keys fold what people spell differently: aspirates, retroflex and dental letters, sibilants, v/w/b, nukta
letters, vowel length and matras; nasal marks are dropped. Keys bridge scripts without loosening Latin text: a word
typed in Latin letters is matched as written or by the keys of Devanagari words, so `cat` never finds `act`.
Results in the script typed rank first. Other scripts are matched as written.

The keys come from `teisync_schema::search`, in safe Rust and registered as an SQL function, so any SQLite the app
links works. They are versioned: a device rebuilds its index when they change.

**In the design:** search in [§14.2](../design.md#142-additive-by-phase) (B6). Server-side search is planned, not
built.
