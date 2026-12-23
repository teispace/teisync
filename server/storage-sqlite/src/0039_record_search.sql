-- Search terms of records in readable and server spaces (design §14.2 B6, #185): the ASCII words teisync makes of a
-- collection's searchable fields (teisync_schema::search::server_terms), matched through an FTS5 index over them.
-- Written with each commit at its head, or by a build at the record's seq.
CREATE TABLE IF NOT EXISTS record_search (
    id        INTEGER PRIMARY KEY,
    tenant_id BLOB    NOT NULL,
    space_id  BLOB    NOT NULL,
    coll      INTEGER NOT NULL,
    rec       BLOB    NOT NULL,
    seq       INTEGER NOT NULL,
    terms     TEXT    NOT NULL,
    UNIQUE (tenant_id, space_id, coll, rec)
);
CREATE INDEX IF NOT EXISTS record_search_by_coll ON record_search (coll);
CREATE VIRTUAL TABLE IF NOT EXISTS record_search_fts USING fts5(
    terms, content = 'record_search', content_rowid = 'id', tokenize = 'unicode61'
);
CREATE TRIGGER IF NOT EXISTS record_search_ai AFTER INSERT ON record_search BEGIN
    INSERT INTO record_search_fts (rowid, terms) VALUES (new.id, new.terms);
END;
CREATE TRIGGER IF NOT EXISTS record_search_ad AFTER DELETE ON record_search BEGIN
    INSERT INTO record_search_fts (record_search_fts, rowid, terms) VALUES ('delete', old.id, old.terms);
END;
CREATE TRIGGER IF NOT EXISTS record_search_au AFTER UPDATE ON record_search BEGIN
    INSERT INTO record_search_fts (record_search_fts, rowid, terms) VALUES ('delete', old.id, old.terms);
    INSERT INTO record_search_fts (rowid, terms) VALUES (new.id, new.terms);
END;
-- The collections whose search index is built, and from what (teisync_schema::search::server_spec).
CREATE TABLE IF NOT EXISTS search_builds (
    coll     INTEGER PRIMARY KEY,
    spec     BLOB    NOT NULL,
    built_ms INTEGER NOT NULL
);
