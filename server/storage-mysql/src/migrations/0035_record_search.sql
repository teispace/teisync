-- Search terms of records in readable and server spaces (design §14.2 B6, #185): the ASCII words teisync makes of a
-- collection's searchable fields (teisync_schema::search::server_terms), under an InnoDB FULLTEXT index. Every term
-- is at least three characters and never a stopword, so the default token size and stopword list keep them all.
-- Written with each commit at its head, or by a build at the record's seq.
CREATE TABLE IF NOT EXISTS record_search (
    tenant_id VARBINARY(16) NOT NULL,
    space_id  VARBINARY(16) NOT NULL,
    coll      BIGINT        NOT NULL,
    rec       VARBINARY(16) NOT NULL,
    seq       BIGINT        NOT NULL,
    terms     MEDIUMTEXT    NOT NULL,
    PRIMARY KEY (tenant_id, space_id, coll, rec),
    KEY record_search_by_coll (coll),
    FULLTEXT KEY record_search_terms (terms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The collections whose search index is built, and from what (teisync_schema::search::server_spec).
CREATE TABLE IF NOT EXISTS search_builds (
    coll     BIGINT        NOT NULL PRIMARY KEY,
    spec     VARBINARY(16) NOT NULL,
    built_ms BIGINT        NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
