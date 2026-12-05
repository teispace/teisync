-- The admin audit log: every change made through the admin API, oldest first.
CREATE TABLE IF NOT EXISTS admin_audit (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    at_ms      INTEGER NOT NULL,
    tenant_id  BLOB,
    action     TEXT    NOT NULL,
    target     TEXT    NOT NULL,
    request_id TEXT,
    detail     TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS admin_audit_by_tenant ON admin_audit (tenant_id, id);
