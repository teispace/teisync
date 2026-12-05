-- The admin audit log: every change made through the admin API, oldest first.
CREATE TABLE admin_audit (
    id         bigserial PRIMARY KEY,
    at_ms      bigint NOT NULL,
    tenant_id  bytea,
    action     text   NOT NULL,
    target     text   NOT NULL,
    request_id text,
    detail     text   NOT NULL
);
CREATE INDEX admin_audit_by_tenant ON admin_audit (tenant_id, id);
