-- The admin audit log: every change made through the admin API, oldest first.
CREATE TABLE IF NOT EXISTS admin_audit (
    id         BIGINT        NOT NULL AUTO_INCREMENT PRIMARY KEY,
    at_ms      BIGINT        NOT NULL,
    tenant_id  VARBINARY(16),
    action     VARCHAR(64)   NOT NULL,
    target     VARCHAR(255)  NOT NULL,
    request_id VARCHAR(64),
    detail     MEDIUMTEXT    NOT NULL,
    KEY admin_audit_by_tenant (tenant_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
