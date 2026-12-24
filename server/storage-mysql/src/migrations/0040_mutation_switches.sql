-- Mutations the operator turned off (design §6.4, the kill switch): the nil tenant for every tenant, version -1 for
-- every version. Devices' calls to one are refused, for now (retryable) or for good, with the message.
CREATE TABLE IF NOT EXISTS mutation_switches (
    tenant_id  BINARY(16)   NOT NULL,
    name       VARCHAR(128) NOT NULL,
    version    BIGINT       NOT NULL,
    retryable  BOOLEAN      NOT NULL,
    message    TEXT         NOT NULL,
    updated_ms BIGINT       NOT NULL,
    PRIMARY KEY (tenant_id, name, version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
