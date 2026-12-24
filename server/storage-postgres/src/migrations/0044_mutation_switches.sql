-- Mutations the operator turned off (design §6.4, the kill switch): the nil tenant for every tenant, version -1 for
-- every version. Devices' calls to one are refused, for now (retryable) or for good, with the message.
CREATE TABLE IF NOT EXISTS mutation_switches (
    tenant_id  bytea   NOT NULL,
    name       text    NOT NULL,
    version    bigint  NOT NULL,
    retryable  boolean NOT NULL,
    message    text    NOT NULL,
    updated_ms bigint  NOT NULL,
    PRIMARY KEY (tenant_id, name, version)
);
