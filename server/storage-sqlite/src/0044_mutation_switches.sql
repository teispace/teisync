-- Mutations the operator turned off (design §6.4, the kill switch): the nil tenant for every tenant, version -1 for
-- every version. Devices' calls to one are refused, for now (retryable) or for good, with the message.
CREATE TABLE IF NOT EXISTS mutation_switches (
    tenant_id  BLOB    NOT NULL,
    name       TEXT    NOT NULL,
    version    INTEGER NOT NULL,
    retryable  INTEGER NOT NULL,
    message    TEXT    NOT NULL,
    updated_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, name, version)
) WITHOUT ROWID;
