-- Parent spaces (design §14.1 G9/G22): an account's handshake lists the children of every space it is in, and a
-- membership change in a parent reaches its children's connections.
CREATE INDEX spaces_by_parent ON spaces (tenant_id, parent);
