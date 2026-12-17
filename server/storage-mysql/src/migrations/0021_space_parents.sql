-- Parent spaces (design §14.1 G9/G22): an account's handshake lists the children of every space it is in.
CREATE INDEX spaces_by_parent ON spaces (tenant_id, parent);
-- From here on a parent lets its members in. One stored before only named another space, unchecked: it must not start
-- to open spaces on its own, so it goes, and is set again with PUT /v1/admin/spaces/{space}/parent.
UPDATE spaces SET parent = NULL WHERE parent IS NOT NULL;
