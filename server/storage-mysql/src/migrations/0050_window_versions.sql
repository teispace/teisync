-- Window versions start at the time of a window's first publish (design §6.4, #469), so a device takes the window it is
-- sent next in place of the one it shows. Windows published before this were counted from 1: each moves up to the time
-- of its last publish, never down.
UPDATE windows SET version = updated_ms WHERE version < updated_ms;
