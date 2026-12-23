CREATE TABLE IF NOT EXISTS c_arranged (id BLOB NOT NULL, _space BLOB NOT NULL, _deleted INTEGER NOT NULL DEFAULT 0, _created_hlc INTEGER, _updated_hlc INTEGER, _meta BLOB, "registry" TEXT, "entry" TEXT, "position" TEXT, "shown" INTEGER, "options" TEXT, PRIMARY KEY (_space, id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS c_arranged__id ON c_arranged(id);
CREATE INDEX IF NOT EXISTS "c_arranged_by_registry" ON c_arranged(_space, "registry", "position");
CREATE TABLE IF NOT EXISTS c_holiday_profile (id BLOB NOT NULL, _space BLOB NOT NULL, _deleted INTEGER NOT NULL DEFAULT 0, _created_hlc INTEGER, _updated_hlc INTEGER, _meta BLOB, "government" INTEGER, "school" INTEGER, "women" INTEGER, "communities" TEXT, PRIMARY KEY (_space, id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS c_holiday_profile__id ON c_holiday_profile(id);
