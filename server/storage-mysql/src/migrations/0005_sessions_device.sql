-- Removing a device ends its sessions: find them by device.
CREATE INDEX sessions_device ON sessions (tenant_id, account_id, device_id);
