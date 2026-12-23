-- Every send reads the active device ids of its recipient. idx_devices_user_id finds the rows, but
-- the row is then fetched from the table for is_active, registered_at and device_id, and a devices
-- row is a page's worth of public keys. This index answers from itself (vault todo 382).
CREATE INDEX IF NOT EXISTS idx_devices_active_by_account
    ON devices (user_id, registered_at DESC) INCLUDE (device_id)
    WHERE is_active;
