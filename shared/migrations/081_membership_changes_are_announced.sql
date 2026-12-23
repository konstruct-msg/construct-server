-- Messaging may remember which account a delivery address names and which of its devices are active
-- (MSG_ROUTE_CACHE_ACCOUNTS). Every change of either is announced on `delivery_route` with the
-- account id, by the transaction that makes it: sent on commit, not sent on rollback, whichever
-- service or operator wrote it (vault: decisions/membership-changes-are-announced-by-postgres.md).
--
-- NOTIFY takes a lock for the whole database at commit, so nothing frequent may announce. The WHEN
-- clauses leave out key uploads and every other update of these rows.
CREATE OR REPLACE FUNCTION announce_device_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'INSERT' AND OLD.user_id IS NOT NULL THEN
        PERFORM pg_notify('delivery_route', OLD.user_id::text);
    END IF;
    IF TG_OP <> 'DELETE' AND NEW.user_id IS NOT NULL THEN
        PERFORM pg_notify('delivery_route', NEW.user_id::text);
    END IF;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION announce_address_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('delivery_route', OLD.id::text);
    RETURN NULL;
END;
$$;

CREATE OR REPLACE TRIGGER devices_added_or_removed_announced
    AFTER INSERT OR DELETE ON devices
    FOR EACH ROW EXECUTE FUNCTION announce_device_change();

CREATE OR REPLACE TRIGGER devices_changed_announced
    AFTER UPDATE ON devices
    FOR EACH ROW
    WHEN ((OLD.device_id, OLD.user_id, OLD.is_active, OLD.registered_at)
          IS DISTINCT FROM (NEW.device_id, NEW.user_id, NEW.is_active, NEW.registered_at))
    EXECUTE FUNCTION announce_device_change();

CREATE OR REPLACE TRIGGER users_removed_announced
    AFTER DELETE ON users
    FOR EACH ROW EXECUTE FUNCTION announce_address_change();

CREATE OR REPLACE TRIGGER users_address_changed_announced
    AFTER UPDATE ON users
    FOR EACH ROW
    WHEN ((OLD.id, OLD.route_id) IS DISTINCT FROM (NEW.id, NEW.route_id))
    EXECUTE FUNCTION announce_address_change();
