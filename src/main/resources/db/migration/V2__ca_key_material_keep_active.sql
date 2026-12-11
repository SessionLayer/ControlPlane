-- A kind keeps a signer: the active CA's key material cannot be deleted, neither
-- CA table can be truncated, and a CA is promoted to active only with its key.

-- config.ca_config_keep_active refuses deleting the active CA row of a kind, but
-- the row's key in runtime.ca_key_material had no such guard. Deleting it, which
-- only the owner role can, left the active row without a signer: signing for the
-- kind failed closed, and an mtls CA in that state stopped the Control Plane at
-- its next start. Retire the CA first, in the same transaction: the key material
-- of an incoming, outgoing or expired CA, or of a deleted one, stays deletable.

CREATE FUNCTION runtime.ca_key_material_keep_active() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    kind text;
    state text;
BEGIN
    -- TRUNCATE fires no row trigger, so it would skip the check below.
    IF TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'runtime.ca_key_material cannot be truncated: delete its rows, so the active CA of a kind keeps its key'
            USING ERRCODE = 'restrict_violation';
    END IF;
    -- Matched on the id alone and locked: a promotion of this CA that has not
    -- committed yet makes the delete wait for it and then see the row as active.
    -- A state test in the WHERE clause would read the snapshot and skip the lock.
    SELECT ca_kind, rotation_state INTO kind, state FROM config.ca_config
        WHERE id = OLD.ca_config_id FOR SHARE;
    IF state = 'active' THEN
        RAISE EXCEPTION 'the key material of the active % CA cannot be deleted: a kind must keep a signer', kind
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN OLD;
END;
$$;

COMMENT ON FUNCTION runtime.ca_key_material_keep_active() IS 'Refuses deleting the key material of the active CA of a kind, whatever the caller checked first, and any TRUNCATE of the table, which would skip that check.';

REVOKE ALL ON FUNCTION runtime.ca_key_material_keep_active() FROM PUBLIC;

CREATE TRIGGER ca_key_material_keep_active BEFORE DELETE ON runtime.ca_key_material FOR EACH ROW EXECUTE FUNCTION runtime.ca_key_material_keep_active();

CREATE TRIGGER ca_key_material_no_truncate BEFORE TRUNCATE ON runtime.ca_key_material FOR EACH STATEMENT EXECUTE FUNCTION runtime.ca_key_material_keep_active();

-- TRUNCATE fires no row trigger, so ca_config_keep_active never saw one.

CREATE FUNCTION config.ca_config_no_truncate() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    RAISE EXCEPTION 'config.ca_config cannot be truncated: delete its rows, so the active CA of a kind keeps its row'
        USING ERRCODE = 'restrict_violation';
END;
$$;

COMMENT ON FUNCTION config.ca_config_no_truncate() IS 'Refuses any TRUNCATE of config.ca_config, which would skip ca_config_keep_active.';

REVOKE ALL ON FUNCTION config.ca_config_no_truncate() FROM PUBLIC;

CREATE TRIGGER ca_config_no_truncate BEFORE TRUNCATE ON config.ca_config FOR EACH STATEMENT EXECUTE FUNCTION config.ca_config_no_truncate();

-- A promotion is the row's UPDATE to active. A rotation stores the incoming CA's
-- key beside its row, but the owner role could delete that key first, and the
-- promotion then made a CA active that cannot sign. A row inserted as active (a
-- first start, a kind's first CA) is not a promotion and is not checked here.
-- The read needs no lock of its own: deleting the key locks this row FOR SHARE
-- (ca_key_material_keep_active), so a delete and a promotion of the same CA wait
-- for each other, and whichever runs second sees the other's committed result.

CREATE FUNCTION config.ca_config_active_has_key() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.rotation_state = 'active' AND OLD.rotation_state IS DISTINCT FROM 'active'
        AND NOT EXISTS (SELECT 1 FROM runtime.ca_key_material WHERE ca_config_id = NEW.id) THEN
        RAISE EXCEPTION 'the % CA % has no key material, so it cannot become active: a kind must keep a signer', NEW.ca_kind, NEW.name
            USING ERRCODE = 'foreign_key_violation';
    END IF;
    RETURN NEW;
END;
$$;

COMMENT ON FUNCTION config.ca_config_active_has_key() IS 'Refuses making a CA row active (a promotion) while it has no key material, whatever the caller checked first.';

REVOKE ALL ON FUNCTION config.ca_config_active_has_key() FROM PUBLIC;

CREATE TRIGGER ca_config_active_has_key BEFORE UPDATE ON config.ca_config FOR EACH ROW EXECUTE FUNCTION config.ca_config_active_has_key();
