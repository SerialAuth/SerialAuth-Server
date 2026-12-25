-- Copyright (c) cqlsh
-- Licensed under the SerialAuth License. See LICENSE in the repository root.

CREATE FUNCTION activate_license(license bigint, device uuid) RETURNS timestamptz LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN

UPDATE licenses SET activated_at = coalesce(activated_at, now()) WHERE id = license AND (max_devices IS NULL OR max_devices >
(
    SELECT count(*) FROM devices
    WHERE license_id = license
));

IF FOUND THEN INSERT INTO devices (license_id, hwid_hash) SELECT license, device FROM licenses WHERE id = license AND max_devices >
(
    SELECT count(*) FROM devices
    WHERE license_id = license
)

ON CONFLICT DO NOTHING; END IF;

RETURN activated_at + duration FROM licenses WHERE id = license AND (max_devices IS NULL OR EXISTS
(
    SELECT FROM devices
    WHERE license_id = license AND hwid_hash = device
)); END $$;

REVOKE EXECUTE ON FUNCTION activate_license FROM PUBLIC;
GRANT EXECUTE ON FUNCTION activate_license TO serialauth;