-- Copyright (c) cqlsh
-- Licensed under the SerialAuth License. See LICENSE in the repository root.

CREATE FUNCTION find_licenses(app_ids uuid[], key_hashes uuid[], hwid_hashes uuid[]) RETURNS TABLE
(
    number bigint,
    license_id bigint,
    expires_at timestamptz,
    is_bound boolean
)

LANGUAGE sql STABLE BEGIN ATOMIC WITH checks (app_id, key_hash, hwid_hash, number) AS
(
    SELECT * FROM unnest(app_ids, key_hashes, hwid_hashes) WITH ORDINALITY
)

SELECT checks.number, licenses.id AS license_id, licenses.activated_at + licenses.duration AS expires_at, licenses.max_devices IS NULL OR EXISTS
(
    SELECT FROM devices
    WHERE devices.license_id = licenses.id AND devices.hwid_hash = checks.hwid_hash
) 

AS is_bound FROM checks JOIN licenses USING (app_id, key_hash); END;