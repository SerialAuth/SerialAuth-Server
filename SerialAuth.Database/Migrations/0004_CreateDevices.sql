-- Copyright (c) cqlsh
-- Licensed under the SerialAuth License. See LICENSE in the repository root.

CREATE TABLE devices
(
    license_id bigint NOT NULL REFERENCES licenses (id) ON DELETE CASCADE,
    hwid_hash uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (license_id, hwid_hash)
);

GRANT SELECT (license_id, hwid_hash) ON devices TO serialauth;