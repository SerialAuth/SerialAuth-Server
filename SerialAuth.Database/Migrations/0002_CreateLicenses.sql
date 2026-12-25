-- Copyright (c) cqlsh
-- Licensed under the SerialAuth License. See LICENSE in the repository root.

CREATE TABLE licenses
(
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    app_id uuid NOT NULL REFERENCES apps (id) ON DELETE CASCADE,
    key_hash uuid NOT NULL,
    encrypted_key bytea NOT NULL,
    max_devices smallint CHECK (max_devices > 0),
    duration interval NOT NULL CHECK (duration BETWEEN '1 second' AND '100 years'),
    created_at timestamptz NOT NULL DEFAULT now(),
    activated_at timestamptz,
    UNIQUE (app_id, key_hash)
);

GRANT SELECT (id, app_id, key_hash, max_devices, duration, activated_at) ON licenses TO serialauth;