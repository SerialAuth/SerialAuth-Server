-- Copyright (c) cqlsh
-- Licensed under the SerialAuth License. See LICENSE in the repository root.

CREATE TABLE accounts
(
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email text NOT NULL UNIQUE CHECK (email ~ '^[^@[:space:]]+@[^@[:space:]]+$' AND email = lower(email) AND char_length(email) <= 254),
    password_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT ON accounts TO serialauth_management;