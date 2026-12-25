-- Copyright (c) cqlsh
-- Licensed under the SerialAuth License. See LICENSE in the repository root.

CREATE TABLE apps
(
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    key_prefix text CHECK (key_prefix ~ '^[A-Z0-9]{1,16}$'),
    created_at timestamptz NOT NULL DEFAULT now()
);