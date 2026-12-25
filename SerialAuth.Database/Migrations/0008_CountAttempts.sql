-- Copyright (c) cqlsh
-- Licensed under the SerialAuth License. See LICENSE in the repository root.

CREATE TABLE attempts
(
    subject_hash uuid PRIMARY KEY,
    count integer NOT NULL DEFAULT 1,
    started_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE, DELETE ON attempts TO serialauth_management;

CREATE FUNCTION count_attempt(subject uuid, OUT tries integer) LANGUAGE plpgsql AS $$ BEGIN

DELETE FROM attempts WHERE subject_hash = subject AND started_at <= now() - interval '15 minutes';

INSERT INTO attempts (subject_hash) VALUES (subject) ON CONFLICT (subject_hash) DO UPDATE SET count = attempts.count + 1 RETURNING count INTO tries; END $$;