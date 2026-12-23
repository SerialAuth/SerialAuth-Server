#!/bin/sh
set -eu

cd "$(dirname "$0")/../.."

applied=$(psql -X -q -t -A -v ON_ERROR_STOP=1 -d serialauth \
    -c 'SET client_min_messages = warning' \
    -c 'CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY)' \
    -c 'SELECT name FROM schema_migrations')

for file in SerialAuth.Database/Migrations/*.sql; do
    name="${file##*/}"

    if [ ! -e "$file" ] || printf '%s\n' "$applied" | grep -qxF "$name"; then
        continue
    fi

    psql -X -q -1 -v ON_ERROR_STOP=1 -d serialauth -f "$file" -c "INSERT INTO schema_migrations (name) VALUES ('$name')"
    echo "applied $name"
done