#!/bin/sh
# Writes every row to <file> as one line of JSON, the same way each time: named
# columns (a column added later changes nothing), in order, times in UTC. The file is
# replaced only when the whole export worked.
set -eu
out="${1:?usage: export.sh <file>}"
PGTZ=UTC PGDATESTYLE=ISO psql "${DATABASE_URL:?set DATABASE_URL}" -X -v ON_ERROR_STOP=1 -At -o "$out.new" -c \
  "select row_to_json(t) from (select seq, at, action, nonce from agent_log order by seq) t"
mv "$out.new" "$out"
