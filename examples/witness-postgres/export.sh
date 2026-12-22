#!/bin/sh
# Prints every row as one line of JSON, the same way each time: named columns (a
# column added later changes nothing), in order, times in UTC.
exec env PGTZ=UTC PGDATESTYLE=ISO psql "${DATABASE_URL:?set DATABASE_URL}" -X -v ON_ERROR_STOP=1 -At -c \
  "select row_to_json(t) from (select seq, at, action, nonce from agent_log order by seq) t"
