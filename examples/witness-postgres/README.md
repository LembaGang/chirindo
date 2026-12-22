# An agent's log in Postgres, with receipts kept by someone else

A table with a hash chain shows an edit only to someone who trusts whoever holds the database: the
owner can recompute the chain. Here a witness outside your company signs for the rows as they come in.

1. Make the table: `psql "$DATABASE_URL" -f agent_log.sql`. It numbers rows in commit order and
   refuses updates and deletes. If you have a table already, keep it, and make sure of two things:
   rows are only added, and they are numbered in the order they commit. A serial column isn't enough
   when two transactions overlap; take the same lock as in `agent_log.sql`. A hash-chained table that
   locks the last row does this already.
2. Write the agent's action in the same transaction as your own records:
   `insert into agent_log (action) values ('{"refund":"R-1042","amount":"49.00"}');`
3. Give the rows receipts, from a scheduler or a loop:

   ```
   ./export.sh | npx -y @headlessoracle/chirindo witness --stdin --name agent_log
   ```

   One receipt covers every row so far. When nothing is new, nothing is sent. Every five minutes is a
   good pace for the free witness. Set `CHIRINDO_LOG_SECRET` (`openssl rand -hex 32`, kept with your
   other secrets) if the job has no lasting disk.
4. Give the log ID that it prints to your customer, insurer or auditor today. They check an export with
   `chirindo witness check export.ndjson --id <log ID>`.

For a receipt before the money moves, record the action from the service as well:
`await log.record(action, { require: true })` (see "A receipt for every action" in the main README).

Run on 22 December 2026 against Postgres 16 and the reference witness: 200 rows from 20 connections
at once, witnessed while they were being written, read UNCHANGED; after row 7 was edited with the
trigger switched off, `CHANGED: entry 7`. An auditor who has only the ID gets CHANGED for the span of
rows whose receipt no longer fits.
