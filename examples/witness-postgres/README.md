# An agent's log in Postgres, with receipts kept by someone else

A table with a hash chain shows an edit only to someone who trusts whoever holds the database: the
owner can recompute the chain. Here a witness outside your company signs for the rows as they come in.

1. Make the table: `psql "$DATABASE_URL" -f agent_log.sql`. It numbers rows in commit order and
   refuses updates and deletes. If you have a table already, see below.
2. Write the agent's action in the same transaction as your own records:
   `insert into agent_log (action) values ('{"refund":"R-1042","amount":"49.00"}');`
3. Give the rows receipts, from a scheduler or a loop:

   ```
   ./export.sh agent_log.ndjson && npx -y @headlessoracle/chirindo witness agent_log.ndjson
   ```

   One receipt covers every row so far. When nothing is new, nothing is sent. Every five minutes is a
   good pace for the free witness. If the job has no lasting disk, set `CHIRINDO_LOG_SECRET`
   (`openssl rand -hex 32`, kept with your other secrets): the export can be made again, and the secret
   gives it the same log ID. Run the job in one place at a time.
4. Give the log ID that it prints to your customer, insurer or auditor today. Later they get an export and the file
   `agent_log.ndjson.witness` that stands beside it, and check with
   `chirindo witness check agent_log.ndjson --id <log ID>`.

**Check a fresh export, not the file you exported earlier.** The old file still says what the table said then, so it reads UNCHANGED
also after somebody edited the table. The scheduled job makes a fresh one each time, and stops with CHANGED when an old row was edited.

## A table that is already in use

[`existing_table.sql`](existing_table.sql) leaves your table as it is. A trigger writes every row that is added, changed or deleted to
`agent_log` in the same transaction, the rows that are there already are taken in once, and `agent_log` gets the receipts as above. Put
your table's name and key into the file first. While it runs, the table can't be written to; for a large table choose a quiet hour.

`select * from agent_log_differs` lists every row on which your table and `agent_log` don't agree: one that was edited with the
trigger switched off, for example. The receipts vouch for `agent_log`, so ask both questions: does a fresh export check, and is this list empty.

How Postgres writes a time, an interval, a float or bytes as text depends on the settings of whoever asks, so the file writes every row through one
function that sets them. The list says the same to a session in another time zone.

Numbering your own table with a serial or identity column instead isn't enough: when two transactions overlap, row 6 can be visible before row 5, and
the record would read as changed. `agent_log.sql` takes a lock for that until each transaction commits, so inserts wait for one another.

The command needs version 0.8.0 or later.

For a receipt before the money moves, record the action from the service as well:
`await log.record(action, { require: true })` (see "A receipt for every action" in the main README).

Run on 23 December 2026 against Postgres 16: a table with 50 rows in use, then 100 inserts and 100 updates from 20 connections at
once, with six different sets of session settings, gave 250 entries in order, and `agent_log_differs` was empty in each of them.
After row 7 of the table was edited with the trigger switched off, that row was listed with both versions. After entry 7 of
`agent_log` was edited the same way, a fresh export read CHANGED and the job stopped, while the file from before the edit still
read UNCHANGED.
