-- An append-only table for what an agent does. Rows are numbered in the order they
-- are committed, which an outside record needs: with a plain serial or identity
-- column, row 6 can become visible before row 5, and the record would read as changed.
-- Insert under READ COMMITTED (the default); under REPEATABLE READ two inserts at once
-- end in a duplicate-key error, and the second has to be tried again.

create table agent_log (
  seq    bigint primary key,
  at     timestamptz not null default clock_timestamp(),
  action jsonb not null,
  nonce  uuid not null default gen_random_uuid()  -- keeps a row's hash from being guessed
);

create function agent_log_number() returns trigger language plpgsql as $$
begin
  -- Held until commit, so the next row waits for this one.
  perform pg_advisory_xact_lock(hashtext('agent_log'));
  select coalesce(max(seq), 0) + 1 into new.seq from agent_log;
  return new;
end $$;
create trigger agent_log_number before insert on agent_log
  for each row execute function agent_log_number();

-- Stops an accidental change. The database's owner can switch this off, which is
-- why the receipts are kept by someone else.
create function agent_log_refuse() returns trigger language plpgsql as $$
begin
  raise exception 'agent_log is only added to';
end $$;
create trigger agent_log_keep before update or delete on agent_log
  for each row execute function agent_log_refuse();
create trigger agent_log_keep_all before truncate on agent_log
  for each statement execute function agent_log_refuse();
