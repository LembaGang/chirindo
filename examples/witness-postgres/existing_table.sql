-- For a table that is already in use: run agent_log.sql first, put your table's name and key
-- in the two places marked, then run this. The table stays as it is. Every row that is added,
-- changed or deleted from now on is also written to agent_log, in the same transaction, and
-- agent_log is what gets the receipts.
--
--   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -1 -f existing_table.sql

-- A row as JSON, the same text in every session: how Postgres writes a time, an interval, a
-- float, bytes, money or a table's name otherwise depends on the settings of whoever asks.
create or replace function agent_log_json(r anyelement) returns jsonb language plpgsql stable
  set timezone = 'UTC'
  set datestyle = 'ISO, YMD'
  set intervalstyle = 'postgres'
  set extra_float_digits = 1
  set bytea_output = 'hex'
  set lc_monetary = 'C'
  set search_path = ''
as $$
begin
  return to_jsonb(r);
end $$;

create or replace function agent_log_row() returns trigger language plpgsql as $$
begin
  insert into agent_log (action) values (jsonb_build_object(
    'table', tg_table_name, 'op', lower(tg_op),
    'row', case when tg_op = 'DELETE' then agent_log_json(old) else agent_log_json(new) end));
  return null;
end $$;

-- 1. your table. Nobody else can write to it until this is committed, so no row is missed.
lock table payouts in share row exclusive mode;
create trigger agent_log_row after insert or update or delete on payouts
  for each row execute function agent_log_row();

-- The rows that are there already, in the order of their key. Their receipt is for today:
-- nothing vouches for what was done to them before.
insert into agent_log (action)
  select jsonb_build_object('table', 'payouts', 'op', 'existing', 'row', agent_log_json(p)) from payouts p order by p.id;

-- 2. your table and its key. Empty while the table says what agent_log says. A row that was
-- changed with the trigger switched off is listed here with both versions.
create view agent_log_differs as
  with now as materialized (select agent_log_json(p) as row from payouts p)
  select coalesce(p.row->>'id', l.id) as id, l.row as in_log, p.row as in_table
  from now p
  full join (
    select distinct on (action->'row'->>'id') action->'row'->>'id' as id,
      case when action->>'op' <> 'delete' then action->'row' end as row
    from agent_log where action->>'table' = 'payouts'
    order by action->'row'->>'id', seq desc
  ) l on l.id = p.row->>'id'
  where l.row is distinct from p.row;
