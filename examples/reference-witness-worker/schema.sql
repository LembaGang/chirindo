-- The reference witness's one table. A receipt's identity is
-- (kid, session_id, count, last_entry_hash); rows are never updated or
-- deleted. The primary key also serves the listing's ORDER BY.
CREATE TABLE IF NOT EXISTS receipts (
  kid TEXT NOT NULL,
  session_id TEXT NOT NULL,
  count INTEGER NOT NULL,
  last_entry_hash TEXT NOT NULL,
  receipt TEXT NOT NULL,
  PRIMARY KEY (kid, session_id, count, last_entry_hash)
);
