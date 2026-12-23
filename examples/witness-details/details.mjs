#!/usr/bin/env node
// Personal details beside a witnessed log and not in it. The log gets a hash of them together
// with a random value; both are kept in a side file. Taking a line out of the side file
// leaves the log as it is, and then nobody can tell what the hash was made from.
//
//   details.mjs add <side file> <entry as JSON> <details as JSON>   keeps the details, prints the entry for the log
//   details.mjs check <side file> <log>                             compares what is left of the side file with the log
//   details.mjs forget <side file> <id>                             takes these details out for good

import { createHash, randomBytes, randomUUID } from "node:crypto";
import { appendFileSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const read = (file) => readFileSync(file, "utf8").split("\n").filter((l) => l !== "").map((l) => JSON.parse(l));
// `details` is kept as the exact text that was hashed.
const hash = (salt, details) => "sha256:" + createHash("sha256").update(Buffer.from(salt, "hex")).update(details, "utf8").digest("hex");

export function add(side, entry, details) {
  const row = { id: randomUUID(), salt: randomBytes(32).toString("hex"), details: JSON.stringify(details) };
  appendFileSync(side, JSON.stringify(row) + "\n", { mode: 0o600, flush: true }); // first: the log must not name details that were lost
  return { ...entry, details: row.id, details_sha256: hash(row.salt, row.details) };
}

// Each entry of the log that has details, and whether they are still there and are the right ones.
export function check(side, log) {
  const kept = new Map(read(side).map((r) => [r.id, r]));
  const entries = read(log).map((e) => e.action ?? e); // `chirindo witness record` puts the entry into `action`
  return entries.filter((e) => typeof e.details_sha256 === "string").map((e) => {
    const row = kept.get(e.details);
    return { id: e.details, state: row === undefined ? "FORGOTTEN" : hash(row.salt, row.details) === e.details_sha256 ? "RIGHT" : "WRONG" };
  });
}

export function forget(side, id) {
  const rows = read(side);
  if (!rows.some((r) => r.id === id)) return false;
  writeFileSync(`${side}.new`, rows.filter((r) => r.id !== id).map((r) => JSON.stringify(r) + "\n").join(""), { mode: 0o600, flush: true });
  renameSync(`${side}.new`, side);
  return true;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [what, side, a, b] = process.argv.slice(2);
  if (what === "add" && b !== undefined) console.log(JSON.stringify(add(side, JSON.parse(a), JSON.parse(b))));
  else if (what === "check" && a !== undefined) {
    const all = check(side, a);
    for (const r of all) console.log(`${r.state} ${r.id}`);
    process.exitCode = all.some((r) => r.state === "WRONG") ? 1 : 0;
  } else if (what === "forget" && a !== undefined) {
    console.log(forget(side, a) ? `FORGOTTEN ${a}` : `not there: ${a}`);
  } else {
    console.error("details.mjs add <side file> <entry> <details> | check <side file> <log> | forget <side file> <id>");
    process.exitCode = 2;
  }
}
