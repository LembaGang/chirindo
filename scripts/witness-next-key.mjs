#!/usr/bin/env node
// Makes the key that Headless Oracle's witness will sign with after the one in use, and
// prints only its SHA-256, the pledge for src/witness-log/pins.ts
// (docs/spec/witness-log-1.md section 6).
//
//   node scripts/witness-next-key.mjs --out <folder outside git>
//
// The file it writes is the only copy of the private key. Keep two, in two places that
// aren't online. Without it a lost or stolen witness key needs a new release, and with it
// anybody can take over as the witness.

import { createHash, generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const FILE = "witness-next-key.private.json";

function stop(why) {
  console.error(why);
  process.exit(2);
}

const [flag, given, ...more] = process.argv.slice(2);
if (flag !== "--out" || !given || more.length > 0) stop("Usage: node scripts/witness-next-key.mjs --out <folder outside git>");

// The folder may not exist yet: what counts is where it would be, links followed.
const out = resolve(given);
let there = out;
while (!existsSync(there)) there = dirname(there);
for (let at = realpathSync(there); ; at = dirname(at)) {
  if (existsSync(join(at, ".git"))) stop(`${out} is inside a git repository (${at}). Choose a folder that no repository holds: this key must never be committed.`);
  if (at === dirname(at)) break;
}

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const raw = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url");
const doc = { note: "The witness's next signing key. Private: keep it offline, in two places.", public_key: raw.toString("hex"), jwk: privateKey.export({ format: "jwk" }) };
try {
  mkdirSync(out, { recursive: true, mode: 0o700 });
  writeFileSync(join(out, FILE), JSON.stringify(doc, null, 2) + "\n", { flag: "wx", mode: 0o600 });
} catch (e) {
  stop(e.code === "EEXIST" ? `${join(out, FILE)} is already there. It may be the key that a release has pledged, so nothing was changed.` : `The key could not be written: ${e.message}`);
}
console.log(`sha256:${createHash("sha256").update(raw).digest("hex")}`);
