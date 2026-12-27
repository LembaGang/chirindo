#!/usr/bin/env node
// Makes the key that Headless Oracle's witness will sign with after the one in use, and
// prints only its SHA-256, the pledge for src/witness-log/pins.ts
// (docs/spec/witness-log-1.md section 6).
//
//   node scripts/witness-next-key.mjs --out <folder on one USB stick> --out <folder on another>
//
// The files it writes are the only copies of the private key: two sticks, kept in two places
// that aren't online, and none on the computer. Without the key a lost or stolen witness key
// needs a new release, and with it anybody can take over as the witness. The service wants
// the file's private_key_hex on the day the key is needed (OPERATOR_RUNBOOK.md, section 12).

import { createHash, generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const FILE = "witness-next-key.private.json";

function stop(why) {
  console.error(why);
  process.exit(2);
}

const args = process.argv.slice(2);
const given = args.filter((_, i) => i % 2 === 1);
if (args.length === 0 || args.length > 4 || args.length % 2 === 1 || args.some((a, i) => (i % 2 === 0 ? a !== "--out" : a === "" || a.startsWith("--")))) {
  stop("Usage: node scripts/witness-next-key.mjs --out <folder outside git> [--out <second folder>]");
}

const outs = given.map((g) => resolve(g));
const places = new Set();
for (const out of outs) {
  // The folder may not exist yet: what counts is where it would be, links followed.
  let there = out;
  while (!existsSync(there)) {
    if (there === dirname(there)) stop(`${out} can't be reached: is the stick in, and is that its letter? Nothing was made.`);
    there = dirname(there);
  }
  for (let at = realpathSync(there); ; at = dirname(at)) {
    if (existsSync(join(at, ".git"))) stop(`${out} is inside a git repository (${at}). Choose a folder that no repository holds: this key must never be committed.`);
    if (at === dirname(at)) break;
  }
  places.add(join(realpathSync(there), out.slice(there.length)));
  if (existsSync(join(out, FILE))) stop(`${join(out, FILE)} is already there. It may be the key that a release has pledged, so nothing was changed.`);
}
if (places.size < outs.length) stop("Both folders are the same one. Nothing was made.");

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const raw = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url");
const jwk = privateKey.export({ format: "jwk" });
const doc = {
  note: "The witness's next signing key. Private: keep it offline, in two places.",
  public_key: raw.toString("hex"),
  private_key_hex: Buffer.from(jwk.d, "base64url").toString("hex"),
  jwk,
};
const text = JSON.stringify(doc, null, 2) + "\n";
for (const [i, out] of outs.entries()) {
  try {
    mkdirSync(out, { recursive: true, mode: 0o700 });
    writeFileSync(join(out, FILE), text, { flag: "wx", mode: 0o600, flush: true });
    if (readFileSync(join(out, FILE), "utf8") !== text) throw new Error("it doesn't read back as it was written");
  } catch (e) {
    stop(`The key could not be written to ${out}: ${e.message}.${i > 0 ? ` Delete ${join(outs[0], FILE)} and begin again: it has no second copy.` : ""}`);
  }
}
console.log(`sha256:${createHash("sha256").update(raw).digest("hex")}`);
