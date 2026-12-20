#!/usr/bin/env node
// Changing the observer key of a key-set history (src/issuer-records/
// key-history.ts, "Changing the observer key"). Run from a checkout of this
// repository after `npm run build`. The operator procedure is in
// examples/kyapay-key-history/README.md, "Changing the observer key".
//
//   node scripts/key-history-keys.mjs new-key --out <dir>
//     Makes a new observer key pair in <dir> (which must hold no identity).
//     Run it on the machine that keeps the key offline. Prints its kid.
//
//   node scripts/key-history-keys.mjs commit --dir <history-dir>
//        (--next-kid <kid> | --next-identity <identity.json> | --next-dir <dir>)
//        --witness-key <hex|jwk-file> [--witness <base-url>] [--witness-name <name>] [--observer <iss>]
//     The current key commits to the next key. --next-dir makes the key pair
//     there first when <dir> holds none (only where the current key and the
//     offline key may meet); --next-kid and --next-identity take a key made
//     elsewhere, so its private key never comes near the scheduled job.
//
//   node scripts/key-history-keys.mjs handover --dir <history-dir> --next-kid <kid>
//        --witness-key <hex|jwk-file> [...]
//     A planned hand-over: the current key's last record names the next key.
//
//   node scripts/key-history-keys.mjs takeover --dir <history-dir> --key-dir <next-key-dir>
//        --following-kid <kid> [--recovery] --witness-key <hex|jwk-file> [...]
//     The next key takes over: its first session links to the old key's last
//     head and commits to the following key. --recovery only when the old
//     key's private key is lost and it wrote no hand-over.
//
// commit, handover and takeover write records and send nothing to the
// witness: commit and push the history, then run the job's witness phase
// (scripts/key-history-job.mjs --phase witness), as after an observation. The
// witness key is needed only to open the history. Prints one JSON object.
// Exit 0 on success, 2 on a usage error or a refusal (nothing is written then).

import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const LIB = join(ROOT, "dist", "issuer-records", "key-history.js");
const usage = (why) => {
  process.stderr.write(`key-history-keys: ${why}\n`);
  process.exit(2);
};
if (!existsSync(LIB)) usage("run `npm run build` first");
const { generateObserverKey, observerKidOf, openKeyHistory, takeOverKeyHistory } = await import(LIB);

const cmd = process.argv[2];
let a;
try {
  a = parseArgs({
    args: process.argv.slice(3),
    options: {
      out: { type: "string" },
      dir: { type: "string" },
      "next-kid": { type: "string" },
      "next-identity": { type: "string" },
      "next-dir": { type: "string" },
      "key-dir": { type: "string" },
      "following-kid": { type: "string" },
      recovery: { type: "boolean", default: false },
      "witness-key": { type: "string" },
      witness: { type: "string", default: "https://api.headlessoracle.com" },
      "witness-name": { type: "string", default: "headlessoracle.com" },
      observer: { type: "string" },
    },
    strict: true,
  }).values;
} catch (e) {
  usage(e.message);
}
const out = (o) => process.stdout.write(JSON.stringify(o, null, 2) + "\n");
const fail = (e) => usage(`${e.code ?? "error"}: ${e.message}`);

if (cmd === "new-key") {
  if (!a.out) usage("new-key needs --out <dir>");
  try {
    out({ kid: generateObserverKey(resolve(a.out)), dir: resolve(a.out) });
  } catch (e) {
    fail(e);
  }
  process.exit(0);
}
if (!["commit", "handover", "takeover"].includes(cmd)) usage("the command is new-key, commit, handover or takeover");
if (!a.dir || !a["witness-key"]) usage("--dir and --witness-key are required");
const dir = resolve(a.dir);
const opts = {
  dir,
  witnesses: [{ baseUrl: a.witness, name: a["witness-name"], pinnedKey: a["witness-key"] }],
  // Sends nothing: the job's witness phase does, once the history is pushed.
  checkpointBudget: 0,
  ...(a.observer ? { observer: a.observer } : {}),
};

try {
  if (cmd === "takeover") {
    if (!a["key-dir"] || !a["following-kid"]) usage("takeover needs --key-dir and --following-kid");
    const r = await takeOverKeyHistory({ ...opts, keyDir: resolve(a["key-dir"]), followingKid: a["following-kid"], recovery: a.recovery });
    out({ kind: r.kind, from_kid: r.from_kid, kid: r.kid, from_session_id: r.from_session_id, following_kid: a["following-kid"], commitment: r.commitment });
    process.exit(0);
  }
  if (a.recovery || a["key-dir"] || a["following-kid"]) usage("--recovery, --key-dir and --following-kid go with takeover only");
  let next = a["next-kid"];
  const given = [a["next-kid"], a["next-identity"], a["next-dir"]].filter((x) => x !== undefined);
  if (cmd === "handover" && (a["next-identity"] || a["next-dir"])) usage("handover takes --next-kid");
  if (given.length !== 1) usage(cmd === "handover" ? "handover needs --next-kid" : "give one of --next-kid, --next-identity, --next-dir");
  if (a["next-identity"]) next = observerKidOf(resolve(a["next-identity"]));
  if (a["next-dir"]) {
    const nd = resolve(a["next-dir"]);
    if (nd === dir) usage("--next-dir must be another directory than --dir");
    next = existsSync(join(nd, "identity.json")) ? observerKidOf(join(nd, "identity.json")) : generateObserverKey(nd);
  }
  const h = openKeyHistory({ ...opts, requireIdentity: true });
  let r;
  try {
    const store = h.checkStore();
    if (!store.ok) usage(`refusing to write to ${dir}: ${store.problems.slice(0, 5).join("; ")}`);
    r = cmd === "commit" ? h.commitNextKey(next) : h.handOver(next);
  } finally {
    await h.close({ checkpoint: false });
  }
  out({ [cmd === "commit" ? "committed" : "handed_over_to"]: next, kid: h.kid, append: r });
} catch (e) {
  fail(e);
}
