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
//   node scripts/key-history-keys.mjs check-key (--key-dir <dir> | --key-file <private-key.pem>)
//        (--pledged-kid <kid> | --dir <history-dir>)
//     Checks, offline and without writing anything, that a kept private key
//     (the offline copy or a copy restored from a password manager) still
//     yields the pledged kid: the RFC 7638 thumbprint of its public key, and
//     with --key-dir the kid in that dir's identity.json, must both equal the
//     kid the current key last pledged to (read from <history-dir>'s
//     records.jsonl, or given as --pledged-kid). Prints only kids, never the
//     key. Exit 0 when they match, 1 when they do not, 2 on a usage error.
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

import { existsSync, readFileSync } from "node:fs";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const LIB = join(ROOT, "dist", "issuer-records", "key-history.js");
const usage = (why) => {
  process.stderr.write(`key-history-keys: ${why}\n`);
  process.exit(2);
};
if (!existsSync(LIB)) usage("run `npm run build` first");
// A file URL, not a path: import() takes no plain C:\ path on Windows.
const { generateObserverKey, observerKidOf, openKeyHistory, takeOverKeyHistory } = await import(pathToFileURL(LIB).href);
const { rfc7638Thumbprint } = await import(pathToFileURL(join(ROOT, "dist", "vendor", "recorder", "index.js")).href);

const cmd = process.argv[2];
// A kid is a base64url RFC 7638 thumbprint, so about one in 64 begins with
// "-". parseArgs (strict) refuses "--pledged-kid -abc..." as ambiguous, which
// made check-key exit 2 for such a key, and made its test flaky. The value of
// a kid option is always the next argument: join the two as --name=value.
const KID_OPTIONS = new Set(["--pledged-kid", "--next-kid", "--following-kid"]);
const argv = [];
for (let i = 3; i < process.argv.length; i++) {
  const x = process.argv[i];
  if (KID_OPTIONS.has(x) && i + 1 < process.argv.length) argv.push(`${x}=${process.argv[++i]}`);
  else argv.push(x);
}
let a;
try {
  a = parseArgs({
    args: argv,
    options: {
      out: { type: "string" },
      dir: { type: "string" },
      "next-kid": { type: "string" },
      "next-identity": { type: "string" },
      "next-dir": { type: "string" },
      "key-dir": { type: "string" },
      "key-file": { type: "string" },
      "pledged-kid": { type: "string" },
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
if (cmd === "check-key") {
  if ((a["key-dir"] === undefined) === (a["key-file"] === undefined)) usage("check-key needs one of --key-dir, --key-file");
  if ((a["pledged-kid"] === undefined) === (a.dir === undefined)) usage("check-key needs one of --pledged-kid, --dir");
  const keyFile = a["key-file"] !== undefined ? resolve(a["key-file"]) : join(resolve(a["key-dir"]), "private-key.pem");
  let keyKid;
  try {
    keyKid = rfc7638Thumbprint(createPublicKey(createPrivateKey(readFileSync(keyFile))));
  } catch (e) {
    usage(`cannot read a private key from ${keyFile}: ${e.code ?? e.message}`);
  }
  const problems = [];
  let identityKid = null;
  if (a["key-dir"] !== undefined) {
    const idPath = join(resolve(a["key-dir"]), "identity.json");
    if (!existsSync(idPath)) problems.push(`${idPath} does not exist`);
    else {
      identityKid = observerKidOf(idPath);
      if (identityKid !== keyKid) problems.push(`identity.json names ${identityKid}, but the private key yields ${keyKid}`);
    }
  }
  let pledged = a["pledged-kid"];
  if (pledged === undefined) {
    // The kid the current key last pledged to: the newest record that names
    // one (a key-commitment, a key-handover, or a link that restates it).
    const recPath = join(resolve(a.dir), "records.jsonl");
    if (!existsSync(recPath)) usage(`${recPath} does not exist`);
    for (const line of readFileSync(recPath, "utf8").split("\n")) {
      if (line.trim() === "") continue;
      let r;
      try {
        r = JSON.parse(line).record;
      } catch {
        usage(`${recPath} has a line that is not JSON`);
      }
      if (r && typeof r.next_kid === "string" && ["key-commitment", "key-handover", "link"].includes(r.type)) pledged = r.next_kid;
    }
    if (pledged === undefined) usage(`${recPath} holds no pledge to a next key`);
  }
  if (keyKid !== pledged) problems.push(`the private key yields ${keyKid}, but the pledge names ${pledged}`);
  out({ ok: problems.length === 0, key_kid: keyKid, identity_kid: identityKid, pledged_kid: pledged, problems });
  process.exit(problems.length === 0 ? 0 : 1);
}
if (!["commit", "handover", "takeover"].includes(cmd)) usage("the command is new-key, check-key, commit, handover or takeover");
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
