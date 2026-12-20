#!/usr/bin/env node
// One run of a scheduled key-set history job (src/issuer-records/key-history-job.ts).
// Run from a checkout of this repository after `npm run build`.
//
// A scheduled job that keeps its history in a git repository runs two phases,
// with a commit and push of the history directory after each:
//
//   node scripts/key-history-job.mjs --phase observe --dir <history-dir>
//        --url <jwks-url> [--url ...] [--grant-issuers <file>]
//        --witness-key <hex|jwk-file>
//        [--witness <base-url>] [--witness-name <name>] [--observer <iss>]
//   (commit and push <history-dir>; stop the job if the push fails)
//   node scripts/key-history-job.mjs --phase witness --dir <history-dir>
//        --witness-key <hex|jwk-file> --account-key-file <file>
//        [--witness <base-url>] [--witness-name <name>] [--observer <iss>]
//        [--no-git-check]
//   (commit and push <history-dir> again)
//
// --grant-issuers (L-18) records the registered JWK Set of each Workload
// Identity Provider in a grant issuers file (a JSON list of { iss, jwks }, the
// file the purchase check's grant option and issuer-pack --grant-issuers
// read), each under urn:chirindo:registered-jwks:<iss>. A platform that
// publishes its keys at a URL is recorded with --url instead, with that URL
// exactly as its entry's jwks_url gives it (L-18b: issuer-pack carries, and
// issuer-pack-check ties to the issuer, only a history of that exact string);
// an entry's jwks_url that is not a JWKS URL is a usage error. Either or both;
// at least one --url or --grant-issuers for observe.
//
// observe sends no checkpoint and takes no account key. witness observes
// nothing (no --url) and first checks that <history-dir> is committed and its
// commit pushed (git status is clean for it, and a remote-tracking branch
// contains HEAD); --no-git-check skips that, for a history kept outside git.
// Why the push comes between: see the header of key-history-job.ts.
//
// Without --phase the run observes and checkpoints in one process, as before.
// Do not use that form on a schedule that pushes its history.
//
// <history-dir> must already hold the observer identity (identity.json); a run
// never makes a new key. Prints one JSON object. Exit 0 when the phase did all
// it should (observe: every URL observed; witness: every head witnessed; no
// --phase: both), 1 otherwise (what was observed is kept either way), 2 on a
// usage or setup error, including a store the run refuses to touch and, for
// witness, a history that is not committed and pushed. Nothing is sent on 2.

import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const JOB = join(ROOT, "dist", "issuer-records", "key-history-job.js");
const usage = (why) => {
  process.stderr.write(`key-history-job: ${why}\n`);
  process.exit(2);
};
if (!existsSync(JOB)) usage("run `npm run build` first");
// A file URL, not a path: import() takes no plain C:\ path on Windows.
const { runKeyHistoryJob, checkHistoryPushed } = await import(pathToFileURL(JOB).href);

let a;
try {
  a = parseArgs({
    options: {
      phase: { type: "string" },
      dir: { type: "string" },
      url: { type: "string", multiple: true },
      "grant-issuers": { type: "string" },
      "witness-key": { type: "string" },
      "account-key-file": { type: "string" },
      witness: { type: "string", default: "https://api.headlessoracle.com" },
      "witness-name": { type: "string", default: "headlessoracle.com" },
      observer: { type: "string" },
      "no-git-check": { type: "boolean", default: false },
    },
    strict: true,
  }).values;
} catch (e) {
  usage(e.message);
}
const phase = a.phase ?? "both";
if (!["observe", "witness", "both"].includes(phase)) usage("--phase must be observe or witness");
if (!a.dir || !a["witness-key"]) usage("--dir and --witness-key are required");
if (phase === "witness" && (a.url?.length || a["grant-issuers"])) usage("--phase witness observes nothing: give no --url and no --grant-issuers");
if (phase !== "witness" && !a.url?.length && !a["grant-issuers"]) usage("--url or --grant-issuers is required");
let registered = [];
if (a["grant-issuers"]) {
  const { readIssuers } = await import(pathToFileURL(join(ROOT, "dist", "wag", "verify.js")).href);
  const { grantIssuerJwksUrls } = await import(pathToFileURL(join(ROOT, "dist", "issuer-records", "key-history.js")).href);
  try {
    registered = JSON.parse(readFileSync(a["grant-issuers"], "utf8"));
    readIssuers(registered);
    // L-18b: an entry's optional jwks_url must be a JWKS URL (the file is the
    // one issuer-pack reads to tie a history of a URL to the issuer).
    grantIssuerJwksUrls(registered);
  } catch (e) {
    usage(`--grant-issuers ${a["grant-issuers"]}: ${e.message}`);
  }
  registered = registered.map((e) => ({ iss: e.iss, jwks: e.jwks }));
}
// observe never sends a checkpoint, so it never needs the account key.
if (phase === "observe" && a["account-key-file"]) usage("--phase observe sends nothing: give no --account-key-file");
if (phase !== "witness" && a["no-git-check"]) usage("--no-git-check applies to --phase witness only");

const dir = resolve(a.dir);
if (phase === "witness" && !a["no-git-check"]) {
  const problems = checkHistoryPushed(dir);
  if (problems.length > 0) usage(`not checkpointing ${dir}: ${problems.join("; ")}`);
}

let result;
try {
  result = await runKeyHistoryJob({
    dir,
    phase,
    urls: a.url ?? [],
    registered,
    observer: a.observer,
    witnesses: [
      {
        baseUrl: a.witness,
        name: a["witness-name"],
        pinnedKey: a["witness-key"],
        ...(a["account-key-file"] ? { accountKeyFile: a["account-key-file"] } : {}),
      },
    ],
  });
} catch (e) {
  // Setup errors (no identity, bad witness key, bad account key file, a store
  // the run refuses to touch). The message never carries the account key: the
  // adapter names only the file.
  usage(`${e.code ?? "error"}: ${e.message}`);
}
process.stdout.write(JSON.stringify(result, null, 2) + "\n");
process.exit(result.ok ? 0 : 1);
