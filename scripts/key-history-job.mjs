#!/usr/bin/env node
// One run of a scheduled key-set history job (src/issuer-records/key-history-job.ts).
// Run from a checkout of this repository after `npm run build`:
//
//   node scripts/key-history-job.mjs --dir <history-dir> --url <jwks-url> [--url ...]
//        --witness-key <hex|jwk-file> --account-key-file <file>
//        [--witness <base-url>] [--witness-name <name>] [--observer <iss>]
//
// <history-dir> must already hold the observer identity (identity.json); a run
// never makes a new key. Prints one JSON object. Exit 0 when every URL was
// observed and every head is witnessed, 1 otherwise (what was observed is kept
// either way), 2 on a usage or setup error.

import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const JOB = join(ROOT, "dist", "issuer-records", "key-history-job.js");
const usage = (why) => {
  process.stderr.write(`key-history-job: ${why}\n`);
  process.exit(2);
};
if (!existsSync(JOB)) usage("run `npm run build` first");
const { runKeyHistoryJob } = await import(JOB);

let a;
try {
  a = parseArgs({
    options: {
      dir: { type: "string" },
      url: { type: "string", multiple: true },
      "witness-key": { type: "string" },
      "account-key-file": { type: "string" },
      witness: { type: "string", default: "https://api.headlessoracle.com" },
      "witness-name": { type: "string", default: "headlessoracle.com" },
      observer: { type: "string" },
    },
    strict: true,
  }).values;
} catch (e) {
  usage(e.message);
}
if (!a.dir || !a.url?.length || !a["witness-key"]) usage("--dir, --url and --witness-key are required");

let result;
try {
  result = await runKeyHistoryJob({
    dir: resolve(a.dir),
    urls: a.url,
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
  // Setup errors (no identity, bad witness key, bad account key file). The
  // message never carries the account key: the adapter names only the file.
  usage(`${e.code ?? "error"}: ${e.message}`);
}
process.stdout.write(JSON.stringify(result, null, 2) + "\n");
process.exit(result.ok ? 0 : 1);
