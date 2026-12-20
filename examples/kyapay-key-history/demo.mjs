#!/usr/bin/env node
// The key-set history demo. Run from the repository root after
// `npm run build`:
//
//   node examples/kyapay-key-history/demo.mjs
//
// It plays an observer of a MADE-UP issuer whose key set is served from a
// local JWKS server on 127.0.0.1. The issuer starts with keys A and B, then
// rotates A out and C in. The observer snapshots the set before and after the
// rotation, sends ONE checkpoint to the LIVE Headless Oracle witness
// (https://api.headlessoracle.com), and writes two proofs: key A in the set
// before the rotation, and absent after it. Every output file in this folder
// is written by this script; nothing is edited by hand. The observer's store
// (records, salts, signing key) lives in a temporary folder outside the
// repository and is deleted at the end.
//
// It stops (exit 1, outputs not written) if the witness key cannot be pinned
// from both hosts, if the witness is unreachable or refuses the checkpoint, or
// if any check does not come out as the README says.

import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..", "..");
const DIST = join(ROOT, "dist");
if (!existsSync(join(DIST, "issuer-records", "index.js"))) {
  console.error("demo: run `npm run build` first");
  process.exit(1);
}
const { openKeyHistory, snapshotKeySet, jwkThumbprint } = await import("../../dist/issuer-records/index.js");
const rec = await import("../../dist/vendor/recorder/index.js");

const WITNESS = "https://api.headlessoracle.com";
const WITNESS_ALT = "https://headlessoracle.com";
const WITNESS_NAME = "headlessoracle.com";
const KEY_ID = "key_2026_v1";
const OUT = (f) => join(HERE, f);
const stop = (why) => {
  console.error(`demo stopped: ${why}`);
  process.exit(1);
};

// Pin the witness key: GET /v5/keys on both hosts must agree.
const keyFrom = async (host) => {
  const r = await fetch(`${host}/v5/keys`).catch((e) => stop(`the witness is unreachable: GET ${host}/v5/keys failed (${e.cause?.code ?? e.message})`));
  if (r.status !== 200) stop(`GET ${host}/v5/keys returned ${r.status}`);
  const k = (await r.json()).keys?.find((x) => x.key_id === KEY_ID);
  if (!k || !/^[0-9a-f]{64}$/.test(k.public_key)) stop(`${host}/v5/keys has no ${KEY_ID}`);
  return k.public_key;
};
const pinA = await keyFrom(WITNESS);
const pinB = await keyFrom(WITNESS_ALT);
if (pinA !== pinB) stop(`the two hosts disagree on ${KEY_ID}: ${pinA} vs ${pinB}`);
const PIN = pinA;

// The made-up issuer's keys: EC P-256, as many payment-token issuers use.
// Only the public halves ever leave this function.
const issuerKey = (kid) => {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return { ...publicKey.export({ format: "jwk" }), kid, alg: "ES256", use: "sig" };
};
const A = issuerKey("made-up-issuer-2026-a");
const B = issuerKey("made-up-issuer-2026-b");
const C = issuerKey("made-up-issuer-2027-c");
const tpA = jwkThumbprint(A);

let served = [A, B];
const srv = createServer((_req, res) => {
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ keys: served }));
});
await new Promise((r) => srv.listen(0, "127.0.0.1", r));
const JWKS_URL = `http://127.0.0.1:${srv.address().port}/.well-known/jwks.json`;

const tmp = mkdtempSync(join(tmpdir(), "key-history-demo-"));
process.on("exit", () => rmSync(tmp, { recursive: true, force: true }));
rec.runInit({ dir: tmp });

// One live witness row: the budget stops a second checkpoint being sent.
const h = openKeyHistory({
  dir: tmp,
  observer: "urn:example:made-up-observer",
  witnesses: [{ baseUrl: WITNESS, name: WITNESS_NAME, pinnedKey: PIN }],
  checkpointEvery: { records: 1_000_000, seconds: 3600 },
  checkpointBudget: 1,
  requireIdentity: true,
});
const observerTp = rec.rfc7638Thumbprint(h.publicKey);

const s1 = await snapshotKeySet({ jwksUrl: JWKS_URL });
const o1 = h.observe(s1);
writeFileSync(OUT("jwks-before.json"), JSON.stringify({ keys: s1.keys }, null, 2) + "\n");
await new Promise((r) => setTimeout(r, 1500));
served = [B, C]; // the issuer rotates A out and C in
const s2 = await snapshotKeySet({ jwksUrl: JWKS_URL });
const o2 = h.observe(s2);
writeFileSync(OUT("jwks-after.json"), JSON.stringify({ keys: s2.keys }, null, 2) + "\n");
srv.close();
await h.close();
const ws = h.status().witnesses[0];
if (ws.failures_total > 0) stop(`the witness refused or could not be reached: ${ws.failures.map((f) => f.error).join(", ")}`);
if (ws.unwitnessed.length > 0) stop("observations left unwitnessed after close");
if (o1.written !== "keyset" || o2.written !== "keyset") stop("expected two keyset records");
if (!o2.removed.includes(tpA)) stop("the rotation did not record A as removed");

// Between the two observations, and after the second.
const mid = new Date((Date.parse(s1.fetchedAt) + Date.parse(s2.fetchedAt)) / 2).toISOString();
const later = new Date(Date.parse(s2.fetchedAt) + 1000).toISOString();
const proofBefore = h.proveKey({ url: JWKS_URL, thumbprint: tpA, at: mid });
const proofAfter = h.proveKey({ url: JWKS_URL, thumbprint: tpA, at: later });
writeFileSync(OUT("proof-before.json"), JSON.stringify(proofBefore, null, 2) + "\n");
writeFileSync(OUT("proof-after.json"), JSON.stringify(proofAfter, null, 2) + "\n");

// A tampered copy: the rotation record edited to say A was never removed.
const tampered = JSON.parse(JSON.stringify(proofBefore));
const t = tampered.segments.flatMap((s) => s.records).find((r) => r.count === tampered.after.count);
t.record.removed = [];
writeFileSync(join(tmp, "proof-tampered.json"), JSON.stringify(tampered, null, 2) + "\n");

const check = (file, extra = []) => {
  const r = spawnSync(
    process.execPath,
    [join(DIST, "cli.js"), "key-history-check", file, "--expect-thumbprint", observerTp, "--witness-key", PIN, ...extra],
    { cwd: ROOT, encoding: "utf8" },
  );
  return { status: r.status, out: r.stdout + r.stderr };
};
const rel = (f) => `examples/kyapay-key-history/${f}`;
const runs = [
  ["check-before.txt", rel("proof-before.json"), OUT("proof-before.json"), [], 0, /^BEFORE +\S+: key \S+ IN SET$/m],
  ["check-after.txt", rel("proof-after.json"), OUT("proof-after.json"), [], 0, /^BEFORE +\S+: key \S+ NOT IN SET$/m],
  ["check-offline.txt", rel("proof-before.json"), OUT("proof-before.json"), ["--offline"], 1, /VERDICT NOT-VERIFIED$/],
  ["check-tampered.txt", "proof-tampered.json (made by this script, not kept)", join(tmp, "proof-tampered.json"), [], 1, /VERDICT FAIL$/],
];
for (const [out, shown, file, extra, want, re] of runs) {
  const r = check(file, extra);
  if (r.status !== want || !re.test(r.out.trim())) stop(`${out}: exit ${r.status}, expected ${want}\n${r.out}`);
  const cmd = `$ chirindo key-history-check ${shown} --expect-thumbprint ${observerTp} --witness-key <key_2026_v1>${extra.length ? " " + extra.join(" ") : ""}`;
  writeFileSync(OUT(out), `${cmd}\n${r.out}exit ${r.status}\n`);
}

writeFileSync(
  OUT("setup-output.txt"),
  [
    `witness key ${KEY_ID} pinned from ${WITNESS} and ${WITNESS_ALT}: ${PIN}`,
    `made-up issuer JWKS: ${JWKS_URL} (local, gone when the demo ends)`,
    `observer key thumbprint: ${observerTp}`,
    `observation 1 at ${s1.fetchedAt}: keyset, set ${o1.setHash}, added ${o1.added.join(", ")}`,
    `observation 2 at ${s2.fetchedAt}: keyset, set ${o2.setHash}, added ${o2.added.join(", ")}, removed ${o2.removed.join(", ")}`,
    `key A thumbprint: ${tpA}`,
    `live witness checkpoints sent: 1 (checkpointBudget 1)`,
    `proof-before.json: at ${mid}`,
    `proof-after.json: at ${later}`,
    "",
  ].join("\n"),
);
console.log(`demo done: outputs written to ${rel("")}`);
