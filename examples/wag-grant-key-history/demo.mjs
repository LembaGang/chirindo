#!/usr/bin/env node
// The grant issuer key history demo (L-18). Run from the repository root
// after `npm run build`:
//
//   node examples/wag-grant-key-history/demo.mjs [--out <dir>]
//
// Everything is made up and made on this run: a Workload Identity Provider
// (the agent's platform) with an EC P-256 key set served on 127.0.0.1, an
// observer that records that set twice and sends each head to a reference
// witness running in this process, and a provider whose purchase check
// decides three purchases on a grant the platform signed. Its grant issuers
// file gives the platform's jwks_url, the local URL the observer records,
// which ties that history to the platform (L-18b). The provider then builds
// four issuer packs and the script checks each:
//
//   before   no key history carried: issuer-pack/2, VERDICT OK, NO HISTORY notes
//   after    the history carried: issuer-pack/3, VERDICT OK, IN HISTORY (PASS),
//            tied to the issuer by the provider's statement in grants/issuers.json
//   offline  the same pack, the witness not asked: VERDICT NOT-VERIFIED
//   tampered a history whose stored key set was edited: VERDICT FAIL
//
// No key, grant or proof is committed (CONTRIBUTING.md). The packs and the
// checker output go to --out (default: a new temporary folder, printed at the
// end); nothing is written in this repository. Exit 1 if any verdict is not
// the one above.

import { generateKeyPairSync, sign } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const DIST = join(ROOT, "dist");
if (!existsSync(join(DIST, "issuer", "pack.js"))) {
  console.error("demo: run `npm run build` first");
  process.exit(1);
}
const load = (p) => import(pathToFileURL(join(DIST, p)).href);
const { openKeyHistory, snapshotKeySet } = await load("issuer-records/index.js");
const { buildIssuerPack, checkIssuerPack } = await load("issuer/pack.js");
const { createPurchaseCheck } = await load("purchase/check.js");
const { mapCrossmintOrderIntent } = await load("purchase/mappers.js");
const { jcsSha256, signInstruction } = await load("purchase/m6.js");
const { jwkThumbprint } = await load("wag/verify.js");
const { startReferenceWitness } = await load("reference-witness/node.js");
const rec = await load("vendor/recorder/index.js");

const { values: a } = parseArgs({ options: { out: { type: "string" } } });
const OUT = a.out !== undefined ? resolve(a.out) : mkdtempSync(join(tmpdir(), "chirindo-wag-key-history-"));
mkdirSync(OUT, { recursive: true });
const WORK = mkdtempSync(join(tmpdir(), "chirindo-wag-key-history-work-"));
const fail = (why) => {
  console.error(`demo stopped: ${why}`);
  process.exitCode = 1;
};

// ---- the platform ----------------------------------------------------------------
const ISS = "https://agents.platform.example";
const AS = "https://as.provider.example";
const ecKey = (kid) => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return { priv: privateKey, jwk: { ...publicKey.export({ format: "jwk" }), kid, use: "sig" } };
};
const A = ecKey("2026-11-a");
const B = ecKey("2026-11-b");
let served = [A.jwk, B.jwk];
const jwks = createServer((_q, res) => {
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ keys: served }));
});
await new Promise((r) => jwks.listen(0, "127.0.0.1", r));
const JWKS_URL = `http://127.0.0.1:${jwks.address().port}/.well-known/jwks.json`;

// ---- the witness and the observer --------------------------------------------------
const witness = await startReferenceWitness({ host: "127.0.0.1", port: 0 });
let t = Date.parse("2026-11-05T06:00:00.000Z");
const clock = () => new Date((t += 1000) - 1000);
const historyDir = join(WORK, "history");
const history = openKeyHistory({
  dir: historyDir,
  witnesses: [{ baseUrl: witness.url, name: witness.name, pinnedKey: witness.publicKeyHex }],
  checkpointEvery: { records: 1_000_000, seconds: 86_400 },
  now: clock,
});
history.observe(await snapshotKeySet({ jwksUrl: JWKS_URL, now: clock }));
await history.checkpointNow();
t = Date.parse("2026-11-06T06:00:00.000Z");
served = [B.jwk]; // the platform rotates key A out the next morning
history.observe(await snapshotKeySet({ jwksUrl: JWKS_URL, now: clock }));
await history.checkpointNow();
const observer = rec.rfc7638Thumbprint(history.publicKey);

// ---- the provider: three purchases on a grant signed by key A ----------------------
const b64 = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
const secs = (iso) => Math.floor(Date.parse(iso) / 1000);
const header = { typ: "oauth-wag+jwt", alg: "ES256", kid: A.jwk.kid };
const claims = { iss: ISS, sub: "agent/demo-1", aud: AS, iat: secs("2026-11-05T11:59:50Z"), exp: secs("2026-11-05T12:04:50Z"), jti: "jti-demo-1", scope: "purchase" };
const input = `${b64(header)}.${b64(claims)}`;
const grant = `${input}.${sign("sha256", Buffer.from(input), { key: A.priv, dsaEncoding: "ieee-p1363" }).toString("base64url")}`;
// jwks_url (L-18b): where the provider says the platform publishes its keys.
// It ties the history of JWKS_URL to ISS; a history of any other URL would
// not be carried. Here it is not the issuer's origin, so the tie is the
// provider's statement.
const issuers = [{ iss: ISS, jwks: { keys: [A.jwk, B.jwk] }, jwks_url: JWKS_URL }];

const dir = join(WORK, "provider");
const inputs = join(WORK, "inputs");
mkdirSync(join(inputs, "instructions"), { recursive: true });
const ed = () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return { priv: privateKey, pub: publicKey, tp: rec.rfc7638Thumbprint(publicKey) };
};
const provider = ed();
const gate = ed();
rec.writeIdentity(dir, gate.priv, gate.pub);
const body = mapCrossmintOrderIntent(
  { paymentMethodId: "pm_demo", amount: { value: "150.00", currency: "USD" }, merchant: { name: "Demo Store", url: "https://store.example.com", countryCode: "US" }, description: "Weekly groceries", expiresAt: "2026-11-12T00:00:00.000Z" },
  { principalKey: provider.priv, agentKids: [gate.tp], maxUses: 3, approvedAt: "2026-11-05T11:00:00.000Z" },
);
const text = JSON.stringify(signInstruction(body, provider.priv));
const times = ["2026-11-05T12:00:00.000Z", "2026-11-05T12:01:00.000Z", "2026-11-05T12:02:00.000Z"];
let n = 0;
const pc = createPurchaseCheck({ dir, now: () => times[n++], grant: { issuers, audiences: [AS], requiredScope: "purchase", mode: "require" } });
for (const id of ["D-1", "D-2", "D-3"]) {
  pc.check({ instruction: text, order: { merchant_id: "https://store.example.com", merchant_order_id: id, currency: "USD", total_minor: "1000", items: [{ sku: "GROCERIES", quantity: 1, unit_price_minor: "1000", name: "GROCERIES" }] }, grant });
}
await pc.close();
const digest = jcsSha256(JSON.parse(text));
writeFileSync(join(inputs, "instructions", "demo.json"), text);
writeFileSync(join(inputs, "request.json"), JSON.stringify({ requester: "Example Issuing Bank", reference: "RFI-DEMO-1", received: "2026-11-06" }));
writeFileSync(join(inputs, "consent.json"), JSON.stringify({ [digest]: { reference: "consent-demo-1" } }));
writeFileSync(join(inputs, "grant-issuers.json"), JSON.stringify(issuers));
writeFileSync(join(inputs, "provider.pem"), provider.priv.export({ format: "pem", type: "pkcs8" }));

// ---- the proofs: key A at each decision time ---------------------------------------
const keyA = jwkThumbprint(A.jwk);
const proofs = join(WORK, "proofs");
const forged = join(WORK, "proofs-tampered");
mkdirSync(proofs);
mkdirSync(forged);
for (const [i, at] of times.entries()) {
  const p = history.proveKey({ url: JWKS_URL, thumbprint: keyA, at });
  writeFileSync(join(proofs, `d${i + 1}.json`), JSON.stringify(p, null, 2));
  // Tampered: key B dropped from the stored set the 06:00 record names.
  for (const k of Object.keys(p.keysets)) p.keysets[k] = p.keysets[k].filter((j) => j.kid !== B.jwk.kid);
  writeFileSync(join(forged, `d${i + 1}.json`), JSON.stringify(p, null, 2));
}
await history.close({ checkpoint: false });

// ---- the packs, and their checks ----------------------------------------------------
const base = {
  dir,
  selection: { kind: "instruction", sha256: digest },
  instructionsDir: join(inputs, "instructions"),
  requestFile: join(inputs, "request.json"),
  consentFile: join(inputs, "consent.json"),
  providerKeyFile: join(inputs, "provider.pem"),
  now: "2026-11-06T09:00:00.000Z",
  grantIssuersFile: join(inputs, "grant-issuers.json"),
  grantRequiredScope: "purchase",
};
const pins = { keyHistoryWitnessKeys: [{ name: witness.name, publicKeyHex: witness.publicKeyHex, keyId: witness.keyId, baseUrl: witness.url }], expectKeyHistoryObserverThumbprints: [observer] };
const offlinePins = { keyHistoryWitnessKeys: [{ name: witness.name, publicKeyHex: witness.publicKeyHex, keyId: witness.keyId }], expectKeyHistoryObserverThumbprints: [observer] };
const runs = [
  ["before", {}, pins, "OK", "issuer-pack/2"],
  ["after", { grantKeyProofsDir: proofs }, pins, "OK", "issuer-pack/3"],
  ["offline", { grantKeyProofsDir: proofs }, offlinePins, "NOT-VERIFIED", "issuer-pack/3"],
  ["tampered", { grantKeyProofsDir: forged }, pins, "FAIL", "issuer-pack/3"],
];
const summary = [`observer key ${observer}`, `witness ${witness.name} key ${witness.publicKeyHex} at ${witness.url} (in this process)`, `platform ${ISS}, keys at ${JWKS_URL}; grant key ${keyA}`, ""];
for (const [name, extra, opts, want, version] of runs) {
  const r = await buildIssuerPack({ ...base, ...extra });
  if (!r.ok) {
    fail(`${name}: the pack was refused (${r.refusal}: ${r.message})`);
    continue;
  }
  writeFileSync(join(OUT, `pack-${name}.zip`), r.zip);
  const c = await checkIssuerPack(r.zip, opts);
  writeFileSync(join(OUT, `check-${name}.txt`), c.lines.join("\n") + "\n");
  const lines = c.lines.filter((l) => /HISTORY|PROOF FAILS|NOT CHECKED/.test(l));
  summary.push(`${name}: ${c.pack_version}, VERDICT ${c.verdict}`, ...lines.slice(0, 1).map((l) => `  ${l.length > 420 ? l.slice(0, 420) + "..." : l}`), `  (${lines.length} decision line(s); all in check-${name}.txt)`);
  if (c.verdict !== want || c.pack_version !== version) fail(`${name}: got ${c.pack_version} VERDICT ${c.verdict}, expected ${version} VERDICT ${want}`);
  // L-18b: each IN HISTORY names what ties JWKS_URL to the issuer, here the provider's statement.
  const inHistory = c.grant_key_history.filter((e) => e.history === "IN HISTORY");
  if (inHistory.some((e) => e.tie !== "provider-statement") || lines.some((l) => l.includes("IN HISTORY") && !l.includes("tied to the issuer by: the provider's statement in grants/issuers.json"))) {
    fail(`${name}: an IN HISTORY line does not name the provider's statement as the tie`);
  }
}
await witness.close();
await new Promise((r) => jwks.close(r));
writeFileSync(join(OUT, "summary.txt"), summary.join("\n") + "\n");
process.stdout.write(summary.join("\n") + `\n\nwritten to ${OUT}\n`);

