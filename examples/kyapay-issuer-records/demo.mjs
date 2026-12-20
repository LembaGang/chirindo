#!/usr/bin/env node
// The KYAPay issuer-records demo. Run from the repository root after
// `npm run build`:
//
//   node examples/kyapay-issuer-records/demo.mjs
//
// It plays a token issuer with made-up keys, writes the Section 5 records for
// Skyfire's documented Example PAY Token against the LIVE Headless Oracle
// witness (https://api.headlessoracle.com), and writes every output file in
// this folder. Nothing in the outputs is edited by hand. The issuer's own
// store (records, salts, private keys) lives in a temporary folder outside the
// repository and is deleted at the end: only the proofs and the outputs stay.
//
// The two made-up issuers' keys and token salts come from fixed public labels
// (DEMO_LABELS below, through the adapter's demo-only demoDeterministic
// option), so a rerun prints the same thumbprints and token salts and the
// .gitleaks.toml entries for them stay valid. Never use that option outside
// this demo: anyone who knows the label can recompute the key. Session ids,
// record salts and the third issuer's key (Demo 3) stay random on every run.
//
// It stops (exit 1, outputs not written) if the witness key cannot be pinned
// from both hosts, if the witness is unreachable, or if it refuses a
// checkpoint (for example the anonymous daily pool is full). It never falls
// back to anything.

import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..", "..");
const DIST = join(ROOT, "dist");
if (!existsSync(join(DIST, "issuer-records", "index.js"))) {
  console.error("demo: run `npm run build` first");
  process.exit(1);
}
const { openIssuerRecords, commitmentOf, AGENT, DEFAULT_CHECKPOINT_RECORDS, DEFAULT_CHECKPOINT_SECONDS } = await import(
  "../../dist/issuer-records/index.js"
);
const rec = await import("../../dist/vendor/recorder/index.js");

const WITNESS = "https://api.headlessoracle.com";
const WITNESS_ALT = "https://headlessoracle.com";
const WITNESS_NAME = "headlessoracle.com";
const KEY_ID = "key_2026_v1";
const UNROUTABLE = "https://10.255.255.1";
const OUT = (f) => join(HERE, f);
const rel = (p) => relative(ROOT, p).split("\\").join("/");
const stop = (why) => {
  console.error(`demo stopped: ${why}`);
  process.exit(1);
};

// ---------------------------------------------------------------------------
// Pin the witness key: GET /v5/keys on both hosts must agree (README, Witness).
// ---------------------------------------------------------------------------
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
const pinnedAt = new Date().toISOString();

// ---------------------------------------------------------------------------
// Capture every POST the adapter sends to a witness: the exact body, and the
// status of the reply (201 = a new witness row, 200 = already stored).
// ---------------------------------------------------------------------------
const wire = [];
const realFetch = globalThis.fetch;
globalThis.fetch = async (url, init) => {
  const u = String(url);
  const isPost = init?.method === "POST" && u.endsWith("/v1/witness/checkpoints");
  try {
    const res = await realFetch(url, init);
    if (isPost) wire.push({ url: u, body: init.body, status: res.status });
    return res;
  } catch (e) {
    if (isPost) wire.push({ url: u, body: init.body, status: "unreachable" });
    throw e;
  }
};
const liveRows = () => wire.filter((w) => w.url.startsWith(WITNESS) && w.status === 201).length;

const tmp = mkdtempSync(join(tmpdir(), "kyapay-issuer-demo-"));
process.on("exit", () => rmSync(tmp, { recursive: true, force: true }));

const ISS = "https://example.net/pay_token_issuer";
const witnesses = [{ baseUrl: WITNESS, name: WITNESS_NAME, pinnedKey: PIN }];
// DEMO ONLY: public labels the made-up issuers' keys and token salts derive from.
const DEMO_LABELS = {
  honest: "chirindo kyapay issuer-records demo: honest issuer",
  rewriter: "chirindo kyapay issuer-records demo: rewriting issuer",
};
const demoKeys = (label) => ({ demoDeterministic: true, demoLabel: label });

async function closeOrStop(h, label) {
  await h.close();
  const s = h.status().witnesses[0];
  if (s.failures_total > 0) stop(`${label}: the witness refused or could not be reached: ${s.failures.map((f) => f.error).join(", ")}`);
  if (s.unwitnessed.length > 0) stop(`${label}: records left unwitnessed after close`);
}

// ---------------------------------------------------------------------------
// The Example PAY Token, from https://docs.skyfire.xyz/docs/example-pay-token
// (page updatedAt 2026-10-08T15:37:23.000Z, read 2026-12-20T07:15:35Z). Only
// the fields a Section 5 record needs are copied here; the sti card values
// (payment token, expiry, security code) are not, and are written nowhere.
// The page's ssi (Seller Service ID) is the claim draft -04 names tsi.
// ---------------------------------------------------------------------------
const TOKEN = {
  iss: "https://example.net/pay_token_issuer",
  iat: 1742245254,
  exp: 1773867654,
  jti: "b9821893-7699-4d24-af06-803a6a16476b",
  sub: "8b810549-7443-494f-b4ad-5bc65871e32b",
  aud: "37888095-2721-48d9-a2df-bfe4075f223a",
  ssi: "274efc47-024e-466f-b278-152d2ee73955",
  sti_verifier: "https://verifier.example.info",
  sti_verified: true,
  sti_verification_id: "3a6e1b76-8f78-4c24-b1bd-dc78a8cc3711",
};

function writeExampleToken(h) {
  const v = h.append({
    type: "verification",
    verifier: TOKEN.sti_verifier,
    verification_id: TOKEN.sti_verification_id,
    subject: "payment_method",
    result: TOKEN.sti_verified ? "verified" : "not_verified",
    note: "made-up: a separate verifier performed it; it keeps the rest of the record (Section 5)",
  });
  const a = h.append({
    type: "authorization",
    sub_claims: ["sti.verification_id"],
    target: TOKEN.aud,
    authorized_by: "made-up principal reference p-0001",
    authorized_at: new Date().toISOString(),
    how: "made-up: in-app consent screen, version 3",
  });
  const i = h.append({
    type: "issuance",
    iss: TOKEN.iss,
    jti: TOKEN.jti,
    iat: TOKEN.iat,
    exp: TOKEN.exp,
    sub: TOKEN.sub,
    aud: TOKEN.aud,
    tsi: TOKEN.ssi,
    hid_id: null,
    apd_id: null,
    aid_id: null,
    relied_on: [v.commitment, a.commitment],
  });
  return { v, a, i };
}
const charge = (h, amount) =>
  h.append({ type: "charge", iss: TOKEN.iss, jti: TOKEN.jti, amount, currency: "USD", at: new Date().toISOString() });

const unrelated = [];
function writeUnrelated(h, n) {
  for (let k = 0; k < n; k++) {
    const r = {
      type: "issuance",
      iss: ISS,
      jti: randomUUID(),
      iat: 1766000000 + k,
      exp: 1766086400 + k,
      sub: randomUUID(),
      aud: randomUUID(),
      tsi: randomUUID(),
      hid_id: null,
      apd_id: null,
      aid_id: null,
      relied_on: [],
    };
    h.append(r);
    unrelated.push(r);
  }
}

// ---------------------------------------------------------------------------
// The honest issuer: the example token's records, two charges, 50 unrelated
// issuance records between them, then close (one checkpoint to the witness).
// ---------------------------------------------------------------------------
const dirA = join(tmp, "issuer-a");
const A = openIssuerRecords({ dir: dirA, issuer: ISS, witnesses, ...demoKeys(DEMO_LABELS.honest) });
const example = writeExampleToken(A);
writeUnrelated(A, 25);
const c10 = charge(A, "10.00");
writeUnrelated(A, 25);
const c5 = charge(A, "5.00");
await closeOrStop(A, "honest issuer");
const TP_A = rec.rfc7638Thumbprint(A.publicKey);
const proofA = A.prove({ iss: TOKEN.iss, jti: TOKEN.jti });
writeFileSync(OUT("proof-example.json"), JSON.stringify(proofA, null, 2) + "\n");

const cli = (args) => {
  const r = spawnSync(process.execPath, [join(DIST, "cli.js"), "issuer-proof-check", ...args], { cwd: ROOT, encoding: "utf8" });
  return { text: `$ chirindo issuer-proof-check ${args.join(" ")}\n${r.stdout}${r.stderr}(exit ${r.status})\n`, stdout: r.stdout, status: r.status };
};
const header = (title) => `${title}\n${"=".repeat(title.length)}\n`;

// Demo 1 ---------------------------------------------------------------------
const proofRel = rel(OUT("proof-example.json"));
const d1 = cli([proofRel, "--expect-thumbprint", TP_A, "--witness-key", PIN]);
if (d1.status !== 0) stop("Demo 1 did not read VERDICT OK:\n" + d1.text);
writeFileSync(
  OUT("check-output.txt"),
  header("Demo 1: the honest case") +
    `A dispute reviewer checks the proof for jti ${TOKEN.jti} against the live witness.\n` +
    `Issuer key thumbprint (made-up issuer): ${TP_A}\n` +
    `Witness key ${KEY_ID}, pinned from GET /v5/keys on ${WITNESS} and ${WITNESS_ALT} (identical) at ${pinnedAt}: ${PIN}\n\n` +
    d1.text,
);

// Demo 2 ---------------------------------------------------------------------
// A second made-up issuer key and session, so the honest chain above stays clean.
const dirB = join(tmp, "issuer-b");
const B = openIssuerRecords({ dir: dirB, issuer: ISS, witnesses, ...demoKeys(DEMO_LABELS.rewriter) });
writeExampleToken(B);
writeUnrelated(B, 3);
charge(B, "10.00");
writeUnrelated(B, 3);
charge(B, "5.00");
await closeOrStop(B, "Demo 2 honest run");
const TP_B = rec.rfc7638Thumbprint(B.publicKey);
const honestHead = B.status().count;
const sessionB = B.status().session_id;

// The rewrite, on a copy of the issuer's directory, with the issuer's own key.
const dirB2 = join(tmp, "issuer-b-rewritten");
cpSync(dirB, dirB2, { recursive: true });
const readLines = (p) => readFileSync(p, "utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l));
const lines = readLines(join(dirB2, "records.jsonl"));
const target = lines.find((l) => l.record.type === "charge" && l.record.amount === "10.00");
const k = target.count;
const chainPath = join(dirB2, "chains", `${target.session_id}.jsonl`);
const entries = rec.readChainFile(chainPath).records;
const id = rec.loadFullIdentity(join(dirB2, "identity.json"));
const newRecord = { ...target.record, amount: "1.00" };
const newCommitment = commitmentOf(target.salt, newRecord);
const rebuilt = rec.Chain.fromRecords(entries.slice(0, k - 1), {
  sessionId: target.session_id,
  agent: { ...AGENT },
  kid: id.kid,
  privateKey: id.privateKey,
  iss: ISS,
});
for (let n = k - 1; n < entries.length; n++) {
  const e = entries[n];
  rebuilt.append(n === k - 1 ? { ...e.event, args_hash: newCommitment } : e.event, e.ts);
}
writeFileSync(chainPath, rec.serializeChainJsonl({ records: [...rebuilt.all()], checkpoint: null }));
const hashes = rebuilt.all().map((r) => rec.entryHashOfCanonical(rec.jcsBytes(rec.contentOf(r))));
writeFileSync(
  join(dirB2, "records.jsonl"),
  lines
    .map((l) => {
      if (l.session_id !== target.session_id) return l;
      const m = { ...l, entry_hash: hashes[l.count - 1] };
      return l.count === k ? { ...m, record: newRecord, commitment: newCommitment } : m;
    })
    .map((l) => JSON.stringify(l))
    .join("\n") + "\n",
);
// The rewriter keeps no receipt that would contradict its new chain.
writeFileSync(join(dirB2, "receipts.jsonl"), "");
const B2 = openIssuerRecords({ dir: dirB2, issuer: ISS, witnesses, ...demoKeys(DEMO_LABELS.rewriter) });
// One more record, so the fresh checkpoint lands on a count the witness has
// not seen: a checkpoint at the old count would come back with the witness's
// fork flag set, which the offline check already reads as FAIL.
B2.append({ type: "issuance", iss: ISS, jti: randomUUID(), iat: 1766000000, exp: 1766086400, sub: "s", aud: "a", tsi: null, hid_id: null, apd_id: null, aid_id: null, relied_on: [] });
await closeOrStop(B2, "Demo 2 rewrite");
const proofB2 = B2.prove({ iss: TOKEN.iss, jti: TOKEN.jti });
writeFileSync(OUT("proof-rewrite.json"), JSON.stringify(proofB2, null, 2) + "\n");
const rwRel = rel(OUT("proof-rewrite.json"));
const r1 = cli([rwRel, "--expect-thumbprint", TP_B, "--offline"]);
const r2 = cli([rwRel, "--expect-thumbprint", TP_B, "--witness-key", PIN, "--offline"]);
const r3 = cli([rwRel, "--expect-thumbprint", TP_B, "--witness-key", PIN]);
const selfLines = r1.stdout.split("\n").filter((l) => /^(PASS|FAIL)\s+(records|chain|issuer-key):/.test(l));
if (selfLines.length !== 3 || !selfLines.every((l) => l.startsWith("PASS"))) stop("Demo 2 (i): the issuer-only checks did not pass:\n" + r1.text);
if (!/VERDICT NOT-VERIFIED\s*$/.test(r2.stdout)) stop("Demo 2 (ii) did not read NOT-VERIFIED:\n" + r2.text);
if (!/VERDICT FAIL\s*$/.test(r3.stdout) || !/fork at count/.test(r3.stdout)) stop("Demo 2 (iii) did not read FAIL with a fork:\n" + r3.text);
writeFileSync(
  OUT("rewrite-output.txt"),
  header('Demo 2: "why not sign and chain it ourselves?"') +
    `A second made-up issuer (key ${TP_B}, session ${sessionB}) writes the same token's records\n` +
    `and checkpoints its head (count ${honestHead}) to the live witness. Then, on a copy of its own\n` +
    `directory, it changes the 10.00 USD charge (count ${k}) to 1.00 USD, recomputes that record's\n` +
    `commitment, re-signs every chain entry from count ${k} on with its own key, deletes the stored\n` +
    `receipts that would contradict the new chain, appends one more record and takes a fresh\n` +
    `checkpoint to the live witness (count ${honestHead + 1}). It then makes a new proof (proof-rewrite.json).\n\n` +
    `(i) The issuer-only check: records and chain under the issuer key, no witness.\n` +
    `    This is all a log the issuer signs and chains itself can prove.\n\n` +
    selfLines.join("\n") +
    "\n\n  (full output)\n" +
    r1.text +
    `\n(ii) Offline, with only the fresh receipt the rewriter kept:\n\n` +
    r2.text +
    `\n(iii) Online: the witness is asked for every receipt it holds for this key and session.\n\n` +
    r3.text,
);

// Demo 3 ---------------------------------------------------------------------
// Append latency at the default checkpoint settings, with the witness at an
// unroutable address, so the checkpoint the 1,000th record starts fails in the
// background (no live witness row) and append is shown not to wait for it.
const dirC = join(tmp, "issuer-c");
const C = openIssuerRecords({ dir: dirC, issuer: ISS, witnesses: [{ baseUrl: UNROUTABLE, name: WITNESS_NAME, pinnedKey: PIN }] });
const lat = [];
for (let n = 0; n < 1000; n++) {
  const r = n % 4 === 3
    ? { type: "charge", iss: ISS, jti: `perf-${n - 1}`, amount: "1.00", currency: "USD", at: "2026-12-20T00:00:00Z" }
    : { type: "issuance", iss: ISS, jti: `perf-${n}`, iat: 1766000000, exp: 1766086400, sub: randomUUID(), aud: randomUUID(), tsi: randomUUID(), hid_id: null, apd_id: null, aid_id: null, relied_on: [] };
  const t0 = process.hrtime.bigint();
  C.append(r);
  lat.push(Number(process.hrtime.bigint() - t0) / 1e6);
}
const sorted = [...lat].sort((a, b) => a - b);
const pct = (p) => sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)];
const sidC = C.status().session_id;
const chainBytes = statSync(join(dirC, "chains", `${sidC}.jsonl`)).size;
const storeBytes = statSync(join(dirC, "records.jsonl")).size;

const liveBodies = wire.filter((w) => w.url.startsWith(WITNESS)).map((w) => Buffer.byteLength(w.body, "utf8"));
const bodyBytes = Math.max(...liveBodies);
const perDay = (yearly) => yearly / 365;
// An upper bound: every full or partial block of records by count, plus one
// per timer tick.
const byCount = (yearly) => Math.ceil(perDay(yearly) / DEFAULT_CHECKPOINT_RECORDS);
const cpPerDay = (yearly) => byCount(yearly) + 86400 / DEFAULT_CHECKPOINT_SECONDS;
const fmt = (n) => Math.round(n).toLocaleString("en-US");
const entryBytes = chainBytes / 1000;
// A window runs from a record to the next checkpoint: at most the count
// trigger, or the records one timer period holds, whichever is fewer.
const windowEntries = (yearly) => Math.min(DEFAULT_CHECKPOINT_RECORDS, Math.ceil((perDay(yearly) * DEFAULT_CHECKPOINT_SECONDS) / 86400)) + 1;
const proj = (yearly) => {
  const cps = cpPerDay(yearly);
  return (
    `  ${fmt(yearly)} records a year (${fmt(perDay(yearly))} a day):\n` +
    `    checkpoints a day, at most:           ${fmt(cps)} per witness (${fmt(byCount(yearly))} by count + ${fmt(86400 / DEFAULT_CHECKPOINT_SECONDS)} by time)\n` +
    `    witness rows a year, at most:         ${fmt(cps * 365)} per witness\n` +
    `    bytes sent to a witness a day:        ${fmt(cps * bodyBytes)} (JSON bodies)\n` +
    `    bytes sent per 1,000 records:         ${fmt((cps * bodyBytes) / (perDay(yearly) / 1000))}\n` +
    `    issuer-side storage a year:           ${fmt(((chainBytes + storeBytes) / 1000) * yearly / 1e9)} GB (chain + store, at this demo's record sizes)\n` +
    `    largest proof (a token with 5 records spread across a day, one window each): about ${fmt((5 * windowEntries(yearly) * entryBytes) / 1e6)} MB\n` +
    `      (5 windows of at most ${fmt(windowEntries(yearly))} entries; measured on a generated chain in windows-output.txt)\n`
  );
};
const snippet = readFileSync(join(HERE, "snippet.mjs"), "utf8");
const readme = readFileSync(join(HERE, "README.md"), "utf8").replace(/\r\n/g, "\n");
if (!readme.includes(snippet.replace(/\r\n/g, "\n").trim())) stop("README.md does not carry snippet.mjs verbatim");
const snippetLines = snippet.split(/\r?\n/).filter((l) => l.trim().length > 0).length;
writeFileSync(
  OUT("cost-output.txt"),
  header('Demo 3: "what does it cost to switch on?"') +
    `Integration snippet (snippet.mjs, carried verbatim in README.md): ${snippetLines} non-blank lines.\n\n` +
    `Append latency, 1,000 appends on this laptop (local disk only; Node ${process.version}, ${process.platform}):\n` +
    `  p50 ${pct(50).toFixed(3)} ms   p99 ${pct(99).toFixed(3)} ms   max ${sorted[sorted.length - 1].toFixed(3)} ms\n` +
    `  The 1,000th append started a checkpoint to an unroutable witness (${UNROUTABLE}); append did not wait for it.\n\n` +
    `Issuer-side bytes for those 1,000 records: chain ${fmt(chainBytes)}, store ${fmt(storeBytes)}.\n\n` +
    `Defaults: a checkpoint every ${fmt(DEFAULT_CHECKPOINT_RECORDS)} records or ${DEFAULT_CHECKPOINT_SECONDS} s, whichever comes first,\n` +
    `and only when the head has moved (an idle issuer sends nothing).\n` +
    `Bytes per checkpoint: ${bodyBytes} bytes of JSON body per witness (measured from witness-wire.jsonl;\n` +
    `TLS and HTTP headers add to this). Nothing else is sent.\n\n` +
    `Projections at the defaults, per witness:\n` +
    proj(10_000_000) +
    proj(100_000_000) +
    `\nWitness quotas (WITNESS_SPEC v0.5): the anonymous pool is 2,000 new rows a UTC day shared by\n` +
    `everyone; an Evidence plan key has its own 1,000 (evidence_starter) or 3,000 (evidence) a day.\n` +
    `An issuer at these volumes should send with its own account key (accountKeyFile).\n`,
);

// Demo 4 ---------------------------------------------------------------------
writeFileSync(OUT("witness-wire.jsonl"), wire.filter((w) => w.url.startsWith(WITNESS)).map((w) => w.body).join("\n") + "\n");
const cpMembers = new Set();
const topMembers = new Set();
const jwkMembers = new Set();
for (const w of wire.filter((x) => x.url.startsWith(WITNESS))) {
  const b = JSON.parse(w.body);
  Object.keys(b).forEach((m) => topMembers.add(m));
  Object.keys(b.checkpoint).forEach((m) => cpMembers.add(m));
  Object.keys(b.public_key_jwk).forEach((m) => jwkMembers.add(m));
}
// Every secret-side string the issuers hold, looked for in the bytes sent.
const wireText = wire.filter((x) => x.url.startsWith(WITNESS)).map((w) => w.body).join("\n");
const wireNeedles = [];
for (const d of [dirA, dirB, dirB2]) {
  for (const l of readLines(join(d, "records.jsonl"))) {
    wireNeedles.push(l.salt);
    for (const v of Object.values(l.record)) if (typeof v === "string" && v.length >= 8 && !v.startsWith("sha256:")) wireNeedles.push(v);
  }
  for (const t of readLines(join(d, "tokens.jsonl"))) wireNeedles.push(t.token_salt, t.jti);
}
const wireHits = [...new Set(wireNeedles)].filter((n) => wireText.includes(n)).length;
const proofText = readFileSync(OUT("proof-example.json"), "utf8");
const storeA = readLines(join(dirA, "records.jsonl"));
const tokensA = readLines(join(dirA, "tokens.jsonl"));
const unrelatedLines = storeA.filter((l) => unrelated.some((u) => u.jti === l.record.jti));
let hits = 0;
const needles = [];
for (const l of unrelatedLines) {
  needles.push(l.salt, l.record.jti, l.record.sub, l.record.aud, l.record.tsi);
  const t = tokensA.find((x) => x.jti === l.record.jti);
  if (t) needles.push(t.token_salt);
}
for (const n of needles) if (proofText.includes(n)) hits++;
const seg = proofA.segments[0];
const allEntries = proofA.segments.flatMap((s) => s.entries);
const otherEntries = proofA.segments.flatMap((s) => s.entries.filter((e, n) => !s.records.some((r) => r.count === s.start_count + n)));
const windowsText = proofA.segments.map((s) => `${s.start_count} to ${s.end_count}`).join(", ");
const otherTags = new Set(otherEntries.map((e) => e.event.result_hash).filter(Boolean));
writeFileSync(
  OUT("data-output.txt"),
  header('Demo 4: "what about our data?"') +
    `Every POST the adapter sent to ${WITNESS} during this run is in witness-wire.jsonl, byte for byte\n` +
    `(${wire.filter((x) => x.url.startsWith(WITNESS)).length} POSTs). Members across all of them:\n` +
    `  body:           ${[...topMembers].sort().join(", ")}\n` +
    `  checkpoint:     ${[...cpMembers].sort().join(", ")}\n` +
    `  public_key_jwk: ${[...jwkMembers].sort().join(", ")} (the issuer's public key, which the witness needs to check the signature)\n` +
    `Scanned for every salt, token salt, jti and text field of every record the demo's issuers hold\n` +
    `(${new Set(wireNeedles).size} distinct strings): ${wireHits} hits.\n\n` +
    `proof-example.json scanned for the 50 unrelated records: ${needles.length} strings (each record's salt, jti, sub,\n` +
    `aud, tsi and token salt): ${hits} hits.\n\n` +
    `What the proof does reveal (measured from proof-example.json):\n` +
    `  - the example token's own ${seg.records.length} records and their salts (that is the point of the proof);\n` +
    `  - issuer key thumbprint ${proofA.kid} and session_id ${seg.session_id}: with these anyone can read that\n` +
    `    day's checkpoint counts and times from the witness (GET /v1/witness/checkpoints), not other days';\n` +
    `  - ${allEntries.length} chain entries (counts ${windowsText}); ${otherEntries.length} belong to other records: for each, its\n` +
    `    record type (${[...new Set(otherEntries.map((e) => e.event.tool_name.replace("kyapay.issuer_record.", "")))].join(", ")}), its time to the millisecond, a salted commitment, and a salted\n` +
    `    token tag; the ${otherTags.size} distinct tags among them show which of those entries belong to the same\n` +
    `    (unnamed) token, but not which token;\n` +
    `  - so, for each window (from a record of the token to the first covered head after it): how many\n` +
    `    records the issuer wrote in it, and when. Proof size: ${fmt(Buffer.byteLength(proofText))} bytes.\n`,
);

// Demo 5 ---------------------------------------------------------------------
const e1 = cli([proofRel, "--expect-thumbprint", TP_A, "--witness-key", PIN, "--witness", UNROUTABLE, "--offline"]);
const e2 = cli([proofRel, "--expect-thumbprint", TP_A, "--witness-key", PIN, "--witness", UNROUTABLE]);
for (const id of ["records", "chain", "issuer-key", "coverage", "receipt-consistency"]) {
  if (!new RegExp(`^PASS +${id}:`, "m").test(e1.stdout)) stop(`Demo 5: ${id} did not pass offline:\n${e1.text}`);
}
if (!/^SKIPPED +receipt-completeness:/m.test(e1.stdout) || !/VERDICT NOT-VERIFIED\s*$/.test(e1.stdout)) stop("Demo 5 offline:\n" + e1.text);
writeFileSync(
  OUT("exit-output.txt"),
  header('Demo 5: "what if you disappear?"') +
    `The witness is pointed at an unroutable address (${UNROUTABLE}), standing in for Headless Oracle\n` +
    `being gone. The proof carries the receipts the issuer stored.\n\n` +
    `Offline: records, chain, coverage and receipt-consistency all PASS; only receipt-completeness is skipped.\n\n` +
    e1.text +
    `\nThe same check without --offline cannot reach the witness, and says so (it never reads OK):\n\n` +
    e2.text,
);

// Setup record -----------------------------------------------------------------
writeFileSync(
  OUT("setup-output.txt"),
  header("Setup") +
    `Run at ${new Date().toISOString()}.\n` +
    `Witness key ${KEY_ID} from GET ${WITNESS}/v5/keys and GET ${WITNESS_ALT}/v5/keys, identical, pinned: ${PIN}\n` +
    `Example token: https://docs.skyfire.xyz/docs/example-pay-token (page updatedAt 2026-10-08T15:37:23.000Z,\n` +
    `read 2026-12-20T07:15:35Z). Records written for jti ${TOKEN.jti}: verification (sti verifier\n` +
    `${TOKEN.sti_verifier}, verification_id ${TOKEN.sti_verification_id}), authorization (made-up),\n` +
    `issuance (iss, jti, iat, exp, sub, aud, tsi from the page's ssi; the token carries no hid, apd or aid),\n` +
    `then charges of 10.00 and 5.00 USD (chirindo's addition, not a Section 5 record), with 50 unrelated\n` +
    `issuance records for made-up jtis between them. The sti card values are not written anywhere.\n` +
    `Honest issuer: counts ${example.v.count} to ${c5.count}, session ${seg.session_id}, key ${TP_A}.\n` +
    `The two made-up issuers' keys and token salts derive from fixed demo labels (demoDeterministic), so\n` +
    `they are the same on every run; session ids and record salts are new each run.\n` +
    `Rows this run added to the live witness: ${liveRows()} (POSTs to ${WITNESS}: ${wire.filter((x) => x.url.startsWith(WITNESS)).length};\n` +
    `201 = new row). Demo 2 adds its rows on purpose: one honest head and one rewritten head.\n`,
);
console.log(`demo done: ${liveRows()} new witness row(s); outputs in ${rel(HERE)}`);
