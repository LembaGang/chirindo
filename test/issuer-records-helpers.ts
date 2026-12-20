// Helpers for the issuer-records tests: a made-up issuer and token, an
// injected clock, and the "re-sign the whole chain" rewrite of Demo 2.

import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  Chain,
  contentOf,
  entryHashOfCanonical,
  jcsBytes,
  loadFullIdentity,
  readChainFile,
  serializeChainJsonl,
  type RecordEvent,
} from "../src/vendor/recorder/index.js";
import { AGENT, commitmentOf, openIssuerRecords, type IssuerRecords } from "../src/issuer-records/index.js";
import type { StubWitness } from "./witness-stub.js";

export const ISS = "https://example.net/pay_token_issuer";

// A clock that starts at `start` and moves on 1 s per reading; `jump` moves it.
export function testClock(start = "2026-12-20T10:00:00.000Z") {
  let t = Date.parse(start);
  const now = () => {
    const d = new Date(t);
    t += 1000;
    return d;
  };
  return {
    now,
    jump: (iso: string) => {
      t = Date.parse(iso);
    },
  };
}

export function witnessCfg(w: StubWitness, name = "stub.invalid") {
  return { baseUrl: w.url, name, pinnedKey: w.publicKeyHex };
}

export function open(dir: string, witnesses: StubWitness[], clock = testClock(), extra: { require?: number; names?: string[] } = {}) {
  return openIssuerRecords({
    dir,
    issuer: ISS,
    witnesses: witnesses.map((w, i) => witnessCfg(w, extra.names?.[i] ?? "stub.invalid")),
    // Checkpoints are taken by hand in tests.
    checkpointEvery: { records: 1_000_000, seconds: 3600 },
    now: clock.now,
    ...(extra.require !== undefined ? { require: extra.require } : {}),
  });
}

// The records of one token: a payment-method verification, an authorization,
// the issuance relying on both, then charges.
export function writeToken(h: IssuerRecords, jti: string, charges: string[] = ["10.00", "5.00"], marker = jti) {
  const v = h.append({
    type: "verification",
    verifier: "https://verifier.example.info",
    verification_id: `ver-${marker}`,
    subject: "payment_method",
    result: "verified",
  });
  const a = h.append({
    type: "authorization",
    sub_claims: ["sti.verification_id"],
    target: `aud-${marker}`,
    authorized_by: `principal-${marker}`,
    authorized_at: "2026-12-20T09:59:00Z",
    how: "made-up in-app consent",
  });
  const i = h.append({
    type: "issuance",
    iss: ISS,
    jti,
    iat: 1742245254,
    exp: 1773867654,
    sub: `sub-${marker}`,
    aud: `aud-${marker}`,
    tsi: `tsi-${marker}`,
    hid_id: null,
    apd_id: null,
    aid_id: null,
    relied_on: [v.commitment, a.commitment],
  });
  const c = charges.map((amount) =>
    h.append({ type: "charge", iss: ISS, jti, amount, currency: "USD", at: "2026-12-20T10:00:00Z" }),
  );
  return { v, a, i, c };
}

interface StoreLine {
  session_id: string;
  count: number;
  entry_hash: string;
  commitment: string;
  salt: string;
  token_tag?: string;
  record: Record<string, unknown>;
}

function readLines<T>(path: string): T[] {
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((l) => l.trim().length > 0)
    .map((l) => JSON.parse(l) as T);
}

// Demo 2, done by the key holder on a copy of its store: change one charge
// amount, recompute its commitment, re-sign the chain from that record on
// with the issuer's own key, and drop the stored receipts for the session
// (the ones that would contradict the new chain). Returns the session and the
// count of the changed record.
export function rewriteCharge(dir: string, iss: string, from: string, to: string): { sessionId: string; count: number } {
  const recPath = join(dir, "records.jsonl");
  const lines = readLines<StoreLine>(recPath);
  const target = lines.find((l) => l.record["type"] === "charge" && l.record["amount"] === from);
  if (target === undefined) throw new Error(`no charge of ${from}`);
  const sid = target.session_id;
  const chainPath = join(dir, "chains", `${sid}.jsonl`);
  const entries = readChainFile(chainPath).records;
  const id = loadFullIdentity(join(dir, "identity.json"));
  const k = target.count;
  const newRecord = { ...target.record, amount: to };
  const newCommitment = commitmentOf(target.salt, newRecord);
  const chain = Chain.fromRecords(entries.slice(0, k - 1), {
    sessionId: sid,
    agent: { ...AGENT },
    kid: id.kid,
    privateKey: id.privateKey,
    iss,
  });
  for (let i = k - 1; i < entries.length; i++) {
    const e = entries[i]!;
    const event = (i === k - 1 ? { ...e.event, args_hash: newCommitment } : e.event) as RecordEvent;
    chain.append(event, e.ts);
  }
  writeFileSync(chainPath, serializeChainJsonl({ records: [...chain.all()], checkpoint: null }), "utf8");
  const hashes = chain.all().map((r) => entryHashOfCanonical(jcsBytes(contentOf(r))));
  const out = lines.map((l) => {
    if (l.session_id !== sid) return l;
    const n = { ...l, entry_hash: hashes[l.count - 1]! };
    if (l.count === k) return { ...n, record: newRecord, commitment: newCommitment };
    return n;
  });
  writeFileSync(recPath, out.map((l) => JSON.stringify(l)).join("\n") + "\n", "utf8");
  const recPathR = join(dir, "receipts.jsonl");
  const receipts = readLines<{ witness: string; receipt: Record<string, string> }>(recPathR).filter((r) => r.receipt["session_id"] !== sid);
  writeFileSync(recPathR, receipts.map((r) => JSON.stringify(r)).join("\n") + (receipts.length ? "\n" : ""), "utf8");
  return { sessionId: sid, count: k };
}
