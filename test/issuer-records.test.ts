// issuer-records: the KYAPay Section 5 adapter, its proofs and their checker,
// against local stub witnesses (test/witness-stub.ts) so no network is used.

import { cpSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  contentOf,
  ed25519PrivateKeyFromSeed,
  entryHashOfCanonical,
  jcsBytes,
  loadFullIdentity,
  publicKeyBase64Url,
  publicKeyFromPrivate,
  readChainFile,
  rfc7638Thumbprint,
  signEd25519,
} from "../src/vendor/recorder/index.js";
import {
  IssuerRecordError,
  openIssuerRecords,
  verifyIssuerProof,
  type IssuerProofResult,
} from "../src/issuer-records/index.js";
import { checkReceiptsWindow, witnessPubFromRaw } from "../src/witness.js";
import { CLI_E2E_TIMEOUT_MS, cleanupTmpDir, makeTmpDir, runCli } from "./helpers.js";
import { ISS, open, rewriteCharge, testClock, writeToken } from "./issuer-records-helpers.js";
import { startStubWitness, type StubWitness } from "./witness-stub.js";

const dirs: string[] = [];
const stubs: StubWitness[] = [];
const handles: { close: () => Promise<void> }[] = [];
function tmp(): string {
  const d = makeTmpDir("issuer-records-");
  dirs.push(d);
  return d;
}
async function stub(opts: Parameters<typeof startStubWitness>[0] = {}): Promise<StubWitness> {
  const s = await startStubWitness(opts);
  stubs.push(s);
  return s;
}
afterEach(async () => {
  for (const h of handles.splice(0)) await h.close().catch(() => {});
  for (const s of stubs.splice(0)) await s.close().catch(() => {});
  for (const d of dirs.splice(0)) cleanupTmpDir(d);
});

function keysFor(...ws: { w: StubWitness; name?: string }[]) {
  return ws.map(({ w, name }) => ({ name: name ?? "stub.invalid", publicKeyHex: w.publicKeyHex, baseUrl: w.url }));
}
function state(r: IssuerProofResult, id: string): string | undefined {
  return r.checks.find((c) => c.id === id)?.state;
}
function detail(r: IssuerProofResult, id: string): string {
  return r.checks.find((c) => c.id === id)?.detail ?? "";
}
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;

async function honest(jti = "jti-main") {
  const w = await stub();
  const dir = tmp();
  const clock = testClock();
  const h = open(dir, [w], clock);
  handles.push(h);
  for (let i = 0; i < 3; i++) writeToken(h, `other-${i}`, ["1.00"]);
  const t = writeToken(h, jti);
  for (let i = 3; i < 5; i++) writeToken(h, `other-${i}`, ["2.00"]);
  await h.checkpointNow();
  const bundle = h.prove({ iss: ISS, jti });
  const tp = rfc7638Thumbprint(h.publicKey);
  return { w, dir, h, t, bundle, tp, clock };
}

describe("issuer-records: append and prove", () => {
  it("appends each record type, gives each a fresh salt, and proves a token VERDICT OK online", async () => {
    const { w, dir, h, t, bundle, tp } = await honest();
    expect([t.v.count, t.a.count, t.i.count]).toEqual([t.v.count, t.v.count + 1, t.v.count + 2]);
    const store = readFileSync(join(dir, "records.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    const salts = store.map((l) => l.salt as string);
    expect(new Set(salts).size).toBe(salts.length);
    expect(store.map((l) => l.record.type)).toEqual(expect.arrayContaining(["verification", "authorization", "issuance", "charge"]));
    // The chain carries commitments, never the record.
    const chainText = readFileSync(join(dir, "chains", `${t.i.session_id}.jsonl`), "utf8");
    expect(chainText).not.toContain("jti-main");
    expect(chainText).not.toContain('"amount"');
    expect(chainText).toContain(t.c[0]!.commitment);

    expect(bundle.segments).toHaveLength(1);
    expect(bundle.segments[0]!.records.map((r) => r.record.type)).toEqual(["verification", "authorization", "issuance", "charge", "charge"]);
    expect(bundle.segments[0]!.start_count).toBe(t.v.count);
    const r = await verifyIssuerProof(bundle, { witnessKeys: keysFor({ w }), issuerKeyThumbprint: tp });
    expect(r.verdict, JSON.stringify(r.checks)).toBe("OK");
    expect(r.checks.map((c) => c.id)).toEqual([
      "bundle",
      "records",
      "chain",
      "issuer-key",
      "coverage",
      "receipt-consistency",
      "receipt-completeness",
      "unwitnessed",
    ]);
    expect(h.status().witnesses[0]!.unwitnessed).toEqual([]);
  });

  it("refuses a record of an unknown type, a missing Section 5 field, a float amount and another issuer's iss", async () => {
    const w = await stub();
    const h = open(tmp(), [w]);
    handles.push(h);
    expect(() => h.append({ type: "refund" } as never)).toThrow(IssuerRecordError);
    expect(() => h.append({ type: "issuance", iss: ISS, jti: "x" } as never)).toThrow(/iat/);
    expect(() => h.append({ type: "charge", iss: ISS, jti: "x", amount: 10 as never, currency: "USD", at: "t" })).toThrow(/decimal/);
    expect(() => h.append({ type: "charge", iss: "https://other.example", jti: "x", amount: "1.00", currency: "USD", at: "t" })).toThrow(
      /not this adapter's issuer/,
    );
    expect(h.status().count).toBe(0);
  });

  it("a proof carries no other record's content, salt or jti (byte scan)", async () => {
    const { dir, bundle } = await honest();
    const text = JSON.stringify(bundle);
    const store = readFileSync(join(dir, "records.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    const mine = new Set(bundle.segments.flatMap((s) => s.records.map((r) => r.salt)));
    const others = store.filter((l) => !mine.has(l.salt));
    expect(others.length).toBeGreaterThan(10);
    for (const l of others) {
      expect(text).not.toContain(l.salt);
      for (const v of Object.values(l.record as Record<string, unknown>)) {
        if (typeof v === "string" && /other-/.test(v)) expect(text).not.toContain(v);
      }
    }
    for (let i = 0; i < 5; i++) expect(text).not.toContain(`other-${i}`);
  });
});

describe("issuer-records: sessions rotate at the UTC day", () => {
  it("opens a new session at midnight UTC, links it to the last head, and proves a token issued one day and charged the next", async () => {
    const w = await stub();
    const dir = tmp();
    const clock = testClock("2026-12-20T23:59:00.000Z");
    const h = open(dir, [w], clock);
    handles.push(h);
    const t = writeToken(h, "jti-span", ["10.00"]);
    writeToken(h, "other-a", ["1.00"]);
    const day1 = t.i.session_id;
    clock.jump("2026-12-21T00:00:05.000Z");
    const c2 = h.append({ type: "charge", iss: ISS, jti: "jti-span", amount: "5.00", currency: "USD", at: "2026-12-21T00:00:05Z" });
    expect(c2.session_id).not.toBe(day1);
    expect(c2.count).toBe(2); // count 1 is the link record
    const day2Chain = readChainFile(join(dir, "chains", `${c2.session_id}.jsonl`)).records;
    expect((day2Chain[0]!.event as { tool_name: string }).tool_name).toBe("kyapay.issuer_record.link");
    expect(h.checkContinuity()).toEqual({ ok: true, sessions: 2, breaks: [] });
    await h.checkpointNow();
    const bundle = h.prove({ iss: ISS, jti: "jti-span" });
    expect(bundle.segments.map((s) => s.session_id)).toEqual([day1, c2.session_id]);
    const r = await verifyIssuerProof(bundle, { witnessKeys: keysFor({ w }), issuerKeyThumbprint: rfc7638Thumbprint(h.publicKey) });
    expect(r.verdict, JSON.stringify(r.checks)).toBe("OK");
    // Each day's checkpoints name only that day's session.
    expect(new Set(w.rows.map((x) => x.session_id))).toEqual(new Set([day1, c2.session_id]));
  });

  it("checkContinuity names a session whose link record does not name the last head", async () => {
    const w = await stub();
    const dir = tmp();
    const clock = testClock("2026-12-20T23:59:00.000Z");
    const h = open(dir, [w], clock);
    handles.push(h);
    writeToken(h, "a");
    clock.jump("2026-12-21T01:00:00.000Z");
    writeToken(h, "b");
    const recPath = join(dir, "records.jsonl");
    const text = readFileSync(recPath, "utf8").replace(/"prev_count":\d+/, '"prev_count":1');
    writeFileSync(recPath, text);
    const c = h.checkContinuity();
    expect(c.ok).toBe(false);
    expect(c.breaks[0]).toMatch(/does not name/);
  });
});

describe("issuer-records: a changed proof gives FAIL", () => {
  it("a changed record", async () => {
    const { w, bundle, tp } = await honest();
    const b = clone(bundle);
    b.segments[0]!.records.find((r) => r.record.type === "charge")!.record["amount"] = "1.00";
    const r = await verifyIssuerProof(b, { witnessKeys: keysFor({ w }), issuerKeyThumbprint: tp });
    expect(r.verdict).toBe("FAIL");
    expect(state(r, "records")).toBe("fail");
    expect(detail(r, "records")).toMatch(/does not recompute/);
  });

  it("a dropped record (the 5.00 charge left out of the proof)", async () => {
    const { w, bundle, tp } = await honest();
    const b = clone(bundle);
    b.segments[0]!.records = b.segments[0]!.records.filter((r) => r.record["amount"] !== "5.00");
    const r = await verifyIssuerProof(b, { witnessKeys: keysFor({ w }), issuerKeyThumbprint: tp });
    expect(r.verdict).toBe("FAIL");
    expect(detail(r, "records")).toMatch(/leaves out/);
  });

  it("a reordered record, in the records and in the chain", async () => {
    const { w, bundle, tp } = await honest();
    const b = clone(bundle);
    const recs = b.segments[0]!.records;
    const [x, y] = [recs[3]!, recs[4]!];
    [x.count, y.count] = [y.count, x.count];
    const r1 = await verifyIssuerProof(b, { witnessKeys: keysFor({ w }), issuerKeyThumbprint: tp });
    expect(r1.verdict).toBe("FAIL");
    expect(state(r1, "records")).toBe("fail");
    const b2 = clone(bundle);
    const es = b2.segments[0]!.entries;
    [es[3], es[4]] = [es[4]!, es[3]!];
    const r2 = await verifyIssuerProof(b2, { witnessKeys: keysFor({ w }), issuerKeyThumbprint: tp });
    expect(r2.verdict).toBe("FAIL");
    expect(state(r2, "chain")).toBe("fail");
  });

  it("a wrong issuer key: another pinned thumbprint, and another key stated in the bundle", async () => {
    const { w, bundle, tp } = await honest();
    const other = rfc7638Thumbprint(publicKeyFromPrivate(ed25519PrivateKeyFromSeed(Buffer.alloc(32, 9))));
    const r1 = await verifyIssuerProof(bundle, { witnessKeys: keysFor({ w }), issuerKeyThumbprint: other });
    expect(r1.verdict).toBe("FAIL");
    expect(state(r1, "issuer-key")).toBe("fail");
    const b = clone(bundle);
    b.issuer_key.x = publicKeyBase64Url(publicKeyFromPrivate(ed25519PrivateKeyFromSeed(Buffer.alloc(32, 9))));
    const r2 = await verifyIssuerProof(b, { witnessKeys: keysFor({ w }), issuerKeyThumbprint: tp });
    expect(r2.verdict).toBe("FAIL");
    expect(state(r2, "chain")).toBe("fail");
  });

  it("a receipt for an earlier head, carried in the bundle", async () => {
    const { w, dir, bundle, tp } = await honest();
    const seg = bundle.segments[0]!;
    // The issuer key signs a checkpoint naming the window's last count with
    // the head of the entry before it; the witness signs a receipt for it.
    const id = loadFullIdentity(join(dir, "identity.json"));
    const prevHead = entryHashOfCanonical(jcsBytes(contentOf(seg.entries[seg.entries.length - 2]!)));
    const cp = { v: "evidence.action/1" as const, type: "checkpoint" as const, session_id: seg.session_id, count: seg.end_count, last_entry_hash: prevHead, ts: "2026-12-20T10:10:00.000Z", kid: tp };
    const signed = { ...cp, sig: signEd25519(id.privateKey, jcsBytes(cp)) };
    const res = await fetch(`${w.url}/v1/witness/checkpoints`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ checkpoint: signed, public_key_jwk: { kty: "OKP", crv: "Ed25519", x: publicKeyBase64Url(publicKeyFromPrivate(id.privateKey)) } }),
    });
    const receipt = (await res.json()) as Record<string, string>;
    const b = clone(bundle);
    b.segments[0]!.receipts.push(receipt);
    const r = await verifyIssuerProof(b, { witnessKeys: keysFor({ w }), issuerKeyThumbprint: tp, online: false });
    expect(r.verdict).toBe("FAIL");
    expect(state(r, "receipt-consistency")).toBe("fail");
  });

  it("a malformed bundle", async () => {
    const r = await verifyIssuerProof({ v: "nope" }, { witnessKeys: [] });
    expect(r.verdict).toBe("FAIL");
    expect(state(r, "bundle")).toBe("fail");
  });
});

describe("issuer-records: the Demo 2 rewrite (the issuer re-signs its own chain)", () => {
  it("passes the issuer-only checks, reads NOT-VERIFIED offline with the fresh receipt, and FAIL (fork) online", async () => {
    const { w, dir, t, tp, clock } = await honest("jti-rw");
    const copy = tmp();
    cpSync(dir, copy, { recursive: true });
    await handles.pop()!.close();
    const { count } = rewriteCharge(copy, ISS, "10.00", "1.00");
    expect(count).toBe(t.c[0]!.count);
    const h2 = open(copy, [w], clock);
    handles.push(h2);
    // One more record, so the fresh checkpoint lands on a count the witness
    // has not seen and its receipt carries no fork flag.
    h2.append({ type: "charge", iss: ISS, jti: "other-0", amount: "0.01", currency: "USD", at: "2026-12-20T10:20:00Z" });
    await h2.checkpointNow();
    const rw = h2.prove({ iss: ISS, jti: "jti-rw" });
    expect(rw.segments[0]!.records.find((r) => r.count === count)!.record["amount"]).toBe("1.00");

    const selfOnly = await verifyIssuerProof(rw, { witnessKeys: [], issuerKeyThumbprint: tp, online: false });
    expect([state(selfOnly, "records"), state(selfOnly, "chain"), state(selfOnly, "issuer-key")]).toEqual(["pass", "pass", "pass"]);

    const off = await verifyIssuerProof(rw, { witnessKeys: keysFor({ w }), issuerKeyThumbprint: tp, online: false });
    expect(off.verdict, JSON.stringify(off.checks)).toBe("NOT-VERIFIED");
    expect(state(off, "receipt-completeness")).toBe("skipped");
    expect(off.checks.filter((c) => c.state !== "info" && c.id !== "receipt-completeness").every((c) => c.state === "pass")).toBe(true);

    const on = await verifyIssuerProof(rw, { witnessKeys: keysFor({ w }), issuerKeyThumbprint: tp });
    expect(on.verdict).toBe("FAIL");
    expect(state(on, "receipt-completeness")).toBe("fail");
    expect(detail(on, "receipt-completeness")).toMatch(/^fork at count \d+/);
  });
});

describe("issuer-records: a rewrite checkpointed at a count the witness already holds", () => {
  it("carries the witness's fork flag, so it reads FAIL even offline", async () => {
    const { w, dir, tp, clock } = await honest("jti-rw2");
    const copy = tmp();
    cpSync(dir, copy, { recursive: true });
    await handles.pop()!.close();
    rewriteCharge(copy, ISS, "10.00", "1.00");
    const h2 = open(copy, [w], clock);
    handles.push(h2);
    await h2.checkpointNow(); // same count as the honest checkpoint
    const rw = h2.prove({ iss: ISS, jti: "jti-rw2" });
    expect(rw.segments[0]!.receipts.map((r) => r["fork"])).toEqual(["true"]);
    const off = await verifyIssuerProof(rw, { witnessKeys: keysFor({ w }), issuerKeyThumbprint: tp, online: false });
    expect(off.verdict).toBe("FAIL");
    expect(detail(off, "receipt-consistency")).toMatch(/fork/);
  });
});

describe("issuer-records: k of n witnesses", () => {
  it("require 2 with one witness down reads NOT-VERIFIED; with both up, OK", async () => {
    const a = await stub({ name: "a.invalid", seed: Buffer.alloc(32, 3) });
    const down = await stub({ name: "b.invalid", seed: Buffer.alloc(32, 4) });
    const downUrl = down.url;
    await down.close();
    const h = openIssuerTwo(tmp(), [a, { ...down, url: downUrl }]);
    writeToken(h, "jti-k");
    await h.checkpointNow();
    const st = h.status();
    expect(st.witnesses[1]!.failures_total).toBe(1);
    const bundle = h.prove({ iss: ISS, jti: "jti-k" });
    const keys = [
      { name: "a.invalid", publicKeyHex: a.publicKeyHex, baseUrl: a.url },
      { name: "b.invalid", publicKeyHex: down.publicKeyHex, baseUrl: downUrl },
    ];
    const r = await verifyIssuerProof(bundle, { witnessKeys: keys, require: 2, issuerKeyThumbprint: rfc7638Thumbprint(h.publicKey) });
    expect(r.verdict).toBe("NOT-VERIFIED");
    expect(state(r, "coverage")).toBe("not-verified");

    const b2 = await stub({ name: "b.invalid", seed: Buffer.alloc(32, 4) });
    const h2 = openIssuerTwo(tmp(), [a, b2]);
    writeToken(h2, "jti-k2");
    await h2.checkpointNow();
    const ok = await verifyIssuerProof(h2.prove({ iss: ISS, jti: "jti-k2" }), {
      witnessKeys: [
        { name: "a.invalid", publicKeyHex: a.publicKeyHex, baseUrl: a.url },
        { name: "b.invalid", publicKeyHex: b2.publicKeyHex, baseUrl: b2.url },
      ],
      require: 2,
      issuerKeyThumbprint: rfc7638Thumbprint(h2.publicKey),
    });
    expect(ok.verdict, JSON.stringify(ok.checks)).toBe("OK");
  });

  it("a witness holding a receipt the proof's chain contradicts gives FAIL online (fork)", async () => {
    const { w, dir, bundle, tp } = await honest();
    const seg = bundle.segments[0]!;
    const id = loadFullIdentity(join(dir, "identity.json"));
    // The key holder showed the witness a different head at a count inside
    // the window (here: count start+1 with a made-up hash).
    const cp = {
      v: "evidence.action/1" as const,
      type: "checkpoint" as const,
      session_id: seg.session_id,
      count: seg.start_count + 1,
      last_entry_hash: "sha256:" + "ab".repeat(32),
      ts: "2026-12-20T10:30:00.000Z",
      kid: tp,
    };
    const signed = { ...cp, sig: signEd25519(id.privateKey, jcsBytes(cp)) };
    const res = await fetch(`${w.url}/v1/witness/checkpoints`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ checkpoint: signed, public_key_jwk: { kty: "OKP", crv: "Ed25519", x: publicKeyBase64Url(publicKeyFromPrivate(id.privateKey)) } }),
    });
    expect(res.status).toBe(201);
    const r = await verifyIssuerProof(bundle, { witnessKeys: keysFor({ w }), issuerKeyThumbprint: tp });
    expect(r.verdict).toBe("FAIL");
    expect(detail(r, "receipt-completeness")).toMatch(new RegExp(`^fork at count ${seg.start_count + 1}`));
    // The same bundle offline cannot see it: NOT-VERIFIED, never OK.
    const off = await verifyIssuerProof(bundle, { witnessKeys: keysFor({ w }), issuerKeyThumbprint: tp, online: false });
    expect(off.verdict).toBe("NOT-VERIFIED");
  });

  it("no witness key gives NOT-VERIFIED", async () => {
    const { bundle, tp } = await honest();
    const r = await verifyIssuerProof(bundle, { witnessKeys: [], issuerKeyThumbprint: tp });
    expect(r.verdict).toBe("NOT-VERIFIED");
    expect(state(r, "coverage")).toBe("not-verified");
  });
});

describe("issuer-records: a witness offline during append", () => {
  it("loses no record, reports the unwitnessed span, and catches up at the next checkpoint", async () => {
    const first = await stub();
    const port = Number(new URL(first.url).port);
    const url = first.url;
    await first.close();
    stubs.pop();
    const dir = tmp();
    const h = open(dir, [{ ...first, url }]);
    handles.push(h);
    const t0 = Date.now();
    const t = writeToken(h, "jti-off");
    expect(Date.now() - t0).toBeLessThan(2000);
    await h.checkpointNow();
    const s1 = h.status().witnesses[0]!;
    expect(s1.failures_total).toBe(1);
    expect(s1.failures[0]!.error).toBe("witness_unreachable");
    expect(s1.unwitnessed).toHaveLength(1);
    expect(s1.unwitnessed[0]).toMatchObject({ from_count: 1, to_count: t.c[1]!.count });
    expect(s1.last_witnessed).toBeNull();

    const back = await stub({ port });
    await h.checkpointNow();
    const s2 = h.status().witnesses[0]!;
    expect(s2.unwitnessed).toEqual([]);
    expect(s2.last_witnessed?.count).toBe(t.c[1]!.count);
    expect(back.rows).toHaveLength(1);
    const r = await verifyIssuerProof(h.prove({ iss: ISS, jti: "jti-off" }), {
      witnessKeys: keysFor({ w: back }),
      issuerKeyThumbprint: rfc7638Thumbprint(h.publicKey),
    });
    expect(r.verdict).toBe("OK");
  });

  it("append never waits for a witness that does not answer", async () => {
    const w = await stub({ hangPosts: true });
    const h = open(tmp(), [w], testClock(), {});
    const t0 = Date.now();
    for (let i = 0; i < 20; i++) writeToken(h, `jti-${i}`);
    void h.checkpointNow();
    writeToken(h, "after");
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(h.status().count).toBe(20 * 5 + 5);
    // Closing the witness ends the hung request; then the handle closes.
    await w.close();
    await h.close();
  });
});

describe("witness: checkReceiptsWindow", () => {
  it("checks receipts inside the window and counts those outside it as out of scope", async () => {
    const { w, bundle, tp } = await honest();
    const seg = bundle.segments[0]!;
    const hashes = seg.entries.map((e) => entryHashOfCanonical(jcsBytes(contentOf(e))));
    const pub = { pubObj: witnessPubFromRaw(Buffer.from(w.publicKeyHex, "hex")), hex: w.publicKeyHex, id: "key_2026_v1" };
    const inside = checkReceiptsWindow(w.rows, { kid: tp, sessionId: seg.session_id, startCount: seg.start_count, entryHashes: hashes }, pub, "stub.invalid");
    expect(inside).toMatchObject({ kind: "pass", matched: [seg.end_count] });
    // A window that starts after the receipt's count: the receipt is below it.
    const later = checkReceiptsWindow(w.rows, { kid: tp, sessionId: seg.session_id, startCount: seg.end_count + 1, entryHashes: ["sha256:" + "00".repeat(32)] }, pub, "stub.invalid");
    expect(later).toMatchObject({ kind: "pass", matched: [], below: 1, beyond: 0 });
  });
});

describe("chirindo issuer-proof-check (CLI)", () => {
  it(
    "offline reads NOT-VERIFIED (exit 1) with records, chain, coverage and consistency PASS; a pin of another key reads FAIL; usage errors exit 2",
    async () => {
      const { w, dir, bundle, tp } = await honest();
      const p = join(dir, "proof.json");
      writeFileSync(p, JSON.stringify(bundle));
      const off = runCli(["issuer-proof-check", p, "--expect-thumbprint", tp, "--witness-key", w.publicKeyHex, "--witness", w.url, "--witness-name", "stub.invalid", "--offline"]);
      expect(off.status, off.stderr).toBe(1);
      for (const id of ["records", "chain", "issuer-key", "coverage", "receipt-consistency"]) {
        expect(off.stdout).toMatch(new RegExp(`^PASS +${id}:`, "m"));
      }
      expect(off.stdout).toMatch(/^SKIPPED +receipt-completeness:/m);
      expect(off.stdout.trim().split("\n").pop()).toBe("VERDICT NOT-VERIFIED");

      const json = runCli(["issuer-proof-check", p, "--expect-thumbprint", "A".repeat(43), "--witness-key", w.publicKeyHex, "--witness", w.url, "--witness-name", "stub.invalid", "--offline", "--json"]);
      expect(json.status).toBe(1);
      const parsed = JSON.parse(json.stdout) as IssuerProofResult;
      expect(parsed.v).toBe("issuer-proof-check-result/1");
      expect(parsed.verdict).toBe("FAIL");

      expect(runCli(["issuer-proof-check"]).status).toBe(2);
      expect(runCli(["issuer-proof-check", p, "--witness-key", w.publicKeyHex, "--witness-key", w.publicKeyHex]).status).toBe(2);
      expect(runCli(["issuer-proof-check", p, "--require", "0"]).status).toBe(2);
    },
    CLI_E2E_TIMEOUT_MS * 2,
  );
});

// --- local helpers ---------------------------------------------------------

function openIssuerTwo(dir: string, ws: StubWitness[]) {
  const h = openIssuerRecords({
    dir,
    issuer: ISS,
    witnesses: [
      { baseUrl: ws[0]!.url, name: "a.invalid", pinnedKey: ws[0]!.publicKeyHex },
      { baseUrl: ws[1]!.url, name: "b.invalid", pinnedKey: ws[1]!.publicKeyHex },
    ],
    require: 2,
    checkpointEvery: { records: 1_000_000, seconds: 3600 },
    now: testClock().now,
  });
  handles.push(h);
  return h;
}
