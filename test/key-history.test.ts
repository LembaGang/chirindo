// key-history: the witnessed history of a JWKS URL's key set, its proofs and
// their checker, against a local JWKS server and local stub witnesses
// (test/witness-stub.ts), so no network is used.

import { generateKeyPairSync } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { rfc7638Thumbprint, runInit } from "../src/vendor/recorder/index.js";
import {
  KeyHistoryError,
  jwkThumbprint,
  openKeyHistory,
  snapshotKeySet,
  verifyKeyProof,
  type KeyHistory,
  type KeyProofBundle,
  type KeyProofResult,
  type PublicJwk,
} from "../src/issuer-records/index.js";
import { runKeyHistoryJob } from "../src/issuer-records/key-history-job.js";
import { CLI_E2E_TIMEOUT_MS, cleanupTmpDir, makeTmpDir, runCli } from "./helpers.js";
import { testClock, witnessCfg } from "./issuer-records-helpers.js";
import { startStubWitness, type StubWitness } from "./witness-stub.js";

const dirs: string[] = [];
const stubs: StubWitness[] = [];
const servers: Server[] = [];
const handles: { close: () => Promise<void> }[] = [];
afterEach(async () => {
  for (const h of handles.splice(0)) await h.close().catch(() => {});
  for (const s of stubs.splice(0)) await s.close().catch(() => {});
  for (const s of servers.splice(0)) await new Promise((r) => s.close(r));
  for (const d of dirs.splice(0)) cleanupTmpDir(d);
});
function tmp(): string {
  const d = makeTmpDir("key-history-");
  dirs.push(d);
  return d;
}
async function stub(opts: Parameters<typeof startStubWitness>[0] = {}): Promise<StubWitness> {
  const s = await startStubWitness(opts);
  stubs.push(s);
  return s;
}

// A made-up issuer's keys: EC P-256 public JWKs with a kid and alg, and one
// private JWK for the refusal tests.
function ecKey(kid: string) {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pub = { ...publicKey.export({ format: "jwk" }), kid, alg: "ES256" } as PublicJwk;
  const priv: Record<string, string> = { ...(privateKey.export({ format: "jwk" }) as Record<string, string>), kid, alg: "ES256" };
  return { pub, priv, tp: jwkThumbprint(pub) };
}

// A local JWKS server whose reply the test sets.
async function jwksServer() {
  let reply: { status: number; body: string } = { status: 200, body: JSON.stringify({ keys: [] }) };
  let hits = 0;
  const srv = createServer((_req, res) => {
    hits++;
    res.writeHead(reply.status, { "content-type": "application/json" });
    res.end(reply.body);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  servers.push(srv);
  const url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}/.well-known/jwks.json`;
  return {
    url,
    serve: (keys: unknown[]) => {
      reply = { status: 200, body: JSON.stringify({ keys }) };
    },
    raw: (status: number, body: string) => {
      reply = { status, body };
    },
    hits: () => hits,
  };
}

function openH(dir: string, w: StubWitness, clock: ReturnType<typeof testClock>): KeyHistory {
  const h = openKeyHistory({ dir, witnesses: [witnessCfg(w)], checkpointEvery: { records: 1_000_000, seconds: 3600 }, now: clock.now });
  handles.push(h);
  return h;
}

function readRecords(dir: string): { session_id: string; count: number; tag?: string; record: Record<string, unknown> }[] {
  return readFileSync(join(dir, "records.jsonl"), "utf8")
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l));
}

const state = (r: KeyProofResult, id: string) => r.checks.find((c) => c.id === id)?.state;
const detail = (r: KeyProofResult, id: string) => r.checks.find((c) => c.id === id)?.detail ?? "";
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
const keysFor = (w: StubWitness) => [{ name: "stub.invalid", publicKeyHex: w.publicKeyHex, baseUrl: w.url }];

// One issuer, observed four times: day 1 (A, B), day 1 again, day 2
// (unchanged), day 3 (A rotated out, C in), checkpointed after each day.
async function rotated() {
  const w = await stub();
  const dir = tmp();
  const clock = testClock("2026-12-01T10:00:00.000Z");
  const js = await jwksServer();
  const A = ecKey("a-1");
  const B = ecKey("b-1");
  const C = ecKey("c-1");
  const h = openH(dir, w, clock);
  const snap = () => snapshotKeySet({ jwksUrl: js.url, now: clock.now });
  js.serve([A.pub, B.pub]);
  const o1 = h.observe(await snap());
  const o1b = h.observe(await snap());
  await h.checkpointNow();
  clock.jump("2026-12-02T10:00:00.000Z");
  const o2 = h.observe(await snap());
  await h.checkpointNow();
  clock.jump("2026-12-03T10:00:00.000Z");
  js.serve([C.pub, B.pub]);
  const o3 = h.observe(await snap());
  await h.checkpointNow();
  return { w, dir, h, js, A, B, C, o1, o1b, o2, o3, tp: rfc7638Thumbprint(h.publicKey), clock };
}

describe("key-history: snapshotKeySet", () => {
  it("keeps only public members, sorts by RFC 7638 thumbprint, and hashes the JCS bytes of the set", async () => {
    const js = await jwksServer();
    const A = ecKey("a");
    const B = ecKey("b");
    js.serve([{ ...B.pub, x5c: ["MIIB..."], key_ops: ["verify"] }, A.pub]);
    const s = await snapshotKeySet({ jwksUrl: js.url });
    expect(s.httpStatus).toBe(200);
    expect(s.keys.map((k) => jwkThumbprint(k))).toEqual([A.tp, B.tp].sort());
    for (const k of s.keys) expect(Object.keys(k).sort()).toEqual(["alg", "crv", "kid", "kty", "x", "y"]);
    // Same keys in another order and with other metadata: the same hash.
    js.serve([A.pub, B.pub]);
    expect((await snapshotKeySet({ jwksUrl: js.url })).setHash).toBe(s.setHash);
    expect(s.setHash).toMatch(/^sha256:[0-9a-f]{64}$/);
  });

  it("refuses a key with a private member, names the member and never echoes its value", async () => {
    const js = await jwksServer();
    const A = ecKey("a");
    const B = ecKey("b");
    js.serve([A.pub, B.priv]);
    const e = await snapshotKeySet({ jwksUrl: js.url }).catch((x) => x as KeyHistoryError);
    expect(e).toBeInstanceOf(KeyHistoryError);
    expect((e as KeyHistoryError).code).toBe("private-member");
    expect((e as KeyHistoryError).message).toContain("private member(s) d");
    expect((e as KeyHistoryError).message).not.toContain(B.priv["d"]!);
    // A symmetric key's secret is refused the same way.
    js.serve([{ kty: "oct", k: "c2VjcmV0LWJ5dGVz" }]);
    expect(await snapshotKeySet({ jwksUrl: js.url }).catch((x) => (x as KeyHistoryError).code)).toBe("private-member");
  });

  it("fails on a non-200, invalid JSON, a missing keys array, and a non-https URL", async () => {
    const js = await jwksServer();
    js.raw(404, "{}");
    const e404 = (await snapshotKeySet({ jwksUrl: js.url }).catch((x) => x)) as KeyHistoryError;
    expect([e404.code, e404.httpStatus]).toEqual(["http-status", 404]);
    js.raw(302, "");
    expect(((await snapshotKeySet({ jwksUrl: js.url }).catch((x) => x)) as KeyHistoryError).code).toBe("http-status");
    js.raw(200, "{\"keys\": [");
    expect(((await snapshotKeySet({ jwksUrl: js.url }).catch((x) => x)) as KeyHistoryError).code).toBe("bad-json");
    js.raw(200, "{\"nokeys\": []}");
    expect(((await snapshotKeySet({ jwksUrl: js.url }).catch((x) => x)) as KeyHistoryError).code).toBe("bad-jwks");
    expect(((await snapshotKeySet({ jwksUrl: "http://example.com/jwks.json" }).catch((x) => x)) as KeyHistoryError).code).toBe("bad-url");
  });
});

describe("key-history: observe", () => {
  it("an unchanged set gives one heartbeat per UTC day and nothing else; a rotation records added and removed thumbprints", async () => {
    const { dir, o1, o1b, o2, o3, A, B, C, js } = await rotated();
    expect(o1.written).toBe("keyset");
    expect(o1.added.sort()).toEqual([A.tp, B.tp].sort());
    expect(o1.removed).toEqual([]);
    expect(o1b.written).toBeNull();
    expect(o2.written).toBe("keyset-unchanged");
    expect(o2.setHash).toBe(o1.setHash);
    expect(o3.written).toBe("keyset");
    expect(o3.added).toEqual([C.tp]);
    expect(o3.removed).toEqual([A.tp]);
    const obs = readRecords(dir).filter((l) => l.record["type"] !== "link");
    expect(obs.map((l) => l.record["type"])).toEqual(["keyset", "keyset-unchanged", "keyset"]);
    expect(obs[1]!.record).toEqual({ type: "keyset-unchanged", url: js.url, fetchedAt: obs[1]!.record["fetchedAt"], setHash: o1.setHash });
    expect(obs.every((l) => typeof l.tag === "string")).toBe(true);
  });

  it("a reopened history keeps the last set and day per URL", async () => {
    const { dir, w, js, h, clock } = await rotated();
    await h.close();
    const h2 = openH(dir, w, clock);
    expect(h2.observe(await snapshotKeySet({ jwksUrl: js.url, now: clock.now })).written).toBeNull();
  });

  it("refuses a hand-made snapshot whose keys carry a private member or do not hash to its setHash, and writes nothing", async () => {
    const w = await stub();
    const dir = tmp();
    const h = openH(dir, w, testClock());
    const A = ecKey("a");
    const good = { url: "https://issuer.example.net/jwks.json", fetchedAt: "2026-12-20T10:00:00.000Z", httpStatus: 200, keys: [A.pub], setHash: "sha256:" + "0".repeat(64) };
    expect(() => h.observe({ ...good, keys: [A.priv] } as never)).toThrow(/private member/);
    expect(() => h.observe(good as never)).toThrow(/hash to/);
    expect(existsSync(join(dir, "records.jsonl"))).toBe(false);
    expect(existsSync(join(dir, "keysets.jsonl"))).toBe(false);
    expect(() => h.append({ type: "charge" } as never)).toThrow(/observe/);
  });
});

describe("key-history: proveKey and verifyKeyProof", () => {
  it("the old key IN the set before the rotation and NOT after it: both proofs verify OK online, across sessions", async () => {
    const { w, h, js, A, o1, tp } = await rotated();
    // Between day 1 and day 2: before = day 1 keyset, after = day 2 heartbeat.
    const p1 = h.proveKey({ url: js.url, thumbprint: A.tp, at: "2026-12-01T12:00:00.000Z" });
    expect(p1.segments.length).toBe(2);
    const r1 = await verifyKeyProof(p1, { witnessKeys: keysFor(w), observerKeyThumbprint: tp });
    expect(r1.verdict, JSON.stringify(r1.checks, null, 1)).toBe("OK");
    expect(r1.before).toMatchObject({ in_set: true, set_hash: o1.setHash });
    expect(r1.after).toMatchObject({ in_set: true });
    expect(state(r1, "continuity")).toBe("pass");
    expect(r1.scope).toMatch(/not that the issuer controlled the key/);

    // Between day 2 and day 3: in the set at day 2, not at day 3.
    const p2 = h.proveKey({ url: js.url, thumbprint: A.tp, at: "2026-12-02T12:00:00.000Z" });
    const r2 = await verifyKeyProof(p2, { witnessKeys: keysFor(w), observerKeyThumbprint: tp });
    expect(r2.verdict).toBe("OK");
    expect([r2.before?.in_set, r2.after?.in_set]).toEqual([true, false]);

    // After the last observation: absent, and no later observation shown.
    const p3 = h.proveKey({ url: js.url, thumbprint: A.tp, at: "2026-12-10T00:00:00.000Z" });
    const r3 = await verifyKeyProof(p3, { witnessKeys: keysFor(w), observerKeyThumbprint: tp });
    expect(r3.verdict).toBe("OK");
    expect(r3.before?.in_set).toBe(false);
    expect(r3.after).toBeNull();
    expect(detail(r3, "observations")).toMatch(/no later observation/);

    expect(() => h.proveKey({ url: js.url, thumbprint: A.tp, at: "2026-11-01T00:00:00.000Z" })).toThrow(/no observation/);
  });

  it("offline reads NOT-VERIFIED; an unpinned observer key reads NOT-VERIFIED", async () => {
    const { w, h, js, A, tp } = await rotated();
    const p = h.proveKey({ url: js.url, thumbprint: A.tp, at: "2026-12-02T12:00:00.000Z" });
    const off = await verifyKeyProof(p, { witnessKeys: keysFor(w), observerKeyThumbprint: tp, online: false });
    expect(off.verdict).toBe("NOT-VERIFIED");
    expect(state(off, "receipt-completeness")).toBe("skipped");
    const unpinned = await verifyKeyProof(p, { witnessKeys: keysFor(w) });
    expect(unpinned.verdict).toBe("NOT-VERIFIED");
    expect(state(unpinned, "observer-key")).toBe("not-verified");
  });

  it("a tampered keyset record, a tampered key set, a left-out observation, a dropped link and a moved time each give FAIL", async () => {
    const { w, h, js, A, C, tp } = await rotated();
    const p = h.proveKey({ url: js.url, thumbprint: A.tp, at: "2026-12-02T12:00:00.000Z" });
    const opts = { witnessKeys: keysFor(w), observerKeyThumbprint: tp, online: false };
    const after = (b: KeyProofBundle) => b.segments[b.segments.length - 1]!.records.find((r) => r.count === b.after!.count)!;

    // The after record claims A was not removed.
    const t1 = clone(p);
    (after(t1).record as { removed: string[] }).removed = [];
    const r1 = await verifyKeyProof(t1, opts);
    expect(r1.verdict).toBe("FAIL");
    expect(detail(r1, "records")).toMatch(/does not recompute/);

    // The carried key set gains A back.
    const t2 = clone(p);
    const sh = (after(t2).record as { setHash: string }).setHash;
    t2.keysets[sh] = [...t2.keysets[sh]!, A.pub].sort((a, b) => (jwkThumbprint(a) < jwkThumbprint(b) ? -1 : 1));
    const r2 = await verifyKeyProof(t2, opts);
    expect(r2.verdict).toBe("FAIL");
    expect(detail(r2, "observations")).toMatch(/does not hash/);
    expect(r2.before).toBeNull();

    // The after observation is left out, to claim nothing was seen after day 2.
    const t3 = clone(p);
    after(t3);
    const last = t3.segments[t3.segments.length - 1]!;
    last.records = last.records.filter((r) => r.count !== t3.after!.count);
    t3.after = null;
    const r3 = await verifyKeyProof(t3, opts);
    expect(r3.verdict).toBe("FAIL");
    expect(detail(r3, "records")).toMatch(/leaves out/);

    // The day-3 session's link record is dropped.
    const t4 = clone(p);
    t4.segments[1]!.records = t4.segments[1]!.records.filter((r) => r.record.type !== "link");
    expect((await verifyKeyProof(t4, opts)).verdict).toBe("FAIL");

    // at moved past the after observation.
    const t5 = clone(p);
    t5.at = "2026-12-05T00:00:00.000Z";
    const r5 = await verifyKeyProof(t5, opts);
    expect(r5.verdict).toBe("FAIL");
    expect(detail(r5, "observations")).toMatch(/not after at/);

    // Asking about C instead: the proof is honest (C absent on day 2).
    const pc = h.proveKey({ url: js.url, thumbprint: C.tp, at: "2026-12-02T12:00:00.000Z" });
    const rc = await verifyKeyProof(pc, opts);
    expect([rc.before?.in_set, rc.after?.in_set]).toEqual([false, true]);
    // A malformed bundle.
    expect((await verifyKeyProof({ v: "nope" }, opts)).verdict).toBe("FAIL");
  });
});

describe("key-history: the job runner", () => {
  async function jobSetup() {
    const w = await stub();
    const dir = tmp();
    runInit({ dir });
    return { w, dir };
  }

  it("observes each URL, checkpoints once, and keeps a URL that failed from stopping the others", async () => {
    const { w, dir } = await jobSetup();
    const ok = await jwksServer();
    const bad = await jwksServer();
    ok.serve([ecKey("a").pub]);
    bad.raw(404, "not found");
    const clock = testClock("2026-12-20T06:00:00.000Z");
    const r = await runKeyHistoryJob({ dir, urls: [ok.url, bad.url], witnesses: [witnessCfg(w)], now: clock.now, sleep: async () => {} });
    expect(r.ok).toBe(false);
    expect(r.urls[0]).toMatchObject({ ok: true, written: "keyset", attempts: 1 });
    expect(r.urls[1]).toMatchObject({ ok: false, attempts: 1, error: { code: "http-status", httpStatus: 404 } });
    expect(bad.hits()).toBe(1);
    expect(w.rows.length).toBe(1);
    expect(r.witnesses[0]!.covered).toBe(true);
  });

  it("retries a 5xx at most twice, and invalid JSON not at all", async () => {
    const { w, dir } = await jobSetup();
    const js = await jwksServer();
    js.raw(503, "{}");
    const sleeps: number[] = [];
    const r = await runKeyHistoryJob({ dir, urls: [js.url], witnesses: [witnessCfg(w)], sleep: async (ms) => void sleeps.push(ms) });
    expect(r.urls[0]).toMatchObject({ ok: false, attempts: 3, error: { code: "http-status", httpStatus: 503 } });
    expect(js.hits()).toBe(3);
    expect(sleeps).toEqual([5000, 15000]);
    js.raw(200, "not json");
    const r2 = await runKeyHistoryJob({ dir, urls: [js.url], witnesses: [witnessCfg(w)], sleep: async () => {} });
    expect(r2.urls[0]).toMatchObject({ ok: false, attempts: 1, error: { code: "bad-json" } });
    await expect(runKeyHistoryJob({ dir, urls: [js.url], witnesses: [witnessCfg(w)], retries: 3 })).rejects.toThrow(/retries/);
  });

  it("a private member fails the URL and nothing from that set reaches disk", async () => {
    const { w, dir } = await jobSetup();
    const js = await jwksServer();
    const B = ecKey("b");
    js.serve([B.priv]);
    const r = await runKeyHistoryJob({ dir, urls: [js.url], witnesses: [witnessCfg(w)], sleep: async () => {} });
    expect(r.urls[0]).toMatchObject({ ok: false, attempts: 1, error: { code: "private-member" } });
    for (const f of ["records.jsonl", "keysets.jsonl"]) {
      if (existsSync(join(dir, f))) expect(readFileSync(join(dir, f), "utf8")).not.toContain(B.priv["d"]!);
    }
  });

  it("refuses to run without an identity, instead of making a new key", async () => {
    const w = await stub();
    const dir = tmp();
    await expect(runKeyHistoryJob({ dir, urls: ["https://issuer.example.net/jwks.json"], witnesses: [witnessCfg(w)] })).rejects.toThrow(/identity/);
    expect(existsSync(join(dir, "identity.json"))).toBe(false);
  });

  it("sends at most 4 checkpoints in a run, even with a backlog of unwitnessed sessions", async () => {
    const { dir } = await jobSetup();
    const js = await jwksServer();
    const down = await stub();
    const url = down.url;
    const pub = down.publicKeyHex;
    await down.close();
    stubs.splice(stubs.indexOf(down), 1);
    const cfg = { baseUrl: url, name: "stub.invalid", pinnedKey: pub };
    // Six days with the witness down: six sessions, none witnessed.
    for (let d = 1; d <= 6; d++) {
      js.serve([ecKey(`k${d}`).pub]);
      const clock = testClock(`2026-12-0${d}T06:00:00.000Z`);
      const r = await runKeyHistoryJob({ dir, urls: [js.url], witnesses: [cfg], now: clock.now, sleep: async () => {} });
      expect(r.ok).toBe(false);
    }
    // The witness is back on the same port.
    const port = Number(new URL(url).port);
    const up = await stub({ port });
    const clock = testClock("2026-12-07T06:00:00.000Z");
    const r = await runKeyHistoryJob({ dir, urls: [js.url], witnesses: [cfg], now: clock.now, sleep: async () => {} });
    expect(up.posts).toBe(4);
    expect(up.rows.length).toBe(4);
    expect(r.witnesses[0]!.covered).toBe(false);
  });
});

describe("chirindo key-history-check (CLI)", () => {
  it(
    // Offline only: runCli blocks this process, so the in-process stub
    // witness cannot answer a GET (the online path is tested above).
    "offline exits 1 NOT-VERIFIED with BEFORE/AFTER lines and every other check PASS; another observer pin is FAIL; usage errors exit 2",
    async () => {
      const { w, h, js, A, tp, dir } = await rotated();
      const p = join(dir, "proof.json");
      writeFileSync(p, JSON.stringify(h.proveKey({ url: js.url, thumbprint: A.tp, at: "2026-12-02T12:00:00.000Z" })));
      const base = ["key-history-check", p, "--witness-key", w.publicKeyHex, "--witness", w.url, "--witness-name", "stub.invalid"];
      const off = runCli([...base, "--expect-thumbprint", tp, "--offline"]);
      expect(off.status, off.stdout + off.stderr).toBe(1);
      for (const id of ["records", "chain", "continuity", "observations", "observer-key", "coverage", "receipt-consistency"]) {
        expect(off.stdout).toMatch(new RegExp(`^PASS +${id}:`, "m"));
      }
      expect(off.stdout).toMatch(/^SKIPPED +receipt-completeness:/m);
      expect(off.stdout).toMatch(/^BEFORE +\S+: key \S+ IN SET$/m);
      expect(off.stdout).toMatch(/^AFTER +\S+: key \S+ NOT IN SET$/m);
      expect(off.stdout).toMatch(/^SCOPE +This proves what the URL served when it was observed/m);
      expect(off.stdout.trim().split("\n").pop()).toBe("VERDICT NOT-VERIFIED");
      const json = runCli([...base, "--expect-thumbprint", "A".repeat(43), "--offline", "--json"]);
      expect(json.status).toBe(1);
      const parsed = JSON.parse(json.stdout) as KeyProofResult;
      expect(parsed.v).toBe("key-history-check-result/1");
      expect(parsed.verdict).toBe("FAIL");
      expect(runCli(["key-history-check"]).status).toBe(2);
      expect(runCli(["key-history-check", p, "--require", "0"]).status).toBe(2);
    },
    CLI_E2E_TIMEOUT_MS * 3,
  );
});
