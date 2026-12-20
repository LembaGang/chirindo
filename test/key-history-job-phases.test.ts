// key-history job, save before sign: the observe and witness phases, a lost
// push before and after the witness signs, and the store check the job runs
// before it observes or checkpoints. A "push" here is a copy of the history
// directory to a second directory; a lost push puts the last pushed copy back.
// Local JWKS server and local stub witness (test/witness-stub.ts), so no
// network is used beyond 127.0.0.1. Every key is generated at run time.

import { execFileSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { appendFileSync, cpSync, existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { rfc7638Thumbprint, runInit } from "../src/vendor/recorder/index.js";
import { jwkThumbprint, openKeyHistory, verifyKeyProof, type KeyProofResult, type PublicJwk } from "../src/issuer-records/index.js";
import { checkHistoryPushed, runKeyHistoryJob } from "../src/issuer-records/key-history-job.js";
import { cleanupTmpDir, makeTmpDir } from "./helpers.js";
import { open as openRecords, testClock, witnessCfg, writeToken } from "./issuer-records-helpers.js";
import { startStubWitness, type StubWitness } from "./witness-stub.js";

const dirs: string[] = [];
const stubs: StubWitness[] = [];
const servers: Server[] = [];
afterEach(async () => {
  for (const s of stubs.splice(0)) await s.close().catch(() => {});
  for (const s of servers.splice(0)) await new Promise((r) => s.close(r));
  for (const d of dirs.splice(0)) cleanupTmpDir(d);
});
function tmp(): string {
  const d = makeTmpDir("key-history-phases-");
  dirs.push(d);
  return d;
}
async function stub(): Promise<StubWitness> {
  const s = await startStubWitness();
  stubs.push(s);
  return s;
}
function ecKey(kid: string) {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pub = { ...publicKey.export({ format: "jwk" }), kid, alg: "ES256" } as PublicJwk;
  return { pub, tp: jwkThumbprint(pub) };
}
async function jwksServer() {
  let body = JSON.stringify({ keys: [] });
  const srv = createServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(body);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  servers.push(srv);
  return {
    url: `http://127.0.0.1:${(srv.address() as AddressInfo).port}/.well-known/jwks.json`,
    serve: (keys: unknown[]) => {
      body = JSON.stringify({ keys });
    },
  };
}

// The history directory and its last pushed copy.
class Repo {
  readonly dir = tmp();
  private readonly remote = tmp();
  constructor() {
    runInit({ dir: this.dir });
    this.push();
  }
  push(): void {
    rmSync(this.remote, { recursive: true, force: true });
    cpSync(this.dir, this.remote, { recursive: true });
  }
  losePush(): void {
    rmSync(this.dir, { recursive: true, force: true });
    cpSync(this.remote, this.dir, { recursive: true });
  }
  read(f: string): string {
    const p = join(this.dir, f);
    return existsSync(p) ? readFileSync(p, "utf8") : "";
  }
}

type Mode = "two-phase" | "single-phase";
type Lose = "first-push" | "second-push" | undefined;

// One scheduled run. two-phase: observe, push, witness, push. single-phase:
// the run with no phase (observe and checkpoint in one process), then its one
// push, which carries the records and the receipts together, so losing
// "either" push loses that one push.
async function scheduledRun(repo: Repo, mode: Mode, w: StubWitness, url: string, at: string, lose?: Lose) {
  const clock = testClock(at);
  const base = { dir: repo.dir, witnesses: [witnessCfg(w)], now: clock.now, sleep: async () => {} };
  if (mode === "single-phase") {
    await runKeyHistoryJob({ ...base, urls: [url] });
    if (lose !== undefined) return repo.losePush();
    return repo.push();
  }
  const o = await runKeyHistoryJob({ ...base, phase: "observe", urls: [url] });
  expect(o.ok).toBe(true);
  if (lose === "first-push") return repo.losePush();
  repo.push();
  const r = await runKeyHistoryJob({ ...base, phase: "witness", urls: [] });
  expect(r.ok, JSON.stringify(r)).toBe(true);
  if (lose === "second-push") return repo.losePush();
  repo.push();
}

function sessionsOf(repo: Repo): Set<string> {
  return new Set(
    repo
      .read("sessions.jsonl")
      .split("\n")
      .filter((l) => l.trim())
      .map((l) => (JSON.parse(l) as { session_id: string }).session_id),
  );
}

// Every (session, count) the witness signed has one head, none is flagged as
// a fork, and every session it signed is one the repository holds.
function witnessForks(w: StubWitness, repo: Repo): string[] {
  const out: string[] = [];
  const byCount = new Map<string, Set<string>>();
  for (const r of w.rows) {
    const k = `${r["session_id"]}#${r["count"]}`;
    const s = byCount.get(k) ?? new Set<string>();
    s.add(r["last_entry_hash"]!);
    byCount.set(k, s);
    if (r["fork"] === "true") out.push(`${k} flagged fork`);
  }
  for (const [k, s] of byCount) if (s.size > 1) out.push(`${k} has ${s.size} heads`);
  const held = sessionsOf(repo);
  for (const r of w.rows) if (!held.has(r["session_id"]!)) out.push(`session ${r["session_id"]} is not in the repository`);
  return out;
}

async function proofOf(repo: Repo, w: StubWitness, url: string, thumbprint: string, at: string): Promise<KeyProofResult> {
  const h = openKeyHistory({ dir: repo.dir, witnesses: [witnessCfg(w)], requireIdentity: true });
  try {
    expect(h.checkStore()).toEqual({ ok: true, problems: [] });
    const p = h.proveKey({ url, thumbprint, at });
    return await verifyKeyProof(p, {
      witnessKeys: [{ name: "stub.invalid", publicKeyHex: w.publicKeyHex, baseUrl: w.url }],
      observerKeyThumbprint: rfc7638Thumbprint(h.publicKey),
    });
  } finally {
    await h.close({ checkpoint: false });
  }
}

// The shared opening: a run at 06:00 pushed in full with key set {A}, then
// the issuer adds B and the 12:00 run loses a push.
async function scenario(mode: Mode, lose: "first-push" | "second-push") {
  const w = await stub();
  const js = await jwksServer();
  const repo = new Repo();
  const A = ecKey("a-1");
  const B = ecKey("b-1");
  js.serve([A.pub]);
  await scheduledRun(repo, mode, w, js.url, "2026-12-21T06:00:00.000Z");
  const rowsBefore = w.rows.length;
  js.serve([A.pub, B.pub]);
  const recordsBefore = repo.read("records.jsonl");
  await scheduledRun(repo, mode, w, js.url, "2026-12-21T12:00:00.000Z", lose);
  return { w, js, repo, A, B, rowsBefore, recordsBefore };
}

describe("key-history job: phases", () => {
  it("(a) phase observe sends no checkpoint, even with unwitnessed heads and a new UTC day, and needs no account key", async () => {
    const w = await stub();
    const js = await jwksServer();
    const repo = new Repo();
    for (const [d, kid] of [["21", "k1"], ["22", "k2"], ["23", "k3"]] as const) {
      js.serve([ecKey(kid).pub]);
      const clock = testClock(`2026-12-${d}T06:00:00.000Z`);
      const r = await runKeyHistoryJob({ dir: repo.dir, phase: "observe", urls: [js.url], witnesses: [witnessCfg(w)], now: clock.now });
      expect(r).toMatchObject({ phase: "observe", ok: true, urls: [{ ok: true, written: "keyset" }] });
      expect(r.witnesses[0]!.covered).toBe(false);
    }
    expect(w.posts).toBe(0);
    expect(w.rows.length).toBe(0);
    expect(repo.read("receipts.jsonl")).toBe("");
    expect(sessionsOf(repo).size).toBe(3);
    // The witness phase then covers all three days' heads.
    const r = await runKeyHistoryJob({ dir: repo.dir, phase: "witness", urls: [], witnesses: [witnessCfg(w)], now: testClock("2026-12-23T06:10:00.000Z").now });
    expect(r).toMatchObject({ phase: "witness", ok: true, urls: [] });
    expect(w.posts).toBe(3);
    expect(witnessForks(w, repo)).toEqual([]);
  });

  it("(b) observe then witness gives the same verifiable history as the combined run", async () => {
    const w = await stub();
    const js = await jwksServer();
    const A = ecKey("a-1");
    const B = ecKey("b-1");
    const shape = (repo: Repo) =>
      repo
        .read("records.jsonl")
        .split("\n")
        .filter((l) => l.trim())
        .map((l) => {
          const s = JSON.parse(l) as { count: number; record: Record<string, unknown> };
          return { count: s.count, record: s.record };
        });
    const results: { repo: Repo; rows: number }[] = [];
    for (const mode of ["single-phase", "two-phase"] as const) {
      const repo = new Repo();
      const rows0 = w.rows.length;
      js.serve([A.pub]);
      await scheduledRun(repo, mode, w, js.url, "2026-12-21T06:00:00.000Z");
      js.serve([A.pub, B.pub]);
      await scheduledRun(repo, mode, w, js.url, "2026-12-22T06:00:00.000Z");
      results.push({ repo, rows: w.rows.length - rows0 });
      for (const [tp, at] of [
        [A.tp, "2026-12-21T12:00:00.000Z"],
        [B.tp, "2026-12-22T12:00:00.000Z"],
      ] as const) {
        const v = await proofOf(repo, w, js.url, tp, at);
        expect(v.verdict, `${mode}: ${JSON.stringify(v.checks)}`).toBe("OK");
      }
    }
    // Same records (type, url, fetchedAt, setHash, added, removed, link
    // fields aside from session ids), same number of witnessed heads.
    const norm = (repo: Repo) =>
      shape(repo).map(({ count, record }) =>
        record["type"] === "link" ? { count, type: "link", prev_count: record["prev_count"] } : { count, record },
      );
    expect(norm(results[1]!.repo)).toEqual(norm(results[0]!.repo));
    expect(results[1]!.rows).toBe(results[0]!.rows);
    expect(witnessForks(w, results[0]!.repo).filter((p) => !p.includes("not in the repository"))).toEqual([]);
  });

  it("(c) the push after observe is lost: nothing was signed, the rerun witnesses its own records, no fork, the proof verifies online", async () => {
    const { w, js, repo, B, rowsBefore, recordsBefore } = await scenario("two-phase", "first-push");
    expect(w.rows.length).toBe(rowsBefore);
    expect(repo.read("records.jsonl")).toBe(recordsBefore);
    await scheduledRun(repo, "two-phase", w, js.url, "2026-12-21T12:30:00.000Z");
    expect(witnessForks(w, repo)).toEqual([]);
    const v = await proofOf(repo, w, js.url, B.tp, "2026-12-21T12:45:00.000Z");
    expect(v.verdict, JSON.stringify(v.checks)).toBe("OK");
    expect(v.before?.in_set).toBe(true);
  });

  it("(d) the push after witness is lost: the next witness phase gets the same receipts back (HTTP 200), no fork, the proof verifies online", async () => {
    const { w, js, repo, B, rowsBefore } = await scenario("two-phase", "second-push");
    // The witness signed the 12:00 head; the repository has the head and no receipt.
    expect(w.rows.length).toBe(rowsBefore + 1);
    const signed = w.rows[w.rows.length - 1]!;
    expect(repo.read("records.jsonl")).toContain(signed["last_entry_hash"]!);
    expect(repo.read("receipts.jsonl")).not.toContain(signed["last_entry_hash"]!);
    // The next witness phase alone.
    const clock = testClock("2026-12-21T12:30:00.000Z");
    const r = await runKeyHistoryJob({ dir: repo.dir, phase: "witness", urls: [], witnesses: [witnessCfg(w)], now: clock.now });
    expect(r.ok).toBe(true);
    repo.push();
    expect(w.rows.length).toBe(rowsBefore + 1); // no new row
    expect(w.postReplies[w.postReplies.length - 1]!.status).toBe(200);
    const kept = repo
      .read("receipts.jsonl")
      .split("\n")
      .filter((l) => l.trim())
      .map((l) => (JSON.parse(l) as { receipt: Record<string, string> }).receipt);
    expect(kept[kept.length - 1]).toEqual(signed); // the receipt the witness first stored
    expect(witnessForks(w, repo)).toEqual([]);
    const v = await proofOf(repo, w, js.url, B.tp, "2026-12-21T12:45:00.000Z");
    expect(v.verdict, JSON.stringify(v.checks)).toBe("OK");
  });

  // Why the phases exist: the same two scenarios with the single-phase run,
  // whose one push carries the records and the receipts together.
  it.each(["first-push", "second-push"] as const)(
    "the single-phase run with its push lost (%s) leaves the witness with a fork the online check reports",
    async (lose) => {
      const { w, js, repo, B } = await scenario("single-phase", lose);
      await scheduledRun(repo, "single-phase", w, js.url, "2026-12-21T12:30:00.000Z");
      expect(witnessForks(w, repo)).toContain(`${w.rows[w.rows.length - 1]!["session_id"]}#2 has 2 heads`);
      const v = await proofOf(repo, w, js.url, B.tp, "2026-12-21T12:45:00.000Z");
      expect(v.verdict).toBe("FAIL");
      expect(v.checks.find((c) => c.id === "receipt-completeness")?.detail).toMatch(/fork at count 2/);
    },
  );

  it("refuses a URL in phase witness, no URL in phase observe, and an unknown phase", async () => {
    const w = await stub();
    const repo = new Repo();
    const base = { dir: repo.dir, witnesses: [witnessCfg(w)] };
    await expect(runKeyHistoryJob({ ...base, phase: "witness", urls: ["https://issuer.example.net/jwks.json"] })).rejects.toThrow(/give no URL/);
    await expect(runKeyHistoryJob({ ...base, phase: "observe", urls: [] })).rejects.toThrow(/at least one URL/);
    await expect(runKeyHistoryJob({ ...base, phase: "nope" as "both", urls: [] })).rejects.toThrow(/phase must be/);
    expect(w.posts).toBe(0);
  });
});

describe("key-history job: the store check", () => {
  // A history observed twice (two days), witnessed, then broken one way.
  async function witnessed() {
    const w = await stub();
    const js = await jwksServer();
    const repo = new Repo();
    js.serve([ecKey("a").pub]);
    await scheduledRun(repo, "two-phase", w, js.url, "2026-12-21T06:00:00.000Z");
    js.serve([ecKey("b").pub]);
    await runKeyHistoryJob({ dir: repo.dir, phase: "observe", urls: [js.url], witnesses: [witnessCfg(w)], now: testClock("2026-12-22T06:00:00.000Z").now });
    const posts = w.posts;
    const refuse = async (re: RegExp) => {
      for (const phase of ["witness", "observe"] as const) {
        await expect(
          runKeyHistoryJob({ dir: repo.dir, phase, urls: phase === "witness" ? [] : [js.url], witnesses: [witnessCfg(w)], now: testClock("2026-12-22T07:00:00.000Z").now }),
        ).rejects.toThrow(re);
      }
      expect(w.posts).toBe(posts);
    };
    const lines = (f: string) => repo.read(f).split("\n").filter((l) => l.trim());
    return { w, js, repo, refuse, lines };
  }

  it("passes a whole history", async () => {
    const { repo, w } = await witnessed();
    const h = openKeyHistory({ dir: repo.dir, witnesses: [witnessCfg(w)], requireIdentity: true });
    expect(h.checkStore()).toEqual({ ok: true, problems: [] });
    await h.close({ checkpoint: false });
  });

  it("refuses, sending nothing, a stored receipt for a head the chain on disk does not hold", async () => {
    const { repo, lines, refuse } = await witnessed();
    const r = JSON.parse(lines("receipts.jsonl")[0]!) as { witness: string; receipt: Record<string, string> };
    appendFileSync(join(repo.dir, "receipts.jsonl"), JSON.stringify({ ...r, receipt: { ...r.receipt, count: "9" } }) + "\n");
    await refuse(/beyond the chain on disk/);
    writeFileSync(join(repo.dir, "receipts.jsonl"), JSON.stringify({ ...r, receipt: { ...r.receipt, last_entry_hash: "sha256:" + "0".repeat(64) } }) + "\n");
    await refuse(/the witness signed sha256:0{64}/);
  });

  it("refuses a records.jsonl line left out, an edited chain entry, a chain file for no session, and another observer", async () => {
    const { w, js, repo, lines, refuse } = await witnessed();
    const rec = lines("records.jsonl");
    writeFileSync(join(repo.dir, "records.jsonl"), rec.slice(0, -1).join("\n") + "\n");
    await refuse(/records\.jsonl holds/);
    writeFileSync(join(repo.dir, "records.jsonl"), rec.join("\n") + "\n");

    const sid = (JSON.parse(rec[0]!) as { session_id: string }).session_id;
    const chainPath = join(repo.dir, "chains", `${sid}.jsonl`);
    const chain = readFileSync(chainPath, "utf8");
    writeFileSync(chainPath, chain.replace(/"ts":"2026-12-21T06/, '"ts":"2026-12-21T05'));
    await refuse(/signature does not verify/);
    writeFileSync(chainPath, chain);

    writeFileSync(join(repo.dir, "chains", "00000000-0000-4000-8000-000000000000.jsonl"), "");
    await refuse(/belongs to no session/);
    rmSync(join(repo.dir, "chains", "00000000-0000-4000-8000-000000000000.jsonl"));

    await expect(
      runKeyHistoryJob({ dir: repo.dir, phase: "witness", urls: [], observer: "urn:example:another-observer", witnesses: [witnessCfg(w)] }),
    ).rejects.toThrow(/is not urn:example:another-observer/);
    // Put back whole, it passes again.
    const ok = await runKeyHistoryJob({ dir: repo.dir, phase: "witness", urls: [], witnesses: [witnessCfg(w)], now: testClock("2026-12-22T08:00:00.000Z").now });
    expect(ok.ok).toBe(true);
    void js;
  });
});

describe("key-history job: checkHistoryPushed (the script's guard before phase witness)", () => {
  it("names a directory outside git, uncommitted observations, and a commit not pushed; passes once pushed", () => {
    const git = (cwd: string, ...args: string[]) =>
      execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "push.negotiate=false", ...args], { cwd, encoding: "utf8" });
    const outside = tmp();
    expect(checkHistoryPushed(outside)[0]).toMatch(/not inside a git work tree/);

    const bare = tmp();
    git(bare, "init", "--bare", "-q");
    const work = tmp();
    git(work, "init", "-q");
    git(work, "remote", "add", "origin", bare);
    writeFileSync(join(work, "README"), "x\n");
    git(work, "add", "README");
    git(work, "commit", "-q", "-m", "first");
    git(work, "push", "-q", "origin", "HEAD:refs/heads/main");
    git(work, "fetch", "-q", "origin");
    const hist = join(work, "history");
    runInit({ dir: hist });
    expect(checkHistoryPushed(hist).join("; ")).toMatch(/not committed/);
    git(work, "add", "history");
    git(work, "commit", "-q", "-m", "observe");
    expect(checkHistoryPushed(hist).join("; ")).toMatch(/not pushed/);
    git(work, "push", "-q", "origin", "HEAD:refs/heads/main");
    git(work, "fetch", "-q", "origin");
    expect(checkHistoryPushed(hist)).toEqual([]);
  });
});

describe("issuer records: checkpointNow while a round is finishing", () => {
  // A call that lands after the running round's loop last read its "again"
  // flag, but before the round's promise settled, used to get back that
  // promise and no round for its own head. The new UTC day's first
  // append starts a round for the closed session; a close() a few microtask
  // ticks later must still cover the new session's head, at every tick.
  it("close() covers the new session's head whatever microtask tick it lands on", async () => {
    const w = await stub();
    for (let ticks = 0; ticks <= 12; ticks++) {
      const clock = testClock("2026-12-21T06:00:00.000Z");
      const h = openRecords(tmp(), [w], clock);
      writeToken(h, `day1-${ticks}`, []);
      await h.checkpointNow();
      clock.jump("2026-12-22T06:00:00.000Z");
      writeToken(h, `day2-${ticks}`, []);
      for (let i = 0; i < ticks; i++) await Promise.resolve();
      await h.close();
      const st = h.status();
      expect(st.witnesses[0]!.unwitnessed, `ticks ${ticks}`).toEqual([]);
    }
  });
});
