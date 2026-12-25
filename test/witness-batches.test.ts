// The witness's own record: its batch statements as one chain, what a log remembers of
// them, and the time of the Bitcoin block they end in (docs/spec/witness-log-1.md
// section 4). Keys are made per run; the witness is a list on loopback.

import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { jcsBytes, publicKeyFromPrivate, rfc7638Thumbprint } from "../src/vendor/recorder/index.js";
import { BATCHES_FILE, checkBatches, statementHash, type Signed } from "../src/witness-log/batches.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { ProofKeeper, usableProofs } from "../src/witness-log/proofs.js";
import { LogWriter, openWitnessedLog } from "../src/witness-log/log.js";
import { KnownWitness } from "../src/witness-log/known.js";
import { proofFileFor, type ProofFile, readEvidence } from "../src/witness-log/prooffile.js";
import { chooseWitness, stateDirFor, writeProofState } from "../src/witness-log/state.js";
import { sealedLeaf } from "../src/witness-log/seal.js";
import { LogTree, contentHash, leafHash, tagged } from "../src/witness-log/tree.js";
import type { WitnessReceipt } from "../src/witness.js";

const sha = (b: Buffer) => createHash("sha256").update(b).digest();
const key: KeyObject = generateKeyPairSync("ed25519").privateKey;
const KEY_HEX = Buffer.from((key.export({ format: "jwk" }) as { x: string }).x, "base64url").toString("hex");
const WIT = "witness.test";
const signed = (o: Record<string, string>, k = key): Signed => ({ ...o, signature: sign(null, jcsBytes(o), k).toString("hex") });
const T0 = Date.parse("2026-12-01T00:00:00.000Z");

function statement(n: number, before: Signed | undefined, over: Record<string, string> = {}, k = key): Signed {
  return signed({
    type: "witness.anchor/1", witness: WIT, batch: String(n), tree: "rfc6962-sha256", receipts: "1", root: tagged(sha(Buffer.from(`${n}`))),
    previous_batch_sha256: before === undefined ? "" : statementHash(before), created_at: new Date(T0 + n * 300_000).toISOString(), public_key_id: "key_2026_v1", ...over,
  }, k);
}
function chainOf(n: number, from: readonly Signed[] = [], over: Record<string, string> = {}): Signed[] {
  const out = [...from];
  while (out.length < n) out.push(statement(out.length + 1, out.at(-1), over));
  return out;
}

let list: Signed[];
let gets: number[]; // the `after` of every page asked for
let refuse: () => boolean; // answer 429
let down: boolean;
let server: Server;
let w: KnownWitness;
let root: string;
let proofFor: (r: WitnessReceipt) => unknown;

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wb-"));
  server = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const send = (s: number, b: unknown, h = {}) => void (res.writeHead(s, { "content-type": "application/json", ...h }), res.end(JSON.stringify(b)));
    let body = "";
    req.on("data", (c) => (body += c)).on("end", () => {
      if (u.pathname === "/v1/witness/anchors") {
        const after = Number(u.searchParams.get("after"));
        gets.push(after);
        if (down) return send(500, {});
        if (refuse()) return send(429, { error: "RATE_LIMITED" }, { "retry-after": "60" });
        const rest = list.filter((s) => Number(s["batch"]) > after);
        const page = rest.slice(0, 100);
        return send(200, { anchors: page.map((s) => ({ batch: s, sha256: statementHash(s), ots_status: "complete", bitcoin_heights: [9] })), ...(rest.length > 100 ? { next_after: Number(page.at(-1)!["batch"]) } : {}) });
      }
      if (u.pathname === "/v1/witness/anchor") {
        const r = stored.find((x) => x["count"] === u.searchParams.get("count"))!;
        return send(200, proofFor(r));
      }
      if (u.pathname === "/v1/witness/keys") return send(200, { keys: [], handovers: [] });
      if (req.method === "GET") return send(200, { receipts: stored.filter((r) => r["session_id"] === u.searchParams.get("session_id")) });
      const { checkpoint: c } = JSON.parse(body);
      const r = signed({ type: "witness.checkpoint/1", witness: WIT, received_at: new Date().toISOString(), kid: c.kid, session_id: c.session_id, count: String(c.count), last_entry_hash: c.last_entry_hash, checkpoint_ts: c.ts, checkpoint_sha256: tagged(sha(jcsBytes(c))), fork: "false", public_key_id: "key_2026_v1" });
      stored.push(r);
      send(201, r);
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  w = new KnownWitness(chooseWitness({ url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, key: KEY_HEX, name: WIT }, {})!);
});
afterAll(() => {
  server.close();
  rmSync(root, { recursive: true, force: true });
});
const stored: WitnessReceipt[] = [];
let log: string;
beforeEach(() => {
  list = [];
  gets = [];
  refuse = () => false;
  down = false;
  stored.length = 0;
  log = join(mkdtempSync(join(root, "t-")), "agent.log");
});
const real = globalThis.fetch;
afterEach(() => void (globalThis.fetch = real));

async function run(positional: string[], flags: Record<string, string | true> = {}) {
  let out = "";
  let err = "";
  const code = await runWitnessCli({ positional, flags: new Map(Object.entries({ witness: w.url, "witness-key": KEY_HEX, "witness-name": WIT, ...flags })) }, { out: (t) => void (out += t), err: (t) => void (err += t), stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, out, err };
}

describe("chirindo witness batches", () => {
  it("reads every page and says that it is one chain, with the newest hash to compare", async () => {
    list = chainOf(250);
    const r = await run(["batches"]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("ONE CHAIN: batches 1 to 250");
    expect(r.out).toContain(`Newest: batch 250, ${statementHash(list[249]!)}`);
    expect(gets).toEqual([0, 100, 200]);
    const j = JSON.parse((await run(["batches"], { json: true })).out);
    expect(j).toMatchObject({ verdict: "ONE CHAIN", batches: 250, receipts: 250, head: { batch: 250 } });
  });
  it("waits when told to and asks for the same page again", async () => {
    list = chainOf(150);
    let n = 0;
    refuse = () => ++n % 2 === 0;
    const waits: number[] = [];
    const r = await checkBatches(w, { sleep: async (ms) => void waits.push(ms) });
    expect(r).toMatchObject({ exit: 0, batches: 150 });
    expect(waits).toEqual([60_000]);
    expect(gets).toEqual([0, 100, 100]);
    refuse = () => true;
    expect(await checkBatches(w, { sleep: async () => {} })).toMatchObject({ exit: 3, verdict: "NOT CHECKED" });
  });
  it("finds a gap, a wrong link, a false signature, a time that runs back and a false hash", async () => {
    const good = chainOf(6);
    const bad: [string, Signed[]][] = [
      ["batch 3 is missing", good.filter((_, i) => i !== 2)],
      ["batch 1 is missing", good.slice(1)],
      ["TWO HISTORIES: batch 4 doesn't name the batch 3", [...good.slice(0, 3), statement(4, undefined, { previous_batch_sha256: tagged(sha(Buffer.from("x"))) })]],
      ["batch 1 names a batch before it", [statement(1, undefined, { previous_batch_sha256: tagged(sha(Buffer.from("x"))) })]],
      ["does not verify", [...good.slice(0, 2), statement(3, good[1], {}, generateKeyPairSync("ed25519").privateKey)]],
      ["does not verify", [...good.slice(0, 2), { ...good[2]!, root: good[1]!["root"]! }]],
      ["dated", [...good.slice(0, 2), statement(3, good[1], { created_at: new Date(T0).toISOString() })]],
      ["another witness", [...good.slice(0, 2), statement(3, good[1], { witness: "other.test" })]],
      ["malformed", [...good.slice(0, 2), statement(3, good[1], { created_at: "yesterday" })]],
    ];
    for (const [why, l] of bad) {
      list = l;
      const r = await run(["batches"]);
      expect(r.code, why).toBe(10);
      expect(r.out).toContain(why);
    }
  });
  it("never reads trouble as a chain", async () => {
    expect((await run(["batches"])).out).toContain("NO BATCHES");
    expect(await run(["batches", log])).toMatchObject({ code: 2 });
    down = true;
    expect(await run(["batches"])).toMatchObject({ code: 3 });
  });
});

const MAGIC = Buffer.from("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294", "hex");
const vb = (b: Buffer) => Buffer.concat([Buffer.from([b.length]), b]);
// A timestamp that ends in block 900001, or in none.
function ots(digest: Buffer): { file: string; merkle: string } {
  const m = sha(Buffer.concat([digest, Buffer.from("00", "hex")]));
  const height = Buffer.from([0xa1, 0xf7, 0x36]);
  return { file: Buffer.concat([MAGIC, Buffer.from([1, 8]), digest, Buffer.from([0xf0]), vb(Buffer.from("00", "hex")), Buffer.from([8, 0]), Buffer.from("0588960d73d71901", "hex"), vb(height)]).toString("base64"), merkle: Buffer.from(m).reverse().toString("hex") };
}
function proof(r: WitnessReceipt, b: Signed) {
  return { type: "witness.anchor-proof/1", receipt: r, leaf_index: 0, path: [], batch: b, ots: { status: "complete", proof_base64: ots(sha(jcsBytes(b))).file } };
}
// Batch `n` of `before`'s chain, holding exactly this receipt.
const holding = (r: WitnessReceipt, n: number, before: Signed | undefined, createdAt = Date.now()) =>
  statement(n, before, { root: tagged(leafHash(jcsBytes(r))), created_at: new Date(createdAt).toISOString() });

describe("a log remembers the witness's batches", () => {
  const saved = () => JSON.parse(readFileSync(join(stateDirFor(log), BATCHES_FILE), "utf8")) as { last: Signed; ahead: Signed[]; two_histories?: { statements: Signed[] }; open?: string };
  async function grow(): Promise<WitnessReceipt> {
    writeFileSync(log, (existsSync(log) ? readFileSync(log, "utf8") : "") + "x\n");
    const l = await LogWriter.open({ path: log, witness: { url: w.url, key: KEY_HEX, name: WIT } });
    await l.cover();
    l.close();
    return readEvidence(proofFileFor(log), false).receipts.at(-1)!;
  }
  const said: string[] = [];
  // The proof file as it stands on disk: grow() writes it through a log of its own.
  const add = (o: object) => appendFileSync(proofFileFor(log), JSON.stringify(o) + "\n");
  const file = {
    get receipts() { return existsSync(proofFileFor(log)) ? readEvidence(proofFileFor(log), false).receipts : []; },
    get proofs() { return existsSync(proofFileFor(log)) ? readEvidence(proofFileFor(log), false).proofs : []; },
    addProof: add,
    addStatements: (two: Signed[]) => two.forEach(add),
  } as unknown as ProofFile;
  const keeper = () => new ProofKeeper(stateDirFor(log), w, file, () => true, (t) => void said.push(t));
  // Gets the proof of the newest receipt, which the witness has put into batch n.
  async function prove(k: ProofKeeper, n: number, chain: readonly Signed[] = list): Promise<Signed> {
    const r = await grow();
    const b = holding(r, n, chain[n - 2]);
    proofFor = (x) => proof(x, b);
    writeProofState(stateDirFor(log), { signature: r["signature"]!, askAt: 0 });
    await k.step();
    return b;
  }
  beforeEach(() => void (said.length = 0));

  it("asks only for what is in between, a page at a time, also after a restart", async () => {
    list = chainOf(2);
    let k = keeper();
    list.push(await prove(k, 3));
    await k.step(); // nothing before it is asked for
    expect(gets).toEqual([]);
    expect(saved().last["batch"]).toBe("3");
    list = chainOf(249, list, { created_at: new Date().toISOString() });
    list.push(await prove(k, 250));
    expect(gets).toEqual([]); // the proof was this step's one question
    await k.step();
    expect(gets).toEqual([3]);
    expect(saved()).toMatchObject({ last: { batch: "103" }, ahead: [{ batch: "250" }] });
    k = keeper();
    for (let i = 0; i < 4; i++) await k.step();
    expect(gets).toEqual([3, 103, 203]);
    expect(saved()).toMatchObject({ last: { batch: "250" }, ahead: [] });
    expect(said).toEqual([]);
    expect(await run(["check", log])).toMatchObject({ code: 0 });
    const r = await run(["batches", log]);
    expect(r).toMatchObject({ code: 0 });
    expect(r.out).toContain("Every statement kept beside this log is in it.");
  });
  it("reports two histories plainly, keeps both statements, and `check` is no plain yes any more", async () => {
    list = chainOf(2);
    const k = keeper();
    list.push(await prove(k, 3));
    // The public list has another batch 3, and the next proof comes from that history.
    const mine = list[2]!;
    list = chainOf(9, list.slice(0, 2));
    await prove(k, 10);
    await k.step();
    expect(said).toHaveLength(1);
    expect(said[0]).toContain("TWO HISTORIES: \"batch 4 doesn't name the batch 3 that the witness signed\"");
    expect(saved().two_histories!.statements).toEqual([mine, list[3]]);
    expect(readEvidence(proofFileFor(log), false).statements).toEqual([mine, list[3]]);
    const c = await run(["check", log]);
    expect(c.out).toContain("UNCHANGED");
    expect(c.out).toMatch(/^NOT CHECKED: TWO HISTORIES: batch 4 doesn't name the batch 3/);
    expect(c.code).toBe(4);
    const b = await run(["batches", log]);
    expect(b.code).toBe(10);
    expect(b.out).toContain("the witness signed two different statements as batch 3");
    expect(b.out).toContain(mine["signature"]);
    // Receipts go on all the same, and nothing is asked in vain.
    const before = gets.length;
    await grow();
    await k.step();
    expect(gets.length).toBe(before);
  });
  it("notices the same number with another statement at once, and one that the list leaves out", async () => {
    list = chainOf(2);
    const k = keeper();
    list.push(await prove(k, 3));
    await prove(k, 3);
    expect(said[0]).toContain("two different statements as batch 3");
    rmSync(join(stateDirFor(log), BATCHES_FILE));
    expect((await run(["check", log])).out).not.toContain("WARNING");
    keeper(); // found again in the proofs that were kept
    expect((await run(["check", log])).out).toMatch(/^NOT CHECKED: TWO HISTORIES/);
    // A program that uses the package is told too.
    rmSync(join(stateDirFor(log), BATCHES_FILE));
    const told: string[] = [];
    await (await openWitnessedLog(log, { witness: { url: w.url, key: KEY_HEX, name: WIT }, onNotice: (t) => void told.push(t) })).close();
    expect(told.join()).toContain("WARNING, TWO HISTORIES");
  });
  it("a witness that can't be asked costs nothing: no wait, one question per half hour, and it goes on later", async () => {
    list = chainOf(2);
    const k = keeper();
    list.push(await prove(k, 3));
    list = chainOf(8, list, { created_at: new Date().toISOString() });
    list.push(await prove(k, 9));
    refuse = () => true;
    const t = Date.now();
    await k.step(t);
    await k.step(t + 60_000);
    expect(gets).toEqual([3]);
    expect(Date.now() - t).toBeLessThan(2_000);
    const c = await run(["check", log]);
    expect(c.code).toBe(0);
    expect(c.out).toContain("could not be led back to the ones seen before yet: \"the witness asks to wait\"");
    refuse = () => false;
    await k.step(t + 31 * 60_000);
    expect(saved()).toMatchObject({ last: { batch: "9" } });
    expect(saved().open).toBeUndefined();
  });
  it("a damaged or edited memory is made again from the proofs", async () => {
    list = chainOf(2);
    list.push(await prove(keeper(), 3));
    for (const text of ["{", JSON.stringify({ last: { ...list[2]!, batch: "2" }, ahead: [] })]) {
      writeFileSync(join(stateDirFor(log), BATCHES_FILE), text);
      list = chainOf(4, list.slice(0, 3), { created_at: new Date().toISOString() });
      await prove(keeper(), 5);
      expect(saved()).toMatchObject({ last: { batch: "3" }, ahead: [{ batch: "5" }] });
    }
  });
});

describe("the time of the Bitcoin block", () => {
  it("is taken from the proof for the most entries, and only so many proofs are tried for it", () => {
    const at = (n: number, minute = 0) => signed({ type: "witness.checkpoint/1", witness: WIT, received_at: new Date(1_797_000_000_000 + minute * 60_000).toISOString(), kid: "k", session_id: "s", count: String(n), last_entry_hash: tagged(sha(Buffer.from([n]))) });
    const rs = [at(1), at(2, 9), at(2), at(3), ...Array.from({ length: 100 }, (_, i) => at(4, i))];
    const proofs = rs.map((r) => ({ ...proof(r, holding(r, 1, undefined)), ...(r["count"] === "4" ? { path: ["x"] } : {}) }));
    const best = (some: readonly object[], through: number) => usableProofs(some, rs, w, through).good.map((g) => g.receipt);
    expect(best(proofs, 3)).toEqual([rs[3]]);
    expect(best(proofs, 2)).toEqual([rs[2]]);
    expect(best(proofs.slice(0, 103), 4)).toEqual([rs[3]]);
    expect(best(proofs, 4)).toEqual([]);
  });

  const HOUR = 3_600_000;
  it("is refused when the block is older than what it is said to hold", async () => {
    const k = generateKeyPairSync("ed25519").privateKey;
    const kid = rfc7638Thumbprint(publicKeyFromPrivate(k));
    const received = Date.parse("2026-12-20T12:00:00.000Z");
    const made = received + 5 * 60_000;
    const t = new LogTree();
    const salt = randomBytes(32);
    t.add(sealedLeaf(salt, contentHash(Buffer.from("x"))));
    const session = `wl1-${"a".repeat(42)}A`;
    const r = signed({ type: "witness.checkpoint/1", witness: WIT, received_at: new Date(received).toISOString(), kid, session_id: session, count: "1", last_entry_hash: tagged(t.root()), checkpoint_ts: "", checkpoint_sha256: "", fork: "false", public_key_id: "key_2026_v1" });
    const b = holding(r, 1, undefined, made);
    const doc = { type: "witness.action/1", salt: salt.toString("hex"), entry_text: "x", log_id: `${kid}/${session}`, entry: 1, leaf_hash: tagged(t.leaf(0)), path: [], witness_receipt: r, anchor: proof(r, b) };
    writeFileSync(log + ".json", JSON.stringify(doc));
    const merkle = ots(sha(jcsBytes(b))).merkle;
    const at = async (ms: number) => {
      globalThis.fetch = (async (u: string) => new Response(String(u).endsWith("/keys") ? '{"handovers":[]}' : String(u).includes("/block-height/") ? "ab".repeat(32) : JSON.stringify({ merkle_root: merkle, timestamp: ms / 1000 }))) as typeof fetch;
      return run(["verify", log + ".json"], { bitcoin: true });
    };
    expect(await at(made + 3 * HOUR)).toMatchObject({ code: 0 });
    // A miner's clock may be up to two hours off.
    expect(await at(made - 2 * HOUR)).toMatchObject({ code: 0 });
    const early = await at(made - 2 * HOUR - 1000);
    expect(early.out).toMatch(/^NOT CHECKED: /);
    expect(early.code).toBe(4);
    expect(early.out).toContain("Bitcoin: REFUSED. Block 900001 was mined on 2026-12-20T10:04:59.000Z, before the witness says it made this batch");
    expect((await at(received - 365 * 24 * HOUR)).code).toBe(4);
    expect((await at(made + 49 * HOUR)).out).toContain("DOES NOT SUPPORT THE DATE");
  });
});
