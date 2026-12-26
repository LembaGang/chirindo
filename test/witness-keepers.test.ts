// Two keepers for one log: the witness, and proofs in TrustNotch's published format
// 1. No whole real TrustNotch proof is published, so whole ones here are signed with a
// key made for the run; the leaf is checked against the example in their docs.

import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { appendFileSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { startReferenceWitness, type RunningWitness } from "../src/reference-witness/node.js";
import { MAX_SIGNED } from "../src/witness-log/files.js";
import { type KeepersRequest, checkKeepers, readProofs, readTrustNotch, trustNotchFault, trustNotchLeaf, trustNotchPayloadHash } from "../src/witness-log/keepers.js";
import { LogWriter, openWitnessedLog } from "../src/witness-log/log.js";
import { LogTree } from "../src/witness-log/tree.js";

let root: string;
let rw: RunningWitness;
let opts: { url: string; key: string; name: string };
let log: string;
const k = generateKeyPairSync("ed25519").privateKey;
const keys = { 9: Buffer.from((k.export({ format: "jwk" }) as { x: string }).x, "base64url").toString("hex") };
const account = "01a015d6-69e4-7100-9731-db878bda2336";

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wk-"));
  rw = await startReferenceWitness({ port: 0, dir: join(root, "w"), name: "witness.test" });
  const j = (await (await fetch(`${rw.url}/v5/keys`)).json()) as { keys: { public_key: string }[] };
  opts = { url: rw.url, key: j.keys[0]!.public_key, name: "witness.test" };
});
afterAll(async () => {
  await rw.close();
  rmSync(root, { recursive: true, force: true });
});
beforeEach(() => void (log = join(mkdtempSync(join(root, "t-")), "agent.log")));

const sha = (x: string) => createHash("sha256").update(x, "utf8").digest("hex");
let n = 0;
// What POST /v1/logs answers, and the whole proof for it.
const at = (ms = 0) => new Date(Date.now() + ms).toISOString().replace("Z", "000Z");
function trustNotch(contentHash: string, others = 0, createdAt = at()) {
  const e = { id: `01a015d7-2d97-74d2-9d02-${String(++n).padStart(12, "0")}`, account, contentHash, createdAt };
  const leaf = trustNotchLeaf(e);
  const sig = sign(null, leaf, k);
  const t = new LogTree();
  t.add(leaf);
  for (let i = 0; i < others; i++) t.add(createHash("sha256").update(String(i)).digest());
  return {
    answer: { id: e.id, content_hash: contentHash, created_at: e.createdAt, receipt_signature: sig.toString("base64"), receipt_key_id: 9 },
    proof: {
      version: { proof_format: 1, leaf_format: 1 },
      entry: { id: e.id, account_id: account, content_hash: contentHash, created_at: e.createdAt },
      leaf_hash: leaf.toString("hex"),
      receipt: { signature: sig.toString("hex"), key_id: 9 },
      inclusion: { leaf_index: 0, tree_size: t.size, merkle_root: t.root().toString("hex"), audit_path: t.path(0, t.size).map((b) => b.toString("hex")) },
      anchor: { ots_status: "pending", bitcoin_block_height: null, bitcoin_block_hash: null, bitcoin_tx_id: null, confirmations: 0, ots_proof: null },
    },
  };
}

async function record(actions: unknown[]) {
  const l = await openWitnessedLog(log, { witness: opts });
  const out = await Promise.all(actions.map((a) => l.record(a)));
  await l.close();
  return out;
}

describe("TrustNotch's format", () => {
  it("gives the leaf that their docs print", () => {
    // https://trustnotch.com/docs/ section 3, read on 22 December 2026.
    const leaf = trustNotchLeaf({ id: "01a015d7-2d97-74d2-9d02-b268349a9c56", account, contentHash: ["eb3bca757a55f2d2c8640195882504a8", "62e1e11c9f3fb399fce74e2893a825d8"].join(""), createdAt: "2026-08-18T17:06:58.582994Z" });
    expect(leaf.toString("hex").startsWith("b78311af2fc8d109113e9996d880653b")).toBe(true);
  });
  it("refuses every alteration", () => {
    const { proof, answer } = trustNotch(sha("x"), 6);
    expect(trustNotchFault(readTrustNotch(proof)!, keys)).toBeNull();
    expect(trustNotchFault({ ...readTrustNotch(answer)!, account }, keys)).toBeNull();
    expect(trustNotchFault(readTrustNotch(answer)!, keys)).toMatch(/account/);
    expect(trustNotchFault(readTrustNotch(proof)!)).toMatch(/doesn't know/); // their real key
    const bad = (f: (p: typeof proof) => void) => {
      const p = structuredClone(proof);
      f(p);
      return trustNotchFault(readTrustNotch(p)!, keys);
    };
    expect(bad((p) => (p.entry.content_hash = sha("y")))).toMatch(/signature/);
    expect(bad((p) => (p.entry.created_at = "2026-12-22T17:06:58.582995Z"))).toMatch(/signature/);
    expect(bad((p) => (p.entry.created_at = "2026-12-22T17:06:58Z"))).toMatch(/malformed/);
    expect(bad((p) => (p.entry.id = p.entry.id.toUpperCase()))).toMatch(/malformed/);
    expect(bad((p) => (p.inclusion.leaf_index = 1))).toMatch(/not in the batch/);
    expect(bad((p) => p.inclusion.audit_path.pop())).toMatch(/not in the batch/);
    expect(() => readTrustNotch({ ...proof, version: { proof_format: 2, leaf_format: 1 } })).toThrow(/format/);
  });
  it("only so many receipts and entries are compared, and what the witness shows is said all the same", async () => {
    await written([{ a: 1 }]);
    const path = `${log}.proofs`;
    const row = (p: object) => `${JSON.stringify(p)}\n`;
    writeFileSync(path, row({ ...trustNotch(sha("x")).answer, receipt_signature: "x" }).repeat(MAX_SIGNED + 1));
    const run = () => checkKeepers({ paths: [log], witness: opts, proofs: path, account, keys });
    expect(await run()).toMatchObject({ exit: 4, text: expect.stringMatching(new RegExp(`^NOT CHECKED: there are more than ${MAX_SIGNED} TrustNotch receipts\\.[^]*UNCHANGED`)) });
    writeFileSync(path, row(trustNotch(sha("x")).proof));
    const long = Buffer.alloc(16 << 20, "y");
    for (let i = 0; i < 9; i++) appendFileSync(log, Buffer.concat([long, Buffer.from("\n")]));
    expect(await run()).toMatchObject({ exit: 4, text: expect.stringMatching(/^NOT CHECKED: there are more than 128 MB of entries to compare with TrustNotch's receipts\.[^]*UNCHANGED/) });
  }, 60_000);
  it("a large file of proofs is read line by line", () => {
    const { proof } = trustNotch(sha("x"), 1);
    const path = `${log}.proofs`;
    const row = JSON.stringify({ ...proof, note: "y".repeat(1_000_000) });
    for (const [text, limits, n] of [[row, true, 1], [JSON.stringify([proof, proof]), true, 2], [`${row}\n`.repeat(40), true, 40], [`[${row}${`,${row}`.repeat(39)}]`, false, 40]] as const) {
      writeFileSync(path, text);
      expect([...readProofs(path, limits)]).toHaveLength(n);
    }
    expect(() => [...readProofs(path)]).toThrow(/number 1 in .* is not a TrustNotch proof/);
  });
  it("hashes a payload as Python's json.dumps(sort_keys, no spaces, ensure_ascii=False) does", () => {
    // Computed with Python 3 for these payloads.
    expect(trustNotchPayloadHash('{"payload":1,"b":[true,null,"é\\u0001\\"/"],"a":{"z":-3,"y":""}}')).toBe("f45f2c39b16710f6215b21b857b7ed5159a15fed8c3f5a383deb8511a7695d53");
    expect(trustNotchPayloadHash('{"\\ud83d\\ude00":1,"\\uffee":2,"a":3}')).toBe("b6348bfd7a385552ebb887798bba67c54243e4e939821a72416f1a3b9f25e86e");
    expect(trustNotchPayloadHash('{"amount":49.00}')).toBeUndefined();
    expect(trustNotchPayloadHash('{"amount":"49.00"}')).toBe(sha('{"amount":"49.00"}'));
    expect(trustNotchPayloadHash('{"n":12345678901234567890}')).toBeUndefined();
  });
});

async function ids(p: string): Promise<string> {
  const l = await LogWriter.open({ path: p, witness: opts });
  l.close();
  return l.logId;
}

// A log that another program writes.
async function written(entries: unknown[]): Promise<void> {
  writeFileSync(log, entries.map((e) => JSON.stringify(e) + "\n").join(""));
  const l = await LogWriter.open({ path: log, witness: opts });
  await l.cover();
  l.close();
}

describe("two keepers for one log", () => {
  it("says so only when both vouch for every entry", async () => {
    await written([{ step: 1, refund: "R-1" }, { refund: "R-2" }, "words"]);
    // One sent as the line's hash, one as its payload, one as the hash of the words.
    const proofs = [trustNotch(sha('{"step":1,"refund":"R-1"}')), trustNotch(sha('{"refund":"R-2"}'), 3), trustNotch(sha('"words"'))].map((t) => t.proof);
    const file = log + ".proofs";
    writeFileSync(file, proofs.map((p) => JSON.stringify(p)).join("\n"));
    const all = await checkKeepers({ paths: [log], witness: opts, proofs: file, keys });
    expect(all).toMatchObject({ exit: 0, both: [1, 2, 3], strays: [] });
    expect(all.text).toContain("TWO KEEPERS: ");
    expect(all.text).toContain("Whether the two are separate is for you to judge");
    writeFileSync(file, JSON.stringify(proofs.slice(0, 2)));
    const some = await checkKeepers({ paths: [log], witness: opts, proofs: file, keys });
    expect(some).toMatchObject({ exit: 5, both: [1, 2], witnessOnly: [3] });
    expect(some.text).toContain("TWO KEEPERS FOR SOME");
    expect((await checkKeepers({ paths: [log], witness: opts, keys })).text).toContain("NOT TWO KEEPERS");
  });
  it("names an entry TrustNotch has and the log doesn't, and a changed log", async () => {
    const got = await record(["a", "b"]);
    const file = log + ".proofs";
    writeFileSync(file, JSON.stringify([...got.map((g) => trustNotch(sha(g.line)).proof), trustNotch(sha("left out")).proof]));
    const r = await checkKeepers({ paths: [log], witness: opts, proofs: file, keys });
    expect(r).toMatchObject({ exit: 5, both: [1, 2] });
    expect(r.strays).toHaveLength(1);
    writeFileSync(log, got[0]!.line + "\n" + got[1]!.line.replace('"b"', '"B"') + "\n");
    const c = await checkKeepers({ paths: [log], witness: opts, proofs: file, keys });
    expect(c).toMatchObject({ exit: 10, both: [], trustNotchOnly: [1], neither: [2] });
  });
  it("a log that keeps the payload beside TrustNotch's answer needs no other file", async () => {
    const payload = { tool: "refund", id: "R-1" };
    await written([{ payload, trustnotch: trustNotch(sha('{"id":"R-1","tool":"refund"}')).answer }]);
    const r = await checkKeepers({ paths: [log], witness: opts, account, keys });
    expect(r).toMatchObject({ exit: 0, both: [1], payloadOnly: [] });
    expect(r.text).toContain(`TrustNotch account: ${account}`);
    const none = await checkKeepers({ paths: [log], witness: opts, keys });
    expect(none).toMatchObject({ exit: 5, both: [] });
    expect(none.text).toContain("--trustnotch-account");
  });
  it("never counts a receipt for less than the entry, twice, for another account or for unread content", async () => {
    const file = log + ".proofs";
    const ok = trustNotch(sha('"ok"')).proof;
    const hello = trustNotch(sha("hello")).answer;
    const got = await record([{ refund: "R-1", amount: "999999", status: "ok" }, { a: 1, t: hello }, { b: 1, t: hello }, "same"]);
    writeFileSync(file, JSON.stringify([ok]));
    const r = await checkKeepers({ paths: [log], witness: opts, proofs: file, account, keys });
    expect(r).toMatchObject({ exit: 5, both: [], witnessOnly: [1, 3, 4], unmatched: [2] });
    expect(r.strays).toEqual([ok.entry.id]);
    // One receipt, two equal lines.
    writeFileSync(log + "2", "x\nx\n");
    const l = await openWitnessedLog(log + "2", { witness: opts });
    await l.record("more");
    await l.close();
    writeFileSync(file, JSON.stringify([trustNotch(sha("x")).proof]));
    expect(await checkKeepers({ paths: [log + "2"], witness: opts, proofs: file, keys })).toMatchObject({ both: [1], witnessOnly: [2, 3] });
    writeFileSync(file, JSON.stringify([trustNotch(sha(got[3]!.line)).proof]));
    const other = await checkKeepers({ paths: [log], witness: opts, proofs: file, account: account.replace("01a0", "01a1"), keys });
    expect(other.both).toEqual([]);
    expect(other.text).toContain("for another TrustNotch account");
  });
  it("says payload only when TrustNotch saw only part of an entry, and names the rest", async () => {
    const ok = () => trustNotch(sha('"ok"')).answer;
    const odd = { ...ok(), amount: "1000000.00" };
    await written([
      { payload: "ok", amount: "1000000.00", to: "someone", trustnotch: ok() },
      { action: "ok", time: "2020-01-01T00:00:00Z", trustnotch: ok() },
      { action: { payload: "ok", amount: "9" }, nonce: "x", trustnotch: ok() },
      { payload: "ok", trustnotch: odd },
      { payload: "ok", trustnotch: ok() },
    ]);
    const r = await checkKeepers({ paths: [log], witness: opts, account, keys });
    expect(r).toMatchObject({
      exit: 5,
      both: [5],
      payloadOnly: [
        { entry: 1, unseen: ["amount", "to"] },
        { entry: 2, unseen: ["time"] },
        { entry: 3, unseen: ["nonce", "action.amount"] },
        { entry: 4, unseen: ["trustnotch.amount"] },
      ],
    });
    expect(r.text).toContain('Payload only: entries 1 to 4. TrustNotch never saw "amount", "to" (entry 1)');
    await record([{ payload: "ok", trustnotch: ok() }]); // the time and the nonce are the log's own
    expect((await checkKeepers({ paths: [log], witness: opts, account, keys })).payloadOnly.at(-1)).toEqual({ entry: 6, unseen: ["time", "nonce"] });
  });
  it("is never a yes while entries in older files are unchecked", async () => {
    await written([{ n: 1 }, { n: 2 }]);
    const l = await LogWriter.open({ path: log, witness: opts });
    renameSync(log, log + ".1");
    writeFileSync(log, JSON.stringify({ payload: "ok", trustnotch: trustNotch(sha('"ok"')).answer }) + "\n");
    l.readNew(0);
    await l.cover();
    l.close();
    const r = await checkKeepers({ paths: [log], witness: opts, account, keys });
    expect(r).toMatchObject({ exit: 11, both: [3], notGiven: 2 });
    expect(r.text).toContain("TWO KEEPERS FOR SOME");
    expect(r.text).toContain("NOT CHECKED: entries 1 to 2 are in older files that were not given");
    const whole = await checkKeepers({ paths: [log + ".1", log], witness: opts, account, keys });
    expect(whole).toMatchObject({ exit: 5, both: [3], witnessOnly: [1, 2], notGiven: 0 });
  });
  it("prints TrustNotch's dates and counts none that can't be right", async () => {
    const DAY = 86_400_000;
    const file = log + ".proofs";
    const give = (...t: ReturnType<typeof trustNotch>[]) => writeFileSync(file, JSON.stringify(t.map((x) => x.proof)));
    const [first] = await record([{ step: "a" }]);
    const good = trustNotch(sha(first!.line));
    give(good);
    const ok = await checkKeepers({ paths: [log], witness: opts, proofs: file, keys });
    expect(ok.exit).toBe(0);
    expect(ok.text).toContain(`Its date: ${good.proof.entry.created_at}`);
    give(trustNotch(sha(first!.line), 0, at(2 * DAY)));
    const future = await checkKeepers({ paths: [log], witness: opts, proofs: file, keys });
    expect(future).toMatchObject({ exit: 5, both: [], witnessOnly: [1] });
    expect(future.text).toContain("which is in the future");
    give(trustNotch(sha(first!.line), 0, at(-DAY)));
    const older = await checkKeepers({ paths: [log], witness: opts, proofs: file, keys });
    expect(older).toMatchObject({ exit: 5, both: [], misdated: [1] });
    expect(older.text).toContain("says it was made on");
    // The second "ok" can't rest on a receipt from long before the log held it.
    writeFileSync(log + "2", "ok\n");
    for (const more of ["", "ok\n"]) {
      writeFileSync(log + "2", readFileSync(log + "2", "utf8") + more);
      const l = await LogWriter.open({ path: log + "2", witness: opts });
      await l.cover();
      l.close();
    }
    const old = trustNotch(sha("ok"), 0, at(-2 * DAY));
    const id = await ids(log + "2");
    give(old, trustNotch(sha("ok"), 0, at(-DAY)));
    for (const auditor of [{}, { id }]) {
      const r = await checkKeepers({ paths: [log + "2"], witness: opts, proofs: file, keys, ...auditor });
      expect(r).toMatchObject({ exit: 5, both: [1], misdated: [2] });
      expect(r.text).toContain("for an earlier entry that said the same");
    }
    give(old, trustNotch(sha("ok")));
    expect(await checkKeepers({ paths: [log + "2"], witness: opts, proofs: file, keys })).toMatchObject({ exit: 0, both: [1, 2] });
  });
  it("goes on past anything crafted in the log or the proofs", async () => {
    const file = log + ".proofs";
    const deep = "[".repeat(20_000) + "]".repeat(20_000);
    writeFileSync(log, [`{"payload":${deep}}`, `{"a":"${"x".repeat(3_000_000)}"}`, '{"version":{"proof_format":2,"leaf_format":1},"entry":{"content_hash":"x"},"receipt":{}}', '{"amount":"1","amount":"2"}', "fine"].join("\n") + "\n");
    const l = await openWitnessedLog(log, { witness: opts });
    await l.record("end");
    await l.close();
    const broken = trustNotch(sha("fine")).proof as Record<string, any>;
    broken["anchor"].ots_proof = "00ff";
    writeFileSync(file, JSON.stringify([broken, trustNotch(sha("fine")).proof, trustNotch(sha('{"amount":"2"}')).proof]));
    const r = await checkKeepers({ paths: [log], witness: opts, proofs: file, keys });
    expect(r.both).toEqual([5]);
    expect(r.text).toContain("NOT USED");
    writeFileSync(log, readFileSync(log, "utf8") + "unfinished");
    writeFileSync(file, "[]");
    expect((await checkKeepers({ paths: [log], witness: opts, proofs: file, keys })).text).toContain("more text after the last entry");
  });

  it("is a plain yes only when nothing at all is left open", async () => {
    const got = await record(["a", "b"]);
    const file = log + ".proofs";
    const good = got.map((g) => trustNotch(sha(g.line)).proof);
    const ask = async (proofs: object[], over: Partial<KeepersRequest> = {}) => {
      writeFileSync(file, JSON.stringify(proofs));
      return checkKeepers({ paths: [log], witness: opts, proofs: file, keys, ...over });
    };
    expect(await ask(good)).toMatchObject({ exit: 0, verdict: "TWO KEEPERS" });
    // One TrustNotch receipt more that can't be used.
    const spoilt = trustNotch(sha("x")).proof;
    spoilt.receipt.signature = "00".repeat(64);
    const bad = await ask([...good, spoilt]);
    expect(bad).toMatchObject({ exit: 5, both: [1, 2] });
    expect(bad.text).toContain("NOT USED");
    // The witness can't be asked, so its dates aren't known either.
    const gone = await ask(good, { witness: { ...opts, url: "http://127.0.0.1:1" } });
    expect(gone).toMatchObject({ exit: 3, verdict: "NOT CHECKED", both: [] });
    // Text after the last entry.
    writeFileSync(log, readFileSync(log, "utf8") + "unfinished");
    const open = await ask(good);
    expect(open).toMatchObject({ exit: 5, verdict: "TWO KEEPERS FOR SOME" });
    expect(open.text).toContain("There is more text after the last entry; nobody outside vouches for it.");
  });
});
