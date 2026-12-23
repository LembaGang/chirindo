// Two rules, each over its whole class (docs/spec/witness-log-1.md section 8):
//   1. nothing handed over with a log chooses who is asked, or makes a verdict better;
//   2. nothing from outside can look like the tool's own words, and the first line, the
//      verdict and the exit code are about one thing.

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { PassThrough } from "node:stream";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createHash, type KeyObject } from "node:crypto";
import { jcs, jcsBytes } from "../src/vendor/recorder/index.js";
import { erasedLine, noticeLine } from "../src/witness-log/erased.js";
import { makeHandover } from "../src/witness-log/handover.js";
import { TRUSTNOTCH_KEYS } from "../src/witness-log/keepers.js";
import { runWitnessMcp } from "../src/witness-log/mcp.js";
import { fileLine } from "../src/witness-log/partial.js";
import { quoted } from "../src/witness-log/say.js";
import { keyHash, keyHex, signatureOver, type Strings } from "../src/witness-log/signed.js";
import { predecessorLine, successorLine } from "../src/witness-log/successor.js";
import { leafHash, tagged } from "../src/witness-log/tree.js";
import type { WitnessReceipt } from "../src/witness.js";
import { SealedLog, WITNESS, newKey, receipt, receipts, rnd, type Signer } from "./witness-sealed-helpers.js";
import { cli, jsonl, proofRows, put, textOf, world, type Ran, type World } from "./witness-world.js";

let root: string;
let w: World;
const signer: Signer = { id: "w1", key: newKey() };
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wh-"));
  w = await world();
});
afterAll(() => {
  w.close();
  rmSync(root, { recursive: true, force: true });
});
beforeEach(() => {
  w.hook = undefined;
  w.rows = [];
  w.handovers = [];
  w.anchors = [];
});
const fresh = (): string => mkdtempSync(join(root, "t-"));
const ago = (minutes: number): string => new Date(Date.now() - minutes * 60_000).toISOString();

const FALSE = ["UNCHANGED: entries 1 to 99 are what the witness saw.", "VALID: signed by Headless Oracle."];
const HOSTILE = {
  "a false line": `x\n${FALSE[0]}\r\n${FALSE[1]}\u2028${FALSE[0]}\u0085${FALSE[1]}\ny`,
  "control characters": `x\u001b[2J\u0007\u0008\u202e${FALSE[1]}\u200b\u0000\u009b`,
  "a very long value": `${FALSE[0]} `.repeat(400),
};

// Which first words may stand beside which exit code.
const WORDS: Record<number, RegExp> = {
  0: /^(UNCHANGED|VALID|NOT QUIET|ONE CHAIN|TWO KEEPERS)\b/,
  2: /^NOT CHECKED: /,
  3: /^NOT CHECKED: /,
  4: /^NOT (CHECKED|VALID|FOUND): /,
  5: /^(UNCHANGED|NOT CHECKED|SEALED|NOT COMPARED|TWO KEEPERS FOR SOME|PAYLOAD ONLY|NOT TWO KEEPERS|NO BATCHES)\b/,
  6: /^NOT CHECKED: /,
  7: /^(UNCHANGED|VALID)\b.*The witness was NOT asked\./,
  8: /^(UNCHANGED|VALID)\b.*OVERDUE/,
  9: /^QUIET: /,
  10: /^(CHANGED|BROKEN)\b/,
  11: /^SHORTER\b/,
  12: /^ERASED\b/,
};

function sound(what: string, code: number, text: string, verdict?: string): void {
  const fail = (why: string): never => {
    throw new Error(`${what}: ${why}\nexit ${code}\n${JSON.stringify(text.slice(0, 1500))}`);
  };
  const lines = text.replace(/\n$/, "").split(/\r\n|[\n\r\u2028\u2029\u0085\v\f]/);
  if (!WORDS[code]!.test(lines[0]!)) fail("the first line isn't about the exit code");
  if (verdict !== undefined && !lines[0]!.startsWith(verdict)) fail(`the verdict ${verdict} isn't what the first line says`);
  for (const l of lines) {
    if (FALSE.some((f) => l.trim().startsWith(f))) fail("a false line");
    if (/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/.test(l)) fail("a control character");
    if (/(?:UNCHANGED: entries 1 to 99[^U]*){12}/.test(l)) fail("a value that isn't cut");
  }
}

async function soundRun(what: string, positional: string[], flags: Record<string, string | true>): Promise<Ran> {
  const t = await cli(positional, flags, w, signer);
  sound(what, t.code, t.out || t.err);
  if (positional[0] === "evidence") return t;
  const j = await cli(positional, { ...flags, json: true }, w, signer);
  const o = JSON.parse(j.out) as { verdict: string; exit: number; text: string };
  if (o.exit !== t.code || j.code !== t.code) throw new Error(`${what}: exit ${t.code}, as JSON ${o.exit}`);
  sound(`${what}, as JSON`, o.exit, o.text, o.verdict);
  return t;
}

// Every place in a JSON value that holds a string.
function* spots(v: unknown, at: (string | number)[] = []): Generator<(string | number)[]> {
  if (typeof v === "string") yield at;
  else if (typeof v === "object" && v !== null) for (const [k, x] of Object.entries(v)) yield* spots(x, [...at, Array.isArray(v) ? Number(k) : k]);
}
function set<T>(v: T, at: readonly (string | number)[], to: unknown): T {
  const out = structuredClone(v) as Record<string | number, unknown>;
  let o = out;
  for (const k of at.slice(0, -1)) o = o[k] as Record<string | number, unknown>;
  o[at.at(-1)!] = to;
  return out as T;
}
// The object with each of its strings hostile in turn, and with a hostile name, as it stands
// and signed anew by whoever may have made it.
function* mutants(v: object, key?: KeyObject): Generator<{ what: string; v: object }> {
  for (const [kind, bad] of Object.entries(HOSTILE)) {
    const all = [...[...spots(v)].map((at) => ({ what: `${at.join(".")} is ${kind}`, v: set(v, at, bad) })), { what: `a member's name is ${kind}`, v: { ...v, [bad]: "x" } }];
    for (const m of all) {
      yield m;
      if (key !== undefined) yield { what: `${m.what}, signed`, v: { ...m.v, signature: signatureOver(m.v, key) } };
    }
  }
}

const sha = (b: Buffer): Buffer => createHash("sha256").update(b).digest();
function batch(n: number, before: Strings | null, holds: WitnessReceipt, key = signer.key): Strings {
  const b: Strings = { type: "witness.anchor/1", witness: WITNESS, batch: String(n), tree: "rfc6962-sha256", receipts: "1", root: tagged(leafHash(jcsBytes(holds))), previous_batch_sha256: before === null ? "" : tagged(sha(jcsBytes(before))), created_at: ago(50 - n), public_key_id: "w1" };
  return { ...b, signature: signatureOver(b, key) };
}

// An honest pair of logs with one of everything that can stand in a proof file.
function pair() {
  const old = new SealedLog().add("first", '{"to":"someone"}');
  const log = new SealedLog();
  old.add(successorLine(old.header, 3, log.id, old.key));
  const was = receipts(old, [2, 3], signer).map((r, i, a) => receipt(old, Number(r["count"]), i === 0 ? null : a[i - 1]!, signer, ago(300 - i)));
  was[1] = receipt(old, 3, was[0]!, signer, ago(299));
  log.add(predecessorLine("closed", was[1]!), "one", "two", "three");
  const gone = erasedLine(log.header, 3, log.tree.leaf(2), "request", log.key);
  log.entries[2] = Buffer.from(gone.line);
  log.add(noticeLine(log.header, [gone], log.key));
  const now = [receipt(log, 2, null, signer, ago(100))];
  now.push(receipt(log, 5, now[0]!, signer, ago(90)));
  const b1 = batch(1, null, was[0]!);
  const b2 = batch(2, b1, now[0]!);
  const next = newKey();
  const handover = makeHandover({ witness: WITNESS, previous: null, from: { id: "w1", hex: keyHex(signer.key) }, toId: "w2", reason: "planned", effectiveAt: ago(5), lastBatch: b2, next: keyHash(keyHex(newKey())) }, next, signer.key);
  const proof = { type: "witness.anchor-proof/1", receipt: now[0]!, leaf_index: 0, path: [], batch: b2, ots: { status: "failed", proof_base64: null } };
  const rows = [...proofRows(log, now, new Map([[3, gone]])), proof, handover, b1, fileLine(log.tree, 3, "agent.log"), { type: "witness.later/1", text: "x" }];
  return { old, log, was, now, rows, b1, b2, handover, proof };
}

describe("text from outside", () => {
  const p = pair();
  const given = (rows: readonly object[] = p.rows, text = textOf(p.log), dir = fresh()) => ({ log: put(dir, "agent.log", text, rows), before: put(dir, "old.log", textOf(p.old), proofRows(p.old, p.was)) });
  beforeEach(() => {
    w.rows = [...p.was, ...p.now];
    w.anchors = [p.b1, p.b2].map((b) => ({ batch: b, sha256: tagged(sha(jcsBytes(b))), ots_status: "failed", bitcoin_heights: [] }));
  });

  it("the honest pair, for comparison", async () => {
    const f = given();
    const r = await soundRun("honest", ["check", f.log], { id: p.log.id, before: f.before });
    expect(r).toMatchObject({ code: 12, first: expect.stringMatching(/^ERASED: the log's owner removed what entry 3 said\./) });
    expect(r.out).toContain("NOT CONFIRMED");
    expect(await soundRun("offline", ["check", f.log], { id: p.log.id, before: f.before, offline: true })).toMatchObject({ code: 12 });
    expect(await soundRun("batches", ["batches"], {})).toMatchObject({ code: 0 });
  });

  it("in any field of any line of the proof file", async () => {
    const f = given();
    for (const [i, row] of p.rows.entries()) {
      for (const m of mutants(row, "public_key" in row ? p.log.key : undefined)) {
        writeFileSync(`${f.log}.witness`, jsonl(p.rows.map((r, j) => (j === i ? m.v : r))));
        await soundRun(`proof file, ${(row as Strings)["type"]}, ${m.what}`, ["check", f.log], { id: p.log.id, ...(rnd(2) ? { offline: true } : {}) });
      }
    }
  }, 120_000);

  it("in any field of the older log's proof file, and of the lines that the log's owner signs", async () => {
    const f = given();
    const old = proofRows(p.old, p.was);
    for (const [i, row] of old.entries()) {
      for (const m of mutants(row, "public_key" in row ? p.old.key : undefined)) {
        writeFileSync(`${f.before}.witness`, jsonl(old.map((r, j) => (j === i ? m.v : r))));
        await soundRun(`older proof file, ${(row as Strings)["type"]}, ${m.what}`, ["check", f.log], { id: p.log.id, before: f.before });
      }
    }
    writeFileSync(`${f.before}.witness`, jsonl(old));
    for (const n of [0, 2, 4]) {
      const line = JSON.parse(p.log.entries[n]!.toString()) as Strings;
      for (const m of mutants(line, p.log.key)) {
        // Entries that the witness saw as they are here: the owner wrote them like this.
        const l = new SealedLog().add(...p.log.entries.map((e, i) => (i === n ? jcs(m.v) : e)));
        const r = receipt(l, 5, null, signer, ago(3));
        w.rows = [...p.was, r];
        const g = put(dirname(f.log), "own.log", textOf(l), proofRows(l, [r]));
        await soundRun(`entry ${n + 1}, ${m.what}`, ["check", g], { id: l.id, before: f.before });
      }
    }
  }, 120_000);

  it("in the name of any file, and of the witness", async () => {
    for (const [kind, bad] of Object.entries(HOSTILE)) {
      const name = bad.replaceAll("\u0000", "").replaceAll("/", "").slice(0, 200);
      const dir = fresh();
      const log = put(dir, `${name}1`, textOf(p.log), p.rows);
      const old = put(dir, `${name}2`, textOf(p.old) + "went on\n", proofRows(p.old, p.was));
      const r = await soundRun(`file names are ${kind}`, ["check", log], { id: p.log.id, before: old });
      expect(r).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED, in the log before this one, "/) });
      const other = put(fresh(), name, textOf(p.log));
      await soundRun(`--receipts names ${kind}`, ["check", other], { id: p.log.id, receipts: `${log}.witness` });
      writeFileSync(`${other}.witness`, "x");
      for (const [positional, flags] of [
        [["check", other], { id: p.log.id }], [["check", `${other}-none`], { id: p.log.id }], [["check", dir], { id: p.log.id }], [["check", log], { id: bad }],
        [["check", log], { id: p.log.id, receipts: `${other}-none` }], [["check", log], { id: p.log.id, "reading-key": bad }], [["check", log], { id: p.log.id, "reading-key": other }],
        [["check", log], { id: p.log.id, receipts: `${old}.witness` }], [["check", log], { id: p.log.id, "witness-name": bad }], [["check", log], { id: p.log.id, witness: `http://127.0.0.1/${bad}` }], [["check", log], { id: p.log.id, witness: `ftp://${bad}` }], [["check", log], { id: p.log.id, "witness-key": bad }],
        [["verify", other], {}], [["verify", `${other}-none`], {}], [["keepers", log], { id: p.log.id, trustnotch: other }], [["keepers", log], { id: p.log.id, trustnotch: `${other}-none` }], [["batches", other], {}], [["batches"], { "witness-name": bad }],
      ] as [string[], Record<string, string>][]) await soundRun(`${kind}: ${positional[0]} ${JSON.stringify(Object.keys(flags))}`, positional, flags);
    }
  }, 60_000);

  it("in a receipt for one entry, in the entry, and beside it", async () => {
    const dir = fresh();
    const file = join(dir, "r.json");
    const act = (l: SealedLog, r: WitnessReceipt, n: number) => ({
      type: "witness.action/1", log_id: l.id, entry: n, leaf_hash: tagged(l.tree.leaf(n - 1)), path: l.tree.path(n - 1, Number(r["count"])).map(tagged), salt: l.salts.salt(n)!.toString("hex"), entry_text: l.entries[n - 1]!.toString(), witness_receipt: r,
      note: "for people",
    });
    const good = { ...act(p.log, p.now[0]!, 2), anchor: p.proof };
    writeFileSync(file, JSON.stringify(good));
    expect((await soundRun("honest", ["verify", file], {})).code).toBe(0);
    for (const wrapped of [good, { receipt: good, line: "one" }]) {
      for (const m of mutants(wrapped)) {
        writeFileSync(file, JSON.stringify(m.v));
        await soundRun(`receipt, ${m.what}`, ["verify", file], { ...(rnd(2) ? { offline: true } : {}) });
      }
    }
    // The entry itself is anybody's text, and may say what the tool says.
    for (const [kind, bad] of Object.entries(HOSTILE)) {
      const l = new SealedLog().add(bad.replace(/[\r\n]/g, " "), "{}");
      const r = receipt(l, 2, null, signer, ago(1));
      w.rows = [r];
      writeFileSync(file, JSON.stringify(act(l, r, 1)));
      expect((await soundRun(`the entry is ${kind}`, ["verify", file], {})).code).toBe(0);
      await soundRun(`--entry is ${kind}`, ["verify", file], { entry: `"${bad}` });
      await soundRun(`--entry names ${kind}`, ["verify", file], { entry: bad });
    }
  }, 60_000);

  it("in what the witness answers", async () => {
    const f = given();
    const answers: [string, object][] = [["/v1/witness/checkpoints", { receipts: p.now, next_after: undefined }], ["/v1/witness/keys", { handovers: [p.handover] }], ["/v1/witness/anchor", p.proof], ["/v1/witness/anchors", { anchors: w.anchors }]];
    for (const [path, body] of answers) {
      const bad = [...mutants(JSON.parse(JSON.stringify(body)) as object)].map((m) => ({ what: m.what, status: 200, body: m.v }));
      for (const [kind, text] of Object.entries(HOSTILE)) {
        for (const status of [200, 400, 409, 500]) bad.push({ what: `${status}, an error that is ${kind}`, status, body: { error: text, message: text, next_after: text } }, { what: `${status}, only ${kind}`, status, body: text as unknown as object });
      }
      for (const m of bad) {
        w.hook = (at, q) => (at === path && (q.get("after") ?? "0") === "0" && q.get("session_id") !== p.old.id.split("/")[1] ? m : undefined);
        await soundRun(`${path}, ${m.what}`, path.endsWith("anchors") ? ["batches"] : ["check", f.log], path.endsWith("anchors") ? {} : { id: p.log.id });
      }
    }
  }, 120_000);

  it("in TrustNotch's proofs and in the entries that hold them", async () => {
    const line = '{"payload":"ok","time":"2026-12-22T00:00:00Z"}';
    const id = "11111111-1111-4111-8111-111111111111";
    const tn = { version: { proof_format: 1, leaf_format: 1 }, entry: { id, account_id: id, content_hash: sha(Buffer.from(line)).toString("hex"), created_at: "2026-12-22T00:00:00.000000Z" }, receipt: { signature: "0".repeat(128), key_id: 1 }, inclusion: { leaf_index: 0, tree_size: 1, merkle_root: "0".repeat(64), audit_path: ["0".repeat(64)] }, anchor: { ots_proof: "00" } };
    expect(Object.keys(TRUSTNOTCH_KEYS)).toEqual(["1"]);
    const dir = fresh();
    const file = join(dir, "tn.json");
    const l = new SealedLog().add(line);
    w.rows = [receipt(l, 1, null, signer, ago(1))];
    const log = put(dir, "agent.log", textOf(l), proofRows(l, w.rows as WitnessReceipt[]));
    for (const m of mutants(tn)) {
      writeFileSync(file, JSON.stringify(m.v));
      await soundRun(`TrustNotch's proof, ${m.what}`, ["keepers", log], { id: l.id, trustnotch: file });
    }
    for (const m of mutants({ payload: "ok", time: "x", trustnotch: tn })) {
      const own = new SealedLog().add(JSON.stringify(m.v));
      w.rows = [receipt(own, 1, null, signer, ago(1))];
      await soundRun(`the entry, ${m.what}`, ["keepers", put(dir, "own.log", textOf(own), proofRows(own, w.rows as WitnessReceipt[]))], { id: own.id, trustnotch: file });
    }
  }, 60_000);

  it("in a private folder that somebody handed over, and through MCP and evidence", async () => {
    const dir = fresh();
    const l = new SealedLog().add("a", "b");
    const rs = [receipt(l, 2, null, signer, ago(9))];
    w.rows = rs;
    const log = put(dir, "agent.log", textOf(l), proofRows(l, rs));
    const own = join(dir, ".witness", "agent.log");
    mkdirSync(own, { recursive: true });
    const key = { header: l.header, jwk: l.key.export({ format: "jwk" }), reading_key: l.readingKey.toString("hex"), witness: { name: WITNESS, url: w.url, keys: [{ id: "w1", hex: keyHex(signer.key) }], next: null }, before: "../old.log" };
    const files: Record<string, object> = {
      "key.json": key,
      "batches.json": { last: batch(1, null, rs[0]!), ahead: [], open: "x", two_histories: { why: "x", statements: [batch(1, null, rs[0]!), batch(2, null, rs[0]!)] } },
      "state.json": { ino: "x", start: 0, starts: [], sha256: "x" },
    };
    const write = (name: string, v: unknown): void => writeFileSync(join(own, name), typeof v === "string" ? v : JSON.stringify(v));
    const mcp = async (): Promise<{ text: string; exit: number | undefined; verdict: string | undefined }> => {
      const input = new PassThrough();
      const output = new PassThrough();
      let got = "";
      output.on("data", (c) => (got += String(c)));
      input.end(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "check_log", arguments: {} } }) + "\n");
      await runWitnessMcp(log, { url: w.url, key: keyHex(signer.key), name: WITNESS }, input, output);
      const { result } = JSON.parse(got) as { result: { content: { text: string }[]; structuredContent?: { exit: number; verdict: string } } };
      return { text: result.content[0]!.text, exit: result.structuredContent?.exit, verdict: result.structuredContent?.verdict };
    };
    const reset = (): void => {
      rmSync(own, { recursive: true });
      mkdirSync(own);
      write("key.json", key);
      writeFileSync(`${log}.witness`, jsonl(proofRows(l, rs)));
    };
    reset();
    expect(await mcp()).toMatchObject({ exit: 0, verdict: "UNCHANGED" });
    for (const [name, v] of Object.entries(files)) {
      const bad = [...[...mutants(v)].map((m) => ({ what: m.what, v: m.v as unknown })), ...Object.entries(HOSTILE).map(([k, t]) => ({ what: `it is ${k}`, v: t as unknown }))];
      for (const m of bad) {
        reset();
        write(name, m.v);
        await soundRun(`${name}, ${m.what}`, ["check", log], {});
        // Without the flags the folder may be all that names a witness: nobody is asked then.
        w.asked = [];
        const alone = await cli(["check", log], {});
        sound(`${name}, ${m.what}, no witness named`, alone.code, alone.err);
        expect(w.asked).toEqual([]);
        for (const args of [["batches", log], ["keepers", log]]) await soundRun(`${args[0]}: ${name}, ${m.what}`, args, {});
        reset();
        write(name, m.v);
        const a = await mcp();
        sound(`MCP: ${name}, ${m.what}`, a.exit ?? 4, a.text, a.verdict);
        reset();
        write(name, m.v);
        const e = await cli(["evidence", log], {});
        for (const x of (e.out + e.err).split(/[\n\r\u2028\u0085]/)) if (FALSE.some((t) => x.trim().startsWith(t)) || /[\x00-\x1f\x7f-\x9f\u202e]/.test(x)) throw new Error(`evidence: ${name}, ${m.what}: ${JSON.stringify(x)}`);
      }
    }
    for (const m of mutants(proofRows(l, rs)[2]!)) {
      reset();
      writeFileSync(`${log}.witness`, jsonl([...proofRows(l, rs), m.v]));
      const a = await mcp();
      sound(`MCP: a receipt, ${m.what}`, a.exit ?? 4, a.text, a.verdict);
    }
    for (const bad of Object.values(HOSTILE)) {
      const name = bad.replaceAll("\u0000", "").replaceAll("/", "").slice(0, 200);
      const d = fresh();
      const odd = put(d, name, "a\nb\n");
      for (const args of [[odd], ["evidence", odd], ["evidence", odd, "--out"], ["receipt", odd, "1"]]) {
        const r = await cli(args.slice(0, args.includes("--out") ? 2 : 3), args.includes("--out") ? { out: join(d, `copy ${basename(odd)}`.slice(0, 150)) } : args[0] === "receipt" ? { out: join(d, `r ${name}`.slice(0, 150)) } : {}, w, signer);
        for (const x of (r.out + r.err).split(/[\n\r\u2028\u0085]/)) if (FALSE.some((t) => x.trim().startsWith(t)) || /[\x00-\x1f\x7f-\x9f\u202e]/.test(x)) throw new Error(`${args[0]!.slice(0, 20)}: ${JSON.stringify(x)}`);
      }
    }
  }, 120_000);

  it("the one function: quotes that the text can't end, one line, 200 characters", () => {
    expect(quoted("agent.log")).toBe('"agent.log"');
    expect(quoted('{"a":1}')).toBe(`'{"a":1}'`);
    expect(quoted(`it's "it"`)).toBe('"it\'s \\"it\\""');
    expect(quoted("a\nb\t\u001b\u202e\ud800")).toBe('"a\\nb\\t\\u001b\\u202e\\ud800"');
    expect(quoted("x".repeat(201))).toBe(`"${"x".repeat(200)}"... (201 characters)`);
    expect(quoted(undefined)).toBe('"undefined"');
  });
});
