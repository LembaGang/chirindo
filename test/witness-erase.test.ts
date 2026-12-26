// A log of which a later version of the package has erased entries (docs/spec/witness-log-1.md
// section 8.1): what this version's check says of it, and that this version writes nothing to it.
// Keys are made per run.

import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable, Writable } from "node:stream";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { startReferenceWitness, type RunningWitness } from "../src/reference-witness/node.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { addTo, filler, isFiller, readNotice, type Erased } from "../src/witness-log/erased.js";
import { keyLines, noticeLine } from "./witness-erasing.js";
import { openWitnessedLog } from "../src/witness-log/log.js";
import { runWitnessMcp } from "../src/witness-log/mcp.js";
import { fileLine } from "../src/witness-log/partial.js";
import { proofFileFor } from "../src/witness-log/prooffile.js";
import { buildActionReceipt, withText } from "../src/witness-log/receipt.js";
import { SaltSource, keysFor, sealedLeaf, type SaltNode } from "../src/witness-log/seal.js";
import { keyHex } from "../src/witness-log/signed.js";
import { loadIdentity, parseLogId, stateDirFor } from "../src/witness-log/state.js";
import { predecessorLine, successorLine } from "../src/witness-log/successor.js";
import { contentHash } from "../src/witness-log/tree.js";
import type { WitnessReceipt } from "../src/witness.js";
import { SealedLog, WITNESS, newKey, receipt, rnd, type Signer } from "./witness-sealed-helpers.js";
import { announce, cli, jsonl, proofRows, put, world, type Ran, type World } from "./witness-world.js";

vi.setConfig({ testTimeout: 60_000 });
let root: string;
let w: World;
const signer: Signer = { id: "w1", key: newKey() };
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "we-"));
  w = await world();
});
afterAll(() => {
  w.close();
  rmSync(root, { recursive: true, force: true });
});
beforeEach(() => void (w.rows = []));
const fresh = (): string => mkdtempSync(join(root, "t-"));
const entry = (i: number): string => `{"n":${i},"to":"Jane Doe ${i}","amount":"${i}.00"}`;
const gone = (n: number): string => filler(entry(n).length).toString();
let minute = 0;

// Such a log, as its owner has it: one receipt after each step, as a tool gets it.
class Owned {
  readonly l = new SealedLog();
  readonly rs: WitnessReceipt[] = [];
  readonly erased = new Map<number, Erased>();
  readonly starts = [1]; // the first entry of each file
  lines: string[] = [];
  add(...texts: string[]): this {
    this.l.add(...texts);
    this.lines.push(...texts);
    return this;
  }
  sign(): this {
    this.rs.push(receipt(this.l, this.lines.length, this.rs.at(-1) ?? null, signer, new Date(Date.now() - 600_000 + ++minute * 100).toISOString()));
    w.rows.push(this.rs.at(-1));
    return this;
  }
  witness(n: number): this {
    return this.add(...Array.from({ length: n }, (_, i) => entry(this.lines.length + 1 + i))).sign();
  }
  erase(entries: number[], reason?: string): this {
    addTo(this.erased, announce(this.l, entries, reason).values());
    this.lines.push(this.l.entries.at(-1)!.toString());
    for (const n of entries) this.lines[n - 1] = filler(this.l.entries[n - 1]!.length).toString();
    return this;
  }
  rotate(): this {
    this.starts.push(this.lines.length + 1);
    return this;
  }
  get proofs(): (object | string)[] {
    return [...proofRows(this.l, this.rs, this.erased), ...this.starts.slice(1).map((n, i) => fileLine(this.l.tree, n, i === this.starts.length - 2 ? "agent.log" : `agent.log.${this.starts.length - 2 - i}`))];
  }
  files(): string[] {
    const dir = fresh();
    return this.starts.map((n, i) => put(dir, i === this.starts.length - 1 ? "agent.log" : `agent.log.${this.starts.length - 1 - i}`, jsonl(this.lines.slice(n - 1, (this.starts[i + 1] ?? Infinity) - 1)), i === this.starts.length - 1 ? this.proofs : undefined));
  }
  // The private folder that this version makes, of an owner who erased nothing.
  folder(log: string): string {
    const { l } = this;
    const key = { header: l.header, jwk: l.key.export({ format: "jwk" }), reading_key: l.readingKey.toString("hex"), witness: { name: WITNESS, url: w.url, keys: [{ id: signer.id, hex: keyHex(signer.key) }] } };
    return put(stateDirFor(log), "key.json", JSON.stringify(key));
  }
}
const run = (positional: string[], flags: Record<string, string | true> = {}): Promise<Ran> => cli(positional, flags, w, signer);
async function auditor(o: Owned, files: string[] = o.files(), flags: Record<string, string | true> = {}): Promise<Ran & { json: Record<string, unknown> }> {
  const text = await run(["check", ...files], { id: o.l.id, ...flags });
  const json = JSON.parse((await run(["check", ...files], { id: o.l.id, json: true, ...flags })).out) as Record<string, unknown>;
  expect(json["exit"]).toBe(text.code);
  return { ...text, json };
}

describe("what a check says of erased entries", () => {
  it("names each in the first line, with its reason and the two receipts between which its announcement came on record", async () => {
    const o = new Owned().witness(3).witness(4).erase([5], "request").sign();
    const c = await auditor(o);
    expect(c).toMatchObject({ code: 12, first: "ERASED: the log's owner removed what entry 5 said. The other 7 entries up to entry 8 are what the witness saw." });
    expect(c.out).toContain(`Entry 5 erased (reason given: "request"): announced in entry 8, which was on record by ${o.rs[2]!["received_at"]} and not yet at ${o.rs[1]!["received_at"]}.`);
    expect(c.out).not.toMatch(/^UNCHANGED/m);
    expect(c.json).toMatchObject({ verdict: "ERASED", exit: 12, coveredThrough: 8, erased: [{ entry: 5, reason: "request", notice: { entry: 8 } }] });
    expect(await auditor(o.witness(2))).toMatchObject({ code: 12, first: expect.stringContaining("The other 9 entries up to entry 10 are") });
  });

  it("counts them all in the first line, whatever their number", async () => {
    const o = new Owned().witness(12).erase([3, 7, 8, 9, 10, 11, 12]).sign().erase([1, 2]).sign();
    expect((await auditor(o)).first).toBe("ERASED: the log's owner removed what 9 of 14 entries said (entries 1 to 3, 7 to 12). The other 5 entries up to entry 14 are what the witness saw.");
    expect((await auditor(o.erase([4]).sign())).first).toMatch(/^ERASED: the log's owner removed what 10 of 15 entries said \(entries 1 to 4, 7 to 12\)\./);
  });

  it("with later entries that have no receipt, says both; an announcement without one has no date", async () => {
    const o = new Owned().witness(3).erase([2]).sign().add(entry(5), entry(6));
    expect(await auditor(o)).toMatchObject({ code: 12, first: "ERASED: the log's owner removed what entry 2 said. For the rest: UNCHANGED through entry 4 of 6. 2 entries NOT COVERED: nobody outside vouches for them." });
    expect((await auditor(new Owned().witness(2).erase([1]))).out).toContain("Entry 1 erased: announced in entry 3, which has no receipt yet, so nobody outside can say when.");
  });

  it("in a log that has ended, announced behind its end, and to whoever checks the log after it", async () => {
    const next = new Owned();
    const o = new Owned().witness(3);
    o.add(successorLine(o.l.header, 4, next.l.id, o.l.key)).sign();
    const last = o.rs.at(-1)!;
    o.erase([2, 3]).sign();
    const old = await auditor(o);
    expect(old).toMatchObject({ code: 12, first: expect.stringMatching(/^ERASED: the log's owner removed what 2 of 5 entries said/) });
    expect(old.out).not.toContain("went on after it was closed");
    next.add(predecessorLine("closed", last)).witness(1);
    const both = await run(["check", ...next.files()], { id: next.l.id, before: o.files()[0]! });
    expect(both.code).toBe(12);
    expect(both.out).toContain("NOT CONFIRMED"); // only a recovery key confirms it
    expect(both.out).toContain("after its end it announces erasures");
  });

  it("in any file of a rotated log, compressed or not; the newer files check by themselves", async () => {
    const o = new Owned().witness(4).rotate().witness(4).rotate().witness(3).erase([2, 5, 9]).sign();
    const files = o.files();
    writeFileSync(`${files[0]!}.gz`, gzipSync(readFileSync(files[0]!)));
    rmSync(files[0]!);
    files[0] += ".gz";
    expect(await auditor(o, files)).toMatchObject({ code: 12, first: "ERASED: the log's owner removed what 3 of 12 entries said (entries 2, 5, 9). The other 9 entries up to entry 12 are what the witness saw." });
    expect(await auditor(o, files.slice(1))).toMatchObject({ code: 11, first: "SHORTER: entries 5 to 12 are unchanged, but for entries 5, 9, which the log's owner erased. Entries 1 to 4 are not in the files you gave. If these are all of the log's files, those entries were changed or taken out, and the owner has to explain it.", out: expect.stringContaining("\nApart from that: ERASED: the log's owner removed what 2 of 8 entries said (entries 5, 9). The other 6 entries up to entry 12 are what the witness saw.\n") });
    expect(await auditor(o, files.slice(2))).toMatchObject({ code: 11, out: expect.stringContaining("removed what entry 9 said") });
    expect(await auditor(o, files.slice(1), { from: "5" })).toMatchObject({ code: 12, first: "ERASED: the log's owner removed what 2 of 8 entries said (entries 5, 9). The other 6 entries up to entry 12 are what the witness saw." });
    // An edit beside an erased entry shows in each of these views.
    writeFileSync(files[2]!, readFileSync(files[2]!, "utf8").replace("Doe 10", "Doe 11"));
    for (let k = 0; k < 3; k++) expect((await auditor(o, files.slice(k))).code).toBe(10);
  });

  it("receipts given out before still show it; one made afterwards shows its place only", async () => {
    const o = new Owned().witness(3);
    const { l } = o;
    const id = parseLogId(l.id);
    const [r] = o.rs;
    const full = withText(buildActionReceipt(l.tree, id, 2, r!, l.salts.salt(2)), Buffer.from(entry(2)));
    const { salt: _salt, entry_text: _text, ...sealed } = full;
    const bare = buildActionReceipt(l.tree, id, 2, r!, null);
    const files = o.erase([2]).sign().files();
    const at = (name: string, doc: object): string => put(fresh(), name, JSON.stringify(doc));
    const kept = await run(["verify", at("old.json", full)]);
    expect(kept).toMatchObject({ code: 0, first: expect.stringContaining("VALID: this entry was number 2"), out: expect.stringContaining("Jane Doe 2") });
    expect(await run(["verify", at("old.json", full)], { entry: files[0]! })).toMatchObject({ code: 0, out: expect.stringContaining("The log's owner has erased this entry in the log since. This receipt still shows what it said.") });
    expect(await run(["verify", at("sealed.json", sealed)], { entry: files[0]! })).toMatchObject({ code: 5, out: expect.stringContaining("The log's owner has erased this entry in the log since.") });
    // The notice alone doesn't show what stands in the log.
    expect(await run(["verify", at("sealed.json", sealed)], { entry: o.lines[3]! })).toMatchObject({ code: 5, out: expect.not.stringContaining("has erased") });
    expect((bare as { note?: string }).note).toContain("erased this entry");
    expect((await run(["verify", at("now.json", bare)])).code).toBe(5);
  });

  it("two keepers don't vouch for one", async () => {
    const o = new Owned().witness(3).erase([2]).sign();
    const r = await run(["keepers", ...o.files()], { id: o.l.id });
    expect(r.code).toBe(12);
    expect(r.out).toContain("Erased by the log's owner, so neither counts for what it said: entry 2.");
    expect(r.out).toContain('Only the witness "witness.test": entries 1, 3 to 4.');
  });

  it("a reading key that leaves them out is enough to compare the others", async () => {
    const o = new Owned().witness(4).erase([2, 4]).sign();
    for (const through of [5, 2 ** 40]) {
      const key = put(fresh(), "key", jsonl([o.l.header, ...keyLines(o.l.header, o.l.salts, o.erased, 1, through, o.l.key)]));
      const at = put(fresh(), "bare.log", jsonl(o.lines));
      expect((await run(["check", at], { id: o.l.id, "reading-key": key })).code).toBe(12);
      writeFileSync(at, jsonl(o.lines).replace("Doe 3", "Doe 2"));
      expect((await run(["check", at], { id: o.l.id, "reading-key": key })).code).toBe(10);
    }
  });
});

describe("who might misuse it", () => {
  const leaf = (o: Owned, n: number): Buffer => sealedLeaf(o.l.salts.salt(n)!, contentHash(Buffer.from(entry(n))));
  const notice = (o: Owned, n: number, l = leaf(o, n), key = o.l.key): string => noticeLine(o.l.header, [{ entry: n, leaf: l }], key);
  const given = (o: Owned, lines: string[], proofs: readonly (object | string)[] = o.proofs): string[] => [put(fresh(), "agent.log", jsonl(lines), proofs)];
  const swap = (lines: string[], n: number, line: string): string[] => lines.map((l, i) => (i === n - 1 ? line : l));

  it("whoever has the log's key and leaves the notice out: CHANGED; with a notice: ERASED, and the owner's own folder knows of nothing", async () => {
    const o = new Owned().witness(4);
    const out = swap(o.lines, 3, gone(3));
    expect(await auditor(o, given(o, out))).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: /), out: expect.stringContaining("Entry 3 looks like an erased one, and neither the files given nor the proof file have a notice for it.") });
    expect(await auditor(o, given(o, out), { offline: true })).toMatchObject({ code: 10 });
    // In the proof file alone it isn't announced.
    expect(await auditor(o, given(o, out, [...o.proofs, notice(o, 3)]))).toMatchObject({ code: 10, first: expect.stringContaining("CHANGED: entry 3 was taken out after") });
    const c = given(o, [...out, notice(o, 3)]);
    expect(await auditor(o, c)).toMatchObject({ code: 12, out: expect.stringContaining("has no receipt yet, so nobody outside can say when") });
    o.folder(c[0]!);
    const own = await run(["check", c[0]!]);
    expect(own).toMatchObject({ code: 12, out: expect.stringContaining("knows nothing of erasing entry 3") });
    expect(own.out).toContain("somebody else has this log's key");
    // A notice for another entry, with another leaf or by another key, is none.
    for (const other of [notice(o, 2, leaf(o, 3)), notice(o, 3, leaf(o, 2)), notice(o, 3, leaf(o, 3), newKey())]) expect((await auditor(o, given(o, [...out, other]))).code).toBe(10);
  });

  it("whoever has the key can't give an entry another leaf, place or log, and no byte of the filler can be changed", async () => {
    const o = new Owned().witness(5).erase([2, 4]).sign();
    const { lines, proofs, erased } = o;
    const { line, leaf: two } = erased.get(2)!;
    const wrong = notice(o, 2, erased.get(4)!.leaf);
    expect((await auditor(o, given(o, [...lines, wrong]))).code).toBe(12); // the first one stands
    const at = proofs.findIndex((r) => typeof (r as Record<string, unknown>)["erased"] === "object");
    expect((await auditor(o, given(o, lines, [...proofs.slice(0, at), wrong, ...proofs.slice(at)]))).code).toBe(10); // in the proof file another one came first
    for (const l of [` ${gone(2)}`.slice(0, -1), gone(2).replace("true", "TRUE"), `${gone(2).slice(0, -1)}\t`, `${gone(2).slice(0, -1)}.`, gone(2).replace("  ", " x"), entry(2), entry(4)]) {
      const c = await auditor(o, given(o, swap(lines, 2, l)));
      expect(c.code, l).toBe(10);
      expect(c.out).toContain("ERASED with this log's key, and named here whatever else is wrong: entries 2, 4.");
    }
    // How long it was isn't signed: only the notice says what stood there.
    expect((await auditor(o, given(o, swap(lines, 2, "{}")))).code).toBe(12);
    // Taken out together with its line, or with everything after it.
    expect((await auditor(o, given(o, lines.filter((_, i) => i !== 1)))).code).toBe(10);
    expect((await auditor(o, given(o, lines.slice(0, 3)))).code).toBeGreaterThanOrEqual(10);
    const { id } = o.l;
    expect(readNotice(Buffer.from(line), id)).toMatchObject([{ entry: 2, leaf: two }, { entry: 4 }]);
    expect(readNotice(Buffer.from(line), `${id.startsWith("A") ? "B" : "A"}${id.slice(1)}`)).toBeNull();
  });

  it("a person whose text reaches the log: a filler, a copied or made-up notice or anything like it is an entry like the others", async () => {
    const o = new Owned().witness(3).erase([2]).sign();
    const own = noticeLine(o.l.header, [{ entry: 1, leaf: Buffer.alloc(32, 7) }], newKey());
    o.add(o.lines[1]!, o.lines[3]!, own, '{"type":"witness.erasure/1"}', '{"type":"witness.new/9","entry":"9"}', '"witness."').sign();
    expect((await auditor(o)).json).toMatchObject({ exit: 12, coveredThrough: 10, erased: [{ entry: 2, notice: { entry: 4 } }] });
    expect((await auditor(o, given(o, swap(o.lines, 5, "{}")))).code).toBe(10);
    // And such an entry can be erased.
    expect((await auditor(o.erase([5, 7]).sign())).json).toMatchObject({ erased: [{ entry: 2 }, { entry: 5 }, { entry: 7 }] });
  });
});

it("random logs, erasures and edits: an edit always reads CHANGED or worse, and an erasure is always named", async () => {
  let edits = 0;
  for (let t = 0; t < 12; t++) {
    const o = new Owned();
    // Repeated lines, and texts that look like the package's own.
    const grow = (f: number): void => {
      for (let i = 0, n = 1 + rnd(9); i < n; i++) o.add([entry(o.lines.length + 1), `same ${f}`, `Zoë \u{1f600} ${f}`, `{"type":"witness.erasure/1","erased":"${f}"}`, "{}", '{"erased":true}', "7"][rnd(i === 0 ? 3 : 7)]!);
      o.sign();
    };
    for (let f = 0, k = 1 + rnd(3); f < k; f++) {
      if (f > 0) o.rotate();
      for (let i = 0, m = 1 + rnd(3); i < m; i++) grow(f);
    }
    const out = [...new Set(Array.from({ length: 1 + rnd(5) }, () => 1 + rnd(o.lines.length)))].sort((a, b) => a - b);
    for (const part of rnd(2) === 0 ? [out] : out.map((n) => [n])) o.erase(part).sign();
    if (rnd(2) === 0) grow(9);
    const honest = await auditor(o);
    expect(honest.code).toBe(12);
    expect((honest.json["erased"] as { entry: number }[]).map((e) => e.entry)).toEqual(out);
    if (o.starts.length > 1) expect((await auditor(o, o.files().slice(-1))).code).toBeGreaterThanOrEqual(5);

    const flat = o.lines;
    for (let e = 0; e < 25; e++) {
      const now = [...flat];
      const i = rnd(now.length);
      const j = rnd(now.length);
      switch (rnd(6)) {
        case 0: now[i] = now[i]! + "x"; break;
        case 1: now[i] = now[i]!.replace(/.$/u, (c) => (c === "1" ? "2" : "1")); break;
        case 2: now.splice(i, 1); break;
        case 3: now.splice(i, 0, now[j]!); break;
        case 4: [now[i], now[j]] = [now[j]!, now[i]!]; break;
        case 5: now[i] = now[out[rnd(out.length)]! - 1]!; break;
      }
      // A filler of another length is still one.
      if (now.length >= flat.length && out.every((n) => isFiller(Buffer.from(now[n - 1]!)))) for (const n of out) now[n - 1] = flat[n - 1]!;
      if (now.join("\n") === flat.join("\n") || (now.length > flat.length && now.slice(0, flat.length).join("\n") === flat.join("\n"))) continue;
      const at = put(fresh(), "agent.log", jsonl(now), o.proofs);
      const r = await run(["check", at], { id: o.l.id, json: true, ...(rnd(2) === 0 ? { offline: true as const } : {}) });
      expect([10, 11], `${r.out}\n${now.join("\n")}`).toContain(r.code);
      // An edit can put a filler first: the file is then taken for one that begins at an erased entry.
      const said = JSON.parse(r.out) as { first?: number; erased?: { entry: number }[] };
      if ((said.first ?? 1) === 1) for (const n of out) if (now[n - 1] === flat[n - 1]) expect((said.erased ?? []).map((x) => x.entry), r.out).toContain(n);
      edits++;
    }
  }
  expect(edits).toBeGreaterThan(200);
}, 170_000);

it("keys without some entries give the salts of all others", () => {
  const whole = new SaltSource(keysFor(createHash("sha256").update(String(Math.random())).digest(), 1, 2 ** 40));
  const out = [...new Set([1, 2 ** 40, ...Array.from({ length: 60 }, () => 1 + rnd(200))])].sort((a, b) => a - b);
  const nodes: SaltNode[] = [];
  let from = 1;
  for (const n of out) {
    if (n > from) nodes.push(...keysFor(whole, from, n - 1));
    from = n + 1;
  }
  const some = new SaltSource(nodes);
  expect(some.whole).toBeUndefined();
  const walked = [...some.walk(1, 220)];
  for (let n = 1; n <= 220; n++) {
    const want = out.includes(n) ? null : whole.salt(n);
    expect(some.salt(n)).toEqual(want);
    expect(walked[n - 1]).toEqual(want);
  }
  expect(some.salt(2 ** 40)).toBeNull();
  expect(some.salt(2 ** 39)).toEqual(whole.salt(2 ** 39));
});

describe("this version's own commands on such a log", () => {
  let rw: RunningWitness;
  let dir: string;
  let log: string;
  beforeAll(async () => void (rw = await startReferenceWitness({ name: WITNESS })));
  afterAll(() => rw.close());
  const own = async (...positional: string[]): Promise<{ code: number; text: string }> => {
    let text = "";
    const flags = new Map<string, string | true>(["receipt", "evidence"].includes(positional[0]!) ? [] : [["witness", rw.url], ["witness-key", rw.publicKeyHex], ["witness-name", WITNESS]]);
    for (const f of positional.filter((p) => p.startsWith("--"))) flags.set(f.slice(2), true);
    const code = await runWitnessCli({ positional: positional.filter((p) => !p.startsWith("--")), flags }, { out: (t) => void (text += t), err: (t) => void (text += t), stdin: () => Buffer.alloc(0), stopped: () => new Promise((r) => setTimeout(r, 300)) });
    return { code, text };
  };
  const everything = (): Record<string, string> => Object.fromEntries(readdirSync(dir, { recursive: true }).map(String).sort().filter((f) => statSync(join(dir, f)).isFile()).map((f) => [f, readFileSync(join(dir, f), "latin1")]));
  beforeEach(async () => {
    dir = fresh();
    log = join(dir, "agent.log");
    writeFileSync(log, [1, 2, 3].map(entry).join("\n") + "\n");
    expect((await own(log)).code).toBe(0);
  });
  // What a later version leaves after erasing entry 2: `what` of it.
  const erased = (...what: ("begun" | "folder" | "log" | "proofs")[]): string => {
    const state = stateDirFor(log);
    const id = loadIdentity(state);
    const line = noticeLine(id.header, [{ entry: 2, leaf: sealedLeaf(id.salts.salt(2)!, contentHash(Buffer.from(entry(2)))) }], id.privateKey);
    const named = new Map(readNotice(Buffer.from(line), id.logId)!.map((e) => [e.entry, e]));
    if (what.includes("begun")) writeFileSync(join(state, "erasing.json"), JSON.stringify({ entries: [2], notices: [line] }));
    if (what.includes("log")) writeFileSync(log, [entry(1), gone(2), entry(3), line].join("\n") + "\n");
    if (what.includes("proofs")) writeFileSync(proofFileFor(log), readFileSync(proofFileFor(log), "utf8").replace(/^.*"witness\.reading-key\/1".*$/m, keyLines(id.header, id.salts, named, 1, 3, id.privateKey).join("\n").replaceAll("$", "$$$$")));
    if (what.includes("folder")) {
      const { reading_key: _whole, ...key } = JSON.parse(readFileSync(join(state, "key.json"), "utf8")) as Record<string, unknown>;
      writeFileSync(join(state, "key.json"), JSON.stringify({ ...key, reading_keys: keyLines(id.header, id.salts, named, 1, 2 ** 40, id.privateKey).map((l) => JSON.parse(l) as object) }));
    }
    return id.logId;
  };

  it.each([[["begun"]], [["folder", "log", "proofs"]], [["folder"]]] as ("begun" | "folder" | "log" | "proofs")[][][])("none goes on where the private folder says so (%s): update the package, and nothing is written", async (what) => {
    const id = erased(...what);
    const before = everything();
    for (const args of [[log], [log, "--follow"], ["record", log, "x"], ["receipt", log, "1"], ["evidence", log], ["successor", log, join(dir, "next.log")], ["id", log, "--reading-key"]]) {
      const r = await own(...args);
      expect(r, args.join(" ")).toMatchObject({ code: 4, text: expect.stringContaining("UPDATE THE PACKAGE: a later version of it has erased entries of this log.") });
      expect(r.text).toContain("Nothing was written or sent.");
      expect(everything(), args.join(" ")).toEqual(before);
    }
    const witness = { url: rw.url, key: rw.publicKeyHex, name: WITNESS };
    await expect(openWitnessedLog(log, { witness })).rejects.toThrow("UPDATE THE PACKAGE");
    let said = "";
    const call = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "record_action", arguments: { action: "x" } } };
    await runWitnessMcp(log, witness, Readable.from([JSON.stringify(call) + "\n"]), new Writable({ write: (b, _e, done) => ((said += b), done()) }));
    expect(said).toContain("UPDATE THE PACKAGE");
    expect(everything()).toEqual(before);
    // Whoever only checks can, and the ID stays what it was.
    expect((await own("id", log)).text).toBe(`${id}\n`);
    if (what.includes("log")) expect(await own("check", log)).toMatchObject({ code: 12, text: expect.stringMatching(/^ERASED: the log's owner removed what entry 2 said/) });
  });

  it("nor where only the log announces it, or only the proof file: no receipt is asked for", async () => {
    for (const what of ["log", "proofs"] as const) {
      const at = readFileSync(log);
      const proofs = readFileSync(proofFileFor(log));
      erased(what);
      const after = [readFileSync(log), readFileSync(proofFileFor(log))];
      for (const args of [[log], ["record", log, "x"]]) expect(await own(...args), what).toMatchObject({ code: 4, text: expect.stringMatching(what === "log" ? /^UPDATE THE PACKAGE: entry 4 of this log, signed with its key, announces that entry 2 was erased\..* If you erased nothing, somebody else has this log's key\./ : /^UPDATE THE PACKAGE: "agent\.log\.witness" says that entries of this log were erased\./) });
      expect([readFileSync(log), readFileSync(proofFileFor(log))]).toEqual(after);
      writeFileSync(log, at);
      writeFileSync(proofFileFor(log), proofs);
      expect((await own(log)).code).toBe(0);
    }
    // An announcement by nobody who has the key is an entry like any other.
    const { header } = loadIdentity(stateDirFor(log));
    appendFileSync(log, noticeLine(header, [{ entry: 1, leaf: Buffer.alloc(32, 7) }], newKey()) + "\n");
    expect((await own(log)).code).toBe(0);
  });

  it("the way that is said instead: end the log, and delete the old one with all that belongs to it", async () => {
    for (const args of [["erase", log, "2"], ["erase", log, "2", "--yes"], ["erase"], ["erase", "--help"]]) {
      const before = everything();
      expect(await own(...args)).toEqual({ code: 2, text: "NOT DONE: this version has no command to erase an entry. What to do instead: chirindo witness successor <log> <new log>, then delete the old log's files, its proof file and its private folder; chirindo witness successor --help says what that means.\n" });
      expect(everything()).toEqual(before);
    }
    const state = stateDirFor(log);
    const { logId } = loadIdentity(state);
    const old = join(fresh(), "r2.json");
    writeFileSync(old, (await own("receipt", log, "2")).text.split("\n}\n")[0]! + "\n}\n");
    const next = join(dir, "next.log");
    expect((await own("successor", log, next)).code).toBe(0);
    for (const f of [log, proofFileFor(log)]) rmSync(f);
    rmSync(state, { recursive: true });
    for (const [f, text] of Object.entries(everything())) expect(text, f).not.toContain("Jane Doe 2");
    // The new log goes on, and its check says which log it can't compare.
    expect((await own("record", next, "goes on")).code).toBe(0);
    const c = await own("check", next);
    expect(c.text).toContain(logId);
    expect(c).toMatchObject({ code: 5, text: expect.stringMatching(/NOT CONFIRMED/) });
    // A receipt that somebody has already still shows its entry.
    expect(await own("verify", old)).toMatchObject({ code: 0, text: expect.stringMatching(/^VALID: this entry was number 2/) });
    expect(existsSync(log)).toBe(false);
  });
});
