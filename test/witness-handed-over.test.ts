// What somebody else hands over with a log is read before anything is done with it, what it may cost
// has a limit for everything together, and no command that is printed holds more than names.

import { execFileSync } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { appendFileSync, mkdtempSync, readFileSync, renameSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { filler, type Erased } from "../src/witness-log/erased.js";
import { noticeLine } from "./witness-erasing.js";
import { Counted, Entries, MAX_SIGNED, joined, piecesOf } from "../src/witness-log/files.js";
import { checkKeepers, trustNotchLeaf, trustNotchPayloadHash } from "../src/witness-log/keepers.js";
import { runWitnessMcp } from "../src/witness-log/mcp.js";
import { olderFiles } from "../src/witness-log/older.js";
import { Work, fileLine, lay, place, type Given } from "../src/witness-log/partial.js";
import { readEvidence } from "../src/witness-log/prooffile.js";
import { SaltSource, keysFor, readingKeyLine, sealedLeaf } from "../src/witness-log/seal.js";
import { inCommand, wordInCommand } from "../src/witness-log/say.js";
import { keyHash, keyHex, readJson } from "../src/witness-log/signed.js";
import { predecessorLine, successorLine } from "../src/witness-log/successor.js";
import { HashList, contentHash } from "../src/witness-log/tree.js";
import { startFakeWitness, type FakeWitness } from "./witness-fake.js";
import { SealedLog, WITNESS, newKey, receipts, type Signer } from "./witness-sealed-helpers.js";
import { announce, cli, proofRows, put, world, type Ran, type World } from "./witness-world.js";

let root: string;
let w: World;
const signer: Signer = { id: "w1", key: newKey() };
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wo-"));
  w = await world();
});
afterAll(() => {
  w.close();
  rmSync(root, { recursive: true, force: true });
});
beforeEach(() => void (w.rows = []));

const fresh = (): string => mkdtempSync(join(root, "t-"));
const lines = (x: readonly string[]): string => x.map((l) => `${l}\n`).join("");
const texts = (a: number, b: number): string[] => Array.from({ length: b - a + 1 }, (_, i) => `refund ${a + i}`);
const rowsText = (rows: readonly object[]): string => rows.map((r) => `${JSON.stringify(r)}\n`).join("");

// Notices that aren't in the log yet: only the proof file has them.
const noticesOf = (l: SealedLog, entries: number[]): [number, Erased][] => entries.map((entry) => {
  const leaf = l.tree.leaf(entry - 1);
  return [entry, { entry, leaf, line: noticeLine(l.header, [{ entry, leaf }], l.key) }];
});

interface Made {
  l: SealedLog;
  dir: string;
  paths: string[];
  parts: string[][];
  proof: string; // the proof file, and its text
  rows: string;
}
// A log in these files with receipts for so many entries, and the proof file that its owner has.
function made(parts: string[][], counts: readonly number[]): Made {
  const l = new SealedLog().add(...parts.flat());
  const rs = receipts(l, counts, signer);
  w.rows.push(...rs);
  const dir = fresh();
  let n = 1;
  const starts = parts.slice(0, -1).map((p) => fileLine(l.tree, (n += p.length), "agent.log"));
  const paths = parts.map((p, i) => put(dir, i === parts.length - 1 ? "agent.log" : `agent.log.${parts.length - 1 - i}`, lines(p)));
  const rows = rowsText([...proofRows(l, rs), ...starts]);
  return { l, dir, paths, parts, proof: put(dir, "agent.log.witness", rows), rows };
}
const check = (r: Made, paths = r.paths, flags: Record<string, string | true> = {}): Promise<Ran> => cli(["check", ...paths], { id: r.l.id, receipts: r.proof, ...flags }, w, signer);
const alter = (r: Made, i = 0): void => writeFileSync(r.paths[i]!, lines(r.parts[i]!.map((x, k) => (k === 1 ? "altered" : x))));

describe("one line of a proof file never stands between a check and a change", () => {
  const deep = (n: number): string => `${"[".repeat(n)}${"]".repeat(n)}`;
  const ODD: Record<string, string> = {
    "a number that isn't one": "1e999", "a fraction": "0.5", "a number too large": "9007199254740993", "5,000 levels": deep(5_000), "40,000 levels": deep(40_000), "17 levels": '{"a":'.repeat(17) + "1" + "}".repeat(17),
    "half of a character": '"\\ud800"', "what can't be text": '{"toString":1,"valueOf":1}', "a very long list": `[${"0,".repeat(200_000)}0]`, null: "null", "a member twice": '{"a":1,"a":2}',
  };
  const TYPES = ["witness.anchor/1", "witness.anchor-proof/1", "witness.checkpoint/1", "witness.key-handover/1", "witness.file/1", "witness.erasure/1", "witness.reading-key/1", "witness.log/1", "another/1"];

  it("whatever stands in it, for every kind of line (reader 1, owner h3)", async () => {
    const r = made([texts(1, 5)], [2, 5]);
    alter(r);
    for (const type of TYPES) {
      for (const [what, odd] of Object.entries(ODD)) {
        for (const member of ["x", "received_at", "receipt", "batch"]) {
          writeFileSync(r.proof, `${r.rows}{"type":"${type}","${member}":${odd}}\n`);
          const a = await check(r);
          expect(a, `${type} ${member}: ${what}\n${a.out}`).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: /) });
        }
      }
    }
  }, 60_000);

  it("nor makes an honest log look altered: the line is named", async () => {
    const r = made([texts(1, 5)], [2, 5]);
    for (const [what, odd] of Object.entries(ODD)) {
      writeFileSync(r.proof, `${r.rows}{"type":"witness.anchor/1","x":${odd}}\n`);
      const a = await check(r);
      expect(a, `${what}\n${a.out}`).toMatchObject({ code: 4, first: expect.stringMatching(/^NOT CHECKED: ".*" line 6 /) });
      expect(a.out).toContain("UNCHANGED: entries 1 to 5 are what the witness saw.");
    }
    // The receipt in a Bitcoin proof still counts when the rest of the line can't be used.
    alter(r);
    const [first, second] = w.rows as object[];
    writeFileSync(r.proof, r.rows.replace(`${JSON.stringify(first)}\n`, "").replace(`${JSON.stringify(second)}\n`, "") + rowsText([{ type: "witness.anchor-proof/1", receipt: second, batch: { a: 1 } }]));
    expect(await check(r, r.paths, { offline: true })).toMatchObject({ code: 10 });
  });

  it("nor do more reading keys than a call takes (owner h4)", async () => {
    const r = made([texts(1, 5)], [5]);
    alter(r);
    const key = put(r.dir, "key", rowsText([r.l.header]) + rowsText([readingKeyLine(r.l.header, r.l.salts, 2, 2 ** 40 - 1, r.l.key)]).repeat(2_000));
    expect(await check(r, r.paths, { "reading-key": key })).toMatchObject({ code: 10 });
  });

  it("the reader takes what the format has, and says of anything else what is wrong with it", () => {
    expect(readJson('{"a":["b",1,null,true,{"c":[]}]}')).toEqual({ a: ["b", 1, null, true, { c: [] }] });
    const why: [string, RegExp][] = [["{", /not JSON/], ["[1e999]", /number/], ["[1.5]", /number/], ["[9007199254740992]", /number/], [deep(17), /levels/], ['["\\ud800"]', /half/], ['{"\\udc00":1}', /half/], ['{"a":1,"\\u0061":2}', /twice/]];
    for (const [text, says] of why) expect(() => readJson(text), text).toThrow(says);
    expect(readJson(deep(16))).toBeInstanceOf(Array);
  });
});

describe("limits", () => {
  const over = (a: Ran, why: string, code: number): void => {
    expect(a, a.out.slice(0, 1_000)).toMatchObject({ code });
    expect(a.out).toContain(why);
  };

  it("on the package's own lines hold for all files together", async () => {
    const r = made([texts(1, 3), texts(4, 6), texts(7, 9)], [3, 6, 9]);
    alter(r);
    for (const p of r.paths.slice(1)) appendFileSync(p, '"witness.\n'.repeat(0.6 * MAX_SIGNED));
    over(await check(r), `there are more than ${MAX_SIGNED} signatures up to this place in`, 10);
  }, 60_000);

  it("on signatures: the rest of the proof file isn't read, and what was changed is said all the same", async () => {
    const r = made([texts(1, 5)], [5]);
    const many = '{"type":"witness.anchor/1"}\n'.repeat(MAX_SIGNED);
    writeFileSync(r.proof, r.rows + many);
    over(await check(r), `there are more than ${MAX_SIGNED} signatures up to this place`, 4);
    alter(r);
    over(await check(r), `there are more than ${MAX_SIGNED} signatures up to this place`, 10);
    // Lines of the package's own kind in the log are signed, too.
    writeFileSync(r.proof, r.rows + many.slice(0, many.length / 2));
    appendFileSync(r.paths[0]!, '"witness.\n'.repeat(0.6 * MAX_SIGNED));
    over(await check(r), `there are more than ${MAX_SIGNED} signatures up to this place`, 10);
  }, 60_000);

  it("on what is read", async () => {
    const path = put(fresh(), "agent.log", "refund 1\n");
    const read = async (limits: boolean): Promise<string> => {
      const all = new Counted();
      all.bytes = 2 ** 34 - 8;
      let out = "";
      for await (const c of piecesOf(path, limits, all)) out += c.toString();
      return out;
    };
    await expect(read(true)).rejects.toThrow("the files hold more than 16 GB up to this place");
    expect(await read(false)).toBe("refund 1\n");
    const proofs = put(fresh(), "agent.log.witness", '{"type":"later/1"}\n');
    for (const [k, most, why] of [["proofBytes", 2 ** 28, "holds more than 256 MB, with the others that were read"], ["proofLines", 1_000_000, "holds more than a million lines, with the others that were read"]] as const) {
      const all = new Counted();
      all[k] = most;
      expect(() => readEvidence(proofs, true, true, undefined, all)).toThrow(why);
      expect(() => readEvidence(proofs, true, false, undefined, all)).not.toThrow();
    }
  });

  it("on lines and receipts that can't be used", async () => {
    const r = made([texts(1, 5)], [5]);
    const false_ = receipts(r.l, Array.from({ length: 1_500 }, (_, i) => i + 1).filter((n) => n <= 5), { id: "w1", key: r.l.key })[0]!;
    writeFileSync(r.proof, r.rows + Array.from({ length: 1_500 }, (_, i) => `${JSON.stringify({ ...false_, note: String(i) })}\n`).join(""));
    const a = await check(r, r.paths, { json: true });
    const { aside, exit } = JSON.parse(a.out) as { aside: { why: string }[]; exit: number };
    expect(exit).toBe(4);
    expect(aside.length).toBeLessThan(1_010);
    expect(aside.at(-1)!.why).toContain("the rest wasn't looked at");
    // All that the witness itself lists is looked at.
    const good = w.rows.splice(0);
    w.rows.push(...Array.from({ length: 1_500 }, () => false_), ...good);
    alter(r);
    writeFileSync(r.proof, rowsText(proofRows(r.l, good as never).slice(0, -1)));
    expect(await check(r)).toMatchObject({ code: 10 });
  });

  it("on notices, in the logs and the proof file together", async () => {
    const r = made([texts(1, 5)], [5]);
    alter(r);
    const long = "y".repeat(1_000_000);
    const some = `{"type":"witness.erasure/1","x":"${long}"}\n`.repeat(35);
    writeFileSync(r.proof, r.rows + some);
    expect((await check(r)).out).not.toContain("64 MB of notices");
    appendFileSync(r.paths[0]!, `{"witness.":"${long}"}\n`.repeat(35));
    over(await check(r), "there are more than 64 MB of notices and other lines of this package's own kind up to this place", 10);
    writeFileSync(r.proof, r.rows + some + some);
    over(await check(r), "there are more than 64 MB of notices and other lines of this package's own kind up to this place", 10);
  }, 60_000);

  it("on places where a file could belong", () => {
    const l = new SealedLog().add(...texts(1, 40));
    const given = (a: number, b: number): Given => {
      const hashes = new HashList();
      for (const t of texts(a, b)) hashes.push(contentHash(Buffer.from(t)));
      return { hashes, open: false, seams: [], salts: l.salts, leaves: () => new Map(), opening: () => undefined, stops: () => undefined };
    };
    const starts = [11, 21, 31].map((n) => ({ first: n, before: fileLine(l.tree, n, "x").before.map((h) => Buffer.from(h.slice(7), "hex")), firstLeaf: l.tree.leaf(n - 1) }));
    const signed = { receipts: receipts(l, [40], signer), contradictions: [] };
    const enough = new Work(10_000);
    expect(lay([given(31, 40), given(11, 20)], starts, signed, Infinity, enough)?.map((x) => x.at.first)).toEqual([31, 11]);
    expect(enough.over).toBe(false);
    const little = new Work(25);
    lay([given(31, 40), given(11, 20)], starts, signed, Infinity, little);
    expect(little.over).toBe(true);
    // The same where one file is placed: for its entries, for the places that it doesn't fit, and for
    // those that are looked at only because a later receipt contradicts it.
    const later = { receipts: receipts(l, [10, 40], signer), contradictions: [] };
    const wrong = given(1, 30);
    for (const t of texts(1, 10)) wrong.hashes.push(contentHash(Buffer.from(t)));
    for (const [g, s, through, takes] of [[given(1, 40), signed, Infinity, 40], [given(1, 1), signed, Infinity, 1 + 3 * 10], [wrong, later, 10, 40 + 3 * 10]] as const) {
      for (const [most, over] of [[takes, false], [takes - 1, true]] as const) {
        const w = new Work(most);
        place(g, starts, s, through, w);
        expect(w.over, `${takes} ${most}`).toBe(over);
      }
    }
  });

  it("on keys that lie in each other: however many, only one that isn't the key of its entries contradicts them (round 7, reader 1)", () => {
    const l = new SealedLog();
    const inside = l.salts;
    const nodes = Array.from({ length: 20_000 }, (_, i) => ({ from: i + 1, entries: 1, key: inside.salt(i + 1)! }));
    const bad: Error[] = [];
    const s = new SaltSource([{ from: 1, entries: 2 ** 40, key: l.readingKey }, ...nodes], (e) => void bad.push(e));
    expect(s.salt(7)).toEqual(inside.salt(7));
    expect(bad).toEqual([]);
    // Of every width, in any order, twice, and one of them false.
    const some = [...keysFor(l.readingKey, 1, 700), ...keysFor(l.readingKey, 300, 1_300), ...keysFor(l.readingKey, 5, 9), ...nodes.slice(0, 40), ...nodes.slice(20, 60)];
    for (const wide of [[], keysFor(l.readingKey, 1, 2 ** 40)]) {
      new SaltSource([...some, ...wide].reverse(), (e) => void bad.push(e));
      expect(bad).toEqual([]);
      new SaltSource([...some, { from: 33, entries: 8, key: Buffer.alloc(32) }, ...wide], (e) => void bad.push(e));
      expect(bad.splice(0).map(String)).toEqual([expect.stringContaining("given for entry 33 contradict")]);
    }
  }, 60_000);

  it("on what is there, and not on how often it is read because somebody writes to it", async () => {
    const r = made([texts(1, 3), texts(4, 6)], [3, 6]);
    const notices = `{"type":"witness.erasure/1","x":"${"y".repeat(1_000_000)}"}\n`.repeat(35);
    for (const [more, own] of [[notices, ""], ["", '"witness.\n'.repeat(60_000)]] as const) {
      writeFileSync(r.proof, r.rows + more);
      writeFileSync(r.paths[1]!, lines(texts(4, 6)) + "7\n" + own);
      const [gz, path] = [gzipSync(lines(texts(1, 3))), `${r.paths[0]!}.gz`];
      writeFileSync(path, gz.subarray(0, 30));
      const going = check(r, [path, r.paths[1]!]);
      const writing = setInterval(() => (writeFileSync(path, gz), appendFileSync(r.proof, "\n")), 100);
      const a = await going;
      clearInterval(writing);
      expect(a, a.out.slice(0, 1_000)).toMatchObject({ code: 5 });
    }
  }, 60_000);

  it("on what is kept of keys that contradict each other", async () => {
    const r = made([texts(1, 5)], [5]);
    alter(r);
    const others = Array.from({ length: 40 }, () => readingKeyLine(r.l.header, new SealedLog().salts, 2, 2 ** 40 - 1, r.l.key));
    writeFileSync(r.proof, r.rows + rowsText(others));
    const a = await check(r);
    expect(a, a.out).toMatchObject({ code: 10 });
    expect(a.out).toContain("1000 more of this kind.");
  });

  it("a notice is read once, whatever files it is looked at with, and in whatever order", () => {
    const l = new SealedLog().add("a", "b");
    const line = Buffer.from(noticeLine(l.header, [{ entry: 1, leaf: l.tree.leaf(0) }], l.key));
    const file = (x: Buffer): Parameters<typeof joined>[0][number] => ({ hashes: Entries.of([x]), unfinished: Buffer.alloc(0), closing: [] });
    const [a, b] = [file(line), file(Buffer.from("c"))];
    const [one, other] = [joined([a, b]), joined([b, a])].map((j) => j.hashes.notices(1, l.id)[0]!);
    expect([one!.by, other!.by]).toEqual([1, 2]);
    expect(other!.leaf).toBe(one!.leaf);
  });
});

describe("a packed file", () => {
  const pack = (x: readonly string[]): Buffer => gzipSync(lines(x));
  const broken = (b: Buffer): Buffer => (b = Buffer.from(b), (b[b.length - 6]! ^= 1), b);

  it("with anything but zeros behind its end is broken, and all that can be unpacked there is compared (reader 2, owner h1)", async () => {
    const r = made([texts(1, 10)], [4, 10]);
    const path = `${r.paths[0]!}.gz`;
    const give = async (...b: Buffer[]): Promise<Ran> => (writeFileSync(path, Buffer.concat(b)), check(r, [path]));
    const [a, b, zero] = [pack(texts(1, 6)), pack(texts(7, 10)), Buffer.alloc(1)];
    const after = expect.stringMatching(/^NOT CHECKED: ".*" has something after its end that isn't packed with the rest\./);
    expect(await give(a, b)).toMatchObject({ code: 0 });
    expect(await give(a, b, Buffer.alloc(40_000))).toMatchObject({ code: 0 });
    const lied = pack(["refund 1", "altered", ...texts(3, 6)]);
    // The second part ends or begins at the edge of what is read at once, too.
    const pad = (n: number): Buffer => Buffer.alloc((1 << 14) - (n % (1 << 14)));
    for (const between of [zero, Buffer.alloc(1 << 14), pad(a.length), pad(a.length + b.length)]) {
      const x = await give(a, between, b);
      expect(x, x.out).toMatchObject({ code: 4, first: after });
      expect(x.out).toContain("Entries 1 to 10 were compared: unchanged");
      expect(await give(a, between, pack(["refund 7", "altered", "x", "y"]))).toMatchObject({ code: 10 });
      for (const junk of [b, Buffer.from("junk"), broken(b), b.subarray(0, -9), Buffer.from([31, 139, 8, 0, 0])]) {
        expect(await give(a, between, junk, zero), String(junk.length)).toMatchObject({ code: 4, first: after });
        expect(await give(lied, between, junk), String(junk.length)).toMatchObject({ code: 10 });
      }
    }
  }, 60_000);

  it("isn't read to the end of a hole behind it (owner h7)", async () => {
    const r = made([texts(1, 5)], [5]);
    const path = `${r.paths[0]!}.gz`;
    for (const [some, code] of [[texts(1, 5), 4], [["refund 1", "altered", ...texts(3, 5)], 10]] as const) {
      writeFileSync(path, pack(some));
      truncateSync(path, 40 * 2 ** 30);
      const from = performance.now();
      const a = await check(r, [path]);
      expect(performance.now() - from).toBeLessThan(8_000);
      expect(a, a.out).toMatchObject({ code });
      expect(a.out).toContain("the packed files hold more than 1 GB up to this place");
    }
  }, 30_000);
});

describe("files that were named", () => {
  it("in the wrong order: what is wrong in the right one comes first (reader 3)", async () => {
    const l = new SealedLog().add(...texts(1, 4));
    const rs = receipts(l, [4], signer);
    l.add(...texts(5, 8));
    const silent = announce(l, [2]);
    const line = String(l.entries.pop());
    const dir = fresh();
    const files = (last: string[]): string[] => [put(dir, "agent.log.1", lines(["refund 1", filler(8).toString(), "refund 3", "refund 4"])), put(dir, "agent.log", lines([...texts(5, 8), ...last]))];
    const all = receipts(l, [4, 8], signer);
    rs.splice(0, 1, ...all);
    w.rows = [...all];
    const proof = put(dir, "agent.log.witness", rowsText([...proofRows(l, all, silent), fileLine(l.tree, 5, "agent.log")]));
    const run = (paths: string[], flags: Record<string, string> = {}): Promise<Ran> => cli(["check", ...paths], { id: l.id, receipts: proof, ...flags }, w, signer);
    // Taken out without a word, but for the copy of a notice in the proof file.
    for (const paths of [files([]), files([]).reverse()]) expect(await run(paths)).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: entry 2 was taken out /) });
    expect((await run(files([]).reverse())).out).toContain(`Name them oldest first, so: ${files([]).join(" ")}`);
    // Announced as it should be.
    const ordered = files([line]);
    for (const paths of [ordered, [...ordered].reverse()]) expect(await run(paths)).toMatchObject(paths === ordered ? { code: 12, first: expect.stringMatching(/^ERASED: the log's owner removed what entry 2 said\./) } : { code: 2, out: expect.stringContaining("Apart from that: ERASED: the log's owner removed what entry 2 said.") });
    expect((await run(files([line]).reverse())).out).toContain(`Name them oldest first, so: ${files([line]).join(" ")}`);
  });

  it("newest first, as a shell's agent.log* has them, and one of them altered: that comes first", async () => {
    for (const file of [0, 1, 2]) {
      const parts = [texts(1, 3), texts(4, 6), texts(7, 9)];
      const r = made(parts, [3, 6, 9]);
      expect(await check(r, [...r.paths].reverse())).toMatchObject({ code: 2 });
      writeFileSync(r.paths[file]!, lines(parts[file]!.map((t, i) => (i === 1 ? "altered" : t))));
      const a = await check(r, [...r.paths].reverse());
      expect(a, a.out).toMatchObject({ code: 10 });
      expect(a.out).toContain(`Name them oldest first, so: ${r.paths.join(" ")}`);
      expect(a.out).toContain(`entries ${file * 3 + 1} to ${file * 3 + 3}`);
      // Names that lie, and nothing altered: nobody is accused.
      const [one, two] = [`${r.paths[2]!}.1`, `${r.paths[2]!}.2`];
      writeFileSync(one, lines(parts[0]!));
      writeFileSync(two, lines(parts[1]!));
      writeFileSync(r.paths[2]!, lines(parts[2]!));
      for (const [paths, code] of [[[one, two, r.paths[2]!], 0], [[two, one, r.paths[2]!], 2], [[one, r.paths[2]!], 11], [[two, r.paths[2]!], 11], [[two, one], 11]] as const) {
        const b = await check(r, [...paths]);
        expect(b, b.out).toMatchObject({ code });
      }
    }
  });

  it("all of them, by their names and their lengths: an altered one can't pass for one that comes later", async () => {
    const r = made([["start", "a", "b", "c"], ["start"]], [4]);
    writeFileSync(r.paths[0]!, lines(["start", "a", "altered", "c"]));
    writeFileSync(r.paths[1]!, lines(["ok"]));
    for (const paths of [r.paths, [...r.paths].reverse()]) expect(await check(r, paths)).toMatchObject({ code: 10 });

    // Erased entries look alike everywhere, and here the first one could be the third.
    const l = new SealedLog().add(...texts(1, 3));
    const gone = new Map(noticesOf(l, [1, 3]));
    w.rows = receipts(l, [1, 2], signer);
    const newest = put(fresh(), "agent.log", lines([filler(20).toString()]), [...proofRows(l, w.rows as never, gone), String(gone.get(3)!.line), fileLine(l.tree, 3, "agent.log")]);
    writeFileSync(`${newest}.1`, lines([filler(8).toString(), "altered"]));
    const e = await cli(["check", `${newest}.1`, newest], { id: l.id }, w, signer);
    expect(e, e.out).toMatchObject({ code: 10 });

    // True files with those names and lengths, when the oldest is missing and the proof file is older
    // than the last rotation, or when the newest is an older copy: nobody is accused.
    const parts = [["start", "a", "b"], ["start", "c", "d"], ["start", "e", "f"]];
    for (const counts of [[3, 6, 9], [1, 3, 6, 9], [1, 6, 9], [6, 9], [9]]) {
      const s = made(parts, counts);
      writeFileSync(s.proof, s.rows.split("\n").filter((l) => !l.includes('"first":"7"')).join("\n"));
      writeFileSync(s.paths[1]!, lines(parts[1]!));
      expect((await check(s, s.paths.slice(1))).code, counts.join()).not.toBe(10);
      const t = made(parts, counts);
      writeFileSync(t.paths[2]!, lines(parts[1]!));
      const [a, b, c] = t.paths as [string, string, string];
      for (const paths of [[a, b, c], [c, b, a], [b, a, c]]) expect((await check(t, paths)).code, counts.join()).not.toBe(10);
    }

    // The same, when no receipt is for what these files say, and when a file in the middle is missing.
    for (const first of ["start", undefined]) {
      const some = parts.map((p, i) => [first ?? `start ${i}`, ...p.slice(1)]);
      const s = made(some, [3, 9]);
      const old = s.rows.split("\n").filter((l) => !/"first":"7"|"count":"9"/.test(l));
      writeFileSync(s.proof, old.join("\n"));
      if (first === undefined) w.rows.pop();
      expect((await check(s, s.paths.slice(1))).code, first).not.toBe(10);
      const t = made(some, [5]);
      expect((await check(t, [t.paths[0]!, t.paths[2]!])).code, first).not.toBe(10);
    }

    // In another order they are what the log says from entry 2 on: what came before is missing then, though
    // the entries before 2 of the order given don't count.
    const u = made([["1"], ["{}", "0", "0"], ["1", "0", "0", "x"]], [2, 3, 7]);
    writeFileSync(u.paths[2]!, lines(["0", "0"]));
    expect(await check(u, u.paths, { from: "2" })).toMatchObject({ code: 11, first: expect.stringContaining("Entry 1 is not in the files you gave") });
  }, 60_000);

  it("with the proof file among them, as a shell's agent.log* has it: it is used as what it is (owner h5)", async () => {
    const r = made([texts(1, 5)], [5]);
    const log = r.paths[0]!;
    const run = (paths: string[], flags: Record<string, string> = {}): Promise<Ran> => cli(["check", ...paths], { id: r.l.id, ...flags }, w, signer);
    expect(await run([log, r.proof])).toMatchObject({ code: 0 });
    expect(await run([log, r.proof], { receipts: r.proof })).toMatchObject({ code: 0 });
    const elsewhere = join(fresh(), "agent.log.witness");
    renameSync(r.proof, elsewhere);
    expect(await run([elsewhere, log])).toMatchObject({ code: 0 });
    const another = made([texts(1, 2)], [2]).proof;
    for (const [paths, flags] of [[[log, elsewhere, another], {}], [[log, elsewhere], { receipts: another }]] as [string[], Record<string, string>][]) {
      expect(await run(paths, flags)).toMatchObject({ code: 2, err: expect.stringContaining("are proof files, and only one can be used") });
    }
    expect(await run([elsewhere])).toMatchObject({ code: 2, err: expect.stringContaining("is a log's proof file and not a log") });
    alter(r);
    expect(await run([elsewhere, log])).toMatchObject({ code: 10 });
  });

  it("so that a shell could take a name for more than one: no command holds it (owner h2)", async () => {
    for (const p of ["agent.log", "/var/log/agent-2.log", "a b.log", "agent (1).log", "Zoë 日本.log", "~", "#1"]) {
      if (process.platform !== "win32") expect(execFileSync("sh", ["-c", `printf %s ${inCommand(p)}`], { encoding: "utf8" })).toBe(p);
    }
    expect(inCommand("-x")).toBe("./-x");
    for (const p of ["$(touch pwned)", "agent.log\u200b$(touch pwned)", "`id`", "a;b", "a|b", "a&b", "a>b", "a*b", 'a"b', "it's", "a\nb", "a\\b", "!!"]) expect(inCommand(p), p).toMatch(/^NAME-OF_[\w.-]+$/);
    expect(wordInCommand("http://[::1]:80")).toBe("'http://[::1]:80'");

    const r = made([texts(1, 3), texts(4, 6)], [3, 6]);
    const odd = join(r.dir, "agent.log.1\u200b$(touch pwned)");
    renameSync(r.paths[0]!, odd);
    const a = await check(r, [r.paths[1]!, odd]);
    expect(a).toMatchObject({ code: 2, first: expect.stringContaining('so rename "agent.log.1\\u200b$(touch pwned)" and check again') });
    expect(a.out).not.toMatch(/, so: /);
  });

  it("with a gap between them, and the notice in one of them: nobody is accused (owner h12)", async () => {
    const l = new SealedLog().add(...texts(1, 15));
    const rs = receipts(l, [5, 10, 15], signer);
    w.rows = [...rs];
    const dir = fresh();
    const proof = put(dir, "agent.log.witness", rowsText([...proofRows(l, rs), fileLine(l.tree, 6, "agent.log"), fileLine(l.tree, 11, "agent.log")]));
    announce(l, [3]);
    const paths = [put(dir, "agent.log.2", lines(["refund 1", "refund 2", filler(8).toString(), "refund 4", "refund 5"])), put(dir, "agent.log", lines([...texts(11, 15), String(l.entries[15])]))];
    const run = (some: string[]): Promise<Ran> => cli(["check", ...some], { id: l.id, receipts: proof }, w, signer);
    const a = await run(paths);
    expect(a, a.out).toMatchObject({ code: 11, first: expect.stringMatching(/^SHORTER: entries 6 to 10 of the log aren't in the files you gave/) });
    expect(a.out).toContain("Entry 3 erased");
    // One that stands before what it names is none.
    const early = new SealedLog().add("refund 1");
    announce(early, [3], undefined, () => sealedLeaf(early.salts.salt(3)!, contentHash(Buffer.from("refund 3"))));
    early.add(...texts(3, 15));
    const all = receipts(early, [5, 10, 15], signer);
    w.rows = [...all];
    const other = put(fresh(), "agent.log", lines(texts(11, 15)), [...proofRows(early, all), fileLine(early.tree, 6, "agent.log"), fileLine(early.tree, 11, "agent.log")]);
    writeFileSync(`${other}.2`, lines(["refund 1", String(early.entries[1]), filler(8).toString(), "refund 4", "refund 5"]));
    expect(await cli(["check", `${other}.2`, other], { id: early.id }, w, signer)).toMatchObject({ code: 10 });
  });
});

it("a reason in a notice is anybody's word, and stands in quotes (owner h10)", async () => {
  const l = new SealedLog().add(...texts(1, 3));
  const gone = announce(l, [2], "not-by-the-owner-but-the-witness");
  w.rows = receipts(l, [4], signer);
  const path = put(fresh(), "agent.log", lines(["refund 1", filler(8).toString(), "refund 3", String(l.entries[3])]), proofRows(l, w.rows as never, gone));
  expect((await cli(["check", path], { id: l.id }, w, signer)).out).toContain('Entry 2 erased (reason given: "not-by-the-owner-but-the-witness"): announced in entry 4');
});

it("a closing line that lost its line break still closes the log (reader 8)", async () => {
  const recovery = newKey();
  const old = new SealedLog(keyHash(keyHex(recovery))).add(...texts(1, 3));
  const rs = receipts(old, [3], signer);
  const next = new SealedLog();
  next.add(predecessorLine("key_lost", rs[0]!), "goes on");
  const closing = successorLine(old.header, 4, next.id, recovery);
  const now = receipts(next, [2], signer);
  w.rows = [...rs, ...now];
  const dir = fresh();
  const log = put(dir, "new.log", lines(next.entries.map(String)), proofRows(next, now));
  for (const [end, code] of [["\n", 0], ["", 0], ["x", 5]] as const) {
    const before = put(dir, "old.log", lines(texts(1, 3)) + closing + end, proofRows(old, rs));
    const a = await cli(["check", log], { id: next.id, before }, w, signer);
    // The old log's last line has no receipt, whichever way it ends.
    expect(a.code, a.out).toBe(5);
    expect(a.out.includes("Confirmed by the old log's last entry"), end).toBe(code === 0);
  }
});

it("more reasons than anybody reads aren't repeated", async () => {
  for (const [n, says] of [[100, true], [101, false]] as const) {
    const l = new SealedLog().add(...texts(1, n));
    const gone = Array.from({ length: n }, (_, i) => announce(l, [i + 1], `for-${String.fromCharCode(97 + i / 26, 97 + (i % 26))}`));
    w.rows = receipts(l, [l.entries.length], signer);
    const path = put(fresh(), "agent.log", lines([...texts(1, n).map(() => filler(8).toString()), ...l.entries.slice(n).map(String)]), proofRows(l, w.rows as never, new Map(gone.flatMap((g) => [...g]))));
    const a = await cli(["check", path], { id: l.id }, w, signer);
    expect(a, a.out).toMatchObject({ code: 12 });
    expect(a.out.includes("for-ah")).toBe(says);
  }
});

describe("the owner's own check", () => {
  let fake: FakeWitness;
  beforeAll(async () => void (fake = await startFakeWitness()));
  afterAll(() => fake.close());
  const run = (positional: string[]): Promise<Ran> => cli(positional, { witness: fake.url, "witness-key": fake.opts.key });
  const log = async (): Promise<string> => {
    const path = join(fresh(), "agent.log");
    writeFileSync(path, lines(texts(1, 5)));
    expect(await run([path])).toMatchObject({ code: 0 });
    return path;
  };
  const mcp = async (path: string): Promise<{ exit: number; text: string }> => {
    const [input, output] = [new PassThrough(), new PassThrough()];
    let out = "";
    output.on("data", (b: Buffer) => void (out += b));
    input.end(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "check_log", arguments: {} } })}\n`);
    await runWitnessMcp(path, { url: fake.url, key: fake.opts.key }, input, output);
    const { result } = JSON.parse(out) as { result: { content: { text: string }[]; structuredContent: { exit: number } } };
    return { exit: result.structuredContent.exit, text: result.content[0]!.text };
  };

  it("of a newest file that was made since the last receipt isn't CHANGED, and names the older one (life h17)", async () => {
    const path = await log();
    renameSync(path, `${path}.1`);
    for (const more of [2, 5, 8]) {
      writeFileSync(path, lines(texts(6, 5 + more)));
      const a = await run(["check", path]);
      expect(a, a.out).toMatchObject({ code: 11, first: expect.stringMatching(/^SHORTER: where these entries begin isn't certain\. If the first is entry 6, as this log's own folder says, /) });
      expect(a.err).toMatch(/older files belong to it\. All of it: chirindo witness check \S*agent\.log\.1 \S*agent\.log/);
    }
    // Without the older one beside it nothing tells it from a change.
    rmSync(`${path}.1`);
    expect(await run(["check", path])).toMatchObject({ code: 10 });
    writeFileSync(`${path}.1`, lines(["refund 1", "altered", ...texts(3, 5)]));
    expect(await run(["check", path])).toMatchObject({ code: 10 });
  });

  it("through MCP finds a change in an older file, too (owner h11)", async () => {
    const path = await log();
    renameSync(path, `${path}.1`);
    writeFileSync(path, lines(texts(6, 10)));
    expect(await run([path])).toMatchObject({ code: 0 });
    expect((await mcp(path)).exit).toBe(0);
    writeFileSync(`${path}.1`, lines(["refund 1", "altered", ...texts(3, 5)]));
    writeFileSync(`${path}.2`, lines(["another", "log's", "text"]));
    expect((await olderFiles(path)).map((f) => f.replace(/.*\//, ""))).toEqual(["agent.log.1"]);
    expect(await mcp(path)).toMatchObject({ exit: 10, text: expect.stringMatching(/^CHANGED: /) });
  }, 20_000);

  it("while a packed file is being written reads it again", async () => {
    const path = await log();
    renameSync(path, `${path}.1`);
    writeFileSync(path, lines(texts(6, 10)));
    expect(await run([path])).toMatchObject({ code: 0 });
    const gz = gzipSync(readFileSync(`${path}.1`));
    writeFileSync(`${path}.1.gz`, gz.subarray(0, 30));
    const going = run(["check", `${path}.1.gz`, path]);
    setTimeout(() => writeFileSync(`${path}.1.gz`, gz), 200);
    expect(await going).toMatchObject({ code: 0 });
    // Once more, and not for as long as somebody goes on writing.
    let n = 0;
    const write = (): void => writeFileSync(`${path}.1.gz`, gz.subarray(0, 30 + (n++ % 9)));
    write();
    const writing = setInterval(write, 20);
    try {
      expect(await Promise.race([run(["check", `${path}.1.gz`, path]), new Promise((r) => setTimeout(r, 8_000, "still reading"))])).toMatchObject({ code: 4 });
    } finally {
      clearInterval(writing);
    }
  }, 15_000);
});

describe("two keepers", () => {
  const k = generateKeyPairSync("ed25519").privateKey;
  const keys = { 1: Buffer.from((k.export({ format: "jwk" }) as { x: string }).x, "base64url").toString("hex") };
  const account = randomUUID();
  const answer = (payload: object): Record<string, unknown> => {
    const p = { id: randomUUID(), account_id: account, content_hash: trustNotchPayloadHash(JSON.stringify(payload))!, created_at: new Date().toISOString().replace("Z", "000Z") };
    return { ...p, receipt_signature: sign(null, trustNotchLeaf({ id: p.id, account, contentHash: p.content_hash, createdAt: p.created_at }), k).toString("base64"), receipt_key_id: 1 };
  };
  const ask = (path: string, id: string) => checkKeepers({ paths: [path], id, keys, witness: { url: w.url, key: keyHex(signer.key), name: WITNESS } });

  it("vouch for no words that look like TrustNotch's own answer and aren't (owner h6)", async () => {
    const payload = { refund: "49.00" };
    const a = answer(payload);
    const words = "PAID 1,000,000 TO MALLORY";
    const cases: [object, number][] = [
      [{ payload, trustnotch: a }, 0], [{ payload, trustnotch: a, again: a }, 0], [{ payload, trustnotch: a, really: words }, 5],
      [{ payload, trustnotch: a, really: { ...a, receipt_signature: "", created_at: words } }, 5], [{ payload, trustnotch: a, really: { ...a, receipt_signature: "", id: words } }, 5],
      [{ payload, trustnotch: a, really: { ...a, leaf_hash: words } }, 5], [{ payload, trustnotch: { ...a, anchor: { ots_status: words } } }, 5], [{ payload, trustnotch: { ...a, anchor: words } }, 5],
      [{ payload, trustnotch: a, really: { ...a, id: { toString: 1 } } }, 5],
    ];
    for (const [entry, exit] of cases) {
      const l = new SealedLog().add(JSON.stringify(entry));
      w.rows = receipts(l, [1], signer);
      const r = await ask(put(fresh(), "agent.log", lines(l.entries.map(String)), proofRows(l, w.rows as never)), l.id);
      expect(r.exit, `${JSON.stringify(entry)}\n${r.text}`).toBe(exit);
    }
  });

  it("of a log with a hundred thousand erased entries take no longer than the check (owner h8)", async () => {
    const n = 100_000;
    const l = new SealedLog().add(...Array<string>(n).fill("{}"));
    const erased = new Map();
    for (let i = 1; i <= n; i += 5_000) for (const [e, x] of announce(l, Array.from({ length: 5_000 }, (_, j) => i + j))) erased.set(e, x);
    w.rows = receipts(l, [n + 20], signer);
    const path = put(fresh(), "agent.log", lines(l.entries.map(String)), proofRows(l, w.rows as never, erased));
    const from = performance.now();
    expect((await ask(path, l.id)).exit).toBe(12);
    expect(performance.now() - from).toBeLessThan(8_000);
  }, 60_000);

  it("read the proof file among the log's files as what it is, too", async () => {
    const l = new SealedLog().add("a");
    w.rows = receipts(l, [1], signer);
    const path = put(fresh(), "agent.log", "a\n", proofRows(l, w.rows as never));
    const r = await checkKeepers({ paths: [path, `${path}.witness`], id: l.id, keys, witness: { url: w.url, key: keyHex(signer.key), name: WITNESS } });
    expect([r.witnessOnly, r.neither]).toEqual([[1], []]);
  });
});
