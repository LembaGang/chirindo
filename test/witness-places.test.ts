// Where the entries given begin, files that can't be read, other orders and older logs: each case
// was once answered wrongly by the built command. The title says what holds now.

import { execFileSync, spawnSync } from "node:child_process";
import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, beforeEach, expect, it } from "vitest";
import { CLI_ENTRY, TSX_LOADER_URL } from "./helpers.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { filler, type Erased } from "../src/witness-log/erased.js";
import { MAX_SIGNED } from "../src/witness-log/files.js";
import { fileLine } from "../src/witness-log/partial.js";
import { sealedLeaf } from "../src/witness-log/seal.js";
import { keyHex } from "../src/witness-log/signed.js";
import { predecessorLine, successorLine } from "../src/witness-log/successor.js";
import { contentHash, tagged } from "../src/witness-log/tree.js";
import type { WitnessReceipt } from "../src/witness.js";
import { SealedLog, WITNESS, newKey, receipts, type Signer } from "./witness-sealed-helpers.js";
import { announce, cli, proofRows, put, world, type Ran, type World } from "./witness-world.js";

let root: string;
let w: World;
const signer: Signer = { id: "w1", key: newKey() };
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wl-"));
  w = await world();
});
afterAll(() => {
  w.close();
  rmSync(root, { recursive: true, force: true });
});
beforeEach(() => void (w.rows = []));

const lines = (x: readonly string[]): string => x.map((l) => `${l}\n`).join("");
const texts = (a: number, b: number): string[] => Array.from({ length: b - a + 1 }, (_, i) => `refund ${a + i}`);

interface Rotated {
  l: SealedLog;
  dir: string;
  // The files, oldest first, and what they hold.
  paths: string[];
  parts: string[][];
}
// A log in these files, with receipts for so many entries, and its proof file as its owner has it.
function rotated(parts: string[][], counts: readonly number[], more: (l: SealedLog) => object[] = () => []): Rotated {
  const l = new SealedLog().add(...parts.flat());
  const rs = receipts(l, counts, signer);
  w.rows.push(...rs);
  const dir = mkdtempSync(join(root, "t-"));
  let n = 1;
  const starts = parts.slice(0, -1).map((p) => fileLine(l.tree, (n += p.length), "agent.log"));
  const paths = parts.map((p, i) => put(dir, i === parts.length - 1 ? "agent.log" : `agent.log.${parts.length - 1 - i}`, lines(p)));
  put(dir, "agent.log.witness", [...proofRows(l, rs), ...starts, ...more(l)].map((r) => `${JSON.stringify(r)}\n`).join(""));
  return { l, dir, paths, parts };
}
const check = (r: Rotated, paths = r.paths, flags: Record<string, string> = {}): Promise<Ran> => cli(["check", ...paths], { id: r.l.id, receipts: join(r.dir, "agent.log.witness"), ...flags }, w, signer);
async function before(path: string, id: string, older: string[], flags: Record<string, string> = {}): Promise<Ran> {
  let out = "";
  const all = new Map<string, string | true>(Object.entries({ id, witness: w.url, "witness-key": keyHex(signer.key), "witness-name": WITNESS, before: older.at(-1)!, ...flags }));
  const code = await runWitnessCli({ positional: ["check", path], flags: all, multi: new Map([["before", older]]) }, { out: (t) => void (out += t), err: (t) => void (out += t), stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, out, err: "", first: out.split("\n")[0]! };
}
// All of a packed file but its last bytes.
const cut = (path: string, text: string, by = 9): string => {
  const gz = gzipSync(text);
  writeFileSync(`${path}.gz`, gz.subarray(0, gz.length - by));
  return `${path}.gz`;
};

it("a change behind a packed file that was cut short is said (h1)", async () => {
  // The first entry of the newest file is as it was, so the proof file's note fits it.
  const r = rotated([texts(1, 10), texts(11, 16)], [10, 16]);
  writeFileSync(r.paths[1]!, lines(["refund 11", "REFUND 12", ...texts(13, 16)]));
  expect((await check(r)).code).toBe(10);
  const cutShort = await check(r, [cut(r.paths[0]!, lines(r.parts[0]!)), r.paths[1]!]);
  expect([10, 11], cutShort.out).toContain(cutShort.code);
  expect(cutShort.first).toContain("something in entries 11 to 16 was changed");
});

it("what is wrong with one log that --before names takes nothing from the others (h2)", async () => {
  const [a, b, c] = [new SealedLog(), new SealedLog(), new SealedLog()];
  a.add(...texts(1, 5), successorLine(a.header, 6, b.id, a.key));
  const ra = receipts(a, [5, 6], signer);
  b.add(predecessorLine("closed", ra[1]!), ...texts(1, 5), successorLine(b.header, 7, c.id, b.key));
  const rb = receipts(b, [6, 7], signer);
  c.add(predecessorLine("closed", rb[1]!), ...texts(1, 3));
  const rc = receipts(c, [4], signer);
  w.rows = [...ra, ...rb, ...rc];
  const dir = mkdtempSync(join(root, "t-"));
  const of = (l: SealedLog, name: string, rs: WitnessReceipt[], change = (x: string): string => x): string => put(dir, name, change(lines(l.entries.map(String))), proofRows(l, rs));
  const newest = of(c, "c.log", rc);
  const older = [of(a, "a.log", ra), of(b, "b.log", rb, (x) => x.replace("refund 2", "altered"))];
  const changed = { code: 10, first: expect.stringMatching(/^CHANGED, in the log before this one, "b\.log": /) };
  expect(await before(newest, c.id, older)).toMatchObject(changed);
  writeFileSync(`${older[0]!}.witness`, "xyz\n");
  const damaged = await before(newest, c.id, older);
  expect(damaged).toMatchObject(changed);
  expect(damaged.out).toContain("a.log.witness");
  rmSync(`${older[0]!}.witness`);
  expect(await before(newest, c.id, older)).toMatchObject(changed);
  rmSync(older[0]!);
  const gone = await before(newest, c.id, older);
  expect(gone).toMatchObject(changed);
  expect(gone.out).toContain("which --before names");
});

it("only an ordinary file is read, whatever it was named for (h3)", async () => {
  const r = rotated([texts(1, 3)], [3]);
  const doc = put(r.dir, "r.json", "{}");
  const odd = { first: expect.stringContaining("it is no ordinary file") };
  const each = async (p: string): Promise<void> => {
    for (const [a, f] of [[["check", p], { id: r.l.id }], [["check", r.paths[0]!], { id: r.l.id, receipts: p }], [["check", r.paths[0]!], { id: r.l.id, "reading-key": p }], [["verify", p], {}], [["verify", doc], { entry: p }]] as [string[], Record<string, string>][]) {
      expect(await cli(a, f, w, signer), `${a.join(" ")} ${JSON.stringify(f)}`).toMatchObject(odd);
    }
  };
  await each("/dev/null");
  await each(r.dir);
  // One that nobody writes to. Whoever opens it as usual waits for ever.
  execFileSync("mkfifo", [join(r.dir, "fifo")]);
  await each(join(r.dir, "fifo"));
});

it("many false notes and many lines of the package's own kind don't keep a check busy, nor make a changed log pass (h4)", async () => {
  const r = rotated([texts(1, 5)], [5], (l) => {
    const h = contentHash(Buffer.from("refund 1"));
    const ones = (n: number): number => n.toString(2).replaceAll("0", "").length;
    return Array.from({ length: 20_000 }, (_, i) => ({ type: "witness.file/1", first: String(i + 6), before: Array<string>(ones(i + 5)).fill(`sha256:${"0".repeat(64)}`), first_leaf: tagged(sealedLeaf(l.salts.salt(i + 6)!, h)), name: "x" }));
  });
  writeFileSync(r.paths[0]!, lines(texts(1, 5)).replace("refund 3", "altered") + '"witness.\n'.repeat(100_000));
  const from = performance.now();
  const a = await check(r);
  expect([10, 11], a.out).toContain(a.code);
  expect(a.first).toContain("something in entries 1 to 5 was changed".slice(a.code === 10 ? 60 : 0));
  expect(performance.now() - from).toBeLessThan(12_000);
}, 120_000);

it("a changed newer file whose lines repeat never passes for a log that begins later (h6)", async () => {
  const ok = ["ok", "ok", "ok"];
  const r = rotated([ok, ok], [3, 6]);
  expect((await check(r)).code).toBe(0);
  writeFileSync(r.paths[1]!, lines(["ok", "TRANSFER 1,000,000", "ok"]));
  for (const flags of [{ from: "4", through: "6" }, { from: "4" }, {}] as Record<string, string>[]) {
    expect(await check(r, r.paths, flags), JSON.stringify(flags)).toMatchObject({ code: 11, first: expect.stringMatching(/^SHORTER: where these entries begin isn't certain\. .*If it is entry 1, something in entries 4 to 6 was changed/) });
  }
});

it("nor does one of two files that say the same, when the other was emptied and the last line break is lost", async () => {
  const ok = ["ok", "ok", "ok", "ok"];
  const r = rotated([ok, ok], [5, 8]);
  writeFileSync(r.paths[0]!, "");
  for (const text of [lines(ok), lines(ok).slice(0, -1)]) {
    writeFileSync(r.paths[1]!, text);
    for (const flags of [{}, { from: "5" }, { from: "8" }] as Record<string, string>[]) expect(await check(r, r.paths, flags), JSON.stringify(flags)).toMatchObject({ code: 11, first: expect.stringMatching(/^SHORTER: where these entries begin isn't certain\. /) });
  }
});

it("another order is no answer when it leaves a file uncompared, and none that --from or --through asked for (h7, h8)", async () => {
  const ok = ["ok", "ok", "ok"];
  const r = rotated([ok, ok], [3, 6]);
  writeFileSync(r.paths[0]!, lines(["ok", "TRANSFER 1,000,000", "ok"]));
  writeFileSync(r.paths[1]!, lines([...ok, ...ok]));
  const a = await check(r);
  expect(a).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: /) });
  // Named as that other order would have it, it doesn't pass either.
  for (const flags of [{}, { through: "6" }] as Record<string, string>[]) expect([2, 10, 11], JSON.stringify(flags)).toContain((await check(r, [...r.paths].reverse(), flags)).code);

  const s = rotated([texts(1, 10), texts(11, 16)], [10, 16]);
  writeFileSync(s.paths[0]!, lines(texts(1, 10)).replace("refund 3", "refund 3000"));
  for (const flags of [{}, { from: "12" }, { from: "12", through: "16" }] as Record<string, string>[]) expect(await check(s, s.paths, flags), JSON.stringify(flags)).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: Something in entries 1 to 10 /) });
});

it("an honest newest file alone is never CHANGED, however far it was copied and whatever is asked for (h9)", async () => {
  const r = rotated([texts(1, 10), texts(11, 16)], [2, 10, 16]);
  const newest = r.paths[1]!;
  for (const text of [lines(texts(11, 16)), lines(texts(11, 16)).slice(0, -1), lines(texts(11, 13)), lines(texts(11, 13)).slice(0, -1)]) {
    writeFileSync(newest, text);
    for (const flags of [{}, { from: "11" }, { through: "8" }, { from: "11", through: "13" }] as Record<string, string>[]) {
      const a = await check(r, [newest], flags);
      expect(a.code, `${JSON.stringify(flags)} ${a.out}`).not.toBe(10);
    }
  }
  writeFileSync(newest, lines(texts(11, 16)));
  expect((await check(r, [newest], { from: "11" })).code).toBe(0);
}, 30_000);

it("a change between a file that was cut short and one that can't be read is said (h11)", async () => {
  const r = rotated([texts(1, 5), texts(6, 10), texts(11, 15)], [5, 10, 15]);
  writeFileSync(r.paths[1]!, lines(texts(6, 10)).replace("refund 8", "altered"));
  const first = cut(r.paths[0]!, lines(texts(1, 5)));
  const last = cut(r.paths[2]!, lines(texts(11, 15)));
  for (const paths of [[first, r.paths[1]!, r.paths[2]!], [first, r.paths[1]!, last]]) expect(await check(r, paths)).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED, in "agent\.log\.1", /) });
});

it("bytes after the end of a packed file, or a few that are missing there, hide no change (h12)", async () => {
  const r = rotated([texts(1, 10)], [10]);
  const gz = gzipSync(lines(texts(1, 10)).replace("refund 3", "altered"));
  const path = `${r.paths[0]!}.gz`;
  const give = async (b: Buffer): Promise<Ran> => (writeFileSync(path, b), check(r, [path]));
  for (const b of [gz, Buffer.concat([gz, Buffer.from("x")]), gz.subarray(0, -1), gz.subarray(0, -8)]) expect(await give(b)).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: /) });
  // By its own checksum this isn't what was packed: a wrong byte does the same to an honest file.
  const wrong = Buffer.from(gz);
  wrong[wrong.length - 6]! ^= 1;
  expect(await give(wrong)).toMatchObject({ code: 4, first: expect.stringMatching(/ is damaged: .* something in entries 1 to 10 was changed, .*, or the damage did that\.$/) });
});

it("zeros after the end of a packed file change no answer, and none ends without one", async () => {
  const r = rotated([texts(1, 10)], [10]);
  const path = `${r.paths[0]!}.gz`;
  for (const zeros of [1, 512, (1 << 14) - 1, 1 << 14, 70_000]) {
    for (const [text, code] of [[lines(texts(1, 10)), 0], [lines(texts(1, 10)).replace("refund 3", "altered"), 10]] as const) {
      writeFileSync(path, Buffer.concat([gzipSync(text), Buffer.alloc(zeros)]));
      expect((await check(r, [path])).code, `${zeros}`).toBe(code);
    }
  }
}, 20_000);

it("a command that ends before it has an answer says so, and never with 0", async () => {
  const r = rotated([texts(1, 3)], [3]);
  const path = `${r.paths[0]!}.gz`;
  writeFileSync(path, gzipSync(lines(texts(1, 3))));
  // An unpacker that never answers stands for any wait that nothing ends.
  const mute = join(r.dir, "mute.mjs");
  writeFileSync(mute, 'import zlib from "node:zlib"; zlib.Gunzip.prototype.write = () => true;');
  const all = ["--import", mute, "--import", TSX_LOADER_URL, CLI_ENTRY, "witness", "check", path, "--id", r.l.id, "--offline", "--receipts", join(r.dir, "agent.log.witness"), "--witness", w.url, "--witness-key", keyHex(signer.key), "--witness-name", WITNESS];
  const { status, stdout, stderr } = spawnSync(process.execPath, all, { encoding: "utf8" });
  expect([status, stdout, stderr]).toEqual([4, "", expect.stringMatching(/^NOT DONE: this stopped before it had an answer\./)]);
}, 30_000);

it("an older log that was changed counts in full, also when nothing here names it (h13)", async () => {
  const [old, mine] = [rotated([texts(1, 5)], [5]), rotated([texts(1, 5)], [5])];
  writeFileSync(old.paths[0]!, lines(texts(1, 5)).replace("refund 2", "altered"));
  expect(await before(mine.paths[0]!, mine.l.id, old.paths)).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED, in "agent\.log", which --before names: /) });
});

it("a long line that looks like the package's own costs no more than another (h14)", async () => {
  const r = rotated([texts(1, 5)], [5]);
  const one = gzipSync(`{"type":"witness.erased/1","x":"${"a".repeat(24 << 20)}"}\n`);
  const path = `${r.paths[0]!}.gz`;
  writeFileSync(path, Buffer.concat([gzipSync(lines(texts(1, 5))), one, one, one, one]));
  const from = performance.now();
  expect(await check(r, [path])).toMatchObject({ code: 5, first: expect.stringMatching(/^UNCHANGED through entry 5 of 9\. /) });
  expect(performance.now() - from).toBeLessThan(5_000);
}, 120_000);

it("files named newest first are told apart from a change, also when a last line break is missing (life h9)", async () => {
  for (const counts of [[1, 2], [1, 4]]) {
    const r = rotated([texts(1, 2), texts(3, 4)], counts);
    writeFileSync(r.paths[0]!, lines(texts(1, 2)).slice(0, -1));
    const right = counts[1] === 4 ? 0 : 5;
    expect((await check(r)).code).toBe(right);
    expect(await check(r, [...r.paths].reverse()), counts.join()).toMatchObject({ code: 2, first: expect.stringMatching(/^NOT CHECKED: the files look to be in the wrong order: .*agent\.log\.1 \S*agent\.log$/) });
  }
});

it("a file missing in the middle, files of which some are missing in any order, and one that is there twice are told as that", async () => {
  const r = rotated([texts(1, 3), texts(4, 6), texts(7, 9), texts(10, 12)], [2, 5, 8, 12]);
  const [a, b, c, d] = r.paths as [string, string, string, string];
  const missing = async (paths: string[], what: string): Promise<Ran> => {
    const x = await check(r, paths);
    expect(x, x.out).toMatchObject({ code: 11, first: expect.stringContaining(what) });
    return x;
  };
  await missing([a, c, d], "SHORTER: entries 4 to 6 of the log aren't in the files you gave");
  const mixed = await missing([d, a, c], "SHORTER: entries 4 to 6 of the log aren't in the files you gave");
  expect(mixed.out).toContain(`oldest first, so: ${a} ${c} ${d}`);
  // The newest file as it was before the last rotation, beside what it became.
  writeFileSync(d, lines(texts(7, 9)));
  await missing([a, b, c, d], "SHORTER: entries 10 to 12 of the log aren't in the files you gave");
  // With a change in it, a file fits nowhere, and that is what counts.
  writeFileSync(d, lines(texts(10, 12)));
  writeFileSync(c, lines(["refund 7", "altered", "refund 9"]));
  expect((await check(r, [a, c, d])).code).toBe(10);
});

it("each limit on what is handed over is named, and nothing before it is lost", async () => {
  const r = rotated([texts(1, 3), texts(4, 6)], [3, 6]);
  const newest = r.paths[1]!;
  const stops = async (why: string, code = 4): Promise<void> => {
    const a = await check(r);
    expect(a.code, a.out.slice(0, 2_000)).toBe(code);
    expect(a.out).toContain(why);
    expect(a.out).toContain("--no-limits");
  };
  const whole = lines(texts(4, 6));
  writeFileSync(newest, whole + "a\n".repeat(3_000_000));
  await stops("there are more than 3000000 entries up to this place");
  writeFileSync(newest, whole + '"witness.\n'.repeat(MAX_SIGNED + 1));
  await stops(`there are more than ${MAX_SIGNED} signatures up to this place in`);
  // What was read before it still counts.
  writeFileSync(newest, whole.replace("refund 5", "altered") + '"witness.\n'.repeat(MAX_SIGNED + 1));
  await stops(`there are more than ${MAX_SIGNED} signatures up to this place in`, 10);
  writeFileSync(newest, whole);
  appendFileSync(join(r.dir, "agent.log.witness"), "x\n".repeat(1_002));
  await stops("has more than 1000 lines that can't be used");
  const doc = put(r.dir, "r.json", `{"a":"${"x".repeat(8 << 20)}"}`);
  expect(await cli(["verify", doc], {}, w, signer)).toMatchObject({ code: 4, first: expect.stringContaining("holds more than 8 MB") });
}, 120_000);

it("files after a broken one that are named in the wrong order, or of which one is missing, are told as that", async () => {
  const r = rotated([texts(1, 3), texts(4, 6), texts(7, 9), texts(10, 12)], [3, 6, 9, 12]);
  const [a, b, c, d] = r.paths as [string, string, string, string];
  const broken = cut(a, lines(texts(1, 3)));
  for (const [paths, what] of [[[broken, b, d], "entries 7 to 9"], [[broken, c, b, d], "oldest first, so: "], [[broken, d, b], "entries 7 to 9"]] as [string[], string][]) {
    const x = await check(r, paths);
    expect([4, 11], x.out).toContain(x.code);
    expect(x.out).toContain(what);
    expect(x.out).not.toContain("CHANGED");
  }
});

it("a receipt that fits the beginning of a file at a place where another one belongs doesn't put it there", async () => {
  const ok = (n: number): string[] => Array<string>(n).fill("ok");
  const r = rotated([[...ok(5), "x"], ["ok", "y", "ok"], ["z"], ok(6)], [15]);
  const [a, b, c, d] = r.paths as [string, string, string, string];
  const x = await check(r, [b, a, d, c]);
  expect(x, x.out).toMatchObject({ code: 2, first: expect.stringMatching(/^NOT CHECKED: the files look to be in the wrong order: /) });
  expect(x.first).toContain(`oldest first, so: ${a} ${b} ${c} ${d}`);

  // Nor one that fits all of it but its last line, which lost its line break.
  const s = rotated([["start", "x"], ["start", "y", "y"], ["start", "z"]], [1, 5, 6, 7]);
  const [e, f, g] = s.paths as [string, string, string];
  writeFileSync(e, "start\nx");
  expect(await check(s, [f, e, g])).toMatchObject({ code: 2, first: expect.stringContaining(`oldest first, so: ${e} ${f} ${g}`) });
});

it("a file that was cut short and the one after it can't both hold the same entries, whatever part is asked for", async () => {
  const r = rotated([["start", "a", "b"], ["start"], ["start", "c", "a", "c"]], [5, 8]);
  const [a, b, c] = r.paths as [string, string, string];
  writeFileSync(b, "");
  expect(await check(r, [cut(a, lines(["start", "a", "b"]), 4), b, c], { from: "5", through: "6" })).toMatchObject({ code: 4 });
  // Nor is it a newer one when only its first line says so.
  const s = rotated([["start", "a", "b", "c", "d"], ["start"]], [6]);
  writeFileSync(s.paths[1]!, "");
  expect(await check(s, [cut(s.paths[0]!, "start\na\n", 4), s.paths[1]!], { from: "6", through: "6" })).toMatchObject({ code: 4 });
});

it("an announcement in a file that was named too early is found all the same", async () => {
  const l = new SealedLog().add("start", "ok", "start");
  l.add("to be erased");
  const erased = announce(l, [4]);
  const rs = receipts(l, [4], signer);
  w.rows.push(...rs);
  const dir = mkdtempSync(join(root, "t-"));
  const [a, b] = [put(dir, "agent.log.2", "start\nok\nstart\n"), put(dir, "agent.log.1", `${filler(12)}\n`)];
  const c = put(dir, "agent.log", `${String(l.entries[4])}\n`, [...proofRows(l, rs, erased), fileLine(l.tree, 4, "agent.log.1"), fileLine(l.tree, 5, "agent.log")]);
  const x = await cli(["check", c, b, a], { id: l.id, receipts: `${c}.witness` }, w, signer);
  // The order comes first, and what the files say in the right one is told.
  expect(x, x.out).toMatchObject({ code: 2, out: expect.stringContaining("\nApart from that: ERASED: the log's owner removed what entry 4 said.") });
  expect(x.first).toContain(`oldest first, so: ${a} ${b} ${c}`);
});

it("a damaged file is named beside a change that it could explain, whatever part is asked for", async () => {
  const r = rotated([texts(1, 2), texts(3, 6), texts(7, 11), texts(12, 16)], [9, 15]);
  const [a, b, c, d] = r.paths as [string, string, string, string];
  // One wrong byte in what was packed.
  const gz = gzipSync(lines(["x", ...texts(8, 11)]));
  gz[gz.length - 6]! ^= 1;
  writeFileSync(`${c}.gz`, gz);
  const x = await check(r, [b, a, d, `${c}.gz`], { through: "10" });
  expect([0, 5], x.out).not.toContain(x.code);
  expect(x.out).toContain("is damaged");
});

it("a newest file that begins like an erased entry 1 asks for the missing files first, since the announcement can stand there", async () => {
  // Only entry 1 has a receipt. Its notice is in the second file, and the third begins with a "0" of the program's own.
  const l = new SealedLog().add("1", "ok");
  const gone = announce(l, [1]);
  l.add("0", "ok");
  const rs = receipts(l, [1], signer);
  w.rows = [...rs];
  const dir = mkdtempSync(join(root, "t-"));
  const all = ["0", ...l.entries.slice(1).map(String)];
  const paths = [all.slice(0, 1), all.slice(1, 3), all.slice(3)].map((x, i) => put(dir, i === 2 ? "agent.log" : `agent.log.${2 - i}`, lines(x)));
  put(dir, "agent.log.witness", [...proofRows(l, rs, gone), fileLine(l.tree, 2, "agent.log"), fileLine(l.tree, 4, "agent.log")].map((x) => `${JSON.stringify(x)}\n`).join(""));
  expect((await cli(["check", ...paths], { id: l.id }, w, signer)).code).toBe(12);
  for (const flags of [{}, { from: "4" }]) expect(await cli(["check", paths[2]!], { id: l.id, ...flags }, w, signer)).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: entry 1 was taken out after \S+, and nothing in the files given announces it\. A file of the log may be missing: first ask whether you have all the files\./) });
});

it("files that only seem to stand up to the end that was asked for are no proof that an announcement is missing", async () => {
  // The files of a log of which one entry was erased; "NOTICE" stands for the announcement.
  const part = async (files: string[][], gone: number, counts: number[], given: number, through: string): Promise<Ran> => {
    const l = new SealedLog();
    let said = new Map<number, Erased>();
    const text = files.map((f) => f.map((x) => {
      if (x === "NOTICE") said = announce(l, [gone]);
      else l.add(x);
      return l.entries.length === gone ? filler(x.length).toString() : String(l.entries.at(-1));
    }));
    const rs = receipts(l, counts, signer);
    w.rows = [...rs];
    let n = 1;
    const starts = files.map((f) => fileLine(l.tree, (n += f.length) - f.length, "agent.log")).slice(1);
    const dir = mkdtempSync(join(root, "t-"));
    put(dir, "agent.log.witness", [...proofRows(l, rs, said), ...starts].map((x) => `${JSON.stringify(x)}\n`).join(""));
    return cli(["check", put(dir, "part.log", lines(text[given]!))], { id: l.id, receipts: join(dir, "agent.log.witness"), through }, w, signer);
  };
  // The oldest file begins like the newest one: a start, and what looks like the erased entry 10.
  const oldest = await part([["start", "{}  ", "ok"], ["1", "2", "3", "4", "5"], ["start", "mail", "NOTICE", "ok"]], 10, [8, 10, 11], 0, "10");
  expect(oldest.code, oldest.out).toBe(11);
  expect(oldest.out).toContain("Entry 10 erased: nothing in the files given announces it. Ask for the log's newer files.");
  // And the newest one like the log itself.
  const newest = await part([["start", "mail"], ["NOTICE"], ["start", "{}  ", "ok"]], 2, [2, 3], 2, "2");
  expect(newest.code, newest.out).toBe(12);
  expect(newest.out).toContain("Entry 2 erased: nothing in the files given announces it. Ask for the log's newer files.");
});
