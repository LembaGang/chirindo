// Whatever is handed over, a check ends, and says what it found by then: the limit on what is
// computed (limit.ts), files that are none, and work that used to grow with the square of their number.

import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { filler } from "../src/witness-log/erased.js";
import { Entries } from "../src/witness-log/files.js";
import { checkKeepers } from "../src/witness-log/keepers.js";
import { LIMIT, pause, within } from "../src/witness-log/limit.js";
import { olderFiles } from "../src/witness-log/older.js";
import { fileLine } from "../src/witness-log/partial.js";
import { buildActionReceipt, withText } from "../src/witness-log/receipt.js";
import { keyHex } from "../src/witness-log/signed.js";
import { loadIdentity, parseLogId, readPlace, stateDirFor, writePlace } from "../src/witness-log/state.js";
import { predecessorLine, successorLine } from "../src/witness-log/successor.js";
import type { WitnessReceipt } from "../src/witness.js";
import { SealedLog, WITNESS, newKey, receipts, type Signer } from "./witness-sealed-helpers.js";
import { announce, cli, jsonl, proofRows, put, textOf, world, type Ran, type World } from "./witness-world.js";

let root: string;
let w: World;
const signer: Signer = { id: "w1", key: newKey() };
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wn-"));
  w = await world();
});
afterAll(() => {
  w.close();
  rmSync(root, { recursive: true, force: true });
});
beforeEach(() => void (w.rows = []));
const { ms } = LIMIT;
afterEach(() => {
  LIMIT.ms = ms;
  vi.restoreAllMocks();
});
const fresh = (): string => mkdtempSync(join(root, "t-"));
const texts = (a: number, b: number): string[] => Array.from({ length: b - a + 1 }, (_, i) => `refund ${a + i}`);
const run = (positional: string[], flags: Record<string, string | true> = {}): Promise<Ran> => cli(positional, flags, w, signer);

interface Made {
  l: SealedLog;
  dir: string;
  paths: string[];
}
// A log in these files, receipts for so many entries, and its proof file.
function made(parts: string[][], counts: readonly number[]): Made {
  const l = new SealedLog().add(...parts.flat());
  const rs = receipts(l, counts, signer);
  w.rows.push(...rs);
  const dir = fresh();
  let n = 1;
  const starts = parts.slice(0, -1).map((p) => fileLine(l.tree, (n += p.length), "agent.log"));
  const paths = parts.map((p, i) => put(dir, i === parts.length - 1 ? "agent.log" : `agent.log.${parts.length - 1 - i}`, jsonl(p), i === parts.length - 1 ? [...proofRows(l, rs), ...starts] : undefined));
  return { l, dir, paths };
}
// The private folder that such a log's owner has.
function folder({ l, paths }: Made): string {
  const dir = stateDirFor(paths.at(-1)!);
  put(dir, "key.json", JSON.stringify({ header: l.header, jwk: l.key.export({ format: "jwk" }), reading_key: l.readingKey.toString("hex"), witness: { name: WITNESS, url: w.url, keys: [{ id: signer.id, hex: keyHex(signer.key) }] } }));
  return dir;
}

describe("the limit on what is computed", () => {
  it("holds for the check around it, and only there", async () => {
    LIMIT.ms = -1;
    expect(() => pause(1_000)).not.toThrow();
    await expect(within(true, async () => pause(1_000))).rejects.toThrow(/^NOT CHECKED to the end: this takes more than -0.001 seconds of computing\./);
    await expect(within(false, async () => pause(1_000))).resolves.toBeUndefined();
    await within(true, () => within(true, async () => pause(1_000)), 60_000);
  });

  // The clock goes on by one each time that somebody looks at it, so that the time can be up at any of these moments.
  const looks = async (most: number, act: () => Promise<Ran>): Promise<{ r: Ran; looked: number }> => {
    let looked = 0;
    const spy = vi.spyOn(process, "cpuUsage").mockImplementation(() => ({ user: ++looked * 1_000, system: 0 }));
    LIMIT.ms = most;
    const r = await act();
    spy.mockRestore();
    LIMIT.ms = ms;
    return { r, looked };
  };
  // Every moment, or many of them when there are more than that.
  async function atAnyMoment(act: () => Promise<Ran>, whole: number, may: readonly number[], also: (r: Ran, k: number) => void = () => {}): Promise<Map<number, number>> {
    const { r, looked } = await looks(1e9, act);
    expect(r, r.out).toMatchObject({ code: whole });
    const seen = new Map<number, number>();
    for (let k = 0; k <= looked; k += Math.max(1, Math.floor(looked / 150))) {
      const { r: x } = await looks(k, act);
      const over = x.code !== whole || x.out.includes("NOT CHECKED to the end") || x.err.includes("NOT CHECKED to the end");
      expect([...may, whole], `${k} of ${looked}: ${x.out}${x.err}`).toContain(x.code);
      if (over) expect(x.out + x.err, `${k} of ${looked}`).toContain("NOT CHECKED to the end: this takes more than");
      if (x.code === 4) expect(x.first, `${k} of ${looked}`).toMatch(/^NOT CHECKED( to the end)?(, in [^:]*)?: /);
      also(x, k);
      seen.set(x.code, (seen.get(x.code) ?? 0) + 1);
    }
    return seen;
  }

  it("ends the check of an honest log anywhere, and never with an accusation or a pass", async () => {
    const r = made([texts(1, 3), texts(4, 6), texts(7, 9)], [3, 6, 9]);
    const seen = await atAnyMoment(() => run(["check", ...r.paths], { id: r.l.id }), 0, [4]);
    expect(seen.get(4)).toBeGreaterThan(5);
    // Named newest first. What was found by then is that they don't fit in that order.
    await atAnyMoment(() => run(["check", ...[...r.paths].reverse()], { id: r.l.id }), 2, [4], (x) => {
      if (x.code !== 2) expect(x.out).toContain("NOT CHECKED to the end: ");
      expect(x.out).not.toContain("FALSE CLAIM");
    });
    // With the owner's own folder, and nothing recorded of the newest file.
    folder(r);
    await atAnyMoment(() => run(["check", ...r.paths]), 0, [4]);
    expect(await run(["check", ...r.paths], { id: r.l.id, "no-limits": true })).toMatchObject({ code: 0 });
  });

  it("keeps a change that was found by then, and missing entries", async () => {
    const r = made([texts(1, 3), texts(4, 6), texts(7, 9)], [3, 6, 9]);
    writeFileSync(r.paths[1]!, "refund 4\naltered\nrefund 6\n");
    const seen = await atAnyMoment(() => run(["check", ...r.paths], { id: r.l.id }), 10, [4]);
    expect(seen.get(4)).toBeGreaterThan(5);
    // Not only when it got to its end.
    let both = 0;
    await atAnyMoment(() => run(["check", ...r.paths], { id: r.l.id }), 10, [4], (x) => void (both += Number(x.code === 10 && x.out.includes("\nApart from that: NOT CHECKED to the end: "))));
    expect(both).toBeGreaterThan(1);
    const short = made([texts(1, 3), texts(4, 6), texts(7, 9)], [3, 6, 9]);
    await atAnyMoment(() => run(["check", short.paths[1]!, short.paths[2]!], { id: short.l.id }), 11, [4]);
  });

  it("never makes an honest log out to be changed or cut: files in every order, some of them missing, closed, with others before them", async () => {
    const l = new SealedLog().add(...texts(1, 8));
    const next = new SealedLog();
    l.add(successorLine(l.header, 9, next.id, l.key));
    const rs = receipts(l, [2, 5, 9], signer);
    const all = [texts(1, 3), texts(4, 6), [...texts(7, 8), l.entries.at(-1)!.toString()]];
    next.add(predecessorLine("closed", rs.at(-1)!), "x");
    const ns = receipts(next, [2], signer);
    w.rows = [...rs, ...ns];
    // As the proof file notes where they begin, or without that, and with names that tell the order or not.
    for (const [noted, name] of [[true, (i: number) => (i === 2 ? "agent.log" : `agent.log.${2 - i}`)], [false, (i: number) => (i === 2 ? "agent.log" : `agent.log.${2 - i}`)], [false, (i: number) => ["m", "a", "agent.log"][i]!]] as const) {
      const dir = fresh();
      const paths = all.map((f, i) => put(dir, name(i), jsonl(f), i === 2 ? [...proofRows(l, rs), ...(noted ? [4, 7].map((n) => fileLine(l.tree, n, "agent.log")) : [])] : undefined));
      for (const order of [[2, 1, 0], [1, 0, 2], [0, 2, 1], [0, 2], [2, 0], [2, 1]]) {
        const files = order.map((i) => paths[i]!);
        const { code: whole } = await run(["check", ...files], { id: l.id });
        await atAnyMoment(() => run(["check", ...files], { id: l.id }), whole, [4]);
      }
      const path = put(dir, "next.log", jsonl(next.entries.map(String)), proofRows(next, ns));
      const { code } = await run(["check", path], { id: next.id, before: paths[2]! });
      await atAnyMoment(() => run(["check", path], { id: next.id, before: paths[2]! }), code, [4]);
    }
  }, 120_000);

  it("names a changed entry though a stranger's private folder holds nothing but room, or more than there is time for (F3)", async () => {
    for (const hole of [true, false]) {
      const r = made([texts(1, 5)], [5]);
      writeFileSync(r.paths[0]!, jsonl(["refund 1", "altered", ...texts(3, 5)]));
      const dir = folder(r);
      const N = hole ? 20_000_000 : 300_000;
      const id = loadIdentity(dir);
      put(dir, "leaves", "");
      if (hole) truncateSync(join(dir, "leaves"), N * 32);
      else writeFileSync(join(dir, "leaves"), Buffer.alloc(N * 32, "x"));
      writePlace(dir, id, { ...readPlace(dir, id), start: N - 1 }, () => true);
      LIMIT.ms = hole ? 1_500 : 400;
      const a = await run(["check", r.paths[0]!]);
      LIMIT.ms = ms;
      // A hole says that nothing was recorded. When the time wasn't enough, the files could begin where the
      // folder would have said: then it isn't certain, and what was seen is named.
      if (hole) expect(a, a.out).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: .*ntries 1 to 5 /) });
      else expect(a, a.out).toMatchObject({ code: 4, out: expect.stringMatching(/^NOT CHECKED to the end: .*\nAs far as it was compared: CHANGED: .*ntries 1 to 5 /) });
    }
  }, 60_000);

  it("holds for the logs before it, for erased entries, a broken file and one that is no proof file", async () => {
    const old = new SealedLog().add(...texts(1, 4));
    const l = new SealedLog();
    old.add(successorLine(old.header, 5, l.id, old.key));
    const olds = receipts(old, [2, 5], signer);
    l.add(predecessorLine("closed", olds[1]!), ...texts(2, 5));
    const erased = announce(l, [3]);
    const rs = receipts(l, [2, 6], signer);
    w.rows = [...olds, ...rs];
    const dir = fresh();
    const before = put(dir, "old.log", textOf(old).replace("refund 2", "altered"), proofRows(old, olds));
    const path = put(dir, "new.log", textOf(l, erased), proofRows(l, rs, erased));
    await atAnyMoment(() => run(["check", path], { id: l.id, before }), 10, [4]);
    writeFileSync(before, textOf(old));
    await atAnyMoment(() => run(["check", path], { id: l.id, before }), 12, [4, 5]);
    const r = made([texts(1, 3), texts(4, 6), texts(7, 9)], [3, 6, 9]);
    const gz = gzipSync(jsonl(texts(1, 3)));
    writeFileSync(`${r.paths[0]!}.gz`, gz.subarray(0, gz.length - 9));
    await atAnyMoment(() => run(["check", `${r.paths[0]!}.gz`, r.paths[1]!, r.paths[2]!, `${r.paths[2]!}.witness`], { id: r.l.id }), 4, []);
  }, 30_000);

  it("holds for keepers and verify", async () => {
    const r = made([texts(1, 3)], [3]);
    const proofs = put(fresh(), "tn", jsonl(Array.from({ length: 300 }, () => ({ version: { proof_format: 1 } }))));
    await atAnyMoment(() => run(["keepers", ...r.paths], { id: r.l.id }), 5, [4]);
    await atAnyMoment(() => run(["keepers", ...r.paths], { id: r.l.id, trustnotch: proofs }), 4, []);
    const [one] = w.rows as WitnessReceipt[];
    const file = put(fresh(), "r.json", JSON.stringify(withText(buildActionReceipt(r.l.tree, parseLogId(r.l.id), 2, one!, r.l.salts.salt(2)), Buffer.from("refund 2"))));
    await atAnyMoment(() => run(["verify", file], { entry: r.paths[0]!, receipts: `${r.paths[0]!}.witness` }), 0, [4]);
    LIMIT.ms = -1;
    expect(await run(["verify", file], { entry: r.paths[0]!, "no-limits": true })).toMatchObject({ code: 0 });
  });
});

describe("only ordinary files are read (owner h1)", () => {
  const PRIVATE = ["key.json", "state.json", "leaves", "batches.json", "erasing.json"];

  it.skipIf(process.platform === "win32")("in a private folder, too: a pipe, or a link to a device", async () => {
    for (const name of PRIVATE) {
      for (const kind of ["pipe", "device"] as const) {
        const r = made([texts(1, 3)], [3]);
        const at = join(folder(r), name);
        rmSync(at, { force: true });
        if (kind === "pipe") execFileSync("mkfifo", [at]);
        else symlinkSync("/dev/zero", at);
        // Whoever reads the pipe all the same gets this, and doesn't hold up the test.
        const writer = kind === "pipe" ? spawn("sh", ["-c", `echo '{"last":{},"ahead":[],"open":"read"}' > "$0"`, at], { stdio: "ignore" }) : undefined;
        const a = await run(["check", ...r.paths]);
        writer?.kill();
        if (name === "key.json") expect(a, `${kind} ${a.err}`).toMatchObject({ code: 2, err: expect.stringContaining("it is no ordinary file") });
        else expect(a, `${name} ${kind} ${a.out}${a.err}`).toMatchObject({ code: name === "erasing.json" ? 2 : 0 });
        expect(a.out).not.toContain('"read"');
        if (existsSync(at)) rmSync(at);
      }
    }
  }, 60_000);

  it("and none of more than 32 MB", async () => {
    const r = made([texts(1, 3)], [3]);
    truncateSync(join(folder(r), "key.json"), 2 ** 25 + 1);
    expect(await run(["check", ...r.paths])).toMatchObject({ code: 4, err: expect.stringContaining("holds more than 32 MB") });
  });
});

describe("work that grew with the square of what was handed over", () => {
  const quick = async <T>(most: number, act: () => Promise<T> | T): Promise<T> => {
    const from = process.cpuUsage();
    const out = await act();
    const { user, system } = process.cpuUsage(from);
    expect((user + system) / 1_000).toBeLessThan(most);
    return out;
  };

  it("thousands of small files, one of them altered, or with a proof file's name (owner h2)", async () => {
    const F = 4_000;
    const r = made(Array.from({ length: F }, (_, i) => texts(2 * i + 1, 2 * i + 2)), [2 * F]);
    writeFileSync(`${r.paths.at(-1)!}.witness`, jsonl(proofRows(r.l, w.rows as WitnessReceipt[])));
    expect(await quick(12_000, () => run(["check", ...r.paths], { id: r.l.id }))).toMatchObject({ code: 0 });
    writeFileSync(r.paths[1]!, "refund 3\naltered\n");
    expect(await quick(12_000, () => run(["check", ...r.paths], { id: r.l.id }))).toMatchObject({ code: 10 });
    const dir = fresh();
    const named = Array.from({ length: F }, (_, i) => put(dir, `a${i}.witness`, `{"n":${i}}\n`));
    expect(await quick(12_000, () => run(["check", ...named], { id: r.l.id, receipts: `${r.paths.at(-1)!}.witness` }))).toMatchObject({ code: 11 });
  }, 240_000);

  it("files of erased entries, compared with each other (owner h3)", () => {
    const [a, b] = ["a", "b"].map((x) => Entries.of([...Array<Buffer>(200_000).fill(Buffer.from('{"erased":true}')), Buffer.from(x)])) as [Entries, Entries];
    const slice = vi.spyOn(Entries.prototype, "slice");
    expect(a.sameUpTo(b)).toBe(200_000);
    expect(b.sameUpTo(b)).toBe(200_001);
    expect(slice).not.toHaveBeenCalled();
  });

  it("entries that look like TrustNotch's answers and hold none (owner h4)", async () => {
    const ask = (path: string, id: string) => checkKeepers({ paths: [path], id, witness: { url: w.url, key: keyHex(signer.key), name: WITNESS } });
    const deep = "[".repeat(450_000) + "]".repeat(450_000);
    const r = made([["a", `{"content_hash":${deep}}`]], [2]);
    expect(await quick(1_000, () => ask(r.paths[0]!, r.l.id))).toMatchObject({ exit: 5, witnessOnly: [1, 2] });
    // With all the names in it each is looked at, up to a limit for all of them.
    writeFileSync(r.paths[0]!, `a\n{"content_hash":${deep}}\n${`{"content_hash":1,"receipt_signature":2,"x":"${"y".repeat(1_000_000)}"}\n`.repeat(140)}`);
    expect(await ask(r.paths[0]!, r.l.id)).toMatchObject({ exit: 4, text: expect.stringMatching(/^NOT CHECKED: there are more than 128 MB of entries to compare/) });
  }, 60_000);

  it("a private folder with a record of a million entries that takes no room (reader 4)", async () => {
    const r = made([["x", "y"]], [2]);
    writeFileSync(r.paths[0]!, "x\nz\n");
    put(r.dir, "agent.log.1", "q\n");
    const dir = folder(r);
    put(dir, "leaves", "");
    truncateSync(join(dir, "leaves"), 32e6);
    const id = loadIdentity(dir);
    writePlace(dir, id, { ...readPlace(dir, id), start: 1e6, read: Array.from({ length: 1_000 }, (_, i) => ({ id: `9.${i}`, time: `${i}`, size: 2, from: 0, to: 1e6 })) }, () => true);
    const { rss } = process.memoryUsage();
    expect(await quick(15_000, () => run(["check", r.paths[0]!]))).toMatchObject({ code: 10 });
    expect(process.memoryUsage().rss - rss).toBeLessThan(600e6);
  }, 60_000);

  it("a private folder whose record of older files is nonsense, signed with its key", async () => {
    const r = made([["x", "y"]], [2]);
    writeFileSync(r.paths[0]!, "x\nz\n");
    put(r.dir, "agent.log.1", "q\n");
    const dir = folder(r);
    const id = loadIdentity(dir);
    const good = readPlace(dir, id);
    for (const read of [null, 5, "x", [null], [[]], [{}], [{ id: "1", time: "x", size: 0, from: 0, to: 1 }], [{ id: "1", time: "1", size: 0, from: -1, to: 1e300 }]]) {
      writePlace(dir, id, { ...good, read: Object.assign(read ?? {}, { slice: () => read }) as never }, () => true);
      expect(await run(["check", r.paths[0]!]), JSON.stringify(read)).toMatchObject({ code: 10, out: expect.stringMatching(/^CHANGED/) });
    }
  });

  it("a year of rotated files on record, of which a few are there (reader r5)", async () => {
    const r = made([["x"]], [1]);
    const dir = folder(r);
    const [DAYS, N] = [365, 12_000];
    const l = Entries.of(Array.from({ length: DAYS * N }, (_, i) => Buffer.from(`${i}`)));
    writeFileSync(join(dir, "leaves"), Buffer.concat([l.bytes, Entries.of([Buffer.from("x")]).bytes]));
    for (let k = 1; k <= 7; k++) put(r.dir, `agent.log.${k}`, jsonl(Array.from({ length: N }, (_, i) => (k === 3 && i % 3 === 0 ? "altered" : `${(DAYS - k) * N + i}`))));
    put(r.dir, "agent.log.8", jsonl(Array.from({ length: N }, (_, i) => `other ${i}`)));
    const id = loadIdentity(dir);
    writePlace(dir, id, { ...readPlace(dir, id), start: DAYS * N, read: Array.from({ length: DAYS }, (_, i) => ({ id: `9.${i}`, time: `${i}`, size: 2, from: i * N, to: (i + 1) * N })) }, () => true);
    const found = await quick(4_000, () => olderFiles(r.paths[0]!));
    // One in which something was changed is still that file. The eighth is another's.
    expect(found.map((p) => p.split(".").at(-1))).toEqual(["7", "6", "5", "4", "3", "2", "1"]);
  }, 60_000);
});

describe("what is said", () => {
  it("12 only when nothing else is wrong: entries that couldn't be compared come first (owner h6)", async () => {
    const l = new SealedLog().add(...texts(1, 3));
    const erased = announce(l, [2]);
    l.add(...texts(5, 9));
    const rs = receipts(l, [4, 9], signer);
    w.rows = rs;
    const gz = gzipSync(textOf(l, erased).replaceAll(/refund ([5-9])/g, "altered $1"));
    const path = put(fresh(), "a.log.gz", "", proofRows(l, rs, erased));
    writeFileSync(path, gz.subarray(0, gz.length - 12));
    const a = await run(["check", path], { id: l.id, json: true });
    const o = JSON.parse(a.out) as Record<string, unknown>;
    expect(o).toMatchObject({ exit: 4, verdict: "NOT CHECKED", erased: [{ entry: 2 }] });
    expect(o["text"]).toContain("\nApart from that: ERASED: the log's owner removed what entry 2 said. The other 3 entries up to entry 4 are what the witness saw.\n");
  });

  it("the other entries are those that weren't erased (owner h9)", async () => {
    const l = new SealedLog().add(...texts(1, 2));
    const erased = announce(l, [1]);
    w.rows = receipts(l, [2, 3], signer);
    const path = put(fresh(), "agent.log", textOf(l, erased), proofRows(l, w.rows as WitnessReceipt[], erased));
    expect(await run(["check", path], { id: l.id, through: "2" })).toMatchObject({ code: 12, first: "ERASED: the log's owner removed what entry 1 said. The other entry up to entry 2 is what the witness saw." });
  });

  it("a list of what notices name has an end, and JSON has each (owner h9)", async () => {
    const l = new SealedLog().add(...texts(1, 5));
    w.rows = receipts(l, [5], signer);
    const leaf = l.tree.leaf(0);
    for (let j = 0; j < 10; j++) announce(l, Array.from({ length: 5_000 }, (_, i) => 1e6 + (j * 5_000 + i) * 2), undefined, () => leaf);
    const path = put(fresh(), "agent.log", textOf(l), proofRows(l, w.rows as WitnessReceipt[]));
    for (const altered of [false, true]) {
      if (altered) writeFileSync(path, textOf(l).replace("refund 3", "altered"));
      const o = JSON.parse((await run(["check", path], { id: l.id, json: true })).out) as { exit: number; text: string; announcedNotGiven?: unknown[]; erased?: unknown[] };
      expect(o.exit).toBe(altered ? 10 : 5);
      expect(o.text.length).toBeLessThan(30_000);
      expect(o.text).toContain("... (50000 in all: --json has them)");
      expect(altered ? o.erased : o.announcedNotGiven).toHaveLength(50_000);
    }
  }, 60_000);

  it("an odd line before a proof file's header doesn't hide the older log that it belongs to (owner h5)", async () => {
    const old = new SealedLog().add(...texts(1, 4));
    const l = new SealedLog();
    old.add(successorLine(old.header, 5, l.id, old.key));
    const olds = receipts(old, [5], signer);
    l.add(predecessorLine("closed", olds[0]!), ...texts(2, 5));
    const rs = receipts(l, [5], signer);
    w.rows = [...olds, ...rs];
    const dir = fresh();
    const before = put(dir, "old.log", textOf(old).replace("refund 2", "altered"));
    const path = put(dir, "new.log", textOf(l), proofRows(l, rs));
    const rows = jsonl(proofRows(old, olds));
    for (const first of ["", "{}\n", "\n", "no json\n", `${JSON.stringify(l.header).replace("kid", "kid2")}\n`, `${"x".repeat(5_000)}\n`, "[]\r\n\r\n"]) {
      writeFileSync(`${before}.witness`, first + rows);
      expect(await run(["check", path], { id: l.id, before }), JSON.stringify(first).slice(0, 40)).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED, in the log before this one/) });
    }
    writeFileSync(`${before}.witness`, "{}\n{}\n");
    expect((await run(["check", path], { id: l.id, before })).out).toContain("has no line that is a log's header");
  });

  it("verify calls an entry erased only when the filler stands at its place, and a notice names it (owner h7)", async () => {
    const l = new SealedLog().add(...texts(1, 4));
    const [r] = receipts(l, [4], signer);
    const file = put(fresh(), "r.json", JSON.stringify(withText(buildActionReceipt(l.tree, parseLogId(l.id), 2, r!, l.salts.salt(2)), Buffer.from("refund 2"))));
    const line = [...announce(l, [2]).values()][0]!.line;
    const erased = filler(8).toString();
    const ask = async (...entries: string[]): Promise<Ran> => run(["verify", file], { entry: put(fresh(), "agent.log", jsonl(entries)) });
    expect(await ask("refund 1", erased, "refund 3", "refund 4", line)).toMatchObject({ code: 0, out: expect.stringContaining("The log's owner has erased this entry in the log since") });
    for (const entries of [["refund 1", "altered", "refund 3", "refund 4", line], ["refund 1", "altered", erased, "refund 4", line], ["refund 1", erased, "refund 3", "refund 4"], [line, "refund 1"]]) {
      const a = await ask(...entries);
      expect(a, a.err).toMatchObject({ code: 4, first: expect.stringMatching(/^NOT FOUND: /) });
      expect(a.first.includes("The log says that entry 2 was erased")).toBe(entries.includes(line));
    }
    // The notice alone is an entry like any other.
    expect(await run(["verify", file], { entry: line })).toMatchObject({ code: 4 });
  });

  it("keepers speak of the entries that the witness's part was about, whoever writes to the files meanwhile (owner h8)", async () => {
    const r = made([texts(1, 3)], [3]);
    const ask = () => checkKeepers({ paths: r.paths, id: r.l.id, witness: { url: w.url, key: keyHex(signer.key), name: WITNESS } });
    const swap = (text: string): void => void (w.hook = (p) => (p.endsWith("/anchor") && writeFileSync(r.paths[0]!, text), undefined));
    try {
      swap(jsonl(texts(1, 3)).replace("refund 2", "altered"));
      expect(await ask()).toMatchObject({ exit: 4, text: expect.stringMatching(/^NOT CHECKED: the log's files were changed while they were read\./), both: [], witnessOnly: [] });
      for (const [text, exit] of [[jsonl(texts(1, 2)), 4], [jsonl(texts(1, 5)), 5]] as const) {
        writeFileSync(r.paths[0]!, jsonl(texts(1, 3)));
        swap(text);
        // New entries aren't spoken of, and don't stand in the way.
        const a = await ask();
        expect(a, a.text).toMatchObject({ exit, witnessOnly: exit === 5 ? [1, 2, 3] : [], neither: [] });
      }
    } finally {
      w.hook = undefined;
    }
  });

  it("two orders of the newer files never ask for each other: the newest one, without a receipt, isn't the log's beginning (reader 3)", async () => {
    const r = made([texts(1, 5), texts(6, 9), texts(10, 11)], [5, 9]);
    // Rotated since the last receipt: nothing notes where the newest one begins.
    writeFileSync(`${r.paths[2]!}.witness`, jsonl([...proofRows(r.l, w.rows as WitnessReceipt[]), fileLine(r.l.tree, 6, "agent.log")]));
    const [, b, c] = r.paths as [string, string, string];
    const a = await run(["check", b, c], { id: r.l.id });
    expect(a).toMatchObject({ code: 11, first: "SHORTER: entries 6 to 9 are unchanged. Entries 1 to 5 are not in the files you gave. If these are all of the log's files, those entries were changed or taken out, and the owner has to explain it. 2 entries after 9 NOT COVERED." });
    expect(a.out).not.toContain("oldest first, so:");
    expect(await run(["check", b, c], { id: r.l.id, from: "6" })).toMatchObject({ code: 5 });
    const back = await run(["check", c, b], { id: r.l.id });
    expect(back.out).toContain(`Name them oldest first, so: ${b} ${c}`);
    expect(back.code).toBe(11);
    // The oldest by the names can be the log's beginning though no receipt reaches it.
    const gap = made([texts(1, 2), texts(3, 5), texts(6, 9)], [5, 9]);
    const [first, , last] = gap.paths as [string, string, string];
    for (const files of [[first, last], [last, first]]) expect(await run(["check", ...files], { id: gap.l.id })).toMatchObject({ code: 11, first: expect.stringMatching(/^SHORTER: entries 3 to 5 of the log aren't in the files you gave/) });
  });
});
