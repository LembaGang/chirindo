// The files beside a log that weren't given: what the owner's own folder knows of them is asked for first,
// and they are read a piece at a time, whatever they hold.
//
// Random rotated logs with their private folder, checked without an ID: an honest one is never only
// accused, whichever of its files are missing and however often it was rotated since anything was recorded;
// and with all its files, or with a change that a receipt shows in those given, a dishonest one is no better
// off for what lies beside it. SEEDS=<n> and FROM=<seed> for more.

import fs, { existsSync, mkdtempSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { fileId } from "../src/witness-log/files.js";
import { fileLine } from "../src/witness-log/partial.js";
import { keyHex, sha256 } from "../src/witness-log/signed.js";
import { loadIdentity, readPlace, stateDirFor, writePlace } from "../src/witness-log/state.js";
import { Dice } from "./witness-dice.js";
import { hurry } from "./witness-rotation-ways.js";
import { SealedLog, WITNESS, newKey, receipts, type Signer } from "./witness-sealed-helpers.js";
import { cli, jsonl, proofRows, put, world, type Ran, type World } from "./witness-world.js";

const SEEDS = Number(process.env["SEEDS"] ?? 150);
const FROM = Number(process.env["FROM"] ?? 1);
const signer: Signer = { id: "w1", key: newKey() };
let root = "";
let w: World;
let calm: () => void;
beforeAll(async () => {
  calm = hurry();
  root = mkdtempSync(join(tmpdir(), "wb-"));
  w = await world();
});
afterAll(() => {
  calm();
  w.close();
  rmSync(root, { recursive: true, force: true });
});
beforeEach(() => void (w.rows = []));
const run = (positional: string[], flags: Record<string, string | true> = {}): Promise<Ran> => cli(positional, flags, w, signer);
const short = (o: string): string => o.replaceAll(/[^\s"]*\/(?=agent\.log)/g, "").replaceAll(/ --witness \S+ --witness-key \S+ --witness-name \S+/g, "");

interface Kept {
  l: SealedLog;
  dir: string;
  log: string;
  // The files as they lie there, oldest first.
  paths: string[];
}
// A log in these files. The first `known` of them were read, the last of those up to entry `upTo`, and since then
// the log was rotated once for each file after them.
function kept(files: readonly (readonly string[])[], known: number, counts: readonly number[], o: { upTo?: number; copied?: boolean; packed?: ReadonlySet<number> } = {}): Kept {
  const l = new SealedLog().add(...files.flat());
  const starts = files.map((_, i) => files.slice(0, i).flat().length);
  const on = o.upTo ?? starts[known] ?? l.entries.length;
  const rs = receipts(l, counts, signer);
  w.rows.push(...rs);
  const dir = mkdtempSync(join(root, "b-"));
  const n = files.length;
  const paths = files.map((f, i) => {
    const p = put(dir, i === n - 1 ? "agent.log" : `agent.log.${n - 1 - i}`, jsonl(f));
    if (i === n - 1 || o.packed?.has(i) !== true) return p;
    writeFileSync(p, gzipSync(jsonl(f)));
    renameSync(p, `${p}.gz`);
    return `${p}.gz`;
  });
  const log = paths.at(-1)!;
  writeFileSync(`${log}.witness`, jsonl([...proofRows(l, rs), ...starts.slice(1, known).filter((s) => s < on).map((s) => fileLine(l.tree, s + 1, "agent.log"))]));
  const own = stateDirFor(log);
  put(own, "key.json", JSON.stringify({ header: l.header, jwk: l.key.export({ format: "jwk" }), reading_key: l.readingKey.toString("hex"), witness: { name: WITNESS, url: w.url, keys: [{ id: signer.id, hex: keyHex(signer.key) }] } }));
  writeFileSync(join(own, "leaves"), Buffer.concat(l.entries.slice(0, on).map((e) => sha256(e))));
  const id = loadIdentity(own);
  const st = paths.map((p) => statSync(p, { bigint: true }));
  const idOf = (i: number): string => (o.copied === true ? `9.${i}` : fileId(st[i]!));
  writePlace(own, id, { ...readPlace(own, id), start: starts[known - 1]!, file: idOf(known - 1), read: starts.slice(0, known - 1).map((from, i) => ({ id: idOf(i), time: String(st[i]!.mtimeNs), size: Number(st[i]!.size), from, to: starts[i + 1]! })) }, () => true);
  return { l, dir, log, paths };
}
const texts = (a: number, b: number): string[] => Array.from({ length: b - a + 1 }, (_, i) => `refund ${a + i}`);
const cut = (all: readonly string[], ...ends: number[]): string[][] => ends.map((e, i) => all.slice(ends[i - 1] ?? 0, e));

describe("an older file of an honest log is missing among those given, and no ID", () => {
  it("rotated twice while nothing looked: it is asked for, and the log isn't accused (F1)", async () => {
    for (const packed of [new Set<number>(), new Set([0])]) {
      const { paths } = kept(cut(texts(1, 13), 3, 7, 13), 1, [3], { packed });
      const a = await run(["check", ...paths.slice(1)]);
      expect(a, a.out).toMatchObject({ code: 11, first: expect.stringMatching(/^SHORTER: where these entries begin isn't certain\. If the first is entry 4, as this log's own folder says, entries 1 to 3 are not in the files you gave/) });
      expect(a.out).toContain("Ask whether these are all of the log's files.");
      // The number counts the files between, too.
      expect(await run(["check", paths[2]!])).toMatchObject({ code: 11, first: expect.stringContaining("If the first is entry 8, as this log's own folder says, entries 1 to 7 are not in") });
      expect((await run(["check", ...paths])).code).toBe(5);
    }
  });

  it("rotated between listing the names and the check", async () => {
    const { dir, log, paths } = kept(cut(texts(1, 7), 3, 7), 2, [3, 7]);
    expect((await run(["check", ...paths])).code).toBe(0);
    for (const more of [[], ["refund 8"], texts(8, 20)]) {
      renameSync(join(dir, "agent.log.1"), join(dir, "agent.log.2"));
      renameSync(log, join(dir, "agent.log.1"));
      writeFileSync(log, jsonl(more));
      const a = await run(["check", ...paths]);
      expect(a, a.out).toMatchObject({ code: 11, first: expect.stringMatching(/^SHORTER: /) });
      expect(a.out).toMatch(/ntries 1 to \d+ are not in/);
      // Once more, and none of those given is on record.
      renameSync(join(dir, "agent.log.2"), join(dir, "agent.log.3"));
      renameSync(join(dir, "agent.log.1"), join(dir, "agent.log.2"));
      renameSync(log, join(dir, "agent.log.1"));
      writeFileSync(log, jsonl(["x", "y"]));
      const b = await run(["check", ...paths]);
      if (more.length > 0) expect(b, b.out).toMatchObject({ code: 11, first: expect.stringMatching(/^SHORTER: where these entries begin isn't certain\. If the first is entry 8, /) });
      renameSync(join(dir, "agent.log.2"), log);
      renameSync(join(dir, "agent.log.3"), join(dir, "agent.log.1"));
    }
  });

  it("rotated while its files are read: they are read again", async () => {
    const { dir, log, paths } = kept(cut(texts(1, 7), 3, 7), 2, [3, 7]);
    // Right before the second of the two files is opened, the log is rotated, and its program goes on.
    const open = fs.openSync;
    let reading = false;
    w.hook = (p) => void (reading ||= p.endsWith("/keys"));
    fs.openSync = (path, ...how) => {
      if (reading && path === log) {
        fs.openSync = open;
        syncBuiltinESMExports();
        renameSync(paths[0]!, join(dir, "agent.log.2"));
        renameSync(log, paths[0]!);
        writeFileSync(log, jsonl(texts(8, 11)));
      }
      return open(path, ...how);
    };
    syncBuiltinESMExports();
    try {
      const a = await run(["check", ...paths]);
      expect(existsSync(join(dir, "agent.log.2"))).toBe(true);
      expect(a, a.out).toMatchObject({ code: 11, first: "SHORTER: entries 4 to 7 are unchanged. Entries 1 to 3 are not in the files you gave. If these are all of the log's files, those entries were changed or taken out, and the owner has to explain it. 4 entries after 7 NOT COVERED." });
    } finally {
      fs.openSync = open;
      syncBuiltinESMExports();
      w.hook = undefined;
    }
  });

  it("when a new file begins with the same line as the one on record, it can be that one with a change in it: 10, and the missing file is asked for first", async () => {
    const files = [["start", "a", "b"], ["start", "c", "d", "e"]];
    const { log } = kept(files, 1, [3]);
    const a = await run(["check", log]);
    expect(a).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: What is here as entries 1 to 3 is not what the witness saw by \S+\. A file of the log may be missing, or in the wrong place: first ask whether you have all the files\. If you have, something there was changed, .* and the owner has to explain it\.$/) });
    expect(a.out).toContain("\nThe first difference is at entry 2.\n");
    // And when it isn't there any more.
    const { log: alone, paths } = kept(cut(texts(1, 9), 3, 9), 1, [3]);
    rmSync(paths[0]!);
    const b = await run(["check", alone]);
    expect(b).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: from entry 1 on, /) });
    expect(b.out.split("\n")[1]).toBe("The same shows when an older file of the log is missing, or was deleted. First ask whether you have all of the log's files. If you have, the owner has to explain it.");
  });

  it("a changed one of the files given stays 10, whatever is missing or lies beside it", async () => {
    const all = cut(texts(1, 13), 3, 7, 13);
    const spoiled = all.map((f) => [...f]);
    spoiled[1]![1] = "altered";
    // The oldest is missing among those given, and a receipt shows the change.
    const a = kept(all, 2, [3, 7]);
    writeFileSync(a.paths[1]!, jsonl(spoiled[1]!));
    expect(await run(["check", ...a.paths.slice(1)])).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: /) });
    // All of them, with copies of the true ones beside them under names that rotation gives.
    for (const [i, name] of [[1, "agent.log.4"], [1, "agent.log.5.gz"], [0, "agent.log.9"]] as const) writeFileSync(join(a.dir, name), name.endsWith("gz") ? gzipSync(jsonl(all[i]!)) : jsonl(all[i]!));
    expect(await run(["check", ...a.paths])).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: /) });
    // The first entry of a log that has one file.
    const b = kept([texts(1, 5)], 1, [5]);
    writeFileSync(b.log, jsonl(["altered", ...texts(2, 5)]));
    expect(await run(["check", b.log])).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: from entry 1 on, /) });
  });
});

describe("the hint after an answer for the newest file alone", () => {
  it("names every older file that is there, in order, or doesn't say that these are all (F2)", async () => {
    const { log, dir } = kept(cut(texts(1, 30), 3, 7, 9, 14, 20), 3, [3, 7, 9]);
    const hint = async (): Promise<string> => short((await run(["check", log])).err).trim();
    const all = "This log was rotated, and its older files belong to it. All of it: chirindo witness check agent.log.4 agent.log.3 agent.log.2 agent.log.1 agent.log";
    expect(await hint()).toBe(all);
    // One and its packed copy are one file.
    writeFileSync(join(dir, "agent.log.1.gz"), gzipSync(jsonl(texts(10, 14))));
    expect(await hint()).toBe(all);
    // Older than the last one on record, and not on record itself.
    writeFileSync(join(dir, "agent.log.5"), "something else\n");
    expect(await hint()).toBe(`${all.replace("All of it", "Those that its own folder knows")}\nBy its name "agent.log.5" may belong to it, too: if so, name it as well, all of them oldest first.`);
    rmSync(join(dir, "agent.log.5"));
    rmSync(join(dir, "agent.log.3"));
    expect(await hint()).toBe(all.replace("All of it", "What is here of it").replace(" agent.log.3", ""));
  });
});

describe("files that only lie beside a log (h3)", () => {
  // How much more memory the process has had at its most, in MB.
  const more = async (act: () => Promise<void>): Promise<number> => {
    const { maxRSS } = process.resourceUsage();
    await act();
    return (process.resourceUsage().maxRSS - maxRSS) / 1024;
  };
  const bomb = (dir: string, name: string): void => writeFileSync(join(dir, name), gzipSync(Buffer.alloc(60_000_000, "a\n"), { level: 1 }));

  it("are read a piece at a time and no further than it takes, whatever they unpack to", async () => {
    // Nothing in them is on record, or their first line is.
    for (const first of ["one", "a"]) {
      const { log, dir } = kept([[first, "two"]], 1, [1], { upTo: 1 });
      for (const k of [1, 2, 3]) bomb(dir, `agent.log.${k}.gz`);
      expect(await more(async () => {
        const r = await run(["check", log]);
        expect(r, r.out).toMatchObject({ code: 5, first: "UNCHANGED through entry 1 of 2. 1 entry NOT COVERED: nobody outside vouches for it." });
        expect(r.err).not.toContain("All of it");
      })).toBeLessThan(500);
    }
  }, 60_000);

  it("count into the one limit for the whole check: then nothing is certain, and what was seen is named", async () => {
    // Rotated, and the file that was on record says a million times more now, in no room.
    const { log, dir, paths } = kept([["a"], ["b", "c"]], 1, [1]);
    rmSync(paths[0]!);
    bomb(dir, "agent.log.1.gz");
    expect(await more(async () => {
      const r = await run(["check", log]);
      expect(r, r.out).toMatchObject({ code: 4, first: expect.stringMatching(/^NOT CHECKED: "[^"]*agent\.log\.1\.gz" unpacks to more than \d+ entries, too many for a file of its size\./) });
      expect(r.out.split("\n")[1]).toMatch(/^As far as it was compared: CHANGED: /);
    })).toBeLessThan(500);
  }, 60_000);

  it("the owner's own commands get by without them, too", async () => {
    const { log, dir } = kept([["a", "two"]], 1, [2]);
    for (const k of [1, 2]) bomb(dir, `agent.log.${k}.gz`);
    expect(await more(async () => {
      expect(await run(["evidence", log])).toMatchObject({ code: 0, err: expect.stringMatching(/"agent\.log\.2\.gz", "agent\.log\.1\.gz" may belong to it, too/) });
    })).toBeLessThan(500);
  }, 60_000);
});

// Whether an accusation says that a file may be missing.
const asks = (out: string): boolean => /first ask whether you have all|^The same shows when an older file of the log is missing/m.test(out);

it("random logs: an honest one is never only accused, and a change stays one", async () => {
  const seen = { honest: 0, accused: 0, altered: 0, missing: 0 };
  const wrong: string[] = [];
  for (let seed = FROM; seed < FROM + SEEDS && wrong.length < 8; seed++) {
    const d = new Dice(seed * 7919);
    w.rows = [];
    const head = d.often(0.25);
    const kinds = d.often(0.3) ? 1 + d.below(3) : 0;
    // Then a file whose older ones were deleted can look like one of those, with a change in it.
    const alike = head || kinds > 0;
    let n = 0;
    const files = Array.from({ length: 1 + d.below(5) }, () => [...(head ? ["start"] : []), ...Array.from({ length: 1 + d.below(5) }, () => (kinds > 0 ? `ok ${d.below(kinds)}` : `entry ${++n}`))]);
    const ends = files.map((_, i) => files.slice(0, i + 1).flat().length);
    const known = 1 + d.below(files.length);
    const on = d.often(0.6) ? ends[known - 1]! : (ends[known - 2] ?? 0) + d.below(files[known - 1]!.length + 1);
    if (on === 0) continue;
    const counts = [...new Set([...(d.often(0.7) ? [on] : []), 1 + d.below(on), 1 + d.below(on)])].sort((a, b) => a - b);
    const k = kept(files, known, counts, { upTo: on, copied: d.often(0.4), packed: new Set(files.flatMap((_, i) => (d.often(0.3) ? [i] : []))) });
    let take = files.map((_, i) => i);
    const gone = d.often(0.2) ? d.below(files.length) : 0; // the oldest are deleted
    for (let i = 0; i < gone; i++) rmSync(k.paths[i]!);
    take = take.slice(gone);
    const here = take.length;
    if (d.often(0.7)) take = take.filter((i) => d.often(0.6) || i === files.length - 1);
    const change = d.often(0.4) ? d.of(take) : undefined;
    const lines = change === undefined ? [] : [...files[change]!];
    if (change !== undefined) {
      const at = d.below(lines.length);
      if (d.often(0.7)) lines[at] = "altered";
      else lines.splice(at, 1);
      writeFileSync(k.paths[change]!, k.paths[change]!.endsWith(".gz") ? gzipSync(jsonl(lines)) : jsonl(lines));
    }
    const r = await run(["check", ...take.map((i) => k.paths[i]!)]);
    const text = `seed ${seed}: ${r.code} ${short(r.out).split("\n").slice(0, 3).join(" / ")}\n files ${files.map((f) => f.join()).join(" | ")} known ${known} up to ${on} receipts ${counts.join()} gone ${gone} given ${take.map((i) => i + 1).join()} change ${change === undefined ? "" : `${change + 1}: ${lines.join()}`}`;
    if (take.length < files.length) seen.missing++;
    // One that isn't given can say no more than what one that is begins with.
    const hidden = files.slice(0, known).map((f, i) => f.slice(0, on - (ends[i - 1] ?? 0))).some((f, i) => !take.includes(i) && take.some((j) => f.every((x, n) => files[j]![n] === x)));
    if (change === undefined) {
      seen.honest++;
      if (r.code === 10) seen.accused++;
      if (take.length === files.length ? ![0, 5].includes(r.code) : r.code === 10 && !asks(r.out) && !(gone > 0 && alike) && !hidden) wrong.push(text);
    } else {
      seen.altered++;
      const top = counts.at(-1)!;
      const now = files.flatMap((f, i) => (i === change ? lines : f));
      const at = [...now, "", ""].findIndex((x, i) => x !== files.flat()[i]);
      // What a receipt shows with all the log's files, and is no pass with some.
      if (at < top) {
        if (take.length === here && gone === 0 && !alike && r.code !== 10 && r.code !== 11) wrong.push(text);
        if ([0, 7, 8, 12].includes(r.code)) wrong.push(text);
      }
    }
    if (process.env["TELL"] !== undefined) console.log(text);
    rmSync(k.dir, { recursive: true, force: true });
  }
  if (wrong.length > 0) throw new Error(wrong.join("\n\n"));
  if (SEEDS >= 150) for (const [what, k] of Object.entries(seen)) expect(k, what).toBeGreaterThan(0);
  if (SEEDS > 150) console.log(FROM, seen);
}, 60_000 + SEEDS * 500);
