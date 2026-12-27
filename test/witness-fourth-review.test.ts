// The review of 26 December: a changed entry that passed a check, an honest log that read CHANGED, and lines
// that were lost without a word because of older files' names. Each of these gave such an answer then.

import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startReferenceWitness } from "../src/reference-witness/node.js";
import { jcs } from "../src/vendor/recorder/index.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { LogWriter, Reopen } from "../src/witness-log/log.js";
import { fileLine } from "../src/witness-log/partial.js";
import { readingKeyLine, sealedLeaf } from "../src/witness-log/seal.js";
import { keyHex, sha256, signatureOver } from "../src/witness-log/signed.js";
import { loadIdentity, stateDirFor } from "../src/witness-log/state.js";
import { LogTree, tagged } from "../src/witness-log/tree.js";
import { hurry, pass } from "./witness-rotation-ways.js";

let root: string;
let w: Awaited<ReturnType<typeof startReferenceWitness>>;
let calm: () => void;
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wo-"));
  w = await startReferenceWitness({ keyId: "w1" });
  calm = hurry();
});
afterAll(async () => {
  calm();
  await w.close();
  rmSync(root, { recursive: true, force: true });
});

const fresh = (name = "agent.log"): string => join(mkdtempSync(join(root, "t-")), name);
const pause = (ms = 10): Promise<void> => new Promise((r) => setTimeout(r, ms));
async function run(positional: string[], more: Record<string, string | true> = {}, rotated: string[] = []): Promise<{ code: number; text: string }> {
  let text = "";
  const say = (t: string): void => void (text += t);
  const flags = new Map<string, string | true>(Object.entries({ witness: w.url, "witness-key": w.publicKeyHex, "witness-name": w.name, ...more, ...(rotated.length > 0 ? { rotated: rotated.at(-1)! } : {}) }));
  pass(6_000);
  const code = await runWitnessCli({ positional, flags, multi: new Map(rotated.length > 0 ? [["rotated", rotated]] : []) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, text };
}
const idOf = async (log: string): Promise<string> => (await run(["id", log])).text.trim();
const entry = (n: number, what = `refund ${n}`): string => `{"n":${n},"what":"${what}"}`;
const entries = (from: number, to: number): string[] => Array.from({ length: to - from + 1 }, (_, i) => entry(from + i));
const put = (file: string, lines: readonly string[]): void => writeFileSync(file, lines.map((l) => `${l}\n`).join(""), "latin1");
const lines = (file: string): string[] => readFileSync(file, "latin1").split("\n").filter((l) => l !== "");
const bytes = (l: string): Buffer => Buffer.from(l, "latin1");
type Owner = ReturnType<typeof loadIdentity>;
const signed = (o: Owner, body: object): string => {
  const all = { ...body, log_id: o.logId, public_key: keyHex(o.privateKey) };
  return jcs({ ...all, signature: signatureOver(all, o.privateKey) } as Parameters<typeof jcs>[0]);
};

describe("a dishonest owner, with the log's own key", () => {
  // In place of an entry, the bytes that its hash in the record is made from: zero, the entry's salt and its
  // SHA-256. In the proof file a signed notice in place of the entry's reading key.
  const swap = (log: string, file: string, first: number, which: (n: number) => boolean): number[] => {
    const o = loadIdentity(stateDirFor(log));
    const was = lines(file);
    const out: number[] = [];
    put(file, was.map((l, i) => {
      const n = first + i;
      const b = Buffer.concat([Buffer.of(0), o.salts.salt(n)!, sha256(bytes(l))]);
      if (!which(n) || b.includes(10) || b.at(-1) === 13) return l;
      out.push(n);
      return b.toString("latin1");
    }));
    const proof = readFileSync(`${log}.witness`, "utf8").split("\n").filter((l) => l !== "");
    const rows = proof.flatMap((row) => {
      const v = JSON.parse(row) as { type?: string; from: string; through: string };
      if (v.type !== "witness.reading-key/1") return [row];
      const keys: string[] = [];
      let from = Number(v.from);
      const key = (through: number): void => void (through >= from && keys.push(JSON.stringify(readingKeyLine(o.header, o.salts, from, through, o.privateKey))));
      for (const n of out) if (n >= from && n <= Number(v.through)) key(n - 1), (from = n + 1);
      key(Number(v.through));
      return keys;
    });
    const gone = out.map((n) => ({ entry: String(n), leaf_hash: tagged(sealedLeaf(o.salts.salt(n)!, sha256(bytes(was[n - first]!)))) }));
    writeFileSync(`${log}.witness`, [...rows, signed(o, { type: "witness.erasure/1", erased: gone })].map((l) => `${l}\n`).join(""));
    return out;
  };

  it("65 bytes in place of a covered entry, whose own hash is the one on record: CHANGED (R1)", async () => {
    for (let done = false; !done; ) {
      const log = fresh();
      put(log, entries(1, 10));
      await run([log]);
      const id = await idOf(log);
      expect((await run(["check", log], { id })).code).toBe(0);
      done = swap(log, log, 1, (n) => n === 5).length === 1; // now and then a line break is in them
      if (done) for (const flags of [{}, { offline: true }, { json: true }] as const) expect(await run(["check", log], { id, ...flags }), JSON.stringify(flags)).toMatchObject({ code: 10, text: expect.stringContaining("CHANGED") });
    }
  });
  it("the same in an older file, packed, for every entry of it (R1)", async () => {
    const log = fresh();
    put(log, entries(1, 40));
    await run([log]);
    const id = await idOf(log);
    renameSync(log, `${log}.1`);
    put(log, entries(41, 60));
    await run([log]);
    expect(swap(log, `${log}.1`, 1, () => true).length).toBeGreaterThan(10);
    execFileSync("gzip", ["-1", `${log}.1`]);
    for (const flags of [{}, { offline: true }, { through: "40" }] as const) expect(await run(["check", `${log}.1.gz`, log], { id, ...flags }), JSON.stringify(flags)).toMatchObject({ code: 10 });
  });

  const speaks = (text: string): boolean => /changed or taken out|was changed/.test(text);
  it("a line in the proof file that puts the change among missing files: said that it can be a change (R2)", async () => {
    const log = fresh();
    put(log, entries(1, 10));
    await run([log]);
    const id = await idOf(log);
    const o = loadIdentity(stateDirFor(log));
    const was = entries(1, 10);
    const tree = new LogTree();
    was.forEach((l, i) => tree.add(sealedLeaf(o.salts.salt(i + 1)!, sha256(bytes(l)))));
    put(log, [was[9]!, ...entries(2, 4), entry(5, "refund 500"), ...entries(6, 10)]);
    appendFileSync(`${log}.witness`, `${JSON.stringify(fileLine(tree, 10, "agent.log"))}\n`);
    for (const flags of [{}, { from: "10" }]) {
      const r = await run(["check", log], { id, ...flags });
      expect(r.code).not.toBe(0);
      expect(speaks(r.text), r.text).toBe(true);
    }
  });
  it("the same with nothing forged, in files that begin with one line (R2)", async () => {
    const log = fresh();
    const S = '{"event":"agent started"}';
    put(`${log}.2`, [S, ...entries(2, 5)]);
    put(`${log}.1`, [S, ...entries(7, 9)]);
    put(log, [S]);
    const files = [`${log}.2`, `${log}.1`, log];
    expect((await run([log], {}, files.slice(0, 2))).code).toBe(0);
    const id = await idOf(log);
    expect((await run(["check", ...files], { id })).code).toBe(0);
    put(`${log}.2`, [S, entry(2), entry(3, "refund 300"), ...entries(4, 5)]);
    const r = await run(["check", ...files], { id });
    expect(r.code).not.toBe(0);
    expect(speaks(r.text), r.text).toBe(true);
  });
  it("a changed entry in a file before one that holds only its first line (R3)", async () => {
    const log = fresh();
    const S = '{"event":"agent started"}';
    put(log, [S]);
    for (const [a, b] of [[2, 5], [6, 9]] as const) {
      appendFileSync(log, entries(a, b).map((l) => `${l}\n`).join(""));
      await run([log]);
    }
    renameSync(log, `${log}.2`);
    put(log, [S]);
    for (const [a, b] of [[11, 14], [15, 18]] as const) {
      appendFileSync(log, entries(a, b).map((l) => `${l}\n`).join(""));
      await run([log]);
    }
    const id = await idOf(log);
    renameSync(log, `${log}.1`);
    put(log, [S]);
    expect((await run([log])).code).toBe(0);
    const files = [`${log}.2`, `${log}.1`, log];
    expect((await run(["check", ...files], { id })).code).toBe(0);
    writeFileSync(`${log}.1`, readFileSync(`${log}.1`, "utf8").replace("refund 13", "refund 1300"));
    const r = await run(["check", ...files], { id });
    expect(r.code).not.toBe(0);
    expect(speaks(r.text), r.text).toBe(true);
  });
  it("an honest newest file alone, not on record yet: said that a missing older file looks the same", async () => {
    const log = fresh();
    const S = "=== started ===";
    put(log, [S]);
    await run([log]);
    const id = await idOf(log);
    put(log, [S, ...entries(1, 5)]);
    await run([log]);
    renameSync(log, `${log}.1`);
    put(log, [S, ...entries(11, 17)]);
    const r = await run(["check", log], { id });
    expect(r).toMatchObject({ code: 10, text: expect.stringMatching(/the same shows when .*missing|may be missing/i) });
    expect((await run(["check", `${log}.1`, log], { id })).code).toBe(5);
  });
});

// Every line of the log's files, in the order in which it was written, with the number that it got in the record.
const life = (name = "agent.log") => {
  const log = fresh(name);
  let n = 0;
  const add = (k = 2): void => appendFileSync(log, entries(n + 1, (n += k)).map((l) => `${l}\n`).join(""));
  const to = (older: string, packed = false): void => {
    const f = join(dirname(log), older);
    mkdirSync(dirname(f), { recursive: true });
    renameSync(log, f);
    if (packed) execFileSync("gzip", ["-1", f]);
    writeFileSync(log, "");
  };
  // A run either puts all on record, or stops loudly, and what it prints then leads to all being on record.
  const sound = async (names: readonly string[], known: boolean): Promise<void> => {
    let r = await run([log]);
    let files = names.map((f) => join(dirname(log), f));
    if (!known) {
      expect(r, names.join()).toMatchObject({ code: 2, text: expect.stringMatching(/^NOT DONE: .*this command doesn't know names of that form[^]*Nothing was sent\. .*Names that it knows: /m) });
      const again = await run([log]);
      expect(again.code).toBe(2);
      const moves = [...r.text.matchAll(/^mv (\S+) (\S+)$/gm)].map((m) => [m[1]!, m[2]!] as const);
      expect(moves.length).toBeGreaterThan(0);
      for (const [from, dest] of moves) renameSync(from, dest);
      files = files.map((f) => moves.find(([from]) => from === f)?.[1] ?? f);
      r = await run([log]);
      if (r.code === 2) r = await run([log], {}, [.../chirindo witness \S+((?: --rotated \S+)+)/.exec(r.text)![1]!.matchAll(/--rotated (\S+)/g)].map((m) => m[1]!));
    }
    expect(r, r.text).toMatchObject({ code: 0, text: expect.stringMatching(new RegExp(`WITNESSED: (?:all )?${n} entries`)) });
    expect(await run(["check", ...files, log], { id: await idOf(log) })).toMatchObject({ code: 0 });
  };
  return { log, add, to, sound, count: () => n };
};

describe("older files' names: those on the list are taken for what they are, and any other stops the first run that meets it", () => {
  const known = {
    "logrotate, Python's RotatingFileHandler": "agent.log.1",
    "logrotate dateext": "agent.log-20261226",
    "logrotate dateext, hourly": "agent.log-2026122613",
    "logrotate dateext, with the seconds since 1970": "agent.log-20261226-1798282800",
    "logrotate extension": "agent-20261226.log",
    "logrotate extension, numbered": "agent.1.log",
    "Python's TimedRotatingFileHandler, daily": "agent.log.2026-12-26",
    "Python's TimedRotatingFileHandler, by the second": "agent.log.2026-12-26_10-15-30",
    "loguru": "agent.2026-12-26_10-15-30_123456.log",
    "lumberjack": "agent-2026-12-26T10-15-30.123.log",
    "kubelet": "agent.log.20261226-101530",
    "Node's toISOString(), with - for :": "agent-2026-12-26T10-15-30.123Z.log",
    "Node's toISOString()": "agent.log.2026-12-26T10:15:30.123Z",
  };
  const unknown = {
    "day first": "agent-26-12-2026.log",
    "month and day alone": "agent-12-26.log",
    "month first, Log4j's own example": "agent-12-26-2026-9.log",
    "a date and a number": "agent-2026-12-26-9.log",
    "a date and a number behind a dot, Logback": "agent-2026-12-26.9.log",
    "a number behind a hyphen": "agent-1.log",
    "an offset": "agent.log.2026-12-26T10:15:30+0200",
    "two underscores, pm2-logrotate": "agent__2026-12-26_00-00-00.log",
    "the date in front, rotating-file-stream": "20261226-1015-01-agent.log",
    ".old": "agent.log.old",
    "a date and an hour behind a hyphen, which can be a number": "agent.log-20261226-13",
    "a folder for each month": "2026-12/agent-12-26-2026-1.log",
  };
  for (const [names, is] of [[known, true], [unknown, false]] as const) for (const [what, name] of Object.entries(names)) for (const packed of [false, true]) {
    it(`${name}${packed ? ".gz" : ""} (${what}): ${is ? "goes on" : "stops, says how to go on, and that works"}`, async () => {
      const l = life();
      l.add();
      await run([l.log]);
      await pause();
      if (!packed) l.add(1); // a packed one with a line that nobody saw can be another file: that is asked about, elsewhere
      l.to(name, packed);
      l.add();
      await l.sound([packed ? `${name}.gz` : name], is);
    });
  }

  it("a daily rotation whose names don't sort by age: never CHANGED (H2)", async () => {
    for (const days of [["29-12-2026", "30-12-2026", "31-12-2026", "01-01-2027"], ["12-29", "12-30", "12-31", "01-01"]]) {
      const l = life();
      l.add();
      await run([l.log]);
      for (const day of days) {
        await pause();
        l.to(`agent-${day}.log`);
        l.add();
        expect(await run([l.log]), day).toMatchObject({ code: 2, text: expect.stringMatching(/^NOT DONE: the log was rotated to /) });
      }
    }
  });
  it("a clock that was set back gives the newest older file the earliest date: known by its ID, never CHANGED (H2)", async () => {
    const l = life();
    l.add();
    await run([l.log]);
    const names = ["agent.log.2026-12-27", "agent.log.2026-12-28", "agent.log.2026-12-26"];
    for (const name of names) {
      await pause();
      l.add(1);
      l.to(name);
      l.add();
      expect((await run([l.log])).text).toMatch(new RegExp(`WITNESSED: ${l.count()} entries`));
    }
    expect((await run(["check", ...names.map((f) => join(dirname(l.log), f)), l.log], { id: await idOf(l.log) })).code).toBe(0);
  });
  it("file 10 of the day, and one in the next month's folder, between two runs: none is passed over (H1)", async () => {
    for (const [seen, unseen] of [
      [["agent-12-26-2026-8.log"], ["agent-12-26-2026-9.log", "agent-12-26-2026-10.log", "agent-12-26-2026-11.log"]],
      [["agent-2026-12-26.8.log"], ["agent-2026-12-26.9.log", "agent-2026-12-26.10.log"]],
      [["2027-01/agent-01-28-2027-1.log"], ["2027-01/agent-01-29-2027-1.log", "2027-02/agent-02-01-2027-1.log"]],
    ] as const) {
      const l = life();
      l.add();
      await run([l.log]);
      await pause();
      for (const f of seen) l.to(f), l.add(), await pause();
      expect((await run([l.log])).code).toBe(2);
      for (const f of unseen) l.to(f), l.add(), await pause(1_100); // the names that it gives go by the second
      await l.sound([...seen, ...unseen], false);
    }
  }, 60_000);
  it("numbers over ten, between two runs", async () => {
    const l = life();
    l.add();
    await run([l.log]);
    for (let k = 0; k < 12; k++) {
      await pause();
      for (let i = 12; i > 0; i--) if (existsSync(`${l.log}.${i}`)) renameSync(`${l.log}.${i}`, `${l.log}.${i + 1}`);
      l.to("agent.log.1");
      l.add(1);
    }
    let r = await run([l.log]);
    if (r.code === 2) r = await run([l.log], {}, Array.from({ length: 12 }, (_, i) => `${l.log}.${12 - i}`));
    expect(r).toMatchObject({ code: 0, text: expect.stringContaining(`WITNESSED: ${l.count()} entries`) });
  });
  it("while it is watched: the same stop, and nothing of the next file on record (H3)", async () => {
    const l = life();
    l.add();
    const o = await LogWriter.open({ path: l.log, witness: { url: w.url, key: w.publicKeyHex, name: w.name }, onNotice: () => {} });
    await o.cover();
    l.to("agent-1.log");
    l.add();
    expect(() => {
      for (let i = 0; i < 3; i++) o.readNew(0);
    }).toThrow(/^NOT DONE: the log was rotated to "agent-1\.log", and this command doesn't know names of that form/);
    expect(o.tree.size).toBe(2);
    o.close();
    await l.sound(["agent-1.log"], false);
  });
  it("lines that an older file gets after the first run are named, whatever its name (H5)", async () => {
    for (const older of ["agent.log.1", "agent.log-20261226", "agent-2026-12-26.log", "agent.1.log"]) {
      const l = life();
      l.add();
      l.to(older);
      l.add(1);
      expect((await run([l.log])).code).toBe(0);
      appendFileSync(join(dirname(l.log), older), `${entry(98)}\n${entry(99)}\n`);
      l.add(1);
      expect(await run([l.log]), older).toMatchObject({ code: 5, text: expect.stringContaining(`"${older}" holds 2 lines that `) });
    }
  });
});

describe("two agents' logs in one folder", () => {
  const PAIRS = [["agent.log", "agent-1.log", "agent.log.1"], ["bot", "bot-1", "bot.1"], ["bot", "bot-2", "bot-20261226"], ["agent.log", "agent-2026.log", "agent.log.1"], ["agent.log", "agent-2026-12-26.log", "agent.log.1"], ["agent-1.log", "agent-2.log", "agent-1.log.1"]] as const;
  for (const [mine, other, to] of PAIRS) for (const own of [true, false]) {
    it(`${mine} and ${other}, which has ${own ? "its own record" : "none"}: no line of the one goes on the other's record, and none reads CHANGED (H4, H6)`, async () => {
      const l = life(mine);
      const o = join(dirname(l.log), other);
      l.add();
      put(o, ["the other's first"]);
      await run([l.log]);
      const id = await idOf(l.log);
      if (own) expect((await run([o])).code).toBe(0);
      await pause();
      for (let k = 0; k < 2; k++) {
        l.add(1);
        if (existsSync(join(dirname(l.log), to))) renameSync(join(dirname(l.log), to), join(dirname(l.log), to.replace(/1$/, "2").replace(/26$/, "25")));
        l.to(to);
        l.add();
        appendFileSync(o, `the other's ${k}\n`);
        await pause();
        const r = await run([l.log]);
        const { text } = r;
        expect(r.code, text).not.toBe(10);
        if (r.code === 0) expect(text).toContain(`WITNESSED: ${l.count()} entries`);
        else {
          // Only one whose name is on the list can be asked about, and it says first to give it its own record.
          expect(own, text).toBe(false);
          expect(text).toContain("another log");
          if (/bring its record|give it its own record/.test(text)) await run([o]);
          return;
        }
      }
      const older = [to.replace(/1$/, "2").replace(/26$/, "25"), to].map((f) => join(dirname(l.log), f));
      expect((await run(["check", ...older, l.log], { id })).code).toBe(0);
      expect(lines(o)).toHaveLength(3);
    });
  }
  it("a new agent's log that comes while the first is rotated and packed: nothing is asked", async () => {
    const l = life();
    l.add();
    await run([l.log]);
    await pause();
    l.add(1);
    l.to("agent.log.1", true);
    put(join(dirname(l.log), "agent-2.log"), ["another agent's"]);
    writeFileSync(join(dirname(l.log), "agent-3.log.gz"), gzipSync("a third agent's\n"));
    put(join(dirname(l.log), "agent-errors-2026-12-26.log"), ["an error"]);
    expect(await run([l.log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 3 entries") });
  });
});

describe("logrotate's compress, with a run right after each rotation", () => {
  for (const kind of ["numbers", "dates"]) it(`${kind}: nothing is asked`, async () => {
    const l = life();
    l.add(3);
    expect((await run([l.log])).code).toBe(0);
    const at = (i: number, day: number): string => (kind === "dates" ? `agent.log-2026122${i}.gz` : `agent.log.${day - i + 1}.gz`);
    for (let day = 1; day <= 4; day++) {
      await pause();
      if (kind === "numbers") for (let i = 1; i < day; i++) renameSync(join(dirname(l.log), at(i, day - 1)), join(dirname(l.log), at(i, day)));
      l.to(at(day, day).slice(0, -3), true);
      expect(await run([l.log]), `day ${day}`).toMatchObject({ code: 0 });
      l.add(3);
    }
    expect((await run([l.log])).text).toContain(`WITNESSED: ${l.count()} entries`);
    expect((await run(["check", ...[1, 2, 3, 4].map((i) => join(dirname(l.log), at(i, 4))), l.log], { id: await idOf(l.log) })).code).toBe(0);
  });
  // A file that was deleted leaves a gap in the numbers. The next one begins the same.
  for (const packed of [true, false]) for (const kind of ["numbers", "dates"]) it(`the file read last was deleted, the one before it is there, and the next begins with the same line (${kind}${packed ? ", packed" : ", not rotated yet"}): it is said`, async () => {
    const log = fresh();
    const S = "started";
    const name = (i: number, of: number): string => (kind === "dates" ? `${log}-2026120${i}` : `${log}.${of - i}`);
    put(log, ["first"]);
    await run([log]);
    await pause();
    renameSync(log, name(1, 2));
    put(log, [S]);
    await run([log]);
    await pause();
    const of = packed ? 4 : 3;
    if (kind === "numbers") renameSync(name(1, 2), name(1, of));
    rmSync(log);
    put(log, [S, "x"]);
    if (packed) {
      renameSync(log, name(3, of));
      execFileSync("gzip", ["-1", name(3, of)]);
      put(log, ["new"]);
    }
    const r = await run([log]);
    if (r.code === 0 && !(packed && kind === "dates")) expect(r.text).toMatch(/If (?:it is a new one, and the file before it|that file) was deleted[^]*missing from the record/);
  });
});

it("the ID of the file read last goes before any name: a later file with an older name doesn't make the log CHANGED", async () => {
  const l = life();
  l.add();
  await run([l.log]);
  await pause();
  l.to("agent.log.2026-12-31");
  l.add();
  await run([l.log]);
  const { ino } = statSync(l.log);
  await pause();
  l.to("agent.log.2026-12-30");
  l.add();
  expect(statSync(join(dirname(l.log), "agent.log.2026-12-30")).ino).toBe(ino);
  expect((await run([l.log])).text).toContain(`WITNESSED: ${l.count()} entries`);
  expect(basename(l.log)).toBe("agent.log");
});

describe("a file that says nothing but what is on record is never offered as a new one", () => {
  it("one line a day, packed one rotation later by a packer that doesn't keep the time (n12)", async () => {
    const l = life();
    l.add(1);
    await run([l.log]);
    const id = await idOf(l.log);
    await pause();
    l.to("agent.log.1");
    l.add(1);
    await run([l.log]);
    await pause();
    writeFileSync(`${l.log}.2.gz`, gzipSync(readFileSync(`${l.log}.1`)));
    rmSync(`${l.log}.1`);
    l.to("agent.log.1");
    l.add(1);
    const older = [`${l.log}.2.gz`, `${l.log}.1`];
    const r = await run([l.log]);
    if (r.code !== 0) {
      expect(r).toMatchObject({ code: 2, text: expect.stringMatching(/^NOT DONE: "agent\.log\.2\.gz" says nothing but what is on record already[^]*move it to another folder/) });
      expect(r.text).not.toContain("--rotated");
      // The wrong way round it is refused, too.
      expect((await run([l.log], {}, [...older].reverse())).code).toBe(2);
      const away = join(mkdtempSync(join(root, "away-")), "agent.log.2.gz");
      renameSync(older[0]!, away);
      expect((await run([l.log])).text).toContain("WITNESSED: 3 entries");
      renameSync(away, older[0]!);
    }
    expect((await run([l.log])).text).toMatch(/WITNESSED: (?:all )?3 entries/);
    expect((await run(["check", ...older, l.log], { id })).code).toBe(0);
  });
  it("a log that was copied to another place, with new times and IDs, while its newest file was empty: no file goes on record twice", async () => {
    const log = fresh();
    writeFileSync(log, "ok\nok\n");
    await run([log]);
    await pause();
    renameSync(log, `${log}.1`);
    writeFileSync(log, "");
    await run([log]);
    const to = join(mkdtempSync(join(root, "t-")), "agent.log");
    execFileSync("cp", ["-r", `${dirname(log)}/.`, dirname(to)]);
    renameSync(`${to}.1`, `${to}.2`);
    renameSync(to, `${to}.1`);
    writeFileSync(to, "ok\n");
    for (const rotated of [[], [`${to}.2`, `${to}.1`], [`${to}.2`]]) {
      const r = await run([to], {}, rotated);
      if (r.code === 0) return expect(r.text).toContain("WITNESSED: 3 entries");
      expect(r.code).toBe(2);
    }
  });
  it("numbered files that came after a deleted one are named oldest first, or in no order", async () => {
    const at = (f: string, s: number): void => utimesSync(f, new Date(), new Date(Date.now() + (100 - s) * 1_000));
    for (const [ages, order] of [[[20, 30, 40], ["4", "3", "2"]], [[40, 30, 20], null], [[30, 30, 30], null]] as const) {
      const l = life();
      l.add(2);
      await run([l.log]);
      await pause();
      rmSync(l.log);
      for (const [i, age] of ages.entries()) writeFileSync(`${l.log}.${i + 2}`, `{"file":${i + 2}}\n`), at(`${l.log}.${i + 2}`, age);
      writeFileSync(l.log, '{"file":"now"}\n');
      const r = await run([l.log]);
      expect(r.code).toBe(2);
      const printed = [...r.text.matchAll(/--rotated \S*agent\.log\.(\d)/g)].map((m) => m[1]);
      expect(printed, r.text).toEqual(order ?? []);
      if (order === null) expect(r.text).toContain("Nothing here shows whether the highest number is the oldest file or the newest");
      const id = await idOf(l.log);
      const inOrder = (order ?? ["2", "3", "4"]).map((n) => `${l.log}.${n}`);
      expect((await run([l.log], {}, inOrder)).text).toContain("WITNESSED: 6 entries");
      expect((await run(["check", ...inOrder, l.log], { id, from: "3" })).code).toBe(0);
      appendFileSync(l.log, "more\n");
      expect((await run([l.log])).text).toContain("WITNESSED: 7 entries");
    }
  });
  it("a line without a time or a number that came just once doesn't show which file was read last", async () => {
    const l = life();
    l.add(2);
    await run([l.log]);
    await pause();
    l.to("agent.log.1");
    writeFileSync(l.log, "request failed, retrying\n");
    await run([l.log]);
    await pause();
    // Two rotations unseen, one file is kept: the file read last is gone, and the next one begins with the same line.
    writeFileSync(`${l.log}.1`, "request failed, retrying\ndone 1\n");
    writeFileSync(l.log, "done 2\n");
    const older = join(dirname(l.log), "agent.log.2");
    renameSync(`${l.log}.1`, older);
    renameSync(older, `${l.log}.1`);
    const r = await run([l.log]);
    expect(r).toMatchObject({ code: 2, text: expect.stringMatching(/no answer is asked for[^]*chirindo witness successor/) });
    expect(r.text).not.toContain("--rotated");
  });
  for (const [what, line] of [["the same line", () => "ok\n"], ["lines without a time or a number", (i: number) => `${["search", "send", "refund"][i % 3]}\n`], ["lines with a number", (i: number) => `{"n":${i}}\n`]] as const)
    it(`a log that is written out whole each time goes on with ${what}`, async () => {
      const log = join(mkdtempSync(join(root, "x-")), "agent.log");
      for (const n of [1, 4, 60, 63]) {
        writeFileSync(`${log}.tmp`, Array.from({ length: n }, (_, i) => line(i)).join(""));
        renameSync(`${log}.tmp`, log);
        const r = await run([log]);
        expect(r).toMatchObject({ code: 0, text: expect.stringMatching(new RegExp(`WITNESSED: ${n} entr`)) });
        await pause();
      }
      expect((await run(["check", log], { id: await idOf(log) })).code).toBe(0);
    });
  it("the file read last was deleted, and only an empty one with a name of another form came since: no change is said", async () => {
    const l = life();
    l.add(2);
    await run([l.log]);
    await pause();
    rmSync(l.log);
    writeFileSync(join(dirname(l.log), "agent-2.log"), "");
    l.add(1);
    expect(await run([l.log])).toMatchObject({ code: 2, text: expect.stringMatching(/^NOT DONE: "agent-2\.log" came since the last run and looks like a file that the log was rotated to/) });
  });
  it("numbers are compared also where a line ends with CR and LF", async () => {
    const l = life();
    writeFileSync(l.log, '{"n":1}\r\n');
    await run([l.log]);
    await pause();
    writeFileSync(`${l.log}.1.gz`, gzipSync(readFileSync(l.log)));
    rmSync(l.log);
    writeFileSync(l.log, '{"n":2}\n');
    expect(await run([l.log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 2 entries") });
  });
});

describe("a process that was stopped after it had put lines in the record, and before it noted that", () => {
  // What it leaves: the entries' hashes, with the state from before.
  const cut = (log: string, line: string): void => appendFileSync(join(stateDirFor(log), "leaves"), sha256(bytes(line)));
  const start = async (): Promise<string> => {
    const log = fresh();
    put(`${log}.1`, entries(1, 2));
    put(log, []);
    expect((await run([log], {}, [`${log}.1`])).code).toBe(0);
    await pause();
    return log;
  };
  const kept = (log: string): number => statSync(join(stateDirFor(log), "leaves")).size / 32;
  it("lines of the log's file: they don't go on record twice when the older file gets a late line", async () => {
    const log = await start();
    put(log, entries(3, 3));
    cut(log, entry(3));
    appendFileSync(log, `${entry(4)}\n`);
    appendFileSync(`${log}.1`, `${entry(5)}\n`);
    const r = await run([log]);
    expect(r).toMatchObject({ code: 5, text: expect.stringContaining("agent.log.1") });
    expect(r.text).not.toContain("--rotated");
    expect(kept(log)).toBe(4);
    // As it says: the late line is moved to the end of the log.
    put(`${log}.1`, entries(1, 2));
    appendFileSync(log, `${entry(5)}\n`);
    expect((await run([log])).code).toBe(0);
    expect(kept(log)).toBe(5);
    expect((await run(["check", `${log}.1`, log], { id: await idOf(log) })).code).toBe(0);
  });
  for (const next of [[], entries(4, 4), entries(4, 6)])
    it(`late lines of the older file: they stay on record, and the log's own ${next.length} come after them`, async () => {
      const log = await start();
      appendFileSync(`${log}.1`, `${entry(3)}\n`);
      cut(log, entry(3));
      put(log, next);
      expect((await run([log])).code).toBe(0);
      expect(kept(log)).toBe(3 + next.length);
      expect((await run(["check", `${log}.1`, log], { id: await idOf(log) })).code).toBe(0);
    });
  it("without a late line the log goes on as before", async () => {
    const log = await start();
    put(log, entries(3, 4));
    cut(log, entry(3));
    expect((await run([log])).code).toBe(0);
    expect(kept(log)).toBe(4);
    expect((await run(["check", `${log}.1`, log], { id: await idOf(log) })).code).toBe(0);
  });
});

describe("the log's files were copied, so they have new IDs, and every line is the same: no change is said", () => {
  const cannotTell = { code: 2, text: expect.stringMatching(/no answer is asked for[^]*chirindo witness successor/) };
  it("the log was copied, and the older file, empty until then, got a late line", async () => {
    const log = fresh();
    put(log, []);
    await run([log]);
    await pause();
    renameSync(log, `${log}.1`);
    put(log, ["ok"]);
    expect((await run([log])).code).toBe(0);
    await pause();
    put(log, ["ok", "ok", "ok"]);
    appendFileSync(`${log}.1`, "ok\n");
    await pause();
    execFileSync("cp", ["-p", log, `${log}~`]);
    renameSync(`${log}~`, log);
    expect(await run([log])).toMatchObject(cannotTell);
  });
  it("all were copied, the log is empty, and the older file got a late line", async () => {
    const log = fresh();
    const at = (n: number): string => join(dirname(log), `agent.${n}.log`);
    const older = [2, 1, 0, 4].map((n, i) => (put(at(5 - i), Array<string>(n).fill("ok")), at(5 - i)));
    put(log, ["ok"]);
    expect((await run([log], {}, older)).code).toBe(0);
    rmSync(older[0]!);
    await pause();
    renameSync(log, at(1));
    put(log, []);
    expect((await run([log])).code).toBe(0);
    appendFileSync(at(1), "ok\n");
    await pause();
    const to = mkdtempSync(join(root, "m-"));
    execFileSync("cp", ["-a", `${dirname(log)}/.`, to]);
    expect(await run([join(to, "agent.log")])).toMatchObject(cannotTell);
  });
  it("the log and the older file were copied, and that one, empty until then, got a late line: also with --rotated", async () => {
    const log = fresh();
    put(`${log}.2`, Array<string>(5).fill("ok"));
    put(`${log}.1`, []);
    put(log, ["ok", "ok"]);
    expect((await run([log], {}, [`${log}.2`, `${log}.1`])).code).toBe(0);
    await pause();
    for (const f of [log, `${log}.1`]) execFileSync("cp", [f, `${f}~`]), renameSync(`${f}~`, f);
    appendFileSync(`${log}.1`, "ok\n");
    expect(await run([log])).toMatchObject(cannotTell);
    expect(await run([log], {}, [`${log}.1`])).toMatchObject(cannotTell);
  });
});

it("an older file that was copied, and got a late line, holds one line that isn't on record, not two", async () => {
  const log = fresh();
  put(log, entries(1, 1));
  await run([log]);
  await pause();
  renameSync(log, `${log}.1`);
  put(log, entries(2, 3));
  expect((await run([log])).code).toBe(0);
  await pause();
  execFileSync("cp", ["-p", `${log}.1`, `${log}~`]);
  renameSync(`${log}~`, `${log}.1`);
  appendFileSync(`${log}.1`, `${entry(4)}\n`);
  const r = await run([log]);
  expect(r.code).toBe(5);
  // On a Mac the copy keeps the time at which the file was made, so it is known as that file.
  if (process.platform === "darwin") expect(r.text).toMatch(/holds 1 line that isn't on record, behind the first line|Move them, all but the first line of that file, from there to the end of "agent\.log"/);
  else expect(r.text).toMatch(/"agent\.log\.1" holds 1 line that isn't on record, behind the first line: what stands there is on record as entry 1, of a file that isn't there\. If it is that file, move the rest from there to the end of "agent\.log"/);
  put(`${log}.1`, entries(1, 1));
  appendFileSync(log, `${entry(4)}\n`);
  expect((await run([log])).text).toContain("WITNESSED: 4 entries");
  expect((await run(["check", `${log}.1`, log], { id: await idOf(log) })).code).toBe(0);
});

describe("an editor saves the log anew, under a new ID, after a rotation to a dated name", () => {
  for (const [what, more] of [["as it was", 0], ["with a line more", 1]] as const)
    for (const packed of [false, true])
      it(`${what}, the older file ${packed ? "packed" : "not packed"}: lines with a number go on, lines that repeat stop`, async () => {
        for (const line of [entry, () => "ok"]) {
          const log = fresh();
          put(`${log}-20261201`, [line(1), line(2)]);
          if (packed) execFileSync("gzip", [`${log}-20261201`]);
          put(log, [line(3), line(4)]);
          expect((await run([log], {}, [`${log}-20261201${packed ? ".gz" : ""}`])).code).toBe(0);
          await pause();
          put(`${log}~`, [3, 4, 5].slice(0, 2 + more).map((n) => line(n)));
          renameSync(`${log}~`, log);
          const r = await run([log]);
          if (line === entry) expect(r).toMatchObject({ code: 0, text: expect.stringContaining(`all ${4 + more} entries`.replace(/^all 5/, "5")) });
          else expect(r).toMatchObject({ code: 2, text: expect.stringMatching(/no answer is asked for/) });
        }
      });
});

it("a number that starts again in each file doesn't show which file was read last", async () => {
  for (const at of [(log: string, i: number) => `${log}.${i}`, (log: string, i: number) => `${log}-2026120${5 - i}`]) {
    const log = fresh();
    const line = (n: number, what: string): string => `{"n":${n},"event":"${what}"}`;
    put(at(log, 1), [line(1, "send"), line(2, "send")]);
    put(log, [line(1, "search")]);
    expect((await run([log], {}, [at(log, 1)])).code).toBe(0);
    await pause();
    // It got more, was rotated and deleted, and so was the one before it. Two came after it.
    rmSync(at(log, 1));
    rmSync(log);
    put(at(log, 1), [line(1, "search"), line(2, "send"), line(3, "send")]);
    put(log, [line(1, "send")]);
    const r = await run([log]);
    expect(r).toMatchObject({ code: 2, text: expect.stringMatching(/no answer is asked for[^]*chirindo witness successor/) });
    expect((await run([log], {}, [at(log, 1)])).code).toBe(2);
  }
});

it("a rotation that deletes the oldest file before it renames the log: a look in between doesn't say CHANGED", async () => {
  const log = fresh();
  put(log, [1, 2, 3].map((n) => `{"n":${n}}`));
  expect((await run([log])).code).toBe(0);
  // Rotated once with nobody watching, and once more: only the first half of that is done when the run begins.
  renameSync(log, `${log}.1`);
  put(log, ['{"n":4}']);
  rmSync(`${log}.1`);
  calm(); // a wait must last as long as it does in use
  setTimeout(() => {
    renameSync(log, `${log}.1`);
    put(log, ['{"n":5}']);
  }, 80);
  const r = await run([log]);
  calm = hurry();
  expect(r).toMatchObject({ code: 2, text: expect.stringContaining("rotated more than once") });
  expect(r.text).not.toContain("CHANGED");
});

it("a process that runs on doesn't judge the log in the middle of such a rotation: it opens it again", async () => {
  const log = fresh();
  put(log, ['{"n":1}', '{"n":2}']);
  const l = await LogWriter.open({ path: log, witness: { url: w.url, key: w.publicKeyHex, name: w.name } });
  try {
    expect((await l.cover()).ok).toBe(true);
    renameSync(log, `${log}.1`);
    put(log, ['{"n":3}']);
    l.readNew();
    rmSync(`${log}.1`);
    expect(() => {
      for (let i = 0; i < 3; i++) l.readNew(0);
    }).toThrow(Reopen);
  } finally {
    l.close();
  }
});

describe("a log that was edited, or copied back, with its file under a backup's name: no rename is printed, and no line goes on record twice", () => {
  const some = (from: number, to: number): string[] => Array.from({ length: to - from + 1 }, (_, i) => `{"n":${from + i}}`);
  const cases: [string, string, string[], string[]][] = [
    ["sed -i.bak", ".bak", some(1, 10), [...some(1, 2), '{"N":3}', ...some(4, 10)]],
    ["vim, with a line deleted", "~", some(1, 10), [...some(1, 1), ...some(3, 10)]],
    ["one of two lines", ".bak", some(1, 2), ['{"N":1}', ...some(2, 2)]],
    ["copied back, and its lines repeat", ".old", ["ping", "ping"], ["ping", "ping"]],
  ];
  for (const [what, name, before, after] of cases)
    it(what, async () => {
      const log = fresh();
      put(log, before);
      expect((await run([log])).code).toBe(0);
      renameSync(log, log + name);
      put(log, [...after, "new"]);
      const r = await run([log]);
      expect(r).toMatchObject({ code: 2, text: expect.stringContaining(`the file that was read last is "agent.log${name}" now`) });
      expect(r.text).not.toMatch(/^mv /m);
      expect(statSync(join(stateDirFor(log), "leaves")).size / 32).toBe(before.length);
      // What it says to do works.
      appendFileSync(log + name, "new\n");
      renameSync(log + name, log);
      expect((await run([log])).text).toContain(`${before.length + 1} entries`);
      expect((await run([log])).code).toBe(0);
    });
  for (const place of ["in place", "in a new file"])
    it(`copied first, and then edited ${place}: the copy is moved away, and it reads CHANGED`, async () => {
      const log = fresh();
      put(log, some(1, 6));
      expect((await run([log])).code).toBe(0);
      writeFileSync(`${log}.bak`, readFileSync(log));
      if (place !== "in place") rmSync(log);
      put(log, [...some(1, 2), '{"N":3}', ...some(4, 7)]);
      const r = await run([log]);
      expect(r).toMatchObject({ code: 2, text: expect.stringMatching(/"agent\.log\.bak" came since the last run, and "agent\.log" holds some of the same lines/) });
      expect(r.text).not.toMatch(/^mv /m);
      rmSync(`${log}.bak`);
      expect((await run([log])).code).toBe(10);
      expect(statSync(join(stateDirFor(log), "leaves")).size / 32).toBe(6);
    });
  it("edited before anything of the newest file was on record", async () => {
    const log = fresh();
    put(log, some(1, 3));
    expect((await run([log])).code).toBe(0);
    renameSync(log, `${log}.1`);
    put(log, []);
    expect((await run([log])).code).toBe(0);
    put(`${log}~`, some(4, 7));
    writeFileSync(log, readFileSync(`${log}~`));
    rmSync(`${log}~`);
    renameSync(log, `${log}.bak`);
    put(log, [...some(4, 5), '{"N":6}', ...some(7, 7)]);
    const r = await run([log]);
    expect(r).toMatchObject({ code: 2, text: expect.stringContaining('the file that was read last is "agent.log.bak" now') });
    expect(r.text).not.toMatch(/^mv /m);
  });
  it("rotated to such a name, with nothing of it in the new file: the rename is printed, and works", async () => {
    const log = fresh();
    put(log, some(1, 4));
    expect((await run([log])).code).toBe(0);
    renameSync(log, `${log}.old`);
    put(log, some(5, 7));
    const r = await run([log]);
    const mv = /^mv (\S+) (\S+)$/m.exec(r.text)!;
    renameSync(`${log}.old`, join(dirname(log), basename(mv[2]!)));
    expect((await run([log])).text).toContain("7 entries");
  });
});

describe("a counter that starts at 1 in every file, after days on which the agent wrote nothing", () => {
  const steps = (n: number): string[] => Array.from({ length: n }, (_, i) => `{"step":${i + 1},"action":"poll"}`);
  const held = (log: string): number => statSync(join(stateDirFor(log), "leaves")).size / 32;
  const rotate = (log: string, keep: number): void => {
    rmSync(`${log}.${keep}`, { force: true });
    for (let i = keep - 1; i > 0; i--) if (existsSync(`${log}.${i}`)) renameSync(`${log}.${i}`, `${log}.${i + 1}`);
    renameSync(log, `${log}.1`);
    put(log, []);
  };
  for (const keep of [1, 2, 3])
    for (const quiet of [1, 2, 3, 4, 5])
      it(`${keep} older ${keep === 1 ? "file" : "files"} kept, ${quiet} quiet ${quiet === 1 ? "day" : "days"}: every new line goes on record`, async () => {
        for (const [first, next] of [[2, 3], [3, 3], [5, 2]] as const) {
          const log = fresh();
          put(log, steps(first));
          expect((await run([log])).code).toBe(0);
          for (let i = 0; i < quiet; i++) {
            await pause(3);
            rotate(log, keep);
            expect((await run([log])).code).toBe(0);
          }
          put(log, steps(next));
          const r = await run([log]);
          expect(r.code).toBe(0);
          expect(held(log)).toBe(first + next);
          expect(r.text.includes("go on record as new ones")).toBe(quiet > keep && next >= first);
          appendFileSync(log, `${steps(next + 1).at(-1)}\n`);
          expect((await run([log])).code).toBe(0);
          expect(held(log)).toBe(first + next + 1);
        }
      });

  it("an older file that is put back over the log with a copy, after such a day: its lines aren't put on record twice without a word", async () => {
    for (const keepsTime of [true, false]) {
      const log = fresh();
      put(log, steps(4));
      expect((await run([log])).code).toBe(0);
      const copy = join(dirname(log), "copy");
      execFileSync("cp", ["-p", log, copy]);
      for (let i = 0; i < 2; i++) {
        await pause(3);
        rotate(log, 1);
        expect((await run([log])).code).toBe(0);
      }
      execFileSync("cp", [...(keepsTime ? ["-p"] : []), copy, log]);
      const r = await run([log]);
      expect(r).toMatchObject({ code: 0, text: expect.stringContaining(keepsTime ? "Nothing of it goes on record a second time" : "those lines are on record twice now") });
      expect(held(log)).toBe(keepsTime ? 4 : 8);
    }
  });

  it("each older file goes to an archive once it was read: every new line goes on record", async () => {
    const log = fresh();
    let all = 0;
    for (const n of [2, 3, 5, 4, 4, 1]) {
      put(log, steps(n));
      all += n;
      expect((await run([log])).code).toBe(0);
      expect(held(log)).toBe(all);
      await pause(3);
      rotate(log, 1);
      expect((await run([log])).code).toBe(0);
      rmSync(`${log}.1`);
    }
  });

  it("the same, with another new file since: nothing shows whether it is the older one again, and it stops", async () => {
    const log = fresh();
    put(log, steps(3));
    expect((await run([log])).code).toBe(0);
    rotate(log, 1);
    expect((await run([log])).code).toBe(0);
    const archived = readFileSync(`${log}.1`);
    const { atime, mtime } = statSync(`${log}.1`);
    rotate(log, 1);
    rmSync(`${log}.1`);
    rmSync(log);
    for (const n of [2, 3, 4]) {
      put(log, steps(n));
      expect(await run([log])).toMatchObject({ code: 2, text: expect.stringMatching(/can be that file again, or a new one[^]*Nothing was sent[^]*chirindo witness successor/) });
      expect(held(log)).toBe(3);
    }
    // What it says to do works.
    writeFileSync(`${log}.1`, archived);
    utimesSync(`${log}.1`, atime, mtime);
    expect((await run([log])).code).toBe(0);
    expect(held(log)).toBe(7);
  });

  it("the older file goes to an archive before a run saw that the log was rotated: it says what it took the new one for", async () => {
    const cases: [string, (i: number) => string, number, boolean][] = [
      ["steps", (i) => `{"step":${i},"action":"poll"}`, 2, true],
      ["steps beside another number", (i) => `step ${i} of 90: ok`, 2, true],
      ["many steps", (i) => `{"step":${i},"action":"poll"}`, 80, true],
      ["one line with long numbers", () => "agent up, account 4471200345, build 1734567890", 1, true],
      ["percent", (i) => `backup ${25 * i}%`, 2, true],
      ["steps behind the date of a build", (i) => (i === 1 ? "agent 1.2, built 2026-12-01 10:00" : `step ${i}`), 3, true],
      ["dates: saved anew, by an editor", (i) => `2026-12-27T08:00:0${i}Z ok`, 2, false],
    ];
    for (const [what, line, n, says] of cases) {
      const log = fresh();
      const some = (k: number): string[] => Array.from({ length: k }, (_, i) => line(i + 1));
      put(log, some(n));
      expect((await run([log])).code, what).toBe(0);
      rmSync(log);
      put(`${log}~`, some(n + 1));
      renameSync(`${log}~`, log);
      const r = await run([log]);
      expect(r.code, what).toBe(0);
      expect(r.text.includes("its first lines are missing from the record"), what).toBe(says);
      expect((await run([log])).text, what).not.toContain("missing from the record");
    }
  });

  for (const [what, some] of [["steps", steps], ["percent", (n: number) => Array.from({ length: n }, (_, i) => `backup ${5 * i}%`)]] as const) it(`${what}: packed without its time, with a rotation that nobody saw: it says what it was taken for`, async () => {
    const log = fresh();
    const turn = (): void => {
      if (existsSync(`${log}.1.gz`)) renameSync(`${log}.1.gz`, `${log}.2.gz`);
      writeFileSync(`${log}.1.gz`, gzipSync(readFileSync(log)));
      rmSync(log);
      put(log, []);
    };
    put(log, some(7));
    expect((await run([log])).code).toBe(0);
    await pause();
    turn();
    expect((await run([log])).code).toBe(0);
    await pause();
    turn();
    put(log, some(10));
    await pause();
    turn();
    const r = await run([log]);
    expect(held(log) < 17 ? r.text : "all of them").toMatch(/"agent\.log\.1\.gz" was taken for the older file that is on record as entries 1 to 7[^]*those lines are missing from the record|^all of them$/);
    expect(await run([log])).toMatchObject({ code: 0, text: expect.not.stringContaining("was taken for") });
  });
});
