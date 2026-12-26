// What an owner meets when something small went wrong: a line break that was lost, files that say
// the same, a copy that was emptied, and what a stopped run has left.

import { randomBytes } from "node:crypto";
import { appendFileSync, chmodSync, copyFileSync, cpSync, existsSync, linkSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { runWitnessCli } from "../src/witness-log/command.js";
import { LogWriter, openWitnessedLog } from "../src/witness-log/log.js";
import { NotOurs, stateDirFor } from "../src/witness-log/state.js";
import { startFakeWitness, type FakeWitness } from "./witness-fake.js";
import { hurry } from "./witness-rotation-ways.js";

let root: string;
let w: FakeWitness;
let calm: () => void;
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wf-"));
  w = await startFakeWitness();
  calm = hurry();
});
afterAll(() => {
  calm();
  w.close();
  rmSync(root, { recursive: true, force: true });
});

const fresh = (): string => join(mkdtempSync(join(root, "t-")), "agent.log");
async function run(positional: string[], flags: Record<string, string | true> = {}, rotated: string[] = []): Promise<{ code: number; text: string }> {
  let text = "";
  const say = (t: string): void => void (text += t);
  const own = { witness: w.url, "witness-key": w.opts.key };
  const code = await runWitnessCli({ positional, flags: new Map<string, string | true>(Object.entries({ ...own, ...flags, ...(rotated.length > 0 ? { rotated: rotated.at(-1)! } : {}) })), multi: new Map([["rotated", rotated]]) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, text };
}
const idOf = async (log: string): Promise<string> => (await run(["id", log])).text.trim();
// Every file at or under a folder, by name.
const under = (dir: string): string[] => readdirSync(dir, { recursive: true }).map(String).filter((f) => statSync(join(dir, f)).isFile());

describe("the last line has lost its line break", () => {
  it("every command says so, and what it prints puts the log right", async () => {
    const log = fresh();
    writeFileSync(log, "one\ntwo\nthree\n");
    await run([log]);
    const id = await idOf(log);
    truncateSync(log, 13);
    for (let i = 0; i < 2; i++) {
      const r = await run([log]);
      expect(r).toMatchObject({ code: 2, text: expect.stringContaining(`the last line of "${log}", entry 3, has lost its line break. Nothing else is missing. Give it one and run this again: echo >> ${log}`) });
      expect(r.text).not.toMatch(/SHORTER|successor/);
    }
    appendFileSync(log, "\n");
    appendFileSync(log, "four\n");
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 4 entries") });
    expect((await run(["check", log], { id })).code).toBe(0);
  });
  it("a line that is really gone, or cut, is still told", async () => {
    const log = fresh();
    writeFileSync(log, "one\ntwo\nthree\n");
    await run([log]);
    writeFileSync(log, "one\ntwo\n");
    expect((await run([log])).code).toBe(11);
    writeFileSync(log, "one\ntwo\nthre");
    expect((await run([log])).text).not.toContain("lost its line break");
  });
});

describe("copied and emptied while nothing watched", () => {
  const copied = async (before: string, after: string): Promise<string> => {
    const log = fresh();
    writeFileSync(log, before);
    await run([log]);
    copyFileSync(log, `${log}.1`);
    truncateSync(log);
    appendFileSync(log, after);
    return log;
  };
  it("a log whose lines repeat could also have been left alone: asks", async () => {
    const log = await copied("ok\nok\nok\n", "ok\nok\nok\nok\nok\n");
    const r = await run([log]);
    expect(r).toMatchObject({ code: 2, text: expect.stringContaining(`--rotated ${log}.1`) });
    expect(r.text).toContain("If nothing was rotated");
    expect((await run([log], {}, [`${log}.1`])).text).toContain("WITNESSED: 8 entries");
  });
  it("a copy that says more than the record holds the lines that came before it was emptied", async () => {
    const log = fresh();
    writeFileSync(log, "service started\n");
    await run([log]);
    appendFileSync(log, "monday\n");
    copyFileSync(log, `${log}.1`);
    truncateSync(log);
    appendFileSync(log, "service started\ntuesday\n");
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringMatching(/may be missing from the record; rotating by rename loses none\.[^]*WITNESSED: 4 entries/) });
  });
  it("where the file goes on from the record it is taken for the same one, and that is said", async () => {
    const log = await copied("service started\nrefund 1\n", "service started\nrefund 1\nrefund 2\n");
    const r = await run([log]);
    expect(r).toMatchObject({ code: 0, text: expect.stringContaining('"agent.log.1" came since the last run') });
    expect(r.text).toContain("If the log was copied and then emptied instead, lines are missing from its record now.");
    expect((await run([log])).text).not.toContain("came since the last run");
  });
});

describe("what a stopped run has left", () => {
  const LEFT = "2f1d5c1e-0b1a-4c39-9a53-0b8a5f0c7d11";
  it("goes with the next run, and nobody else's file does", async () => {
    const log = fresh();
    const dir = join(log, "..");
    writeFileSync(log, "one\nJane Doe\nthree\n");
    await run([log]);
    const st = stateDirFor(log);
    const own = [join(st, `state.json.${LEFT}`), join(st, `key.json.${LEFT}`), join(st, `leaves.${LEFT}`)];
    const others = [join(st, "notes.txt"), join(st, `mine.${LEFT}`), join(dir, ".agent.log.swp"), join(dir, `state.json.${LEFT}`)];
    for (const f of [...own, ...others]) writeFileSync(f, "x\n");
    expect((await run([log])).code).toBe(0);
    for (const f of own) expect(existsSync(f), f).toBe(false);
    for (const f of others) expect(existsSync(f), f).toBe(true);
  });
});

describe("what a receipt is asked for, and what is taken", () => {
  it("a witness's answer that doesn't fit, in a log long enough to be sealed: every later run stops too", async () => {
    const f = await startFakeWitness();
    const go = async (log: string): Promise<{ code: number; text: string }> => run([log], { witness: f.url, "witness-key": f.opts.key });
    try {
      const log = fresh();
      writeFileSync(log, Array.from({ length: 20_100 }, (_, i) => `e${i}\n`).join(""));
      expect((await go(log)).code).toBe(0);
      const real = f.sign.bind(f);
      f.sign = (...a) => {
        const { signature: _, ...r } = real(...a);
        return f.signed({ ...r, extends_count: "20100", extends_receipt_sha256: `sha256:${"ab".repeat(32)}` });
      };
      appendFileSync(log, "more\n");
      for (let i = 0; i < 3; i++) expect((await go(log)).code, `run ${i + 1}`).toBe(4);
    } finally {
      f.close();
    }
  }, 60_000);
  it("a receipt with a time that is none isn't taken, and the log goes on when the witness is in order again", async () => {
    const f = await startFakeWitness();
    try {
      const log = fresh();
      writeFileSync(log, "a\nb\n");
      const real = f.sign.bind(f);
      f.sign = (kid, session, count, root) => real(kid, session, count, root, "soon");
      const flags = { witness: f.url, "witness-key": f.opts.key };
      expect(await run([log], flags)).toMatchObject({ code: 3 });
      expect(readFileSync(`${log}.witness`, "utf8")).not.toContain('"soon"');
      f.sign = real;
      f.rows.length = 0;
      expect(await run([log], flags)).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 2 entries") });
    } finally {
      f.close();
    }
  });
  it("the receipt that record() hands out doesn't hold the key with which all of the log can be read", async () => {
    const log = fresh();
    const l = await openWitnessedLog(log, { witness: w.opts, onNotice: () => {} });
    try {
      const n = await l.record({ n: 1 });
      const r = JSON.stringify(await l.waitFor(typeof n === "number" ? n : 1, 8_000));
      expect(r).toContain("witness");
      const { reading_key: key } = JSON.parse(readFileSync(join(stateDirFor(log), "key.json"), "utf8")) as { reading_key: string };
      expect(key).toMatch(/^[0-9a-f]{64}$/);
      expect(r).not.toContain(key);
      expect(r).not.toContain("reading_key");
    } finally {
      await l.close();
    }
  });
  it("id --reading-key gives no keys beyond the entries on record, when the private folder is an older copy", async () => {
    const log = fresh();
    writeFileSync(log, "a\nb\nc\n");
    await run([log]);
    const st = stateDirFor(log);
    cpSync(st, `${st}.kept`, { recursive: true });
    appendFileSync(log, "d\ne\n");
    await run([log]);
    rmSync(st, { recursive: true });
    renameSync(`${st}.kept`, st);
    const { text } = await run(["id", log], { "reading-key": true });
    const through = text.split("\n").filter((l) => l.includes('"through"')).map((l) => Number((JSON.parse(l) as { through: string }).through));
    expect(Math.max(...through)).toBe(3);
  });
  it("a process whose lock another one has taken puts nothing on record any more", async () => {
    const log = fresh();
    writeFileSync(log, "a\n");
    const l = await LogWriter.open({ path: log, make: true, witness: w.opts, onNotice: () => {} });
    try {
      const lock = join(stateDirFor(log), "lock");
      const had = readFileSync(lock, "utf8");
      writeFileSync(lock, had.replace(/[0-9a-f]{8}-/, "00000000-"));
      expect(l.holdsLock()).toBe(false);
      appendFileSync(log, "b\n");
      expect(() => l.readNew(0)).toThrow();
      expect(l.tree.size).toBe(1);
      writeFileSync(lock, had);
    } finally {
      l.close();
    }
  });
});

describe("an older file that is there and wasn't named", () => {
  const aside = (log: string): void => {
    const n = readdirSync(join(log, "..")).filter((f) => /^agent\.log\.\d$/.test(f)).length;
    for (let i = n; i > 0; i--) renameSync(`${log}.${i}`, `${log}.${i + 1}`);
    renameSync(log, `${log}.1`);
  };
  it("the older of two is asked for, as a newer one is", async () => {
    const log = fresh();
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    const id = await idOf(log);
    aside(log);
    writeFileSync(log, "");
    await run([log]); // now nothing says how the next file begins
    await new Promise((r) => setTimeout(r, 20));
    for (const text of ["three\n", "four\n"]) {
      writeFileSync(log, text);
      aside(log);
    }
    writeFileSync(log, "five\n");
    expect(await run([log], {}, [`${log}.1`])).toMatchObject({ code: 2, text: expect.stringContaining('NOT DONE: "agent.log.2" came in between and wasn\'t named.') });
    expect((await run([log], {}, [`${log}.2`, `${log}.1`])).code).toBe(0);
    let text = "";
    const say = (t: string): void => void (text += t);
    expect([await runWitnessCli({ positional: ["check", `${log}.3`, `${log}.2`, `${log}.1`, log], flags: new Map([["id", id], ["witness", w.url], ["witness-key", w.opts.key]]) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) }), text]).toEqual([0, expect.stringContaining("entries 1 to 5 are what the witness saw")]);
  });
  it("one that is older than the record isn't asked for", async () => {
    const log = fresh();
    writeFileSync(`${log}.1`, "before all this\n");
    writeFileSync(log, "one\n");
    await run([log]);
    await new Promise((r) => setTimeout(r, 20));
    aside(log);
    writeFileSync(log, "two\n");
    expect((await run([log], {}, [`${log}.1`])).code).toBe(0);
  });
  it("at a log's first use: a hole is refused, and what is left out is said", async () => {
    const log = fresh();
    for (const [n, text] of [["3", "one\n"], ["2", "two\n"], ["1", "three\n"]]) writeFileSync(`${log}.${n}`, text!);
    writeFileSync(log, "four\n");
    expect(await run([log], {}, [`${log}.3`, `${log}.1`])).toMatchObject({ code: 2, text: expect.stringContaining('"agent.log.2" came in between, going by its name, and wasn\'t named.') });
    const r = await run([log], {}, [`${log}.2`, `${log}.1`]);
    expect(r).toMatchObject({ code: 0, text: expect.stringContaining('"agent.log.3" isn\'t part of this record: it begins with "agent.log.2".') });
  });
});

describe("rotated, and no new file made", () => {
  for (const [what, args] of [["a plain run", (l: string) => [l]], ["successor", (l: string) => ["successor", l, `${l}-b`]]] as const) {
    it(`${what} makes one like the last, and goes on`, async () => {
      const log = fresh();
      writeFileSync(log, "one\ntwo\n", { mode: 0o640 });
      chmodSync(log, 0o640);
      await run([log]);
      const id = await idOf(log);
      renameSync(log, `${log}.1`);
      const r = await run([...args(log)]);
      expect(r).toMatchObject({ code: 0, text: expect.stringContaining(`"${log}" wasn't there: the log was rotated, and no new file had been made. An empty one was made`) });
      expect(statSync(log).mode & 0o777).toBe(0o640);
      appendFileSync(log, what === "successor" ? "" : "three\n");
      if (what !== "successor") expect((await run([log])).code).toBe(0);
      expect((await run(["check", `${log}.1`, log], { id })).code).toBe(0);
    });
  }
  it("where that isn't certain, or nothing is known of the log, nothing is made and the text says what to do", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    renameSync(log, `${log}.moved`);
    writeFileSync(`${log}.1`, "another\n");
    for (const args of [[log], ["evidence", log]]) {
      expect(await run(args)).toMatchObject({ code: 2, text: expect.stringMatching(/^NOT DONE: there is no file "[^"]*agent\.log"\. Nothing was sent\. "agent\.log\.1" is there\. If that is the log, rotated a moment ago, start the program that writes it, or make an empty file/) });
      expect(existsSync(log)).toBe(false);
    }
    expect(await run(["successor", log, `${log}-b`])).toMatchObject({ code: 5, text: expect.stringMatching(/NOT CLOSED: .*What was wrong: NOT DONE: there is no file "[^"]*agent\.log"\.\n/) });
    expect(await run([fresh()])).toMatchObject({ code: 2, text: expect.stringMatching(/^NOT DONE: there is no file "[^"]*agent\.log"\. Nothing was sent\.\n$/) });
  });
});

describe("what the words lead to", () => {
  it("rotated and packed, and no new file made: one is made, as after a rename", async () => {
    const log = fresh();
    writeFileSync(log, "line 1\nline 2\n");
    await run([log]);
    const id = await idOf(log);
    writeFileSync(`${log}.1.gz`, gzipSync(readFileSync(log)));
    rmSync(log);
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("An empty one was made") });
    appendFileSync(log, "line 3\n");
    expect((await run([log])).code).toBe(0);
    expect((await run(["check", `${log}.1.gz`, log], { id })).code).toBe(0);
  });
  it("a lock without a name in it, of a process that was stopped while it took it, holds nobody up", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    appendFileSync(log, "two\n");
    writeFileSync(join(stateDirFor(log), "lock"), "");
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 2 entries") });
  });
  for (const damaged of ["", "{"]) {
    it(`state.json holds ${JSON.stringify(damaged)}: goes on, also when the log was rotated`, async () => {
      const log = fresh();
      writeFileSync(log, "one\n");
      await run([log]);
      const id = await idOf(log);
      renameSync(log, `${log}.1`);
      writeFileSync(log, "two\n");
      await run([log]);
      writeFileSync(join(stateDirFor(log), "state.json"), damaged);
      appendFileSync(log, "three\n");
      expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 3 entries") });
      expect((await run(["check", `${log}.1`, log], { id })).code).toBe(0);
      rmSync(join(stateDirFor(log), "state.json"));
      appendFileSync(log, "four\n");
      expect(await run([log], {}, [`${log}.1`])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 4 entries") });
      // It isn't a way to have a changed log signed.
      rmSync(join(stateDirFor(log), "state.json"));
      writeFileSync(log, "TWO\nthree\nfour\n");
      expect([4, 10]).toContain((await run([log])).code);
    });
  }
  it("closed.json is damaged: what is said about it works", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    expect((await run(["successor", log, `${log}-b`])).code).toBe(0);
    const note = join(stateDirFor(log), "closed.json");
    writeFileSync(note, "");
    expect(await run(["record", log, "two"])).toMatchObject({ code: 4, text: expect.stringContaining("Move it away, and run chirindo witness successor again") });
    renameSync(note, `${note}.away`);
    expect((await run(["successor", log, `${log}-b`])).code).toBe(0);
    expect(await run(["record", log, "two"])).toMatchObject({ code: 2, text: expect.stringMatching(/^CLOSED: this log ended with its entry 2/) });
  });
  it("when no receipt fits any more, successor goes on from the last one all the same, as asked for or with --overtaken", async () => {
    for (const flags of [{}, { overtaken: true as const }]) {
      const log = fresh();
      writeFileSync(log, "one\ntwo\nthree\n");
      await run([log]);
      writeFileSync(log, "one\n");
      expect(await run([log])).toMatchObject({ code: 11, text: expect.stringContaining(`successor ${log} <new log>`) });
      expect(await run(["successor", log, `${log}-b`], flags)).toMatchObject({ code: 5, text: expect.stringMatching(/NOT CLOSED: [^]*Its record ends with its last receipt, for 3 entries\./) });
      expect((await run(["record", `${log}-b`, "goes on"])).code).toBe(0);
      expect(readFileSync(log, "utf8")).toBe("one\n");
    }
  });
  it("the command for a lost private folder names the log so that it is found from anywhere", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    rmSync(stateDirFor(log), { recursive: true });
    expect(await run([log])).toMatchObject({ code: 4, text: expect.stringContaining(`successor --lost-key ${log} <new log>`) });
  });
  it("a file that its own user may not write is said to be marked, and nobody is sent to that user", () => {
    const f = fresh();
    writeFileSync(f, "");
    const { message } = new NotOurs(f, "may not write it");
    expect(message).toContain("lsattr shows an i then");
    expect(message).not.toContain("Run it as the user");
  });
});

describe("a refusal says what became of the entry", () => {
  it("record: not written; a program that has the log open: written, and without a receipt", async () => {
    const log = fresh();
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    const open = await openWitnessedLog(log, { witness: w.opts, onNotice: () => {} });
    writeFileSync(log, "one\nTWO\n");
    await expect(open.record("three")).rejects.toThrow(/^CHANGED: [^]*\nThe entry is in the log, and has no receipt\. Don't record it again\.$/);
    await open.close();
    const before = readFileSync(log, "utf8");
    expect(before).toContain("three");
    expect(await run(["record", log, "four"])).toMatchObject({ code: 10, text: expect.stringMatching(/^CHANGED: [^]*\nNOT RECORDED: the entry was not written to the log\.\n$/) });
    expect(readFileSync(log, "utf8")).toBe(before);
  });
});

it("evidence says why it has no Bitcoin proof when the witness gives none", async () => {
  const log = fresh();
  writeFileSync(log, "one\n");
  await run([log]);
  w.instead = (q) => (q.path.startsWith("/v1/witness/anchor") ? { status: 503, body: { error: "later" } } : undefined);
  try {
    expect(await run(["evidence", log])).toMatchObject({ code: 0, text: expect.stringMatching(/^No Bitcoin proof for the newest receipt now: .*503/) });
  } finally {
    w.instead = undefined;
  }
});
