// What is on record for which file, after rotations: a program that keeps its file open over one, two
// or three of them, as one does that never reopens its log, under every way of naming and packing, with
// and without a restart of the program that watches. Nothing may be asked, lost or read twice.

import { execFileSync } from "node:child_process";
import { appendFileSync, closeSync, fstatSync, mkdtempSync, openSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runWitnessCli } from "../src/witness-log/command.js";
import { LogWriter, Reopen } from "../src/witness-log/log.js";
import { startFakeWitness, type FakeWitness } from "./witness-fake.js";
import { hurry, pass } from "./witness-rotation-ways.js";

let root: string;
let w: FakeWitness;
let calm: () => void;
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wk-"));
  w = await startFakeWitness();
  calm = hurry();
});
afterAll(() => {
  calm();
  w.close();
  rmSync(root, { recursive: true, force: true });
});

async function run(positional: string[], rotated: string[] = []): Promise<{ code: number; text: string }> {
  let text = "";
  const say = (t: string): void => void (text += t);
  const flags = new Map<string, string>(Object.entries({ witness: w.url, "witness-key": w.opts.key, ...(rotated.length > 0 ? { rotated: rotated.at(-1)! } : {}) }));
  const code = await runWitnessCli({ positional, flags, multi: new Map([["rotated", rotated]]) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, text };
}

// A log with its older files, oldest first, rotated as logrotate does it.
class Rotated {
  readonly log = join(mkdtempSync(join(root, "t-")), "agent.log");
  older: string[] = [];
  private day = 0;
  constructor(readonly names: "number" | "date", readonly pack: "" | "compress" | "delaycompress") {}
  add = (...lines: string[]): void => appendFileSync(this.log, lines.map((l) => `${l}\n`).join(""));
  rotate(): void {
    const zip = (f: string): string => {
      if (f.endsWith(".gz")) return f;
      execFileSync("gzip", [f]);
      return `${f}.gz`;
    };
    if (this.pack === "delaycompress") this.older = this.older.map(zip);
    if (this.names === "number") {
      this.older = this.older.map((f, i) => {
        const to = `${this.log}.${this.older.length - i + 1}${f.endsWith(".gz") ? ".gz" : ""}`;
        renameSync(f, to);
        return to;
      });
    }
    const to = this.names === "number" ? `${this.log}.1` : `${this.log}-202612${10 + ++this.day}`;
    renameSync(this.log, to);
    writeFileSync(this.log, "");
    this.older.push(this.pack === "compress" ? zip(to) : to);
  }
  lines = (): string[] => [...this.older, this.log].flatMap((f) => (f.endsWith(".gz") ? gunzipSync(readFileSync(f)) : readFileSync(f)).toString("utf8").split("\n").slice(0, -1));
}

const watch = (log: string): Promise<LogWriter> => LogWriter.open({ path: log, witness: w.opts, onNotice: () => {} });

describe.skipIf(process.platform !== "linux")("a program keeps its file open", () => {
  const cases = (["number", "date"] as const).flatMap((names) =>
    (["", "compress", "delaycompress"] as const).flatMap((pack) => [1, 2, 3].flatMap((times) => [false, true].flatMap((restart) => [false, true].map((same) => ({ names, pack, times, restart, same }))))));
  it.each(cases)("over $times rotations: $names $pack, watching restarted: $restart, every line the same: $same", async ({ names, pack, times, restart, same }) => {
    const r = new Rotated(names, pack);
    let n = 0;
    const line = (): string => (same ? "ok" : `line ${++n}`);
    r.add(line(), line());
    await run([r.log]);
    let l = await watch(r.log);
    const look = async (): Promise<void> => {
      for (let i = 0; i < 4; i++) {
        try {
          l.readNew();
        } catch (e) {
          if (!(e instanceof Reopen)) throw e;
          l.close();
          l = await watch(r.log);
        }
        pass(6_000);
      }
      await l.cover();
    };
    const program = openSync(r.log, "a");
    try {
      const mine = (): void => void (fstatSync(program).nlink > 0 && appendFileSync(program, `${line()}\n`));
      for (let i = 0; i < times; i++) {
        mine();
        await look();
        r.rotate();
        if (i % 2 === 0) r.add(line()); // another one that reopens the log
        await look();
        mine();
        if (restart) {
          l.close();
          l = await watch(r.log);
        }
      }
    } finally {
      closeSync(program);
    }
    r.add(line());
    await look();
    await look();
    expect(l.tree.size).toBe(r.lines().length);
    l.close();
    expect(await run([r.log])).toMatchObject({ code: 0, text: expect.stringContaining(`all ${r.lines().length} entries`) });
    expect(await run(["check", ...r.older, r.log])).toMatchObject({ code: 0, text: expect.stringContaining("UNCHANGED") });
    // What is on record already changes nothing, by name or not.
    expect(await run([r.log], r.older)).toMatchObject({ code: expect.any(Number), text: expect.not.stringContaining("WITNESSED: 1") });
  }, 30_000);
});

describe.skipIf(process.platform !== "linux")("two rotations", () => {
  // X is the file that was read last. Y came after it, and then the one that is at the log's path.
  const twice = async (seen: boolean): Promise<{ log: string; x: number; y: number }> => {
    const log = join(mkdtempSync(join(root, "t-")), "agent.log");
    writeFileSync(log, "x1\n");
    await run([log]);
    const x = openSync(log, "a");
    renameSync(log, `${log}.1`);
    writeFileSync(log, "y1\n");
    const y = openSync(log, "a");
    if (seen) expect((await run([log])).code).toBe(5);
    renameSync(`${log}.1`, `${log}.2`);
    renameSync(log, `${log}.1`);
    writeFileSync(log, "z1\n");
    return { log, x, y };
  };
  const end = async (log: string): Promise<void> => {
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("all 5 entries") });
    expect(await run(["check", `${log}.2`, `${log}.1`, log])).toMatchObject({ code: 0, text: expect.stringContaining("entries 1 to 5") });
  };

  it("two programs, each with another older file open: what they add comes in its place", async () => {
    const { log, x, y } = await twice(true);
    expect(await run([log])).toMatchObject({ code: 5, text: expect.stringContaining("NOT ALL: ") });
    appendFileSync(x, "x2\n");
    closeSync(x);
    expect(await run([log])).toMatchObject({ code: 5, text: expect.stringMatching(/WITNESSED: 3 entries[^]*NOT ALL: /) });
    appendFileSync(y, "y2\n");
    closeSync(y);
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 5 entries") });
    await end(log);
  }, 20_000);

  it("the second one went by unseen while a program has the first one open: what it adds goes on record, and then the question comes", async () => {
    const { log, x, y } = await twice(false);
    closeSync(y);
    appendFileSync(`${log}.1`, "y2\n");
    appendFileSync(x, "x2\n");
    expect(await run([log])).toMatchObject({ code: 5, text: expect.stringMatching(/WITNESSED: 2 entries[^]*NOT ALL: /) });
    closeSync(x);
    const r = await run([log]);
    expect(r).toMatchObject({ code: 2, text: expect.stringContaining(`chirindo witness ${log} --rotated ${log}.2 --rotated ${log}.1`) });
    expect((await run([log], [`${log}.2`, `${log}.1`])).code).toBe(0);
    await end(log);
  }, 20_000);
});

describe("a rotation that somebody takes back, before anything was written to the new file", () => {
  const taken = (log: string): void => {
    renameSync(log, `${log}.1`);
    writeFileSync(log, "");
  };
  const back = (log: string, ...lines: string[]): void => {
    renameSync(`${log}.1`, log);
    appendFileSync(log, lines.map((l) => `${l}\n`).join(""));
  };

  it("found afterwards: the log goes on where it was, and nothing is on record twice", async () => {
    const log = join(mkdtempSync(join(root, "t-")), "agent.log");
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    taken(log);
    expect((await run([log])).code).toBe(0);
    back(log, "three");
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 3 entries") });
    expect(await run(["check", log])).toMatchObject({ code: 0, text: expect.stringContaining("entries 1 to 3") });
    // Taken back, written to and rotated again, all of it while nothing looks.
    taken(log);
    await run([log]);
    back(log, "four");
    taken(log);
    appendFileSync(log, "five\n");
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 5 entries") });
    expect(await run(["check", `${log}.1`, log])).toMatchObject({ code: 0, text: expect.stringContaining("entries 1 to 5") });
  });

  it.each([["", ""], [", which was empty too", ", empty"]])("a line that comes to the older file%s while the new one is still empty is next in the record", async (_, empty) => {
    const log = join(mkdtempSync(join(root, "t-")), "agent.log");
    writeFileSync(log, empty === "" ? "one\n" : "");
    await run([log]);
    taken(log);
    await run([log]);
    appendFileSync(`${log}.1`, "late\n");
    appendFileSync(log, "new\n");
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining(`WITNESSED: ${empty === "" ? 3 : 2} entries`) });
    expect(await run(["check", `${log}.1`, log])).toMatchObject({ code: 0, text: expect.stringContaining(`entries 1 to ${empty === "" ? 3 : 2}`) });
  });

  it.each([["began before it", false], ["began in the new file", true]])("while watched, by one that %s", async (_, later) => {
    const log = join(mkdtempSync(join(root, "t-")), "agent.log");
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    if (later) {
      taken(log);
      await run([log]);
    }
    let l = await watch(log);
    try {
      if (!later) taken(log);
      l.readNew(0, false);
      back(log, "three");
      try {
        l.readNew(0, false);
      } catch (e) {
        if (!(e instanceof Reopen)) throw e;
        l.close();
        l = await watch(log);
      }
      for (let i = 0; i < 3; i++) l.readNew(0, false);
      await l.cover();
      expect(l.tree.size).toBe(3);
    } finally {
      l.close();
    }
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("all 3 entries") });
    expect(await run(["check", log])).toMatchObject({ code: 0, text: expect.stringContaining("entries 1 to 3") });
  });

  it("and one that something was written to by then: that is said, and never taken in without a word", async () => {
    const log = join(mkdtempSync(join(root, "t-")), "agent.log");
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    const said: string[] = [];
    const l = await LogWriter.open({ path: log, witness: w.opts, onNotice: (t) => void said.push(t) });
    try {
      taken(log);
      appendFileSync(log, "new\n");
      l.readNew(6_000);
      back(log, "three");
      for (let i = 0; i < 3; i++) l.readNew(0, false);
      expect(l.tree.size).toBe(3);
      expect(said.filter((t) => t.endsWith('is the file again that it was before the last rotation. What was written to the one in between isn\'t on record. If it belongs in the log, add it there.'))).toHaveLength(1);
    } finally {
      l.close();
    }
  });

  it("not when lines of the newer file are on record: they are missing, and that is what it says", async () => {
    const log = join(mkdtempSync(join(root, "t-")), "agent.log");
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    taken(log);
    appendFileSync(log, "new\n");
    await run([log]);
    const newer = readFileSync(log);
    back(log);
    expect(await run([log])).toMatchObject({ code: 10, text: expect.stringMatching(/^CHANGED: from entry 3 on/) });
    renameSync(log, `${log}.1`);
    writeFileSync(log, newer);
    expect((await run([log])).code).toBe(0);
    expect((await run(["check", `${log}.1`, log])).code).toBe(0);
  });
});
