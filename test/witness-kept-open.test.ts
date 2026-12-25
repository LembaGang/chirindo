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
