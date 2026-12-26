// Honest logs, rotated in every ordinary way while nothing watched, while a program did, and
// with stops in between: none may read CHANGED or SHORTER, lose an entry or pass a file over
// without a word, and what the command prints can be followed as it stands.

import { execFileSync } from "node:child_process";
import { appendFileSync, copyFileSync, cpSync, existsSync, mkdtempSync, renameSync, rmSync, statSync, truncateSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runWitnessCli } from "../src/witness-log/command.js";
import { LogWriter } from "../src/witness-log/log.js";
import { stateDirFor } from "../src/witness-log/state.js";
import { startFakeWitness, type FakeWitness } from "./witness-fake.js";
import { hurry, oneLog } from "./witness-rotation-ways.js";

let root: string;
let w: FakeWitness;
let calm: () => void;
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "ww-"));
  w = await startFakeWitness();
  calm = hurry();
});
afterAll(() => {
  calm();
  w.close();
  rmSync(root, { recursive: true, force: true });
});

async function run(positional: string[], flags: Record<string, string> = {}, rotated: string[] = []) {
  let text = "";
  const say = (t: string): void => void (text += t);
  const code = await runWitnessCli({ positional, flags: new Map(Object.entries({ witness: w.url, "witness-key": w.opts.key, ...flags, ...(rotated.length > 0 ? { rotated: rotated.at(-1)! } : {}) })), multi: new Map([["rotated", rotated]]) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, text };
}

describe("a packed copy beside the file", () => {
  // Node keeps a file's time to the millisecond when it sets it; others keep the second.
  it.each([["to the millisecond", 1], ["to the second", 1_000], ["to two seconds", 2_000]])("whose time is kept %s: the plain file stands for both", async (_, cut) => {
    const log = join(mkdtempSync(join(root, "t-")), "agent.log");
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    const id = (await run(["id", log])).text.trim();
    appendFileSync(log, "three\n");
    renameSync(log, `${log}.1`);
    writeFileSync(log, "four\n");
    writeFileSync(`${log}.1.gz`, gzipSync("one\ntwo\nthree\n"));
    const t = Math.floor((statSync(`${log}.1`).mtimeMs - 0.001) / cut) * cut;
    utimesSync(`${log}.1.gz`, t / 1000, t / 1000);
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 4 entries") });
    expect((await run(["check", `${log}.1`, log], { id })).code).toBe(0);
    // Rotated once more, with both named: each part is taken in once.
    for (const z of ["", ".gz"]) renameSync(`${log}.1${z}`, `${log}.2${z}`);
    renameSync(log, `${log}.1`);
    writeFileSync(`${log}.1.gz`, gzipSync("four\n"));
    writeFileSync(log, "five\n");
    expect(await run([log], {}, [`${log}.2`, `${log}.2.gz`, `${log}.1.gz`, `${log}.1`])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 5 entries") });
    expect((await run(["check", `${log}.2`, `${log}.1`, log], { id })).code).toBe(0);
  });

  it("both named at the first run count once; one that is still being packed is no question", async () => {
    const log = join(mkdtempSync(join(root, "t-")), "agent.log");
    writeFileSync(`${log}.1`, "one\n");
    writeFileSync(`${log}.1.gz`, gzipSync("one\n"));
    writeFileSync(log, "two\n");
    expect((await run([log], {}, [`${log}.1.gz`, `${log}.1`])).text).toContain("WITNESSED: 2 entries");
    for (const z of [".gz", ""]) renameSync(`${log}.1${z}`, `${log}.2${z}`);
    renameSync(log, `${log}.1`);
    writeFileSync(`${log}.1.gz`, gzipSync("two\n").subarray(0, 12));
    writeFileSync(log, "three\n");
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 3 entries") });
  });
});

it("where the highest number is the newest, a file written at the very time of the record is asked about", async () => {
  const log = join(mkdtempSync(join(root, "t-")), "agent.log");
  writeFileSync(log, "one\n");
  await run([log]);
  appendFileSync(log, "two\n");
  renameSync(log, `${log}.1`);
  writeFileSync(`${log}.2`, "three\n");
  writeFileSync(log, "four\n");
  const state = join(stateDirFor(log), "state.json");
  // One tick of the file system's clock, for all of them.
  for (const f of [state, `${log}.1`, `${log}.2`]) utimesSync(f, 1_800_000_000.5, 1_800_000_000.5);
  const r = await run([log]);
  expect(r).toMatchObject({ code: 2, text: expect.stringContaining(`--rotated ${log}.1 --rotated ${log}.2`) });
  expect((await run([log], {}, [`${log}.1`, `${log}.2`])).text).toContain("WITNESSED: 4 entries");
});

// A Mac's clock has no such ticks: there no file gets the time at which it was made.
it.skipIf(process.platform === "darwin")("while watched, where the highest number is the newest, one that was packed within a tick of its last line isn't passed over", async () => {
  const log = join(mkdtempSync(join(root, "t-")), "agent.log");
  writeFileSync(log, '{"n":1}\n');
  await run([log]);
  const l = await LogWriter.open({ path: log, witness: w.opts, onNotice: () => {} });
  try {
    renameSync(log, `${log}.1`);
    execFileSync("gzip", [`${log}.1`]);
    // Its time is then the one at which it was made.
    for (let own = false; !own; ) {
      rmSync(`${log}.2.gz`, { force: true });
      writeFileSync(`${log}.2.gz`, gzipSync('{"n":2}\n'));
      const { mtimeNs, birthtimeNs } = statSync(`${log}.2.gz`, { bigint: true });
      own = mtimeNs === birthtimeNs;
    }
    writeFileSync(log, '{"n":3}\n');
    expect(() => l.readNew(0)).toThrow(/^NOT DONE: the log was rotated more than once between two looks at it/);
  } finally {
    l.close();
  }
  expect((await run([log], {}, [`${log}.1.gz`, `${log}.2.gz`])).text).toContain("WITNESSED: 3 entries");
});

it("a file that goes on like an older one isn't taken for it, when that one is there as it was: it is the one read last", async () => {
  const log = join(mkdtempSync(join(root, "t-")), "agent.log");
  writeFileSync(log, "ok\n");
  await run([log]);
  renameSync(log, `${log}.1`);
  writeFileSync(log, "ok\nalive\n");
  await run([log], {}, [`${log}.1`]);
  appendFileSync(log, "alive\n");
  renameSync(`${log}.1`, `${log}.2`);
  writeFileSync(`${log}.1.gz`, gzipSync("ok\nalive\nalive\n"));
  rmSync(log);
  writeFileSync(log, "ok\nalive\n");
  // One, three and two lines: none twice, and none left out.
  expect(await run([log])).toMatchObject({ code: 0, text: expect.stringMatching(/"agent\.log\.1\.gz" read to the end[^]*WITNESSED: 6 entries/) });
});

describe("which of the files are the log's", () => {
  const pause = (): Promise<void> => new Promise((r) => setTimeout(r, 12));
  const start = async (...lines: string[]): Promise<string> => {
    const log = join(mkdtempSync(join(root, "t-")), "agent.log");
    writeFileSync(log, lines.map((l) => `${l}\n`).join(""));
    await run([log]);
    await pause();
    return log;
  };
  const shift = (log: string): void => {
    for (let n = 9; n > 0; n--) for (const z of ["", ".gz"]) if (existsSync(`${log}.${n}${z}`)) renameSync(`${log}.${n}${z}`, `${log}.${n + 1}${z}`);
    renameSync(log, `${log}.1`);
  };
  const zip = (f: string): void => void execFileSync("gzip", [f]);

  const copyOut = (log: string, to: string): void => (copyFileSync(log, to), truncateSync(log));
  it("an empty one that came last changes nothing: the one before it goes on record", async () => {
    const log = await start("e1");
    appendFileSync(log, "e2\ne3\n");
    copyOut(log, `${log}.1`);
    await run([log]);
    await pause();
    appendFileSync(log, "e4\n");
    renameSync(`${log}.1`, `${log}.2`);
    copyOut(log, `${log}.1`);
    shift(log);
    writeFileSync(log, "e5\ne6\n");
    // The first one says only what is on record, and every ID but its own is known: it is the copy, and no question.
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 6 entries") });
    const id = (await run(["id", log])).text.trim();
    expect(await run(["check", `${log}.3`, `${log}.2`, `${log}.1`, log], { id })).toMatchObject({ code: 0, text: expect.stringMatching(/^UNCHANGED: .*6/) });
  });
  it("where the highest number is the newest and the log was empty when it was last seen, a file written since is asked about", async () => {
    const log = await start();
    appendFileSync(log, "start\n");
    renameSync(log, `${log}.1`);
    await pause();
    writeFileSync(log, "");
    await run([log]);
    await pause();
    renameSync(log, `${log}.2`);
    await pause();
    writeFileSync(log, "start\ne1\n");
    await pause();
    copyOut(log, `${log}.3`);
    await pause();
    appendFileSync(log, "start\n");
    expect(await run([log])).toMatchObject({ code: 2, text: expect.stringContaining(`--rotated ${log}.3`) });
    expect((await run([log], {}, [`${log}.3`])).text).toContain("WITNESSED: 4 entries");
  });
  it("lines that begin a file again and again don't make one on record new", async () => {
    const log = await start("start", "e0");
    shift(log);
    zip(`${log}.1`);
    writeFileSync(log, "start\ne1\n");
    await run([log]);
    shift(log);
    zip(`${log}.1`);
    writeFileSync(log, "start\n");
    await run([log]);
    await pause();
    rmSync(`${log}.2.gz`); // the oldest one is gone, as many programs do it
    appendFileSync(log, "e2\n");
    shift(log);
    zip(`${log}.1`);
    writeFileSync(log, "e3\n");
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 7 entries") });
  });
  it("in a log that says one thing only, files that are named and fit two places are refused, not guessed at", async () => {
    let log = await start("ok");
    for (let i = 0; i < 2; i++) {
      shift(log);
      writeFileSync(log, "ok\n");
      await run([log]);
      await pause();
    }
    shift(log);
    writeFileSync(log, "late\n");
    rmSync(`${log}.3`);
    // Copied elsewhere, so that no time and no number of a file says anything.
    const to = mkdtempSync(join(root, "t-"));
    cpSync(join(log, ".."), to, { recursive: true });
    log = join(to, "agent.log");
    expect(await run([log], {}, [`${log}.2`, `${log}.1`])).toMatchObject({ code: 2, text: expect.stringContaining("is on record in part, and it isn't certain which of it is new") });
  });
  it("a log that was empty when it was last seen: what was written and packed since goes on record, since the file before it stands right beside it", async () => {
    const log = await start("e1");
    shift(log);
    writeFileSync(log, "");
    await run([log]);
    await pause();
    appendFileSync(log, "e2\n");
    shift(log);
    zip(`${log}.1`);
    writeFileSync(log, "e3\n");
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringMatching(/"agent\.log\.1\.gz" read to the end[^]*WITNESSED: 3 entries/) });
  });
  it("in a log that says one thing only, whose oldest file was deleted, the newer one is known by its time", async () => {
    const log = join(mkdtempSync(join(root, "t-")), "agent.log");
    writeFileSync(log, "ok\nok\n");
    await run([log]);
    renameSync(log, `${log}.1`);
    writeFileSync(log, "ok\nok\n");
    await run([log]);
    execFileSync("gzip", ["-f", log]);
    renameSync(`${log}.gz`, `${log}.1.gz`);
    rmSync(`${log}.1`);
    writeFileSync(log, "ok\nok\nok\n");
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 7 entries") });
  });

  it("another agent's log beside an empty one isn't asked about", async () => {
    const log = join(mkdtempSync(join(root, "t-")), "agent.log");
    writeFileSync(log.replace("agent.log", "agent-2.log"), "x\n");
    await pause();
    writeFileSync(log, "");
    await run([log]);
    await pause();
    writeFileSync(`${log}.new`, "a\n");
    renameSync(`${log}.new`, log);
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 1 entry") });
  });
  it("named newest first at the first run: refused, since the record would begin in the wrong order for good", async () => {
    const log = join(mkdtempSync(join(root, "t-")), "agent.log");
    writeFileSync(`${log}.2`, "1\n2\n");
    await pause();
    writeFileSync(`${log}.1`, "3\n4\n");
    writeFileSync(log, "5\n6\n");
    expect(await run([log], {}, [`${log}.1`, `${log}.2`])).toMatchObject({ code: 2, text: expect.stringContaining("Name the oldest first. Nothing was sent.") });
    expect((await run([log], {}, [`${log}.2`, `${log}.1`])).text).toContain("WITNESSED: 6 entries");
  });
});

it.each([1, 2, 3, 4])("random honest logs, part %i", async (part) => {
  let asked = 0;
  for (let i = 0; i < 40; i++) {
    const t = await oneLog(part * 1_000 + i, w, root);
    expect(t.wrong, `seed ${t.seed}`).toBeNull();
    asked += t.asked;
  }
  expect(asked).toBeGreaterThan(5);
}, 120_000);

// Each of these once lost lines, named lines that were on record, or asked what nobody can answer.
it.each([803_008, 805_031, 805_057, 701_025, 900_175, 1_000_019, 1_020_046, 1_110_187, 1_120_008, 1_220_226, 2_104_100, 2_203_161])("the log with seed %i", async (seed) => {
  expect((await oneLog(seed, w, root)).wrong).toBeNull();
}, 60_000);
