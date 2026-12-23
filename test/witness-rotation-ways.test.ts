// Honest logs, rotated in every ordinary way while nothing watched, while a program did, and
// with stops in between: none may read CHANGED or SHORTER, lose an entry or pass a file over
// without a word, and what the command prints can be followed as it stands.

import { appendFileSync, mkdtempSync, renameSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runWitnessCli } from "../src/witness-log/command.js";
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

it("a file that goes on like an older one isn't taken for it, when that one is there as it was", async () => {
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
  expect(await run([log])).toMatchObject({ code: 2, text: expect.stringContaining("agent.log.1.gz") });
});

it.each([1, 2, 3, 4])("random honest logs, part %i", async (part) => {
  let asked = 0;
  let erased = 0;
  for (let i = 0; i < 40; i++) {
    const t = await oneLog(part * 1_000 + i, w, root);
    expect(t.wrong, `seed ${t.seed}`).toBeNull();
    asked += t.asked;
    erased += t.erased;
  }
  expect(asked).toBeGreaterThan(5);
  expect(erased).toBeGreaterThan(5);
}, 120_000);
