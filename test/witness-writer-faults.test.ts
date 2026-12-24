// What an owner meets when something small went wrong: a line break that was lost, files that say
// the same, a copy that was emptied, copies that still hold what was erased, tens of thousands of
// entries to erase at once, and what a stopped run has left.

import { appendFileSync, chmodSync, copyFileSync, existsSync, linkSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runWitnessCli } from "../src/witness-log/command.js";
import { erasedLine } from "../src/witness-log/erased.js";
import { loadIdentity, readErasing, stateDirFor, writeErasing } from "../src/witness-log/state.js";
import { contentHash } from "../src/witness-log/tree.js";
import { sealedLeaf } from "../src/witness-log/seal.js";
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
  const own = positional[0] === "erase" ? {} : { witness: w.url, "witness-key": w.opts.key };
  const code = await runWitnessCli({ positional, flags: new Map<string, string | true>(Object.entries({ ...own, ...flags, ...(rotated.length > 0 ? { rotated: rotated.at(-1)! } : {}) })), multi: new Map([["rotated", rotated]]) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, text };
}
const erase = (log: string, ...n: number[]) => run(["erase", log, ...n.map(String)], { yes: true });
const idOf = async (log: string): Promise<string> => (await run(["id", log])).text.trim();
// Every file at or under a folder, by name.
const under = (dir: string): string[] => readdirSync(dir, { recursive: true }).map(String).filter((f) => statSync(join(dir, f)).isFile());
const holds = (dir: string, text: string): string[] => under(dir).filter((f) => readFileSync(join(dir, f)).includes(text));

describe("the last line has lost its line break", () => {
  it("every command says so, and what it prints puts the log right", async () => {
    const log = fresh();
    writeFileSync(log, "one\ntwo\nthree\n");
    await run([log]);
    const id = await idOf(log);
    truncateSync(log, 13);
    for (const args of [[log], ["erase", log, "2"]]) {
      const r = await run(args);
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

describe("two older files that say exactly the same", () => {
  const SECRET = "start, password=hunter2";
  const two = async (): Promise<string> => {
    const log = fresh();
    for (const day of ["20261221", "20261222"]) {
      writeFileSync(log, `${SECRET}\n`);
      await run([log]);
      renameSync(log, `${log}-${day}`);
    }
    writeFileSync(log, "x\n");
    await run([log]);
    return log;
  };
  it("the content goes when all entries that have it are named, as is printed", async () => {
    const log = await two();
    const id = await idOf(log);
    const r = await erase(log, 1);
    expect(r).toMatchObject({ code: 2, text: expect.stringContaining(`Erase it in both: chirindo witness erase ${log} 1 2`) });
    expect(await erase(log, 1, 2)).toMatchObject({ code: 0, text: expect.stringContaining("ERASED: entries 1 to 2") });
    expect(holds(join(log, ".."), "hunter2")).toEqual([]);
    await run([log]);
    expect((await run(["check", `${log}-20261221`, `${log}-20261222`, log], { id })).code).toBe(12);
  });
  it("with a third one that isn't part of the log it says what is needed", async () => {
    const log = await two();
    copyFileSync(`${log}-20261222`, `${log}-20261223`);
    const r = await erase(log, 1, 2);
    expect(r).toMatchObject({ code: 2, text: expect.stringContaining("no other file may say the same") });
    expect(holds(join(log, ".."), "hunter2")).toHaveLength(3);
    rmSync(`${log}-20261223`);
    expect((await erase(log, 1, 2)).code).toBe(0);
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
  it("a copy that says more than the record is asked about too", async () => {
    const log = fresh();
    writeFileSync(log, "service started\n");
    await run([log]);
    appendFileSync(log, "monday\n");
    copyFileSync(log, `${log}.1`);
    truncateSync(log);
    appendFileSync(log, "service started\ntuesday\n");
    expect(await run([log])).toMatchObject({ code: 2, text: expect.stringContaining("agent.log.1") });
  });
  it("where the file goes on from the record it is taken for the same one, and that is said", async () => {
    const log = await copied("service started\nrefund 1\n", "service started\nrefund 1\nrefund 2\n");
    const r = await run([log]);
    expect(r).toMatchObject({ code: 0, text: expect.stringContaining('"agent.log.1" came since the last run') });
    expect(r.text).toContain("If the log was copied and then emptied instead, lines are missing from its record now.");
    expect((await run([log])).text).not.toContain("came since the last run");
  });
});

it("copies beside the log that aren't part of it are named, before and after", async () => {
  const log = fresh();
  writeFileSync(log, "one\nJane Doe\nthree\n");
  await run([log]);
  copyFileSync(log, `${log}.bak`);
  writeFileSync(`${log}~`, "Jane Doe\n");
  writeFileSync(`${log}.old.txt`, "three\n"); // has nothing of it
  for (const yes of [false, true]) {
    const { text } = await run(["erase", log, "2"], yes ? { yes } : {});
    expect(text).toContain('"' + `${log}.bak"`);
    expect(text).toContain(`"${log}~"`);
    expect(text).toContain("aren't files of this log and have some of this content too. Delete them yourself.");
    expect(text).not.toContain(".old.txt");
  }
  expect(readFileSync(`${log}.bak`, "utf8")).toContain("Jane Doe");
});

it("another hard link of the file keeps the content, and is said", async () => {
  const log = fresh();
  writeFileSync(log, "one\nJane Doe\n");
  linkSync(log, join(root, "same.log"));
  await run([log]);
  expect((await erase(log, 2)).text).toContain(`"${log}" had a second name (a hard link), and the content is still under that one.`);
  expect(readFileSync(join(root, "same.log"), "utf8")).toContain("Jane Doe");
});

describe("what a stopped run has left", () => {
  const LEFT = "2f1d5c1e-0b1a-4c39-9a53-0b8a5f0c7d11";
  it("goes with the next command, in the private folder and beside the log, and nobody else's file does", async () => {
    const log = fresh();
    const dir = join(log, "..");
    writeFileSync(log, "one\nJane Doe\nthree\n");
    await run([log]);
    const st = stateDirFor(log);
    const own = [join(st, `state.json.${LEFT}`), join(st, `key.json.${LEFT}`), join(st, `erasing.json.${LEFT}`), join(dir, ".agent.log.erasing")];
    const others = [join(st, "notes.txt"), join(st, `mine.${LEFT}`), join(dir, ".other.log.erasing"), join(dir, ".agent.log.swp"), join(dir, "agent.log.erasing")];
    for (const f of [...own, ...others]) writeFileSync(f, "Jane Doe\n");
    expect((await erase(log, 2)).code).toBe(0);
    for (const f of own) expect(existsSync(f), f).toBe(false);
    for (const f of others) expect(existsSync(f), f).toBe(true);
  });
  it("also with an ordinary run", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    writeFileSync(join(stateDirFor(log), `state.json.${LEFT}`), "{}");
    await run([log]);
    expect(under(stateDirFor(log)).filter((f) => f.includes(LEFT))).toEqual([]);
  });
});

describe("many entries at once", () => {
  const lines = (n: number): string => Array.from({ length: n }, (_, i) => `{"n":${i + 1},"to":"Jane Doe ${i + 1}."}\n`).join("");
  it("10,000 of them are announced in parts, and the log goes on", async () => {
    const log = fresh();
    writeFileSync(log, lines(10_020));
    await run([log]);
    expect(await erase(log, ...Array.from({ length: 10_000 }, (_, i) => i + 1))).toMatchObject({ code: 0, text: expect.stringContaining("Entries 10021 to 10022 of the log announce it.") });
    expect(holds(join(log, ".."), "Jane Doe 10000.")).toEqual([]);
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("10022 entries") });
  }, 120_000);
  // As an earlier version left it: the note names more than one line can announce.
  it("a folder in which so many were begun goes on with the next erase, whatever it names", async () => {
    const log = fresh();
    writeFileSync(log, lines(11_100));
    await run([log]);
    const st = stateDirFor(log);
    const { header, logId, salts, privateKey } = loadIdentity(st);
    const text = readFileSync(log, "utf8").split("\n");
    writeErasing(st, Array.from({ length: 11_000 }, (_, i) => erasedLine(header, i + 1, sealedLeaf(salts.salt(i + 1)!, contentHash(Buffer.from(text[i]!))), undefined, privateKey)));
    expect((await run([log])).text).toContain("An erasure of 11000 entries was begun and isn't finished.");
    expect((await erase(log, 5)).code).toBe(0);
    expect(readErasing(st, logId)).toEqual([]);
    expect(loadIdentity(st).erased.size).toBe(11_000);
    expect((await run([log])).code).toBe(0);
  }, 120_000);
});

describe("an erasure that is under way or done", () => {
  it("another reason than the one that stands is refused, the same or none isn't", async () => {
    const log = fresh();
    writeFileSync(log, "a\nb\nc\n");
    await run([log]);
    expect((await run(["erase", log, "2"], { yes: true, reason: "request" })).code).toBe(0);
    expect(await run(["erase", log, "2"], { yes: true, reason: "mistake" })).toMatchObject({ code: 2, text: expect.stringContaining("entry 2 was erased with the reason request, and that stands in its line for good.") });
    for (const more of [{}, { reason: "request" }]) expect(await run(["erase", log, "2"], { yes: true, ...more })).toMatchObject({ code: 0, text: expect.stringContaining("ALREADY ERASED") });
  });
  it.skipIf(process.platform === "win32")("the log keeps its mode, whatever the umask", async () => {
    const log = fresh();
    writeFileSync(log, "a\nb\n");
    chmodSync(log, 0o664);
    await run([log]);
    const was = process.umask(0o077);
    try {
      expect((await erase(log, 2)).code).toBe(0);
    } finally {
      process.umask(was);
    }
    expect(statSync(log).mode & 0o777).toBe(0o664);
  });
});
