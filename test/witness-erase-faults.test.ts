// Faults that running the command for real found in the first way of erasing, which put a new file
// in the old one's place. Nothing here depends on what stands in an erased entry's place.

import { spawn } from "node:child_process";
import { appendFileSync, chmodSync, chownSync, copyFileSync, cpSync, existsSync, linkSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { afterAll, beforeAll, beforeEach, expect, it, vi } from "vitest";
import { runWitnessCli } from "../src/witness-log/command.js";
import { startFakeWitness, type FakeWitness } from "./witness-fake.js";

vi.setConfig({ testTimeout: 60_000 }); // the first run after a rotation waits for whoever still writes the older file
let root: string;
let w: FakeWitness;
let dir: string;
let log: string;
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wq-"));
  w = await startFakeWitness();
});
afterAll(() => {
  w.close();
  rmSync(root, { recursive: true, force: true });
});
beforeEach(() => {
  dir = mkdtempSync(join(root, "t-"));
  log = join(dir, "agent.log");
});

async function run(positional: string[], flags: Record<string, string | true> = {}): Promise<{ code: number; text: string }> {
  let text = "";
  const say = (t: string): void => void (text += t);
  const own = positional[0] === "erase" ? {} : { witness: w.url, "witness-key": w.opts.key };
  const code = await runWitnessCli({ positional, flags: new Map<string, string | true>(Object.entries({ ...own, ...flags })) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, text };
}
const erase = (...n: number[]) => run(["erase", log, ...n.map(String)], { yes: true });
const text = (f: string): string => (f.endsWith(".gz") ? gunzipSync(readFileSync(f)) : readFileSync(f)).toString();
const holding = (what: string): string[] => readdirSync(dir).filter((f) => f.startsWith("agent") && text(join(dir, f)).includes(what));

// agent.log.1 has entries 1 to 3, agent.log the fourth.
async function twoFiles(): Promise<void> {
  writeFileSync(log, "one\nJane Doe\nthree\n");
  expect((await run([log])).code).toBe(0);
  renameSync(log, `${log}.1`);
  writeFileSync(log, "four\n");
  expect((await run([log])).code).toBe(0);
}

it.skipIf(process.platform !== "linux")("a packer that had read the older file already doesn't bring the text back", async () => {
  await twoFiles();
  const packer = spawn(process.execPath, ["-e", `
    const fs = require("fs"), [f] = process.argv.slice(1), all = fs.readFileSync(f), from = fs.openSync(f), to = fs.openSync(f + ".gz", "w");
    fs.utimesSync(f + ".gz", fs.statSync(f).atime, fs.statSync(f).mtime);
    console.log("read");
    setTimeout(() => { fs.writeSync(to, require("zlib").gzipSync(all)); fs.utimesSync(f + ".gz", fs.statSync(f).atime, fs.statSync(f).mtime); fs.unlinkSync(f); }, 2500);`, `${log}.1`], { stdio: ["ignore", "pipe", "inherit"] });
  await new Promise((r) => packer.stdout.once("data", r));
  expect((await erase(2)).code).toBe(0);
  if (packer.exitCode === null) await new Promise((r) => packer.on("exit", r));
  expect(existsSync(`${log}.1`)).toBe(false);
  expect(holding("Jane Doe")).toEqual([]);
  expect((await run(["check", `${log}.1.gz`, log])).code).toBe(12);
}, 30_000);

it("text that a backup brought back is found and goes with the same command", async () => {
  await twoFiles();
  const backup = text(`${log}.1`);
  expect((await erase(2)).code).toBe(0);
  rmSync(`${log}.1`);
  writeFileSync(`${log}.1.gz`, gzipSync(backup));
  expect((await erase(2)).code).toBe(0);
  expect(holding("Jane Doe")).toEqual([]);
  expect((await run(["check", `${log}.1.gz`, log])).code).toBe(12);
});

it("the files stay the same files: a program that has one open, a second name and the older one's time", async () => {
  await twoFiles();
  writeFileSync(log, "", { flag: "a" });
  linkSync(`${log}.1`, join(dir, "second"));
  const before = [log, `${log}.1`].map((f) => statSync(f));
  expect((await erase(2, 4)).code).toBe(0);
  const after = [log, `${log}.1`].map((f) => statSync(f));
  expect(after.map((s) => s.ino)).toEqual(before.map((s) => s.ino));
  expect(after[1]!.mtimeMs).toBeCloseTo(before[1]!.mtimeMs, 0);
  expect(readFileSync(join(dir, "second"), "utf8")).not.toContain("Jane Doe");
});

it("while the newest file is still empty, an entry of an older one is found, and what came back too", async () => {
  await twoFiles();
  renameSync(`${log}.1`, `${log}.2`);
  renameSync(log, `${log}.1`);
  writeFileSync(log, "");
  expect((await run([log])).code).toBe(0);
  copyFileSync(`${log}.2`, join(dir, "backup"));
  expect((await erase(2)).code).toBe(0);
  copyFileSync(join(dir, "backup"), `${log}.2`);
  expect((await erase(2)).code).toBe(0);
  expect(holding("Jane Doe")).toEqual([]);
  appendFileSync(log, "five\n");
  expect((await run([log])).code).toBe(0);
  expect((await run(["check", `${log}.2`, `${log}.1`, log])).code).toBe(12);
});

it.skipIf(process.platform === "win32")("a file that this user may not write stops it before anything is done, and says whose it is", async () => {
  await twoFiles();
  const older = `${log}.1`;
  chmodSync(older, 0o444);
  const isRoot = process.getuid!() === 0;
  if (isRoot) for (const f of [root, dir, ...readdirSync(dir, { recursive: true }).map((x) => join(dir, String(x)))]) if (f !== older) chownSync(f, 65534, 65534);
  const all = (): string[] => [log, older, `${log}.witness`].map((f) => readFileSync(f, "latin1"));
  const before = all();
  if (isRoot) process.seteuid!(65534);
  try {
    const r = await erase(2);
    expect(r).toMatchObject({ code: 2, text: expect.stringMatching(/^NOT DONE: ".*agent\.log\.1" can't be written here \(EACCES\)\. It belongs to ".+": run this as that user, or make it writable\. Nothing was changed\./) });
    if (isRoot) expect(r.text).toContain('It belongs to "root"');
  } finally {
    if (isRoot) process.seteuid!(0);
  }
  expect(all()).toEqual(before);
  chmodSync(older, 0o644);
  expect((await erase(2)).code).toBe(0);
  if (isRoot) expect([statSync(older).uid, statSync(log).uid]).toEqual([0, 65534]);
});

it("an older private folder, put back after an erasure and a rotation: the log's own files and notices put it right", async () => {
  writeFileSync(log, "one\n");
  await run([log]);
  cpSync(join(dir, ".witness"), join(dir, "kept"), { recursive: true });
  appendFileSync(log, "Jane Doe\nthree\n");
  await run([log]);
  expect((await erase(2)).code).toBe(0);
  renameSync(log, `${log}.1`);
  writeFileSync(log, "four\n");
  expect((await run([log])).code).toBe(0);
  rmSync(join(dir, ".witness"), { recursive: true });
  renameSync(join(dir, "kept"), join(dir, ".witness"));
  expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("all 5 entries") });
  expect(await erase(2)).toMatchObject({ code: 0, text: expect.stringMatching(/^ALREADY ERASED/) });
  expect((await run(["check", `${log}.1`, log])).code).toBe(12);
});

it("the folder and the proof file from before an erasure and two rotations: what each answer says to run leads on", async () => {
  writeFileSync(log, "one\nJane Doe\n");
  await run([log]);
  for (const f of [".witness", "agent.log.witness"]) cpSync(join(dir, f), join(dir, `kept${f}`), { recursive: true });
  appendFileSync(log, "three\n");
  await run([log]);
  expect((await erase(2)).code).toBe(0);
  for (const line of ["five\n", "six\n"]) {
    if (existsSync(`${log}.1`)) renameSync(`${log}.1`, `${log}.2`);
    renameSync(log, `${log}.1`);
    writeFileSync(log, line);
    expect((await run([log])).code).toBe(0);
  }
  for (const f of [".witness", "agent.log.witness"]) {
    rmSync(join(dir, f), { recursive: true });
    renameSync(join(dir, `kept${f}`), join(dir, f));
  }
  const older = [`${log}.2`, `${log}.1`];
  const named = older.map((f) => ` --rotated ${f}`).join("");
  const follow = async (positional: string[], flags: Record<string, string | true>): Promise<{ code: number; text: string }> => {
    let said = "";
    const say = (t: string): void => void (said += t);
    const code = await runWitnessCli({ positional, flags: new Map<string, string | true>(Object.entries({ ...flags, rotated: older[1]! })), multi: new Map([["rotated", older]]) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
    return { code, text: said };
  };
  expect(await erase(2)).toMatchObject({ code: 2, text: expect.stringContaining(`chirindo witness ${log}${named}`) });
  expect(await follow([log], { witness: w.url, "witness-key": w.opts.key })).toMatchObject({ code: 10, text: expect.stringContaining(`chirindo witness erase ${log} 2 --yes${named}.`) });
  expect(await follow(["erase", log, "2"], { yes: true })).toMatchObject({ code: 0, text: expect.stringMatching(/^ERASED: entry 2\. Entry 4 of the log announces it\./m) });
  expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("all 6 entries") });
  expect((await run(["check", ...older, log])).code).toBe(12);
}, 30_000);
