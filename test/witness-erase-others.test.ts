// An erasure while other programs do what they always do: add lines, rotate the log, fill the
// disk. No entry but the chosen ones may go, whatever moment they pick, stopped or not.

import { appendFileSync, copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, relative } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

// `before` runs ahead of each write to the disk, `after` behind it. Either may throw.
const disk = vi.hoisted(() => ({ before: null as null | ((what: string, args: unknown[]) => void), after: null as null | ((what: string, args: unknown[]) => void) }));
vi.mock("node:fs", async (original) => {
  const fs = { ...(await original<typeof import("node:fs")>()) } as Record<string, unknown>;
  for (const name of ["writeFileSync", "renameSync", "writeSync", "appendFileSync", "rmSync", "ftruncateSync", "truncateSync", "linkSync"]) {
    const real = fs[name] as (...a: unknown[]) => unknown;
    fs[name] = (...a: unknown[]) => {
      const { before, after } = disk;
      const others = <T>(f: () => T): T => {
        Object.assign(disk, { before: null, after: null }); // what they do is not the erasure's
        try {
          return f();
        } finally {
          Object.assign(disk, { before, after });
        }
      };
      if (before !== null) others(() => before(name, a));
      const r = real(...a);
      if (after !== null) others(() => after(name, a));
      return r;
    };
  }
  return { ...fs, default: fs };
});

const { startReferenceWitness } = await import("../src/reference-witness/node.js");
const { runWitnessCli } = await import("../src/witness-log/command.js");
const { stateDirFor } = await import("../src/witness-log/state.js");

vi.setConfig({ testTimeout: 120_000 });
const WIT = "witness.test";
let dir: string;
let log: string;
let rw: Awaited<ReturnType<typeof startReferenceWitness>>;
const entry = (i: number): string => `{"n":${i},"to":"Jane Doe ${i}"}`;
const text = (a: number, b: number): string => Array.from({ length: b - a + 1 }, (_, i) => entry(a + i) + "\n").join("");
beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), "wo-"));
  log = join(dir, "a.log");
  rw = await startReferenceWitness({ dir: join(dir, "witness"), name: WIT });
  writeFileSync(log, text(1, 4));
  await run([log]);
  renameSync(log, `${log}.1`);
  writeFileSync(log, text(5, 8));
  await run([log]);
});
afterEach(async () => {
  Object.assign(disk, { before: null, after: null });
  await rw.close();
  rmSync(dir, { recursive: true, force: true });
});

async function run(positional: string[], flags: Record<string, string | true | string[]> = {}): Promise<{ code: number; text: string }> {
  let said = "";
  const say = (t: string): void => void (said += t);
  const w: [string, string][] = positional[0] === "erase" ? [] : [["witness", rw.url], ["witness-key", rw.publicKeyHex], ["witness-name", WIT]];
  const code = await runWitnessCli({ positional, flags: new Map([...w, ...Object.entries(flags)] as [string, string | true][]) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  Object.assign(disk, { before: null, after: null });
  return { code, text: said };
}
const erase = (...n: number[]) => run(["erase", log, ...n.map(String)], { yes: true });
const partsOf = (): string[] => readdirSync(dir).filter((f) => /^a\.log(\.\d+(\.gz)?)?$/.test(f)).sort().reverse().map((f) => join(dir, f));
const linesOf = (p: string): string[] => (p.endsWith(".gz") ? gunzipSync(readFileSync(p)) : readFileSync(p)).toString("utf8").split("\n").filter((l) => l !== "" && !l.includes('"witness.'));
const all = (): string[] => partsOf().flatMap(linesOf);
const without = (...n: number[]): string[] => [1, 2, 3, 4, 5, 6, 7, 8].filter((i) => !n.includes(i)).map(entry);

async function finished(gone: number[], more: string[]): Promise<void> {
  expect(await erase(...gone)).toMatchObject({ code: 0 });
  expect(all().sort()).toEqual([...without(...gone), ...more].sort());
  await run([log]);
  expect(await run(["check", ...partsOf()])).toMatchObject({ code: 12, text: expect.stringContaining(`${gone.length === 1 ? "entry" : "entries"} ${gone.join(", ")}`) });
  expect(readdirSync(dir).filter((f) => f.startsWith("."))).toEqual([".witness"]);
}
const replacing = (file: string) => (what: string, [, to]: unknown[]): boolean => what === "renameSync" && to === file;

it.each([0, 1, 2, 3, 4, 5])("lines that another program adds just before the file is replaced stay, stopped %i writes later or not at all", async (k) => {
  const isIt = replacing(log);
  const late = ['{"late":1}', '{"late":1}', '{"late":2}']; // two that say the same
  let left = Infinity;
  disk.before = (what, args) => {
    if (left-- <= 0) throw new Error("power cut");
    if (isIt(what, args)) appendFileSync(log, late.join("\n") + "\n");
  };
  disk.after = (what, args) => void (isIt(what, args) && (left = k));
  const first = await erase(6);
  if (k < 2) expect(first).toMatchObject({ code: 4, text: expect.stringMatching(/^BEGUN, NOT FINISHED: power cut\. When that is put right, run the same again/) });
  rmSync(join(stateDirFor(log), "lock"), { force: true });
  appendFileSync(log, '{"later":1}\n');
  await finished([6], [...late, '{"later":1}']);
});

it.each([0, 1, 2, 3, 4, 5, 9])("the same lines added before and after the file is replaced are all kept, stopped %i writes later or not at all", async (k) => {
  const isIt = replacing(log);
  let left = Infinity;
  disk.before = (what, args) => {
    if (left-- <= 0) throw new Error("power cut");
    if (isIt(what, args)) appendFileSync(log, "alive\nalive\n");
  };
  disk.after = (what, args) => {
    if (!isIt(what, args)) return;
    appendFileSync(log, "alive\nalive\nalive\n");
    left = k;
  };
  await erase(6);
  rmSync(join(stateDirFor(log), "lock"), { force: true });
  await finished([6], Array<string>(5).fill("alive"));
});

it("so they do when the disk is full in the middle of them", async () => {
  const late = ['{"late":1}', '{"late":2}'];
  disk.before = (what, args) => {
    if (replacing(log)(what, args)) appendFileSync(log, late.join("\n") + "\n");
    if (what === "appendFileSync" && args[0] === log) {
      appendFileSync(log, (args[1] as Buffer).subarray(0, 4));
      throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
    }
  };
  expect(await erase(6)).toMatchObject({ code: 4, text: expect.stringContaining("ENOSPC") });
  await finished([6], late);
});

const rotate = (): string[] => {
  if (existsSync(`${log}.2`)) renameSync(`${log}.2`, `${log}.3`);
  renameSync(`${log}.1`, `${log}.2`);
  renameSync(log, `${log}.1`);
  const fresh = Array.from({ length: 6 }, (_, i) => `{"fresh":${i}}`);
  writeFileSync(log, fresh.join("\n") + "\n");
  return fresh;
};
it.each([
  ["before the older file is read", (what: string, [to]: unknown[]) => what === "writeSync" && typeof to === "number"], // the notice
  ["before the older file is replaced", replacing("a.log.1")],
  ["before the oldest of three files is replaced", replacing("a.log.2")],
  ["before the newest file is read", (what: string, [to]: unknown[]) => what === "renameSync" && basename(String(to)) === ".a.log.1.erasing"],
  ["before the newest file is linked", (what: string) => what === "linkSync"],
  ["after the newest file was replaced", (what: string, [to]: unknown[]) => what === "rmSync" && String(to).endsWith(".erasing-from")],
])("the log is rotated %s: no entry goes to another's place, and the same command finishes it", async (when, at) => {
  let fresh: string[] | null = null;
  let more: string[] = [];
  if (when.includes("three")) {
    renameSync(`${log}.1`, `${log}.2`);
    renameSync(log, `${log}.1`);
    writeFileSync(log, text(9, 9));
    await run([log]);
    more = [entry(9)];
  }
  disk.before = (what, [a, b]) => {
    const args = when.endsWith("replaced") && when.startsWith("before") ? [a, basename(String(b))] : [a, b];
    if (fresh === null && existsSync(join(stateDirFor(log), "erasing.json")) && at(what, args)) fresh = rotate();
  };
  const r = await erase(3, 6);
  expect(fresh, "rotated").not.toBeNull();
  expect(r).toMatchObject({ code: 4, text: expect.stringMatching(/^BEGUN, NOT FINISHED: .*: the log is being rotated\./m) });
  for (const l of [...without(3, 6), ...more, ...fresh!]) expect(all(), l).toContain(l);
  await finished([3, 6], [...more, ...fresh!]);
});

it("a full disk when the lock is taken: says so, and leaves none that looks like another process's", async () => {
  disk.before = (what, [to]) => {
    if (what === "writeFileSync" && typeof to === "number") throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
  };
  expect((await erase(6)).text).toContain("ENOSPC");
  expect(existsSync(join(stateDirFor(log), "lock"))).toBe(false);
  await finished([6], []);
});

it("an older file that is named and found is one file; a second one with the same entries is its own", async () => {
  copyFileSync(`${log}.1`, `${log}.2`);
  writeFileSync(`${log}.3.gz`, gzipSync(readFileSync(`${log}.1`)));
  const { mtimeMs } = statSync(`${log}.1`);
  expect(await run(["erase", log, "3"], { yes: true, rotated: relative(process.cwd(), `${log}.1`) })).toMatchObject({ code: 0 });
  for (const f of [`${log}.1`, `${log}.2`, `${log}.3.gz`]) expect(linesOf(f), f).toEqual([1, 2, 4].map(entry));
  expect(statSync(`${log}.1`).mtimeMs).toBeCloseTo(mtimeMs, 0);
});
