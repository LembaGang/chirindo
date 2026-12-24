// An erasure while other programs do what they always do: add lines, rotate the log, fill the
// disk. No entry but the chosen ones may go, whatever moment they pick, stopped or not.

import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { appendFileSync, copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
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
  const code = await runWitnessCli({ positional, flags: new Map([...w, ...Object.entries(flags)] as [string, string | true][]) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise((stop) => setTimeout(stop, 500)) });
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
// A file is replaced in two steps: it is moved to a name beside it, and the new one gets its name.
const moving = (file: string) => (what: string, [from, to]: unknown[]): boolean => what === "renameSync" && String(from).endsWith(file) && String(to).endsWith(".erasing-from") && !String(from).endsWith(".erasing-from");
const naming = (file: string) => (what: string, [, to]: unknown[]): boolean => what === "linkSync" && String(to).endsWith(file);
const times = (n: number): number[] => Array.from({ length: n }, (_, i) => i);

it.each([moving, naming].flatMap((at) => times(9).map((k) => [at === moving ? "moved aside" : "given its name", k, at] as const)))("lines that another program adds just before the file is %s stay, stopped %i writes later or not at all", async (_, k, at) => {
  const isIt = at(log);
  const late = ['{"late":1}', '{"late":1}', '{"late":2}']; // two that say the same
  let left = Infinity;
  let once = true;
  disk.before = (what, args) => {
    if (left-- <= 0) throw new Error("power cut");
    if (once && isIt(what, args)) appendFileSync(log, late.join("\n") + "\n"), (once = false);
  };
  disk.after = (what, args) => void (isIt(what, args) && (left = k));
  const first = await erase(6);
  if (k < 3) expect(first).toMatchObject({ code: 4, text: expect.stringMatching(/^BEGUN, NOT FINISHED: power cut\. When that is put right, run the same again/) });
  rmSync(join(stateDirFor(log), "lock"), { force: true });
  appendFileSync(log, '{"later":1}\n');
  await finished([6], [...late, '{"later":1}']);
});

it.each([0, 1, 2, 3, 4, 5, 6, 7, 9])("the same lines added before and after the file is replaced are all kept, stopped %i writes later or not at all", async (k) => {
  const isIt = naming(log);
  let left = Infinity;
  disk.before = (what, args) => {
    if (left-- <= 0) throw new Error("power cut");
    if (moving(log)(what, args)) appendFileSync(log, "alive\nalive\n");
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
    if (moving(log)(what, args)) appendFileSync(log, late.join("\n") + "\n");
    if (what === "appendFileSync" && args[0] === log) {
      appendFileSync(log, (args[1] as Buffer).subarray(0, 4));
      throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
    }
  };
  expect(await erase(6)).toMatchObject({ code: 4, text: expect.stringContaining("ENOSPC") });
  await finished([6], late);
});

// A file that has no name at this moment isn't moved.
const rotate = (): string[] => {
  for (const [a, b] of [[".2", ".3"], [".1", ".2"], ["", ".1"]] as const) if (existsSync(log + a)) renameSync(log + a, log + b);
  const fresh = Array.from({ length: 6 }, (_, i) => `{"fresh":${i}}`);
  writeFileSync(log, fresh.join("\n") + "\n");
  return fresh;
};
it.each([
  ["before the older file is read", (what: string, [to]: unknown[]) => what === "writeSync" && typeof to === "number"], // the notice
  ["before the older file is moved aside", moving("a.log.1")],
  ["while the older file has no name", naming("a.log.1")],
  ["before the oldest of three files is moved aside", moving("a.log.2")],
  ["while the oldest of three files has no name", naming("a.log.2")],
  ["before the newest file is read", (what: string, [to]: unknown[]) => what === "rmSync" && String(to).endsWith(".a.log.1.erasing")],
  ["before the newest file is moved aside", moving("a.log")],
  ["while the newest file has no name", naming("a.log")],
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
  disk.before = (what, args) => {
    if (fresh === null && existsSync(join(stateDirFor(log), "erasing.json")) && at(what, args)) fresh = rotate();
  };
  const r = await erase(3, 6);
  expect(fresh, "rotated").not.toBeNull();
  // While the newest has no name nothing can rotate it: what came then goes behind it.
  if (!when.startsWith("while the newest")) expect(r).toMatchObject({ code: 4, text: expect.stringMatching(/^BEGUN, NOT FINISHED: .*: the log is being rotated\./m) });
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

// Stopped at the one moment at which a file has no name.
const inTheGap = async (file: string, ...gone: number[]): Promise<void> => {
  let dead = false;
  disk.before = (what, args) => {
    dead ||= naming(file)(what, args);
    if (dead) throw new Error("power cut");
  };
  expect((await erase(...gone)).code).toBe(4);
  rmSync(join(stateDirFor(log), "lock"), { force: true });
};

it.each([
  ["witness", () => run([log])],
  ["record", () => run(["record", log, '{"more":1}'])],
  ["--follow", () => run([log], { follow: true })],
  ["the same erasure", () => erase(6)],
])("stopped while the log's file had no name: %s puts it back, and nothing is lost", async (_, next) => {
  await inTheGap("a.log", 6);
  expect(existsSync(log)).toBe(false);
  await next();
  expect(all().filter((l) => !l.includes("more"))).toEqual(expect.arrayContaining(without(6)));
  expect(readdirSync(dir).filter((f) => /erasing/.test(f))).toEqual([]);
  await finished([6], all().filter((l) => l.includes("more")));
});

it("stopped there, and a program has written to a new file since: its lines come after the old ones", async () => {
  await inTheGap("a.log", 6);
  appendFileSync(log, '{"later":1}\n{"later":1}\n');
  await finished([6], ['{"later":1}', '{"later":1}']);
});

it("stopped there, and the log was rotated since: the same command puts the two together", async () => {
  await inTheGap("a.log", 6);
  writeFileSync(log, '{"later":1}\n');
  renameSync(`${log}.1`, `${log}.2`);
  renameSync(log, `${log}.1`);
  writeFileSync(log, '{"later":2}\n');
  await finished([6], ['{"later":1}', '{"later":2}']);
});

it("and when that file was packed, what is printed does", async () => {
  await inTheGap("a.log", 6);
  writeFileSync(log, '{"later":1}\n');
  renameSync(`${log}.1`, `${log}.2`);
  renameSync(log, `${log}.1`);
  execFileSync("gzip", [`${log}.1`]);
  writeFileSync(log, '{"later":2}\n');
  const r = await erase(6);
  expect(r).toMatchObject({ code: 2, text: expect.stringContaining("the log was rotated since") });
  execFileSync("sh", ["-c", /run this again: (.*)$/m.exec(r.text)![1]!]);
  expect(all().sort()).toEqual([...without(), '{"later":1}', '{"later":2}'].sort());
  await finished([6], ['{"later":1}', '{"later":2}']);
});

it.each([[1, "a.log.1"], [6, "a.log"]])("on a disk without second names for a file, entry %i", async (n, file) => {
  const none = (what: string): void => {
    if (what === "linkSync") throw Object.assign(new Error("EPERM: operation not permitted, link"), { code: "EPERM" });
  };
  let once = true;
  disk.before = (what, args) => {
    none(what);
    if (once && moving(file)(what, args) && file === "a.log") (once = false), appendFileSync(log, '{"late":1}\n');
  };
  expect((await erase(n)).code).toBe(0);
  await finished([n], file === "a.log" ? ['{"late":1}'] : []);
});

it("an older file that was written over in place between the look and the write keeps its text", async () => {
  const other = readFileSync(`${log}.1`, "utf8").replace("Jane Doe 3", "John Roe 3");
  let once = true;
  disk.before = (what, [to]) => {
    // The notice is about to be added to the log.
    if (once && what === "writeSync" && typeof to === "number" && existsSync(join(stateDirFor(log), "erasing.json"))) (once = false), writeFileSync(`${log}.1`, other);
  };
  expect(await erase(3)).toMatchObject({ code: 4, text: expect.stringContaining("BEGUN, NOT FINISHED") });
  expect(readFileSync(`${log}.1`, "utf8")).toBe(other);
});

it("stopped as the keys are about to be written: the note that it isn't finished stays, the next run says so, and the same command ends it", async () => {
  disk.before = (what, [, to]) => {
    if (what === "renameSync" && String(to).endsWith("key.json")) throw new Error("power cut");
  };
  expect((await erase(3)).code).toBe(4);
  rmSync(join(stateDirFor(log), "lock"), { force: true });
  const key = (): Record<string, unknown> => JSON.parse(readFileSync(join(stateDirFor(log), "key.json"), "utf8")) as Record<string, unknown>;
  expect(key()["reading_key"]).toBeDefined();
  expect(existsSync(join(stateDirFor(log), "erasing.json"))).toBe(true);
  expect((await run([log])).text).toContain(`An erasure of entry 3 was begun and isn't finished. Finish it with: chirindo witness erase ${log} 3 --yes`);
  await finished([3], []);
  expect(key()["reading_key"]).toBeUndefined();
});

it.skipIf(process.platform !== "linux")("a program that opened the log just before it was replaced, and writes a little later, loses no line", async () => {
  let once = true;
  let child: ChildProcess | undefined;
  disk.before = (what, args) => {
    if (!once || !moving("a.log")(what, args)) return;
    once = false;
    child = spawn("sh", ["-c", `exec 3>>"${log}"; touch "${log}.open"; sleep 0.7; echo late >&3`]);
    while (!existsSync(`${log}.open`)) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
    rmSync(`${log}.open`);
  };
  expect((await erase(6)).code).toBe(0);
  if (child!.exitCode === null) await new Promise((r) => child!.on("exit", r));
  await finished([6], ["late"]);
});

// The file that holds the recovery key can't be written.
it("a full disk as the recovery key is written: there is no key of the log yet, and the next run makes both", async () => {
  const next = join(dir, "b.log");
  const at = `${dir}.recovery.json`;
  writeFileSync(next, "one\n");
  disk.before = (what, [to]) => {
    if (what === "writeFileSync" && to === at) throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
  };
  expect((await run([next], { "recovery-key": at })).text).toContain("ENOSPC");
  expect(existsSync(join(stateDirFor(next), "key.json"))).toBe(false);
  expect((await run([next], { "recovery-key": at })).code).toBe(0);
  expect(existsSync(at)).toBe(true);
  rmSync(at);
});
