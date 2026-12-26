// A disk that is full for a moment, at each place where a log's own process writes: nothing
// half written stays, and it goes on by itself once there is room.

import { appendFileSync, cpSync, existsSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const disk = vi.hoisted(() => ({ full: null as null | ((what: string, args: unknown[]) => boolean) }));
vi.mock("node:fs", async (original) => {
  const fs = { ...(await original<typeof import("node:fs")>()) } as Record<string, any>;
  const real = { appendFileSync: fs["appendFileSync"], writeSync: fs["writeSync"], writeFileSync: fs["writeFileSync"], truncateSync: fs["truncateSync"] };
  const opened = new Map<number, string>();
  const open = fs["openSync"];
  fs["openSync"] = (path: string, ...a: unknown[]) => {
    const fd = open(path, ...a);
    opened.set(fd, path);
    return fd;
  };
  for (const name of ["writeFileSync", "writeSync", "appendFileSync", "truncateSync"] as const) {
    fs[name] = (...a: unknown[]) => {
      // Files beside the log are written through an open one, which is known by its path all the same.
      const at = name === "writeFileSync" && typeof a[0] === "number" ? [opened.get(a[0]), ...a.slice(1)] : a;
      if (disk.full === null || !disk.full(name, at)) return real[name](...a);
      // What still fits is written, as a real disk does it.
      if (name === "appendFileSync") real.appendFileSync(a[0], String(a[1]).slice(0, 700));
      throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
    };
  }
  return fs;
});

const { hurry } = await import("./witness-rotation-ways.js");
const { runWitnessCli } = await import("../src/witness-log/command.js");
const { openWitnessedLog } = await import("../src/witness-log/log.js");
const { proofFileFor, readEvidence } = await import("../src/witness-log/prooffile.js");
const { startReferenceWitness } = await import("../src/reference-witness/node.js");
const { loadIdentity, stateDirFor } = await import("../src/witness-log/state.js");

let dir: string;
let log: string;
let w: { url: string; key: string; name: string };
let close: () => Promise<void>;
beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), "wdf-"));
  log = join(dir, "agent.log");
  const rw = await startReferenceWitness({ name: "witness.test" });
  w = { url: rw.url, key: rw.publicKeyHex, name: "witness.test" };
  close = rw.close;
});
afterEach(async () => {
  disk.full = null;
  await close();
  rmSync(dir, { recursive: true, force: true });
});

async function run(positional: string[], flags: Record<string, string | true> = {}, io: { stopped?: Promise<void>; onText?: (t: string) => void } = {}, rotated: string[] = []) {
  let text = "";
  const add = (t: string): void => {
    text += t;
    io.onText?.(t);
  };
  const code = await runWitnessCli({ positional, flags: new Map<string, string | true>([["witness", w.url], ["witness-key", w.key], ["witness-name", w.name], ...Object.entries(flags)]), multi: new Map(rotated.length > 0 ? [["rotated", rotated]] : []) }, { out: add, err: add, stdin: () => Buffer.alloc(0), stopped: () => io.stopped ?? new Promise(() => {}) });
  return { code, text };
}
const inLog = () => readFileSync(log, "utf8").trim().split("\n").map((l) => (JSON.parse(l) as { action: unknown }).action);

it("half a line in the proof file is cut off, for the owner and for whoever checks", async () => {
  const said: string[] = [];
  const l = await openWitnessedLog(log, { witness: w, onNotice: (t) => void said.push(t) });
  await l.record(1);
  disk.full = (what, [to]) => what === "appendFileSync" && to === proofFileFor(log);
  const two = await l.record(2, { timeoutMs: 600 });
  expect(two).toMatchObject({ entry: 2, receipt: null, why: expect.stringContaining("ENOSPC") });
  expect(readEvidence(proofFileFor(log), true).receipts).toHaveLength(1);
  disk.full = null;
  expect(await l.waitFor(2)).toMatchObject({ entry: 2 });
  expect((await l.record(3)).receipt).not.toBeNull();
  await l.close();
  expect(readEvidence(proofFileFor(log), true).receipts).toHaveLength(3);
  expect((await run(["check", log])).code).toBe(0);
  expect((await run([log])).code).toBe(0);
});

it("the same when it can't even be cut off at that moment: the next write does it first", async () => {
  const l = await openWitnessedLog(log, { witness: w, onNotice: () => {} });
  await l.record(1);
  const file = proofFileFor(log);
  const { length } = readFileSync(file);
  disk.full = (what, [to]) => (what === "appendFileSync" || what === "truncateSync") && to === file;
  await l.record(2, { timeoutMs: 600 });
  expect(readFileSync(file).length).toBeGreaterThan(length);
  disk.full = null;
  expect(await l.waitFor(2)).toMatchObject({ entry: 2 });
  await l.close();
  expect(readEvidence(file, true).receipts).toHaveLength(2);
  // A process that was stopped at that moment leaves half a line. The next one cuts it off.
  appendFileSync(file, '{"type":"witness.checkpoint/1","count":"9');
  expect((await run([log])).code).toBe(0);
  expect((await run(["check", log])).code).toBe(0);
});

for (const [what, full] of [
  ["the hashes beside the log", (name: string, a: unknown[]) => name === "writeSync" && a.length === 5],
  ["everything beside the log", (name: string, a: unknown[]) => (name === "writeSync" && a.length === 5) || (name === "writeFileSync" && String(a[0]).includes(".witness")) || name === "appendFileSync"],
] as const) {
  it(`a program goes on after ${what} couldn't be written, and each entry is in the log once`, async () => {
    const said: string[] = [];
    const l = await openWitnessedLog(log, { witness: w, onNotice: (t) => void said.push(t) });
    try {
      await l.record(1);
      disk.full = full;
      const held = [await l.record(2, { timeoutMs: 500 }), await l.record(3, { timeoutMs: 500 })];
      for (const r of held) expect(r).toMatchObject({ receipt: null, why: expect.stringContaining("ENOSPC") });
      await expect(l.record(4, { require: true, timeoutMs: 500 })).rejects.toThrow(/The entry is in the log.*ENOSPC/);
      await new Promise((r) => setTimeout(r, 2_500)); // and its own looks in between
      disk.full = null;
      const five = await l.record(5, { timeoutMs: 8_000 });
      expect(five).toMatchObject({ entry: 5, receipt: { entry: 5 } });
      for (const n of [2, 3, 4]) expect(l.receipt(n)).toMatchObject({ entry: n });
      expect(said.filter((t) => t.includes("ENOSPC"))).toHaveLength(1);
    } finally {
      await l.close();
    }
    expect(inLog()).toEqual([1, 2, 3, 4, 5]);
    expect((await run(["check", log])).code).toBe(0);
  }, 30_000);
}

it("an entry that didn't get into the log is refused, and the next one goes on", async () => {
  const l = await openWitnessedLog(log, { witness: w, onNotice: () => {} });
  await l.record(1);
  disk.full = (what, a) => what === "writeSync" && a.length === 3;
  await expect(l.record(2)).rejects.toThrow("ENOSPC");
  disk.full = null;
  expect(await l.record(3)).toMatchObject({ entry: 2, receipt: { entry: 2 } });
  await l.close();
  expect(inLog()).toEqual([1, 3]);
});

it("only the note of how far all was compared: the receipt counts at once", async () => {
  const l = await openWitnessedLog(log, { witness: w, onNotice: () => {} });
  disk.full = (what, [to]) => what === "writeFileSync" && String(to).includes("state.json");
  const from = Date.now();
  expect((await l.record(1)).receipt).not.toBeNull();
  expect(Date.now() - from).toBeLessThan(900); // the first retry comes after 1,000
  disk.full = null;
  await l.close();
  expect((await run([log])).code).toBe(0);
});

it("--follow says so once and goes on when there is room; one that never ran ends with the reason", async () => {
  writeFileSync(log, "a\n");
  let stop = (): void => {};
  const stopped = new Promise<void>((r) => (stop = r));
  let text = "";
  const running = run([log], { follow: true }, { stopped, onText: (t) => void (text += t) });
  await expect.poll(() => text, { timeout: 5_000 }).toContain("entry 1: receipt signed");
  disk.full = (name, a) => (name === "writeSync" && a.length === 5) || (name === "writeFileSync" && String(a[0]).includes(".witness"));
  appendFileSync(log, "b\n");
  await new Promise((r) => setTimeout(r, 3_000));
  disk.full = null;
  await expect.poll(() => text, { timeout: 8_000 }).toContain("entry 2: receipt signed");
  stop();
  expect((await running).code).toBe(0);
  expect(text.match(/ENOSPC/g)).toHaveLength(1);

  const other = join(dir, "other.log");
  writeFileSync(other, "a\n");
  disk.full = (name, a) => name === "writeFileSync" && String(a[0]).includes("key.json");
  expect(await run([other], { follow: true })).toMatchObject({ code: 2, text: expect.stringContaining("ENOSPC") });
  expect(existsSync(proofFileFor(other))).toBe(false);
}, 30_000);

it("part of a line left in the log itself stays an entry of its own, and the program says that nothing was recorded", async () => {
  const l = await openWitnessedLog(log, { witness: w, onNotice: () => {} });
  await l.record(1);
  // Half of it is written, then the disk is full.
  let half = false;
  disk.full = (what, a) => {
    if (what !== "writeSync" || a.length !== 3) return false;
    if (!half) writeFileSync(log, readFileSync(log, "utf8") + String(a[1]).slice(0, 20));
    return (half = true);
  };
  await expect(l.record(2)).rejects.toThrow(/^NOT RECORDED: the entry could not be written to ".*agent\.log" \(ENOSPC\)\./);
  disk.full = null;
  const three = await l.record(3);
  expect(three).toMatchObject({ entry: 3 });
  await l.close();
  const [one, part, last, ...more] = readFileSync(log, "utf8").trimEnd().split("\n");
  expect(more).toEqual([]);
  expect(part).toHaveLength(20);
  expect(JSON.parse(one!).action).toBe(1);
  expect(last).toBe(three.line);
  expect((await run(["check", log])).code).toBe(0);
});

it("as the lock is taken: says so, and leaves none that looks like another process's", async () => {
  writeFileSync(log, "one\n");
  expect((await run([log])).code).toBe(0);
  const lock = join(stateDirFor(log), "lock");
  disk.full = (what, [to]) => what === "writeFileSync" && to === lock;
  expect((await run([log])).text).toContain("ENOSPC");
  expect(existsSync(lock)).toBe(false);
  disk.full = null;
  expect((await run([log])).code).toBe(0);
});

it("as the recovery key is written: there is no key of the log yet, and the next run makes both", async () => {
  const at = `${dir}.recovery.json`;
  writeFileSync(log, "one\n");
  // On a Mac the folder for passing files is a link, and the file is opened behind it.
  const real = join(realpathSync(tmpdir()), basename(at));
  disk.full = (what, [to]) => what === "writeFileSync" && (to === at || to === real);
  try {
    expect((await run([log], { "recovery-key": at })).text).toContain("ENOSPC");
    expect(existsSync(join(stateDirFor(log), "key.json"))).toBe(false);
    disk.full = null;
    expect((await run([log], { "recovery-key": at })).code).toBe(0);
    expect(existsSync(at)).toBe(true);
  } finally {
    rmSync(at, { force: true });
  }
});

// As a kill at that write does: what was written before it stands, and nothing after it.
it("a run that is stopped at any write while it takes in several rotated files leaves nothing that reads CHANGED", async () => {
  const calm = hurry();
  try {
    const text = (a: number, b: number): string => Array.from({ length: b - a + 1 }, (_, i) => `{"n":${a + i}}\n`).join("");
    writeFileSync(log, text(1, 3));
    expect((await run([log])).code).toBe(0);
    const { logId } = loadIdentity(stateDirFor(log));
    appendFileSync(log, text(4, 5));
    renameSync(log, `${log}.3`);
    writeFileSync(`${log}.2`, text(6, 9));
    writeFileSync(`${log}.1`, text(10, 11));
    writeFileSync(log, text(12, 13));
    const kept = `${dir}-kept`;
    cpSync(dir, kept, { recursive: true, preserveTimestamps: true });
    const named = { rotated: `${log}.1` };
    const older = [3, 2, 1].map((n) => `${log}.${n}`);
    try {
      let stopped = true;
      for (let n = 1; stopped; n++) {
        // The same files, with their numbers as rotation knows them; the private folder as it was.
        rmSync(join(dir, ".witness"), { recursive: true });
        cpSync(join(kept, ".witness"), join(dir, ".witness"), { recursive: true, preserveTimestamps: true });
        writeFileSync(proofFileFor(log), readFileSync(proofFileFor(join(kept, "agent.log"))));
        let left = n;
        stopped = false;
        disk.full = (what) => what !== "appendFileSync" && --left < 0 && (stopped = true);
        await run([log], named, {}, older);
        disk.full = null;
        const r = await run([log], named, {}, older);
        expect(r, `stopped at write ${n}`).toMatchObject({ code: 0, text: expect.not.stringContaining("CHANGED") });
        expect(await run(["check", ...older, log], { id: logId })).toMatchObject({ code: 0, text: expect.stringContaining("entries 1 to 13 are what the witness saw") });
      }
    } finally {
      rmSync(kept, { recursive: true, force: true });
    }
  } finally {
    calm();
  }
}, 120_000);

it("an entry that is written into a file which was packed and deleted that moment is written again", async () => {
  writeFileSync(log, "one\n");
  expect((await run([log])).code).toBe(0);
  let once = true;
  disk.full = (what, [, bytes]) => {
    if (once && what === "writeSync" && Buffer.isBuffer(bytes) && bytes.includes("mine")) {
      once = false;
      writeFileSync(`${log}.1.gz`, gzipSync(readFileSync(log)));
      rmSync(log);
    }
    return false;
  };
  expect((await run(["record", log, "mine"])).code).toBe(0);
  expect(once).toBe(false);
  expect(readFileSync(log, "utf8")).toContain("mine");
  expect(await run(["check", `${log}.1.gz`, log])).toMatchObject({ code: 0, text: expect.stringContaining("entries 1 to 2 are what the witness saw") });
}, 30_000);
