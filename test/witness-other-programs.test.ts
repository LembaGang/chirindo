// The log's own program is at work while a command runs: it is in the middle of a line, or still
// writes to the file that was renamed a moment ago. None of its lines may be cut in two, and what it
// does later may never make an honest log read CHANGED.

import { spawn, type ChildProcess } from "node:child_process";
import { appendFileSync, chmodSync, chownSync, existsSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { runWitnessCli } from "../src/witness-log/command.js";
import { LogWriter, openWitnessedLog } from "../src/witness-log/log.js";
import { EXIT, WitnessLogError, stateDirFor } from "../src/witness-log/state.js";
import { CLI_ENTRY, TSX_LOADER_URL } from "./helpers.js";
import { startFakeWitness, type FakeWitness } from "./witness-fake.js";
import { hurry } from "./witness-rotation-ways.js";

let root: string;
let w: FakeWitness;
const running: ChildProcess[] = [];
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wo-"));
  w = await startFakeWitness();
});
afterEach(() => {
  for (const c of running.splice(0)) c.kill();
});
afterAll(() => {
  w.close();
  rmSync(root, { recursive: true, force: true });
});

const fresh = (): string => join(mkdtempSync(join(root, "t-")), "agent.log");
const rest = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));
const linesOf = (f: string): string[] => readFileSync(f, "utf8").split("\n").filter((l) => l !== "");
async function run(positional: string[], { also, ...flags }: Record<string, string | true> = {}): Promise<{ code: number; text: string }> {
  let text = "";
  const rotated = [flags["rotated"], also].filter((f) => typeof f === "string");
  const say = (t: string): void => void (text += t);
  const code = await runWitnessCli({ positional, flags: new Map<string, string | true>(Object.entries({ witness: w.url, "witness-key": w.opts.key, ...flags })), multi: new Map([["rotated", rotated]]) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, text };
}
// A program that opened the log once, and writes there what it is told, wherever the file is by now.
async function program(log: string): Promise<{ write(t: string): Promise<void>; end(): Promise<void>; pid: number }> {
  const c = spawn("sh", ["-c", 'exec 3>>"$0"; while IFS= read -r l; do printf "%b" "$l" >&3; echo ok; done', log], { stdio: ["pipe", "pipe", "inherit"] });
  running.push(c);
  const told = (): Promise<void> => new Promise((r) => c.stdout.once("data", () => r()));
  const write = async (t: string): Promise<void> => {
    const done = told();
    c.stdin.write(`${t.replaceAll("\n", "\\n")}\n`);
    await done;
  };
  await write(""); // it has opened the log now
  return { write, pid: c.pid!, end: () => new Promise((r) => (c.once("exit", () => r()), c.stdin.end())) };
}
// The waits of some seconds pass at once.
const quickly = async <T>(f: () => Promise<T>): Promise<T> => {
  const calm = hurry();
  return f().finally(calm);
};

describe("another program is in the middle of a line", () => {
  it("record waits for the end of it", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    const p = await program(log);
    await p.write("half of");
    setTimeout(() => void p.write(" a line\n"), 400);
    expect(await run(["record", log, "mine"])).toMatchObject({ code: 0, text: expect.stringContaining('"entry":3') });
    expect(linesOf(log).slice(0, 2)).toEqual(["one", "half of a line"]);
  }, 15_000);

  it("when it doesn't come, nothing is written, and what is said puts it right", async () => {
    const log = fresh();
    writeFileSync(log, "one\nhalf");
    await run([log]);
    for (const l of [null, await openWitnessedLog(log, { witness: w.opts, onNotice: () => {} })]) {
      const got = await quickly(() => (l === null ? run(["record", log, "mine"]) : l.record("mine").then(() => "written", (e: Error) => ({ code: 2, text: e.message }))));
      expect(got).toMatchObject({ code: 2, text: expect.stringMatching(/^NOT RECORDED: another program is in the middle of a line at the end of /) });
      expect((got as { text: string }).text).toContain(`end it: echo >> ${log}`);
      expect((got as { text: string }).text).not.toContain("The entry is in the log");
      expect(readFileSync(log, "utf8")).toBe("one\nhalf");
      await l?.close();
    }
    appendFileSync(log, "\n");
    expect(await run(["record", log, "mine"])).toMatchObject({ code: 0, text: expect.stringContaining('"entry":3') });
  }, 15_000);

  it("a part of a line that this package had to leave, on a full disk, is an entry of its own", async () => {
    const log = fresh();
    writeFileSync(log, 'one\n{"time":"2026-12-25T03:00:17.810Z","action":{"refund":"R-10');
    await quickly(async () => {
      expect(await run(["record", log, "mine"])).toMatchObject({ code: 0, text: expect.stringContaining('"entry":3') });
    });
  });

  it("successor refuses, and the log goes on", async () => {
    const log = fresh();
    writeFileSync(log, "one\nhalf");
    await run([log]);
    expect(await quickly(() => run(["successor", log, `${log}-b`]))).toMatchObject({ code: 2, text: expect.stringContaining(`end it and run this again: echo >> ${log}`) });
    expect(readFileSync(log, "utf8")).toBe("one\nhalf");
    appendFileSync(log, " a line\n");
    expect((await run(["record", log, "mine"])).code).toBe(0);
  }, 15_000);
});

describe.skipIf(process.platform !== "linux")("the log was renamed, and its program hasn't opened the new file yet", () => {
  const rotated = async (): Promise<{ log: string; id: string; p: Awaited<ReturnType<typeof program>> }> => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    const id = (await run(["id", log])).text.trim();
    const p = await program(log);
    renameSync(log, `${log}.1`);
    writeFileSync(log, "");
    return { log, id, p };
  };

  it("record waits for it", async () => {
    const { log, id, p } = await rotated();
    const got = run(["record", log, "mine"]);
    await rest(700);
    expect(statSync(log).size).toBe(0);
    await p.write("two\n");
    await p.end();
    expect(await got).toMatchObject({ code: 0, text: expect.stringContaining('"entry":3') });
    expect(await run(["check", `${log}.1`, log], { id })).toMatchObject({ code: 0, text: expect.stringContaining("entries 1 to 3") });
  }, 20_000);

  it("while it doesn't, each command says which process it is, and the log never reads CHANGED", async () => {
    const { log, id, p } = await rotated();
    const check = (): Promise<{ code: number; text: string }> => run(["check", `${log}.1`, log], { id });
    await quickly(async () => {
      expect(await run(["record", log, "mine"])).toMatchObject({ code: 5, text: expect.stringMatching(new RegExp(`is in the log and has no receipt yet: .*process ${p.pid} \\("sh"\\) still has the older file open for writing`)) });
      await p.write("two\n");
      expect(await run([log])).toMatchObject({ code: 5, text: expect.stringMatching(/WITNESSED: 2 entries[^]*NOT ALL: the entries in "agent\.log" aren't on record yet: the log was rotated, and process \d+/) });
      expect((await check()).code).toBe(5);
      await p.write("three\n");
      expect(await run(["successor", log, `${log}-b`])).toMatchObject({ code: 2, text: expect.stringMatching(/^NOT DONE: process \d+ \("sh"\) has "[^"]*agent\.log\.1" open for writing\. Stop it first/) });
      await p.end();
      expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 4 entries") });
      expect(await check()).toMatchObject({ code: 0, text: expect.stringContaining("entries 1 to 4") });
    });
    expect(linesOf(`${log}.1`)).toEqual(["one", "two", "three"]);
  }, 30_000);

  it("one that watches goes on in the new file when it has let go of the old one, and says once what it waits for", async () => {
    const { log, p } = await rotated();
    const said: string[] = [];
    const l = await LogWriter.open({ path: log, witness: w.opts, onNotice: (t) => void said.push(t) });
    try {
      await quickly(async () => {
        writeFileSync(log, "new\n");
        for (let i = 0; i < 400; i++) l.readNew(), await rest(25);
        expect(l.tree.size).toBe(1);
        expect(said.filter((t) => t.includes("still has the older file open"))).toHaveLength(1);
        await p.write("two\n");
        await p.end();
        for (let i = 0; i < 300; i++) l.readNew(), await rest(25);
        expect(l.tree.size).toBe(3);
        await l.cover();
      });
    } finally {
      l.close();
    }
    expect(await run(["check", `${log}.1`, log], { id: l.logId })).toMatchObject({ code: 0 });
  }, 30_000);

  it("nothing is on record yet, since the log was empty when it was last seen: that is said, and no error", async () => {
    const log = fresh();
    writeFileSync(log, "");
    await run([log]);
    const p = await program(log);
    renameSync(log, `${log}.1`);
    writeFileSync(log, "one\n");
    await quickly(async () => {
      expect(await run([log])).toMatchObject({ code: 5, text: expect.stringMatching(/^NOTHING WITNESSED YET\.\n[^]*NOT ALL: the entries in "agent\.log" aren't on record yet: the log was rotated, and process \d+/) });
      await p.end();
      expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 1 entry") });
    });
  }, 30_000);

  it("so it is at the first run, and when what was on record of the files is lost: the older file's last lines come first", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    const p = await program(log);
    renameSync(log, `${log}.1`);
    writeFileSync(log, "new\n");
    await quickly(async () => {
      const asks = async (): Promise<void> => {
        expect(await run([log], { rotated: `${log}.1` })).toMatchObject({ code: 2, text: expect.stringMatching(/^NOT DONE: .*a program may still write to "[^"]*agent\.log\.1"\. Nothing was sent\./) });
        await p.write("late\n");
      };
      await asks();
      await p.end();
      expect(await run([log], { rotated: `${log}.1` })).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 3 entries") });
    });
    expect((await run(["check", `${log}.1`, log])).code).toBe(0);
    rmSync(join(stateDirFor(log), "state.json"));
    const q = await program(`${log}.1`);
    await quickly(async () => {
      expect(await run([log], { rotated: `${log}.1` })).toMatchObject({ code: 2, text: expect.stringContaining("a program may still write to") });
      await q.end();
      expect((await run([log], { rotated: `${log}.1` })).code).toBe(0);
    });
    expect((await run(["check", `${log}.1`, log])).code).toBe(0);
  }, 30_000);

  it("--follow doesn't forget the files that were named while it waits for that", async () => {
    const log = fresh();
    writeFileSync(log, "start\n");
    await run([log]);
    const id = (await run(["id", log])).text.trim();
    // Twice while nothing watched, and both older files begin alike: somebody has to say which.
    renameSync(log, `${log}.2`);
    writeFileSync(log, "start\n");
    const p = await program(log);
    renameSync(log, `${log}.1`);
    writeFileSync(log, "start\nthree\n");
    let text = "";
    let stop = (): void => {};
    const stopped = new Promise<void>((r) => (stop = r));
    const say = (t: string): void => void (text += t);
    const calm = hurry();
    const done = runWitnessCli({ positional: [log], flags: new Map<string, string | true>([["witness", w.url], ["witness-key", w.opts.key], ["follow", true], ["rotated", `${log}.1`]]), multi: new Map([["rotated", [`${log}.2`, `${log}.1`]]]) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => stopped });
    try {
      await expect.poll(() => text, { timeout: 15_000 }).toContain("Watching");
      // That of the older file, and none of the newest.
      await expect.poll(() => text, { timeout: 15_000 }).toContain("entry 2: receipt signed");
      await p.write("late\n");
      await p.end();
      await expect.poll(() => text, { timeout: 15_000 }).toMatch(/entries \d to 5: receipt signed|entry 5: receipt signed/);
    } finally {
      stop();
      await done.finally(calm);
    }
    expect(await run(["check", `${log}.2`, `${log}.1`, log], { id })).toMatchObject({ code: 0, text: expect.stringContaining("entries 1 to 5") });
  }, 60_000);

  it("one that reopened the log at the first rotation and not at the second: record goes on, and what it writes late comes in its place", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    const id = (await run(["id", log])).text.trim();
    appendFileSync(log, "two\n");
    renameSync(log, `${log}.2`);
    writeFileSync(log, "three\n");
    const p = await program(log);
    renameSync(log, `${log}.1`);
    writeFileSync(log, "five\n");
    await quickly(async () => {
      // Nothing saw the file in between, so that has to be said once.
      expect(await run([log])).toMatchObject({ code: 2, text: expect.stringContaining(`--rotated ${log}.2 --rotated ${log}.1`) });
      expect(await run([log], { rotated: `${log}.2`, also: `${log}.1` })).toMatchObject({ code: 5, text: expect.stringMatching(/WITNESSED: 3 entries[^]*NOT ALL: /) });
      await p.write("four\n");
      expect(await run(["record", log, "mine"])).toMatchObject({ code: 5, text: expect.stringContaining("is in the log and has no receipt yet") });
      await p.end();
      expect(await run(["record", log, "again"])).toMatchObject({ code: 0, text: expect.stringContaining('"entry":7') });
    });
    expect(await run(["check", `${log}.2`, `${log}.1`, log], { id })).toMatchObject({ code: 0, text: expect.stringContaining("entries 1 to 7") });
  }, 60_000);

  it("files named with --rotated wait for it too", async () => {
    const { log, p } = await rotated();
    writeFileSync(log, "new\n");
    await quickly(async () => {
      expect(await run([log], { rotated: `${log}.1` })).toMatchObject({ code: 5, text: expect.stringMatching(/ALREADY WITNESSED: the only entry[^]*NOT ALL: /) });
      await p.end();
      expect((await run([log], { rotated: `${log}.1` })).code).toBe(0);
    });
  }, 30_000);
});

it("a program that has the log open makes the next file like the last, for its user and with its mode", async () => {
  const log = fresh();
  const l = await openWitnessedLog(log, { witness: w.opts, onNotice: () => {} });
  try {
    await l.record("one");
    chmodSync(log, 0o640);
    if (process.getuid?.() === 0) chownSync(log, 0, 12);
    const was = statSync(log);
    renameSync(log, `${log}.1`);
    await quickly(async () => expect((await l.record("two")).entry).toBe(2));
    expect(statSync(log)).toMatchObject({ mode: was.mode, uid: was.uid, gid: was.gid });
  } finally {
    await l.close();
  }
});

it.each([["agent.log", "to a file of the same name in another folder"], ["current.log", "to one of another name beside it"], ["current.log", "to one of another name beside it, in a folder that is reached by a link"]])("a log that is a link, %s, %s: the older file is found where rotation puts it", async (name, where) => {
  let real = fresh();
  if (where.includes("reached")) {
    const by = join(fresh(), "..", "link"); // as /var is on a Mac
    symlinkSync(join(real, ".."), by);
    real = join(by, "agent.log");
  }
  const log = where.includes("another folder") ? fresh() : join(real, "..", name);
  writeFileSync(real, "one\n");
  symlinkSync(real, log);
  await run([log]);
  const id = (await run(["id", log])).text.trim();
  appendFileSync(real, "two\n");
  renameSync(real, `${real}.1`);
  // No new file yet: it is made in the place that the link leads to.
  await quickly(async () => expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 2 entries") }));
  writeFileSync(real, "three\n");
  expect((await run([log])).code).toBe(0);
  const l = await LogWriter.open({ path: log, witness: w.opts, onNotice: () => {} });
  renameSync(`${real}.1`, `${real}.2`);
  renameSync(real, `${real}.1`);
  writeFileSync(real, "four\n");
  l.readNew(0);
  await l.cover();
  l.close();
  expect(l.tree.size).toBe(4);
  expect(await run(["check", `${real}.2`, `${real}.1`, log], { id })).toMatchObject({ code: 0, text: expect.stringContaining("entries 1 to 4") });
});

it("an entry with a carriage return in it: the receipt goes without its text, and verify takes the log", async () => {
  const log = fresh();
  writeFileSync(log, "10%\r50%\r100%\nplain\n");
  await run([log]);
  const out = `${log}.r1.json`;
  expect(await run(["receipt", log, "1"], { out })).toMatchObject({ code: 0, text: expect.stringContaining("The entry itself isn't in it: none of the log's files here has it as one line of text. Hand over its line too: verify takes it with --entry.") });
  expect(await run(["verify", out], { entry: log })).toMatchObject({ code: 0, text: expect.stringMatching(/^VALID: this entry was number 1/) });
});

it("an empty entry isn't recorded", async () => {
  const log = fresh();
  writeFileSync(log, "one\n");
  for (const e of ["", " \n", "-"]) expect(await run(["record", log, e])).toMatchObject({ code: 2, text: expect.stringMatching(/^NOT RECORDED: the entry is empty\./) });
  expect(readFileSync(log, "utf8")).toBe("one\n");
});

it("what is printed for a name that no command can hold says what to put there, and that works", async () => {
  // A short path: only the first 80 characters of a name are shown, and a Mac's own folder for such files takes most of them.
  const dir = mkdtempSync(process.platform === "darwin" ? "/tmp/wo-" : join(fresh(), "..", "d-"));
  const log = join(dir, "agent;1.log");
  writeFileSync(log, "line 1\n");
  await run([log]);
  for (const [n, t] of [["2", "line 2\n"], ["1", "line 3\n"]] as const) writeFileSync(`${log}.${n}`, n === "2" ? `line 1\n${t}` : t);
  writeFileSync(log, "line 4\n");
  const said = /NAME-OF_\.\.\. in a command stands for a file whose own name holds characters that a shell can take for more than text\. Type that name in its place, quoted as your shell needs it\.\n$/;
  const r = await quickly(() => run([log]));
  expect(r).toMatchObject({ code: 2, text: expect.stringMatching(said) });
  expect(r.text).toMatch(/chirindo witness NAME-OF_\S*agent_1\.log --rotated NAME-OF_\S*agent_1\.log\.2/);
  expect((await run(["id", log])).text).not.toMatch(said);
  rmSync(dir, { recursive: true });
});

describe.skipIf(!existsSync("/dev/full"))("an answer that can't be written", () => {
  const full = (args: string[]): ChildProcess => {
    const c = spawn("sh", ["-c", 'exec "$@" >/dev/full', "sh", process.execPath, "--import", TSX_LOADER_URL, CLI_ENTRY, "witness", ...args, "--witness", w.url, "--witness-key", w.opts.key], { stdio: ["ignore", "ignore", "pipe"] });
    running.push(c);
    return c;
  };
  const LOST = /The output can't be written to where it should go \(ENOSPC\), and is lost\. What was done counts all the same: an entry that was recorded is in the log, so don't record it again\./g;
  it("record says that the entry is in the log all the same", async () => {
    const log = fresh();
    const c = full(["record", log, "one"]);
    let err = "";
    c.stderr!.on("data", (d) => (err += d));
    expect(await new Promise((r) => c.once("close", r))).toBe(4);
    expect(err.match(LOST)).toHaveLength(1);
    expect(linesOf(log)).toHaveLength(1);
  }, 30_000);
  it("--follow says so once and goes on", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    const c = full([log, "--follow"]);
    let err = "";
    c.stderr!.on("data", (d) => (err += d));
    await expect.poll(() => err, { timeout: 15_000 }).toMatch(LOST);
    appendFileSync(log, "two\n");
    await expect.poll(async () => (await run(["check", log])).code, { timeout: 15_000 }).toBe(0);
    c.kill("SIGTERM");
    expect(await new Promise((r) => c.once("close", r))).toBe(4);
    expect(err.match(LOST)).toHaveLength(1);
  }, 45_000);
});

it("a clock that is set back holds nothing up", async () => {
  const log = fresh();
  const down = { witness: { ...w.opts, url: "http://127.0.0.1:9" }, onNotice: () => {} };
  const asks = await openWitnessedLog(log, down);
  const l = await openWitnessedLog(log, down); // waits for the receipt that the other one gets
  const real = Date.now;
  try {
    const got = l.record("one", { timeoutMs: 700 });
    vi.spyOn(Date, "now").mockImplementation(() => real() - 3_600_000);
    expect(await Promise.race([got, rest(4_000).then(() => "still waiting")])).toMatchObject({ entry: 1, receipt: null });
    expect(existsSync(log)).toBe(true);
  } finally {
    vi.restoreAllMocks();
    await l.close();
    await asks.close();
  }
}, 15_000);

describe("lines that came to an older file when the log had moved on", () => {
  const late = async (): Promise<{ log: string; id: string }> => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    const id = (await run(["id", log])).text.trim();
    renameSync(log, `${log}.1`);
    writeFileSync(log, "two\n");
    await quickly(() => run([log]));
    await rest(20);
    appendFileSync(`${log}.1`, "late\n");
    return { log, id };
  };
  const SAYS = /Lines were still written to "[^"]*agent\.log\.1" after the log had moved on\. .* Move them(?:, all but the first [^,]*,)? from there to the end of "agent\.log": then they get theirs\./;

  it("are told by the next run and by evidence, which still names the file, and by successor before it ends the log", async () => {
    const { log } = await late();
    // Now and at every later run, until they are moved: 0 says that all is on record.
    for (let i = 0; i < 2; i++) expect(await run([log])).toMatchObject({ code: 5, text: expect.stringMatching(SAYS) });
    const e = await run(["evidence", log]);
    expect(e).toMatchObject({ code: 0, text: expect.stringMatching(SAYS) });
    expect(e.text).toMatch(/Hand over together: \S*agent\.log\.1, \S*agent\.log, /);
    expect(e.text).not.toContain("weren't found here");
    expect(await quickly(() => run(["successor", log, `${log}-b`]))).toMatchObject({ code: 2, text: expect.stringMatching(/^NOT DONE: Lines were still written/) });
    expect((await run(["record", log, "more"])).code).toBe(5);
  });

  it("get their receipt when they are moved as it says, and the log checks", async () => {
    const { log, id } = await late();
    writeFileSync(`${log}.1`, "one\n");
    appendFileSync(log, "late\n");
    expect(await run([log])).toMatchObject({ code: 0, text: expect.not.stringMatching(SAYS) });
    expect(await run(["check", `${log}.1`, log], { id })).toMatchObject({ code: 0, text: expect.stringContaining("entries 1 to 3") });
  });
});

describe.skipIf(process.platform === "win32")("successor is stopped before it has written anything", () => {
  for (const signal of ["SIGINT", "SIGKILL"] as const) {
    it(`${signal}: the log goes on as if nothing had been`, async () => {
      const log = fresh();
      writeFileSync(log, "one\n");
      await run([log]);
      const c = spawn(process.execPath, ["--import", TSX_LOADER_URL, CLI_ENTRY, "witness", "successor", log, `${log}-b`, "--witness", w.url, "--witness-key", w.opts.key], { stdio: "ignore" });
      running.push(c);
      const note = join(stateDirFor(log), "closed.json");
      while (!existsSync(note)) await rest(20);
      // While it looks, nobody else writes to the log.
      expect(await run(["record", log, "two"])).toMatchObject({ code: 2, text: expect.stringMatching(/^CLOSED: /) });
      c.kill(signal);
      await new Promise((r) => c.once("exit", r));
      expect(await run(["record", log, "two"])).toMatchObject({ code: 0, text: expect.stringContaining('"entry":2') });
      expect(readFileSync(log, "utf8")).not.toContain("witness.successor");
      expect((await quickly(() => run(["successor", log, `${log}-b`]))).code).toBe(0);
    }, 30_000);
  }
});

describe("the log is rotated just before the package writes its own line", () => {
  // Right after the look that comes before the line.
  const justThen = (what: () => void): (() => void) => {
    const { enter } = LogWriter.prototype;
    const back = (): void => void (LogWriter.prototype.enter = enter);
    LogWriter.prototype.enter = function (this: LogWriter) {
      enter.call(this);
      back();
      what();
    };
    return back;
  };
  const rotate = (log: string): void => {
    renameSync(log, `${log}.1`);
    writeFileSync(log, "");
  };

  it("record: what the program still writes to the older file goes on record first", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    const p = await program(log);
    const back = justThen(() => {
      rotate(log);
      setTimeout(() => void p.write("late\n").then(() => p.end()), 300);
    });
    const r = await run(["record", log, "mine"]).finally(back);
    expect(r).toMatchObject({ code: 0, text: expect.stringContaining('"entry":3') });
    expect(linesOf(log)).toHaveLength(1);
    expect((await run([log])).code).toBe(0);
    expect((await run(["check", `${log}.1`, log])).code).toBe(0);
  }, 30_000);

  it("successor: the log ends once, with the number that its last line has", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    let looks = 0;
    const { enter } = LogWriter.prototype;
    LogWriter.prototype.enter = function (this: LogWriter) {
      enter.call(this);
      if (this.path === log && ++looks === 2) rotate(log), appendFileSync(`${log}.1`, "late\n"); // the first look is before the line is made
    };
    try {
      expect((await run(["successor", log, `${log}-b`])).code).toBe(0);
    } finally {
      LogWriter.prototype.enter = enter;
    }
    expect(looks).toBeGreaterThan(1);
    expect((await run(["check", `${log}.1`, log])).code).toBe(0);
    expect((await run(["check", `${log}-b`], { before: log })).text).toContain("the old log");
  }, 30_000);
});

describe("logrotate packs the older file at once (compress without delaycompress)", () => {
  const rotateAndPack = (log: string): void => {
    renameSync(log, `${log}.1`);
    writeFileSync(log, "");
    writeFileSync(`${log}.1.gz`, gzipSync(readFileSync(`${log}.1`)));
    rmSync(`${log}.1`);
  };
  it("what a program writes to the file that is gone goes on record nowhere, and that is said", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    const said: string[] = [];
    const l = await openWitnessedLog(log, { witness: w.opts, onNotice: (t) => void said.push(t) });
    const p = await program(log);
    await rest(700);
    await p.write("two\n");
    // Not looked at before it was packed: it is in the packed file.
    rotateAndPack(log);
    await p.write("lost\n");
    await l.record("mine");
    await p.write("lost too\n");
    await rest(1_200);
    await l.close();
    expect(said.join("\n")).toContain("Lines were written to an older file of the log after it was packed or deleted.");
    expect((await run([log])).code).toBe(0);
    expect(await run(["check", `${log}.1.gz`, log])).toMatchObject({ code: 0, text: expect.stringContaining("entries 1 to 3 are what the witness saw") });
  }, 30_000);

  it("while it is being packed nothing more is read from it", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    const l = await LogWriter.open({ path: log, make: true, witness: w.opts, onNotice: () => {} });
    renameSync(log, `${log}.1`);
    writeFileSync(log, "three\n");
    appendFileSync(`${log}.1`, "two\n");
    const packed = gzipSync(readFileSync(`${log}.1`));
    writeFileSync(`${log}.1.gz`, packed.subarray(0, 9));
    appendFileSync(`${log}.1`, "lost\n");
    l.readNew();
    expect(l.tree.size).toBe(1);
    writeFileSync(`${log}.1.gz`, packed);
    rmSync(`${log}.1`);
    l.readNew();
    expect(l.tree.size).toBe(3);
    await l.cover();
    l.close();
    expect((await run(["check", `${log}.1.gz`, log])).code).toBe(0);
  });

  it("packed in a way that isn't read here: nothing is called changed, and the text says what to do", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    const l = await LogWriter.open({ path: log, make: true, witness: w.opts, onNotice: () => {} });
    try {
      writeFileSync(`${log}.1.xz`, "\xfd7zXZ\0", "latin1");
      rmSync(log);
      writeFileSync(log, "two\n");
      expect(() => l.readNew()).toThrow(/^NOT DONE: "agent\.log\.1\.xz" can't be read here.* Unpack it, or pack it with gzip, and run this again\. /);
    } finally {
      l.close();
    }
  });
});

it("what is found while the files are being renamed is looked at again, and only then said", async () => {
  const log = fresh();
  writeFileSync(log, "one\n");
  await run([log]);
  renameSync(log, `${log}.1`);
  writeFileSync(log, "two\n");
  const p = LogWriter.prototype as unknown as { load: (...a: unknown[]) => unknown };
  const { load } = p;
  const wrong = (meanwhile: () => void): void => {
    p.load = () => {
      p.load = load;
      meanwhile();
      throw new WitnessLogError(EXIT.shorter, "SHORTER: said by the test");
    };
  };
  try {
    wrong(() => renameSync(`${log}.1`, `${log}.2`));
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 2 entries") });
    wrong(() => {});
    expect((await run([log])).code).toBe(11);
  } finally {
    p.load = load;
  }
}, 30_000);
