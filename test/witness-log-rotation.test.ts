// Which files belong to a log. While it is watched, only the file that was really renamed
// is read on; after a gap, nothing is guessed. The names are those that logrotate and
// Python's handlers give.

import { appendFileSync, copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { runWitnessCli } from "../src/witness-log/command.js";
import { LogWriter } from "../src/witness-log/log.js";
import { startFakeWitness, type FakeWitness } from "./witness-fake.js";
import { hurry } from "./witness-rotation-ways.js";

let root: string;
let w: FakeWitness;
let dir: string;
let log: string;
let calm: () => void;
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wlr-"));
  w = await startFakeWitness();
  calm = hurry(); // a command waits some seconds for the lines of a program that writes on in a renamed file
});
afterAll(() => {
  calm();
  w.close();
  rmSync(root, { recursive: true, force: true });
});
beforeEach(() => {
  dir = mkdtempSync(join(root, "t-"));
  log = join(dir, "agent.log");
});

async function run(positional: string[], flags: Record<string, string> = {}, rotated: string[] = []) {
  let out = "";
  let err = "";
  const f = new Map(Object.entries({ witness: w.url, "witness-key": w.opts.key, ...flags, ...(rotated.length > 0 ? { rotated: rotated.at(-1)! } : {}) }));
  const code = await runWitnessCli({ positional, flags: f, multi: new Map(rotated.length > 0 ? [["rotated", rotated]] : []) }, { out: (t) => void (out += t), err: (t) => void (err += t), stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, out, err };
}
const open = (notes: string[] = []) => LogWriter.open({ path: log, witness: w.opts, onNotice: (t) => void notes.push(t) });
const { now } = Date; // before hurry() sets it ahead
const later = (path: string, ms = 0) => utimesSync(path, now() / 1000, (now() + ms) / 1000);
const zip = (from: string) => {
  writeFileSync(from + ".gz", gzipSync(readFileSync(from)));
  utimesSync(from + ".gz", new Date(), Number(statSync(from, { bigint: true }).mtimeNs) / 1e9); // as gzip and logrotate do
  rmSync(from);
};
const pause = (ms = 4) => new Promise((r) => setTimeout(r, ms));

// Each makes a rotation and returns the names of all older files, oldest first.
const NUMBERED = (n: number, gz: (i: number) => boolean) => {
  const name = (i: number) => `${log}.${i}${gz(i) ? ".gz" : ""}`;
  for (let i = n; i >= 1; i--) renameSync(name(i), name(i + 1).replace(/\.gz$/, "") + (gz(i) ? ".gz" : ""));
  return { name, all: Array.from({ length: n + 1 }, (_, i) => n + 1 - i) };
};
const DATED = (make: (day: number) => string) => (n: number) => {
  renameSync(log, make(n + 1));
  writeFileSync(log, "");
  return Array.from({ length: n + 1 }, (_, i) => make(i + 1));
};
const STYLES: Record<string, (n: number) => string[]> = {
  "logrotate create, Python RotatingFileHandler": (n) => {
    const { all } = NUMBERED(n, () => false);
    renameSync(log, log + ".1");
    writeFileSync(log, "");
    return all.map((i) => `${log}.${i}`);
  },
  "logrotate nocreate": (n) => {
    const { all } = NUMBERED(n, () => false);
    renameSync(log, log + ".1");
    return all.map((i) => `${log}.${i}`);
  },
  "logrotate compress": (n) => {
    const { all } = NUMBERED(n, () => true);
    renameSync(log, log + ".1");
    writeFileSync(log, "");
    zip(log + ".1");
    return all.map((i) => `${log}.${i}.gz`);
  },
  "logrotate delaycompress": (n) => {
    if (n > 0) zip(log + ".1");
    const { all } = NUMBERED(n, () => true);
    renameSync(log, log + ".1");
    writeFileSync(log, "");
    return all.map((i) => `${log}.${i}${i > 1 ? ".gz" : ""}`);
  },
  "logrotate copytruncate": (n) => {
    const { all } = NUMBERED(n, () => false);
    copyFileSync(log, log + ".1");
    writeFileSync(log, "");
    return all.map((i) => `${log}.${i}`);
  },
  "logrotate copytruncate compress": (n) => {
    const { all } = NUMBERED(n, () => true);
    copyFileSync(log, log + ".1");
    writeFileSync(log, "");
    zip(log + ".1");
    return all.map((i) => `${log}.${i}.gz`);
  },
  "logrotate olddir": (n) => {
    mkdirSync(join(dir, "old"), { recursive: true });
    const at = (i: number) => join(dir, "old", `agent.log.${i}`);
    for (let i = n; i >= 1; i--) renameSync(at(i), at(i + 1));
    renameSync(log, at(1));
    writeFileSync(log, "");
    return Array.from({ length: n + 1 }, (_, i) => at(n + 1 - i));
  },
  "logrotate dateext": DATED((d) => `${log}-2026122${d}`),
  "logrotate dateext, extension .log": DATED((d) => join(dir, `agent-2026122${d}.log`)),
  "Python TimedRotatingFileHandler": DATED((d) => `${log}.2026-12-2${d}_10-00`),
};
// Some lines repeat in every file, and other logs lie beside this one all the time.
const more = (n: number) => appendFileSync(log, `service started\n${[1, 2, 3, 4].map((k) => `{"n":"${n}.${k}"}\nheartbeat ok\n`).join("")}`);
const beside = () => {
  appendFileSync(join(dir, "agent-2.log"), "another agent's line\n");
  writeFileSync(join(dir, "agent-3.log.gz"), gzipSync("a third agent's\n"));
};

describe("rotation", () => {
  for (const [style, rotate] of Object.entries(STYLES)) {
    it(`${style}: goes on while watched`, async () => {
      more(1);
      const l = await open();
      await l.cover();
      let files: string[] = [];
      for (let i = 0; i < 3; i++) {
        appendFileSync(log, `last line of ${i}\n`);
        if (style.includes("copytruncate")) l.readNew(0); // else that line may be lost, as documented
        files = rotate(i);
        beside();
        l.readNew(); // seen, but the old file isn't quiet yet
        more(i + 2);
        l.readNew(0);
        await l.cover();
        await pause();
      }
      const id = l.logId;
      l.close();
      expect(await run(["check", ...files, log], { id })).toMatchObject({ code: 0, out: expect.stringContaining("entries 1 to 39 ") });
    });
    it(`${style}: goes on when each rotation is found afterwards`, async () => {
      more(1);
      expect((await run([log])).code).toBe(0);
      const id = (await run(["id", log])).out.trim();
      let files: string[] = [];
      for (let i = 0; i < 3; i++) {
        appendFileSync(log, `last line of ${i}\n`);
        files = rotate(i);
        beside();
        more(i + 2);
        expect(await run([log])).toMatchObject({ code: 0 });
        await pause();
      }
      expect(await run(["check", ...files, log], { id })).toMatchObject({ code: 0, out: expect.stringContaining("entries 1 to 39 ") });
    });
  }

  it("never takes in another agent's log, or an older file that was compressed late", async () => {
    for (const other of ["agent-2.log", "agent.log.2.gz"]) {
      if (other.endsWith(".gz")) writeFileSync(`${log}.1`, "x\ny\n");
      writeFileSync(log, "a\nb\n");
      const l = await open();
      await l.cover();
      if (other.endsWith(".gz")) renameSync(log + ".1", log + ".2"), zip(log + ".2");
      else writeFileSync(join(dir, other), "x\ny\n");
      renameSync(log, log + ".1");
      await pause();
      writeFileSync(log, "c\n");
      l.readNew(0);
      await l.cover();
      const id = l.logId;
      expect(l.tree.size).toBe(3);
      l.close();
      expect((await run(["check", log + ".1", log], { id })).code).toBe(0);
      dir = mkdtempSync(join(root, "t-"));
      log = join(dir, "agent.log");
    }
  });
  it("into another folder, with lines that repeat, is no change", async () => {
    mkdirSync(join(dir, "far", "old"), { recursive: true });
    writeFileSync(log, "start\nheartbeat ok\nrefund 1\n");
    const l = await open();
    renameSync(log, join(dir, "far", "old", "agent.log.1"));
    writeFileSync(log, "start\nheartbeat ok\nheartbeat ok\n");
    l.readNew(0);
    expect(l.tree.size).toBe(6);
    // Also when the new file begins with all that the old one said.
    renameSync(log, join(dir, "far", "old", "agent.log.2"));
    writeFileSync(log, "start\nheartbeat ok\nheartbeat ok\nmore\n");
    l.readNew(0);
    expect(l.tree.size).toBe(10);
    l.close();
  });
  it("an editor's copy isn't a rotation: the edited log is refused", async () => {
    writeFileSync(log, "one\ntwo\nthree\n");
    for (const backup of ["agent.log.bak", "agent.log~"]) {
      const l = await open(); // sed -i.bak, emacs
      renameSync(log, join(dir, backup));
      writeFileSync(log, "one\nTWO\nthree\nfour\n");
      expect(() => l.readNew(0)).toThrow(/^NOT DONE: the file that was read last is "agent\.log(\.bak|~)" now, and "agent\.log" holds lines of it, too\. .* put that back in the place of "agent\.log", and run this again\./);
      l.close();
      renameSync(join(dir, backup), log);
    }
    const l = await open(); // saved anew with a line more
    writeFileSync(log + "~", "one\ntwo\nthree\nfour\n");
    renameSync(log + "~", log);
    l.readNew(0);
    expect(l.tree.size).toBe(4);
    l.close();
  });
  it("a file rotated twice while the first is still being read isn't lost, also when the process ends in between", async () => {
    for (const ends of [false, true]) {
      writeFileSync(log, "a\n");
      let l = await open();
      await l.cover();
      renameSync(log, log + ".1");
      writeFileSync(log, "b\n");
      l.readNew(); // waits for the older file to be quiet
      expect(l.tree.size).toBe(1);
      if (ends) l.close();
      renameSync(log + ".1", log + ".2");
      await pause();
      renameSync(log, log + ".1");
      await pause();
      writeFileSync(log, "c\n");
      if (ends) l = await open();
      else l.readNew(0);
      expect(l.tree.size).toBe(3);
      await l.cover();
      const id = l.logId;
      l.close();
      expect((await run(["check", log + ".2", log + ".1", log], { id })).code).toBe(0);
      dir = mkdtempSync(join(root, "t-"));
      log = join(dir, "agent.log");
    }
  });
  it("--follow doesn't make the next file itself when it starts between two: it waits for it", async () => {
    writeFileSync(log, "a\n");
    await run([log]);
    renameSync(log, log + ".1");
    let stop = (): void => {};
    let said = "";
    const done = runWitnessCli({ positional: [log], flags: new Map<string, string | true>([["follow", true], ["witness", w.url], ["witness-key", w.opts.key]]) }, { out: (t) => void (said += t), err: (t) => void (said += t), stdin: () => Buffer.alloc(0), stopped: () => new Promise((r) => (stop = r)) });
    await pause(300);
    expect(said).toContain("isn't there at the moment. Waiting for it.");
    expect(existsSync(log)).toBe(false);
    writeFileSync(log, "b\n");
    for (let i = 0; i < 200 && !said.includes("receipt signed"); i++) await pause(20);
    expect(said).toContain("entry 2: receipt signed");
    stop();
    expect(await done).toBe(0);
  }, 15_000);
  it("stops when a rotation went by unseen, and says which files", async () => {
    writeFileSync(log, "a\n");
    const l = await open();
    await l.cover();
    renameSync(log, log + ".2");
    await pause();
    writeFileSync(log + ".1", "b\n");
    writeFileSync(log, "c\n");
    expect(() => l.readNew(0)).toThrow(/rotated more than once between two looks at it, .* it isn't certain which files belong to it: "agent\.log\.2", "agent\.log\.1"\./);
    const id = l.logId;
    l.close();
    expect((await run([log], {}, [log + ".2", log + ".1"])).out).toContain("WITNESSED: 3 entries");
    expect((await run(["check", log + ".2", log + ".1", log], { id })).code).toBe(0);
  });
  it("so it does when the clock was set back in between", async () => {
    writeFileSync(log, "a\n");
    const l = await open();
    await l.cover();
    later(log, 5_000);
    renameSync(log, `${log}.2`);
    writeFileSync(`${log}.1`, "b\n");
    writeFileSync(log, "c\n");
    expect(() => l.readNew(0)).toThrow(/rotated more than once between two looks at it, .*: "agent\.log\.2", "agent\.log\.1"\./);
    l.close();
    expect((await run([log], {}, [`${log}.2`, `${log}.1`])).out).toContain("WITNESSED: 3 entries");
  });
  it("and also when it says what a file did that is gone, if its name has a later date", async () => {
    writeFileSync(log, "ok\n");
    const l = await open();
    renameSync(log, `${log}-20261201`);
    writeFileSync(log, "ok\nok\n");
    l.readNew(0);
    await l.cover();
    rmSync(`${log}-20261201`);
    later(log, 5_000);
    renameSync(log, `${log}-20261202`);
    writeFileSync(`${log}-20261203`, "ok\n");
    writeFileSync(log, "ok\n");
    expect(() => l.readNew(0)).toThrow(/rotated more than once between two looks at it, .*: "agent\.log-20261202", "agent\.log-20261203"\./);
    l.close();
  });
  it("after a gap it asks when a file could belong to the log or not, and takes the answer", async () => {
    const before = w.rows.length;
    writeFileSync(log, "a\nb\n");
    await run([log]);
    const id = (await run(["id", log])).out.trim();
    // Numbered inside the name, so agent.2.log may be another agent's.
    renameSync(log, join(dir, "agent.1.log"));
    writeFileSync(join(dir, "agent.2.log"), "x\n");
    later(join(dir, "agent.2.log"), 50);
    writeFileSync(log, "c\n");
    const r = await run([log]);
    expect(r).toMatchObject({ code: 2, out: "" });
    expect(r.err).toMatch(/^NOT DONE: the log was rotated .* while nothing watched it, and it isn't certain which files belong to it: "agent\.2\.log", "agent\.1\.log"\./);
    expect(r.err).toContain(`--rotated ${join(dir, "agent.1.log")}`);
    expect(w.rows.length).toBe(before + 1);
    // By its ID the first one is the log's, so its rotation would write over another log's agent.2.log.
    expect(r.err).not.toContain("give it its own record");
    expect((await run([log], {}, [join(dir, "agent.1.log")])).err).toMatch(/^NOT DONE: "agent\.2\.log" came in between and wasn't named\..* If it isn't part of the log, move it to another folder first\. Nothing was sent\./);
    renameSync(join(dir, "agent.2.log"), join(mkdtempSync(join(root, "t-")), "agent.2.log"));
    expect((await run([log])).out).toContain("WITNESSED: 3 entries");
    expect((await run(["check", join(dir, "agent.1.log"), log], { id })).code).toBe(0);
  });
  it("after a gap two files that both begin like the log are both named", async () => {
    writeFileSync(log, "service started\n");
    await run([log]);
    rmSync(log);
    writeFileSync(log + ".1.gz", gzipSync("service started\nmonday\n"));
    writeFileSync(log + ".2.gz", gzipSync("service started\nsunday\n"));
    writeFileSync(log, "service started\ntuesday\n");
    expect((await run([log])).err).toContain('"agent.log.2.gz", "agent.log.1.gz"');
    expect(w.rows.at(-1)!["count"]).toBe("1");
    // One alone can be the one that was read last, or came after it and begins the same: no answer is taken either.
    rmSync(log + ".2.gz");
    for (const rotated of [[], [log + ".1.gz"]]) expect(await run([log], {}, rotated)).toMatchObject({ code: 2, err: expect.stringMatching(/begins with the same line, and so can a newer file\..* no answer is asked for/) });
    expect(w.rows.at(-1)!["count"]).toBe("1");
  });
  it("a log that was empty when it was last seen asks about a file that was written and rotated since", async () => {
    writeFileSync(log, "");
    await run([log]);
    await new Promise((r) => setTimeout(r, 20));
    writeFileSync(`${log}.new`, "a\n");
    renameSync(`${log}.new`, `${log}.1`);
    writeFileSync(`${log}.new`, "b\n");
    renameSync(`${log}.new`, log);
    expect(await run([log])).toMatchObject({ code: 2, err: expect.stringContaining('which files belong to it: "agent.log.1".') });
  });
  it("emptied in place beside two copies that begin like it: no answer is asked for that could be the wrong one", async () => {
    writeFileSync(log, "a\nb\n");
    const l = await LogWriter.open({ path: log, witness: w.opts });
    try {
      writeFileSync(`${log}.1`, "a\nb\nc\n");
      writeFileSync(`${log}.2`, "a\nb\nd\n");
      writeFileSync(log, "");
      expect(() => l.readNew(0)).toThrow(/^NOT DONE: the log's file was emptied or cut, and nothing shows for certain which file holds what it said\. .*"agent\.log\.\d", "agent\.log\.\d".* no answer is asked for/);
      expect(l.tree.size).toBe(2);
    } finally {
      l.close();
    }
  });
  it("older files that are on record already, all of them made again: no answer is asked for that could be wrong", async () => {
    writeFileSync(log, "service started\n");
    const l = await open();
    for (let i = 0; i < 3; i++) {
      for (let k = i; k >= 1; k--) renameSync(`${log}.${k}`, `${log}.${k + 1}`);
      renameSync(log, log + ".1");
      await pause();
      writeFileSync(log, "service started\n");
      l.readNew(0);
    }
    await l.cover();
    l.close();
    for (let k = 1; k <= 3; k++) {
      zip(`${log}.${k}`);
      later(`${log}.${k}.gz`, -k * 1_000);
    }
    copyFileSync(log, log + ".new"); // a new inode, and four files that begin the same
    renameSync(log + ".new", log);
    appendFileSync(log, "more\n");
    // By times after the record the newest could be the file read last, with the oldest one deleted.
    for (let k = 1; k <= 3; k++) later(`${log}.${k}.gz`, k * 10);
    const stop = { code: 2, err: expect.stringMatching(/^NOT DONE: .*(no answer is asked for|nothing but what is on record already)/) };
    expect(await run([log])).toMatchObject(stop);
    for (let k = 1; k <= 3; k++) later(`${log}.${k}.gz`, -k * 1_000);
    // Every file has another ID and another time than before, and says the same.
    expect(await run([log])).toMatchObject(stop);
  });
  it("an entry changed in a file after it was rotated, before its receipt, is refused", async () => {
    writeFileSync(log, "one\ntwo\n");
    const l = await open();
    await l.cover();
    appendFileSync(log, "three\n");
    renameSync(log, log + ".1");
    writeFileSync(log, "four\n");
    l.readNew(0);
    writeFileSync(log + ".1", "one\nTWO\nthree\n");
    const before = w.rows.length;
    await expect(l.cover()).rejects.toThrow(/CHANGED: entry 2, in the file before the current one/);
    expect(w.rows.length).toBe(before);
    l.close();
  });
  it("--rotated on the first run puts the older files first", async () => {
    writeFileSync(log + ".1", "a\nb\n");
    writeFileSync(log, "c\n");
    expect((await run([log], {}, [log + ".1"])).out).toContain("WITNESSED: 3 entries");
    const id = (await run(["id", log])).out.trim();
    expect((await run(["check", log + ".1", log], { id })).code).toBe(0);
    expect(existsSync(log + ".1")).toBe(true);
  });
});

// A file is taken in, or left out as on record, only when that is certain. What the command
// prints then can be run as it stands.
describe("which files belong to a log, after a gap", () => {
  const said = (text: string) => [...text.matchAll(/chirindo witness (\S+)((?: --rotated \S+)+)/g)].map((m) => m[2]!.split(" --rotated ").slice(1));
  const shift = () => {
    for (let i = 6; i > 0; i--) for (const z of ["", ".gz"]) if (existsSync(`${log}.${i}${z}`)) renameSync(`${log}.${i}${z}`, `${log}.${i + 1}${z}`);
    renameSync(log, `${log}.1`);
  };
  // To another folder, with new file times and inodes, the private folder first.
  const moveAll = () => {
    const to = mkdtempSync(join(root, "t-"));
    cpSync(join(dir, ".witness"), join(to, ".witness"), { recursive: true });
    for (const f of readdirSync(dir)) if (f !== ".witness") copyFileSync(join(dir, f), join(to, f));
    dir = to;
    log = join(dir, "agent.log");
  };
  const checks = async (id: string, files: string[]) => (await run(["check", ...files, log], { id })).code;

  it("a missed file that says what an older one says is asked about, not dropped", async () => {
    writeFileSync(log, "beat\nbeat\n");
    await run([log]);
    const id = (await run(["id", log])).out.trim();
    shift();
    await pause();
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    shift();
    writeFileSync(log, "beat\nbeat\n");
    shift();
    await pause();
    writeFileSync(log, "three\n");
    const before = w.rows.length;
    const r = await run([log]);
    expect(r).toMatchObject({ code: 2, out: "" });
    expect(w.rows.length).toBe(before);
    expect(said(r.err)[0]).toEqual([`${log}.2`, `${log}.1`]);
    expect((await run([log], {}, said(r.err)[0])).out).toContain("WITNESSED: 7 entries");
    expect(await checks(id, [3, 2, 1].map((n) => `${log}.${n}`))).toBe(0);
  });
  it("where the highest number is the newest, a file written since is never left out without a word, also when an older one was saved anew", async () => {
    writeFileSync(log, "one\n");
    await run([log]);
    const id = (await run(["id", log])).out.trim();
    renameSync(log, `${log}.1`);
    await pause(20);
    writeFileSync(`${log}.2`, "two\nthree\n");
    await pause(20);
    utimesSync(`${log}.1`, new Date(), new Date());
    writeFileSync(log, "four\n");
    const r = await run([log]);
    expect(r).toMatchObject({ code: 2, out: "" });
    expect(said(r.err)).toContainEqual([`${log}.1`, `${log}.2`]);
    expect((await run([log], {}, [`${log}.1`, `${log}.2`])).out).toContain("WITNESSED: 4 entries");
    expect(await checks(id, [`${log}.1`, `${log}.2`])).toBe(0);
  });
  it("a file from before the record that comes after the newest one by its number is named, and stays out once it is moved away", async () => {
    writeFileSync(log, "one\n");
    await run([log]);
    const id = (await run(["id", log])).out.trim();
    await pause(20);
    writeFileSync(`${log}.1`, "old\n");
    renameSync(log, `${log}.2`);
    writeFileSync(log, "two\n");
    const r = await run([log]);
    expect(r.code).toBe(2);
    expect(said(r.err)).toEqual([[`${log}.2`, `${log}.1`]]);
    expect(r.err).toContain("If one of them isn't part of the log, move it to another folder, with its packed copy if it has one, and run this again.");
    // Without that it is a file that somebody forgot.
    expect(await run([log], {}, [`${log}.2`])).toMatchObject({ code: 2, err: expect.stringContaining('"agent.log.1" came in between') });
    renameSync(`${log}.1`, join(root, "moved-away"));
    expect((await run([log])).out).toContain("WITNESSED: 2 entries");
    expect(await checks(id, [`${log}.2`])).toBe(0);
  });
  it("one that was there at the first run and isn't part of the record is never asked about, and what is written to it later is named", async () => {
    writeFileSync(`${log}.1`, "old\n");
    writeFileSync(log, "one\n");
    expect((await run([log])).err).toContain('"agent.log.1" isn\'t part of this record');
    await pause(20);
    appendFileSync(`${log}.1`, "one\n");
    shift();
    writeFileSync(log, "two\n");
    const r = await run([log]);
    expect(r).toMatchObject({ code: 5, out: expect.stringContaining("WITNESSED: 2 entries"), err: expect.stringContaining('"agent.log.2" holds 1 line that isn\'t on record, behind the first line: that file isn\'t part of the record') });
    expect((await run([log], {}, [`${log}.2`])).err).not.toContain("is on record already");
    writeFileSync(`${log}.2`, "old\n"); // moved to where it belongs
    appendFileSync(log, "one\n");
    expect(await run([log])).toMatchObject({ code: 0, out: expect.stringContaining("WITNESSED: 3 entries") });
  });
  it("where it says to move a file away, it names the packed one beside it too", async () => {
    writeFileSync(log, "one\n");
    await run([log]);
    await pause(20);
    writeFileSync(`${log}.1`, "old\n");
    writeFileSync(`${log}.1.gz`, gzipSync(readFileSync(`${log}.1`)));
    renameSync(log, `${log}.2`);
    writeFileSync(log, "two\n");
    expect((await run([log])).err).toContain("move it to another folder, with its packed copy if it has one, and run this again.");
    for (const n of ["agent.log.1", "agent.log.1.gz"]) renameSync(join(dir, n), join(root, n));
    expect((await run([log])).out).toContain("WITNESSED: 2 entries");
  });
  it("in a log that says the same all the time there is a command for every answer", async () => {
    for (const texts of [["ok\nok\n", "ok\n"], ["ok\nok\n"]]) {
      dir = mkdtempSync(join(root, "t-"));
      log = join(dir, "agent.log");
      for (const t of texts) {
        writeFileSync(log, t);
        await run([log]);
        if (t !== texts.at(-1)) shift();
        await pause();
      }
      const id = (await run(["id", log])).out.trim();
      shift();
      writeFileSync(log, "ok\n");
      shift();
      writeFileSync(log, "ok\n");
      const r = await run([log]);
      expect(r.err).not.toContain("can't be told apart");
      const answer = said(r.err).find((x) => x.slice(-2).join() === `${log}.2,${log}.1`);
      expect(answer, r.err).toBeDefined();
      expect((await run([log], {}, answer)).code).toBe(0);
      expect(await checks(id, [3, 2, 1].map((n) => `${log}.${n}`).filter((f) => existsSync(f)))).toBe(0);
    }
  });
  it("moved while its newest file is empty: the older file is on record, with or without being named", async () => {
    for (const name of [false, true]) {
      writeFileSync(log, "one\ntwo\n");
      await run([log]);
      const id = (await run(["id", log])).out.trim();
      shift();
      writeFileSync(log, "");
      await run([log]);
      await pause(20);
      moveAll();
      const r = await run([log], {}, name ? [`${log}.1`] : []);
      expect(r).toMatchObject({ code: 0, out: expect.stringContaining("ALREADY WITNESSED: all 2 entries") });
      if (name) expect(r.err).toContain('"agent.log.1" is on record already, and nothing was added from it.');
      appendFileSync(log, "three\n");
      expect((await run([log])).out).toContain("WITNESSED: 3 entries");
      expect(await checks(id, [`${log}.1`])).toBe(0);
      dir = mkdtempSync(join(root, "t-"));
      log = join(dir, "agent.log");
    }
  });
  it("rotated and packed at once, a file that says what the one before it says is no change", async () => {
    // A time that isn't just at a millisecond, which would read as one that was cut to it.
    const ok = (): void => (writeFileSync(log, "ok\n"), utimesSync(log, new Date(), (now() + 0.3) / 1000));
    ok();
    await run([log]);
    const id = (await run(["id", log])).out.trim();
    for (let i = 0; i < 2; i++) {
      shift();
      zip(`${log}.1`);
      await pause();
      ok();
      expect((await run([log])).out).toContain(`WITNESSED: ${i + 2} entries`); // known by its time
    }
    shift();
    zip(`${log}.1`);
    writeFileSync(log, "late\n");
    expect((await run([log])).out).toContain("WITNESSED: 4 entries");
    expect(await checks(id, [3, 2, 1].map((n) => `${log}.${n}.gz`))).toBe(0);
  });
  it("refuses what --rotated can't mean", async () => {
    writeFileSync(log, "one\n");
    await run([log]);
    shift();
    await pause();
    writeFileSync(log, "two\n");
    await run([log]);
    const before = w.rows.length;
    for (const [names, why] of [
      [[log], "is the log's current file"],
      [[`${log}.1`, `${log}.1`], "was named twice"],
      [[`${log}.9`], "there is no file"],
      [[join(dir, "agent.log.witness")], "still the one that was read last"],
    ] as const) expect(await run([log], {}, [...names])).toMatchObject({ code: 2, err: expect.stringContaining(why) });
    shift();
    await pause();
    writeFileSync(log, "three\n");
    shift();
    await pause();
    writeFileSync(log, "four\n");
    expect(await run([log], {}, [`${log}.1`, `${log}.2`])).toMatchObject({ code: 2, err: expect.stringContaining("Name the oldest first") });
    expect(await run([log], {}, [`${log}.3`])).toMatchObject({ code: 2, err: expect.stringContaining('"agent.log.2", "agent.log.1" came in between and weren\'t named') });
    writeFileSync(`${log}.2.xz`, "x\n");
    expect(await run([log], {}, [`${log}.2.xz`])).toMatchObject({ code: 2, err: expect.stringContaining("Unpack it first") });
    expect(await run(["check", `${log}.2.xz`, log])).toMatchObject({ code: 2, out: expect.stringContaining("Unpack it first") });
    expect(w.rows.length).toBe(before);
  });
  it("a file packed in a way that isn't read here is asked for, and is no change", async () => {
    writeFileSync(log, "one\n");
    await run([log]);
    rmSync(log);
    writeFileSync(`${log}.1.xz`, "\xfd7zXZ");
    writeFileSync(log, "two\n");
    expect(await run([log])).toMatchObject({ code: 2, err: expect.stringMatching(/^NOT DONE: "agent\.log\.1\.xz" can't be read here, and the log's entries from number 1 on may be in it/) });
  });
  it("older files that nobody named at the first run are named as not part of the record", async () => {
    writeFileSync(log, "one\n");
    shift();
    writeFileSync(log, "two\n");
    expect((await run([log])).err).toContain('"agent.log.1" isn\'t part of this record: it begins with "agent.log".');
  });
  it("lines that came late to an older file don't make it a new one", async () => {
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    shift();
    writeFileSync(log, "");
    await run([log]);
    await pause(20);
    appendFileSync(`${log}.1`, "late\n");
    moveAll();
    // Nothing came after them, so they are next.
    const r = await run([log], {}, [`${log}.1`]);
    expect(r).toMatchObject({ code: 0, out: expect.stringContaining("WITNESSED: 3 entries") });
    expect(r.err).not.toContain("on record already");
  });
  it("while watched, a missed file that says what an older one says is asked about too", async () => {
    writeFileSync(log, "beat\n");
    const l = await open();
    shift();
    writeFileSync(log, "one\n");
    l.readNew(0);
    await l.cover();
    shift();
    await pause();
    writeFileSync(log, "beat\n");
    shift();
    writeFileSync(log, "two\n");
    expect(() => l.readNew(0)).toThrow(/more than once between two looks at it/);
    l.close();
  });
  it("a check of the newest file names all older ones, also when two say the same and the newest was rotated since", async () => {
    for (const lines of ["start\n", "start\nok\n"]) {
      writeFileSync(log, lines);
      await run([log]);
      const id = (await run(["id", log])).out.trim();
      shift();
      writeFileSync(log, lines);
      await run([log]);
      shift();
      writeFileSync(log, "x\n");
      const r = await run(["check", log]);
      expect(/All of it: chirindo witness check (\S+) (\S+) (\S+) /.exec(r.err)?.slice(1).map((f) => f.split("/").pop())).toEqual(["agent.log.2", "agent.log.1", "agent.log"]);
      expect(await checks(id, [`${log}.2`, `${log}.1`])).toBe(5);
      dir = mkdtempSync(join(root, "t-"));
      log = join(dir, "agent.log");
    }
  });
  it("the names that evidence prints are each file once, also when files say the same", async () => {
    writeFileSync(log, "ok\n");
    const l = await open();
    for (let i = 0; i < 2; i++) {
      shift();
      await pause();
      writeFileSync(log, "ok\n");
      l.readNew(0);
    }
    await l.cover();
    l.close();
    expect((await run(["evidence", log])).err).toMatch(/agent\.log\.2, \S*agent\.log\.1, \S*agent\.log, /);
  });

  // Honest logs, with files moved, packed and missed. The first command that is printed is run.
  it("60 random logs: none reads changed or shorter, and none loses an entry", async () => {
    let seed = 7;
    const rnd = (n: number): number => {
      seed = (seed + 0x6d2b79f5) >>> 0;
      let t = Math.imul(seed ^ (seed >>> 15), seed | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return Math.floor((((t ^ (t >>> 14)) >>> 0) / 2 ** 32) * n);
    };
    let asked = 0;
    let ended = 0;
    for (let q = 0; q < 60; q++) {
      dir = mkdtempSync(join(root, "t-"));
      log = join(dir, "agent.log");
      const same = rnd(2) === 1;
      let n = 0;
      const put = (m: number): void => {
        for (let i = 0; i < m; i++) appendFileSync(log, `${same && rnd(5) < 4 ? "ok" : `{"n":${++n}}`}\n`);
      };
      put(1 + rnd(4));
      await run([log]);
      const id = (await run(["id", log])).out.trim();
      const did: string[] = [];
      let turned = false;
      for (let s = 0; s < 8; s++) {
        const op = ["put", "rotate", "rotate, put", "gzip", "move"][rnd(5)]!;
        did.push(op);
        if (op === "gzip") for (let i = 1; i < 9; i++) existsSync(`${log}.${i}`) && rnd(2) === 1 && zip(`${log}.${i}`);
        if (op.startsWith("rotate")) (turned = true), shift(), writeFileSync(log, "");
        if (op === "move") moveAll();
        if (op.endsWith("put")) put(1 + rnd(3));
        await pause(); // longer than the tick within which a time says nothing
        if (rnd(4) === 0) continue;
        let r = await run([log]);
        // Moved, with nothing rotated since the last look: that answer.
        const again = /^NOT DONE: ((?:"[^"]+"(?:, )?)+) says? nothing but what is on record already/m.exec(r.err)?.[1];
        const away = again !== undefined ? [...again.matchAll(/"([^"]+)"/g)].map((m) => m[1]!) : turned ? undefined : /^If nothing was rotated, .*: move (.*) to another folder/m.exec(r.err)?.[1]!.split(", ").map((f) => JSON.parse(f) as string);
        if (r.code === 2) asked++, did.push("asked");
        // Only a new log goes on: the content says the same again and again, and every file has another ID now.
        if (same && /no answer is asked for/.test(r.err) && (did.includes("move") || did.includes("gzip"))) {
          ended++;
          break;
        }
        if (away !== undefined) {
          const to = mkdtempSync(join(root, "away-"));
          for (const f of away) renameSync(join(dir, f), join(to, f));
          r = await run([log]);
          if (again !== undefined && r.code === 2) r = await run([log], {}, said(r.err)[0]);
          for (const f of away) renameSync(join(to, f), join(dir, f));
        } else if (r.code === 2) r = await run([log], {}, said(r.err)[0]);
        turned = false;
        expect(r, did.join("; ")).toMatchObject({ code: 0 });
        const files = readdirSync(dir).filter((f) => /^agent\.log\.\d/.test(f)).sort((a, b) => Number(b.split(".")[2]) - Number(a.split(".")[2])).map((f) => join(dir, f));
        expect(await checks(id, files), did.join("; ")).toBe(0);
      }
    }
    expect(asked).toBeGreaterThan(0);
    expect(ended).toBeLessThan(20);
    console.log(`of 60 logs ${ended} had to go on in a new one`);
  }, 60_000);
});
