// 0 means that every line in every file of the log is on record, once. Each of these said 0, or ended the
// log, over an honest one (review of 24 December, round 8). And what a dishonest owner gets from the way out.

import fs, { appendFileSync, closeSync, cpSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, renameSync, rmSync, statSync, utimesSync, writeFileSync, writeSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startReferenceWitness } from "../src/reference-witness/node.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { hurry, pass } from "./witness-rotation-ways.js";

let root: string;
let w: Awaited<ReturnType<typeof startReferenceWitness>>;
let calm: () => void;
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wo-"));
  w = await startReferenceWitness({ keyId: "w1" });
  calm = hurry();
});
afterAll(async () => {
  calm();
  await w.close();
  rmSync(root, { recursive: true, force: true });
});

const fresh = (): string => join(mkdtempSync(join(root, "t-")), "agent.log");
async function run(positional: string[], rotated: string[] = [], more: Record<string, string | true> = {}): Promise<{ code: number; text: string }> {
  let text = "";
  const say = (t: string): void => void (text += t);
  const flags = new Map<string, string | true>(Object.entries({ witness: w.url, "witness-key": w.publicKeyHex, "witness-name": w.name, ...more, ...(rotated.length > 0 ? { rotated: rotated.at(-1)! } : {}) }));
  pass(6_000);
  const code = await runWitnessCli({ positional, flags, multi: new Map(rotated.length > 0 ? [["rotated", rotated]] : []) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, text };
}
const idOf = async (log: string): Promise<string> => (await run(["id", log])).text.trim();
const pause = (ms = 10): Promise<void> => new Promise((r) => setTimeout(r, ms));
// The older files one number on, and the log as number 1.
const rotate = (log: string, next: string | null = ""): void => {
  for (let i = 8; i > 0; i--) for (const z of ["", ".gz"]) if (existsSync(`${log}.${i}${z}`)) renameSync(`${log}.${i}${z}`, `${log}.${i + 1}${z}`);
  renameSync(log, `${log}.1`);
  if (next !== null) writeFileSync(log, next);
};
const copy = (from: string, to: string): void => (rmSync(to, { recursive: true, force: true }), void execFileSync("cp", ["-a", from, to]));
const priv = (log: string): string => join(log, "..", ".witness");
const all = async (log: string, n: number): Promise<void> => expect(await run([log])).toMatchObject({ code: 0, text: expect.stringMatching(new RegExp(`WITNESSED: (?:all )?${n} entries`)) });
const checks = async (id: string, ...files: string[]): Promise<void> => expect(await run(["check", ...files], [], { id })).toMatchObject({ code: 0 });

describe("nothing is passed over, and nothing is recorded twice", () => {
  it("a file that was empty and unseen between two rotations gets a line later (h1)", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    const id = await idOf(log);
    rotate(log);
    const held = openSync(log, "a");
    rotate(log);
    expect((await run([log])).code).toBe(0);
    writeSync(held, "two\n");
    closeSync(held);
    await all(log, 2);
    appendFileSync(log, "three\n");
    await all(log, 3);
    await checks(id, `${log}.2`, `${log}.1`, log);
  }, 30_000);
  for (const [what, between, now] of [["and nothing was written since", "", ""], ["and the log has a line", "", "four\n"], ["and the file between has one", "three\n", ""]] as const) {
    it(`the file read last was deleted by rotation, ${what}: asked about, and the answer works`, async () => {
      const log = fresh();
      writeFileSync(log, "one\ntwo\n");
      await run([log]);
      const id = await idOf(log);
      rotate(log, between);
      rotate(log, now);
      rmSync(`${log}.2`);
      expect(await run([log])).toMatchObject({ code: 2, text: expect.stringMatching(/^NOT DONE: .*--rotated \S*agent\.log\.1$/m) });
      expect((await run([log], [`${log}.1`])).code).toBe(0);
      const n = 2 + between.length / 6 + (now === "" ? 0 : 1);
      await all(log, n);
      appendFileSync(log, "five\n");
      await all(log, n + 1);
      // The first two are in no file any more, and that is all that is said.
      expect(await run(["check", `${log}.1`, log], [], { id })).toMatchObject({ code: 11, text: expect.stringContaining("Entries 1 to 2 are not in the files you gave.") });
    });
  }
  it("a log that was emptied, with an empty file beside it that rotation didn't make, is still SHORTER", async () => {
    const log = fresh();
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    writeFileSync(log, "");
    writeFileSync(`${log}.1`, "");
    expect(await run([log])).toMatchObject({ code: 11 });
  });
  it("the same line, when the log has gone on by then: it is named at every run, until it is moved", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    const id = await idOf(log);
    rotate(log);
    rotate(log, "three\n");
    expect((await run([log])).code).toBe(0);
    appendFileSync(`${log}.1`, "two\n");
    for (let i = 0; i < 2; i++) expect(await run([log])).toMatchObject({ code: 5, text: expect.stringMatching(/"agent\.log\.1" holds 1 line that isn't on record.* move it from there to the end of "agent\.log"/) });
    expect((await run(["record", log, "four"])).code).toBe(5);
    writeFileSync(`${log}.1`, "");
    appendFileSync(log, "two\n");
    await all(log, 4);
    await checks(id, `${log}.2`, `${log}.1`, log);
  });
  for (const packed of [false, true]) {
    it(`an older file from before the record that ${packed ? "a new packed one replaces" : "the log is copied over"} (h4)`, async () => {
      const log = fresh();
      const older = packed ? `${log}.1.gz` : `${log}.1`;
      const over = (): void => {
        writeFileSync(older, packed ? gzipSync(readFileSync(log)) : readFileSync(log));
        if (packed) rmSync(log);
        writeFileSync(log, "");
      };
      writeFileSync(log, "before the record\n");
      over();
      appendFileSync(log, "line 1\nline 2\n");
      expect((await run([log])).code).toBe(0);
      await pause();
      appendFileSync(log, "line 3\n");
      over();
      appendFileSync(log, "line 4\n");
      await all(log, 4);
      expect((await run(["record", log, "five"])).code).toBe(0);
      await pause();
      over();
      appendFileSync(log, "six\n");
      await all(log, 6);
    });
  }
  for (const how of ["cp", "sed"]) {
    // Not supported: nothing tells such a file from a new one that begins the same. It isn't passed over without a word.
    it(`a rotation that is taken back as another file, with ${how} (h5)`, async () => {
      const log = fresh();
      writeFileSync(log, "one\ntwo\n");
      await run([log]);
      const id = await idOf(log);
      rotate(log);
      await all(log, 2);
      if (how === "cp") execFileSync("sh", ["-c", 'cp -p "$0.1" "$0" && rm "$0.1"', log]);
      else renameSync(`${log}.1`, log), copy(log, `${log}~`), renameSync(`${log}~`, log);
      if (how === "cp") {
        await all(log, 2);
        appendFileSync(log, "three\n");
        await all(log, 3);
        await checks(id, log);
      } else {
        appendFileSync(log, "three\n");
        expect(await run([log])).toMatchObject({ code: 2, text: expect.stringContaining("It can be that file again, or a new one that begins the same") });
      }
    });
  }
  it("a rotation that is taken back with cp, and written to before a run: it says what it does (h5)", async () => {
    const log = fresh();
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    rotate(log);
    await all(log, 2);
    execFileSync("sh", ["-c", 'cp -p "$0.1" "$0" && rm "$0.1"', log]);
    appendFileSync(log, "three\n");
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringContaining("If you put that older file back instead, with a copy, those lines are on record twice now") });
  });
  it("a late line in an older file that is another one by now, beside its packed copy: only that line is named", async () => {
    const log = fresh();
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    rotate(log, "three\n");
    writeFileSync(`${log}.1.gz`, gzipSync("one\ntwo\n"));
    execFileSync("touch", ["-r", `${log}.1`, `${log}.1.gz`]);
    await all(log, 3);
    await pause();
    execFileSync("sh", ["-c", 'cp -p "$0" "$0~" && mv "$0~" "$0"', `${log}.1`]);
    appendFileSync(`${log}.1`, "late\n");
    expect(await run([log])).toMatchObject({ code: 5, text: expect.stringContaining("all but the first 2 lines of that file") });
  });
  // Only Linux shows which program has a file open.
  it.skipIf(process.platform !== "linux")("a file that waits says what a deleted one said, and has its time: it is still new", async () => {
    const log = fresh();
    writeFileSync(log, "ok\n");
    utimesSync(log, 1_790_000_000, 1_790_000_000);
    await run([log]);
    rotate(log, "ok\n");
    await all(log, 2);
    rmSync(`${log}.1`);
    const held = openSync(log, "a");
    rotate(log, "ok\n");
    expect((await run([log])).code).toBe(5);
    rotate(log, "end\n");
    utimesSync(`${log}.1`, 1_790_000_000, 1_790_000_000);
    closeSync(held);
    await all(log, 4);
  });
  it("a late line that a run named is named again after the folder was copied and the log rotated", async () => {
    const log = fresh();
    writeFileSync(log, "ok\nok\n");
    await run([log]);
    rotate(log);
    await all(log, 2);
    rotate(log, "ok\n");
    await all(log, 3);
    appendFileSync(`${log}.1`, "ok\n");
    expect((await run(["record", log, "seen"])).code).toBe(5);
    const to = fresh();
    execFileSync("sh", ["-c", 'cp -a "$0"/. "$1"', join(log, ".."), join(to, "..")]);
    execFileSync("gzip", [`${to}.1`]);
    rotate(to, "ok\n");
    execFileSync("gzip", [`${to}.1`]);
    rotate(to, "ok\n");
    let r = await run([to]);
    if (r.code === 2) r = await run([to], [`${to}.2.gz`, `${to}.1`]);
    expect(r).toMatchObject({ code: 5, text: expect.stringContaining('"agent.log.3.gz" holds 1 line that isn\'t on record') });
    expect((await run([to])).code).toBe(5);
  });
  it("an answer that names a file with nothing in it", async () => {
    const log = fresh();
    writeFileSync(`${log}-20261201`, "ok\n");
    writeFileSync(log, "");
    await run([log], [`${log}-20261201`]);
    renameSync(log, `${log}-20261202`);
    writeFileSync(log, "ok\nok\n");
    await pause();
    writeFileSync(`${log}-20261201.gz`, gzipSync("ok\n"));
    rmSync(`${log}-20261201`);
    await pause();
    execFileSync("sh", ["-c", 'cp -p "$0" "$0~" && mv "$0~" "$0"', `${log}-20261201.gz`]);
    const asked = await run([log]);
    // On a Mac it is as old as its time says, so it can be the one on record or a newer one. Out of the way, as the answer says:
    if (process.platform === "darwin") {
      expect(asked).toMatchObject({ code: 2, text: expect.stringMatching(/"agent\.log-20261201\.gz" says nothing but what is on record already.*Nothing was sent\. If it is an older one, move it to another folder/) });
      mkdirSync(join(log, "..", "moved"));
      renameSync(`${log}-20261201.gz`, join(log, "..", "moved", "1.gz"));
      return expect(await run([log])).toMatchObject({ code: 0, text: expect.stringMatching(/WITNESSED: 3 entries/) });
    }
    expect(asked).toMatchObject({ code: 2, text: expect.stringContaining(`--rotated ${log}-20261202\n`) });
    expect(await run([log], [`${log}-20261202`])).toMatchObject({ code: 0, text: expect.stringMatching(/WITNESSED: 3 entries/) });
  });
  it("an older file that says what is on record, with another time: both ways on are named, and neither says that it isn't on record", async () => {
    const log = fresh();
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    rotate(log, "three\n");
    await all(log, 3);
    await pause();
    writeFileSync(`${log}.1.gz`, gzipSync(readFileSync(`${log}.1`)));
    rmSync(`${log}.1`);
    await pause();
    execFileSync("sh", ["-c", 'cp -p "$0" "$0~" && mv "$0~" "$0"', `${log}.1.gz`]);
    // A Mac's disk gives a file that is made with an earlier time that time as the one it was made at: there it is known.
    if (process.platform === "darwin") return all(log, 3);
    expect(await run([log])).toMatchObject({ code: 5, text: expect.stringContaining('"agent.log.1.gz" says what is on record as entries 1 to 2, of a file that isn\'t there, and has another time. If it is that file, move it to another folder: all of it is on record. If these lines came again, move them from there to the end of "agent.log".') });
    rmSync(`${log}.1.gz`);
    await all(log, 3);
  });
  it.each(["cp -p", "cp"])("where the highest number is the newest file, one that was made again with %s is no new one", async (cp) => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    renameSync(log, `${log}.1`);
    writeFileSync(log, "two\nthree\n");
    await all(log, 3);
    renameSync(log, `${log}.2`);
    writeFileSync(log, "");
    await all(log, 3);
    await pause();
    execFileSync("sh", ["-c", `${cp} "$0" "$0~" && mv "$0~" "$0"`, `${log}.2`]);
    renameSync(log, `${log}.3`);
    writeFileSync(log, "four\n");
    const r = await run([log]);
    // With its time lost it can be either: then the true answer is among those named.
    if (cp === "cp -p") expect(r).toMatchObject({ code: 0, text: expect.stringMatching(/WITNESSED: 4 entries/) });
    else expect(r).toMatchObject({ code: 2, text: expect.stringContaining(`--rotated ${log}.3\n`) });
  });
  it.skipIf(process.platform !== "linux")("a file that waits and was packed with its time cut to the second (s1)", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    const held = openSync(log, "a");
    rotate(log, "two\n");
    rotate(log);
    writeFileSync(`${log}.1.gz`, gzipSync(readFileSync(`${log}.1`)));
    const s = Math.floor(statSync(`${log}.1`).mtimeMs / 1000);
    utimesSync(`${log}.1.gz`, s, s);
    rmSync(`${log}.1`);
    for (let i = 0; i < 2; i++) expect(await run([log])).toMatchObject({ code: 5, text: expect.stringContaining('NOT ALL: the entries in "agent.log.1.gz"') });
    closeSync(held);
    expect(await run([log])).toMatchObject({ code: 2, text: expect.stringContaining(`--rotated ${log}.2 --rotated ${log}.1.gz`) });
    expect((await run([log], [`${log}.2`, `${log}.1.gz`])).text).toContain("WITNESSED: 2 entries");
  });
  it("a log in which every line says the same, and a private folder from a backup (s2)", async () => {
    const log = fresh();
    writeFileSync(log, "ok\n");
    await run([log]);
    const id = await idOf(log);
    copy(priv(log), `${log}-folder`);
    rotate(log, "ok\nok\nok\n");
    await all(log, 4);
    rotate(log, "ok\nok\nok\nok\nok\n");
    copy(`${log}-folder`, priv(log));
    const r = await run([log]);
    expect(r).toMatchObject({ code: 2, text: expect.stringContaining(`--rotated ${log}.2 --rotated ${log}.1`) });
    expect((await run([log], [`${log}.2`, `${log}.1`])).code).toBe(0);
    appendFileSync(log, "new\n");
    await all(log, 10);
    await checks(id, `${log}.2`, `${log}.1`, log);
  });
});

it("the file read last was deleted before anybody looked: the ones after it are asked about, and go on record", async () => {
  const log = fresh();
  writeFileSync(log, "one\n");
  await run([log]);
  const id = await idOf(log);
  await pause();
  rotate(log, "two\n");
  rotate(log, "three\n");
  const elsewhere = join(mkdtempSync(join(root, "t-")), "agent.log");
  renameSync(`${log}.2`, elsewhere);
  const r = await run([log]);
  expect(r).toMatchObject({ code: 2, text: expect.stringContaining(`once: chirindo witness ${log} --rotated ${log}.1`) });
  expect((await run([log], [`${log}.1`])).text).toContain("WITNESSED: 3 entries");
  renameSync(elsewhere, `${log}.2`);
  await checks(id, `${log}.2`, `${log}.1`, log);
});

describe("the private folder comes back from a backup, and the log goes on", () => {
  it("also when the oldest file was deleted meanwhile (h2)", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    rotate(log, "two\n");
    await all(log, 2);
    copy(priv(log), `${log}-folder`);
    appendFileSync(log, "three\n");
    await all(log, 3);
    rmSync(`${log}.1`);
    copy(`${log}-folder`, priv(log));
    await all(log, 3);
    expect((await run(["record", log, "four"])).code).toBe(0);
  });
  it("also when the number stands inside the older file's name (h2)", async () => {
    const log = fresh();
    const older = join(log, "..", "agent.1.log");
    writeFileSync(log, "one\n");
    await run([log]);
    const id = await idOf(log);
    copy(priv(log), `${log}-folder`);
    appendFileSync(log, "two\n");
    await all(log, 2);
    renameSync(log, older);
    writeFileSync(log, "three\n");
    await all(log, 3);
    copy(`${log}-folder`, priv(log));
    await all(log, 3);
    await checks(id, older, log);
  });
  for (const wrong of [false, true]) {
    it(`where the highest number is the newest file${wrong ? ", and an older copy of the log had been in place" : ""} (h2c)`, async () => {
      const log = fresh();
      writeFileSync(log, "line 1\n");
      await run([log]);
      const id = await idOf(log);
      for (const [n, next] of [[1, "line 2\n"], [2, "line 3\n"]] as const) {
        renameSync(log, `${log}.${n}`);
        writeFileSync(log, next);
        await all(log, n + 1);
      }
      for (const f of [log, `${log}.witness`]) copy(f, `${f}-old`);
      copy(priv(log), `${log}-folder`);
      appendFileSync(log, "line 4\n");
      await all(log, 4);
      copy(`${log}-folder`, priv(log));
      if (wrong) {
        renameSync(log, `${log}-right`);
        copy(`${log}-old`, log);
        copy(`${log}.witness-old`, `${log}.witness`);
        appendFileSync(log, "wrong\n");
        expect(await run([log])).toMatchObject({ code: 10, text: expect.stringMatching(/^FORKED/) });
        renameSync(`${log}-right`, log);
      }
      await all(log, 4);
      await checks(id, `${log}.1`, `${log}.2`, log);
    });
  }
  it("the right log is back after an older copy, and the oldest file was deleted before that (h2d)", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    const id = await idOf(log);
    rotate(log, "two\n");
    await all(log, 2);
    rotate(log, "three\n");
    await all(log, 3);
    renameSync(`${log}.2`, `${log}-deleted`);
    await all(log, 3);
    for (const f of [log, `${log}.witness`]) copy(f, `${f}-old`);
    copy(priv(log), `${log}-folder`);
    appendFileSync(log, "four\n");
    await all(log, 4);
    renameSync(log, `${log}-right`);
    copy(`${log}-old`, log);
    copy(`${log}.witness-old`, `${log}.witness`);
    copy(`${log}-folder`, priv(log));
    appendFileSync(log, "wrong\n");
    expect((await run([log])).code).toBe(10);
    renameSync(`${log}-right`, log);
    await all(log, 4);
    renameSync(`${log}-deleted`, `${log}.2`);
    await checks(id, `${log}.2`, `${log}.1`, log);
  });
});

// Whatever the owner did to the old log, `successor` ends it where the witness last signed for it, signs nothing
// more for it, and the new one says so: nothing confirms it.
describe("successor over a log that doesn't fit its receipts", () => {
  const ways: [string, (log: string) => void][] = [
    ["an entry was changed", (log) => writeFileSync(log, readFileSync(log, "utf8").replace("three", "THREE"))],
    ["an entry was removed", (log) => writeFileSync(log, readFileSync(log, "utf8").replace("two\n", ""))],
    ["the last entries were cut off", (log) => writeFileSync(log, "one\ntwo\n")],
    ["an entry was changed, and what is kept of them was deleted", (log) => (writeFileSync(log, "one\nTWO\nthree\nfour\n"), rmSync(join(priv(log), "agent.log", "leaves")))],
    ["an entry was changed, and the log's notes were deleted", (log) => (writeFileSync(log, "one\nTWO\nthree\nfour\n"), rmSync(join(priv(log), "agent.log", "state.json")))],
    ["another log was put in its place", (log) => writeFileSync(log, "a\nb\nc\nd\ne\n")],
  ];
  for (const [what, spoil] of ways) {
    it(what, async () => {
      const log = fresh();
      const next = join(log, "..", "agent-2.log");
      writeFileSync(log, "one\ntwo\n");
      await run([log]);
      appendFileSync(log, "three\nfour\n");
      await all(log, 4);
      const [id, before] = [await idOf(log), readFileSync(`${log}.witness`, "utf8")];
      spoil(log);
      const spoilt = readFileSync(log, "utf8");
      for (const args of [[log], ["record", log, "x"], [log]]) expect((await run(args)).code).not.toBe(0);
      const r = await run(["successor", log, next]);
      expect(r).toMatchObject({ code: 5, text: expect.stringMatching(/NOT CLOSED: [^]*Its record ends with its last receipt, for 4 entries\.[^]*Nothing signed by the old log confirms that/) });
      const newId = /New log ID: (\S+)/.exec(r.text)![1]!;
      expect((await run(["record", next, "goes on"])).code).toBe(0);
      // The new log is no better for it, alone or with the old one.
      expect(await run(["check", next], [], { id: newId })).toMatchObject({ code: 5, text: expect.stringContaining("NOT CONFIRMED") });
      expect([4, 10, 11]).toContain((await run(["check", next], [], { id: newId, before: log })).code);
      expect([10, 11]).toContain((await run(["check", log], [], { id })).code);
      // Nothing more under the old ID, now or later, and the log is as it was.
      expect(await run([log])).toMatchObject({ code: 2, text: expect.stringMatching(/^CLOSED/) });
      expect((await run(["record", log, "x"])).code).toBe(2);
      expect(readFileSync(log, "utf8")).toBe(spoilt);
      const [kid, sid] = id.split("/") as [string, string];
      const list = (await (await fetch(`${w.url}/v1/witness/checkpoints?kid=${encodeURIComponent(kid)}&session_id=${encodeURIComponent(sid)}`)).json()) as { receipts: { count: string }[] };
      expect(list.receipts.map((x) => x.count).sort()).toEqual(["2", "4"]);
      expect(readFileSync(`${log}.witness`, "utf8").startsWith(before)).toBe(true);
    });
  }
  it("with --overtaken, when nothing fits and nobody got ahead: no check calls that a false claim", async () => {
    const log = fresh();
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    writeFileSync(log, "ONE\ntwo\n");
    const r = await run(["successor", log, `${log}-b`], [], { overtaken: true });
    expect(r).toMatchObject({ code: 5, text: expect.stringContaining("NOT CLOSED") });
    const c = await run(["check", `${log}-b`], [], { id: /New log ID: (\S+)/.exec(r.text)![1]! });
    expect(c).toMatchObject({ code: 5, text: expect.stringContaining("NOT CONFIRMED") });
    expect(c.text).not.toContain("FALSE CLAIM");
  });
  it("run again it finds the same new log, and another one is as unconfirmed as the first", async () => {
    const log = fresh();
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    writeFileSync(log, "one\n");
    const ids: string[] = [];
    for (const next of [`${log}-b`, `${log}-b`, `${log}-c`]) {
      const r = await run(["successor", log, next]);
      expect(r).toMatchObject({ code: 5, text: expect.stringContaining("Nothing signed by the old log confirms that") });
      ids.push(/New log ID: (\S+)/.exec(r.text)![1]!);
      expect(await run(["check", next], [], { id: ids.at(-1)! })).toMatchObject({ code: 5, text: expect.stringContaining("NOT CONFIRMED") });
    }
    expect(ids[1]).toBe(ids[0]);
  });
});

// Round 9, 26 December: both of these stopped an honest log.
describe("two agents' logs in one folder", () => {
  // Both rotated once, without a new file; agent.log is looked at before its program writes again.
  const pair = async (other: boolean): Promise<{ log: string; next: string; id: string }> => {
    const log = fresh();
    const next = log.replace(/agent\.log$/, "agent-1.log");
    writeFileSync(log, "a1\n");
    writeFileSync(next, "b1\n");
    await run([log]);
    if (other) await run([next]);
    const id = await idOf(log);
    rotate(log, null);
    rotate(next, null);
    expect((await run([log])).code).toBe(0);
    writeFileSync(next, "b2\n");
    if (other) await all(next, 2);
    appendFileSync(log, "a2\n");
    return { log, next, id };
  };
  it("agent.log and agent-1.log, each with a record of its own: neither stops, and nothing of the one goes on the other's record", async () => {
    const { log, next, id } = await pair(true);
    await all(log, 2);
    expect((await run(["record", log, "x"])).code).toBe(0);
    await checks(id, `${log}.1`, log);
    await checks(await idOf(next), `${next}.1`, next);
  });
  it("agent-1.log has none: neither its name nor those of its older files are ones that rotation gives this log", async () => {
    const { log, id } = await pair(false);
    await all(log, 2);
    await checks(id, `${log}.1`, log);
  });
  for (const gone of [false, true]) it(`agent.1.log is such a name, and has none yet: the stop names it and says first to give it one (${gone ? "the file read last is gone" : "the file read last is there"})`, async () => {
    const log = fresh();
    const next = log.replace(/agent\.log$/, "agent.1.log");
    writeFileSync(log, "a1\n");
    await run([log]);
    const id = await idOf(log);
    writeFileSync(next, "b1\n");
    rotate(log, "a2\n");
    if (gone) rotate(log, "a3\n"), rmSync(`${log}.2`);
    const { code, text } = await run([log]);
    expect(code).toBe(2);
    const own = text.indexOf(`If "agent.1.log" is another log, such as another agent's, give it its own record first, and run this again after that: chirindo witness ${next}\n`);
    expect(own).toBeGreaterThan(0);
    expect(text.indexOf("each with --rotated")).toBeGreaterThan(own);
    expect((await run([next])).code).toBe(0);
    if (gone) {
      const r = await run([log]);
      expect(r).toMatchObject({ code: 2, text: expect.stringContaining(`"agent.1.log" has a record of its own, so it was taken for another log. Nothing that it holds goes on this record.`) });
      expect(r.text).not.toMatch(/--rotated \S*agent\.1\.log/);
      expect((await run([log], [`${log}.1`])).code).toBe(0);
      return all(log, 3);
    }
    await all(log, 2);
    await checks(id, `${log}.1`, log);
  });
  for (const seen of [false, true]) it(`an older file of the log itself, agent.1.log, that somebody made a record for is still asked about (${seen ? "a rotation was seen before" : "none was"})`, async () => {
    const log = fresh();
    const at = (n: number): string => log.replace(/agent\.log$/, `agent.${n}.log`);
    const turn = (now: string): void => {
      for (let i = 5; i > 0; i--) if (existsSync(at(i))) renameSync(at(i), at(i + 1));
      renameSync(log, at(1));
      writeFileSync(log, now);
    };
    writeFileSync(log, "one\n");
    await run([log]);
    const id = await idOf(log);
    if (seen) turn("more\n"), expect((await run([log])).code).toBe(0);
    turn("two\n");
    turn("three\n");
    expect((await run([at(1)])).code).toBe(0);
    const { code, text } = await run([log]);
    expect(code).toBe(2);
    expect(text).toContain('"agent.1.log" has a record of its own, and may be an older file of this log, too.');
    const m = /move "([^"]+)" and "([^"]+)" to another folder/.exec(text)!;
    const to = mkdtempSync(join(root, "aside-"));
    for (const f of m.slice(1)) renameSync(join(log, "..", f), join(to, basename(f)));
    if ((await run([log])).code !== 0) expect((await run([log], [at(2), at(1)])).code).toBe(0);
    await checks(id, ...(seen ? [at(3)] : []), at(2), at(1), log);
  });
});

describe("the file read last is deleted, and the first rotations went by unseen", () => {
  // Names like agent.1.log: before any rotation was seen, they don't say whose files these are.
  const kinds = { "agent.1.log": (log: string, n: number) => log.replace(/agent\.log$/, `agent.${n}.log`), "agent.log.1": (log: string, n: number) => `${log}.${n}` };
  for (const [name, at] of Object.entries(kinds)) for (const now of ["four\n", ""]) it(`${name}, ${now === "" ? "nothing in the log since" : "the log has a line"}: asked about, never CHANGED, and the answer works`, async () => {
    const log = fresh();
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    const id = await idOf(log);
    renameSync(log, at(log, 1));
    writeFileSync(log, "three\n");
    renameSync(at(log, 1), at(log, 2));
    renameSync(log, at(log, 1));
    writeFileSync(log, now);
    rmSync(at(log, 2));
    const r = await run([log]);
    expect(r).toMatchObject({ code: 2, text: expect.stringMatching(/^NOT DONE: .*nothing was sent/) });
    expect(r.text).toContain(`chirindo witness ${log} --rotated ${at(log, 1)}\n`);
    expect((await run([log], [at(log, 1)])).code).toBe(0);
    await all(log, now === "" ? 3 : 4);
    const c = await run(["check", at(log, 1), log], [], { id });
    expect(c).toMatchObject({ code: 11, text: expect.stringContaining("Entries 1 to 2 are not in the files you gave") });
  });
  for (const [now, code, word] of [["four\n", 10, "CHANGED"], ["", 11, "SHORTER"]] as const) it(`with no older file left: ${word}, that a deleted file looks the same, and a copy of it tells the two apart`, async () => {
    const log = fresh();
    const kept = join(mkdtempSync(join(root, "backup-")), "agent.log");
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    const id = await idOf(log);
    writeFileSync(kept, readFileSync(log));
    rmSync(log);
    writeFileSync(log, now);
    const r = await run([log]);
    expect(r).toMatchObject({ code, text: expect.stringMatching(new RegExp(`^${word}: `)) });
    expect(r.text).toContain("The same shows when nobody changed anything and the file with entries 1 to 2 was deleted, with every newer one, by hand or by a rotation that keeps no older file. To tell the two apart, run once with --rotated <a copy of that file, such as one from a backup>: when only the file was missing, the record goes on. Keep at least one older file.");
    writeFileSync(`${kept}.changed`, "one\nTWO\n");
    expect(await run([log], [`${kept}.changed`])).toMatchObject({ code: 10, text: expect.stringMatching(/^CHANGED: .* differs from entry 2 on/) });
    expect((await run([log], [kept])).code).toBe(0);
    await all(log, now === "" ? 2 : 3);
    await checks(id, kept, log);
  });
  it("a log that was edited beside another agent's, which has no record: asked, and CHANGED once that one has its own", async () => {
    const log = fresh();
    const other = log.replace(/agent\.log$/, "agent-1.log");
    writeFileSync(log, "one\ntwo\nthree\nfour\n");
    await run([log]);
    const id = await idOf(log);
    writeFileSync(other, "of another agent\n");
    rmSync(log);
    writeFileSync(log, "one\nTWO\nthree\nfour\n");
    expect(await run([log])).toMatchObject({ code: 2, text: expect.stringMatching(/"agent-1\.log" came since the last run[^]*If it is another log[^]*give it its own record first/) });
    expect(await run(["check", log], [], { id })).toMatchObject({ code: 10 });
    expect((await run([other])).code).toBe(0);
    const r = await run([log]);
    expect(r).toMatchObject({ code: 10, text: expect.stringMatching(/^CHANGED: from entry 2 on/m) });
    expect(r.text).not.toContain("nobody changed anything");
  });
  it("the file read last is gone, and the next one begins otherwise: the answer that is printed is true, and nothing warns of it", async () => {
    const log = fresh();
    writeFileSync(log, "one\n");
    await run([log]);
    rotate(log, "two\n");
    rotate(log, "three\n");
    rmSync(`${log}.2`);
    const { code, text } = await run([log]);
    expect(code).toBe(2);
    expect(text).not.toContain("don't run");
    expect((await run([log], [`${log}.1`])).code).toBe(0);
    await all(log, 3);
  });
  it("two files that share two lines aren't taken for an edited one", async () => {
    const log = fresh();
    writeFileSync(log, "a\nb\nc\n");
    await run([log]);
    rmSync(log);
    writeFileSync(log.replace(/agent\.log$/, "agent.1.log"), "d\n");
    writeFileSync(log, "b\nc\n");
    expect(await run([log])).toMatchObject({ code: 2, text: expect.stringMatching(/entr|belong/) });
  });
  it("one that was replaced is called CHANGED once the other log has its own record, as it was told to", async () => {
    const log = fresh();
    const other = log.replace(/agent\.log$/, "agent-1.log");
    writeFileSync(log, "one\ntwo\n");
    await run([log]);
    writeFileSync(other, "of another agent\n");
    rmSync(log);
    writeFileSync(log, "something else\n");
    const r = await run([log]);
    expect(r).toMatchObject({ code: 2, text: expect.stringContaining(`If it is another log, such as another agent's, give it its own record first, and run this again after that:\nchirindo witness ${other}\n`) });
    expect((await run([other])).code).toBe(0);
    expect(await run([log])).toMatchObject({ code: 10, text: expect.stringMatching(/^CHANGED: from entry 1 on/m) });
  });
});

describe("the log is rotated and packed at once while a run reads it", () => {
  for (const more of ["", "last\n"]) it(`the next run goes on, and never says CHANGED (${more === "" ? "all of it was on record" : "it had a new line"})`, async () => {
    const log = fresh();
    writeFileSync(log, Array.from({ length: 300 }, (_, i) => `{"n":${i}}\n`).join(""));
    await run([log]);
    const id = await idOf(log);
    appendFileSync(log, more);
    const n = 300 + (more === "" ? 0 : 1);
    pass(25 * 3_600_000); // the first run of a day compares the whole log
    const { ino } = statSync(log);
    const read = fs.readSync;
    let turned = false;
    fs.readSync = ((fd: number, ...rest: never[]) => {
      const got = (read as (fd: number, ...r: never[]) => number)(fd, ...rest);
      if (!turned && fs.fstatSync(fd).ino === ino) {
        turned = true;
        rotate(log);
        execFileSync("gzip", ["-1", `${log}.1`]);
      }
      return got;
    }) as typeof fs.readSync;
    syncBuiltinESMExports();
    let first: Awaited<ReturnType<typeof run>>;
    try {
      first = await run([log]);
    } finally {
      fs.readSync = read;
      syncBuiltinESMExports();
    }
    expect(turned).toBe(true);
    expect([0, 5]).toContain(first.code);
    appendFileSync(log, "new\n");
    await all(log, n + 1);
    await checks(id, `${log}.1.gz`, log);
  });
});

describe("a log that says the same line again and again, rotated while nothing watched it", () => {
  const OK = '{"event":"heartbeat"}\n';
  const gzip = (f: string): void => void execFileSync("gzip", ["-1", f]);
  // Neither the files that are there nor whoever runs the log shows whether the one read last was packed or deleted.
  // So no answer is asked for, and none is taken: only a new log goes on.
  const stops = async (log: string, ...older: string[]): Promise<void> => {
    const n = await run(["id", log]).then(() => readFileSync(join(priv(log), "agent.log", "leaves")).length);
    for (const rotated of [[], older, [...older].reverse(), ...older.map((f) => [f])]) {
      const r = await run([log], rotated);
      expect(r, rotated.join()).toMatchObject({ code: 2, text: expect.stringMatching(/^NOT DONE: /m) });
      if (rotated.length === 0) expect(r.text).toMatch(/begins with the same (?:line|\d+ lines), and so can a newer file\.[^]*nothing was sent, and no answer is asked for\./);
      expect(r.text).not.toMatch(/chirindo witness \S+ --rotated/);
    }
    expect(readFileSync(join(priv(log), "agent.log", "leaves"))).toHaveLength(n);
    const next = `${log.slice(0, -4)}-2.log`;
    expect((await run(["successor", log, next])).code).toBe(5);
    expect((await run(["record", next, "goes on"])).code).toBe(0);
  };

  it("the file read last can be gone, and the next one begins the same: only a new log goes on, whatever is answered", async () => {
    const log = fresh();
    writeFileSync(log, OK.repeat(2));
    await run([log]);
    rotate(log, OK.repeat(3));
    rotate(log, OK);
    rmSync(`${log}.2`);
    await stops(log, `${log}.1`);
  });
  it("it is there, packed, and got more lines: the same, since nothing tells it from a newer one", async () => {
    const log = fresh();
    writeFileSync(log, OK.repeat(2));
    await run([log]);
    appendFileSync(log, OK);
    rotate(log, OK);
    gzip(`${log}.1`);
    await stops(log, `${log}.1.gz`);
  });
  it("it is there, packed, and got no more lines: known by its time, and nothing is asked", async () => {
    const log = fresh();
    writeFileSync(log, OK.repeat(2));
    await pause();
    await run([log]);
    const id = await idOf(log);
    renameSync(log, `${log}.1`);
    writeFileSync(`${log}.1.gz`, gzipSync(readFileSync(`${log}.1`)));
    execFileSync("touch", ["-r", `${log}.1`, `${log}.1.gz`]);
    rmSync(`${log}.1`);
    writeFileSync(log, OK);
    await all(log, 3);
    await checks(id, `${log}.1.gz`, log);
  });
  it("more rotations went by than files are kept: the natural answer, all of them, oldest first, isn't taken", async () => {
    for (const [keep, seen, sizes] of [[4, 1, [1, 1, 1, 2, 2]], [3, 3, [4, 5, 6, 3]], [2, 2, [3, 3, 3]]] as const) {
      const log = fresh();
      writeFileSync(log, OK.repeat(seen));
      await run([log]);
      await pause();
      appendFileSync(log, OK);
      for (const n of sizes) rotate(log, OK.repeat(n)), rmSync(`${log}.${keep + 1}`, { force: true }), await pause();
      await stops(log, ...Array.from({ length: keep }, (_, i) => `${log}.${keep - i}`));
    }
  });
  it("the older file before it is there too: nothing is asked", async () => {
    const log = fresh();
    writeFileSync(log, OK);
    await run([log]);
    const id = await idOf(log);
    rotate(log, OK.repeat(2));
    expect((await run([log])).code).toBe(0);
    appendFileSync(log, OK);
    rotate(log, OK);
    gzip(`${log}.1`);
    await all(log, 5);
    await checks(id, `${log}.2`, `${log}.1.gz`, log);
  });
  it("only empty files came between, and each file begins with the same line: nothing is asked, and what is named goes on record whole", async () => {
    const log = fresh();
    writeFileSync(log, "service started\n");
    await run([log]);
    rotate(log);
    rotate(log, "service started\none\n");
    rmSync(`${log}.2`);
    expect(await run([log])).toMatchObject({ code: 2, text: expect.stringMatching(/no answer is asked for[^]*chirindo witness successor/) });
    // Whoever knows that the empty file came after the deleted one can say so.
    expect((await run([log], [`${log}.1`])).code).toBe(0);
    await all(log, 3);
  });
  it("no older file is there, and none was ever seen: written out whole again, it goes on and says so", async () => {
    const log = fresh();
    writeFileSync(log, OK);
    await run([log]);
    rmSync(log);
    writeFileSync(log, OK.repeat(2));
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringMatching(/taken for a copy of that one[^]*WITNESSED: 2 entries/) });
    expect((await run(["check", log], [], { id: await idOf(log) })).code).toBe(0);
  });
  it("the first line of the file that is gone came just once until then: it goes on, and says what that would mean for a new file", async () => {
    const log = fresh();
    writeFileSync(log, "started\n");
    await run([log]);
    rmSync(log);
    writeFileSync(log, "started\none\n");
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringMatching(/begins with the same lines[^]*missing from the record/) });
  });
  it("the files begin the same, and nothing shows for how many lines: only a new log goes on", async () => {
    const log = fresh();
    writeFileSync(log, `${OK}one\n`);
    await run([log]);
    rotate(log, `${OK}one\n`);
    rotate(log, OK);
    rmSync(`${log}.2`);
    await stops(log, `${log}.1`);
  });
  it("another file shows where they begin to differ: it goes on, and says what it went by", async () => {
    const log = fresh();
    writeFileSync(log, `${OK}line 1\n`);
    await run([log]);
    appendFileSync(log, "line 2\n");
    rotate(log, `${OK}line 3\n`);
    gzip(`${log}.1`);
    expect(await run([log])).toMatchObject({ code: 0, text: expect.stringMatching(/"agent\.log\.1\.gz" was taken for the file that was read last, because it begins with the same 2 lines\./) });
    await all(log, 5);
  });
});
