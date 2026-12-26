// A log that has ended, or is being ended: nothing is written to it any more but announcements of
// erasures, by no command and by no process that was open already, and nothing else gets a
// receipt. `successor` finishes when it is run again.

import { execFileSync } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { startReferenceWitness } from "../src/reference-witness/node.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { openWitnessedLog } from "../src/witness-log/log.js";
import { runWitnessMcp } from "../src/witness-log/mcp.js";
import { proofFileFor } from "../src/witness-log/prooffile.js";
import { readClosed, stateDirFor, writeClosed } from "../src/witness-log/state.js";
import { hurry } from "./witness-rotation-ways.js";

let w: Awaited<ReturnType<typeof startReferenceWitness>>;
let opts: { url: string; key: string; name: string };
const nowhere = "http://127.0.0.1:9"; // nobody answers there
let root: string;
let log: string;
let next: string;
let calm: () => void;
beforeAll(async () => {
  calm = hurry();
  w = await startReferenceWitness({ keyId: "w1" });
  opts = { url: w.url, key: w.publicKeyHex, name: w.name };
  root = mkdtempSync(join(tmpdir(), "closed-"));
});
afterAll(async () => {
  calm();
  await w.close();
  rmSync(root, { recursive: true, force: true });
});

async function run(positional: string[], flags: Record<string, string | true> = {}, stopped: Promise<void> = new Promise(() => {})): Promise<{ code: number; text: string }> {
  let text = "";
  const say = (t: string): void => void (text += t);
  const code = await runWitnessCli({ positional, flags: new Map<string, string | true>(Object.entries({ witness: opts.url, "witness-key": opts.key, "witness-name": opts.name, ...flags })) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => stopped });
  return { code, text };
}
const receipts = (): number => readFileSync(proofFileFor(log), "utf8").split("\n").filter((l) => l.includes('"witness.checkpoint/1"')).length;
const now = (): [string, number] => [readFileSync(log, "utf8"), receipts()];

// The witness can't be reached while the log is ended: its folder names another address then.
async function endedHalfway(...how: string[]): Promise<void> {
  const key = join(stateDirFor(log), "key.json");
  const was = readFileSync(key, "utf8");
  const there = opts.url;
  writeFileSync(key, was.replaceAll(there, nowhere));
  opts.url = nowhere;
  const r = await run(["successor", log, next], Object.fromEntries(how.map((h) => [h, true as const])));
  opts.url = there;
  writeFileSync(key, was);
  // The new log was begun with that address too.
  const other = join(stateDirFor(next), "key.json");
  writeFileSync(other, readFileSync(other, "utf8").replaceAll(nowhere, there));
  expect(r).toMatchObject({ code: 5, text: expect.stringMatching(/^NOT FINISHED: .*Run the same command again: it goes on where it stopped\.$/m) });
}

beforeEach(async () => {
  const dir = mkdtempSync(join(root, "t-"));
  log = join(dir, "agent.log");
  next = join(dir, "agent-b.log");
  writeFileSync(log, "one\n");
  expect((await run([log])).code).toBe(0);
});

const mcp = async (): Promise<string> => {
  const input = new PassThrough();
  const output = new PassThrough();
  let text = "";
  output.on("data", (d) => (text += d));
  const done = runWitnessMcp(log, opts, input, output);
  for (const [id, name, args] of [[1, "record_action", { action: "late" }], [2, "check_log", {}]] as const) input.write(JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } }) + "\n");
  input.end();
  await done;
  const said = text.trim().split("\n").map((l) => JSON.parse(l) as { id: number; result: { isError?: boolean; content: { text: string }[] } }).find((m) => m.id === 1)!;
  expect(said.result.isError).toBe(true);
  return said.result.content[0]!.text;
};
const library = async (): Promise<string> => (await openWitnessedLog(log, { witness: opts }).then(() => ({ message: "opened" }), (e: Error) => e)).message;

describe("between the closing line and the new log", () => {
  const WAYS: [string, () => Promise<string>, boolean][] = [
    ["record", async () => (await run(["record", log, "late"])).text, true],
    ["a plain run", async () => (await run([log])).text, false],
    ["--follow", async () => (await run([log], { follow: true })).text, false],
    ["MCP", mcp, true],
    ["the library", library, false],
  ];
  it("no command writes to the log or gets it a receipt; each names the way to finish", async () => {
    await endedHalfway();
    const before = now();
    for (const [what, way, writes] of WAYS) {
      const text = await way();
      expect([what, text]).toEqual([what, expect.stringContaining(`CLOSED: this log is being ended, and that isn't finished. Nothing more is sent for this log. Finish it, with the options that you gave: chirindo witness successor ${log} ${next}`)]);
      if (writes) expect([what, text]).toEqual([what, expect.stringContaining("\nNOT RECORDED: the entry was not written to the log.")]);
      expect([what, ...now()]).toEqual([what, ...before]);
    }
    expect(await run(["successor", log, next])).toMatchObject({ code: 0, text: expect.stringContaining("ends with its entry 2, which names the new log and has its receipt.") });
    expect((await run(["check", log])).code).toBe(0);
    expect((await run(["check", next], { before: log })).text).toContain("the old log's last entry says the same");
    const after = now();
    for (const [what, way] of WAYS) {
      expect([what, await way()]).toEqual([what, expect.stringContaining(`CLOSED: this log ended with its entry 2 and goes on in "agent-b.log"`)]);
      expect([what, ...now()]).toEqual([what, ...after]);
    }
    expect((await run(["record", next, "goes on"])).code).toBe(0);
  }, 60_000);

  it("also when the way it ended was another one, with a recovery key's line behind the last receipt", async () => {
    const key = join(mkdtempSync(join(root, "k-")), "recovery");
    log = join(mkdtempSync(join(root, "t-")), "agent.log");
    next = `${log}-b`;
    writeFileSync(log, "one\n");
    await run([log], { "recovery-key": key });
    rmSync(join(stateDirFor(log), "leaves")); // so that something is wrong with the folder, and the key still there
    writeFileSync(log, "one\ntwo\n");
    await run(["successor", log, next], { "lost-key": true, "recovery-key": key });
    const before = now();
    expect(before[0]).toContain("witness.successor/1");
    expect((await run(["record", log, "late"])).text).toMatch(/^CLOSED: this log ended and goes on in/);
    expect(now()).toEqual(before);
  }, 30_000);
});

describe("a process that was open before", () => {
  it("one that waits for its turn writes nothing after the end, and still gives the receipts there are", async () => {
    const a = await openWitnessedLog(log, { witness: opts, onNotice: () => {} });
    const b = await openWitnessedLog(log, { witness: opts, onNotice: () => {} }); // the first one asks for receipts, this one doesn't
    expect((await b.record("two", { timeoutMs: 60_000 })).entry).toBe(2); // its clock runs ahead here, the first one's timer doesn't
    await a.close();
    expect((await run(["successor", log, next])).code).toBe(0);
    const before = now();
    await expect(b.record("late")).rejects.toThrow(/^CLOSED: this log ended with its entry 3[^]*\nNOT RECORDED: the entry was not written to the log\.$/);
    await expect(b.record("later")).rejects.toThrow("NOT RECORDED");
    expect(now()).toEqual(before);
    expect(b.receipt(2)).toMatchObject({ entry: 2 });
    expect(await b.waitFor(2, 1_000)).toMatchObject({ entry: 2 });
    await b.close();
    expect((await run(["check", log])).code).toBe(0);
  }, 30_000);
  it("one that gets the receipts at the moment has to be stopped first, and goes on until then", async () => {
    const a = await openWitnessedLog(log, { witness: opts, onNotice: () => {} });
    for (const flags of [{}, { overtaken: true }] as Record<string, true>[]) {
      expect(await run(["successor", log, next], flags)).toMatchObject({ code: 2, text: expect.stringContaining("another process is getting receipts") });
      expect(readClosed(stateDirFor(log))).toBeNull();
    }
    expect(await a.record("two")).toMatchObject({ entry: 2, receipt: { entry: 2 } });
    await a.close();
  }, 30_000);
});

it("a run of successor that gives up before the end leaves the log as it was", async () => {
  // Nobody got ahead of it.
  expect((await run(["successor", log, next], { overtaken: true })).code).toBe(2);
  expect((await run(["record", log, "two"])).code).toBe(0);
  // It was killed before it wrote the closing line.
  writeClosed(stateDirFor(log), { successor: "", path: "agent-b.log", entry: 0, unfinished: "" });
  expect((await run([log])).text).toContain("is being ended, and that isn't finished");
  expect((await run(["successor", log, next])).code).toBe(0);
  expect((await run(["check", log])).code).toBe(0);
}, 30_000);

describe("a line that another program wrote behind the end", () => {
  it("gets no receipt, and successor finishes, names it and says where it belongs", async () => {
    await endedHalfway();
    appendFileSync(log, "late\n");
    expect((await run([log])).code).toBe(2);
    expect(receipts()).toBe(1);
    const r = await run(["successor", log, next]);
    expect(r).toMatchObject({ code: 5, text: expect.stringContaining(`NOT IN EITHER RECORD: 1 entry at the end of "${log}", written after its closing entry 2. It has no receipt, and while it stands there a check reads CHANGED. Move that line to the end of "${next}", and run this again.`) });
    expect((await run(["check", log])).code).toBe(10);
    writeFileSync(log, readFileSync(log, "utf8").replace("late\n", ""));
    appendFileSync(next, "late\n");
    expect((await run(["successor", log, next])).code).toBe(0);
    expect((await run(["check", log])).code).toBe(0);
    expect((await run([next])).code).toBe(0);
  }, 30_000);

  it("a log whose folder doesn't know that it ended is known by its last line", async () => {
    expect((await run(["successor", log, next])).code).toBe(0);
    rmSync(join(stateDirFor(log), "closed.json")); // an older folder was put back
    rmSync(join(stateDirFor(log), "leaves"));
    appendFileSync(log, "late\n");
    const before = now();
    for (const args of [[log], ["record", log, "x"]]) expect(await run(args)).toMatchObject({ code: 2, text: expect.stringMatching(/^CLOSED: entry 2 of this log ends it, and names the log that it goes on in\. Nothing more is sent/) });
    expect(now()).toEqual(before);
  });
});

it("a line behind the end is in neither record, and that is said", async () => {
  expect((await run(["successor", log, next])).code).toBe(0);
  appendFileSync(log, "late\n");
  expect(await run(["successor", log, next])).toMatchObject({ code: 5, text: expect.stringContaining("NOT IN EITHER RECORD: 1 entry") });
}, 30_000);

it("ending a log once more leaves it ended", async () => {
  const ended = expect.stringContaining(`CLOSED: this log ended with its entry 2 and goes on in "agent-b.log"`);
  for (let i = 0; i < 2; i++) {
    expect((await run(["successor", log, next])).code).toBe(0);
    expect(await run([log])).toMatchObject({ code: 2, text: ended });
    expect(await run(["record", log, "x"])).toMatchObject({ code: 2, text: ended });
  }
}, 30_000);

describe.skipIf(process.platform === "win32")("after successor, as the README says it", () => {
  const readme = readFileSync(join(import.meta.dirname, "..", "README.md"), "utf8");
  const block = (has: string): string => [...readme.matchAll(/```\n([^`]*)```/g)].map((m) => m[1]!).find((b) => b.includes(has))!;
  const sh = (commands: string): void => void execFileSync("sh", ["-e", "-c", commands.replaceAll("agent-2.log", "agent-b.log")], { cwd: join(log, "..") });

  it("the new log takes the old one's name, and both check", async () => {
    renameSync(log, `${log}.1`);
    writeFileSync(log, "two\n");
    expect((await run([log])).code).toBe(0);
    expect((await run(["successor", log, next])).code).toBe(0);
    const id = (await run(["id", next])).text;
    sh(block("mkdir -p old/.witness"));
    expect((await run(["id", log])).text).toBe(id);
    expect(await run(["record", log, "goes on"])).toMatchObject({ code: 0, text: expect.stringContaining('"entry":2') });
    renameSync(log, `${log}.1`);
    writeFileSync(log, "more\n");
    expect((await run([log])).code).toBe(0);
    const old = join(log, "..", "old", "agent.log");
    expect((await run(["check", `${old}.1`, old])).code).toBe(0);
    let text = "";
    const say = (t: string): void => void (text += t);
    const code = await runWitnessCli({ positional: ["check", `${log}.1`, log], flags: new Map(Object.entries({ witness: opts.url, "witness-key": opts.key, "witness-name": opts.name, before: old })), multi: new Map([["before", [`${old}.1`, old]]]) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
    expect([code, text]).toEqual([5, expect.stringContaining("the old log's last entry says the same")]);
  });

  it("the old one is deleted, all that successor names; evidence of the new one says what a check ends with", async () => {
    renameSync(log, `${log}.1`);
    writeFileSync(log, "two\n");
    expect((await run([log])).code).toBe(0);
    const { text } = await run(["successor", log, next]);
    const named = [.../If the old one has to go, delete all of it: (.*)\. A check of the new one then ends with 5 at best\./.exec(text)![1]!.matchAll(/"([^"]+)"/g)].map((m) => m[1]!);
    expect(named.map((f) => f.split("/").pop())).toEqual(["agent.log.1", "agent.log", "agent.log.witness", "agent.log"]);
    for (const f of named) rmSync(f, { recursive: true });
    expect(await run(["check", next])).toMatchObject({ code: 5, text: expect.stringMatching(/^UNCHANGED, but where it comes from is NOT CONFIRMED/) });
    let e = "";
    const say = (t: string): void => void (e += t);
    await runWitnessCli({ positional: ["evidence", next], flags: new Map() }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
    expect(e).toContain("This log goes on from another one: name that one's files too, each with --before, oldest first. Without them a check ends with 5 at best.");
  });
});
