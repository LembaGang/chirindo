// A log in several files, and files over a check's limits: what an owner's command prints
// checks with 0 for an honest log, and only whoever checks can ask for less.

import { execFileSync } from "node:child_process";
import { appendFileSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { PassThrough } from "node:stream";
import { gzipSync } from "node:zlib";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { startReferenceWitness, type RunningWitness } from "../src/reference-witness/node.js";
import { WITNESS_BOOLEAN_FLAGS, runWitnessCli } from "../src/witness-log/command.js";
import { explain } from "../src/witness-log/log.js";
import { runWitnessMcp } from "../src/witness-log/mcp.js";
import { proofFileFor } from "../src/witness-log/prooffile.js";
import { stateDirFor } from "../src/witness-log/state.js";

// Whatever key src/witness-log/pins.ts holds, these tests have a version without one: with a
// key, a command that names no witness would ask the real one.
vi.mock("../src/witness-log/pins.js", async (original) => {
  const pins = await original<typeof import("../src/witness-log/pins.js")>();
  return { ...pins, HEADLESS_ORACLE: { ...pins.HEADLESS_ORACLE, keys: [], next: null } };
});
vi.setConfig({ testTimeout: 30_000 }); // the first run after a rotation waits for whoever still writes the older file

let root: string;
let dir: string;
let log: string;
let rw: RunningWitness;
beforeEach(async () => {
  root = mkdtempSync(join(tmpdir(), "wp-"));
  dir = join(root, "logs");
  mkdirSync(dir);
  log = join(dir, "agent.log");
  rw = await startReferenceWitness({ name: "witness.test" });
});
afterEach(async () => {
  await rw.close();
  rmSync(root, { recursive: true, force: true });
});

async function run(positional: string[], flags: Record<string, string | true | string[]> = {}, named = true): Promise<{ code: number; out: string; err: string; first: string }> {
  let out = "";
  let err = "";
  const own = named ? { witness: rw.url, "witness-key": rw.publicKeyHex, "witness-name": "witness.test" } : {};
  const all = Object.entries({ ...own, ...flags });
  const code = await runWitnessCli(
    { positional, flags: new Map(all.map(([k, v]) => [k, Array.isArray(v) ? v.at(-1)! : v])), multi: new Map(all.flatMap(([k, v]) => (Array.isArray(v) ? [[k, v] as [string, string[]]] : []))) },
    { out: (t) => void (out += t), err: (t) => void (err += t), stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) },
  );
  return { code, out, err, first: (out || err).split("\n")[0]! };
}

// Runs the `chirindo witness check` that a text names, in the folder of the log, as a shell
// would take it.
async function checkPrinted(text: string): ReturnType<typeof run> {
  const command = /chirindo witness check (.*)$/m.exec(text)![1]!.replace(/\.$/, "");
  const words = execFileSync("sh", ["-c", `for w in ${command}; do printf '%s\\n' "$w"; done`], { encoding: "utf8" }).trim().split("\n");
  const flags: Record<string, string | true | string[]> = {};
  const paths: string[] = [];
  const at = (f: string): string => join(dir, basename(f));
  for (let i = 0; i < words.length; i++) {
    const [, name, value] = /^--([a-z-]+)(?:=(.*))?$/.exec(words[i]!) ?? [];
    if (name === undefined) paths.push(at(words[i]!));
    else if ((WITNESS_BOOLEAN_FLAGS as readonly string[]).includes(name)) flags[name] = true;
    else if (name === "before") (flags[name] = (flags[name] ?? []) as string[]).push(at(words[++i]!));
    else flags[name] = value ?? words[++i]!;
  }
  delete flags["bitcoin"]; // asks two block explorers
  return run(["check", ...paths], flags, false);
}

const lines = (n: number, from: number): string => Array.from({ length: n }, (_, i) => `{"n":${from + i}}\n`).join("");
// Entries 1 to 6 in three files, each with its receipt.
async function rotated(): Promise<string> {
  for (const n of [2, 1, 0]) {
    writeFileSync(log, lines(2, 5 - 2 * n));
    expect((await run([log])).code).toBe(0);
    if (n === 1) renameSync(`${log}.1`, `${log}.2`);
    if (n > 0) renameSync(log, `${log}.1`);
  }
  return (await run(["id", log])).out.trim();
}

describe("a rotated log", () => {
  it("only its newer files are SHORTER, 11, unless whoever checks wants them alone", async () => {
    const id = await rotated();
    const all = [`${log}.2`, `${log}.1`, log];
    expect(await run(["check", ...all], { id })).toMatchObject({ code: 0, first: "UNCHANGED: entries 1 to 6 are what the witness saw." });
    const r = await run(["check", ...all.slice(1)], { id, json: true });
    expect(JSON.parse(r.out)).toMatchObject({ verdict: "SHORTER", exit: 11, first: 3, entries: 6, coveredThrough: 6, witnessed: 6 });
    expect(JSON.parse(r.out).text.split("\n")[0]).toBe("SHORTER: entries 3 to 6 are unchanged. Entries 1 to 2 are not in the files you gave. If these are all of the log's files, those entries were changed or taken out, and the owner has to explain it.");
    expect((await run(["check", ...all.slice(1)], { id, from: "2" })).code).toBe(11);
    expect((await run(["check", ...all.slice(1)], { id, from: "3" })).first).toBe("UNCHANGED: entries 3 to 6 are what the witness saw.");
    for (const from of ["3", "5"]) expect((await run(["check", ...all.slice(1)], { id, from })).code).toBe(0);
    // It is a wish about what isn't given. It hides no change, and no missing end.
    writeFileSync(`${log}.1`, lines(2, 3).replace("4", "9"));
    expect((await run(["check", ...all.slice(1)], { id, from: "3" })).code).toBe(10);
    writeFileSync(`${log}.1`, lines(2, 3));
    expect(await run(["check", `${log}.1`], { id, receipts: proofFileFor(log), from: "3" })).toMatchObject({ code: 11, first: expect.stringContaining("entries 3 to 4 are unchanged, and the witness signed for 6") });
    expect(await run(["check", log], { id, from: "5", through: "4" })).toMatchObject({ code: 2 });
    // A file that was rotated a moment ago and has nothing yet.
    renameSync(log, `${log}.0`);
    writeFileSync(log, "");
    await run([log], { rotated: `${log}.0` });
    expect(await run(["check", log])).toMatchObject({ code: 11, first: "SHORTER: this file has no finished entry yet. Entries 1 to 6 are in older files, which you didn't give." });
    expect(await run(["check", log], { from: "7" })).toMatchObject({ code: 5 });
  });

  it("what its owner's commands print names all files in order, and checks with 0", async () => {
    // From the first day on, when older files are taken in.
    writeFileSync(`${log}.1`, lines(2, 1));
    writeFileSync(log, lines(2, 3));
    const first = await run([log], { rotated: `${log}.1` });
    expect(first).toMatchObject({ code: 0, out: expect.stringContaining("check agent.log.1 agent.log --id") });
    expect((await checkPrinted(first.out)).code).toBe(0);
    rmSync(dir, { recursive: true });
    mkdirSync(dir);

    await rotated();
    const e = await run(["evidence", log], {}, false);
    expect(e.err).toMatch(/agent\.log\.2 \S*agent\.log\.1 \S*agent\.log --id/);
    expect(e.err).not.toContain("--from");
    expect((await checkPrinted(e.err)).code).toBe(0);
    const own = await run(["check", log]);
    expect(own.code).toBe(11);
    expect((await checkPrinted(own.err)).code).toBe(0);
  });

  it("an agent's own check over MCP takes the older files too", async () => {
    await rotated();
    const input = new PassThrough();
    let said = "";
    const output = new PassThrough().on("data", (c) => (said += c));
    const done = runWitnessMcp(log, { url: rw.url, key: rw.publicKeyHex, name: "witness.test" }, input, output);
    input.end(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "check_log", arguments: {} } }) + "\n");
    await done;
    expect(said).toContain("UNCHANGED: entries 1 to 6 are what the witness saw.");
  });

  it("ended with its recovery key: `successor` names every file, and the link is confirmed with 0", async () => {
    mkdirSync(join(root, "away"));
    writeFileSync(log, lines(1, 1));
    const key = join(root, "away", "key.json");
    await run([log], { "recovery-key": key });
    renameSync(log, `${log}.1`);
    writeFileSync(log, lines(1, 2));
    await run([log]);
    const r = await run(["successor", log, join(dir, "agent-2.log")], { "recovery-key": key });
    expect(r).toMatchObject({ code: 0, out: expect.stringMatching(/--before \S*agent\.log\.1 --before \S*agent\.log --witness/) });
    expect(r.out).not.toContain("no recovery key");
    expect(await checkPrinted(r.out)).toMatchObject({ code: 0, out: expect.stringContaining("Confirmed by the old log's last entry") });
    // Without its older file the old log is short, and that counts.
    expect(await run(["check", join(dir, "agent-2.log")], { before: log })).toMatchObject({ code: 11, first: expect.stringContaining('SHORTER, in the log before this one, "agent.log": entries 2 to 3 are unchanged. Entry 1 is not in the files you gave.') });
  }, 20_000);
});

it("`successor` goes by the witness that the log's own folder names, and says that the new log has no recovery key", async () => {
  writeFileSync(log, "a\n");
  await run([log]);
  const thief = join(root, "thief.log");
  copyFileSync(log, thief);
  mkdirSync(stateDirFor(thief), { recursive: true });
  for (const f of ["key.json", "state.json", "leaves", "tree"]) copyFileSync(join(stateDirFor(log), f), join(stateDirFor(thief), f));
  copyFileSync(proofFileFor(log), proofFileFor(thief));
  appendFileSync(thief, "stolen\n");
  expect((await run([thief])).code).toBe(0);
  appendFileSync(log, "b\n");
  const r = await run(["successor", log, join(dir, "agent-2.log")], { overtaken: true, witness: rw.url, "witness-key": rw.publicKeyHex, "witness-name": "witness.test" });
  expect(r).toMatchObject({ code: 5, out: expect.stringContaining("The new log has no recovery key, and it can't get one any more.") });
  // The old one alone names its witness here.
  rmSync(join(dir, "agent-2.log"));
  rmSync(proofFileFor(join(dir, "agent-2.log")));
  rmSync(stateDirFor(join(dir, "agent-2.log")), { recursive: true });
  const again = await run(["successor", log, join(dir, "agent-3.log")], { overtaken: true }, false);
  expect(again.err).not.toContain("this log's own folder names another witness");
  // A check by the same command line asks nobody whom only the folder names.
  expect(await run(["check", log], {}, false)).toMatchObject({ code: 2, err: expect.stringContaining("names another witness than Headless Oracle's") });
}, 20_000);

describe("--no-limits", () => {
  it("reads what a check stops at otherwise; the text names it, and `evidence` tells the owner", async () => {
    writeFileSync(log, lines(2, 1));
    await run([log]);
    const id = (await run(["id", log])).out.trim();
    await run(["receipt", log, "1"], { out: join(root, "r.json") }, false);
    const good = readFileSync(proofFileFor(log), "utf8");
    // A kind of line that a later version may write.
    writeFileSync(proofFileFor(log), `${good}{"type":"later/1","x":"${"y".repeat(1 << 20)}"}\n`);
    expect(await run(["check", log], { id })).toMatchObject({ code: 4, first: expect.stringMatching(/^NOT CHECKED: ".*" has more than 1 MB in line \d+\. .*--no-limits\.$/) });
    expect((await run(["check", log], { id, "no-limits": true })).code).toBe(0);
    const verify = { receipts: proofFileFor(log) };
    expect((await run(["verify", join(root, "r.json")], verify)).code).toBe(4);
    expect((await run(["verify", join(root, "r.json")], { ...verify, "no-limits": true })).code).toBe(0);
    const e = await run(["evidence", log], {}, false);
    expect(e).toMatchObject({ code: 0, err: expect.stringMatching(/has more than 1 MB in line \d+\. A check stops there unless whoever checks adds --no-limits: tell them so\./) });
    writeFileSync(proofFileFor(log), good);
    expect((await run(["evidence", log], {}, false)).err).not.toContain("--no-limits");

    // Lines that repeat all day pack to almost nothing.
    writeFileSync(log, "x\n".repeat(1_100_000));
    writeFileSync(`${log}.1.gz`, gzipSync(readFileSync(log)));
    rmSync(proofFileFor(log));
    rmSync(stateDirFor(log), { recursive: true });
    writeFileSync(log, "y\n");
    const made = await run([log], { rotated: `${log}.1.gz` });
    expect(made.code).toBe(0);
    const packed = (await run(["id", log])).out.trim();
    expect(await run(["check", `${log}.1.gz`, log], { id: packed })).toMatchObject({ code: 4, first: expect.stringContaining("entries, too many for a file of its size. A check stops there") });
    expect(await run(["check", `${log}.1.gz`, log], { id: packed, "no-limits": true })).toMatchObject({ code: 0, first: "UNCHANGED: entries 1 to 1100001 are what the witness saw." });
    expect((await run(["evidence", log], {}, false)).err).toContain("too many for a file of its size. A check stops there unless whoever checks adds --no-limits");
  }, 170_000);
});

it("each limit of the witness has a plain reason of its own", () => {
  // The names as headless-oracle-v5 serves them (WITNESS_LIMITS).
  const limits = ["log_key", "address", "network", "new_keys_per_address", "new_keys_per_network", "new_keys", "recent_keys", "all_free"];
  const texts = limits.map((limit) => explain({ ok: false, error: "quota_exceeded", limit, waitMs: 3_600_000 }));
  expect(new Set(texts).size).toBe(limits.length);
  for (const t of texts) expect(t).toMatch(/starts again at .*The entries are safe in the log, and the next receipt covers them\./);
  expect(texts[2]).toContain("the network that this address belongs to");
  expect(texts[6]).toContain("known for only a few days");
  // One that this version doesn't know is still said to be a limit.
  expect(explain({ ok: false, error: "quota_exceeded", limit: "later" })).toContain("allowance");
});
