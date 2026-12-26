// Whoever runs a command, root with sudo for example: every file of a log stays with the user it
// belongs to and keeps its mode, and somebody who can't keep them so is told whose they are
// before anything is changed.

import { spawn } from "node:child_process";
import { chmodSync, chownSync, existsSync, lchownSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { startReferenceWitness } from "../src/reference-witness/node.js";
import { stateDirFor } from "../src/witness-log/state.js";
import { CLI_ENTRY, TSX_LOADER_URL } from "./helpers.js";

const ROOT = process.getuid?.() === 0;
const AGENT = 65_534;
const OTHER = 65_533;
let w: Awaited<ReturnType<typeof startReferenceWitness>>;
let root: string;
let dir: string;
let log: string;
beforeAll(async () => {
  w = await startReferenceWitness({ keyId: "w1" });
  root = mkdtempSync(join(tmpdir(), "own-"));
  chmodSync(root, 0o755);
});
afterAll(async () => {
  await w.close();
  rmSync(root, { recursive: true, force: true });
});
beforeEach(() => {
  dir = mkdtempSync(join(root, "t-"));
  if (ROOT) chownSync(dir, AGENT, AGENT);
  chmodSync(dir, 0o755);
  log = join(dir, "agent.log");
});

// The command as a process of this user; undefined: of whoever runs the tests.
function as(uid: number | undefined, ...args: string[]): Promise<{ code: number | null; text: string }> {
  return new Promise((done) => {
    const c = spawn(process.execPath, ["--import", TSX_LOADER_URL, CLI_ENTRY, "witness", ...args, "--witness", w.url, "--witness-key", w.publicKeyHex, "--witness-name", w.name], { cwd: root, stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, TSX_DISABLE_CACHE: "1", HOME: root }, ...(uid === undefined ? {} : { uid, gid: uid }) });
    let text = "";
    for (const s of [c.stdout, c.stderr]) s.on("data", (d) => (text += d));
    c.on("close", (code) => done({ code, text }));
  });
}
const put = (path: string, text: string): void => {
  writeFileSync(path, text);
  if (ROOT) chownSync(path, AGENT, AGENT);
};
// Everything under a folder, with its owner and mode.
const all = (at: string): Record<string, string> => Object.fromEntries(readdirSync(at, { recursive: true }).map(String).sort().map((f) => [f, ((s) => `${s.uid}:${s.gid} ${(s.mode & 0o777).toString(8)}`)(lstatSync(join(at, f)))]));
const notAgents = (): string[] => Object.entries(all(dir)).filter(([, o]) => !o.startsWith(`${AGENT}:${AGENT} `)).map(([f]) => f);

describe.runIf(ROOT)("root runs a command on the log of another user", () => {
  // In this order: later ones go on from what the earlier ones have left.
  const COMMANDS: [string, () => string[], (() => void)?][] = [
    ["a plain run", () => [log], () => put(log, "one\ntwo\nthree\n")],
    ["record", () => ["record", log, "four"]],
    ["id", () => ["id", log]],
    ["evidence", () => ["evidence", log]],
    ["a run after the proof file was lost", () => [log], () => rmSync(`${log}.witness`)],
    ["a run after a rotation that made no new file", () => [log], () => renameSync(log, `${log}.1`)],
    ["record after one", () => ["record", log, "five"], () => (renameSync(`${log}.1`, `${log}.2`), renameSync(log, `${log}.1`))],
  ];
  it("nothing in the folder is root's afterwards, and the log's own program goes on", async () => {
    put(log, "one\ntwo\n");
    expect((await as(AGENT, log)).code).toBe(0);
    for (const [what, args, before] of COMMANDS) {
      before?.();
      const r = await as(undefined, ...args());
      expect([what, r.code, r.code === 0 ? "" : r.text]).toEqual([what, 0, ""]);
      expect([what, notAgents()]).toEqual([what, []]);
      const own = await as(AGENT, "record", log, `after ${what}`);
      expect([what, own.code, own.code === 0 ? "" : own.text]).toEqual([what, 0, ""]);
    }
  }, 120_000);

  it("the very first command on it is root's: what that makes is the user's too, and so is a log that record or --follow makes", async () => {
    for (const first of [["id"], ["record", "one"], []]) {
      dir = mkdtempSync(join(root, "t-"));
      chownSync(dir, AGENT, AGENT);
      log = join(dir, "agent.log");
      if (first.length === 0) put(log, "one\n");
      expect((await as(undefined, ...first.slice(0, 1), log, ...first.slice(1))).code).toBe(0);
      expect(notAgents()).toEqual([]);
      expect(await as(AGENT, "record", log, "two")).toMatchObject({ code: 0 });
    }
    // The log's owner counts, where the folder is somebody else's.
    dir = mkdtempSync(join(root, "t-"));
    log = join(dir, "agent.log");
    chmodSync(dir, 0o755);
    put(log, "one\n");
    expect((await as(undefined, log)).code).toBe(0);
    expect(notAgents()).toEqual([]);
    expect(await as(AGENT, "record", log, "two")).toMatchObject({ code: 0 });
  }, 60_000);

  it("the new log that successor makes belongs to the old one's user, with the old one's mode", async () => {
    for (const how of [[], ["--lost-key"]]) {
      const old = join(dir, `old${how.length}.log`);
      const next = join(dir, `new${how.length}.log`);
      put(old, "one\n");
      chmodSync(old, 0o640);
      expect((await as(AGENT, old)).code).toBe(0);
      if (how.length > 0) rmSync(stateDirFor(old), { recursive: true });
      const r = await as(undefined, "successor", ...how, old, next);
      expect([r.code, r.code === 0 ? "" : r.text]).toEqual([0, ""]);
      expect(notAgents()).toEqual([]);
      expect(statSync(next).mode & 0o777).toBe(0o640);
      expect((await as(AGENT, "record", next, "on it goes")).code).toBe(0);
    }
    // A link to nowhere says nothing of whose file is meant.
    const old = join(dir, "old0.log.2");
    put(old, "one\n");
    expect((await as(AGENT, old)).code).toBe(0);
    symlinkSync(join(dir, "nowhere.log"), join(dir, "linked.log"));
    expect(await as(undefined, "successor", old, join(dir, "linked.log"))).toMatchObject({ code: 2, text: expect.stringContaining("is a link to a file that isn't there. Make that file first, empty and for the user who will write it.") });
    expect([readFileSync(old, "utf8"), existsSync(join(dir, "nowhere.log"))]).toEqual(["one\n", false]);
  }, 60_000);

  it("a --follow of root's beside it leaves the agent its files too, also when it is killed", async () => {
    put(log, "one\n");
    expect((await as(AGENT, log)).code).toBe(0);
    const c = spawn(process.execPath, ["--import", TSX_LOADER_URL, CLI_ENTRY, "witness", log, "--follow", "--witness", w.url, "--witness-key", w.publicKeyHex, "--witness-name", w.name], { stdio: ["ignore", "pipe", "pipe"] });
    let text = "";
    c.stdout.on("data", (d) => (text += d));
    await expect.poll(() => text, { timeout: 15_000 }).toContain("Watching");
    expect(notAgents()).toEqual([]);
    expect(await as(AGENT, "record", log, "two")).toMatchObject({ code: 0 }); // it writes, and root's process asks
    c.kill("SIGKILL");
    await new Promise((r) => c.on("exit", r));
    expect(notAgents()).toEqual([]);
    expect(await as(AGENT, "record", log, "three")).toMatchObject({ code: 0 });
  }, 60_000);
});

describe.runIf(ROOT)("a user who can't write a log's files", () => {
  const said = (r: { text: string }): string => r.text.replaceAll(dir, "");
  it("is refused before anything is changed, and told whose they are", async () => {
    put(log, "one\n");
    expect((await as(AGENT, log)).code).toBe(0);
    chmodSync(log, 0o666);
    for (const open of [false, true]) {
      // Even where it may look into the folder, and write there: what it left would be its own.
      if (open) for (const f of readdirSync(dir, { recursive: true }).map(String)) chmodSync(join(dir, f), statSync(join(dir, f)).isDirectory() ? 0o777 : 0o666);
      if (open) chmodSync(dir, 0o777);
      const before = JSON.stringify([all(dir), readFileSync(log, "utf8")]);
      for (const args of [[log], [log, "--follow"], ["record", log, "x"], ["successor", log, join(dir, "b.log")], ...(open ? [] : [["id", log], ["receipt", log, "1"], ["evidence", log], ["batches", log]])]) {
        const r = await as(OTHER, ...args);
        expect([args[0]!.replace(dir, ""), r.code, said(r)]).toEqual([args[0]!.replace(dir, ""), 2, expect.stringMatching(/^NOT DONE: "[^"]*" belongs to the user (number 65534|"[^"]+" \(65534\)), and this runs as (number 65533|"[^"]+" \(65533\)), who .*\. Nothing was changed or sent\. Run it as the user that the log's files belong to, for example with: sudo -u /)]);
        if (args[0] === "record") expect(said(r)).toContain("\nNOT RECORDED: the entry was not written to the log.");
        expect(said(r)).not.toMatch(/no witness yet|Another process|backup/);
        expect(JSON.stringify([all(dir), readFileSync(log, "utf8")])).toBe(before);
      }
    }
    // Whoever only checks needs none of it.
    chmodSync(join(dir, ".witness"), 0o700);
    expect((await as(OTHER, "check", log)).code).toBe(0);
  }, 120_000);

  it("a log that it may only read: nothing is written, and that is said", async () => {
    put(log, "one\n");
    const own = join(dir, "link");
    mkdirSync(own);
    chownSync(own, OTHER, OTHER);
    symlinkSync(log, join(own, "agent.log"));
    lchownSync(join(own, "agent.log"), OTHER, OTHER);
    expect((await as(OTHER, join(own, "agent.log"))).code).toBe(0); // a set-up of its own, by a link
    const before = readFileSync(join(own, "agent.log.witness"), "utf8");
    for (const args of [["record", join(own, "agent.log"), "x"], ["successor", join(own, "agent.log"), join(own, "b.log")]]) expect(await as(OTHER, ...args)).toMatchObject({ code: 2, text: expect.stringMatching(/agent\.log" belongs to the user .*who may not write it\. Nothing was changed or sent/) });
    expect([readFileSync(log, "utf8"), readFileSync(join(own, "agent.log.witness"), "utf8"), existsSync(join(own, "b.log"))]).toEqual(["one\n", before, false]);
    // Root can, and both users keep what is theirs.
    expect((await as(undefined, "record", join(own, "agent.log"), "x")).code).toBe(0);
    expect(statSync(log).uid).toBe(AGENT);
    expect([...new Set(Object.values(all(own)).map((o) => o.split(" ")[0]))]).toEqual([`${OTHER}:${OTHER}`]);
    expect((await as(OTHER, join(own, "agent.log"))).code).toBe(0);
  }, 60_000);
});

it("a mode that the owner gave a file stays", async () => {
  put(log, "one\n");
  expect((await as(undefined, log)).code).toBe(0);
  const state = stateDirFor(log);
  for (const f of ["state.json", "pace.json", "leaves", "tree"]) chmodSync(join(state, f), 0o640);
  chmodSync(join(state, "key.json"), 0o400);
  chmodSync(`${log}.witness`, 0o644);
  expect((await as(undefined, "record", log, "two")).code).toBe(0);
  expect(Object.fromEntries(["state.json", "pace.json", "leaves", "tree", "key.json"].map((f) => [f, (statSync(join(state, f)).mode & 0o777).toString(8)]))).toEqual({ "state.json": "640", "pace.json": "640", leaves: "640", tree: "640", "key.json": "400" });
  expect((statSync(`${log}.witness`).mode & 0o777).toString(8)).toBe("644");
}, 30_000);
