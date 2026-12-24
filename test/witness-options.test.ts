// Whatever somebody gives a command is used, or the command refuses and says so. For every
// option of every command: a value that is wrong, that can't count here, that is missing, or
// that is given twice never ends with exit 0 and no word about it.

import { appendFileSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { startReferenceWitness } from "../src/reference-witness/node.js";
import { WITNESS_BOOLEAN_FLAGS, runWitnessCli } from "../src/witness-log/command.js";
import { LogWriter, openWitnessedLog } from "../src/witness-log/log.js";
import { runWitnessMcp } from "../src/witness-log/mcp.js";
import { proofFileFor } from "../src/witness-log/prooffile.js";
import { stateDirFor } from "../src/witness-log/state.js";

vi.setConfig({ testTimeout: 60_000 });
let dir: string;
let rw: Awaited<ReturnType<typeof startReferenceWitness>>;
let own: string[];
// Set up once: a rotated log, one with a recovery key, an older log and the one after it.
let log: string;
let id: string;
let other: string;
let keyed: string;
let old: string;
let next: string;
const OPEN = "a".repeat(64);

// As the command line gives them (src/cli.ts).
async function run(...argv: string[]): Promise<{ code: number; out: string; err: string; said: string }> {
  const flags = new Map<string, string | true>();
  const multi = new Map<string, string[]>();
  const positional: string[] = [];
  const passthrough: string[] = [];
  const put = (f: string, v: string): void => void (flags.set(f, v), multi.set(f, [...(multi.get(f) ?? []), v]));
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--") {
      passthrough.push(...argv.slice(i + 1));
      break;
    }
    const eq = a.indexOf("=");
    if (!a.startsWith("--")) positional.push(a);
    else if (eq > 0) put(a.slice(2, eq), a.slice(eq + 1));
    else if (([...WITNESS_BOOLEAN_FLAGS, "json"] as string[]).includes(a.slice(2)) || argv[i + 1] === undefined || argv[i + 1]!.startsWith("--")) flags.set(a.slice(2), true);
    else put(a.slice(2), argv[++i]!);
  }
  let out = "";
  let err = "";
  const code = await runWitnessCli({ positional, flags, multi, passthrough }, { out: (t) => void (out += t), err: (t) => void (err += t), stdin: () => Buffer.alloc(0), stopped: () => Promise.resolve() });
  return { code, out, err, said: out + err };
}
const lines = (a: number, b: number): string => Array.from({ length: b - a + 1 }, (_, i) => `{"n":${a + i}}\n`).join("");

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "wop-"));
  rw = await startReferenceWitness({ name: "witness.test" });
  own = ["--witness", rw.url, "--witness-key", rw.publicKeyHex, "--witness-name", "witness.test"];
  const make = async (name: string, text: string, ...more: string[]): Promise<string> => {
    mkdirSync(join(dir, name));
    const p = join(dir, name, "agent.log");
    writeFileSync(p, text);
    expect((await run(p, ...own, ...more)).code).toBe(0);
    return p;
  };
  log = await make("log", lines(1, 3));
  renameSync(log, `${log}.1`);
  writeFileSync(log, lines(4, 6));
  expect((await run(log, ...own)).code).toBe(0);
  id = (await run("id", log)).out.trim();
  other = await make("other", lines(1, 6));
  keyed = await make("keyed", lines(1, 3), "--recovery-key", join(dir, "recovery.json"));
  old = await make("old", lines(1, 3));
  next = join(dir, "old", "next.log");
  expect((await run("successor", old, next, ...own)).code).toBe(0);
  await run("receipt", log, "4", "--out", join(dir, "r4.json"));
  writeFileSync(join(dir, "empty"), "");
  writeFileSync(join(dir, "notes"), "my notes\n");
});
afterAll(async () => {
  await rw.close();
  rmSync(dir, { recursive: true, force: true });
});

const COMMANDS = (): Record<string, { base: string[]; flags: string[]; witness?: false }> => ({
  "": { base: [log], flags: ["follow", "rotated", "id", "log-name", "recovery-key"] },
  record: { base: ["record", log, "{}"], flags: ["id", "log-name", "recovery-key"] },
  receipt: { base: ["receipt", log, "4"], flags: ["out", "sealed"] },
  check: { base: ["check", `${log}.1`, log], flags: ["id", "receipts", "reading-key", "before", "from", "through", "no-limits", "json", "bitcoin", "offline", "max-age"] },
  erase: { base: ["erase", log, "4"], flags: ["reason", "rotated", "yes"] },
  evidence: { base: ["evidence", log], flags: ["out"] },
  successor: { base: ["successor", log, join(dir, "new.log")], flags: ["lost-key", "overtaken", "recovery-key"] },
  keepers: { base: ["keepers", `${log}.1`, log], flags: ["id", "receipts", "trustnotch", "trustnotch-account", "no-limits", "json"] },
  verify: { base: ["verify", join(dir, "r4.json")], flags: ["entry", "receipts", "no-limits", "json", "bitcoin", "offline"] },
  batches: { base: ["batches", log], flags: ["json"] },
  id: { base: ["id", log], flags: ["reading-key", "whole", "log-name", "recovery-key"] },
  mcp: { base: ["mcp", log], flags: ["log-name", "recovery-key"] },
});
const KEYS = ["witness", "witness-key", "witness-name", "witness-next-key"];

describe("the shape of what is given", () => {
  it("no option of any command passes without its value, with one that it doesn't take, twice, or under another command", async () => {
    const all = COMMANDS();
    const every = [...new Set(Object.values(all).flatMap((c) => c.flags))];
    const booleans: string[] = [...WITNESS_BOOLEAN_FLAGS, "json"];
    let tried = 0;
    const refused = async (f: string, ...argv: string[]): Promise<void> => {
      const r = await run(...argv);
      tried++;
      expect(r, argv.join(" ")).toMatchObject({ code: 2, out: expect.not.stringMatching(/^UNCHANGED/) });
      expect(r.said, argv.join(" ")).toContain(`--${f}`);
    };
    for (const [name, { base, flags }] of Object.entries(all)) {
      for (const f of [...flags, ...KEYS]) {
        if (booleans.includes(f)) {
          for (const v of ["yes", "", "true", "false"]) await refused(f, ...base, `--${f}=${v}`);
          continue;
        }
        if (name === "id" && f === "reading-key") continue;
        await refused(f, ...base, `--${f}`);
        await refused(f, ...base, `--${f}=`);
        if (!["rotated", "before"].includes(f)) await refused(f, ...base, `--${f}`, "x", `--${f}`, "y");
        else await refused(f, ...base, `--${f}`, "x", `--${f}=`);
      }
      for (const f of every.filter((x) => !flags.includes(x))) await refused(f, ...base, ...(booleans.includes(f) ? [`--${f}`] : [`--${f}`, "x"]));
      expect(await run(...base, "--", "more"), name).toMatchObject({ code: 2, said: expect.stringContaining('"more"') });
    }
    expect(tried).toBeGreaterThan(200);
    expect(existsSync(join(dir, "new.log"))).toBe(false);
  });
});

// Each ends with a code that isn't 0, and names the option or what was given.
describe("values that are wrong, or that can't count here", () => {
  const NOWHERE = (): string => join(dir, "nosuchfile");
  const CASES = (): Record<string, [string[], number, RegExp][]> => ({
    "one receipt, or --follow": [
      [[log, "--rotated", NOWHERE()], 2, /nosuchfile/],
      [[log, "--rotated", log], 2, /current file/],
      [[log, "--rotated", join(dir, "notes")], 2, /--rotated/],
      [[log, "--rotated", `${other}`], 2, /--rotated/],
      [[log, "--id", OPEN], 4, /--id/],
      [[log, "--log-name", "x"], 2, /--log-name/],
      [[log, "--recovery-key", join(dir, "k1.json")], 2, /--recovery-key/],
      [[keyed, "--recovery-key", join(dir, "notes")], 2, /notes/],
      [[log, "--witness", "http://127.0.0.1:9", "--witness-key", OPEN], 2, /keeps its witness/],
      [[log, "--witness", rw.url, "--witness-key", OPEN, "--witness-name", "witness.test"], 2, /witness signs under the key/],
      [[log, ...own, "--witness-next-key", `sha256:${OPEN}`], 2, /--witness-next-key/],
      [[log, "--follow", "--id", OPEN], 4, /--id/],
    ],
    record: [
      [["record", log, "{}", "--id", OPEN], 4, /--id/],
      [["record", log, "{}", "--log-name", "x"], 2, /--log-name/],
      [["record", log, "{}", "--recovery-key", join(dir, "k2.json")], 2, /--recovery-key/],
      [["record", proofFileFor(log), "{}"], 2, /proof file/],
      [["record", join(stateDirFor(log), "key.json"), "{}"], 2, /private folder/],
    ],
    receipt: [
      [["receipt", log, "4", "--witness", "http://127.0.0.1:9", "--witness-key", OPEN], 2, /witness/],
      [["receipt", log, "4", "--out", join(NOWHERE(), "x")], 2, /nosuchfile/],
    ],
    evidence: [[["evidence", log, ...own.slice(0, 2), "--witness-key", OPEN, "--witness-name", "witness.test"], 2, /key/]],
    id: [
      [["id", log, "--recovery-key", join(dir, "k3.json")], 2, /--recovery-key/],
      [["id", log, "--log-name", "x"], 2, /--log-name/],
      [["id", log, "--reading-key", other], 2, /--reading-key/],
      [["id", log, "--whole"], 2, /--whole/],
      [["id", log, "--witness", "http://127.0.0.1:9", "--witness-key", OPEN], 2, /witness/],
    ],
    check: [
      [["check", `${log}.1`, log, "--before", NOWHERE()], 2, /nosuchfile/],
      [["check", `${log}.1`, log, "--before", join(dir, "notes")], 2, /no proof file beside .*notes/],
      [["check", `${log}.1`, log, "--before", other], 4, /names no log before it, .*That log alone reads: UNCHANGED: entries 1 to 6/],
      [["check", `${log}.1`, log, "--before", log], 4, /this very log/],
      [["check", next, "--before", other, "--before", old], 4, /as far as they name each other, are others/],
      [["check", log, "--from", "4", "--before", other], 4, /Entry 1 of this log, .* isn't in the files/],
      [["check", `${log}.1`, `${log}.1`, log], 2, /named twice/],
      [["check", `${log}.1`, log, "--from", "9"], 5, /--from 9/],
      [["check", `${log}.1`, log, "--through", "9"], 5, /--through 9/],
      [["check", `${log}.1`, log, "--from", "x"], 2, /--from/],
      [["check", `${log}.1`, log, "--through", "0"], 2, /--through/],
      [["check", `${log}.1`, log, "--id", "x"], 2, /log ID/],
      [["check", `${log}.1`, log, "--receipts", NOWHERE()], 2, /nosuchfile/],
      [["check", `${log}.1`, log, "--receipts", join(dir, "notes")], 4, /notes/],
      [["check", `${log}.1`, log, "--receipts", proofFileFor(other)], 6, /another log/],
      [["check", `${log}.1`, log, "--reading-key", OPEN], 6, /reading key/],
      [["check", `${log}.1`, log, "--reading-key", NOWHERE()], 2, /--reading-key/],
      [["check", `${log}.1`, log, "--max-age", "soon"], 2, /--max-age/],
      [["check", `${log}.1`, log, "--max-age", "1h", "--offline"], 2, /--offline/],
      ...["--receipts", "--reading-key", "--before", "--from", "--through"].map((f): [string[], number, RegExp] => [["check", `--id=${id}`, "--max-age", "24h", f, "3"], 2, new RegExp(`${f} goes with a log`)]),
      ...["--bitcoin", "--no-limits"].map((f): [string[], number, RegExp] => [["check", `--id=${id}`, "--max-age", "24h", f], 2, new RegExp(`${f} goes with a log`)]),
    ],
    keepers: [
      [["keepers", `${log}.1`, log, "--trustnotch", NOWHERE()], 2, /nosuchfile/],
      [["keepers", `${log}.1`, log, "--trustnotch", join(dir, "empty")], 5, /there is none in .*empty/],
      [["keepers", `${log}.1`, log, "--trustnotch-account", "x"], 5, /NOT TWO KEEPERS/],
      [["keepers", `${log}.1`, log, "--id", "x"], 2, /log ID/],
    ],
    verify: [
      [["verify", join(dir, "r4.json"), "--receipts", log], 2, /no log's proof file/],
      [["verify", join(dir, "r4.json"), "--receipts", proofFileFor(other)], 2, /another log/],
      [["verify", join(dir, "r4.json"), "--receipts", NOWHERE()], 2, /nosuchfile/],
      [["verify", join(dir, "r4.json"), "--entry", NOWHERE()], 2, /--entry/],
      [["verify", join(dir, "r4.json"), "--entry", join(dir, "empty")], 4, /none of the 0 entries/],
    ],
    batches: [[["batches", other, "--witness", "http://127.0.0.1:9", "--witness-key", OPEN], 3, /./]],
    erase: [
      [["erase", log, "4", "--reason", "because"], 2, /--reason/],
      [["erase", log, "4", "--rotated", NOWHERE()], 2, /nosuchfile/],
      [["erase", log, "4", "--rotated", other], 2, /holds none of entry 4/],
      [["erase", log, "4", "--witness", "http://127.0.0.1:9", "--witness-key", OPEN], 2, /witness/],
    ],
    successor: [
      [["successor", log, join(dir, "new.log"), "--lost-key", "--overtaken"], 2, /choose one/],
      [["successor", keyed, join(dir, "new.log"), "--recovery-key", NOWHERE()], 2, /nosuchfile/],
      [["successor", log, `${log}.9`], 2, /rotation/],
      [["successor", log, proofFileFor(other)], 2, /./],
      [["successor", log, join(dir, "notes")], 2, /isn't empty/],
    ],
    mcp: [[["mcp", "--recovery-key", join(dir, "k4.json")], 2, /--recovery-key/]],
  });
  for (const name of ["one receipt, or --follow", "record", "receipt", "evidence", "id", "check", "keepers", "verify", "batches", "erase", "successor", "mcp"]) {
    it(name, async () => {
      for (const [argv, code, why] of CASES()[name]!) {
        const named = argv.includes("--witness") || ["receipt", "evidence", "id", "erase", "mcp"].includes(argv[0]!) ? [] : own;
        const before = readFileSync(proofFileFor(log), "utf8");
        const r = await run(...argv, ...named);
        expect(r, argv.join(" ")).toMatchObject({ code });
        expect(r.said, argv.join(" ")).toMatch(why);
        expect(readFileSync(proofFileFor(log), "utf8"), argv.join(" ")).toBe(before);
      }
      for (const k of ["k1", "k2", "k3", "k4"]) expect(existsSync(join(dir, `${k}.json`))).toBe(false);
    });
  }

  it("the same ones that are right are taken: the older log that is named, a key, a pledge", async () => {
    const r = await run("check", next, "--before", old, ...own);
    expect(r).toMatchObject({ code: 5, out: expect.stringContaining("NOT CONFIRMED") });
    expect(r.out).toContain('UNCHANGED, in the log before this one, "agent.log"');
    expect((await run("check", `${log}.1`, log, "--through", "3", ...own)).code).toBe(0);
    expect((await run("check", `${log}.1`, log, `--id=${id}`, "--from", "4", "--through", "6", ...own)).code).toBe(0);
    expect((await run("receipt", log, "4", ...own)).code).toBe(0);
    // The key's file is somewhere else by now, as it should be. A service's command stays as it is.
    renameSync(join(dir, "recovery.json"), join(dir, "elsewhere.json"));
    expect(await run(keyed, "--recovery-key", join(dir, "recovery.json"), ...own)).toMatchObject({ code: 0, err: expect.stringContaining("--recovery-key does nothing here") });
    expect((await run(keyed, "--recovery-key", join(dir, "elsewhere.json"), ...own)).code).toBe(0);
  });

  it("an older log that was changed is said, also when the newer one doesn't name it", async () => {
    const p = join(dir, "other", "copy.log");
    copyFileSync(other, p);
    copyFileSync(proofFileFor(other), proofFileFor(p));
    writeFileSync(p, readFileSync(p, "utf8").replace('"n":2', '"n":9'));
    const r = await run("check", `${log}.1`, log, "--before", p, "--json", ...own);
    expect(JSON.parse(r.out)).toMatchObject({ exit: 10, verdict: "CHANGED", text: expect.stringMatching(/^CHANGED, in "copy\.log", which --before names: Something in [^]*Apart from that: NOT CHECKED: "copy\.log", which --before names, .*That log alone reads: CHANGED/) });
  });

  it("while another process gets the receipts, what is given is compared all the same", async () => {
    const w = { url: rw.url, key: rw.publicKeyHex, name: "witness.test" };
    const l = await LogWriter.open({ path: log, witness: w });
    try {
      for (const [more, code, why] of [
        [["--id", OPEN], 4, /--id/],
        [["--log-name", "x"], 2, /--log-name/],
        [["--recovery-key", join(dir, "k5.json")], 2, /--recovery-key/],
        [["--rotated", `${log}.1`], 2, /--rotated/],
      ] as [string[], number, RegExp][]) {
        for (const follow of [[], ["--follow"]]) {
          const r = await run(log, ...follow, ...own, ...more);
          expect(r, more.join(" ")).toMatchObject({ code });
          expect(r.said).toMatch(why);
        }
      }
      const size = l.tree.size;
      await expect(openWitnessedLog(log, { witness: w, id: OPEN })).rejects.toThrow(/--id/);
      await expect(openWitnessedLog(log, { witness: w, recoveryKey: join(dir, "k5.json") })).rejects.toThrow(/recovery/);
      l.readNew(0);
      expect(l.tree.size).toBe(size);
    } finally {
      l.close();
    }
  });
});

describe("over MCP", () => {
  it("an argument that a tool doesn't have is refused, and nothing is recorded", async () => {
    const before = readFileSync(other, "utf8");
    const input = new PassThrough();
    let said = "";
    const output = new PassThrough().on("data", (c) => (said += c));
    const done = runWitnessMcp(other, { url: rw.url, key: rw.publicKeyHex, name: "witness.test" }, input, output);
    const calls: [string, unknown][] = [
      ["record_action", { action: "x", require: true }],
      ["record_action", ["x"]],
      ["record_action", {}],
      ["check_log", { id: "x" }],
      ["get_receipt", { entry: 1, sealed: true }],
      ["get_receipt", { entry: "1" }],
      ["get_receipt", {}],
      ["get_log_id", { log: "y" }],
      ["make_evidence", { out: "z" }],
    ];
    calls.forEach(([name, args], i) => input.write(JSON.stringify({ jsonrpc: "2.0", id: i, method: "tools/call", params: { name, arguments: args } }) + "\n"));
    input.end();
    await done;
    const answers = said.trim().split("\n").map((l) => JSON.parse(l) as { id: number; result: { isError?: boolean; content: { text: string }[] } });
    expect(answers.length).toBe(calls.length);
    for (const a of answers) expect(a.result, JSON.stringify(calls[a.id])).toMatchObject({ isError: true });
    expect(answers.find((a) => a.id === 3)!.result.content[0]!.text).toContain('check_log has no argument "id"');
    expect(readFileSync(other, "utf8")).toBe(before);
  });
});

describe("a file that somebody names for a command to write", () => {
  it("is never the log, its proof file, an older file of it, or one in a private folder", async () => {
    const e = join(dir, "evidence.witness");
    expect((await run("evidence", log, "--out", e)).code).toBe(0);
    const keep = [log, `${log}.1`, proofFileFor(log), proofFileFor(other), join(stateDirFor(log), "key.json"), join(stateDirFor(other), "state.json"), join(dir, "elsewhere.json"), join(dir, "notes")];
    appendFileSync(`${log}.2`, "");
    for (const cmd of [["receipt", log, "4"], ["evidence", log]]) {
      for (const f of [...keep, `${log}.2`, join(stateDirFor(log), "new"), cmd[0] === "receipt" ? e : join(dir, "r4.json")]) {
        if (cmd[0] === "evidence" && f === proofFileFor(log)) continue; // it is what that command keeps
        const was = existsSync(f) ? readFileSync(f, "utf8") : null;
        expect(await run(...cmd, "--out", f), `${cmd[0]} ${f}`).toMatchObject({ code: 2, err: expect.stringContaining("Choose another name.") });
        expect(existsSync(f) ? readFileSync(f, "utf8") : null).toBe(was);
      }
    }
    rmSync(`${log}.2`);
    // One that the same command wrote before is replaced.
    expect((await run("receipt", log, "5", "--out", join(dir, "r4.json"))).code).toBe(0);
    expect((await run("evidence", log, "--out", e)).code).toBe(0);
  });
  it("a new log is never one of these either, and the old one isn't ended first", async () => {
    const before = readFileSync(other, "utf8");
    writeFileSync(join(dir, "half"), "my notes");
    for (const f of [join(dir, "half"), join(dir, "notes"), `${other}.1`, proofFileFor(log), `${log}`, join(stateDirFor(other), "x.log")]) {
      expect((await run("successor", other, f, ...own)).code, f).toBe(2);
      expect(readFileSync(other, "utf8")).toBe(before);
    }
    expect(readFileSync(join(dir, "half"), "utf8")).toBe("my notes");
  });
});
