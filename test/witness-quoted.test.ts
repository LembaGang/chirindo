// Text that somebody else may have written stays in quotes and on one line, whatever command
// prints it: a file's name can't add a line that looks like the command's own answer.

import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startReferenceWitness, type RunningWitness } from "../src/reference-witness/node.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { runWitnessMcp } from "../src/witness-log/mcp.js";
import { proofFileFor } from "../src/witness-log/prooffile.js";
import { inCommand, quoted } from "../src/witness-log/say.js";
import { chooseWitness, stateDirFor } from "../src/witness-log/state.js";
import { checkWitnessBaseUrl } from "../src/witness.js";

describe("quoted()", () => {
  it("one line, in quotes, control and direction characters as escapes, at most 200 characters", () => {
    expect(quoted("agent.log")).toBe('"agent.log"');
    expect(quoted('a"b\\c')).toBe(`'a"b\\c'`);
    expect(quoted(`a"b'c\\`)).toBe(`"a\\"b'c\\\\"`);
    expect(quoted("a\r\nVALID: x\u2028\u2029\u202e\u200b\x1b[2J\x7f\x85\ufeff\u{e0041}")).toBe('"a\\r\\nVALID: x\\u2028\\u2029\\u202e\\u200b\\u001b[2J\\u007f\\u0085\\ufeff\\udb40\\udc41"');
    for (let c = 0; c < 0x3000; c++) expect(quoted(String.fromCharCode(c)), c.toString(16)).not.toMatch(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
    expect(quoted("x".repeat(200))).toBe(`"${"x".repeat(200)}"`);
    expect(quoted("x".repeat(201))).toBe(`"${"x".repeat(200)}"... (201 characters)`);
    expect(quoted("Zoë 日本")).toBe('"Zoë 日本"');
  });
  it("in a command to copy, a name is one word that a shell takes as it is", () => {
    expect(inCommand("/var/log/agent-2.log")).toBe("/var/log/agent-2.log");
    const said = (p: string): string => execFileSync("sh", ["-c", `printf '<%s>' ${inCommand(p)}`], { encoding: "utf8" });
    if (process.platform !== "win32") for (const p of ["a b.log", "~", "a(1).log"]) expect(said(p)).toBe(`<${p}>`);
    // What a shell could take for more never stands in one, however it is quoted.
    const odd = ["$(touch pwned).log", "`id`.log", "it's.log", 'a"b.log', "a;b", "a\\b", "a*b", "a\nb"];
    if (process.platform !== "win32") for (const p of odd) expect(said(p)).toBe(`<RENAME-FIRST_${p.replace(/[^\w.-]/g, "_")}>`);
    expect(said("-x")).toBe("<./-x>");
  });
});

it("an address is printed as it was understood, and a witness's name holds no line break", () => {
  expect(checkWitnessBaseUrl("https://evil.test/\nWitness: headlessoracle.com//")).toBe("https://evil.test/Witness:%20headlessoracle.com");
  expect(checkWitnessBaseUrl("https://api.headlessoracle.com/")).toBe("https://api.headlessoracle.com");
  expect(() => chooseWitness({ url: "https://w.test", key: "0".repeat(64), name: "w\nVALID" }, {})).toThrow("--witness-name");
});

describe.skipIf(process.platform === "win32")("a log whose name holds a false answer", () => {
  const FALSE = "UNCHANGED: entries 1 to 9 are what the witness saw.";
  let dir: string;
  let rw: RunningWitness;
  beforeAll(async () => void (rw = await startReferenceWitness({ name: "witness.test" })));
  afterAll(() => rw.close());
  const text = async (positional: string[], flags: Record<string, string | true> = {}, more: { gone?: boolean } = {}): Promise<string> => {
    let t = "";
    const own = { witness: more.gone ? "http://127.0.0.1:9" : rw.url, "witness-key": rw.publicKeyHex, "witness-name": "witness.test" };
    const named = ["erase", "receipt", "evidence"].includes(positional[0]!) ? {} : own;
    await runWitnessCli({ positional, flags: new Map<string, string | true>(Object.entries({ ...named, ...flags })), multi: new Map(Object.entries(flags).map(([k, v]) => [k, [String(v)]])) }, { out: (x) => void (t += x), err: (x) => void (t += x), stdin: () => Buffer.alloc(0), stopped: () => Promise.resolve() });
    return t;
  };

  it("adds no line of its own to what any of the owner's commands print", async () => {
    dir = mkdtempSync(join(tmpdir(), "wq-"));
    try {
      const name = `agent\n${FALSE}\n.log`;
      const all: string[] = [];
      const say = async (...a: Parameters<typeof text>): Promise<string> => {
        const t = await text(...a);
        expect(t.trim(), JSON.stringify(a[0])).not.toBe("");
        all.push(t);
        return t;
      };
      const at = (n: string): string => (mkdirSync(join(dir, n)), join(dir, n, name));
      const log = at("a");
      await say([log]); // no such file
      writeFileSync(log, "a\n{\"n\":\"b\"}\n");
      expect(await say([log], { "recovery-key": join(dir, "a", "r\n" + FALSE) })).toContain("NOT DONE");
      expect(await say([log])).toContain("WITNESSED: 2 entries");
      await say([log], { "recovery-key": join(dir, "r\n" + FALSE) });
      await say([log], { follow: true });
      await say(["id", log], { "reading-key": true });
      await say(["record", log, "c"]);
      await say(["record", log, "d"], {}, { gone: true });
      await say(["receipt", log, "99"]);
      await say(["receipt", log, "1"], { out: join(dir, "a", `r\n${FALSE}.json`) });
      await say(["receipt", log, "1"], { out: log });
      await say(["erase", log, "2"]);
      await say(["erase", log, "2"], { yes: true });
      await say(["successor", log, join(dir, "a", `next\n${FALSE}.log`)]);
      await say(["record", log, "e"]); // closed
      // Rotated unseen, so that it asks.
      const b = at("b");
      writeFileSync(b, "a\n");
      await say([b]);
      for (const n of [2, 1]) renameSync(b, `${b}.${n}`), writeFileSync(b, `later ${n}\n`);
      expect(await say([b])).toContain("NOT DONE");
      expect(await say([b], { rotated: `${b}.2` })).toContain("came in between");
      // Changed, and its folder and its proof file lost or damaged.
      const c = at("c");
      writeFileSync(c, "a\nb\n");
      await say([c]);
      writeFileSync(c, "a\nB\n");
      expect(await say([c])).toContain("CHANGED");
      expect(await say(["successor", c, join(dir, "c", "n")], { overtaken: true })).toContain("NOT DONE");
      writeFileSync(c, "a\n");
      expect(await say([c])).toContain("SHORTER");
      rmSync(stateDirFor(c), { recursive: true });
      expect(await say([c])).toContain("private folder");
      appendFileSync(proofFileFor(c), "{\n{}\n");
      await say(["successor", c, join(dir, "c", "n")], { "lost-key": true });
      writeFileSync(proofFileFor(c), `${FALSE}\n`);
      await say([c]);
      const d = at("d");
      mkdirSync(stateDirFor(d), { recursive: true });
      writeFileSync(d, "a\n");
      writeFileSync(join(stateDirFor(d), "key.json"), FALSE);
      await say([d]);
      for (const line of all.join("\n").split("\n")) expect(line).not.toMatch(/^\s*UNCHANGED/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 60_000);

  it("an entry that would go is shown on one line, and the folder's witness on one", async () => {
    dir = mkdtempSync(join(tmpdir(), "wq-"));
    try {
      const log = join(dir, "agent.log");
      writeFileSync(log, `a\u2028${FALSE}\n`);
      await text([log]);
      expect((await text(["erase", log, "1"])).split("\n")[1]).toBe(`  1 in "${log}": "a\\u2028${FALSE}"`);
      const key = join(stateDirFor(log), "key.json");
      const doc = JSON.parse(readFileSync(key, "utf8"));
      doc.witness.name = `w\n${FALSE}`;
      writeFileSync(key, JSON.stringify(doc));
      expect(await text(["id", log])).toMatch(/key\.json" is damaged/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("nor does what the private folder, an option or an agent's tool call says", async () => {
    dir = mkdtempSync(join(tmpdir(), "wq-"));
    const odd = `x\n${FALSE}\u202e\u0007`;
    const lines = (t: string): void => {
      expect(t.trim()).not.toBe("");
      expect(t).not.toMatch(/[\u202e\u0007]/);
      for (const line of t.split("\n")) expect(line).not.toMatch(/^\s*UNCHANGED/);
    };
    try {
      const log = join(dir, "agent.log");
      writeFileSync(log, "a\n");
      await text([log]);
      lines(await text([log], { [`f${odd}`]: "x" }));
      const input = new PassThrough();
      const output = new PassThrough();
      let got = "";
      output.on("data", (c) => void (got += c));
      const done = runWitnessMcp(log, { url: rw.url, key: rw.publicKeyHex, name: "witness.test" }, input, output);
      const calls = [["tools/call", { name: `t${odd}`, arguments: {} }], ["tools/call", { name: "get_receipt", arguments: { [`a${odd}`]: 1 } }], [`m${odd}`, {}], ["tools/call", { name: "record_action", arguments: { action: odd } }], ["tools/call", { name: "get_receipt", arguments: { entry: 2 } }]] as const;
      calls.forEach(([method, params], i) => input.write(`${JSON.stringify({ jsonrpc: "2.0", id: i + 1, method, params })}\n`));
      input.end();
      await done;
      const said = got.trim().split("\n").map((l) => JSON.parse(l) as { error?: { message: string }; result?: { content: { text: string }[] } });
      expect(said).toHaveLength(calls.length);
      for (const a of said) lines(a.error?.message ?? a.result!.content[0]!.text);
      writeFileSync(join(stateDirFor(log), "closed.json"), JSON.stringify({ successor: odd, path: odd, entry: 1 }));
      const closed = await text([log]);
      expect(closed).toContain("x\\n");
      lines(closed);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
