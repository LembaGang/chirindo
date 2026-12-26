// examples/witness-details: personal details in a side file, their salted hash in the log.
// Forgetting them leaves the log unchanged, and nothing left tells what they were.

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, beforeEach, expect, it } from "vitest";
import { startReferenceWitness, type RunningWitness } from "../src/reference-witness/node.js";
import { runWitnessCli } from "../src/witness-log/command.js";

const script = resolve(import.meta.dirname, "..", "examples", "witness-details", "details.mjs");
let dir: string;
let rw: RunningWitness;
beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), "wd-"));
  rw = await startReferenceWitness({ dir: join(dir, "witness"), name: "witness.test" });
});
afterEach(async () => {
  await rw.close();
  rmSync(dir, { recursive: true, force: true });
});

it("add, check and forget as its README says", async () => {
  const side = join(dir, "details.ndjson");
  const log = join(dir, "agent.log");
  const node = (...a: string[]) => spawnSync(process.execPath, [script, ...a], { encoding: "utf8" });
  const chirindo = async (positional: string[], stdin = "", json = false) => {
    let out = "";
    const code = await runWitnessCli({ positional, flags: new Map<string, string | true>([["witness", rw.url], ["witness-key", rw.publicKeyHex], ["witness-name", "witness.test"], ...(json ? [["json", true] as [string, true]] : [])]) }, { out: (t) => void (out += t), err: () => {}, stdin: () => Buffer.from(stdin), stopped: () => new Promise(() => {}) });
    return { code, out };
  };
  for (const name of ["Jane Doe", "Zoë \u{1f600}"]) {
    const added = node("add", side, '{"refund":"R-1042","amount":"49.00"}', JSON.stringify({ name }));
    expect(added.status).toBe(0);
    expect((await chirindo(["record", log, "-"], added.stdout)).code).toBe(0);
  }
  const text = readFileSync(log, "utf8");
  const rows = readFileSync(side, "utf8").trim().split("\n").map((l) => JSON.parse(l) as { id: string; salt: string; details: string });
  for (const r of rows) for (const secret of [r.salt, "Jane", "Zoë"]) expect(text).not.toContain(secret);
  expect(node("check", side, log)).toMatchObject({ status: 0, stdout: rows.map((r) => `RIGHT ${r.id}\n`).join("") });
  writeFileSync(side, readFileSync(side, "utf8").replace("Jane", "Joan"));
  expect(node("check", side, log)).toMatchObject({ status: 1, stdout: `WRONG ${rows[0]!.id}\nRIGHT ${rows[1]!.id}\n` });

  expect(node("forget", side, rows[0]!.id)).toMatchObject({ status: 0, stdout: `FORGOTTEN ${rows[0]!.id}\n` });
  expect(node("check", side, log)).toMatchObject({ status: 0, stdout: `FORGOTTEN ${rows[0]!.id}\nRIGHT ${rows[1]!.id}\n` });
  expect(readdirSync(dir).filter((f) => f.startsWith("details"))).toEqual(["details.ndjson"]);
  expect(readFileSync(side, "utf8")).not.toContain(rows[0]!.salt);
  expect(readFileSync(log, "utf8")).toBe(text);
  expect((await chirindo(["check", log])).out).toMatch(/^UNCHANGED: entries 1 to 2 are what the witness saw\./);
  expect((await chirindo(["check", log])).code).toBe(0);
  expect(node("forget", side, rows[0]!.id).stdout).toBe(`not there: ${rows[0]!.id}\n`);
  expect(node("add", side).status).toBe(2);
});
