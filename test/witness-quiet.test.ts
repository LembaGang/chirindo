// `check --max-age`: whether a log's receipts still come, with the log and without it.

import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { MemoryWitnessStore, createReferenceWitness, generateWitnessJwk, importWitnessKey } from "../src/reference-witness/core.js";
import { serveHandler, startReferenceWitness, type RunningWitness } from "../src/reference-witness/node.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { readEvidence, proofFileFor } from "../src/witness-log/prooffile.js";

const WIT = "witness.test";
let dir: string;
let log: string;
let rw: RunningWitness;
beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), "wq-"));
  log = join(dir, "agent.log");
  rw = await startReferenceWitness({ dir: join(dir, "witness"), name: WIT });
});
afterEach(async () => {
  vi.useRealTimers();
  await rw.close();
  rmSync(dir, { recursive: true, force: true });
});
async function run(positional: string[], flags: Record<string, string | true> = {}): Promise<{ code: number; out: string; err: string; first: string }> {
  let out = "";
  let err = "";
  const code = await runWitnessCli({ positional, flags: new Map<string, string | true>([["witness", rw.url], ["witness-key", rw.publicKeyHex], ["witness-name", WIT], ...Object.entries(flags)]) }, { out: (t) => void (out += t), err: (t) => void (err += t), stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, out, err, first: (out || err).split("\n")[0]! };
}
const later = (hours: number): void => void vi.useFakeTimers({ now: Date.now() + hours * 3_600_000, toFake: ["Date"] });
const HOLDS = "The newest receipt covers entries 1 to 3. No log was given, so nothing was compared.";

it("without the log: exit 0 while receipts come, 9 when none came for longer, and nothing said of the entries", async () => {
  const id = (await run(["id", log])).out.trim();
  const ask = (age = "24h", more: Record<string, string | true> = {}) => run(["check"], { id, "max-age": age, ...more });
  expect(await ask()).toMatchObject({ code: 9, first: "QUIET: the witness holds no receipt for this log ID at all. Either nothing was ever logged, or no program watches the log, or the ID is wrong." });
  appendFileSync(log, "a\nb\nc\n");
  expect((await run([log])).code).toBe(0);
  const seen = readEvidence(proofFileFor(log), true).receipts[0]!["received_at"];
  const now = await ask();
  expect(now).toMatchObject({ code: 0, first: `NOT QUIET: the newest receipt is from ${seen}, 0 minutes ago.` });
  expect(now.out).toContain(HOLDS);
  expect(now.out).not.toContain("UNCHANGED");
  later(23.9);
  expect((await ask()).code).toBe(0);
  later(8);
  expect(await ask()).toMatchObject({ code: 9, first: `QUIET: no new entry was put on record for 31 hours: the newest receipt is from ${seen}. Either nothing was logged, or the program that gets the receipts stopped, or it got none: a free limit was used up, or the witness couldn't be reached.` });
  const json = JSON.parse((await ask("24h", { json: true })).out) as object;
  expect(json).toMatchObject({ exit: 9, quiet: true, verdict: "QUIET", coveredThrough: 3, lastSeen: seen });
  for (const f of ["receipts", "firstSeen", "missing"]) expect(json).not.toHaveProperty(f); // one receipt can't tell
  expect((await ask("2d")).code).toBe(0);
  expect(JSON.parse((await ask("2d", { json: true })).out)).toMatchObject({ exit: 0, quiet: false, verdict: "NOT QUIET" });
  expect((await ask("1800m")).code).toBe(9);
});

// CHANGED: it read the witness's whole list, 61 pages for 30,000 receipts, at every turn of a timer.
it("without the log it asks for one receipt, however many there are; an older witness gives its list, and the last one counts", async () => {
  const key = await importWitnessKey(await generateWitnessJwk());
  const handler = createReferenceWitness({ name: WIT, key, store: new MemoryWitnessStore(), pageSize: 2 });
  let old = false;
  const asked: string[] = [];
  const served = await serveHandler((req) => {
    const u = new URL(req.url);
    if (old) u.searchParams.delete("latest");
    if (req.method === "GET") asked.push(new URL(req.url).pathname.split("/").at(-1)! + (new URL(req.url).searchParams.get("latest") ?? ""));
    return handler(new Request(u, req));
  });
  try {
    const on = { witness: served.url, "witness-key": key.publicKeyHex };
    const id = (await run(["id", log], on)).out.trim();
    for (let i = 1; i <= 7; i++) {
      appendFileSync(log, `entry ${i}\n`);
      expect((await run([log], on)).code).toBe(0);
    }
    const seen = readEvidence(proofFileFor(log), true).receipts.at(-1)!["received_at"]!;
    asked.length = 0;
    const now = await run(["check"], { id, "max-age": "24h", ...on });
    expect(now).toMatchObject({ code: 0, first: `NOT QUIET: the newest receipt is from ${seen}, 0 minutes ago.` });
    expect(now.out).toContain("The newest receipt covers entries 1 to 7.");
    expect(asked).toEqual(["checkpoints1", "keys"]);
    old = true;
    asked.length = 0;
    expect((await run(["check"], { id, "max-age": "24h", ...on })).out).toBe(now.out);
    expect(asked).toEqual(["checkpoints1", "checkpoints", "checkpoints", "checkpoints", "keys"]);
    // Under another key the one receipt can't be used, and that is no silence.
    const other = await importWitnessKey(await generateWitnessJwk());
    expect(await run(["check"], { id, "max-age": "24h", ...on, "witness-key": other.publicKeyHex })).toMatchObject({ code: 4, out: expect.stringMatching(/^NOT CHECKED: the newest receipt can't be used: one from the witness for entries 1 to 7: /) });
  } finally {
    await served.close();
  }
});

it("with the log: QUIET comes first when nothing worse is wrong, and is said when something is", async () => {
  const id = (await run(["id", log])).out.trim();
  appendFileSync(log, "a\nb\nc\n");
  await run([log]);
  expect((await run(["check", log], { id, "max-age": "24h" })).code).toBe(0);
  later(30);
  const quiet = await run(["check", log], { id, "max-age": "24h" });
  expect(quiet.code).toBe(9);
  expect(quiet.out).toMatch(/^QUIET: no new entry was put on record for 30 hours: .*\nThis is the witness's answer: .*\nApart from that: UNCHANGED: entries 1 to 3 are what the witness saw\.\n/);
  appendFileSync(log, "d\n"); // entries that got no receipt: the program that gets them stopped
  expect(await run(["check", log], { id, "max-age": "24h" })).toMatchObject({ code: 9, out: expect.stringMatching(/^QUIET: .*\nThis is .*\nApart from that: UNCHANGED through entry 3 of 4\. 1 entry NOT COVERED/) });
  expect((await run(["check", log], { id })).code).toBe(5);
  writeFileSync(log, "a\nx\nc\n");
  const changed = await run(["check", log], { id, "max-age": "24h" });
  expect(changed).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED/) });
  expect(changed.out).toMatch(/\nApart from that: QUIET: no new entry/);
  expect(readFileSync(log, "utf8")).toBe("a\nx\nc\n");
});

it("asks for what it needs, and a witness that can't be reached is no silence", async () => {
  const id = (await run(["id", log])).out.trim();
  for (const age of ["24", "0h", "1w", "-1h", "h"]) expect(await run(["check"], { id, "max-age": age })).toMatchObject({ code: 2, err: expect.stringContaining("--max-age takes a time like 90m, 24h or 7d") });
  expect((await run(["check"], { "max-age": "24h" })).err).toContain("--id <log ID> --max-age 24h");
  expect((await run(["check"], { id })).code).toBe(2);
  expect((await run(["check", log], { id, "max-age": "1h", offline: true })).err).toContain("doesn't go with --offline");
  const { url } = rw;
  await rw.close();
  expect(await run(["check"], { id, "max-age": "1h" })).toMatchObject({ code: 3, first: expect.stringMatching(/^NOT CHECKED: the witness could not be asked/) });
  rw = await startReferenceWitness({ dir: join(dir, "witness"), port: Number(new URL(url).port) });
});
