// The right file comes back after another one stood in its place for a while: an older backup, to which
// the program wrote on. The log goes on when the witness itself signed for the file as it is, and only
// then: an entry that was changed before it had a receipt stays CHANGED.

import { appendFileSync, cpSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "vitest";
import { startReferenceWitness } from "../src/reference-witness/node.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { stateDirFor } from "../src/witness-log/state.js";
import { startFakeWitness } from "./witness-fake.js";
import { hurry } from "./witness-rotation-ways.js";

let root: string;
let w: Awaited<ReturnType<typeof startReferenceWitness>>;
let calm: () => void;
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wb-"));
  w = await startReferenceWitness({ keyId: "w1" });
  calm = hurry();
});
afterAll(async () => {
  calm();
  await w.close();
  rmSync(root, { recursive: true, force: true });
});

async function run(positional: string[], more: Record<string, string> = {}): Promise<{ code: number; text: string }> {
  let text = "";
  const say = (t: string): void => void (text += t);
  const flags = new Map<string, string>(Object.entries({ witness: w.url, "witness-key": w.publicKeyHex, "witness-name": w.name, ...more }));
  const code = await runWitnessCli({ positional, flags }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, text };
}
const hashes = (log: string): string => readFileSync(join(stateDirFor(log), "leaves"), "hex");

// Three entries on record and backed up, then five; the backup came back, and the program wrote on.
async function putBack(rotated = false): Promise<{ dir: string; log: string; id: string; right: string }> {
  const dir = join(mkdtempSync(join(root, "t-")), "logs");
  cpSync(mkdtempSync(join(root, "e-")), dir, { recursive: true });
  const log = join(dir, "agent.log");
  writeFileSync(log, "1\n2\n3\n");
  expect((await run([log])).code).toBe(0);
  const id = (await run(["id", log])).text.trim();
  cpSync(dir, `${dir}-backup`, { recursive: true, preserveTimestamps: true });
  appendFileSync(log, "4\n5\n");
  if (rotated) {
    renameSync(log, `${log}.1`);
    writeFileSync(log, "6\n");
  }
  expect((await run([log])).code).toBe(0);
  cpSync(dir, `${dir}-right`, { recursive: true });
  rmSync(dir, { recursive: true });
  cpSync(`${dir}-backup`, dir, { recursive: true });
  appendFileSync(log, "the program goes on\n");
  const r = await run([log]);
  expect(r).toMatchObject({ code: 10, text: expect.stringMatching(/^FORKED: .* If an older copy of the log is here, put the newest one in its place and run this again\./) });
  return { dir, log, id, right: `${dir}-right` };
}

it.each([["the newest file only", false], ["a rotated log", true]])("%s: put back, the log goes on with all its receipts", async (_, rotated) => {
  const { log, id, right } = await putBack(rotated);
  for (const f of rotated ? ["agent.log.1", "agent.log"] : ["agent.log"]) cpSync(join(right, f), join(log, "..", f));
  const files = rotated ? [`${log}.1`, log] : [log];
  const n = rotated ? 6 : 5;
  expect(await run([log])).toMatchObject({ code: 0, text: expect.stringMatching(new RegExp(`is what the witness signed for: its receipts fit entries 1 to ${n} as they are now\\. What was kept here of entry 4 and later came from another version of the file[^]*ALREADY WITNESSED: all ${n} entries`)) });
  expect(await run(["check", ...files], { id })).toMatchObject({ code: 0, text: expect.stringContaining(`entries 1 to ${n} are what the witness saw`) });
  expect((await run(["record", log, "more"])).code).toBe(0);
  expect((await run(["check", ...files], { id })).code).toBe(0);
});

it("record goes on in the same way, and so does successor", async () => {
  const one = await putBack();
  cpSync(join(one.right, "agent.log"), one.log);
  expect(await run(["record", one.log, "more"])).toMatchObject({ code: 0, text: expect.stringContaining('"entry":6') });
  const two = await putBack();
  cpSync(join(two.right, "agent.log"), two.log);
  expect((await run(["successor", two.log, `${two.log}-b`])).code).toBe(0);
});

it("a file that is right but for one entry stays CHANGED, and nothing kept here is replaced", async () => {
  const { log } = await putBack();
  const was = hashes(log);
  writeFileSync(log, "1\n2\n3\n4\nfive\n");
  expect(await run([log])).toMatchObject({ code: 10, text: expect.stringMatching(/^CHANGED: from entry 4 on/) });
  expect(hashes(log)).toBe(was);
});

it("an entry that was changed before it had a receipt stays CHANGED: the witness signed for nothing there", async () => {
  const f = await startFakeWitness();
  const own = { witness: f.url, "witness-key": f.opts.key, "witness-name": f.opts.name };
  try {
    const log = join(mkdtempSync(join(root, "t-")), "agent.log");
    writeFileSync(log, "1\n2\n3\n");
    expect((await run([log], own)).code).toBe(0);
    appendFileSync(log, "4\n");
    f.instead = (q) => (q.method === "POST" ? { status: 500, body: {} } : undefined);
    expect((await run([log], own)).code).toBe(3); // entry 4 is on record here, and has no receipt
    f.instead = undefined;
    const was = hashes(log);
    expect(was).toHaveLength(4 * 64);
    writeFileSync(log, "1\n2\n3\nfour\n");
    const r = await run([log], own);
    expect(r).toMatchObject({ code: 10, text: expect.stringMatching(/^CHANGED: from entry 4 on/) });
    expect(r.text).not.toContain("couldn't be asked");
    f.instead = (q) => (q.path.endsWith("checkpoints") ? { status: 500, body: {} } : undefined);
    expect(await run([log], own)).toMatchObject({ code: 10, text: expect.stringMatching(/^CHANGED: from entry 4 on[^]*The witness couldn't be asked whether it signed for the log as it is now\./) });
    expect(hashes(log)).toBe(was);
    expect(f.rows.map((x) => x["count"])).toEqual(["3"]);
  } finally {
    f.close();
  }
});
