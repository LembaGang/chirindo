// An erasure that is stopped at any moment: nobody reads CHANGED because of it, the log goes
// on, and running it again finishes it.

import { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { afterAll, beforeAll, expect, it, vi } from "vitest";

const power = vi.hoisted(() => ({ on: false, left: 0, steps: 0 }));
vi.mock("node:fs", async (original) => {
  const fs = { ...(await original<typeof import("node:fs")>()) } as Record<string, unknown>;
  for (const name of ["writeFileSync", "renameSync", "writeSync", "appendFileSync", "rmSync", "ftruncateSync", "truncateSync", "linkSync"]) {
    const real = fs[name] as (...a: unknown[]) => unknown;
    fs[name] = (...a: unknown[]) => {
      if (power.on) {
        power.steps++;
        if (power.left-- <= 0) throw new Error("power cut");
      }
      return real(...a);
    };
  }
  return { ...fs, default: fs };
});

const { startReferenceWitness } = await import("../src/reference-witness/node.js");
const { runWitnessCli } = await import("../src/witness-log/command.js");
const { proofFileFor, readEvidence } = await import("../src/witness-log/prooffile.js");
const { loadIdentity, stateDirFor } = await import("../src/witness-log/state.js");
const { contentHash } = await import("../src/witness-log/tree.js");
const { hurry } = await import("./witness-rotation-ways.js");

const WIT = "witness.test";
const PARTS = 3; // files of tests that are quiet for minutes are taken for stuck
let dir: string;
let start: string;
let rw: Awaited<ReturnType<typeof startReferenceWitness>>;
let calm: () => void;
beforeAll(async () => {
  calm = hurry();
  dir = mkdtempSync(join(tmpdir(), "wx-"));
  rw = await startReferenceWitness({ dir: join(dir, "witness"), name: WIT });
  start = join(dir, "start");
  mkdirSync(start);
  const lines = (a: number, b: number) => Array.from({ length: b - a + 1 }, (_, i) => `{"n":${a + i},"to":"Jane Doe ${a + i}"}\n`).join("");
  writeFileSync(join(start, "a.log"), lines(1, 4));
  await run([join(start, "a.log")]);
  renameSync(join(start, "a.log"), join(start, "a.log.1"));
  writeFileSync(join(start, "a.log"), lines(5, 8));
  await run([join(start, "a.log")]);
  writeFileSync(join(start, "a.log.1.gz"), gzipSync(readFileSync(join(start, "a.log.1"))));
  rmSync(join(start, "a.log.1"));
});
afterAll(async () => {
  calm();
  await rw.close();
  rmSync(dir, { recursive: true, force: true });
});

async function run(positional: string[], flags: Record<string, string | true> = {}): Promise<{ code: number; text: string }> {
  let text = "";
  const say = (t: string): void => void (text += t);
  const w: [string, string][] = positional[0] === "erase" ? [] : [["witness", rw.url], ["witness-key", rw.publicKeyHex], ["witness-name", WIT]];
  const code = await runWitnessCli({ positional, flags: new Map<string, string | true>([...w, ...Object.entries(flags)]) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, text };
}

it.each(Array.from({ length: PARTS }, (_, i) => i))("at every write, in the newest file and in a compressed older one, part %i", async (part) => {
  let stops = 0;
  let unread = 0;
  const half = async (k: number): Promise<boolean> => {
    const home = join(dir, `run-${k}`);
    cpSync(start, home, { recursive: true, preserveTimestamps: true });
    const log = join(home, "a.log");
    const files = [`${log}.1.gz`, log];
    const id = loadIdentity(stateDirFor(log)).logId;
    const secrets = [2, 6].flatMap((n) => [Buffer.from(`Jane Doe ${n}`), contentHash(Buffer.from(`{"n":${n},"to":"Jane Doe ${n}"}`)), loadIdentity(stateDirFor(log)).salts.salt(n)!]);
    Object.assign(power, { on: true, left: k, steps: 0 });
    const cut = await run(["erase", log, "2", "6"], { yes: true }).catch((e: Error) => ({ code: -1, text: e.message }));
    const stopped = power.steps > k;
    power.on = false;
    if (stopped) {
      stops++;
      rmSync(join(stateDirFor(log), "lock"), { force: true });
      // Whoever checks at this moment, with a copy of the files or in the owner's folder.
      // While a packed file is written its first byte is 0, and the check says what that means.
      const half = readFileSync(files[0]!)[0] === 0;
      if (half) unread++;
      const at = join(home, "auditor");
      mkdirSync(at);
      const copies = files.map((f) => join(at, f.split("/").at(-1)!));
      files.forEach((f, i) => copyFileSync(f, copies[i]!));
      copyFileSync(proofFileFor(log), `${copies[1]!}.witness`);
      for (const [given, more] of [[copies, { id }], [files, {}]] as const) {
        const c = await run(["check", ...given], { ...more, offline: true });
        expect(half ? [4] : [5, 7, 12], `stopped at ${k}: ${cut.text}`).toContain(c.code);
        if (half) expect(c.text).toContain("An erasure that was stopped while it wrote a packed file leaves it so. If this is your own log, erase the same again, and it is whole.");
      }
      rmSync(at, { recursive: true });
      // The log goes on, and once in a while grows before somebody finishes the erasure.
      if (k % 2 === 1) expect(await run([log]), `stopped at ${k}`).toMatchObject({ code: 0 });
      expect(await run(["erase", log, "2", "6"], { yes: true }), `stopped at ${k}`).toMatchObject({ code: 0 });
    }
    expect(await run(["check", ...files], { id })).toMatchObject({ code: 12, text: expect.stringMatching(/^ERASED: the log's owner removed what 2 of 9 entries said \(entries 2, 6\)\. The other entries, 1 to 9,/) });
    expect(existsSync(join(stateDirFor(log), "erasing.json"))).toBe(false);
    for (const f of readdirSync(home, { recursive: true, withFileTypes: true })) {
      if (!f.isFile()) continue;
      const p = join(f.parentPath, f.name);
      const bytes = p.endsWith(".gz") ? gunzipSync(readFileSync(p)) : readFileSync(p);
      for (const b of secrets) expect(bytes.includes(b) || bytes.includes(b.toString("hex")), `${p}, stopped at ${k}`).toBe(false);
    }
    expect(readEvidence(proofFileFor(log), true).keys.some((n) => [2, 6].some((x) => x >= n.from && x < n.from + n.entries))).toBe(false);
    return stopped;
  };
  for (let k = part; await half(k); k += PARTS);
  expect(stops).toBeGreaterThan(5);
  expect(unread).toBeLessThanOrEqual(2);
}, 170_000);
