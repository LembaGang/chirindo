// A Mac shows files in two ways that Linux doesn't: which program has one open can't be seen, and a file's birth time
// goes back with an earlier time that it is given. Tried here on any system, and the random logs run on a Mac in CI.
// What stays: a packed file whose time was cut to whole seconds isn't known again. That is said, loudly, nothing goes on
// record wrongly, and the first way on that is named works.

import fs, { appendFileSync, existsSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, utimesSync, writeFileSync, type BigIntStats } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, expect, it } from "vitest";
import { startReferenceWitness } from "../src/reference-witness/node.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { hurry, pass } from "./witness-rotation-ways.js";

const real = { statSync: fs.statSync, lstatSync: fs.lstatSync, fstatSync: fs.fstatSync, readdirSync: fs.readdirSync };
let root: string;
let w: Awaited<ReturnType<typeof startReferenceWitness>>;
let calm: () => void;
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wm-"));
  w = await startReferenceWitness({ keyId: "w1" });
  const least = new Map<string, bigint>();
  const of = fs as unknown as Record<string, unknown>;
  for (const name of ["statSync", "lstatSync", "fstatSync"] as const) {
    of[name] = (...a: unknown[]) => {
      const st = (real[name] as (...a: unknown[]) => BigIntStats | undefined)(...a);
      if (st === undefined || typeof st.birthtimeNs !== "bigint") return st;
      const file = `${st.dev}.${st.ino}.${st.birthtimeNs}`;
      const born = [st.birthtimeNs, st.mtimeNs, least.get(file) ?? st.birthtimeNs].reduce((x, y) => (x < y ? x : y));
      least.set(file, born);
      return Object.assign(st, { birthtimeNs: born });
    };
  }
  of["readdirSync"] = (...a: unknown[]) => {
    if (a[0] === "/proc") throw Object.assign(new Error("ENOENT"), { code: "ENOENT" });
    return (real.readdirSync as (...a: unknown[]) => unknown)(...a);
  };
  syncBuiltinESMExports();
  calm = hurry();
});
afterAll(async () => {
  calm();
  Object.assign(fs, real);
  syncBuiltinESMExports();
  await w.close();
  rmSync(root, { recursive: true, force: true });
});

async function run(...positional: string[]): Promise<{ code: number; text: string }> {
  return named(positional);
}
async function named(positional: string[], rotated: string[] = []): Promise<{ code: number; text: string }> {
  let text = "";
  const say = (t: string): void => void (text += t);
  const flags = new Map<string, string | true>(Object.entries({ witness: w.url, "witness-key": w.publicKeyHex, "witness-name": w.name, ...(rotated.length > 0 ? { rotated: rotated.at(-1)! } : {}) }));
  pass(6_000);
  return { code: await runWitnessCli({ positional, flags, multi: new Map(rotated.length > 0 ? [["rotated", rotated]] : []) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) }), text };
}

// Two rotations, each seen, and the older file is packed at the second one.
async function life(cut: (ms: number) => number): Promise<{ log: string; packed: string; r: { code: number; text: string } }> {
  const log = join(mkdtempSync(join(root, "t-")), "agent.log");
  writeFileSync(log, "one\ntwo\n");
  expect(await run(log)).toMatchObject({ code: 0 });
  renameSync(log, `${log}.1`);
  writeFileSync(log, "three\n");
  expect(await run(log)).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 3 entries") });
  const { mtimeMs } = statSync(`${log}.1`);
  writeFileSync(`${log}.2.gz`, gzipSync(readFileSync(`${log}.1`)));
  utimesSync(`${log}.2.gz`, new Date(), new Date(cut(mtimeMs)));
  rmSync(`${log}.1`);
  renameSync(log, `${log}.1`);
  writeFileSync(log, "four\n");
  return { log, packed: `${log}.2.gz`, r: await run(log) };
}

it("a packed file that kept its time is known again", async () => {
  const { log, packed, r } = await life((ms) => ms);
  expect(r).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 4 entries") });
  expect(await run("check", packed, `${log}.1`, log)).toMatchObject({ code: 0, text: expect.stringMatching(/^UNCHANGED: entries 1 to 4 /) });
});

it("one whose time was cut to an earlier whole second is asked about; moved away as told, all is on record once", async () => {
  // Early in a second: the cut time then lies before the file was made, and less than two seconds before the last run.
  // Were it further back, that alone would show that it is an older file, and nothing would be asked.
  while (![1, 2, 3].includes(Math.floor(new Date().getMilliseconds() / 100))) await new Promise((r) => setTimeout(r, 20));
  const { log, packed, r } = await life((ms) => Math.floor(ms / 1000) * 1000);
  // It stops, and nothing is on record that wasn't before. No printed answer would put lines there twice.
  expect(r).toMatchObject({ code: 2, text: expect.stringMatching(/^NOT DONE: "agent\.log\.2\.gz" says nothing but what is on record already[^]*Nothing was sent[^]*move it to another folder/) });
  expect(r.text).not.toContain("--rotated");
  // Not a folder beside the log: rotated files are looked for there too.
  const away = mkdtempSync(join(root, "away-"));
  renameSync(packed, join(away, "agent.log.2.gz"));
  expect(await run(log)).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 4 entries") });
  appendFileSync(log, "five\n");
  expect(await run(log)).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 5 entries") });
  expect(existsSync(packed)).toBe(false);
  expect(await run("check", join(away, "agent.log.2.gz"), `${log}.1`, log)).toMatchObject({ code: 0, text: expect.stringMatching(/^UNCHANGED: entries 1 to 5 /) });
});

// Such a file is as old as the time that its packer gave it: older than the last run. That made an honest log read CHANGED.
it.each(["agent-26-12-2026.log.gz", "agent.log.old.gz", "agent-1.log.gz"])("a rotation to %s, a name of another form, packed with its time: stops, and the printed way on works", async (name) => {
  const log = join(mkdtempSync(join(root, "t-")), "agent.log");
  writeFileSync(log, '{"n":101}\n{"n":102}\n');
  expect((await run(log)).code).toBe(0);
  const { mtimeMs } = statSync(log);
  const packed = join(log, "..", name);
  writeFileSync(packed, gzipSync(readFileSync(log)));
  utimesSync(packed, new Date(), new Date(mtimeMs));
  rmSync(log);
  writeFileSync(log, '{"n":103}\n');
  const r = await run(log);
  expect(r).toMatchObject({ code: 2, text: expect.stringContaining("this command doesn't know names of that form") });
  const [, from, to] = /^mv (\S+) (\S+)$/m.exec(r.text)!;
  expect(from).toBe(packed);
  renameSync(from!, to!);
  const again = await run(log);
  // With its time cut by the way, it is asked about once more; the one printed answer is right.
  const done = again.code === 2 ? await named([log], [...again.text.matchAll(/--rotated (\S+)/g)].map((m) => m[1]!)) : again;
  expect(done).toMatchObject({ code: 0, text: expect.stringContaining("WITNESSED: 3 entries") });
  expect(await run("check", to!, log)).toMatchObject({ code: 0, text: expect.stringMatching(/^UNCHANGED: entries 1 to 3 /) });
});
