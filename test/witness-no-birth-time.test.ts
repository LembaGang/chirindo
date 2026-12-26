// Some file systems don't say when a file was made. Then the number of a file that was deleted, once it is
// given again, says that the new file is the old one: 0 was said, and the lines of the packed file never
// got on record (review of 24 December, round 8, s3).

import { appendFileSync, mkdtempSync, renameSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, expect, it, vi } from "vitest";
import { startReferenceWitness } from "../src/reference-witness/node.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { hurry, pass } from "./witness-rotation-ways.js";

const again = vi.hoisted(() => new Map<bigint, bigint>());
vi.mock("node:fs", async (real) => {
  const fs = await real<typeof import("node:fs")>();
  const plain = (f: (...a: never[]) => unknown) => (...a: unknown[]): unknown => {
    const st = f(...(a as never[])) as { ino: bigint | number; birthtimeNs?: bigint } | undefined;
    if (st === undefined) return st;
    if (st.birthtimeNs !== undefined) st.birthtimeNs = 0n;
    const as = again.get(BigInt(st.ino));
    if (as !== undefined) st.ino = typeof st.ino === "bigint" ? as : Number(as);
    return st;
  };
  const changed = { ...fs, statSync: plain(fs.statSync as never), lstatSync: plain(fs.lstatSync as never), fstatSync: plain(fs.fstatSync as never) };
  return { ...changed, default: changed };
});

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

async function run(positional: string[], more: Record<string, string> = {}, rotated: string[] = []): Promise<{ code: number; text: string }> {
  let text = "";
  const say = (t: string): void => void (text += t);
  pass(6_000);
  const code = await runWitnessCli({ positional, flags: new Map(Object.entries({ witness: w.url, "witness-key": w.publicKeyHex, "witness-name": w.name, ...more, ...(rotated.length > 0 ? { rotated: rotated.at(-1)! } : {}) })), multi: new Map(rotated.length > 0 ? [["rotated", rotated]] : []) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, text };
}

it.each([["an empty log seen last", ""], ["a log with lines seen last", "line 0\n"]])("two rotations that pack at once, and the new log has the number of the file read last: %s (s3)", async (_what, first) => {
  const log = join(mkdtempSync(join(root, "t-")), "agent.log");
  writeFileSync(log, first);
  await run([log]);
  const id = (await run(["id", log])).text.trim();
  appendFileSync(log, "line 1\nline 2\n");
  await new Promise((r) => setTimeout(r, 20));
  const number = statSync(log, { bigint: true }).ino;
  const st = statSync(log);
  writeFileSync(`${log}.2.gz`, gzipSync(`${first}line 1\nline 2\n`));
  utimesSync(`${log}.2.gz`, st.atime, st.mtime);
  rmSync(log);
  writeFileSync(`${log}.new`, "");
  writeFileSync(`${log}.1`, "");
  again.set(statSync(`${log}.new`, { bigint: true }).ino, number);
  renameSync(`${log}.new`, log);
  expect(statSync(log, { bigint: true }).ino).toBe(number);

  const r = await run([log]);
  // Nothing on record tells whose the packed file is where the log was empty when it was last seen.
  if (first === "") {
    expect(r).toMatchObject({ code: 2, text: expect.stringContaining(`--rotated ${log}.2.gz\n`) });
    expect(await run([log], {}, [`${log}.2.gz`])).toMatchObject({ code: 0, text: expect.stringMatching(/WITNESSED: 2 entries/) });
  } else expect(r).toMatchObject({ code: 0, text: expect.stringMatching(/WITNESSED: 3 entries/) });
  appendFileSync(log, "three\n");
  expect((await run([log])).code).toBe(0);
  expect(await run(["check", `${log}.2.gz`, `${log}.1`, log], { id })).toMatchObject({ code: 0 });
});
