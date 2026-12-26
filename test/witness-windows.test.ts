// On Windows a log can be checked, and no record of one can be kept: every command that would keep one says so, before
// it writes or sends anything (seen on GitHub's Windows machines on 26 December: the first run ended in EPERM).

import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "vitest";
import { startReferenceWitness } from "../src/reference-witness/node.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { openWitnessedLog } from "../src/witness-log/index.js";

const real = Object.getOwnPropertyDescriptor(process, "platform")!;
const root = mkdtempSync(join(tmpdir(), "ww-"));
let w: Awaited<ReturnType<typeof startReferenceWitness>>;
beforeAll(async () => void (w = await startReferenceWitness({ keyId: "w1" })));
afterAll(async () => {
  await w.close();
  rmSync(root, { recursive: true, force: true });
});
async function run(...positional: string[]): Promise<{ code: number; text: string }> {
  let text = "";
  const say = (t: string): void => void (text += t);
  const flags = new Map<string, string | true>(Object.entries({ witness: w.url, "witness-key": w.publicKeyHex, "witness-name": w.name }));
  return { code: await runWitnessCli({ positional, flags, multi: new Map() }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) }), text };
}
const on = async <T>(platform: string, what: () => Promise<T>): Promise<T> => {
  Object.defineProperty(process, "platform", { ...real, value: platform });
  try {
    return await what();
  } finally {
    Object.defineProperty(process, "platform", real);
  }
};
const REFUSED = "NOT DONE: on Windows this version checks logs (check, verify) but can't keep a record of one. Keep the log in WSL or in a Linux container, and run it there. Nothing was written and nothing was sent.";

it("keeps no record on Windows, says so, and leaves nothing behind", async () => {
  const dir = mkdtempSync(join(root, "t-"));
  const log = join(dir, "agent.log");
  writeFileSync(log, "one\n");
  await on("win32", async () => {
    for (const a of [[log], ["record", log, "two"], ["id", log], ["successor", log, join(dir, "next.log")]]) {
      const r = await run(...a);
      expect(r, a[0]!).toMatchObject({ code: 2 });
      if (a[0] !== "successor") expect(r.text).toContain(REFUSED);
    }
    await expect((async () => (await openWitnessedLog(log, { witness: { url: w.url, key: w.publicKeyHex, name: w.name } })).record({ a: 1 }))()).rejects.toThrow("on Windows this version checks logs");
  });
  expect(readdirSync(dir)).toEqual(["agent.log"]);
  expect(readFileSync(log, "utf8")).toBe("one\n");
});

it.skipIf(process.platform === "win32")("checks a log there that was kept elsewhere", async () => {
  const log = join(mkdtempSync(join(root, "t-")), "agent.log");
  writeFileSync(log, "one\ntwo\n");
  expect((await run(log)).code).toBe(0);
  expect(existsSync(`${log}.witness`)).toBe(true);
  expect(await on("win32", () => run("check", log))).toMatchObject({ code: 0, text: expect.stringMatching(/^UNCHANGED/) });
  writeFileSync(log, "one\ntwO\n");
  expect(await on("win32", () => run("check", log))).toMatchObject({ code: 10, text: expect.stringMatching(/^CHANGED/) });
});
