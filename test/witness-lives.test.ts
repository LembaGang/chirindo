import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it, vi } from "vitest";
import { startReferenceWitness } from "../src/reference-witness/node.js";
import { hurry } from "./witness-rotation-ways.js";
import { oneLife } from "./witness-lives.js";

// Every program in these lives is this process: looking at all the others takes most of the time.
vi.mock("node:fs", async (real) => {
  const fs = await real<typeof import("node:fs")>();
  const changed = { ...fs, readdirSync: ((dir: string, ...a: []) => (dir === "/proc" ? [String(process.pid)] : fs.readdirSync(dir, ...a))) as typeof fs.readdirSync };
  return { ...changed, default: changed };
});

let root: string;
let w: Awaited<ReturnType<typeof startReferenceWitness>>;
let calm: () => void;
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "lives-"));
  w = await startReferenceWitness({ keyId: "w1" });
  calm = hurry();
});
afterAll(async () => {
  calm();
  await w.close();
  rmSync(root, { recursive: true, force: true });
});

// What each one holds to is in witness-lives.ts, and how to run more of them.
const LIVES = 60;
for (let k = 0; k < 4; k++) {
  it(`${LIVES} random lives of an honest log, from seed ${1 + k * 1_000}`, async () => {
    for (let i = 0; i < LIVES; i++) {
      const seed = 1 + k * 1_000 + i;
      const { wrong } = await oneLife(seed, w, mkdtempSync(join(root, "s-")));
      expect(wrong, `seed ${seed}: ${wrong}`).toBe(null);
    }
  }, 500_000);
}
