// A few of the cases of witness-erase-life.ts, with the programs of this computer. By hand it runs
// thousands of them on the built command.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "vitest";
import { oneLife, toolsFor } from "./witness-erase-life.js";

let root: string;
let made: Awaited<ReturnType<typeof toolsFor>>;
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wl-"));
  made = await toolsFor(["--import", "tsx", join(import.meta.dirname, "..", "src", "cli.ts")], root);
});
afterAll(async () => {
  await made.close();
  rmSync(root, { recursive: true, force: true });
});

it.skipIf(process.platform !== "linux").each([1, 2, 3, 4])("real programs write, rotate, pack and restore while entries are erased, killed or not, part %i", async (part) => {
  const wrong = await Promise.all([0, 1].map((i) => oneLife(100 * part + i, made.tools, root)));
  expect(wrong).toEqual([null, null]);
}, 170_000);
