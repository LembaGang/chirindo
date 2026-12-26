// What logrotate does with settings that keep an older file never makes an honest log read CHANGED or SHORTER, however
// often it rotates between two runs. The first ones here did (26 December): every older file that was kept held nothing.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "vitest";
import { startReferenceWitness } from "../src/reference-witness/node.js";
import { logrotate, rotated, settings, type Settings } from "./witness-logrotate.js";
import { hurry } from "./witness-rotation-ways.js";

let root: string;
let w: Awaited<ReturnType<typeof startReferenceWitness>>;
let calm: () => void;
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wlr-"));
  w = await startReferenceWitness({ keyId: "w1" });
  calm = hurry();
});
afterAll(async () => {
  calm();
  await w.close();
  rmSync(root, { recursive: true, force: true });
});

const usual: Settings = { keep: 1, times: 3, before: 0, create: true, pack: "", names: "", empty: "ifempty", late: 0, between: 0, now: 2, head: false };
// Where logrotate isn't installed, as on a Mac, there is nothing to try.
const real = it.skipIf(logrotate === undefined);
real.each([
  ["a quiet log, one packed file kept", { pack: "compress" }],
  ["a quiet log, two packed files kept, nothing new", { pack: "compress", keep: 2, times: 4, now: 0 }],
  ["a quiet log, names like agent.1.log", { pack: "compress", names: "extension .log" }],
  ["a quiet log, names like agent.1.log, rotated before", { pack: "compress", names: "extension .log", before: 2, create: false }],
  ["a quiet log, not packed", {}],
  ["one file kept, lines in each", { between: 2 }],
  ["one file kept, lines in each, names like agent.1.log", { between: 2, names: "extension .log" }],
  ["one file kept, packed one rotation later", { between: 1, pack: "compress\ndelaycompress" }],
  ["a folder for older files", { between: 1, names: "olddir old", pack: "compress" }],
  ["each file begins with the same line", { between: 1, head: true, late: 1 }],
] satisfies [string, Partial<Settings>][])("%s: three or more rotations between two runs", async (_, more) => {
  expect((await rotated({ ...usual, ...more }, w, root)).wrong).toBeNull();
}, 60_000);

real.each([1, 2, 3, 4])("40 settings at random, part %i", async (part) => {
  for (let i = 0; i < 40; i++) {
    const s = settings(part * 1_000 + i);
    // Names with a date are a second apart: `npx tsx test/witness-logrotate.ts` tries them.
    const r = await rotated(s.names.startsWith("dateext") ? { ...s, names: "" } : s, w, root);
    expect(r.wrong, `seed ${part * 1_000 + i} ${JSON.stringify(s)}`).toBeNull();
  }
}, 120_000);
