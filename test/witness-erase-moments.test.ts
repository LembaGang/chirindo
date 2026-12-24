// Something happens at a random write of an erasure: the process ends, the disk is full, another
// program writes, rotates or packs. After the same command again nothing of another program is
// lost, the log reads ERASED, and the erased text, its hash and its keys are nowhere beside it.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "vitest";
import { drawn, oneErasure, type Case } from "./witness-erase-moments.js";
import { startFakeWitness, type FakeWitness } from "./witness-fake.js";
import { hurry } from "./witness-rotation-ways.js";

let root: string;
let w: FakeWitness;
let calm: () => void;
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wm-"));
  w = await startFakeWitness();
  calm = hurry();
});
afterAll(() => {
  calm();
  w.close();
  rmSync(root, { recursive: true, force: true });
});

const wrong = async (c: Case): Promise<string | null> => (await oneErasure(c, w, root)).wrong;

it.each<Case["hits"][number]["event"]>(["kill", "full once", "line", "rotate, write", "rotate and pack"])("%s, before each write in turn", async (event) => {
  for (const where of event === "kill" || event === "rotate and pack" ? (["current", "packed"] as const) : (["current"] as const)) {
    let at = 0;
    for (; ; at++) {
      const r = await oneErasure({ where, hits: [{ event, at }], between: ["nothing"] }, w, root);
      expect(r.wrong, `${where}, write ${at}`).toBeNull();
      if (!r.reached) break;
    }
    expect(at).toBeGreaterThan(10);
  }
}, 120_000);

it("stopped twice, with a rotation in between", async () => {
  for (let at = 8; at < 24; at++) for (const between of ["rotate", "rotate and pack"] as const) {
    expect(await wrong({ where: "current", hits: [{ event: "kill", at }, { event: "kill", at: 3 }], between: [between, "line"] }), `write ${at}, ${between}`).toBeNull();
  }
}, 120_000);

it.each([1, 2, 3])("drawn at random, part %i", async (part) => {
  for (let i = 0; i < 40; i++) expect(await wrong(drawn(part * 1_000 + i)), `seed ${part * 1_000 + i}`).toBeNull();
}, 120_000);
