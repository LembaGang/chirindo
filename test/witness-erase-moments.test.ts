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

it.each<Case["hits"][number]["event"]>(["kill", "full once", "line", "rotate, write", "write, rotate, write", "rotate and pack"])("%s, before each write in turn", async (event) => {
  for (const where of ["kill", "write, rotate, write", "rotate and pack"].includes(event) ? (["current", "packed"] as const) : (["current"] as const)) {
    let at = 0;
    for (; ; at++) {
      const r = await oneErasure({ where, hits: [{ event, at }], between: ["nothing"] }, w, root);
      expect(r.wrong, `${where}, write ${at}`).toBeNull();
      if (!r.reached) break;
    }
    expect(at).toBeGreaterThan(10);
  }
}, 120_000);

it("rotated just before the log is opened, or the announcement is written, and its program still writes to the file before", async () => {
  for (let at = -1; at < 15; at++) {
    // The clock goes back to the disk's: how old a file is counts here.
    calm();
    calm = hurry();
    expect(await wrong({ where: "current", hits: [{ event: "rotate, late line", at }], between: ["nothing"] }), `write ${at}`).toBeNull();
  }
}, 60_000);

it("stopped in the middle of a write over a long entry: the check says what it looks like, and the next command finishes it", async () => {
  for (let at = 0; ; at++) for (const next of ["nothing", "witness", "rotate and pack"] as const) {
    const r = await oneErasure({ where: "long lines", hits: [{ event: "kill in the write", at }], between: [next] }, w, root);
    expect(r.wrong, `write ${at}, ${next}`).toBeNull();
    if (!r.reached) return;
  }
}, 120_000);

it("the older file is a link to another place", async () => {
  for (let at = 0; ; at++) {
    const r = await oneErasure({ where: "a link", hits: [{ event: "kill", at }], between: ["nothing"] }, w, root);
    expect(r.wrong, `write ${at}`).toBeNull();
    if (!r.reached) break;
  }
}, 60_000);

// What a line that a stopped erasure has put in took the place of is on record: that file isn't
// new, also when the erasure of another file is still to come.
it("stopped between two files, and the log is rotated and empty", async () => {
  const c: Case = { where: "both files", hits: [{ event: "rotate, create", at: 13 }, { event: "pack", at: 19 }, { event: "full from here on", at: 23 }], between: ["witness", "nothing", "rotate and pack"] };
  for (let at = 8; at < 24; at++) expect(await wrong({ ...c, hits: [{ event: "rotate, create", at }, ...c.hits.slice(1)] }), `write ${at}`).toBeNull();
}, 60_000);

it("stopped twice, with a rotation in between", async () => {
  for (let at = 8; at < 24; at++) for (const between of ["rotate", "rotate and pack"] as const) {
    expect(await wrong({ where: "current", hits: [{ event: "kill", at }, { event: "kill", at: 3 }], between: [between, "line"] }), `write ${at}, ${between}`).toBeNull();
  }
}, 120_000);

it.each([1, 2, 3])("drawn at random, part %i", async (part) => {
  for (let i = 0; i < 40; i++) expect(await wrong(drawn(part * 1_000 + i)), `seed ${part * 1_000 + i}`).toBeNull();
}, 120_000);
