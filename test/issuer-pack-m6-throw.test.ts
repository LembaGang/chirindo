// Truth fixes 2 (2026-12-03), S4: when m6Check throws, the checker gives the
// instruction NOT-VERIFIED naming unexpected-error. This file mocks the m6
// module for the whole file, so it stands alone: the wrapper calls the real
// m6Check unless the flag is set, and throws when it is.

import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

const flag = vi.hoisted(() => ({ throwInM6: false }));
vi.mock("../src/purchase/m6.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../src/purchase/m6.js")>();
  return {
    ...real,
    m6Check: (...a: Parameters<typeof real.m6Check>) => {
      if (flag.throwInM6) throw new Error("m6Check failed on purpose");
      return real.m6Check(...a);
    },
  };
});

import { checkIssuerPack } from "../src/issuer/pack.js";
import { cleanupTmpDir } from "./helpers.js";
import { buildFixture, type Fixture } from "./issuer-pack-fixture.js";

let good: Fixture;
beforeAll(async () => {
  good = await buildFixture();
}, 120_000);
afterAll(() => {
  if (good !== undefined) cleanupTmpDir(good.root);
});

describe("TF2 S4 issuer-pack check: m6Check throwing", () => {
  it("TF2-S4-03 m6Check throwing gives NOT-VERIFIED with unexpected-error", async () => {
    flag.throwInM6 = true;
    try {
      const c = await checkIssuerPack(good.zip);
      expect(c.checks.filter((k) => k.state !== "PASS")).toEqual([
        { id: "instruction", state: "NOT-VERIFIED", message: expect.stringContaining("does not verify under its principal (unexpected-error)") },
      ]);
      expect([c.verdict, c.ok, c.lines[c.lines.length - 1]]).toEqual(["NOT-VERIFIED", false, "VERDICT NOT-VERIFIED"]);
    } finally {
      flag.throwInM6 = false;
    }
  });
});
