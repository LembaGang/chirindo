// Truth fixes 3 (2026-12-03), ruling R4: the checker removes its temp folder,
// and when the removal fails it adds a NOTE line and changes neither the
// verdict nor what decides the exit code. This file mocks node:os and node:fs
// for the whole file, so it stands alone: every function of the real modules
// is kept. While `st.tmp` is set, tmpdir() returns this test's own temp
// folder, so the checker's folder is made inside it and nothing is read or
// written outside it; while `st.failRm` is set, rmSync throws for the
// checker's folder only. The fixture is built with both unset.

import { basename, dirname } from "node:path";
import { existsSync, readdirSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

const st = vi.hoisted(() => ({ tmp: null as string | null, failRm: false, mkdir: [] as string[], rm: [] as string[] }));
vi.mock("node:os", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:os")>();
  const tmpdir = () => st.tmp ?? real.tmpdir();
  return { ...real, tmpdir, default: { ...real, tmpdir } };
});
vi.mock("node:fs", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:fs")>();
  const mkdirSync = ((p: unknown, ...a: unknown[]) => {
    if (st.tmp !== null) st.mkdir.push(String(p));
    return (real.mkdirSync as (...x: unknown[]) => unknown)(p, ...a);
  }) as typeof real.mkdirSync;
  const rmSync = ((p: unknown, ...a: unknown[]) => {
    if (st.failRm && /chirindo-issuer-check-[0-9a-f]{16}$/.test(String(p))) {
      st.rm.push(String(p));
      throw new Error("rmSync failed on purpose");
    }
    return (real.rmSync as (...x: unknown[]) => unknown)(p, ...a);
  }) as typeof real.rmSync;
  return { ...real, mkdirSync, rmSync, default: { ...real, mkdirSync, rmSync } };
});

import { checkIssuerPack, type PackCheck } from "../src/issuer/pack.js";
import { quoteName } from "../src/issuer/zip.js";
import { cleanupTmpDir, makeTmpDir } from "./helpers.js";
import { buildFixture, type Fixture } from "./issuer-pack-fixture.js";

const CHECK_DIR = /^chirindo-issuer-check-[0-9a-f]{16}$/;

let good: Fixture;
beforeAll(async () => {
  good = await buildFixture();
}, 120_000);
afterAll(() => {
  st.tmp = null;
  st.failRm = false;
  if (good !== undefined) cleanupTmpDir(good.root);
});

describe("TF3 R4 issuer-pack check: the temp folder", () => {
  it("TF3-R4-01 a normal check leaves no chirindo-issuer-check-* folder behind", async () => {
    const own = makeTmpDir("chirindo-truth3-cleanup-");
    try {
      st.mkdir.length = 0;
      st.tmp = own;
      let c: PackCheck;
      try {
        c = await checkIssuerPack(good.zip);
      } finally {
        st.tmp = null;
      }
      expect([c.verdict, c.ok]).toEqual(["OK", true]);
      // Control: the checker made exactly one folder, inside this test's own temp folder.
      expect(st.mkdir).toHaveLength(1);
      const made = st.mkdir[0]!;
      expect([dirname(made), CHECK_DIR.test(basename(made))]).toEqual([own, true]);
      expect(existsSync(made)).toBe(false);
      expect(readdirSync(own).filter((n) => n.startsWith("chirindo-issuer-check-"))).toEqual([]);
    } finally {
      cleanupTmpDir(own);
    }
  });

  it("TF3-R4-02 a failed removal adds the NOTE line and changes neither the verdict nor the exit code", async () => {
    const own = makeTmpDir("chirindo-truth3-cleanup-");
    try {
      st.tmp = own;
      let before: PackCheck;
      let after: PackCheck;
      try {
        before = await checkIssuerPack(good.zip);
        st.mkdir.length = 0;
        st.rm.length = 0;
        st.failRm = true;
        after = await checkIssuerPack(good.zip);
      } finally {
        st.failRm = false;
        st.tmp = null;
      }
      // Control: the removal was attempted on the one folder the checker made, and it threw.
      expect(st.mkdir).toHaveLength(1);
      expect(st.rm).toEqual([st.mkdir[0]]);
      const note = `NOTE temp folder could not be removed: ${quoteName(st.mkdir[0]!)}`;
      expect(before.lines.filter((l) => l.startsWith("NOTE temp folder"))).toEqual([]);
      // The text output is c.lines joined (src/cli.ts L1580): the NOTE line comes just before the VERDICT line.
      expect(after.lines).toEqual([...before.lines.slice(0, -1), note, before.lines[before.lines.length - 1]]);
      // The exit code is c.ok ? 0 : 1 (src/cli.ts L1581): the same ok, the same exit code.
      expect([after.verdict, after.ok, after.checks]).toEqual([before.verdict, before.ok, before.checks]);
      expect([after.verdict, after.ok ? 0 : 1]).toEqual(["OK", 0]);
    } finally {
      cleanupTmpDir(own);
    }
  });
});
