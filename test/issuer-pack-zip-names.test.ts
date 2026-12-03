// B2b (truth fixes 2026-12-03): the issuer-pack checker refuses a pack whose
// member names are absolute, carry a drive letter, contain a .. segment or a
// backslash, or would resolve outside its temp folder, before anything is
// written to disk. Each unsafe name carries a random part unique to this run.
// These tests create files only inside their own temp folder and remove only
// that folder; elsewhere they only look.

import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, parse } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { checkIssuerPack, memberPathInside } from "../src/issuer/pack.js";
import { cleanupTmpDir, makeTmpDir, runCli } from "./helpers.js";
import { zipWithName } from "./issuer-pack-fixture.js";

const CLI_TIMEOUT = 60_000;
const hex = () => randomBytes(6).toString("hex");
const work = makeTmpDir("chirindo-truth-names-");
afterAll(() => cleanupTmpDir(work));

// No file named after the unsafe name may exist where a refused name could
// have landed: the temp folder, its parent, the drive root and the current
// folder. A file found there fails the test and is left for a person to see.
function expectNothingWritten(names: string[]): void {
  const t = tmpdir();
  const places = [t, dirname(t), parse(t).root, process.cwd()];
  const found: string[] = [];
  for (const n of names) {
    for (const base of places) {
      for (const leaf of new Set([n.split(/[\\/]/).pop()!, n.replace(/^([A-Za-z]:)?[\\/]*/, "")])) {
        // A leaf with a .. segment (as in "a/..") names a folder that already
        // exists, not a file the checker could have made; only the unique names count.
        if (leaf === "" || leaf.split(/[\\/]/).includes("..")) continue;
        if (existsSync(join(base, leaf))) found.push(join(base, leaf));
      }
    }
  }
  expect(found).toEqual([]);
}

async function expectRefused(name: string, reason: string): Promise<void> {
  const { zip, placeholderCount } = zipWithName(name);
  expect([name, placeholderCount]).toEqual([name, 2]);
  const c = await checkIssuerPack(zip);
  const message = `unsafe member name ${JSON.stringify(name)}: ${reason}; nothing was written to disk`;
  expect(c.lines).toEqual([`FAIL ${message}`, "VERDICT FAIL"]);
  expect(c.checks).toEqual([{ id: "member-names", state: "FAIL", message }]);
  expect([c.verdict, c.ok]).toEqual(["FAIL", false]);
  expectNothingWritten([name]);
}

describe("B2b issuer-pack check: safe member names", () => {
  it("B2b-01 an absolute member name fails the whole pack", async () => {
    await expectRefused(`/abs-${hex()}.txt`, "is absolute");
  });

  it("B2b-02 a drive-letter member name fails the whole pack", async () => {
    await expectRefused(`C:/x-${hex()}.txt`, "has a drive letter");
    await expectRefused(`C:x-${hex()}.txt`, "has a drive letter");
  });

  it("B2b-03 a member name with a .. segment fails the whole pack", async () => {
    await expectRefused(`../x-${hex()}.txt`, "contains a .. segment");
    await expectRefused(`a/../../x-${hex()}.txt`, "contains a .. segment");
    await expectRefused("a/..", "contains a .. segment");
  });

  it("B2b-04 a member name with a backslash fails the whole pack", async () => {
    await expectRefused(`a\\b-${hex()}.txt`, "contains a backslash");
    await expectRefused(`..\\x-${hex()}.txt`, "contains a backslash");
  });

  it("B2b-05 the temp-folder guard refuses a name that resolves outside it", () => {
    const dir = join(tmpdir(), `chirindo-issuer-check-${hex()}`);
    expect(memberPathInside(dir, "MANIFEST.json")).toBe(true);
    expect(memberPathInside(dir, "chains/abc.jsonl")).toBe(true);
    for (const n of [`../x-${hex()}.txt`, `a/../../x-${hex()}.txt`, "a/..", "", "."]) expect([n, memberPathInside(dir, n)]).toEqual([n, false]);
    if (process.platform === "win32") {
      for (const n of [`..\\x-${hex()}.txt`, `D:\\x-${hex()}.txt`]) expect([n, memberPathInside(dir, n)]).toEqual([n, false]);
    }
    expect(existsSync(dir)).toBe(false);
  });

  it("B2b-06 a rejected pack writes nothing and says why", { timeout: CLI_TIMEOUT }, () => {
    const name = `../x-${hex()}.txt`;
    const { zip, placeholderCount } = zipWithName(name);
    expect(placeholderCount).toBe(2);
    const sub = join(work, "b2b-06");
    mkdirSync(sub);
    const p = join(sub, "pack.zip");
    writeFileSync(p, zip);
    const r = runCli(["issuer-pack-check", p], { timeoutMs: CLI_TIMEOUT });
    expect([r.status, r.stdout]).toEqual([1, `FAIL unsafe member name ${JSON.stringify(name)}: contains a .. segment; nothing was written to disk\nVERDICT FAIL\n`]);
    expectNothingWritten([name]);
    expect(existsSync(join(sub, name.slice(3)))).toBe(false);
  });
});
