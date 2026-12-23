// B-428: the version claims a reader sees agree with package.json. A release
// that bumps the version but leaves a doc saying "not yet released", or a
// README telling users to install a version that does not exist yet, fails
// here instead of on npm.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ROOT } from "./trial-helpers.js";

const read = (f: string) => readFileSync(join(ROOT, f), "utf8").replace(/\r\n/g, "\n");
const pkg = JSON.parse(read("package.json")) as { version: string; exports: Record<string, unknown> };
const changelog = read("CHANGELOG.md");
const readme = read("README.md");

const parse = (v: string) => v.split(".").map(Number) as [number, number, number];
const cmp = (a: string, b: string) => {
  const [x, y] = [parse(a), parse(b)];
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i]! < y[i]! ? -1 : 1;
  return 0;
};

describe("version claims agree with package.json", () => {
  it("package.json's version is x.y.z", () => {
    expect(pkg.version).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it("the CHANGELOG's newest version heading is package.json's version", () => {
    const newest = /^## (\d+\.\d+\.\d+)\b/m.exec(changelog);
    expect(newest?.[1]).toBe(pkg.version);
  });

  it("no ## Unreleased heading describes package.json's version", () => {
    // An Unreleased heading may stand only above the entry for the version
    // package.json already names (work after it); the version under it must
    // not be one package.json has already reached.
    const unreleased = changelog.indexOf("\n## Unreleased");
    if (unreleased === -1) return;
    const firstVersion = /^## (\d+\.\d+\.\d+)\b/m.exec(changelog.slice(unreleased));
    expect(firstVersion?.[1]).toBe(pkg.version);
  });

  it("every @headlessoracle/chirindo@x.y.z in README.md is no newer than package.json's", () => {
    const named = [...readme.matchAll(/@headlessoracle\/chirindo@(\d+\.\d+\.\d+)/g)].map((m) => m[1]!);
    for (const v of named) expect([v, cmp(v, pkg.version) <= 0]).toEqual([v, true]);
  });

  it('README.md has no "not yet in a published npm release" once both exports ship', () => {
    expect(Object.keys(pkg.exports)).toEqual(expect.arrayContaining(["./purchase-check", "./trial-recorder"]));
    expect(readme).not.toContain("not yet in a published npm release");
  });
});

// npm versions can't be edited: what the MCP Registry compares has to agree before.
describe("the MCP Registry's entry", () => {
  it("server.json names the package, version and mcpName of package.json", () => {
    const server = JSON.parse(read("server.json")) as { name: string; version: string; description: string; packages: { identifier: string; version: string }[] };
    const { name, mcpName } = JSON.parse(read("package.json")) as { name: string; mcpName: string };
    expect(server.name).toBe(mcpName);
    expect(mcpName).toBe("io.github.LembaGang/agent-audit-log-witness"); // the registry searches the name alone
    expect(server.version).toBe(pkg.version);
    expect(server.packages.map((p) => [p.identifier, p.version])).toEqual([[name, pkg.version]]);
    expect(server.description.length).toBeLessThanOrEqual(100);
  });
  it("LICENSE is the Apache License 2.0, word for word", () => {
    // The SHA-256 of https://www.apache.org/licenses/LICENSE-2.0.txt, read 23 December 2026.
    expect(createHash("sha256").update(read("LICENSE")).digest("hex")).toBe(["cfc7749b96f63bd31c3c42b5c471bf75", "6814053e847c10f3eb003417bc523d30"].join(""));
    expect(read("NOTICE")).toContain("Copyright 2026 Michael Msebenzi");
  });
});
