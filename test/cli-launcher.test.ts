// The one launcher every CLI end-to-end test uses (test/helpers.ts runCli,
// B-329). It runs node on tsx's CLI file with a spawn timeout below the
// per-test budget, so a child that hangs fails the test with a message that
// names a spawn timeout, before vitest's own test timeout would fire.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  CLI_E2E_TIMEOUT_MS,
  CLI_SPAWN_TIMEOUT_MS,
  runCli,
} from "./helpers.js";

describe("CLI e2e launcher (test/helpers.ts)", () => {
  it("says its version, and puts the witness first in the general help", () => {
    const { version } = JSON.parse(readFileSync(join(import.meta.dirname, "..", "package.json"), "utf8"));
    for (const args of [["--version"], ["version"], ["witness", "--version"]]) expect(runCli(args)).toMatchObject({ status: 0, stdout: `${version}\n` });
    const help = runCli(["--help"]).stdout;
    expect(help.indexOf("chirindo witness <log>")).toBeGreaterThan(0);
    expect(help.indexOf("chirindo witness <log>")).toBeLessThan(help.indexOf("chirindo proxy"));
  }, 60_000);
  it("has a help of its own for each command, which does nothing else", () => {
    const own = runCli(["proxy", "--help"]);
    expect(own).toMatchObject({ status: 0, stdout: expect.stringMatching(/^Usage:\n {2}chirindo proxy /) });
    expect(own.stdout).not.toContain("chirindo verify");
    const { stdout } = runCli(["witness", "--help"]);
    const subs = ["record", "receipt", "check", "evidence", "verify", "keepers", "batches", "id", "mcp"];
    for (const s of subs) expect(stdout).toContain(`chirindo witness ${s}`);
    const texts = subs.map((s) => runCli(["witness", s, "--help"]));
    texts.forEach((t, i) => expect(t).toMatchObject({ status: 0, stderr: "", stdout: expect.stringMatching(new RegExp(`^chirindo witness ${subs[i]}[ \n]`)) }));
    expect(new Set(texts.map((t) => t.stdout)).size).toBe(subs.length);
    // Not mistaken for a log or an entry.
    expect(runCli(["witness", "record", "--help"]).stdout).toBe(texts[0]!.stdout);
    expect(runCli(["witness", "-h"]).stdout).toBe(stdout);
    expect(runCli(["witness", "check", "-h"]).stdout).toBe(texts[2]!.stdout);
    expect(runCli(["witness", "/no/such/folder/agent.log", "--help"])).toMatchObject({ status: 0, stdout: expect.stringContaining("--follow") });
  }, 120_000);
  it("runs the CLI through node and tsx directly: --help exits 0", () => {
    const r = runCli(["--help"]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("Usage:");
  }, CLI_E2E_TIMEOUT_MS);

  it("a child that outlives its spawn timeout fails as a spawn timeout, not an assertion", () => {
    // 1 ms: node cannot start tsx and the CLI that fast, so the timeout fires.
    expect(() => runCli(["--help"], { timeoutMs: 1 })).toThrow(
      /^spawn timeout: `chirindo --help` did not exit within 1 ms and was killed/,
    );
  }, CLI_E2E_TIMEOUT_MS);

  it("the spawn timeout (25 s) is below the per-test budget (30 s)", () => {
    expect(CLI_SPAWN_TIMEOUT_MS).toBe(25_000);
    expect(CLI_E2E_TIMEOUT_MS).toBe(30_000);
    expect(CLI_SPAWN_TIMEOUT_MS).toBeLessThan(CLI_E2E_TIMEOUT_MS);
  });
});
