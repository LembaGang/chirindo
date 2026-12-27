// The guard that keeps every test on this machine (scripts/only-this-machine.cjs, .mjs).

import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe, expect, it, vi } from "vitest";
import setup, { onlyThisMachine } from "../scripts/only-this-machine.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const HO = "api.headlessoracle.com"; // the live witness

describe("a test that would leave this machine", () => {
  // A run of its own in miniature: the file for attempts, a program with the guard, the end.
  const attempt = (code: string): { said: string; written: string; end: () => void } => {
    const env: Record<string, string | undefined> = { ...process.env, NODE_OPTIONS: "" };
    onlyThisMachine(env);
    const said = execFileSync(process.execPath, ["-e", code], { env: env as NodeJS.ProcessEnv, encoding: "utf8" });
    const written = readFileSync(env.CHIRINDO_TESTS_OUTSIDE!, "utf8");
    return { said, written, end: () => {
      vi.stubEnv("CHIRINDO_TESTS_OUTSIDE", env.CHIRINDO_TESTS_OUTSIDE);
      const code = process.exitCode;
      try {
        setup()();
      } finally {
        process.exitCode = code; // it was set for that run, not for this one
        vi.unstubAllEnvs();
        expect(existsSync(env.CHIRINDO_TESTS_OUTSIDE!)).toBe(false);
      }
    } };
  };
  it.each([
    ["fetch", `fetch("https://${HO}/v1/witness/keys").then(() => console.log("REACHED"), (e) => console.log(String(e.cause?.message)))`],
    ["https", `require("https").get("https://${HO}/").on("error", (e) => console.log(e.message))`],
    ["http", `require("http").get("http://${HO}/").on("error", (e) => console.log(e.message))`],
    ["net", `require("net").connect(443, "${HO}").on("error", (e) => console.log(e.message))`],
    ["tls", `require("tls").connect({ host: "${HO}", port: 443, servername: "${HO}" }).on("error", (e) => console.log(e.message))`],
    ["an address", `require("net").connect({ host: "192.0.2.7", port: 80 }).on("error", (e) => console.log(e.message))`],
  ])("is refused at once and fails the run: %s", (_name, code) => {
    const r = attempt(code);
    expect(r.said).toContain("tests reach this machine only");
    expect(r.written.split("\n")).toHaveLength(2);
    expect(r.end).toThrow(/a test tried to reach another machine \(refused\):\n(api\.headlessoracle\.com|192\.0\.2\.7):/);
  });
  it("fails the whole run, also when the test itself says nothing and passes", () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "chirindo-guard-")));
    try {
      symlinkSync(join(ROOT, "node_modules"), join(dir, "node_modules"), "junction");
      const at = (...p: string[]): string => JSON.stringify(pathToFileURL(join(ROOT, ...p)).href);
      // This repository's own settings, in a folder that holds one test.
      writeFileSync(join(dir, "vitest.config.mjs"), `import real from ${at("vitest.config.ts")};\nimport { fileURLToPath } from "node:url";\nexport default { ...real, test: { ...real.test, globalSetup: [fileURLToPath(${at("scripts", "only-this-machine.mjs")})] } };\n`);
      const run = (body: string): { status: number | null; out: string } => {
        writeFileSync(join(dir, "one.test.mjs"), `import { it } from "vitest";\nit("one", async () => { ${body} });\n`);
        const env = { ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(VITEST|FORCE_COLOR$|NODE_OPTIONS$|CHIRINDO_TESTS_OUTSIDE$)/.test(k))), NO_COLOR: "1" };
        const r = spawnSync(process.execPath, [join(ROOT, "node_modules", "vitest", "vitest.mjs"), "run", "--root", dir], { cwd: dir, env, encoding: "utf8" });
        return { status: r.status, out: r.stdout + r.stderr };
      };
      const quiet = run(`try { await fetch("https://${HO}/v1/witness/keys"); } catch {}`);
      expect(quiet.out).toMatch(/Tests\s+1 passed/);
      expect(quiet.out).toContain(`a test tried to reach another machine (refused):\n${HO}:443 from `);
      expect(quiet.status).toBe(1);
      const home = run(`await 1;`);
      expect(home.out).toMatch(/Tests\s+1 passed/);
      expect(home.status).toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 60_000);
  it("is refused in this program and in those that a test starts", () => {
    expect(process.env.NODE_OPTIONS).toContain("only-this-machine.cjs");
    expect(process.env.CHIRINDO_TESTS_OUTSIDE).toBeTruthy();
  });
  it("this machine is reached as always", async () => {
    const s = createServer((_q, a) => a.end("here"));
    await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
    const { port } = s.address() as AddressInfo;
    try {
      for (const host of ["127.0.0.1", "localhost"]) expect(await (await fetch(`http://${host}:${port}/`)).text()).toBe("here");
    } finally {
      s.close();
    }
    const r = attempt(`console.log(1)`);
    expect(r.end).not.toThrow();
  });
});
