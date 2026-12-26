// The tampering kit in examples/e015-4-kit, run with the command its own README gives,
// in a copy of the files it uses. Its results file must be the one in the repository, so
// neither the kit's table nor RESULTS.md can go out of date unnoticed.

import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, expect, it } from "vitest";

const repo = fileURLToPath(new URL("..", import.meta.url));
const root = mkdtempSync(join(realpathSync(tmpdir()), "kit-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

it("ends as its README says, with the results that are in the repository", () => {
  const kit = "examples/e015-4-kit";
  const readme = readFileSync(join(repo, kit, "README.md"), "utf8");
  const [install, command] = /```\n(npm ci)\n(npx tsx [\w./-]+)\n```/.exec(readme)!.slice(1);
  expect(install).toBe("npm ci");
  for (const f of ["src", "test/witness-stub.ts", "scripts/fake-mcp-server.ts", "package.json", "tsconfig.json", `${kit}/run.mjs`]) cpSync(join(repo, f), join(root, f), { recursive: true });
  symlinkSync(realpathSync(join(repo, "node_modules")), join(root, "node_modules"), "junction");
  const r = spawnSync(command!, { cwd: root, shell: true, encoding: "utf8", timeout: 110_000 });
  expect(r.stderr).not.toContain("MISMATCH");
  expect(r.stdout).toContain("all 12 outcomes match the expected table");
  expect(r.status).toBe(0);
  expect(readFileSync(join(root, kit, "RESULTS.md"), "utf8")).toBe(readFileSync(join(repo, kit, "RESULTS.md"), "utf8"));
}, 120_000);
