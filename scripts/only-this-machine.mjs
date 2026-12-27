// The other half of only-this-machine.cjs: names the file that attempts are written to, and
// fails the run when there was one, also when the test itself passed.

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export function onlyThisMachine(env) {
  const dir = mkdtempSync(join(tmpdir(), "chirindo-outside-"));
  const file = join(dir, "attempts.txt");
  writeFileSync(file, "");
  env.CHIRINDO_TESTS_OUTSIDE = file;
  const preload = fileURLToPath(new URL("./only-this-machine.cjs", import.meta.url)).replaceAll("\\", "/");
  env.NODE_OPTIONS = `${env.NODE_OPTIONS ?? ""} --require "${preload}"`.trim();
}

// vitest's globalSetup; what it returns runs after the last test.
export default function setup() {
  return () => {
    const file = process.env.CHIRINDO_TESTS_OUTSIDE;
    const attempts = [...new Set(readFileSync(file, "utf8").split("\n").filter(Boolean))];
    rmSync(join(file, ".."), { recursive: true, force: true });
    if (attempts.length > 0) {
      process.exitCode = 1; // vitest prints what a teardown throws, and ends with 0 all the same
      throw new Error(`a test tried to reach another machine (refused):\n${attempts.join("\n")}`);
    }
  };
}
