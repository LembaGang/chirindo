import { defineConfig } from "vitest/config";
import { onlyThisMachine } from "./scripts/only-this-machine.mjs";
import { StallWatchdog } from "./scripts/stall-watchdog.mjs";

// No test reaches another machine, Headless Oracle's live witness above all. Set here, so
// that the workers and every program that a test starts have it.
onlyThisMachine(process.env);

// L-16. Everything else stays vitest's default (no include/exclude, pool or
// timeout changes). Two additions so that a hang fails fast with its file
// named, instead of a silent CI job:
//   - the stall watchdog (scripts/stall-watchdog.mjs), beside the default
//     reporter: a test file with no progress for 180 s is named, with the
//     test it was in, and the run exits 1;
//   - hookTimeout and teardownTimeout written out at vitest's own defaults,
//     so the bounds the watchdog relies on are visible here.
export default defineConfig({
  test: {
    globalSetup: ["./scripts/only-this-machine.mjs"],
    reporters: ["default", new StallWatchdog()],
    hookTimeout: 10_000,
    teardownTimeout: 10_000,
  },
});
