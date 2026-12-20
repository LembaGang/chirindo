// A test file whose worker blocks its own event loop: vitest's 5 s test
// timeout is a timer in that worker and never fires. Run only by
// test/stall-watchdog.test.ts, through ./vitest.config.mjs.
import { spawnSync } from "node:child_process";
import { it } from "vitest";

it("finishes", () => {});

it("blocks the worker in a synchronous wait", () => {
  // A synchronous child wait of 120 s: the shape of a spawnSync whose child
  // (or a process holding its pipes) does not end.
  // The last argument tags the child so the test can see it was killed.
  spawnSync(process.execPath, ["-e", "setTimeout(() => {}, 120000)", `stall-fixture-${process.env["STALL_FIXTURE_TAG"] ?? "untagged"}`]);
});
