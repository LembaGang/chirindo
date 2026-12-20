// The stall fixture's own config (test/stall-watchdog.test.ts): only the
// *.stall.ts files here, with the real watchdog. The budget comes from
// CHIRINDO_TEST_STALL_MS, which the test sets low.
import { StallWatchdog } from "../../../scripts/stall-watchdog.mjs";

export default {
  test: {
    include: ["*.stall.ts"],
    reporters: ["default", new StallWatchdog()],
  },
};
