#!/usr/bin/env node
// Refuses a release that pins no key for Headless Oracle's witness or pledges no next
// one. The publish workflow runs it on the fresh build, before it packs.
//
//   npm run build && node scripts/check-witness-pins.mjs
//
// Exit 0: both are in src/witness-log/pins.ts. Exit 1: don't publish.

import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { pinFindings } from "./release-gate-checks.mjs";

const found = await pinFindings(process.argv[2] ?? resolve(dirname(fileURLToPath(import.meta.url)), ".."));
for (const f of found) console.error(`Not ready to publish: ${f}.`);
if (found.length > 0) process.exitCode = 1;
else console.log("The witness's key and the pledge for the next one are pinned.");
