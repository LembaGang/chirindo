// The built `chirindo witness` as a user runs it, against a witness on this machine: a log is recorded, rotated,
// checked, changed and checked again. It uses nothing but Node, so it says on any system whether the command works.
//   npm run build && node scripts/witness-smoke.mjs
import { execFile } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { startReferenceWitness } from "../dist/reference-witness/node.js";

const cli = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
const w = await startReferenceWitness({ keyId: "w1" });
const dir = mkdtempSync(join(tmpdir(), "smoke-"));
const flags = ["--witness", w.url, "--witness-key", w.publicKeyHex, "--witness-name", w.name];
const run = (...args) => new Promise((done) => execFile(process.execPath, [cli, "witness", ...args, ...flags], { cwd: dir, encoding: "utf8", timeout: 120_000 }, (e, out, err) => done({ code: e === null ? 0 : (e.code ?? e.signal), text: out + err })));
let wrong = 0;
const step = async (what, want, says, ...args) => {
  const r = await run(...args);
  const ok = r.code === want && r.text.includes(says);
  console.log(`${ok ? "ok   " : "WRONG"} ${what}: exit ${r.code}, wanted ${want}`);
  if (!ok) wrong++, console.log(r.text);
  return r;
};
const log = join(dir, "agent.log");
writeFileSync(log, '{"n":1}\n{"n":2}\n');
await step("a new log", 0, "WITNESSED: 2 entries", "agent.log");
await step("one action", 0, '"entry":3', "record", "agent.log", '{"tool":"refund"}');
await step("a check", 0, "UNCHANGED", "check", "agent.log");
renameSync(log, `${log}.1`);
writeFileSync(log, '{"n":4}\n');
await new Promise((r) => setTimeout(r, 6_000)); // an older file is read until it was quiet for five seconds
await step("after a rotation", 0, "WITNESSED: 4 entries", "agent.log");
await step("a check of both files", 0, "UNCHANGED", "check", "agent.log.1", "agent.log");
appendFileSync(log, '{"n":5}\r\n');
await step("a line with a Windows ending", 0, "WITNESSED: 5 entries", "agent.log");
await step("evidence", 0, "", "evidence", "agent.log");
writeFileSync(`${log}.1`, readFileSync(`${log}.1`, "utf8").replace('"n":2', '"n":3'));
await step("an entry was changed", 10, "CHANGED", "check", "agent.log.1", "agent.log");
await w.close();
rmSync(dir, { recursive: true, force: true });
console.log(wrong === 0 ? `all right on ${process.platform}, Node ${process.version}` : `${wrong} wrong on ${process.platform}`);
process.exit(wrong === 0 ? 0 : 1);
