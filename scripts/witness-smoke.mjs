// The built `chirindo witness` as a user runs it, against a witness on this machine. It uses nothing but Node.
//   npm run build
//   node scripts/witness-smoke.mjs                 a log is recorded, rotated, checked, changed and checked again
//   node scripts/witness-smoke.mjs make <folder>   the same, and the log is left there, to be checked on another system
//   node scripts/witness-smoke.mjs check <folder>  checks that one, without its witness; and on Windows, that no record is kept
import { execFile } from "node:child_process";
import { appendFileSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { startReferenceWitness } from "../dist/reference-witness/node.js";

const cli = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
const [mode = "all", folder = ""] = process.argv.slice(2);
const dir = mkdtempSync(join(tmpdir(), "smoke-"));
let flags = [];
const run = (...args) => new Promise((done) => execFile(process.execPath, [cli, "witness", ...args, ...flags], { cwd: dir, encoding: "utf8", timeout: 120_000 }, (e, out, err) => done({ code: e === null ? 0 : (e.code ?? e.signal), text: out + err })));
let wrong = 0;
const step = async (what, want, says, ...args) => {
  const r = await run(...args);
  const ok = r.code === want && r.text.includes(says);
  console.log(`${ok ? "ok   " : "WRONG"} ${what}: exit ${r.code}, wanted ${want}`);
  if (!ok) wrong++, console.log(r.text);
};
const log = join(dir, "agent.log");
const older = `${log}.1`;
const change = () => writeFileSync(older, readFileSync(older, "utf8").replace('"n":2', '"n":3'));

if (mode === "check") {
  for (const f of readdirSync(folder)) copyFileSync(join(folder, f), join(dir, f));
  const given = JSON.parse(readFileSync(join(dir, "given.json"), "utf8"));
  flags = given.flags;
  // Its witness is gone, so the proof file alone has to answer.
  await step("a check of a log from another system", 7, "UNCHANGED", "check", "agent.log.1", "agent.log", `--id=${given.id}`, "--offline");
  await step("one entry's receipt", 7, "VALID", "verify", "entry.json", "--offline");
  change();
  await step("an entry was changed", 10, "CHANGED", "check", "agent.log.1", "agent.log", `--id=${given.id}`, "--offline");
  if (process.platform === "win32") {
    writeFileSync(join(dir, "new.log"), "one\n");
    await step("no record is kept on Windows", 2, "on Windows this version checks logs", "new.log");
    await step("nor an entry", 2, "NOT RECORDED", "record", "new.log", "two");
    if (readFileSync(join(dir, "new.log"), "utf8") !== "one\n" || readdirSync(dir).includes("new.log.witness")) wrong++, console.log("WRONG something was written");
  }
} else {
  const w = await startReferenceWitness({ keyId: "w1" });
  flags = ["--witness", w.url, "--witness-key", w.publicKeyHex, "--witness-name", w.name];
  writeFileSync(log, '{"n":1}\n{"n":2}\n');
  await step("a new log", 0, "WITNESSED: 2 entries", "agent.log");
  await step("one action", 0, '"entry":3', "record", "agent.log", '{"tool":"refund"}');
  await step("a check", 0, "UNCHANGED", "check", "agent.log");
  renameSync(log, older);
  writeFileSync(log, '{"n":4}\n');
  await new Promise((r) => setTimeout(r, 6_000)); // an older file is read until it was quiet for five seconds
  await step("after a rotation", 0, "WITNESSED: 4 entries", "agent.log");
  await step("a check of both files", 0, "UNCHANGED", "check", "agent.log.1", "agent.log");
  appendFileSync(log, '{"n":5}\r\n');
  await step("a line with a Windows ending", 0, "WITNESSED: 5 entries", "agent.log");
  await step("one entry's receipt", 0, "", "receipt", "agent.log", "5", "--out", "entry.json");
  if (mode === "make") {
    mkdirSync(folder, { recursive: true });
    for (const f of ["agent.log.1", "agent.log", "agent.log.witness", "entry.json"]) copyFileSync(join(dir, f), join(folder, f));
    writeFileSync(join(folder, "given.json"), JSON.stringify({ flags, id: (await run("id", "agent.log")).text.trim() }));
  }
  change();
  await step("an entry was changed", 10, "CHANGED", "check", "agent.log.1", "agent.log");
  await w.close();
}
rmSync(dir, { recursive: true, force: true });
console.log(wrong === 0 ? `all right on ${process.platform}, Node ${process.version}` : `${wrong} wrong on ${process.platform}`);
process.exit(wrong === 0 ? 0 : 1);
