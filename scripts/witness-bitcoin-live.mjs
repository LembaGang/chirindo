// Whether the Bitcoin proof of a log that was kept at the live witness has arrived, with the published command.
//   node scripts/witness-bitcoin-live.mjs <the installed package's dist/cli.js> <a folder that witness-live.mjs kept>
// It only reads: the folder holds no key, so nothing can be recorded with it. It looks at copies of the folder.
import { execFile } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const [cli, kept] = process.argv.slice(2);
if (!cli || !kept) { console.error("Usage: node scripts/witness-bitcoin-live.mjs <dist/cli.js> <a kept folder>"); process.exit(2); }
const at = resolve(cli), root = mkdtempSync(join(tmpdir(), "bitcoin-"));
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("CHIRINDO_")));
const run = (cwd, ...args) => new Promise((done) => execFile(process.execPath, [at, ...args], { cwd, env, encoding: "utf8", timeout: 120_000 }, (e, out, err) => done({ code: e === null ? 0 : (e.code ?? e.signal), out, text: out + err })));
const copy = (name) => { const to = join(root, name); cpSync(resolve(kept), to, { recursive: true }); return to; };
const id = readFileSync(join(kept, "log-id.txt"), "utf8").trim();
let wrong = 0;
const step = async (what, want, says, cwd, ...args) => {
  const r = await run(cwd, "witness", ...args), ok = r.code === want && says.every((s) => r.text.includes(s));
  console.log(`${ok ? "ok   " : "WRONG"} ${what}: exit ${r.code}, wanted ${want}\n        ${r.text.trim().split("\n").join("\n        ")}\n`);
  if (!ok) wrong++;
};
const change = (dir, how) => writeFileSync(join(dir, "agent.log"), how(readFileSync(join(dir, "agent.log"), "utf8")));

console.log(`version ${(await run(root, "--version")).out.trim()}, log ID ${id}\n`);
const a = copy("as-kept");
await step("the log, against its Bitcoin block", 0, ["UNCHANGED", "Bitcoin: confirmed"], a, "check", "agent.log", "--id", id, "--bitcoin");
await step("a receipt for entry 2, made now", 0, [], a, "receipt", "agent.log", "2", "--out", "entry-2-now.json");
await step("that receipt, against its Bitcoin block", 0, ["VALID", "Bitcoin: confirmed"], a, "verify", "entry-2-now.json", "--bitcoin");
await step("the proof file, made up to date", 0, [], a, "evidence", "agent.log");
await step("the log by its files alone, with nobody asked", 7, ["UNCHANGED"], a, "check", "agent.log", "--id", id, "--offline");
const b = copy("changed");
change(b, (s) => s.replace('"refund":"2.00"', '"refund":"0.20"'));
await step("a copy with entry 2 changed", 10, ["CHANGED"], b, "check", "agent.log", "--id", id, "--bitcoin");
const c = copy("shorter");
change(c, (s) => s.replace(/[^\n]*\n$/, ""));
await step("a copy without its last entry", 11, ["SHORTER"], c, "check", "agent.log", "--id", id, "--bitcoin");
await step("the witness's chain of batches", 0, [], a, "batches");
console.log(wrong === 0 ? "all right" : `${wrong} wrong`);
process.exitCode = wrong === 0 ? 0 : 1;
