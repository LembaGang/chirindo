// `chirindo witness` against the live witness, as somebody runs it who has set nothing: a new log gets its receipts, is
// checked, changed and cut short on copies, and about ten minutes later its receipts are in a signed batch.
//   node scripts/witness-live.mjs <the installed package's dist/cli.js> <a new folder>
// Its receipts stay on record for good, so it runs only when somebody asks for it (.github/workflows/witness-live.yml).
// In the folder <new folder>/to-keep is what a later check needs, and no key.
import { execFile } from "node:child_process";
import { appendFileSync, copyFileSync, cpSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const [cli, folder] = process.argv.slice(2);
if (!cli || !folder) { console.error("Usage: node scripts/witness-live.mjs <dist/cli.js> <a new folder>"); process.exit(2); }
const at = resolve(cli), dir = resolve(folder, "log"), keep = resolve(folder, "to-keep");
mkdirSync(dir, { recursive: true });
mkdirSync(keep);
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("CHIRINDO_")));
const run = (cwd, ...args) => new Promise((done) => execFile(process.execPath, [at, ...args], { cwd, env, encoding: "utf8", timeout: 120_000 }, (e, out, err) => done({ code: e === null ? 0 : (e.code ?? e.signal), out, text: out + err })));
let wrong = 0;
const step = async (what, want, says, cwd, ...args) => {
  const t = Date.now(), r = await run(cwd, "witness", ...args), ok = r.code === want && r.text.includes(says);
  console.log(`${ok ? "ok   " : "WRONG"} ${what}: exit ${r.code}, wanted ${want}, ${Date.now() - t} ms\n        ${r.text.trim().split("\n").slice(0, ok ? 2 : 40).join("\n        ")}`);
  if (!ok) wrong++;
  return r;
};
const line = (n) => appendFileSync(join(dir, "agent.log"), `${JSON.stringify({ at: new Date().toISOString(), n, refund: `${n}.00` })}\n`);

console.log(`version ${(await run(dir, "--version")).out.trim()} on ${process.platform}, Node ${process.version}`);
for (const n of [1, 2, 3]) line(n);
await step("a new log's first receipt", 0, "WITNESSED: 3 entries", dir, "agent.log");
const id = (await run(dir, "witness", "id", "agent.log")).out.trim();
console.log(`log ID ${id}`);
await step("one action", 0, '"entry":4', dir, "record", "agent.log", '{"n":4,"refund":"4.00"}');
await step("the log", 0, "UNCHANGED", dir, "check", "agent.log", "--id", id);
await step("entry 2's own receipt", 0, "", dir, "receipt", "agent.log", "2", "--out", "entry-2.json");
await step("that receipt", 0, "VALID", dir, "verify", "entry-2.json");
const copy = (name, change) => {
  const to = resolve(folder, name);
  cpSync(dir, to, { recursive: true });
  writeFileSync(join(to, "agent.log"), change(readFileSync(join(to, "agent.log"), "utf8")));
  return to;
};
await step("a copy with entry 2 changed", 10, "CHANGED", copy("changed", (s) => s.replace('"refund":"2.00"', '"refund":"0.20"')), "check", "agent.log", "--id", id);
await step("a copy without entry 2", 10, "CHANGED", copy("removed", (s) => s.split("\n").filter((l) => !l.includes('"refund":"2.00"')).join("\n")), "check", "agent.log", "--id", id);
await step("a copy without its last entry", 11, "SHORTER", copy("shorter", (s) => s.replace(/[^\n]*\n$/, "")), "check", "agent.log", "--id", id);
for (const f of ["agent.log", "agent.log.witness", "entry-2.json"]) copyFileSync(join(dir, f), join(keep, f));
writeFileSync(join(keep, "log-id.txt"), `${id}\n`);

console.log("waiting twelve minutes for the batch");
await new Promise((r) => setTimeout(r, 12 * 60_000));
await step("the witness's chain of batches", 0, "", dir, "batches");
await step("the log, with its batch", 0, "UNCHANGED", dir, "check", "agent.log", "--id", id);
copyFileSync(join(dir, "agent.log.witness"), join(keep, "agent.log.witness"));
console.log(wrong === 0 ? "all right" : `${wrong} wrong`);
process.exitCode = wrong === 0 ? 0 : 1;
