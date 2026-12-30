// What somebody gets who reads our published texts today and copies their first commands, on a machine with nothing set.
//   node scripts/witness-pages-live.mjs <a new folder>
// Its receipts stay on record for good, so it runs only when somebody asks for it (.github/workflows/witness-live.yml, "pages").
import { createHash } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const folder = resolve(process.argv[2]);
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("CHIRINDO_")));
let wrong = 0;
const say = (ok, what, text = "") => { if (!ok) wrong++; console.log(`${ok ? "ok   " : "WRONG"} ${what}${text ? `\n        ${text.trim().split("\n").slice(0, ok ? 6 : 40).join("\n        ")}` : ""}`); };
const get = async (url) => { const r = await fetch(url); return { status: r.status, type: r.headers.get("content-type"), text: await r.text() }; };
const sha = (s) => createHash("sha256").update(s).digest("hex");

// Every published text: does it answer, and which version and commands does it name?
const SITE = "https://headlessoracle.com", API = "https://api.headlessoracle.com";
const commands = new Map();
for (const url of [`${SITE}/llms.txt`, `${API}/llms.txt`, `${API}/llms-full.txt`, `${API}/AGENTS.md`, `${API}/SKILL.md`, `${SITE}/index.md`, `${SITE}/witness.md`, `${SITE}/prove-agent-log.md`, `${SITE}/auditors.md`, `${SITE}/docs.md`, `${SITE}/pricing.md`, `${SITE}/verify.md`]) {
  const r = await get(url);
  const found = [...new Set(r.text.match(/npx (?:-y )?@headlessoracle\/chirindo witness[^\n`]*/g) ?? [])];
  for (const c of found) commands.set(c.trim(), [...(commands.get(c.trim()) ?? []), url]);
  console.log(`${r.status === 200 ? "ok   " : "WRONG"} ${url}: ${r.status} ${r.type} ${r.text.length} characters, sha256 ${sha(r.text)}; versions named: ${[...new Set(r.text.match(/\b0\.\d+\.\d+\b/g) ?? [])].join(", ")}`);
  if (r.status !== 200) wrong++;
  if (/llms|AGENTS|SKILL/.test(url)) {
    say(/0\.9\.0/.test(r.text), `${url} names 0.9.0`);
    console.log(`        first lines:\n        | ${r.text.split("\n").slice(0, 32).join("\n        | ")}`);
  }
}
for (const host of [SITE, API]) {
  const m = await get(`${host}/sitemap.xml`);
  console.log(`${host}/sitemap.xml: ${m.status}, prove-agent-log ${m.text.includes("/prove-agent-log") ? "listed" : "not listed"}`);
}
console.log(`\ncommands on them:\n${[...commands].map(([c, u]) => `  ${c}   (${u.length} texts)`).join("\n")}\n`);
const pick = (part) => { const c = [...commands.keys()].find((x) => x.includes(part)); if (!c) { say(false, `no text has a command with "${part}"`); } return c; };

// The first command, copied as it stands: the log isn't there yet, then the agent writes.
const dir = join(folder, "copied");
mkdirSync(dir, { recursive: true });
const shell = (cmd, cwd = dir) => { const r = spawnSync("bash", ["-c", cmd], { cwd, env, encoding: "utf8", timeout: 180_000, input: "" }); return { code: r.status, text: r.stdout + r.stderr }; };
const first = pick("agent.log --follow");
const p = spawn("bash", ["-c", `exec ${first}`], { cwd: dir, env, detached: true });
let out = "";
p.stdout.on("data", (b) => { out += b; });
p.stderr.on("data", (b) => { out += b; });
const until = async (test, seconds) => { for (let i = 0; i < seconds * 4 && !test(); i++) await new Promise((r) => setTimeout(r, 250)); return test(); };
await until(() => out.includes("Watching"), 90);
for (const n of [1, 2, 3]) { appendFileSync(join(dir, "agent.log"), `${JSON.stringify({ at: new Date().toISOString(), order: "A-1042", n })}\n`); await new Promise((r) => setTimeout(r, 1500)); }
const got = await until(() => /entry 3: receipt signed|entries 1 to 3: receipt|entries 2 to 3: receipt/.test(out), 60);
say(got, first, out);
if (got) console.log(`        ${out.trim().split("\n").slice(6).join("\n        ")}`);
process.kill(-p.pid, "SIGINT");
await new Promise((r) => setTimeout(r, 2000));
const id = out.match(/[\w-]{43}\/wl1-[\w-]{43}/)?.[0];
console.log(`log ID ${id}`);

const answer = (cmd, want, says) => { const r = shell(cmd); say(r.code === want && r.text.includes(says), `${cmd}: exit ${r.code}, wanted ${want}`, r.text); };
answer(pick("check agent.log --id <log ID>").replace("<log ID>", id), 0, "UNCHANGED");
answer(pick("check --id <log ID> --max-age 24h").replace("<log ID>", id), 0, "");
answer(pick("record agent.log '{\"refund\""), 0, "receipt");
answer(pick("receipt agent.log 2"), 0, "");
answer(pick("verify entry-2.json"), 0, "VALID");
const kept = readFileSync(join(dir, "agent.log"), "utf8");
writeFileSync(join(dir, "agent.log"), kept.replace('"n":2', '"n":9'));
answer(pick("check agent.log --id <log ID>").replace("<log ID>", id), 10, "CHANGED");
writeFileSync(join(dir, "agent.log"), kept);

// The MCP server, started with the command on the page, as an MCP client does it.
const mcp = pick("witness mcp /full/path/to/agent.log").replace("/full/path/to/agent.log", join(folder, "mcp-agent.log"));
const s = spawn("bash", ["-c", `exec ${mcp}`], { cwd: folder, env, detached: true });
let answers = "", err = "";
s.stdout.on("data", (b) => { answers += b; });
s.stderr.on("data", (b) => { err += b; });
const ask = async (id, method, params) => {
  s.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
  await until(() => answers.split("\n").some((l) => l.includes(`"id":${id}`)), 90);
  return answers.split("\n").find((l) => l.includes(`"id":${id}`)) ?? `no answer. ${err}`;
};
const hello = await ask(1, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "pages-check", version: "1" } });
s.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
say(hello.includes("serverInfo"), mcp, hello.slice(0, 300));
const tools = await ask(2, "tools/list", {});
const names = [...tools.matchAll(/"name":"(\w+)"/g)].map((m) => m[1]);
say(["record_action", "check_log", "get_receipt", "get_log_id", "make_evidence"].every((n) => names.includes(n)), `the five tools the page names`, names.join(", "));
const rec = await ask(3, "tools/call", { name: "record_action", arguments: { action: { refund: "R-1", amount: "49.00" } } });
say(/receipt/.test(rec) && !/"isError":true/.test(rec), "record_action", rec.slice(0, 500));
const chk = await ask(4, "tools/call", { name: "check_log", arguments: {} });
say(chk.includes("UNCHANGED"), "check_log", chk.slice(0, 500));
process.kill(-s.pid, "SIGTERM");

console.log(wrong === 0 ? "all right" : `${wrong} wrong`);
process.exit(wrong === 0 ? 0 : 1);
