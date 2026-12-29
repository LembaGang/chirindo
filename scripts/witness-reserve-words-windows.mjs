// Proof on Windows of scripts/witness-reserve-words.mjs, for witness-platforms.yml: Windows PowerShell in a real
// console, the very lines that a person pastes, a key made, checked and handed on, and nothing of it left behind.
//   node scripts/witness-reserve-words-windows.mjs <address of witness-reserve-words.mjs>
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import headless from "@xterm/headless";
import pty from "node-pty";
import { find, readWord } from "./witness-reserve-words.mjs";

const from = process.argv[2];
/** The line that a person pastes, whole. */
const line = (what, address = from) => `Set-PSReadLineOption -HistorySaveStyle SaveNothing; $f="$env:TEMP\\reserve-$(Get-Random).mjs"; irm ${address} -OutFile $f; if (Test-Path $f) { ${what}; del $f } else { "The download failed. Nothing was made." }\r`;
const scripts = () => readdirSync(tmpdir()).filter((f) => /^reserve-\d+\.mjs$/.test(f));
const shell = pty.spawn("powershell.exe", ["-NoLogo", "-NoProfile"], { cols: 120, rows: 30, cwd: tmpdir(), env: process.env });
let raw = "", at = 0;
shell.onData((d) => { raw += d; });
const plain = (s) => s.replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "").replace(/\x1b\[\d*C/g, " ").replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "\n");
async function until(what, limit = 60_000) {
  for (const end = Date.now() + limit; Date.now() < end; await new Promise((r) => setTimeout(r, 50))) {
    const m = what.exec(plain(raw).slice(at));
    if (m) { at += m.index + m[0].length; return m; }
  }
  throw new Error(`never came: ${what}\n${plain(raw).slice(-3000)}`);
}
const type = (s) => shell.write(s);
function must(ok, what) {
  if (!ok) throw new Error(`NOT so: ${what}`);
  console.log(`ok: ${what}`);
}

await until(/PS [A-Z]:[^\n>]*> ?/);
type(line("node $f new", `${from}.missing`));
await until(/\nThe download failed\. Nothing was made\./);
await until(/PS [A-Z]:[^\n>]*> ?/);
must(scripts().length === 0, "a failed download makes nothing and leaves nothing");

type(line("node $f new"));
const closed = /everything else is closed, type "ready" and press Enter\. ?/;
await until(closed);
type("\r"); // pressed too early: nothing happens
await until(closed);
must(!/\d+\. [a-z]{3,8} /.test(plain(raw).slice(at - 400)), "an early Enter shows no words");
type("ready\r");
await until(/on the paper, press Enter\. ?/);
const words = [];
for (const [, n, w] of plain(raw).matchAll(/(\d+)\.\s+([a-z]{3,8})\b/g)) words[n - 1] = w;
must(words.length === 24 && words.every((w) => readWord(w) !== null), "24 words are shown");
type("\r");
for (let i = 0; i < 24; i++) { await until(new RegExp(`Word ${i + 1} of 24: ?`)); type(`${i % 2 ? words[i].slice(0, 4) : words[i]}\r`); }
const [pledge] = await until(/sha256:[0-9a-f]{64}/);
await until(/PS [A-Z]:[^\n>]*> ?/);
const key = find(words.map(readWord), pledge)?.key;
must(key, "the line is the pledge of exactly these words");
/** Everything that a terminal window would still hold, lines that were scrolled away included. */
async function seen(what) {
  const window = new headless.Terminal({ cols: 120, rows: 30, scrollback: 100_000, allowProposedApi: true });
  await new Promise((done) => window.write(raw, done));
  const held = [window.buffer.normal, window.buffer.active].flatMap((b) => Array.from({ length: b.length }, (_, i) => b.getLine(i)?.translateToString(true) ?? ""));
  // The words stand there as "3. word" and "Word 3 of 24: word". One of them in a sentence is chance: "witness", "window"
  // and others are in the list of 2,048 too.
  const found = held.filter((l) => /\bWord \d+ of 24:/.test(l) || words.some((w, i) => new RegExp(`(^|\\D)${i + 1}\\.\\s+${w}\\b`).test(l)) || new Set(l.match(/[a-z]+/g)?.filter((x) => words.includes(x))).size > 3);
  if (found.length || !held.some((l) => l.includes(pledge))) console.log(`the window still holds:\n${held.filter((l) => l).join("\n")}\nand it was sent: ${JSON.stringify(raw.slice(-6000))}`);
  must(held.some((l) => l.includes(pledge)) && found.length === 0, what);
}
await seen("no word is in the window afterwards");
must(scripts().length === 0, "the script is gone");

type(line(`node $f check ${pledge}`));
for (let i = 0; i < 24; i++) { await until(new RegExp(`Word ${i + 1} of 24: ?`)); type(`${words[i]}\r`); }
await until(/Right: this is the key/);
await until(/PS [A-Z]:[^\n>]*> ?/);

// As in OPERATOR_RUNBOOK.md: into an npm script, which stands here for "wrangler secret put".
const taker = join(tmpdir(), "taker");
mkdirSync(taker, { recursive: true });
writeFileSync(join(taker, "package.json"), '{"scripts":{"take":"node taker.mjs"}}');
writeFileSync(join(taker, "taker.mjs"), 'import{readFileSync}from"node:fs";import{createHash}from"node:crypto";const t=readFileSync(0,"utf8").trimEnd();console.log("taken "+t.length+" "+createHash("sha256").update(t).digest("hex"));');
type(line(`$OutputEncoding=[Text.Encoding]::ASCII; node $f recover ${pledge} | npm.cmd --prefix "${taker}" run take`));
for (let i = 0; i < 24; i++) { await until(new RegExp(`Word ${i + 1} of 24: ?`)); type(`${words[i]}\r`); }
const [, length, hash] = await until(/taken\s+(\d+)\s+([0-9a-f]{64})/);
await until(/PS [A-Z]:[^\n>]*> ?/);
must(plain(raw).includes("Its public half"), "it says that only the receiver can say whether the key is stored");
must(length === "64" && hash === createHash("sha256").update(key.toString("hex")).digest("hex"), "what takes the key gets its 64 characters, and nothing else");
await seen("no word is in the window afterwards");
must(!raw.includes(key.toString("hex")), "the key itself was never shown");

const history = join(process.env.APPDATA, "Microsoft", "Windows", "PowerShell", "PSReadLine");
const kept = existsSync(history) ? readdirSync(history).map((f) => readFileSync(join(history, f), "utf8")).join("\n") : "";
must(!words.some((w) => w.length > 5 && new RegExp(`\\b${w}\\b`).test(kept)), `PowerShell's history has none of the words (${kept.length} characters in it)`);
type("exit\r");
setTimeout(() => process.exit(0), 1000);
