// Erasing while real programs do what they do to a log: `cat`, `tee` and a shell add lines, logrotate
// or `mv` rotates it, gzip packs, an editor saves by rename, a backup comes back, a second log beside
// it is erased at the same time, somebody checks. The command itself runs as a process of its own and
// is killed at a random moment or write, finds the disk full, or is started twice. Says what went
// wrong, or null. Used by witness-erase-life.test.ts, and by hand on the built command:
//   npx tsx test/witness-erase-life.ts <cases> <first seed> <at once>

import { execFile, spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { gunzipSync } from "node:zlib";
import { startReferenceWitness } from "../src/reference-witness/node.js";
import { loadIdentity, stateDirFor } from "../src/witness-log/state.js";

export interface Tools {
  cli: string[]; // node's arguments that run the command
  witness: string[];
  hook: string;
  logrotate: { bin: string; env: Record<string, string> } | null;
  tally: Map<string, number>;
}

const PAGE = 4096;
// Ends the process just before its KILL_AT'th change of the disk, or from FAIL_FROM on lets none
// succeed that needs room. A process can be stopped in the middle of a write only between pages.
const HOOK = `const fs=require("node:fs");const {syncBuiltinESMExports}=require("node:module");
const {KILL_AT=0,FAIL_FROM=Infinity,CUT}=process.env;let n=0;
for(const f of ["writeFileSync","appendFileSync","renameSync","rmSync","ftruncateSync","writeSync","futimesSync","mkdirSync"]){const r=fs[f];fs[f]=function(...a){
if(f==="writeSync"&&(a[0]===1||a[0]===2))return r.apply(this,a);
n++;
if(n===Number(KILL_AT)){if(CUT&&f==="writeSync"&&typeof a[4]==="number"){const cut=Math.floor((a[4]+a[3]-1)/${PAGE})*${PAGE}-a[4];if(cut>0)r.call(this,a[0],a[1],a[2],cut,a[4]);}process.kill(process.pid,"SIGKILL");for(;;);}
if(n>=Number(FAIL_FROM)&&/write|append|mkdir/.test(f)&&!(f==="writeSync"&&typeof a[4]==="number"&&a[4]+a[3]<=fs.fstatSync(a[0]).size))throw Object.assign(new Error("ENOSPC: no space left on device, "+f),{code:"ENOSPC"});
return r.apply(this,a)}}
syncBuiltinESMExports();`;

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));
const read = (f: string): Buffer => (f.endsWith(".gz") ? gunzipSync(fs.readFileSync(f)) : fs.readFileSync(f));
const entriesOf = (f: string): string[] => read(f).toString("utf8").split("\n").slice(0, -1).map((l) => l.replace(/\r$/, "")).filter((l) => l !== "");
const isFiller = (l: string): boolean => /^(\{"erased":true\} *|\{\} *|0)$/.test(l);
const isOurs = (l: string): boolean => l.includes('"type":"witness.');
const sh = (cmd: string, args: string[], env: Record<string, string> = {}): Promise<number> =>
  new Promise((r) => execFile(cmd, args, { env: { ...process.env, ...env } }, (e) => r(e === null ? 0 : Number((e as { code?: unknown }).code ?? -1))));

// A program that adds lines, fed through a pipe.
const WAYS = {
  cat: ['exec cat >>"$1"'],
  tee: ['exec tee -a "$1" >/dev/null'],
  "opens it for each line": ['while IFS= read -r l; do printf "%s\\n" "$l" >>"$1"; done'],
};
class Program {
  private child: ChildProcess | null = null;
  private done = Promise.resolve();
  constructor(readonly way: keyof typeof WAYS, readonly log: string) {}
  write(text: string): void {
    if (this.child === null) {
      const c = (this.child = spawn("sh", ["-c", WAYS[this.way][0]!, "sh", this.log], { stdio: ["pipe", "ignore", "ignore"] }));
      this.done = new Promise((r) => c.on("exit", () => r()));
    }
    this.child.stdin!.write(text);
  }
  // Until all it was given is written. The next line starts it anew.
  async stop(): Promise<void> {
    this.child?.stdin!.end();
    this.child = null;
    await this.done;
  }
}

interface Ran {
  code: number;
  killed: boolean;
  text: string;
}

export async function oneLife(seed: number, t: Tools, root: string): Promise<string | null> {
  let s = (seed * 2654435761) % 2 ** 31;
  const rnd = (n: number): number => Math.floor(((s = (s * 1103515245 + 12345) % 2 ** 31) / 2 ** 31) * n);
  const pick = <T>(of: readonly T[]): T => of[rnd(of.length)]!;
  const base = fs.mkdtempSync(join(root, `life-${seed}-`));
  const real = join(base, "logs");
  const backup = join(base, "backup");
  fs.mkdirSync(real);
  const dir = rnd(8) === 0 ? join(base, "link") : real;
  if (dir !== real) fs.symlinkSync("logs", dir);
  const did: string[] = [];
  const count = (what: string): void => void t.tally.set(what, (t.tally.get(what) ?? 0) + 1);

  const how = {
    by: t.logrotate !== null && rnd(3) > 0 ? "logrotate" : "mv",
    copy: rnd(4) === 0,
    compress: pick(["", "compress", "compress\ndelaycompress"]),
    dates: rnd(4) === 0,
    create: rnd(2) === 0,
  };
  if (how.by === "mv") Object.assign(how, { dates: false, compress: "" });
  const conf = join(base, "rotate.conf");

  let quietly = false;
  class Log {
    readonly path: string;
    readonly programs: Program[];
    readonly sent: string[][] = [];
    id = "";
    erase: number[] = [];
    start: string[] = [];
    secrets: [string, Buffer][] = [];
    private busy = false;
    private running: Promise<void>[] = [];
    constructor(readonly name: string) {
      this.path = join(dir, name);
      this.programs = Array.from({ length: 1 + rnd(2) }, () => new Program(pick(Object.keys(WAYS) as (keyof typeof WAYS)[]), this.path));
      this.sent = this.programs.map(() => []);
    }
    line(who: number): string {
      const n = this.sent[who]!.length;
      const kind = rnd(12);
      if (kind < 3) return "ok";
      if (kind === 3) return pick(["1", "{}", "[]", "no", "0"]);
      return `{"by":"${this.name}/${who}","n":${n},"who":"SECRET-${seed}-${who}-${n}."${kind === 4 ? `,"x":"${"long ".repeat(rnd(300))}"` : kind === 5 && rnd(3) === 0 ? `,"x":"${"é".repeat(2500)}"` : ""}}`;
    }
    add(who: number): void {
      const l = this.line(who);
      this.sent[who]!.push(l);
      this.programs[who]!.write(l + pick(["\n", "\n", "\n", "\n", "\r\n", "\n\n"]));
    }
    // Lines come until `stop`.
    go(): void {
      this.busy = true;
      this.running = this.programs.map(async (_, who) => {
        while (this.busy) {
          if (!quietly) this.add(who);
          await sleep(1 + rnd(60));
        }
      });
    }
    async stop(): Promise<void> {
      this.busy = false;
      await Promise.all(this.running);
      await this.closed();
    }
    closed = async (): Promise<void> => void (await Promise.all(this.programs.map((p) => p.stop())));
    // Oldest first; of two forms of one file the first.
    files(): string[] {
      const at = (f: string): number => Number(/^\.(\d+)/.exec(f.slice(this.name.length))?.[1] ?? 0);
      const all = fs.readdirSync(real).filter((f) => f === this.name || (f.startsWith(this.name) && /^(\.\d+|-\d{8}-\d+)(\.gz)?$/.test(f.slice(this.name.length))));
      const one = all.filter((f) => !f.endsWith(".gz") || !all.includes(f.slice(0, -3)));
      const older = one.filter((f) => f !== this.name).sort((a, b) => at(b) - at(a) || (a < b ? -1 : 1));
      return [...older, ...one.filter((f) => f === this.name)].map((f) => join(dir, f));
    }
    all = (): string[] => this.files().flatMap(entriesOf);
  }
  const logs = [new Log("agent.log"), ...(rnd(3) === 0 ? [new Log("agent-1.log")] : [])];

  const cli = (args: string[], o: { env?: Record<string, string>; killAfter?: number; umask?: string } = {}): Promise<Ran> =>
    new Promise((r) => {
      const hook = o.env === undefined ? [] : ["--require", t.hook];
      const witness = args[0] === "erase" || args[0] === "id" ? [] : t.witness;
      const child = execFile("sh", ["-c", 'umask $0; exec "$@"', o.umask ?? "022", process.execPath, ...hook, ...t.cli, "witness", ...args, ...witness], { env: { ...process.env, ...o.env }, maxBuffer: 1e8 }, (e, out, err) => {
        const x = e as { code?: unknown; signal?: string } | null;
        const killed = x?.signal === "SIGKILL" || x?.code === 137;
        r({ code: x === null ? 0 : typeof x.code === "number" ? x.code : -1, killed, text: out + err });
      });
      if (o.killAfter !== undefined) setTimeout(() => child.kill("SIGKILL"), o.killAfter).unref();
    });

  const quiet = async (what: () => Promise<unknown>): Promise<void> => {
    quietly = true;
    await Promise.all(logs.map((l) => l.closed()));
    await what();
    quietly = false;
  };
  let rotated = false;
  let stay = false;
  const rotate = async (): Promise<void> => {
    if (stay) return;
    rotated = true;
    const run = async (): Promise<void> => {
      if (how.by === "logrotate") {
        fs.writeFileSync(conf, `${join(dir, "agent")}*.log {\nrotate 50\nmissingok\n${how.copy ? "copytruncate" : how.create ? "create" : "nocreate"}\n${how.compress}\n${how.dates ? "dateext\ndateformat -%Y%m%d-%s" : ""}\n}\n`, { mode: 0o644 });
        await sh(t.logrotate!.bin, ["-f", "-s", join(base, "rotate.state"), conf], t.logrotate!.env);
        return;
      }
      for (const { path } of logs) {
        if (!fs.existsSync(path)) continue;
        for (let i = 40; i > 0; i--) for (const z of ["", ".gz"]) if (fs.existsSync(`${path}.${i}${z}`)) fs.renameSync(`${path}.${i}${z}`, `${path}.${i + 1}${z}`);
        if (how.copy) await sh("cp", ["-p", path, `${path}.1`]), fs.truncateSync(path);
        else await sh("mv", [path, `${path}.1`]);
        if (!how.copy && how.create) await sh("sh", ["-c", ': >>"$0"', path]);
      }
    };
    // What copies and empties, or packs at once, loses what is written meanwhile. That is no erasure's doing.
    if (how.copy || how.compress === "compress") return quiet(run);
    await run();
    await sleep(rnd(100));
    await Promise.all(logs.map((l) => l.closed()));
  };
  const ops: Record<string, (l: Log) => Promise<unknown>> = {
    rotate,
    gzip: async (l) => {
      const f = l.files().slice(0, -1).filter((x) => !x.endsWith(".gz") && x !== l.path);
      if (f.length === 0) return;
      const keep = rnd(3) === 0;
      // logrotate leaves such a file where it is, and gives its number to another one.
      if (how.by === "logrotate" && (keep || how.compress === "")) stay = true;
      await sh("gzip", [...(keep ? ["-k"] : []), pick(["-1", "-9"]), pick(f)]);
    },
    // What is added between an editor's look and its rename is lost, a notice too: it is quick here.
    "save by rename": (l) => quiet(async () => {
      if (!fs.existsSync(l.path)) return;
      const swp = `${l.path}.swp`;
      await sh("cp", ["-p", l.path, swp]);
      if (fs.statSync(l.path).size === fs.statSync(swp).size) fs.renameSync(swp, l.path);
      else fs.rmSync(swp);
    }),
    restore: async (l) => {
      const f = l.files().filter((x) => x !== l.path);
      if (rotated || f.length === 0) return;
      const x = pick(f);
      const from = join(backup, x.slice(dir.length + 1));
      if (fs.existsSync(from)) await sh("cp", ["-p", ...(rnd(2) ? ["--remove-destination"] : []), from, x]);
    },
    check: async (l) => {
      const files = l.files();
      if (files.at(-1) !== l.path) return;
      const c = await cli(["check", ...files, `--id=${l.id}`]);
      count(`check while it goes on: ${c.code}`);
      // Nobody can tell any more that what a backup brought back is what was erased.
      const back = c.code === 10 && did.includes("restore") && /ANNOUNCED AS ERASED|something else there/.test(c.text);
      const packed = c.code === 4 && /\.gz" (can't be unpacked|is damaged)/.test(c.text); // it is being written, or that was stopped
      if ([0, 5, 12].includes(c.code) || back || packed) return;
      fs.cpSync(real, join(base, "then"), { recursive: true });
      throw new Error(`a check said ${c.code} meanwhile: ${c.text.slice(0, 600)}`);
    },
    nothing: () => Promise.resolve(),
  };

  try {
    // The log so far, all of it on record.
    for (let i = 1 + rnd(3); i >= 0; i--) {
      for (const l of logs) for (let k = 2 + rnd(9); k > 0; k--) l.add(rnd(l.programs.length));
      await quiet(() => Promise.resolve());
      for (const l of logs) {
        const r = await cli([l.path]);
        if (r.text.includes("it isn't certain which files belong to it")) return count("asked before anything"), null;
        if (r.code !== 0) throw new Error(`before anything: ${r.text}`);
      }
      if (i > 0) await rotate(), did.push("rotated");
    }
    for (const l of logs) {
      if (!fs.existsSync(l.path)) fs.writeFileSync(l.path, "");
      l.id = (await cli(["id", l.path])).text.trim();
      l.start = l.all();
      const can = l.start.flatMap((x, i) => (isOurs(x) || isFiller(x) ? [] : [i + 1]));
      for (let k = 1 + rnd(3); k > 0; k--) l.erase.push(pick(can));
      l.erase = [...new Set(l.erase)].sort((a, b) => a - b);
      const { salts } = loadIdentity(stateDirFor(l.path));
      for (const n of l.erase) {
        const text = Buffer.from(l.start[n - 1]!);
        const hash = createHash("sha256").update(text).digest();
        if (text.includes("SECRET")) for (const b of [text, hash, Buffer.from(hash.toString("hex"))]) l.secrets.push([`entry ${n}`, b]);
        const salt = salts.salt(n)!;
        for (const b of [salt, Buffer.from(salt.toString("hex")), Buffer.from(salts.whole!.toString("hex"))]) l.secrets.push([`the key for entry ${n}`, b]);
      }
    }
    if (rnd(4) === 0) for (const f of logs.flatMap((l) => l.files().slice(0, -1))) rnd(2) ? fs.chmodSync(f, 0o444) : (fs.mkdirSync(join(base, "keep"), { recursive: true }), fs.linkSync(f, join(base, "keep", f.split("/").at(-1)!)));
    await sh("cp", ["-a", `${real}/.`, backup]);
    rotated = false;
    const before = new Map(logs.flatMap((l) => l.files()).map((f) => [f, fs.statSync(f)]));
    let calm = true;

    const again = (l: Log): string[] => ["erase", l.path, ...l.erase.map(String), "--yes"];
    const umask = pick(["022", "022", "077", "000"]);
    for (const l of logs) l.go();
    for (let round = rnd(4) === 0 ? 2 : 1; round > 0; round--) {
      const runs = logs.map(async (l) => {
        const mode = pick(["whole", "whole", "killed", "killed at a write", "killed at a write", "disk full", "twice at once"]);
        did.push(`${l.name} ${l.erase.join(" ")}: ${mode}`);
        const o = {
          umask,
          ...(mode === "killed" ? { killAfter: 100 + rnd(1500) } : {}),
          ...(mode === "killed at a write" ? { env: { KILL_AT: String(1 + rnd(60)), CUT: rnd(2) ? "1" : "" } } : {}),
          ...(mode === "disk full" ? { env: { FAIL_FROM: String(1 + rnd(60)) } } : {}),
        };
        const all = await Promise.all([cli(again(l), o), ...(mode === "twice at once" ? [cli(again(l), { umask })] : [])]);
        for (const r of all) did.push(r.killed ? "killed" : `exit ${r.code}`), count(`${mode}: ${r.killed ? "killed" : r.code}`);
        for (const r of all) if (![0, 2, 4, 5].includes(r.code) && !r.killed) throw new Error(`erase: ${r.code} ${r.text.slice(0, 600)}`);
      });
      const others = (async () => {
        for (let k = rnd(5); k > 0; k--) {
          await sleep(rnd(500));
          const name = pick(["rotate", "rotate", "gzip", "gzip", "save by rename", "restore", "check", "check"]);
          if (name !== "check") calm = false;
          did.push(name);
          await ops[name]!(pick(logs));
        }
      })();
      const ended = await Promise.allSettled([...runs, others]);
      for (const e of ended) if (e.status === "rejected") throw e.reason;
      for (const l of logs) await ops["check"]!(l);
      const op = pick(["nothing", "nothing", "rotate", "gzip", "save by rename"]);
      if (op !== "nothing") calm = false;
      did.push(op);
      await ops[op]!(pick(logs));
    }
    for (const l of logs) await l.stop();

    // The same command once more, with nothing else going on.
    for (let pass = 0; pass < (rnd(6) === 0 ? 2 : 1); pass++) for (const l of logs) {
      if (pass === 1) await sh("cp", ["-a", `${join(backup, ".witness", l.name)}/.`, stateDirFor(l.path)]), did.push("older private folder");
      if (!fs.existsSync(l.path)) l.add(0), await l.closed();
      let r = await cli(again(l));
      for (let i = 0; i < 14 && r.text.includes("another process gets"); i++) await sleep(1_000), (r = await cli(again(l)));
      if (process.env["SAY"] && r.code) console.log(seed, r.text.slice(0, 500), JSON.stringify(how), did.join("; "));
      if (/it isn't certain which files belong to it|Run once with every older file/.test(r.text)) {
        count(r.text.includes("leaves") ? "asked for older files, older private folder" : `asked which files are its own, ${how.by} copy ${how.copy}`);
        // The command that names the most files is the true one here: all of them are the log's.
        const [longest] = [...r.text.matchAll(/(?: --rotated \S+)+/g)].map(([m]) => m.trim().split(" ")).sort((a, b) => b.length - a.length);
        const w = await cli([l.path, ...(longest?.[1]?.startsWith("/") === true ? longest : l.files().slice(0, -1).flatMap((f) => ["--rotated", f]))]);
        if (w.code !== 0) throw new Error(`told which files are its own: ${w.code} ${w.text.slice(0, 600)}`);
        r = await cli(again(l));
      }
      const named: string[] = [];
      for (let m; (m = /has something in the place of .* erase it there too: .* --rotated (\S+)\. If it isn't/.exec(r.text)) !== null && named.length < 9; ) {
        count("told to name what a backup brought back");
        named.push("--rotated", m[1]!);
        r = await cli([...again(l), ...named]);
      }
      if (r.code !== 0) throw new Error(`the last erase: ${r.code} ${r.text.slice(0, 900)}`);
      const w = await cli([l.path]);
      if (w.code !== 0) throw new Error(`the next witness: ${w.code} ${w.text.slice(0, 600)}`);
      const c = await cli(["check", ...l.files(), `--id=${l.id}`]);
      if (c.code !== 12) throw new Error(`the last check: ${c.code} ${c.text.slice(0, 900)}`);
    }
    for (const l of logs) {
      const now = l.all();
      l.start.forEach((x, i) => {
        const ok = l.erase.includes(i + 1) ? isFiller(now[i]!) && Buffer.byteLength(now[i]!) === Buffer.byteLength(x) : now[i] === x;
        if (!ok) throw new Error(`entry ${i + 1} is now ${now[i]?.slice(0, 200)}, and was ${x.slice(0, 200)}`);
      });
      const want = l.sent.flat();
      for (const n of l.erase) want.splice(want.indexOf(l.start[n - 1]!), 1, now[n - 1]!);
      const have = now.filter((x) => !isOurs(x));
      const lost = [...want].sort().filter((x, i, a) => a.indexOf(x) === i && want.filter((y) => y === x).length !== have.filter((y) => y === x).length);
      if (lost.length > 0 || want.length !== have.length) throw new Error(`${l.name}: ${want.length} lines were written and ${have.length} are there; not as often: ${lost.join(" | ").slice(0, 600)}`);
      l.sent.forEach((mine, who) => {
        const tag = `"by":"${l.name}/${who}"`;
        const order = have.filter((x) => x.includes(tag));
        if (order.join() !== mine.filter((x) => have.includes(x) && x.includes(tag)).join()) throw new Error(`${l.name}: the lines of a program are in another order`);
      });
      for (const f of fs.readdirSync(real, { recursive: true, withFileTypes: true })) {
        if (!f.isFile()) continue;
        const p = join(f.parentPath, f.name);
        for (const [what, b] of l.secrets) if (read(p).includes(b)) throw new Error(`${what} of ${l.name} is still in ${p}`);
        if (/erasing|repacked|writing\.json/.test(f.name)) throw new Error(`${p} was left`);
      }
    }
    if (calm) for (const [f, was] of before) {
      const st = fs.statSync(f);
      if (st.ino !== was.ino || st.mode !== was.mode || st.uid !== was.uid) throw new Error(`${f} has another inode, mode or owner`);
      if (!logs.some((l) => l.path === f) && Math.abs(st.mtimeMs - was.mtimeMs) > 1) throw new Error(`${f} has another time`);
    }
    fs.rmSync(base, { recursive: true });
    return null;
  } catch (e) {
    quietly = false;
    for (const l of logs) await l.stop().catch(() => {});
    return `${(e as Error).message}\n   ${JSON.stringify(how)}\n   ${did.join("; ")}\n   ${base}`;
  }
}

export async function toolsFor(cli: string[], root: string): Promise<{ tools: Tools; close(): Promise<void> }> {
  const w = await startReferenceWitness({ keyId: "w1" });
  const hook = join(root, "hook.cjs");
  fs.writeFileSync(hook, HOOK);
  const bin = [process.env["LOGROTATE"], "/usr/sbin/logrotate"].find((x) => x !== undefined && fs.existsSync(x));
  const env = process.env["LOGROTATE_LIBS"] === undefined ? {} : { LD_LIBRARY_PATH: process.env["LOGROTATE_LIBS"] };
  const tools = { cli, hook, witness: ["--witness", w.url, "--witness-key", w.publicKeyHex, "--witness-name", w.name], logrotate: bin === undefined ? null : { bin, env }, tally: new Map() };
  return { tools, close: () => w.close() };
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [cases = 100, first = 1, atOnce = 6] = process.argv.slice(2).map(Number);
  const root = fs.mkdtempSync(join(tmpdir(), "life-"));
  const { tools } = await toolsFor([process.env["CLI"] ?? join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js")], root);
  let seed = first;
  let bad = 0;
  await Promise.all(Array.from({ length: atOnce }, async () => {
    while (seed < first + cases) {
      const mine = seed++;
      const wrong = await oneLife(mine, tools, root);
      if (wrong !== null) bad++, console.log(`WRONG, seed ${mine}: ${wrong}`);
    }
  }));
  console.log(JSON.stringify({ cases, first, bad, logrotate: tools.logrotate !== null, ...Object.fromEntries([...tools.tally].sort()) }, null, 1));
  process.exit(bad === 0 ? 0 : 1);
}
