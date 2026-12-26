// A log's own commands while real programs do what they do to it: `cat`, `tee` and a shell add lines,
// logrotate or `mv` rotates it, gzip packs, an editor saves by rename, a backup comes back, somebody
// checks. Each command runs as a process of its own and is killed or paused at a random moment or
// write, finds the disk full, or is started twice. At the end every line that was written is in the
// log once and in order, all of it has receipts, and a check says so. Says what went wrong, or null.
// Used by witness-life.test.ts, and by hand on the built command:
//   npx tsx test/witness-life.ts <cases> <first seed> <at once>

import { execFile, spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { gunzipSync } from "node:zlib";
import { startReferenceWitness } from "../src/reference-witness/node.js";
import { stateDirFor } from "../src/witness-log/state.js";

export interface Tools {
  cli: string[]; // node's arguments that run the command
  witness: string[];
  hook: string;
  logrotate: { bin: string; env: Record<string, string> } | null;
  tally: Map<string, number>;
}

// Ends or stops the process just before its KILL_AT'th or PAUSE_AT'th change of the disk, or from FAIL_FROM
// on lets none succeed that needs room.
const HOOK = `const fs=require("node:fs");const {syncBuiltinESMExports}=require("node:module");
const {KILL_AT=0,PAUSE_AT=0,FAIL_FROM=Infinity}=process.env;let n=0;
for(const f of ["writeFileSync","appendFileSync","renameSync","rmSync","ftruncateSync","truncateSync","writeSync","mkdirSync"]){const r=fs[f];fs[f]=function(...a){
if(f==="writeSync"&&(a[0]===1||a[0]===2))return r.apply(this,a);
n++;
if(n===Number(KILL_AT)){process.kill(process.pid,"SIGKILL");for(;;);}
if(n===Number(PAUSE_AT))process.kill(process.pid,"SIGSTOP");
if(n>=Number(FAIL_FROM)&&/write|append|mkdir/.test(f))throw Object.assign(new Error("ENOSPC: no space left on device, "+f),{code:"ENOSPC"});
return r.apply(this,a)}}
syncBuiltinESMExports();`;

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));
const read = (f: string): Buffer => (f.endsWith(".gz") ? gunzipSync(fs.readFileSync(f)) : fs.readFileSync(f));
const entriesOf = (f: string): string[] => read(f).toString("utf8").split("\n").slice(0, -1).map((l) => l.replace(/\r$/, "")).filter((l) => l !== "");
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
    stay: false,
  };
  if (how.by === "mv") Object.assign(how, { dates: false, compress: "" });
  // The programs keep their file open over some rotations. Drawn by itself, so that the other cases stay as they
  // were. What copies or packs would lose what they write afterwards.
  how.stay = seed % 3 === 0 && !how.copy && how.compress === "";
  const conf = join(base, "rotate.conf");

  let quietly = false;
  class Log {
    readonly path: string;
    readonly programs: Program[];
    readonly sent: string[][] = [];
    id = "";
    // What `record` was given, and how often it has to be there; -1: it was killed, so once or not.
    readonly mine = new Map<string, number>();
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
      return `{"by":"${this.name}/${who}","n":${n},"who":"${seed}-${who}-${n}."${kind === 4 ? `,"x":"${"long ".repeat(rnd(300))}"` : kind === 5 && rnd(3) === 0 ? `,"x":"${"é".repeat(2500)}"` : ""}}`;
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

  const cli = (args: string[], o: { env?: Record<string, string>; killAfter?: number; signal?: "SIGKILL" | "SIGINT"; umask?: string } = {}): Promise<Ran> =>
    new Promise((r) => {
      const hook = o.env === undefined ? [] : ["--require", t.hook];
      const witness = ["id", "receipt", "evidence"].includes(args[0]!) ? [] : t.witness;
      const child = execFile("sh", ["-c", 'umask $0; exec "$@"', o.umask ?? "022", process.execPath, ...hook, ...t.cli, "witness", ...args, ...witness], { env: { ...process.env, TSX_DISABLE_CACHE: "1", ...o.env }, maxBuffer: 1e8 }, (e, out, err) => {
        clearInterval(wake);
        clearTimeout(end);
        const x = e as { code?: unknown; signal?: string } | null;
        const killed = ["SIGKILL", "SIGINT"].includes(x?.signal ?? "") || x?.code === 137; // SIGINT: before the command had begun
        r({ code: x === null ? 0 : typeof x.code === "number" ? x.code : -1, killed, text: out + err + (x === null || typeof x.code === "number" ? "" : `(ended by ${String(x.signal ?? x.code)})`) });
      });
      const wake = o.env?.["PAUSE_AT"] === undefined ? undefined : setInterval(() => child.kill("SIGCONT"), 500 + rnd(4_000));
      const end = o.killAfter === undefined ? undefined : setTimeout(() => child.kill(o.signal ?? "SIGKILL"), o.killAfter);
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
    // What copies and empties, or packs at once, loses what is written meanwhile. That is no command's doing.
    if (how.copy || how.compress === "compress") return quiet(run);
    await run();
    await sleep(rnd(100));
    if (!how.stay || rnd(4) === 0) await Promise.all(logs.map((l) => l.closed()));
  };
  const ops: Record<string, (l: Log) => Promise<unknown>> = {
    rotate,
    gzip: async (l) => {
      const f = l.files().slice(0, -1).filter((x) => !x.endsWith(".gz") && x !== l.path);
      if (f.length === 0) return;
      if (how.stay) await l.closed();
      const keep = rnd(3) === 0;
      // logrotate leaves such a file where it is, and gives its number to another one.
      if (how.by === "logrotate" && (keep || how.compress === "")) stay = true;
      await sh("gzip", [...(keep ? ["-k"] : []), pick(["-1", "-9"]), pick(f)]);
    },
    // What is added between an editor's look and its rename is lost: it is quick here, and nobody records.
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
      const packed = c.code === 4 && /\.gz" (can't be unpacked|is damaged)/.test(c.text); // it is being written, or that was stopped
      // Stopped after the witness had answered and before that was written: the next run asks again.
      const cut = c.code === 6 && did.some((x) => /kill|pause|disk full/.test(x));
      if ([0, 5].includes(c.code) || packed || cut) return;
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
    for (const l of logs) l.id = (await cli(["id", l.path])).text.trim();
    await sh("cp", ["-a", `${real}/.`, backup]);
    rotated = false;

    const umask = pick(["022", "022", "077", "000"]);
    const jobs: Record<string, (l: Log) => string[]> = {
      run: (l) => [l.path],
      record: (l) => ["record", l.path, `{"mine":"${l.name}/${l.mine.size}"}`],
      follow: (l) => [l.path, "--follow"],
      evidence: (l) => ["evidence", l.path],
    };
    let recording = 0;
    // Copied and emptied, the log holds other entries than were recorded, or fewer: said at once, with what a rotation
    // would need. The README says that both can come of it.
    const other = (r: Ran): boolean => how.copy && [10, 11].includes(r.code) && /^(CHANGED: from entry \d+ on, the log is not what was recorded|SHORTER: \d+ entries were recorded and \d+ are left)\. Nothing more is sent.* If this is a new file after a rotation, run once with --rotated /m.test(r.text);
    let paused = 0;
    const work = async (l: Log): Promise<void> => {
      for (let k = 1 + rnd(3); k > 0; k--) {
        const job = pick(["run", "record", "record", "record", "follow", "evidence"]);
        const trouble = pick(["none", "killed", "killed at a write", "killed at a write", "paused at a write", "paused at a write", "disk full", "twice at once"]);
        did.push(`${l.name} ${job}: ${trouble}`);
        const at = String(1 + rnd(job === "record" || job === "follow" ? 45 : 25));
        const o = {
          umask,
          ...(job === "follow" ? { killAfter: 800 + rnd(6_000), signal: trouble === "killed" ? ("SIGKILL" as const) : ("SIGINT" as const) } : trouble === "killed" ? { killAfter: 100 + rnd(1_500) } : {}),
          ...(trouble === "killed at a write" ? { env: { KILL_AT: at } } : {}),
          ...(trouble === "paused at a write" ? { env: { PAUSE_AT: at } } : {}),
          ...(trouble === "disk full" ? { env: { FAIL_FROM: at } } : {}),
        };
        const one = async (options: typeof o): Promise<void> => {
          const args = jobs[job]!(l);
          if (job === "record") l.mine.set(args[2]!, -1);
          if (job === "record") recording++;
          if (trouble === "paused at a write") paused++;
          const r = await cli(args, options);
          if (trouble === "paused at a write") paused--;
          if (job === "record") recording--;
          if (job === "record" && !r.killed) l.mine.set(args[2]!, r.text.includes("NOT RECORDED") ? 0 : 1);
          did.push(`${job} ${r.killed ? "killed" : `exit ${r.code}`}`);
          count(`${job}, ${trouble}: ${r.killed ? "killed" : r.code}`);
          if (!r.killed && ![0, 2, 5, ...(other(r) ? [10, 11] : []), ...(trouble === "disk full" ? [3, 4] : [])].includes(r.code)) throw new Error(`${job}: ${r.code} ${r.text.slice(0, 900)}`);
        };
        await Promise.all([one(o), ...(trouble === "twice at once" ? [one(o)] : [])]);
        await sleep(rnd(300));
      }
    };
    for (const l of logs) l.go();
    for (let round = rnd(4) === 0 ? 2 : 1; round > 0; round--) {
      const others = (async () => {
        for (let k = rnd(6); k > 0; k--) {
          await sleep(rnd(1_500));
          const name = pick(["rotate", "rotate", "gzip", "gzip", "save by rename", "restore", "check", "check"]);
          // Whatever writes between such a program's two steps loses its line, a record too.
          if (recording > 0 && (name === "save by rename" || (name === "rotate" && (how.copy || how.compress === "compress")))) continue;
          // What was copied and emptied more than once between two looks can't be told (README).
          if (paused > 0 && name === "rotate" && how.copy) continue;
          did.push(name);
          await ops[name]!(pick(logs));
        }
      })();
      const ended = await Promise.allSettled([...logs.map(work), others]);
      for (const e of ended) if (e.status === "rejected") throw e.reason;
      for (const l of logs) await ops["check"]!(l);
    }
    for (const l of logs) await l.stop();

    // With nothing else going on: what the answers say to run leads to a log that is all right.
    const whole = async (l: Log): Promise<boolean> => {
      let r = await cli([l.path]);
      for (let i = 0; i < 14 && r.text.includes("nother process gets"); i++) await sleep(1_000), (r = await cli([l.path]));
      if (/it isn't certain which files belong to it|Run once with every older file/.test(r.text)) {
        count(r.text.includes("leaves") ? "asked for older files, older private folder" : `asked which files are its own, ${how.by} copy ${how.copy}`);
        // The command that names the most files is the true one here: all of them are the log's.
        const [longest] = [...r.text.matchAll(/(?: --rotated \S+)+/g)].map(([m]) => m.trim().split(" ")).sort((a, b) => b.length - a.length);
        r = await cli([l.path, ...(longest?.[1]?.startsWith("/") === true ? longest : l.files().slice(0, -1).flatMap((f) => ["--rotated", f]))]);
      }
      if (r.code === 5 && r.text.includes("asked for many receipts in a short time")) fs.rmSync(join(stateDirFor(l.path), "pace.json")), (r = await cli([l.path]));
      if (r.code !== 0 && how.copy) return stopped(l, r);
      if (r.code !== 0) throw new Error(`the last run: ${r.code} ${r.text.slice(0, 900)}`);
      return true;
    };
    // Copying and emptying isn't supported (README), and a stop is an answer there. What is promised: it says so and
    // sends nothing, what is on record is what the files say, and the way on that it prints works.
    const stopped = async (l: Log, r: Ran): Promise<false> => {
      count(`stopped after copying and emptying: ${r.code}`);
      const said = r.text.slice(0, 900);
      const told = other(r);
      if (!told && (r.code !== 2 || !r.text.startsWith("NOT DONE: ") || !/[Nn]othing was sent/.test(r.text))) throw new Error(`copied and emptied, and the stop doesn't say so: ${r.code} ${said}`);
      const c = await cli(["check", ...l.files(), `--id=${l.id}`]);
      if (![0, 5].includes(c.code)) throw new Error(`copied and emptied, stopped, and a check then: ${c.code} ${c.text.slice(0, 900)}\n${said}`);
      if (!/chirindo witness successor \S+ <new log>/.test(r.text)) throw new Error(`copied and emptied, and no way on: ${said}`);
      const next = join(dir, `on-${l.name}`);
      const s = await cli(["successor", l.path, next]);
      const on = await cli(["record", next, "x"]);
      if (![0, 5].includes(s.code) || on.code !== 0) throw new Error(`copied and emptied, and the way on doesn't work: ${s.code} ${s.text.slice(0, 600)}\n${on.code} ${on.text.slice(0, 300)}`);
      return false;
    };
    for (let pass = 0; pass < (rnd(6) === 0 ? 2 : 1); pass++) for (const l of logs) {
      if (pass === 1) await sh("cp", ["-a", `${join(backup, ".witness", l.name)}/.`, stateDirFor(l.path)]), did.push("older private folder");
      if (!fs.existsSync(l.path)) l.add(0), await l.closed();
      if (!(await whole(l))) return fs.rmSync(base, { recursive: true }), null;
      const c = await cli(["check", ...l.files(), `--id=${l.id}`]);
      if (c.code !== 0) throw new Error(`the last check: ${c.code} ${c.text.slice(0, 900)}`);
    }
    for (const l of logs) {
      const now = l.all();
      const mine = now.flatMap((x) => (x.startsWith('{"time":') ? [JSON.stringify((JSON.parse(x) as { action: unknown }).action)] : []));
      for (const [x, times] of l.mine) {
        const n = mine.filter((y) => y === x).length;
        if (times === -1 ? n > 1 : n !== times) throw new Error(`${x} was recorded ${times} times, and is there ${n} times`);
      }
      const want = l.sent.flat();
      const have = now.filter((x) => !isOurs(x) && !x.startsWith('{"time":'));
      const lost = [...want].sort().filter((x, i, a) => a.indexOf(x) === i && want.filter((y) => y === x).length !== have.filter((y) => y === x).length);
      if (lost.length > 0 || want.length !== have.length) throw new Error(`${l.name}: ${want.length} lines were written and ${have.length} are there; not as often: ${lost.join(" | ").slice(0, 600)}`);
      l.sent.forEach((lines, who) => {
        const tag = `"by":"${l.name}/${who}"`;
        if (have.filter((x) => x.includes(tag)).join() !== lines.filter((x) => x.includes(tag)).join()) throw new Error(`${l.name}: the lines of a program are in another order`);
      });
    }
    if (rnd(3) === 0) for (const l of logs) {
      const next = join(dir, `next-${l.name}`);
      const end = ["successor", l.path, next];
      for (let k = rnd(4); k > 0; k--) {
        const trouble = pick(["KILL_AT", "KILL_AT", "PAUSE_AT", "FAIL_FROM"]);
        const r = await cli(end, { env: { [trouble]: String(1 + rnd(70)) } });
        did.push(`successor, ${trouble}: ${r.killed ? "killed" : r.code}`);
        count(`successor, ${trouble}: ${r.killed ? "killed" : r.code}`);
        if (!r.killed && [10, 11].includes(r.code)) throw new Error(`successor: ${r.code} ${r.text.slice(0, 900)}`);
      }
      let r = await cli(end);
      if (r.text.includes("asked for many receipts in a short time")) fs.rmSync(join(stateDirFor(l.path), "pace.json")), (r = await cli(end));
      if (r.code !== 0) throw new Error(`the last successor: ${r.code} ${r.text.slice(0, 900)}`);
      if (!(await cli(["record", l.path, "x"])).text.includes("NOT RECORDED")) throw new Error("a line was recorded in the log that ended");
      if ((await cli(["record", next, "x"])).code !== 0) throw new Error("the new log doesn't go on");
      const c = await cli(["check", next, ...l.files().flatMap((f) => ["--before", f])]);
      if (c.code !== 5 || !c.text.startsWith("UNCHANGED, but where it comes from is NOT CONFIRMED") || !c.text.includes("the old log's last entry says the same")) throw new Error(`a check of the two: ${c.code} ${c.text.slice(0, 900)}`);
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
