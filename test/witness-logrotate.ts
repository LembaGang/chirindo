// A log that the real logrotate rotates, several times between two runs, with settings that keep at least one older file.
// None of them may make an honest log read CHANGED or SHORTER (10, 11). When the command asks, one of the commands that it
// prints is the true one, and the record goes on with it.
//   npx tsx test/witness-logrotate.ts [settings to try at random] [seed]

import { execFileSync } from "node:child_process";
import { appendFileSync, chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { gunzipSync } from "node:zlib";
import { runWitnessCli } from "../src/witness-log/command.js";
import { pass } from "./witness-rotation-ways.js";

export interface Settings {
  keep: number; // `rotate`
  times: number; // rotations between the two runs
  before: number; // rotations that runs saw before
  create: boolean;
  pack: "" | "compress" | "compress\ndelaycompress";
  names: "" | "extension .log" | "olddir old" | "dateext\ndateformat -%Y%m%d-%s" | "dateext\ndateformat -%Y%m%d-%s\nextension .log";
  empty: "ifempty" | "notifempty";
  late: number; // lines in the first file after the run that read it
  between: number; // lines in each file that came and went unseen
  now: number; // lines in the log at the second run
  head: boolean; // the program begins each file with the same line
}

export const logrotate = [process.env["LOGROTATE"], "/usr/sbin/logrotate"].find((x) => x !== undefined && existsSync(x));
const env = process.env["LOGROTATE_LIBS"] === undefined ? process.env : { ...process.env, LD_LIBRARY_PATH: process.env["LOGROTATE_LIBS"] };
const linesOf = (f: string): string[] => (f.endsWith(".gz") ? gunzipSync(readFileSync(f)) : readFileSync(f)).toString("utf8").split("\n").filter((l) => l !== "");
const HEAD = '{"agent":"seven"}';
const numbersOf = (f: string): number[] => linesOf(f).filter((l) => l !== HEAD).map((l) => (JSON.parse(l) as { n: number }).n);
const first = (f: string): number => Math.min(...numbersOf(f));

export interface Seen {
  codes: number[]; // of the second run, and of the one with the answer
  text: string;
  wrong: string | null;
}

export async function rotated(s: Settings, w: { url: string; publicKeyHex: string; name: string }, root: string): Promise<Seen> {
  const base = mkdtempSync(join(root, "lr-"));
  chmodSync(base, 0o755);
  const dir = join(base, "logs");
  mkdirSync(join(dir, "old"), { recursive: true });
  const log = join(dir, "agent.log");
  let n = 0;
  let heads = 0;
  const write = (k: number): void => {
    if (s.head && k > 0 && (!existsSync(log) || linesOf(log).length === 0)) appendFileSync(log, `${HEAD}\n`), heads++;
    appendFileSync(log, Array.from({ length: k }, () => `{"n":${++n}}\n`).join(""));
  };
  const conf = join(base, "conf");
  writeFileSync(conf, `${log} {\nmissingok\nrotate ${s.keep}\n${s.create ? "create" : "nocreate"}\n${s.pack}\n${s.names}\n${s.empty}\n}\n`, { mode: 0o644 });
  let turned = 0;
  // The disk's clock: the tests set the one of this process forward.
  const second = (): number => (writeFileSync(join(base, "clock"), "."), Math.floor(statSync(join(base, "clock")).mtimeMs / 1000));
  const turn = (): void => {
    if (s.names.startsWith("dateext")) do Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25); while (second() <= turned || Number(execFileSync("date", ["+%s"])) <= turned); // its names are a second apart
    execFileSync(logrotate!, ["-f", "-s", join(base, "state"), conf], { env, stdio: "pipe" });
    // Its own clock can be a tick ahead of the disk's: its newest name counts too.
    turned = Math.max(second(), ...[dir, join(dir, "old")].flatMap((d) => readdirSync(d)).map((f) => Number(/-(\d{10})/.exec(f)?.[1] ?? 0)));
  };
  const older = (): string[] => {
    const at = existsSync(join(dir, "old")) && s.names === "olddir old" ? join(dir, "old") : dir;
    return readdirSync(at).filter((f) => /^agent[.-].*\d/.test(f) && f !== "agent.log.witness").map((f) => join(at, f)).filter((f) => linesOf(f).length > 0).sort((a, b) => first(a) - first(b));
  };
  const run = async (args: string[], files: string[] = []): Promise<{ code: number; text: string }> => {
    let text = "";
    const say = (t: string): void => void (text += t);
    const flags = new Map<string, string | true>(Object.entries({ witness: w.url, "witness-key": w.publicKeyHex, "witness-name": w.name, ...(files.length > 0 ? { rotated: files.at(-1)! } : {}) }));
    pass(6_000);
    return { code: await runWitnessCli({ positional: args, flags, multi: new Map(files.length > 0 ? [["rotated", files]] : []) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) }), text };
  };
  const seen: Seen = { codes: [], text: "", wrong: null };
  const wrong = (why: string, text: string): Seen => ({ ...seen, text, wrong: `${why}\n${text}\n${[...older(), log].map((f) => `${basename(f)}: ${existsSync(f) ? linesOf(f).length : "-"}`).join(", ")}` });

  write(2);
  for (let i = 0; i <= s.before; i++) {
    if (i > 0) turn(), write(2);
    const r = await run([log]);
    if (r.code !== 0) return wrong(`run ${i + 1}, which saw every rotation, ends with ${r.code}`, r.text);
  }
  const from = first(log); // of the file read last
  const recorded = n;
  const entries = n + heads;
  write(s.late);
  for (let i = 0; i < s.times; i++) {
    turn();
    if (!existsSync(log)) writeFileSync(log, "");
    write(i === s.times - 1 ? s.now : s.between);
  }
  const r = await run([log]);
  seen.codes.push(r.code);
  seen.text = r.text;
  if ([10, 11].includes(r.code)) return wrong(`an honest log reads ${r.code}`, r.text);
  // Those that hold what isn't on record, and the one read last when it is still there and got more.
  const all = older();
  const open = all.filter((f) => first(f) > recorded || (first(f) === from && numbersOf(f).length > recorded - from + 1));
  const kept = [...all, log].flatMap(numbersOf);
  if (r.code === 2) {
    const ways = [...r.text.matchAll(/chirindo witness \S+((?: --rotated \S+)+)/g)].map((m) => m[1]!.trim().split(/ ?--rotated /).slice(1));
    const last = all.find((f) => first(f) === from);
    // Files that hold nothing can be named too: they show that the log was rotated.
    const answer = ways.find((x) => [open, ...(last === undefined || open.includes(last) ? [] : [[last, ...open]])].some((y) => x.filter((f) => linesOf(f).length > 0).join() === y.join()));
    if (answer === undefined) return wrong("no true answer is printed", r.text);
    const a = await run([log], answer);
    seen.codes.push(a.code);
    if (a.code !== 0) return wrong(`the true answer ends with ${a.code}`, a.text);
  } else if (r.code !== 0) return wrong(`ends with ${r.code}`, r.text);
  const c = await run(["check", ...all, log]);
  const whole = first([...all, log].find((f) => linesOf(f).length > 0) ?? log) === 1 && kept.length === n;
  const count = /(\d+) entr(?:y|ies), seen/.exec((await run([log])).text)?.[1];
  // Every line that is still there, and those that were on record before.
  const want = entries + kept.filter((x) => x > recorded).length + (s.head ? [...all, log].filter((f) => linesOf(f).length > 0 && first(f) > recorded).length : 0);
  if (Number(count) !== want) return wrong(`${count} entries are on record, and ${want} should be`, r.text);
  if (whole ? c.code !== 0 : ![0, 11].includes(c.code)) return wrong(`then a check ends with ${c.code}`, c.text);
  return seen;
}

const KINDS = {
  create: [true, false],
  pack: ["", "compress", "compress\ndelaycompress"],
  names: ["", "", "extension .log", "extension .log", "olddir old", "dateext\ndateformat -%Y%m%d-%s", "dateext\ndateformat -%Y%m%d-%s\nextension .log"],
  empty: ["ifempty", "notifempty"],
} as const;
export function settings(seed: number): Settings {
  let x = Math.imul(seed + 1, 0x9e3779b1) >>> 0;
  const rnd = (n: number): number => ((x = (Math.imul(x ^ (x >>> 15), 0x2c1b3c6d) + 0x6d2b79f5) >>> 0), Math.floor(((x ^ (x >>> 13)) >>> 0) / 2 ** 32 * n));
  const pick = <T>(of: readonly T[]): T => of[rnd(of.length)]!;
  return { keep: 1 + rnd(4), times: 1 + rnd(4), before: rnd(3), create: pick(KINDS.create), pack: pick(KINDS.pack), names: pick(KINDS.names), empty: pick(KINDS.empty), late: rnd(3), between: rnd(3), now: rnd(3), head: rnd(4) === 0 };
}

if (process.argv[1]?.endsWith("witness-logrotate.ts") === true) {
  const { startReferenceWitness } = await import("../src/reference-witness/node.js");
  const { hurry } = await import("./witness-rotation-ways.js");
  const { tmpdir } = await import("node:os");
  const { rmSync } = await import("node:fs");
  hurry();
  const [n, seed] = [Number(process.argv[2] ?? 100), Number(process.argv[3] ?? 1)];
  const w = await startReferenceWitness({ keyId: "w1" });
  const tally: Record<string, number> = {};
  let bad = 0;
  for (let i = seed; i < seed + n; i++) {
    const root = mkdtempSync(join(tmpdir(), "wlr-"));
    const s = settings(i);
    const r = await rotated(s, w, root);
    const key = r.codes.join(" then ");
    tally[key] = (tally[key] ?? 0) + 1;
    if (r.wrong !== null && ++bad <= 5) console.log(`seed ${i} ${JSON.stringify(s)}: ${r.wrong}\n`);
    rmSync(root, { recursive: true, force: true });
  }
  console.log({ n, bad, tally });
  process.exit(bad === 0 ? 0 : 1);
}
