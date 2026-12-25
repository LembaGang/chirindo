// One honest log, rotated, packed and erased from in the ways that programs do it, all drawn
// from a seed. Whenever the command asks, the true one of its answers is followed as printed.
// Says what went wrong, or null. Used by witness-rotation-ways.test.ts, and by hand for more:
//   npx tsx test/witness-rotation-ways.ts <logs> <first seed>

import { appendFileSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, truncateSync, utimesSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { runWitnessCli } from "../src/witness-log/command.js";
import { LogWriter } from "../src/witness-log/log.js";
import { loadIdentity, stateDirFor } from "../src/witness-log/state.js";
import { keptEntries } from "../src/witness-log/store.js";
import { startFakeWitness } from "./witness-fake.js";

export interface Told {
  seed: number;
  way: string;
  did: string[];
  asked: number;
  erased: number;
  wrong: string | null;
  // Two readings that nothing tells apart, where the lines never repeated: said, and not asked.
  said: boolean;
  // Copied and emptied in place: lines can be lost without a word. The README says so.
  silent: boolean;
  // Nothing can tell files that say the same apart: the command says so, and that a new log is needed.
  ended: boolean;
}

export type Seen = { url: string; opts: { url: string; key: string } };

const setTime = (path: string, ns: bigint): void => void execFileSync("touch", ["-d", `@${ns / 1_000_000_000n}.${String(ns % 1_000_000_000n).padStart(9, "0")}`, path]);
const CUT: Record<string, bigint> = { exact: 1n, us: 1_000n, ms: 1_000_000n, s: 1_000_000_000n, "2 s": 2_000_000_000n };
const textOf = (f: string): string => (f.endsWith(".gz") ? gunzipSync(readFileSync(f)) : readFileSync(f)).toString("utf8");
const countOf = (f: string): number => textOf(f).split(/\r?\n/).filter((l) => l !== "").length;

export async function oneLog(seed: number, w: Seen, root: string): Promise<Told> {
  let s = (seed * 2654435761) >>> 0;
  const rnd = (n: number): number => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = Math.imul(s ^ (s >>> 15), s | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return Math.floor((((t ^ (t >>> 14)) >>> 0) / 2 ** 32) * n);
  };
  const pick = <T>(...of: T[]): T => of[rnd(of.length)]!;
  const dir = mkdtempSync(join(root, "t-"));
  const log = join(dir, "agent.log");
  const names = pick("number", "number", "date", "inside", "newest highest", "olddir");
  const pack = pick("no", "gzip", "gzip later", "gzip -k", "gzip -k later");
  const cut = pick("exact", "exact", "us", "ms", "s", "2 s", "Node", "of the packing");
  const create = rnd(3) > 0;
  const copies = rnd(12) === 0; // logrotate's `copy`: the log itself is never emptied
  const empties = !copies && rnd(12) === 0; // copied and emptied in place, with nothing written in between
  const repeats = pick("never", "first line", "often", "always");
  const keep = pick(0, 0, 1, 2, 3); // how many older files stay, all with 0
  const watching = empties ? "no" : pick("no", "no", "yes", "at times");
  const equal = rnd(5) === 0; // the times of what is written between two looks are the same
  const told: Told = { seed, way: `${copies ? "copy, " : ""}${empties ? "copy and empty, " : ""}${names}, ${pack}, time ${cut}${equal ? ", equal times" : ""}, ${create ? "create" : "nocreate"}, repeats ${repeats}, keeps ${keep === 0 ? "all" : keep}, watched ${watching}`, did: [], asked: 0, erased: 0, wrong: null, said: false, silent: false, ended: false };
  const { did } = told;

  // The log's older files in their true order, each by the path of its plain or packed form.
  let old: string[] = [];
  let looked = 0; // files that were there when it was last looked at
  let gone = 0; // entries in files that the rotation has deleted since
  let n = 0;
  let day = 0;
  const line = (first: boolean): string => (repeats === "first line" && first ? "service started" : repeats === "always" ? "ok" : repeats === "often" && rnd(5) < 4 ? pick("ok", "ok", "alive") : `{"n":${++n}}`);
  const write = (m: number): void => {
    const first = !existsSync(log) || statSync(log).size === 0;
    for (let i = 0; i < m; i++) appendFileSync(log, line(first && i === 0) + (rnd(12) === 0 ? "\r\n" : "\n"));
  };
  const forms = (f: string): string[] => [f, f.replace(/\.gz$/, ""), `${f}.gz`].filter((x, i, a) => existsSync(x) && a.indexOf(x) === i);
  const move = (from: string, to: string): string => {
    const p = from.replace(/\.gz$/, "");
    for (const z of ["", ".gz"]) if (existsSync(p + z)) renameSync(p + z, to + z);
    return to + (existsSync(to) ? "" : ".gz");
  };
  const packIt = (f: string): string => {
    if (f.endsWith(".gz") || existsSync(`${f}.gz`)) return f;
    const { mtimeNs } = statSync(f, { bigint: true });
    writeFileSync(`${f}.gz`, gzipSync(readFileSync(f)));
    if (cut === "Node") utimesSync(`${f}.gz`, new Date(), statSync(f).mtime);
    else if (cut !== "of the packing") setTime(`${f}.gz`, mtimeNs - (mtimeNs % CUT[cut]!));
    if (pack.startsWith("gzip -k")) return f;
    rmSync(f);
    return `${f}.gz`;
  };
  const at = (i: number): string => (names === "inside" ? join(dir, `agent.${i}.log`) : names === "olddir" ? join(dir, "old", `agent.log.${i}`) : `${log}.${i}`);
  if (names === "olddir") mkdirSync(join(dir, "old"));
  const rotate = (): void => {
    let to: string;
    if (names === "date") to = `${log}-202612${String(++day).padStart(2, "0")}`;
    else if (names === "newest highest") to = at(++day);
    else {
      old = old.map((f, i) => [f, old.length - i + 1] as const).map(([f, i]) => move(f, at(i)));
      to = at(1);
    }
    if (!existsSync(log)) return;
    if (pack.endsWith("later") && old.length > 0) old.push(packIt(old.pop()!));
    if (copies || empties) copyFileSync(log, to), empties && truncateSync(log);
    else {
      renameSync(log, to);
      if (create) writeFileSync(log, "");
    }
    old.push(to);
    if (pack === "gzip" || pack === "gzip -k") old.push(packIt(old.pop()!));
    // One that nobody has looked at yet would be lost whatever the command does.
    while (keep > 0 && old.length > keep && looked > 0) {
      const f = old.shift()!;
      if (!copies) gone += countOf(f);
      for (const x of forms(f)) rmSync(x);
      looked--;
    }
  };

  let live: LogWriter | null = null;
  const run = async (positional: string[], flags: Record<string, string | true> = {}, rotated: string[] = []) => {
    let out = "";
    const say = (t: string): void => void (out += t);
    const f = new Map<string, string | true>(Object.entries({ ...(positional[0] === "erase" ? {} : { witness: w.url, "witness-key": w.opts.key }), ...flags, ...(rotated.length > 0 ? { rotated: rotated.at(-1)! } : {}) }));
    const code = await runWitnessCli({ positional, flags: f, multi: new Map(rotated.length > 0 ? [["rotated", rotated]] : []) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
    return { code, out };
  };
  const fail = (what: string): Told => ({ ...told, silent: empties, wrong: empties ? null : `${what}\n   ${told.way}\n   ${did.join("; ")}\n   ${readdirSync(dir, { recursive: true }).filter((f) => /agent[^/]*\.(log|\d)/.test(String(f)) && !String(f).includes(".witness")).map((f) => `${String(f)} ${statSync(join(dir, String(f)), { bigint: true }).mtimeNs}`).join(", ")}` });

  const files = (): string[] => (copies ? [log] : [...old, log]).filter((f) => existsSync(f));
  const total = (): number => files().reduce((a, f) => a + countOf(f), gone);
  const plain = (f: string): string => f.replace(/\.gz$/, "");
  // Which answer is the true one: exactly the log's files that came since, in their order.
  const answer = (text: string): { command: string; away: string[] } | null => {
    const since = (copies ? [] : old.slice(Math.min(old.length, looked))).filter((f) => existsSync(f) && countOf(f) > 0).map(plain);
    const all = (copies ? [] : old).map(plain);
    for (const l of text.split("\n")) {
      const command = /chirindo witness \S+(?: --rotated \S+)*$/.exec(/^NOT DONE/.test(l) ? (/once: (.*?)(?: If ".*)?$/.exec(l)?.[1] ?? "") : l)?.[0];
      if (command === undefined) continue;
      // What the line says has to be so, and not only what its command names.
      const says = /^If (.*?) holds? the log's entries/.exec(l)?.[1];
      // One file that says exactly what the true one says puts the same on record: named in its place, it is right too.
      const [only, twin] = [/--rotated (\S+)$/.exec(command)?.[1], since.length === 1 ? since[0] : undefined];
      if (only !== undefined && twin !== undefined && command.split("--rotated").length === 2 && [only, twin].every((f) => forms(f).length > 0) && textOf(forms(only)[0]!) === textOf(forms(twin)[0]!)) return { command, away: [] };
      if (says !== undefined && [...says.matchAll(/"([^"]+)"/g)].map((m) => plain(join(dir, m[1]!))).join() !== since.join()) continue;
      const named = [...command.matchAll(/--rotated (\S+)/g)].map((m) => plain(m[1]!));
      const fresh = named.filter((f) => since.includes(f));
      const known = named.filter((f) => !since.includes(f));
      const right = fresh.join() === since.join() && named.join() === [...known, ...fresh].join() && known.every((f) => all.includes(f)) && known.join() === all.filter((f) => known.includes(f)).join();
      const move = /move (.*?) to another folder/.exec(l)?.[1];
      const away = [...(move ?? "").matchAll(/"([^"]+)"/g)].map((m) => join(dir, m[1]!));
      if (right && !away.some((f) => since.includes(plain(f)))) return { command, away };
      if (since.length === 0 && named.length === 0 && move !== undefined) return { command, away };
    }
    return null;
  };

  const look = async (): Promise<string | null> => {
    if (live !== null) {
      try {
        live.readNew(0);
        await live.cover();
        looked = old.length;
        did.push("seen");
        return live.tree.size === total() ? null : `${live.tree.size} of ${total()} entries on record while watched`;
      } catch (e) {
        did.push(`watching ended: ${(e as Error).message.slice(0, 60)}`);
        live.close();
        live = null;
        if (/CHANGED|SHORTER/.test((e as Error).message)) return (e as Error).message;
      }
    }
    if (!existsSync(log)) return null;
    let r = await run([log]);
    const aside: [string, string][] = [];
    for (let i = 0; r.code === 2 && i < 3; i++) {
      told.asked++;
      const a = answer(r.out);
      if (a === null) {
        // Files that say the same, and the older ones deleted: only a new log goes on.
        return gone > 0 && /can't be told apart .* this record can't go on/.test(r.out) ? ((told.ended = true), "ended") : `no true answer in: ${r.out}`;
      }
      did.push(`asked, answered ${a.command.replaceAll(dir, "").replace("chirindo witness ", "")}${a.away.length > 0 ? ` without ${a.away.map((f) => basename(f)).join()}` : ""}`);
      for (const f of a.away) {
        const to = join(mkdtempSync(join(root, "away-")), basename(f));
        renameSync(f, to);
        aside.push([to, f]);
      }
      r = await run([log], {}, [...a.command.matchAll(/--rotated (\S+)/g)].map((m) => m[1]!));
    }
    if (copies && aside.length > 0) old = [];
    for (const [from, to] of aside) if (!copies) renameSync(from, to);
    if (r.code !== 0) return `exit ${r.code}: ${r.out}`;
    did.push("witnessed");
    looked = old.length;
    const kept = keptEntries(stateDirFor(log));
    if (kept !== total() && empties && /so it was taken for a copy/.test(r.out)) return (told.said = true), "said";
    return kept === total() ? null : `${kept} of ${total()} entries on record, and nothing said: ${r.out}`;
  };

  try {
    write(rnd(4));
    if (!existsSync(log)) writeFileSync(log, "");
    let bad = await look();
    if (bad !== null) return told.said || told.ended ? told : fail(bad);
    for (let step = 0, steps = 3 + rnd(5); step < steps; step++) {
      if (live === null && (watching === "yes" || (watching === "at times" && rnd(2) === 0)) && existsSync(log)) {
        try {
          live = await LogWriter.open({ path: log, witness: w.opts, onNotice: () => {} });
          looked = old.length;
          did.push("watch");
        } catch (e) {
          if (/CHANGED|SHORTER/.test((e as Error).message)) return fail((e as Error).message);
        }
      }
      const from = Date.now();
      for (let k = 0, m = 1 + rnd(3); k < m; k++) {
        const op = rnd(3);
        if (op === 0) write(1 + rnd(3)), did.push("write");
        else {
          rotate();
          did.push("rotate");
          if (op === 2 || !create) write(1 + rnd(2)), did.push("write");
        }
        if (rnd(3) === 0) await new Promise((r) => setTimeout(r, 3));
      }
      if (equal && rnd(2) === 0) {
        const t = rnd(2) === 0 && existsSync(join(stateDirFor(log), "state.json")) ? statSync(join(stateDirFor(log), "state.json"), { bigint: true }).mtimeNs : BigInt(from) * 1_000_000n;
        for (const f of [...old.slice(looked), log].flatMap(forms)) setTime(f, t);
        did.push("equal times");
      }
      if (rnd(10) === 0 && live === null) {
        copyFileSync(existsSync(log) ? log : old.at(-1)!, `${log}.bak`);
        did.push("a backup");
      }
      if (watching === "at times" && live !== null && rnd(2) === 0) {
        live.close();
        live = null;
        did.push("stop");
      }
      if (rnd(4) === 0) continue; // nobody looks
      // The packer may be at work at this moment.
      const newest = old.at(-1);
      const half = rnd(6) === 0 && newest !== undefined && !newest.endsWith(".gz") && !existsSync(`${newest}.gz`) ? `${newest}.gz` : null;
      if (half !== null) writeFileSync(half, gzipSync(readFileSync(newest!)).subarray(0, rnd(2) === 0 ? 0 : 14)), did.push("packing");
      bad = await look();
      if (half !== null) rmSync(half, { force: true });
      if (bad !== null) return told.said || told.ended ? told : fail(bad);
      const size = keptEntries(stateDirFor(log));
      if (rnd(4) === 0 && size > 0 && size === total() && existsSync(log)) {
        live?.close();
        live = null;
        const e = 1 + rnd(size);
        const r = await run(["erase", log, String(e)], { yes: true });
        did.push(`erase ${e}: ${r.code}`);
        // Asked here as `witness` would ask, and the next look answers it.
        if (r.code === 2 && /it isn't certain which files/.test(r.out) && answer(r.out) !== null) told.asked++;
        else if (r.code !== 0 && !/fits? two parts|says? exactly|announces erasures/.test(r.out) && !(gone > 0 && /isn't beside the log/.test(r.out))) return fail(`erase ${e}: ${r.out}`);
        if (r.code === 0) told.erased++;
      }
    }
    if (!existsSync(log)) write(1);
    if ((bad = await look()) !== null) return told.said || told.ended ? told : fail(bad);
    const now = live as LogWriter | null;
    now?.close();
    live = null;
    if (keptEntries(stateDirFor(log)) === 0) return told;
    const c = await run(["check", ...files()], { id: loadIdentity(stateDirFor(log)).logId });
    // Without the oldest files it says that they are missing.
    if (gone > 0 ? ![0, 5, 11, 12].includes(c.code) : c.code !== (told.erased > 0 ? 12 : 0)) return fail(`check ${c.code}: ${c.out}`);
    return told;
  } catch (e) {
    return fail(`threw ${(e as Error).stack}`);
  } finally {
    (live as LogWriter | null)?.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

// `erase` looks for a while whether somebody still writes. Here nobody does.
export function hurry(): () => void {
  const real = globalThis.setTimeout;
  const { now } = Date;
  const passed = performance.now.bind(performance);
  let ahead = 0;
  Date.now = () => now() + ahead;
  performance.now = () => passed() + ahead;
  const quick = ((f: () => void, ms = 0, ...a: unknown[]) => {
    if (![25, 100, 300, 1_500].includes(ms)) return real(f, ms, ...(a as []));
    ahead += ms;
    return real(f, 1, ...(a as []));
  }) as typeof setTimeout;
  globalThis.setTimeout = Object.assign(quick, real);
  return () => {
    globalThis.setTimeout = real;
    Date.now = now;
    performance.now = passed;
  };
}

if (process.argv[1]?.endsWith("witness-rotation-ways.ts") === true) {
  const [logs, first] = [Number(process.argv[2] ?? 500), Number(process.argv[3] ?? 1)];
  hurry();
  const root = mkdtempSync(join(tmpdir(), "ways-"));
  const w = await startFakeWitness();
  const sum = { logs: 0, asked: 0, erased: 0, said: 0, silent: 0, ended: 0, wrong: 0 };
  const ways = new Map<string, number>();
  for (let i = first; i < first + logs; i++) {
    const t = await oneLog(i, w, root);
    sum.logs++;
    sum.asked += t.asked;
    sum.erased += t.erased;
    sum.said += Number(t.said);
    sum.silent += Number(t.silent);
    sum.ended += Number(t.ended);
    if (t.wrong !== null) {
      sum.wrong++;
      ways.set(t.wrong.slice(0, 60).replace(/\d+/g, "#"), (ways.get(t.wrong.slice(0, 60).replace(/\d+/g, "#")) ?? 0) + 1);
      if (sum.wrong <= Number(process.argv[4] ?? 5)) console.log(`seed ${i}: ${t.wrong}\n`);
    }
  }
  console.log(sum, ways);
  w.close();
  rmSync(root, { recursive: true, force: true });
  process.exit(0);
}
