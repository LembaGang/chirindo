// One honest log, rotated and packed in the ways that programs do it, all drawn
// from a seed. Whenever the command asks, the true one of its answers is followed as printed.
// Says what went wrong, or null. Used by witness-rotation-ways.test.ts, and by hand for more:
//   npx tsx test/witness-rotation-ways.ts <logs> <first seed>

import { appendFileSync, closeSync, copyFileSync, existsSync, fstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, renameSync, rmSync, statSync, truncateSync, utimesSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { runWitnessCli } from "../src/witness-log/command.js";
import { LogWriter } from "../src/witness-log/log.js";
import { loadIdentity, stateDirFor } from "../src/witness-log/state.js";
import { leftOver } from "../src/witness-log/rotation.js";
import { keptEntries } from "../src/witness-log/store.js";
import { startFakeWitness } from "./witness-fake.js";

export interface Told {
  seed: number;
  way: string;
  did: string[];
  asked: number;
  wrong: string | null;
  // Two readings that nothing tells apart, where the lines never repeated: said, and not asked.
  // Or lines that came to an older file too late, while a program watched: named each time.
  said: boolean;
  // Copied and emptied in place: lines can be lost without a word. The README says so.
  silent: boolean;
  // Nothing can tell files that say the same apart: the command says so, and that a new log is needed.
  ended: boolean;
}

export type Seen = { url: string; opts: { url: string; key: string } };

// In the form that touch reads on Linux and on a Mac.
const setTime = (path: string, ns: bigint): void =>
  void execFileSync("touch", ["-d", `${new Date(Number(ns / 1_000_000_000n) * 1000).toISOString().slice(0, 19)}.${String(ns % 1_000_000_000n).padStart(9, "0")}Z`, path]);
const CUT: Record<string, bigint> = { exact: 1n, us: 1_000n, ms: 1_000_000n, s: 1_000_000_000n, "2 s": 2_000_000_000n };
const textOf = (f: string): string => (f.endsWith(".gz") ? gunzipSync(readFileSync(f)) : readFileSync(f)).toString("utf8");
// On a Mac a file's birth time goes back with the time that it is given, so a file that was packed with a time in whole
// seconds isn't known again: that is said, and what it says is true (test/witness-on-a-mac.test.ts).
export const wholeSeconds = <T extends string>(cut: T): T => (process.platform === "darwin" && (cut === "s" || cut === "2 s") ? ("ms" as T) : cut);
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
  const cut = wholeSeconds(pick("exact", "exact", "us", "ms", "s", "2 s", "Node", "of the packing"));
  const create = rnd(3) > 0;
  const copies = rnd(12) === 0; // logrotate's `copy`: the log itself is never emptied
  const empties = !copies && rnd(12) === 0; // copied and emptied in place, with nothing written in between
  const repeats = pick("never", "first line", "often", "always");
  const keep = pick(0, 0, 1, 2, 3); // how many older files stay, all with 0
  const watching = empties ? "no" : pick("no", "no", "yes", "at times");
  const equal = rnd(5) === 0; // the times of what is written between two looks are the same
  // Programs that keep the file open that they once began with, over as many rotations as come, until they
  // are started again. Drawn by itself, so that the logs without them stay as they were.
  const keepers = process.platform === "linux" && !copies && !empties && seed % 2 === 1 ? 1 + (seed % 3 === 0 ? 1 : 0) : 0;
  const told: Told = { seed, way: `${copies ? "copy, " : ""}${empties ? "copy and empty, " : ""}${names}, ${pack}, time ${cut}${equal ? ", equal times" : ""}, ${create ? "create" : "nocreate"}, repeats ${repeats}, keeps ${keep === 0 ? "all" : keep}, watched ${watching}${keepers > 0 ? `, ${keepers} keep it open` : ""}`, did: [], asked: 0, wrong: null, said: false, silent: false, ended: false };
  const { did } = told;

  // The log's older files in their true order, each by the path of its plain or packed form.
  let old: string[] = [];
  let looked = 0; // files that were there when it was last looked at
  let back: string | null = null; // what was on record of a file whose rotation was taken back since
  let gone = 0; // entries in files that the rotation has deleted since
  let n = 0;
  let day = 0;
  const line = (first: boolean): string => (repeats === "first line" && first ? "service started" : repeats === "always" ? "ok" : repeats === "often" && rnd(5) < 4 ? pick("ok", "ok", "alive") : `{"n":${++n}}`);
  const write = (m: number): void => {
    const first = !existsSync(log) || statSync(log).size === 0;
    for (let i = 0; i < m; i++) appendFileSync(log, line(first && i === 0) + (rnd(12) === 0 ? "\r\n" : "\n"));
  };
  const open: (number | null)[] = Array.from({ length: keepers }, () => null);
  const idOf = (f: string | number): bigint => (typeof f === "number" ? fstatSync(f, { bigint: true }) : statSync(f, { bigint: true })).ino;
  const program = (): void => {
    const i = rnd(keepers);
    if (open[i] === null) {
      if (existsSync(log)) open[i] = openSync(log, "a");
    } else if (rnd(3) === 0) {
      closeSync(open[i]!);
      open[i] = null;
      did.push("a program ends");
      return;
    }
    if (open[i] === null) return;
    for (let k = 1 + rnd(2); k > 0; k--) appendFileSync(open[i]!, `${line(false)}\n`);
    did.push(`a program writes to ${fstatSync(open[i]!).nlink === 0 ? "a file that is gone" : idOf(open[i]!) === (existsSync(log) ? idOf(log) : 0n) ? "the log" : "an older file"}`);
  };
  // The oldest file that one of them still has open, by its place among the older ones.
  const keptOpen = (): number => {
    const ids = open.flatMap((fd) => (fd === null ? [] : [idOf(fd)]));
    return old.findIndex((f) => existsSync(f) && ids.includes(idOf(f)));
  };
  // All but what waits for such a file.
  const onRecord = (): void => {
    looked = keptOpen() < 0 ? old.length : Math.max(looked, keptOpen());
    back = null;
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

  // Somebody undoes the last rotation, while the new file is still empty. Not where what it gets afterwards
  // could be packed before anybody looks: nothing tells that file from a new one that begins alike.
  const takeBack = (): void => {
    const last = old.at(-1);
    if (copies || empties || pack === "gzip later" || last === undefined || forms(last).length !== 1 || last.endsWith(".gz") || !existsSync(log) || statSync(log).size > 0) return;
    renameSync(old.pop()!, log);
    if (looked > old.length) back = textOf(log);
    looked = Math.min(looked, old.length);
    did.push("rotation taken back");
  };

  let live: LogWriter | null = null;
  const run = async (positional: string[], flags: Record<string, string | true> = {}, rotated: string[] = []) => {
    let out = "";
    const say = (t: string): void => void (out += t);
    const f = new Map<string, string | true>(Object.entries({ witness: w.url, "witness-key": w.opts.key, ...flags, ...(rotated.length > 0 ? { rotated: rotated.at(-1)! } : {}) }));
    const code = await runWitnessCli({ positional, flags: f, multi: new Map(rotated.length > 0 ? [["rotated", rotated]] : []) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
    return { code, out };
  };
  const fail = (what: string): Told => ({ ...told, silent: empties, wrong: empties ? null : `${what}\n   ${told.way}\n   ${did.join("; ")}\n   ${readdirSync(dir, { recursive: true }).filter((f) => /agent[^/]*\.(log|\d)/.test(String(f)) && !String(f).includes(".witness")).map((f) => `${String(f)} ${statSync(join(dir, String(f)), { bigint: true }).mtimeNs}`).join(", ")}` });

  const files = (): string[] => (copies ? [log] : [...old, log]).filter((f) => existsSync(f));
  const total = (): number => files().reduce((a, f) => a + countOf(f), gone);
  const plain = (f: string): string => f.replace(/\.gz$/, "");
  // Which answer is the true one: exactly the log's files that came since, in their order.
  const answer = (text: string): { command: string; away: string[] } | null => {
    const since = (copies ? [] : old.slice(Math.min(old.length, looked))).filter((f, i) => existsSync(f) && countOf(f) > 0 && !(i === 0 && textOf(f) === back)).map(plain);
    const all = (copies ? [] : old).map(plain);
    const full = (f: string): boolean => forms(f).length === 0 || countOf(forms(f)[0]!) > 0; // naming an empty one changes nothing
    // The very files first, and then one that says the same.
    for (const alike of [false, true]) for (const l of text.split("\n")) {
      if (l.includes(" is another log, such as another agent's")) continue; // never so here: all are this log's
      const command = /chirindo witness \S+(?: --rotated \S+)*$/.exec(/^NOT DONE/.test(l) ? (/once: (.*?)(?: If ".*)?$/.exec(l)?.[1] ?? "") : l)?.[0];
      if (command === undefined) continue;
      // What the line says has to be so, and not only what its command names.
      const says = /^If (.*?) holds? the log's entries/.exec(l)?.[1];
      const move = /move (.*?) to another folder/.exec(l)?.[1];
      const away = [...(move ?? "").matchAll(/"([^"]+)"/g)].map((m) => join(dir, m[1]!));
      // One file that says exactly what the true one says puts the same on record: named in its place, it is right too.
      // What is to be moved away then is neither of the two.
      const [only, twin] = [/--rotated (\S+)$/.exec(command)?.[1], since.length === 1 ? since[0] : undefined];
      if (alike && only !== undefined && twin !== undefined && command.split("--rotated").length === 2 && [only, twin].every((f) => forms(f).length > 0) && textOf(forms(only)[0]!) === textOf(forms(twin)[0]!) && !away.some((f) => [plain(only), twin].includes(plain(f)))) return { command, away };
      if (says !== undefined && [...says.matchAll(/"([^"]+)"/g)].map((m) => plain(join(dir, m[1]!))).filter(full).join() !== since.join()) continue;
      const named = [...command.matchAll(/--rotated (\S+)/g)].map((m) => plain(m[1]!)).filter(full);
      const fresh = named.filter((f) => since.includes(f));
      const known = named.filter((f) => !since.includes(f));
      const right = fresh.join() === since.join() && named.join() === [...known, ...fresh].join() && known.every((f) => all.includes(f)) && known.join() === all.filter((f) => known.includes(f)).join();
      if (right && !away.some((f) => since.includes(plain(f)))) return { command, away };
      if (since.length === 0 && named.length === 0 && move !== undefined) return { command, away };
    }
    return null;
  };

  const look = async (): Promise<string | null> => {
    if (live !== null) {
      try {
        if (keepers === 0) live.readNew(0);
        else for (let i = 0; i < 3; i++) live.readNew(undefined, true), pass(6_000);
        await live.cover();
        did.push("seen");
        onRecord();
        if (keptOpen() >= 0) return live.tree.size <= total() ? null : "more on record than there is";
        if (live.tree.size < total() && leftOver(log).length > 0) return (told.said = true), "said";
        return live.tree.size === total() ? null : `${live.tree.size} of ${total()} entries on record while watched`;
      } catch (e) {
        did.push(`watching ended: ${(e as Error).message.slice(0, 60)}`);
        // It may have read some of the files to their end before.
        for (let i = 0, sum = gone; !copies && !empties && i < old.length && (sum += countOf(old[i]!)) <= live.fileStart; i++) looked = Math.max(looked, i + 1), (back = null);
        live.close();
        live = null;
        if (/CHANGED|SHORTER/.test((e as Error).message)) return (e as Error).message;
      }
    }
    if (!existsSync(log)) return null;
    let r = await run([log]);
    const aside: [string, string][] = [];
    const waits = (): boolean => keptOpen() >= 0 && /still has the older file open for writing|a program may still write to/.test(r.out);
    for (let i = 0; r.code === 2 && !waits() && i < 3; i++) {
      told.asked++;
      const a = answer(r.out);
      const again = /^NOT DONE: ((?:"[^"]+"(?:, )?)+) says? nothing but what is on record already/m.exec(r.out)?.[1];
      if (a === null && again !== undefined) {
        const those = [...again.matchAll(/"([^"]+)"/g)].map((m) => join(dir, m[1]!));
        // A newer one that says the same: only a new log goes on.
        if (repeats === "never" && !those.every((f) => old.slice(0, looked).map(plain).includes(plain(f)))) return `named as on record, and it isn't: ${r.out}`;
        if (!those.every((f) => old.slice(0, looked).map(plain).includes(plain(f)))) return (told.ended = true), "ended";
        did.push(`moved away: ${those.map((f) => basename(f)).join()}`);
        for (const f of those) {
          const to = join(mkdtempSync(join(root, "away-")), basename(f));
          renameSync(f, to);
          aside.push([to, f]);
        }
        r = await run([log]);
        continue;
      }
      // A copy that somebody made of the log isn't the log's: it goes to another folder, as told.
      if (a === null && /came since the last run(?: and look|, and .* holds some of the same lines)/.test(r.out) && existsSync(`${log}.bak`)) {
        did.push("moved the backup away");
        renameSync(`${log}.bak`, join(mkdtempSync(join(root, "away-")), "agent.log.bak"));
        r = await run([log]);
        continue;
      }
      if (a === null) {
        // Files that say the same, and the older ones deleted: only a new log goes on.
        const last = old[looked]; // the one that was read last
        const there = last !== undefined && existsSync(plain(last)); // under its own ID
        // One line in the whole log: no other shows whether its number ever changes.
        return (repeats !== "never" || n === 1) && !there && /and no answer is asked for/.test(r.out) ? ((told.ended = true), "ended") : `no true answer in: ${r.out}`;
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
    if (waits()) {
      did.push("waited");
      if (r.code === 5) onRecord();
      return null;
    }
    if (r.code !== 0) return `exit ${r.code}: ${r.out}`;
    did.push("witnessed");
    onRecord();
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
          onRecord();
          did.push("watch");
        } catch (e) {
          if (/CHANGED|SHORTER/.test((e as Error).message)) return fail((e as Error).message);
        }
      }
      const from = new Date().getTime(); // the time that files get: hurry() sets Date.now ahead
      for (let k = 0, m = 1 + rnd(3); k < m; k++) {
        if (keepers > 0) program();
        if (seed % 5 === 0 && rnd(2) === 0) takeBack();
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
    }
    if (!existsSync(log)) write(1);
    for (const [i, fd] of open.entries()) if (fd !== null) closeSync(fd), (open[i] = null);
    if ((bad = await look()) !== null) return told.said || told.ended ? told : fail(bad);
    const now = live as LogWriter | null;
    now?.close();
    live = null;
    if (keptEntries(stateDirFor(log)) === 0) return told;
    const c = await run(["check", ...files()], { id: loadIdentity(stateDirFor(log)).logId });
    // Without the oldest files it says that they are missing.
    if (gone > 0 ? ![0, 5, 11].includes(c.code) : c.code !== 0) return fail(`check ${c.code}: ${c.out}`);
    return told;
  } catch (e) {
    return fail(`threw ${(e as Error).stack}`);
  } finally {
    (live as LogWriter | null)?.close();
    for (const fd of open) if (fd !== null) closeSync(fd);
    rmSync(dir, { recursive: true, force: true });
  }
}

// The first run after a rotation looks for a while whether somebody still writes. Here nobody does.
let ahead = 0;
export const pass = (ms: number): void => void (ahead += ms);
export function hurry(): () => void {
  const real = globalThis.setTimeout;
  const { now } = Date;
  const passed = performance.now.bind(performance);
  ahead = 0;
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
  const sum = { logs: 0, asked: 0, said: 0, silent: 0, ended: 0, wrong: 0 };
  const ways = new Map<string, number>();
  for (let i = first; i < first + logs; i++) {
    const t = await oneLog(i, w, root);
    sum.logs++;
    sum.asked += t.asked;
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
