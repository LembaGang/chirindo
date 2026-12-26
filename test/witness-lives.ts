// Random lives of one honest log, all drawn from a seed: rotated, packed, deleted, written to late, moved, backed
// up and brought back. Whatever happens, 0 is said only when every line in its files is on record once, in
// their order; no honest log reads CHANGED while its files are all there; and every stop has a way on that works.
// Says what went wrong, or null. Used by witness-lives.test.ts, and by hand for more:
//   npx tsx test/witness-lives.ts <lives> <first seed> <shown>

import { appendFileSync, closeSync, copyFileSync, existsSync, fstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, renameSync, rmSync, statSync, utimesSync, writeFileSync, writeSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { startReferenceWitness } from "../src/reference-witness/node.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { Entries } from "../src/witness-log/files.js";
import { stateDirFor } from "../src/witness-log/state.js";
import { keptContents } from "../src/witness-log/store.js";
import { hurry, pass, wholeSeconds } from "./witness-rotation-ways.js";

export type Witness = Pick<Awaited<ReturnType<typeof startReferenceWitness>>, "url" | "publicKeyHex" | "name">;

export interface Life {
  seed: number;
  way: string;
  did: string[];
  // It ended in a new log, and why. Never after a life with nothing but what the README calls supported.
  ended: string | null;
  wrong: string | null;
}

// One file of the log, oldest first, wherever it stands. `rec`: lines on record. `late`: lines that came to it
// when a newer file was there.
interface Part {
  path: string;
  twin?: string | undefined;
  rec: number;
  late: number;
  gone?: boolean;
}

class Ended extends Error {}

const cp = (from: string, to: string): void => (rmSync(to, { recursive: true, force: true }), void execFileSync("cp", ["-a", from, to]));
const textOf = (f: string): string => (f.endsWith(".gz") ? gunzipSync(readFileSync(f)) : readFileSync(f)).toString();
const linesOf = (f: string): string[] => (existsSync(f) ? textOf(f).split("\n").slice(0, -1) : []);
const put = (f: string, lines: readonly string[]): void => {
  const text = lines.map((l) => `${l}\n`).join("");
  writeFileSync(f, f.endsWith(".gz") ? gzipSync(text) : text);
};

export async function oneLife(seed: number, w: Witness, root: string): Promise<Life> {
  let s = Math.imul(seed, 2654435761) >>> 0;
  const rnd = (n: number): number => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = Math.imul(s ^ (s >>> 15), s | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return Math.floor((((t ^ (t >>> 14)) >>> 0) / 2 ** 32) * n);
  };
  const pick = <T>(...of: T[]): T => of[rnd(of.length)]!;
  const some = (percent: number): boolean => rnd(100) < percent;

  let dir = mkdtempSync(join(root, "l-"));
  let log = join(dir, "agent.log");
  const away = mkdtempSync(join(root, "a-"));
  const names = pick("number", "number", "date", "inside", "newest highest", "olddir");
  const pack = pick("no", "no", "gzip", "gzip later", "gzip -k");
  const cut = wholeSeconds(pick("exact", "exact", "ms", "s", "of the packing"));
  const repeats = pick("never", "never", "first line", "often", "always");
  const create = rnd(5) < 3;
  const life: Life = { seed, way: `${names}, ${pack}, time ${cut}, repeats ${repeats}, ${create ? "create" : "nocreate"}`, did: [], ended: null, wrong: null };
  const { did } = life;
  const odd = new Set<string>(); // what isn't supported, only noticed
  const strange = (what: string): void => void (did.push(what), odd.add(what));

  const parts: Part[] = [];
  const held: { fd: number; part: Part }[] = [];
  const saved: { folder: string; log: string; proof: string }[] = [];
  let [n, day, id] = [0, 0, ""];
  const wrong = (what: string, text = ""): never => {
    throw new Error(`${what}\n${text}`);
  };

  // --- the log and its files
  const here = (): Part[] => parts.filter((p) => p.path !== log && p.gone !== true);
  const now = (): Part => parts.at(-1)!;
  const truth = (): string[] => parts.flatMap((p) => linesOf(p.path));
  const line = (first: boolean): string => (repeats === "first line" && first ? "service started" : repeats === "always" ? "ok" : repeats === "often" && some(75) ? pick("ok", "alive") : `{"n":${++n}}`);
  const ensure = (): void => {
    if (!existsSync(log)) writeFileSync(log, "");
    if (parts.length === 0 || now().path !== log) parts.push({ path: log, rec: 0, late: 0 });
  };
  const write = (k = 1 + rnd(3)): void => {
    ensure();
    for (; k > 0; k--) appendFileSync(log, `${line(statSync(log).size === 0)}\n`);
    did.push("write");
  };
  const isHeld = (p: Part): boolean => held.some((h) => existsSync(p.path) && fstatSync(h.fd).ino === statSync(p.path).ino);
  const packIt = (p: Part): void => {
    if (p.path.endsWith(".gz") || p.twin !== undefined || isHeld(p)) return;
    const { mtimeMs } = statSync(p.path);
    const z = `${p.path}.gz`;
    writeFileSync(z, gzipSync(readFileSync(p.path)));
    if (cut === "exact") execFileSync("touch", ["-r", p.path, z]);
    else if (cut !== "of the packing") utimesSync(z, new Date(), cut === "ms" ? new Date(mtimeMs) : new Date(Math.floor(mtimeMs / 1000) * 1000));
    if (pack === "gzip -k") return void (p.twin = z);
    rmSync(p.path);
    p.path = z;
  };
  const at = (i: number): string => (names === "inside" ? join(dir, `agent.${i}.log`) : names === "olddir" ? join(dir, "old", `agent.log.${i}`) : names === "date" ? `${log}-202612${String(i).padStart(2, "0")}` : `${log}.${i}`);
  const move = (p: Part, to: string): void => {
    const z = p.path.endsWith(".gz") ? ".gz" : "";
    renameSync(p.path, to + z);
    if (p.twin !== undefined) renameSync(p.twin, `${to}.gz`), (p.twin = `${to}.gz`);
    p.path = to + z;
  };
  const rotate = (): void => {
    ensure();
    const [old, p] = [here(), now()];
    if (names === "olddir") mkdirSync(join(dir, "old"), { recursive: true });
    if (pack === "gzip later" && old.length > 0) packIt(old.at(-1)!);
    if (names === "date" || names === "newest highest") move(p, at(++day));
    else old.forEach((o, i) => move(o, at(old.length - i + 1))), move(p, at(1));
    if (create) ensure();
    if (pack === "gzip" || pack === "gzip -k") packIt(p);
    did.push("rotate");
  };

  // --- the command
  const run = async (positional: string[], rotated: string[] = [], more: Record<string, string> = {}): Promise<{ code: number; text: string }> => {
    let text = "";
    const say = (t: string): void => void (text += t);
    const flags = new Map<string, string>(Object.entries({ witness: w.url, "witness-key": w.publicKeyHex, "witness-name": w.name, ...more, ...(rotated.length > 0 ? { rotated: rotated.at(-1)! } : {}) }));
    const code = await runWitnessCli({ positional, flags, multi: new Map(rotated.length > 0 ? [["rotated", rotated]] : []) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
    return { code, text };
  };
  const onRecord = (): Buffer => (existsSync(join(stateDirFor(log), "leaves")) ? keptContents(stateDirFor(log)).bytes : Buffer.alloc(0));
  const hashes = (lines: readonly string[]): Buffer => Entries.of(lines.map((l) => Buffer.from(l))).bytes;
  const check = async (may: number[]): Promise<void> => {
    if (id === "" || onRecord().length === 0) return;
    const r = await run(["check", ...parts.map((p) => p.path).filter((f) => existsSync(f))], [], { id, ...(now().path === log ? {} : { receipts: `${log}.witness` }) });
    if (!may.includes(r.code)) wrong(`the honest log checks with ${r.code}`, r.text);
  };

  const leave = (p: (typeof parts)[number]): void => {
    const to = join(away, `${did.length}-${basename(p.path)}`);
    renameSync(p.path, to);
    if (p.twin !== undefined) rmSync(p.twin), (p.twin = undefined);
    (p.path = to), (p.gone = true);
  };

  // Lines that came too late, moved as the answer says. How many.
  const moveLate = (text: string): number => {
    let moved = 0;
    for (const m of text.matchAll(/^(?:NOT DONE: )?"([^"]+)" says what is on record as .*? If it is that file, move it to another folder/gm)) {
      const p = here().find((x) => basename(x.path) === m[1]) ?? wrong("a file is named that isn't there", text);
      if (p.rec === linesOf(p.path).length) leave(p);
      else put(log, [...linesOf(log), ...linesOf(p.path)]), put(p.path, []);
      moved++;
    }
    for (const m of text.matchAll(/^(?:NOT DONE: )?Lines were still written to "([^"]+)" .*?Move them(?:, all but the first (line|\d+ lines) of that file,)? from there|^(?:NOT DONE: )?"([^"]+)" holds (?:1 line|\d+ lines) that (?:isn't|aren't) on record(?:, behind the first (line|\d+ lines):)?/gm)) {
      const p = here().find((x) => basename(x.path) === (m[1] ?? m[3])) ?? wrong("a file is named that isn't there", text);
      const k = m[2] ?? m[4];
      const lines = linesOf(p.path);
      const off = lines.splice(k === undefined ? 0 : k === "line" ? 1 : parseInt(k));
      if (off.length === 0) wrong("nothing stands behind what it says", text);
      put(p.path, lines);
      if (p.twin !== undefined) rmSync(p.twin), (p.twin = undefined);
      put(log, [...linesOf(log), ...off]);
      p.late = 0;
      moved += off.length;
    }
    if (moved > 0) did.push(`${moved} lines moved as told`);
    return moved;
  };

  // Where lines repeat, an answer can say the right number of lines and still be false: which file was read last tells.
  let readLast: Part | undefined;
  // The true one of the answers: the files that it names say just what the log says beyond what is on record.
  const trueAnswer = (text: string): { rotated: string[]; move: string[] } | undefined => {
    const from = Number(/entries from number (\d+) on/.exec(text)?.[1] ?? 0) - 1;
    const names_ = (t: string | undefined): string[] => [...(t ?? "").matchAll(/"([^"]+)"/g)].map((m) => resolve(dir, m[1]!));
    // Every place where the files can be cut in two, with as many lines before it as are on record.
    const tails = parts.flatMap((_, k) => {
      const before = parts.slice(0, k);
      const most = before.reduce((a, p) => a + linesOf(p.path).length, 0);
      return from < 0 || (most >= from && most - before.reduce((a, p) => a + p.late, 0) <= from) ? [parts.slice(k)] : [];
    });
    if (text.includes("--rotated <the oldest>")) return { rotated: parts.filter((p) => p.path !== log && !p.gone && p.rec === 0 && linesOf(p.path).length > 0).map((p) => p.path), move: [] };
    for (const l of text.split("\n")) {
      if (l.includes(" is another log, such as another agent's")) continue; // never so here: all are this log's
      const command = /chirindo witness \S+((?: --rotated \S+)*)(?= If |$)/.exec(l.startsWith("NOT DONE") ? (/once: (.*)$/.exec(l)?.[1] ?? "") : l)?.[1];
      if (command === undefined) continue;
      const rotated = command.split(" --rotated ").slice(1);
      const aside = names_(/: move (.*?) to another folder/.exec(l)?.[1]);
      const says = [...rotated, log].flatMap(linesOf).join("\n");
      const goesOn = text.includes("don't run") || l.startsWith("If nothing was rotated") || Number(/entries from number (\d+) on/.exec(l)?.[1] ?? Infinity) <= onRecord().length / 32;
      if (repeats !== "never" && goesOn && readLast !== undefined && !tails.some((t) => t[0] === readLast && t.flatMap((p) => linesOf(p.path)).join("\n") === says)) continue;
      const tail = tails.find((t) => t.flatMap((p) => linesOf(p.path)).join("\n") === says);
      if (tail !== undefined && !aside.some((f) => tail.some((p) => p.path === f && linesOf(f).length > 0 && !rotated.some((r) => textOf(r) === textOf(f))))) return { rotated, move: aside };
    }
    return undefined;
  };

  // The way out of every stop: a new log, which records, and which nothing confirms.
  const wayOut = async (why: string, text: string): Promise<never> => {
    const [, how, old] = /chirindo witness successor (--overtaken )?(\S+) <new log>/.exec(text) ?? wrong(`no way on: ${why}`, text);
    for (const h of held.splice(0)) closeSync(h.fd);
    pass(6_000);
    let r = await run(["successor", old!, `${log}-b`], [], how === undefined ? {} : { overtaken: true as never });
    if (r.code === 2 && how !== undefined && r.text.includes("To end it: ")) r = await run(["successor", old!, `${log}-b`]);
    for (let i = 0; r.code === 2 && i < 3 && moveLate(r.text) > 0; i++) pass(6_000), (r = await run(["successor", old!, `${log}-b`]));
    const next = /New log ID: (\S+)/.exec(r.text)?.[1];
    if (next === undefined || ![0, 5].includes(r.code)) wrong(`the way out is refused: ${why}`, `${text}\n--- ${r.text}`);
    const [recorded, checked] = [await run(["record", `${log}-b`, "goes on"]), await run(["check", `${log}-b`], [], { id: next! })];
    if (recorded.code !== 0 || checked.code !== 5) wrong(`the new log records with ${recorded.code} and checks with ${checked.code}`, checked.text);
    life.ended = `${why}, after ${[...odd].sort().join(", ") || "nothing odd"}`;
    throw new Ended();
  };
  const isOdd = (): boolean => odd.size > 0 || repeats !== "never";

  // One run, with all that it asks for, until all is on record or something is waited for.
  const look = async (args: string[] = [log], any = false): Promise<void> => {
    ensure();
    for (let i = 0; i < 8; i++) {
      const r = await run(args);
      args = [log];
      did.push(`run ${r.code}`);
      id ||= (await run(["id", log])).text.trim();
      if (any) return;
      const kept = onRecord();
      const all = hashes(truth());
      if (r.code === 0) {
        // Of a file that is gone nothing is left to compare it with.
        readLast = now();
        if (kept.equals(all)) for (const p of parts) p.rec = linesOf(p.path).length;
        else if (odd.has("older private folder") && parts.some((p) => p.gone) && repeats !== "never") return void ((life.ended = "an older private folder, a file that is gone, and lines that repeat"), wrongEnd());
        else wrong(`0 was said, with ${kept.length / 32} entries on record and ${all.length / 32} lines in the files`, r.text);
        return check([0, 5]);
      }
      if (moveLate(r.text) > 0) continue;
      if (/still has the older file open for writing|may still write to/.test(r.text) && (r.code === 5 || r.code === 2)) {
        await check([0, 5, ...(parts.some((p) => p.late > 0) ? [10] : [])]);
        if (parts.some((p) => p.path !== log && isHeld(p))) return;
        pass(6_000);
        continue;
      }
      // Named as on record already: moved away as told when it is so, and put back afterwards.
      const again = /^NOT DONE: ((?:"[^"]+"(?:, )?)+) says? nothing but what is on record already/m.exec(r.text)?.[1];
      if (again !== undefined) {
        const those = [...again.matchAll(/"([^"]+)"/g)].map((m) => join(dirname(log), m[1]!));
        if (those.every((f) => (parts.find((p) => f === p.path || f === `${p.path}.gz`)?.rec ?? 0) > 0)) {
          did.push(`moved away ${those.map((f) => basename(f)).join()}`);
          const aside = those.map((f) => [f, join(mkdtempSync(join(root, "m-")), basename(f))] as const);
          for (const [f, to] of aside) renameSync(f, to);
          const q = await run([log]);
          for (const [f, to] of aside) renameSync(to, f);
          if (q.code !== 0 && q.code !== 5 && !isOdd()) wrong(`moved away as told, it ends with ${q.code}`, q.text);
          if (q.code === 0 || q.code === 5) continue;
        }
      }
      const a = r.code === 2 ? trueAnswer(r.text) : undefined;
      if (a === undefined) {
        // One line in the whole log: no other shows whether its number ever changes.
        if (all.length === 32 && r.code === 2 && r.text.includes("no answer is asked for")) odd.add("one line in all");
        if (!isOdd() || ![2, 4, 10, 11].includes(r.code)) wrong(`the honest log stops with ${r.code}`, r.text);
        await wayOut(String(r.code), r.text);
      }
      did.push(`answered ${a!.rotated.map((f) => basename(f)).join() || "nothing was rotated"}`);
      const aside = a!.move.filter((f) => existsSync(f)).map((f) => [f, join(mkdtempSync(join(root, "m-")), basename(f))] as const);
      for (const [f, to] of aside) renameSync(f, to);
      const q = await run([log], a!.rotated);
      for (const [f, to] of aside) renameSync(to, f);
      if (q.code !== 0 && q.code !== 5 && !/may still write to/.test(q.text) && trueAnswer(q.text) === undefined) {
        if (!isOdd()) wrong(`the true answer is refused with ${q.code}`, q.text);
        await wayOut(`the answer ends with ${q.code}`, q.text);
      }
      moveLate(q.text);
    }
    wrong("no end of runs");
  };
  const wrongEnd = (): never => {
    throw new Ended();
  };

  // An older copy of the log, of its private folder or of both is in the log's place for a while.
  const backup = async (): Promise<void> => {
    const b = pick(...saved);
    if (b === undefined || held.length > 0 || parts.length === 0 || now().path !== log) return;
    const kind = pick("private folder", "log", "log and private folder");
    const right = join(away, `right-${did.length}`);
    strange(`older ${kind}`);
    if (kind !== "log") odd.add("older private folder"), cp(b.folder, stateDirFor(log));
    if (kind !== "private folder") {
      const [was, count] = [truth(), onRecord().length / 32];
      renameSync(log, right);
      copyFileSync(b.log, log);
      if (kind !== "log" && existsSync(b.proof)) copyFileSync(b.proof, `${log}.witness`);
      const before = readFileSync(`${log}.witness`, "utf8").split("\n").length;
      for (let i = rnd(3); i > 0; i--) appendFileSync(log, `{"wrong":${++n}}\n`);
      for (let i = rnd(3); i > 0; i--) await look([log], true);
      // The witness took it for the log: then it is the log.
      if (readFileSync(`${log}.witness`, "utf8").split("\n").length > before && !hashes(was).subarray(0, onRecord().length).equals(onRecord())) return void ((life.ended = "the backup became the log"), wrongEnd());
      renameSync(right, log);
      did.push(`the right file is back (${count} on record)`);
    }
    await look();
  };

  try {
    if (some(80)) write();
    await look();
    for (let steps = 4 + rnd(8); steps > 0; steps--) {
      for (let m = 1 + rnd(4); m > 0; m--) {
        const o = rnd(20);
        const old = here();
        if (o < 5) write();
        else if (o < 10) rotate(), some(60) && write();
        else if (o === 10) {
          if (held.length > 0 && some(40)) closeSync(held.pop()!.fd), did.push("a program ends");
          else if (held.length < 2 && existsSync(log)) ensure(), held.push({ fd: openSync(log, "a"), part: now() }), did.push("a program opens the log");
        } else if (o < 13) {
          const h = held[rnd(held.length)];
          if (h === undefined || fstatSync(h.fd).nlink === 0) continue;
          writeSync(h.fd, `${line(false)}\n`);
          if (h.part.path !== log) h.part.late++;
          did.push(`a program writes to ${basename(h.part.path)}`);
        } else if (o === 13) {
          const last = old.at(-1);
          if (last === undefined || last.path.endsWith(".gz") || last.twin !== undefined || held.length > 0 || (now().path === log && existsSync(log) && statSync(log).size > 0)) continue;
          if (now().path === log) parts.pop();
          rmSync(log, { force: true });
          if (some(50)) renameSync(last.path, log);
          else execFileSync("cp", ["-p", last.path, log]), rmSync(last.path);
          last.path = log;
          if (names === "date" || names === "newest highest") day--;
          strange("rotation taken back");
        } else if (o === 14) {
          const p = old[0];
          if (p === undefined || old.length < 2 || isHeld(p) || p.rec < linesOf(p.path).length || p.rec === 0) continue;
          leave(p);
          did.push("the oldest is deleted");
          if (repeats !== "never") odd.add("oldest deleted");
        } else if (o === 15) {
          const p = old[rnd(old.length)];
          if (p === undefined || isHeld(p)) continue;
          execFileSync("cp", ["-p", p.path, `${p.path}~`]), renameSync(`${p.path}~`, p.path);
          strange("an older file saved anew");
        } else if (o === 16) {
          if (held.length > 0 || !existsSync(log) || now().path !== log) continue;
          copyFileSync(log, `${log}~`), renameSync(`${log}~`, log);
          strange("the log saved anew");
        } else if (o === 17) {
          const p = old.at(-1);
          if (p === undefined || p.path.endsWith(".gz") || p.twin !== undefined || held.length > 0) continue;
          appendFileSync(p.path, `${line(false)}\n`);
          p.late++;
          strange("a line to an older file");
        } else if (o === 18) {
          if (id === "" || !existsSync(log) || !existsSync(`${log}.witness`) || !existsSync(join(stateDirFor(log), "state.json"))) continue;
          const to = mkdtempSync(join(root, "b-"));
          const b = { folder: join(to, "folder"), log: join(to, "log"), proof: join(to, "proof") };
          cp(stateDirFor(log), b.folder), copyFileSync(log, b.log), copyFileSync(`${log}.witness`, b.proof);
          saved.push(b);
        } else if (held.length === 0 && some(40)) {
          const [from, to] = [dir, join(mkdtempSync(join(root, "n-")), "logs")];
          cp(from, to);
          for (const p of parts) {
            if (p.path.startsWith(`${from}/`)) p.path = to + p.path.slice(from.length);
            if (p.twin !== undefined) p.twin = to + p.twin.slice(from.length);
          }
          rmSync(from, { recursive: true });
          (dir = to), (log = join(dir, "agent.log"));
          strange("moved");
        }
      }
      if (some(60) && held.length === 0) pass(6_000);
      if (saved.length > 0 && some(25)) await backup();
      else if (some(70)) await look();
      else {
        const text = `{"record":${++n}}`;
        ensure();
        const r = await run(["record", log, text]);
        did.push(`record ${r.code}`);
        if (r.code === 0) readLast = now();
        if (truth().some((l) => l.includes(text.slice(1))) === /NOT RECORDED/.test(r.text)) wrong("what record says of the entry isn't so", r.text);
      }
    }
    for (const h of held.splice(0)) closeSync(h.fd);
    pass(6_000);
    await look();
    if (truth().length > 0) await check([0]);
  } catch (e) {
    if (!(e instanceof Ended)) life.wrong = `${(e as Error).message}\n   ${life.way}\n   ${did.join("; ")}\n   ${parts.map((p) => `${basename(p.path)}${p.gone === true ? " (gone)" : ""}: ${linesOf(p.path).length}`).join(", ")}\n   ${e instanceof Error && !e.message.includes("\n") ? e.stack : ""}`.replaceAll(`${dir}/`, "");
    else if (life.ended?.endsWith("nothing odd") === true && repeats === "never") life.wrong = `a supported life had to end: ${life.ended}\n   ${life.way}\n   ${did.join("; ")}`;
  } finally {
    for (const h of held) closeSync(h.fd);
  }
  return life;
}

if (process.argv[1]?.endsWith("witness-lives.ts") === true) {
  const [lives, first, shown] = [Number(process.argv[2] ?? 100), Number(process.argv[3] ?? 1), Number(process.argv[4] ?? 5)];
  hurry();
  const w = await startReferenceWitness({ keyId: "w1" });
  const ends = new Map<string, number>();
  let bad = 0;
  for (let i = first; i < first + lives; i++) {
    const root = mkdtempSync(join(tmpdir(), "lives-"));
    const l = await oneLife(i, w, root);
    if (l.ended !== null) ends.set(l.ended, (ends.get(l.ended) ?? 0) + 1);
    if (l.wrong !== null && ++bad <= shown) console.log(`seed ${i}: ${l.wrong}\n`);
    rmSync(root, { recursive: true, force: true });
  }
  console.log({ lives, bad }, ends);
  process.exit(0);
}
