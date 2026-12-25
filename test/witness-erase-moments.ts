// One erasure in which something happens just before one of its writes to the disk: the process
// ends there, whole or in the middle of the write, the disk is full, another program adds a line,
// rotates the log or packs a file. Then the same command again, which may be hit once more, until
// it is done. Says what went wrong, or null. Used by witness-erase-moments.test.ts, and by hand:
//   npx tsx test/witness-erase-moments.ts <cases> <first seed>       cases drawn from a seed
//   npx tsx test/witness-erase-moments.ts every                      each event at every write

import fs from "node:fs";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { runWitnessCli } from "../src/witness-log/command.js";
import { loadIdentity, stateDirFor } from "../src/witness-log/state.js";
import { keptEntries } from "../src/witness-log/store.js";
import { hurry, type Seen } from "./witness-rotation-ways.js";
import { startFakeWitness } from "./witness-fake.js";

export const WHERE = ["current", "older", "packed", "both forms", "both files", "no line break", "a link", "long lines"] as const;
export const EVENTS = ["kill", "kill in the write", "full from here on", "full once", "line", "rotate", "rotate, create", "rotate, write", "write, rotate, write", "pack", "rotate and pack"] as const;
// In the last one, the program still holds the file that was rotated, and writes to it a moment later.
type Event = (typeof EVENTS)[number] | "rotate, late line";

const real = { ...fs };
const WRITES = ["writeFileSync", "appendFileSync", "renameSync", "linkSync", "rmSync", "truncateSync", "ftruncateSync", "writeSync"] as const;
// What happens before the `at`th write, counted from 0.
const now = { on: false, n: 0, at: -1, event: null as null | Event, dead: false, full: false, others: (_: Event): void => {} };
for (const name of WRITES) {
  const plain = real[name] as (...a: unknown[]) => unknown;
  (fs as unknown as Record<string, unknown>)[name] = (...a: unknown[]): unknown => {
    if (!now.on || (name === "writeSync" && (a[0] === 1 || a[0] === 2))) return plain(...a);
    if (now.dead) throw new Error("killed");
    const enospc = (): never => {
      throw Object.assign(new Error(`ENOSPC: no space left on device, ${name}`), { code: "ENOSPC" });
    };
    const needsRoom = /write|append|link/.test(name);
    if (now.n++ === now.at) {
      const half = (): void => {
        if ((name === "writeFileSync" || name === "appendFileSync") && typeof a[0] === "string") {
          const b = Buffer.from(a[1] as string);
          plain(a[0], b.subarray(0, b.length >> 1), ...a.slice(2));
        } else if (name === "writeSync" && typeof a[4] === "number") {
          // Over what is there already, a part of a write is whole blocks of the disk.
          const [fd, b, from, length, at] = a as [number, Buffer, number, number, number];
          const end = Math.floor((at + length - 1) / 512) * 512;
          if (end > at) plain(fd, b, from, end - at, at);
        }
      };
      now.on = false;
      try {
        if (now.event === "kill in the write") half();
        else if (now.event === "full once" && needsRoom) half();
        // A packer needs longer than there is between opening a file and writing to it.
        else if (now.event !== null) now.others(name === "writeSync" ? (now.event.replace(/ and pack|^pack$/, "") as Event) : now.event);
      } finally {
        now.on = true;
      }
      if (now.event?.startsWith("kill") === true) {
        now.dead = true;
        throw new Error("killed");
      }
      if (now.event === "full from here on") now.full = true;
      if (now.event === "full once" && needsRoom) enospc();
    }
    if (now.full && needsRoom) enospc();
    return plain(...a);
  };
}
// Nothing is written between a last look at the log and the moment at which it is opened: -1.
(fs as unknown as Record<string, unknown>)["openSync"] = (...a: Parameters<typeof fs.openSync>): number => {
  if (now.on && now.at === -1 && now.event !== null && a[1] === "r" && String(a[0]).endsWith("agent.log")) {
    const { event } = now;
    now.event = null;
    now.others(event);
    if (!real.existsSync(a[0])) real.appendFileSync(String(a[0]), "");
  }
  return real.openSync(...a);
};
syncBuiltinESMExports();

export interface Case {
  where: (typeof WHERE)[number];
  // What happens in each run of the command, and before which write.
  hits: { event: Event; at: number }[];
  // What happens between two runs.
  between: ("nothing" | "line" | "rotate" | "witness" | "rotate and pack")[];
}

// Null and the number of writes that the last run made, or what went wrong.
export async function oneErasure(c: Case, w: Seen, root: string): Promise<{ wrong: string | null; writes: number; reached: boolean }> {
  const dir = real.mkdtempSync(join(root, "e-"));
  const log = join(dir, "agent.log");
  const did: string[] = [];
  let n = 0;
  const line = (i: number): string => (i % 4 === 0 ? "ok" : `{"n":${i},"who":"SECRET-${i}."${c.where === "long lines" ? `,"x":"${`${i} `.repeat(500)}"` : ""}}`);
  const want: string[] = [];
  const write = (m: number): void => {
    for (let i = 0; i < m; i++) want.push(line(++n)), real.appendFileSync(log, line(n) + "\n");
  };
  let extra = 0;
  const more = (): void => {
    const l = ++extra % 3 === 0 ? "ok" : extra % 3 === 1 ? "alive" : `{"extra":${extra}}`;
    want.push(l);
    real.appendFileSync(log, l + "\n");
  };
  const number = (f: string): number => Number(/^agent\.log\.(\d+)(?:\.gz)?$/.exec(f)?.[1] ?? 0);
  const files = (): string[] => real.readdirSync(dir).filter((f) => f === "agent.log" || number(f) > 0).sort((a, b) => number(b) - number(a) || a.length - b.length);
  const rotate = (): void => {
    for (const f of files()) real.renameSync(join(dir, f), join(dir, `agent.log.${number(f) + 1}${f.endsWith(".gz") ? ".gz" : ""}`));
  };
  const packed = (): void => {
    const f = files().filter((x) => number(x) > 0 && !x.endsWith(".gz")).at(-1);
    if (f === undefined || real.existsSync(join(dir, `${f}.gz`)) || real.lstatSync(join(dir, f)).isSymbolicLink()) return;
    execFileSync("gzip", ["-f", join(dir, f)]);
  };
  now.others = (event) => {
    if (event === "line") more();
    if (event === "write, rotate, write") more(), rotate(), more();
    if (event.startsWith("rotate")) rotate();
    if (event === "rotate, create") real.appendFileSync(log, "", { mode: 0o600 });
    if (event === "rotate, write") more();
    if (event === "rotate, late line") {
      const held = real.openSync(`${log}.1`, "a");
      want.push("late");
      setTimeout(() => (real.writeSync(held, "late\n"), real.closeSync(held)), 10);
    }
    if (event.endsWith("pack")) packed();
  };
  const run = async (args: string[], flags: Record<string, string | true> = {}, rotated: string[] = []): Promise<{ code: number; text: string }> => {
    let text = "";
    const say = (t: string): void => void (text += t);
    const f = new Map<string, string | true>(Object.entries({ ...(args[0] === "erase" ? {} : { witness: w.url, "witness-key": w.opts.key }), ...flags, ...(rotated.length > 0 ? { rotated: rotated[0]! } : {}) }));
    const code = await runWitnessCli({ positional: args, flags: f, multi: new Map([["rotated", rotated]]) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) }).catch((e: Error) => (say(e.message), -1));
    return { code, text };
  };
  const out = (wrong: string | null, writes = 0, reached = false) => {
    if (wrong !== null) wrong = `${wrong}\n   ${JSON.stringify(c)}\n   ${did.join("; ")}\n   ${real.readdirSync(dir).join(" ")}`;
    return { wrong, writes, reached };
  };

  try {
    write(6);
    await run([log]);
    const id = loadIdentity(stateDirFor(log)).logId;
    if (!["current", "no line break", "long lines"].includes(c.where)) {
      rotate();
      write(5);
      await run([log]);
      if (c.where === "packed") packed();
      if (c.where === "both forms") execFileSync("gzip", ["-k", `${log}.1`]);
      if (c.where === "a link") real.mkdirSync(join(dir, "disk2")), real.renameSync(`${log}.1`, join(dir, "disk2", "a")), real.symlinkSync(join("disk2", "a"), `${log}.1`);
    }
    if (c.where === "no line break") real.appendFileSync(log, '{"half":');
    const gone = c.where === "both files" ? [2, 9] : [2];
    const { salts } = loadIdentity(stateDirFor(log));
    const secrets = gone.flatMap((g) => {
      const h = createHash("sha256").update(line(g)).digest();
      const s = salts.salt(g)!;
      return [["text", Buffer.from(line(g))], ["hash", h], ["hash", Buffer.from(h.toString("hex"))], ["salt", s], ["salt", Buffer.from(s.toString("hex"))], ["reading key", Buffer.from(salts.whole!.toString("hex"))]] as const;
    });

    const cmd = ["erase", log, ...gone.map(String)];
    let writes = 0;
    let reached = false;
    let r = { code: -1, text: "" };
    let ended = c.where !== "no line break";
    // What a person does with an answer that asks for something.
    const asIsSaid = async (text: string): Promise<void> => {
      const open = /in the middle of a line at the end of "([^"]+)"/.exec(text)?.[1];
      if (open !== undefined && !ended) real.appendFileSync(open, "1}\n"), (ended = true);
      const ways = [...text.matchAll(/chirindo witness \S+((?: --rotated \S+)+)/g)].map((m) => m[1]!.split(" --rotated ").slice(1)).sort((a, b) => b.length - a.length);
      // Every line is on record already: then nothing came in between.
      const plain = files().filter((f, _, l) => !(f.endsWith(".gz") && l.includes(f.slice(0, -3)))).map((f) => join(dir, f)).filter((f) => real.existsSync(f));
      const lines = (): number => plain.reduce((n, f) => n + (f.endsWith(".gz") ? gunzipSync(real.readFileSync(f)) : real.readFileSync(f)).toString("utf8").split("\n").filter((l) => l !== "").length, 0);
      if (ways[0] !== undefined && /If nothing was rotated/.test(text) && lines() === keptEntries(stateDirFor(log))) {
        const away = real.mkdtempSync(join(root, "away-"));
        for (const f of files().filter((x) => x !== "agent.log")) real.renameSync(join(dir, f), join(away, f));
        did.push(`none came between: ${(await run([log])).code}`);
        for (const f of real.readdirSync(away)) real.renameSync(join(away, f), join(dir, f));
      } else if (ways[0] !== undefined) did.push(`named ${ways[0].map((f) => basename(f)).join()}: ${(await run([log], {}, ways[0])).code}`);
    };
    for (let k = 0; ; k++) {
      const hit = c.hits[k];
      // Whoever writes the log makes it again after a rotation.
      if (!real.existsSync(log)) more();
      Object.assign(now, { on: true, n: 0, at: hit?.at ?? -1, event: hit?.event ?? null, dead: false, full: false });
      r = await run(cmd, { yes: true });
      Object.assign(now, { on: false, event: null, dead: false, full: false });
      real.rmSync(join(stateDirFor(log), "lock"), { force: true });
      writes = Math.max(writes, now.n);
      reached ||= hit !== undefined && now.n > hit.at;
      did.push(`${hit === undefined ? "erase" : `erase, ${hit.event} at ${hit.at}`}: ${r.code}${r.code === 0 ? "" : ` ${r.text.split("\n")[0]!.slice(0, 220)}`}`);
      if (/CHANGED|SHORTER/.test(r.text)) return out(`an honest log reads: ${r.text}`, writes, reached);
      if (hit === undefined && r.code === 0) break;
      if (k > c.hits.length + 2) return out(`never done: ${r.text}`, writes, reached);
      if (r.code !== 0) await asIsSaid(r.text);
      if (hit === undefined) continue;
      // Whoever checks at this moment.
      const seen = files().map((f) => join(dir, f)).filter((f, _, l) => !(f.endsWith(".gz") && l.includes(f.slice(0, -3))));
      const { code, text } = real.existsSync(log) ? await run(["check", ...seen], { id }) : { code: 0, text: "" };
      const half = text.includes("An erasure that was stopped while it wrote a packed file") || (["kill in the write", "full once"].includes(hit.event) && text.includes("An erasure that was stopped in the middle of a line looks the same"));
      if (![0, 5, 12].includes(code) && !half) return out(`a check after the stop: ${code} ${text}`, writes, reached);
      const next = c.between[k] ?? "nothing";
      if (next !== "nothing") did.push(next);
      if (next === "line") more();
      if (next.startsWith("rotate")) rotate(), more();
      if (next === "rotate and pack") packed();
      if (next === "witness") {
        const x = await run([log]);
        if (![0, 2].includes(x.code) || /CHANGED|SHORTER/.test(x.text)) return out(`witness in between: ${x.code} ${x.text}`, writes, reached);
        if (x.code !== 0) await asIsSaid(x.text);
      }
    }
    if (!ended) real.appendFileSync(log, "1}\n");
    if (!real.existsSync(log)) more();
    let last = await run([log]);
    if (last.code === 2) await asIsSaid(last.text), (last = await run([log]));
    if (last.code !== 0) return out(`witness: ${last.code} ${last.text}`, writes, reached);
    const all = files().map((f) => join(dir, f)).filter((f, _, l) => !(f.endsWith(".gz") && l.includes(f.slice(0, -3))));
    const chk = await run(["check", ...all], { id });
    if (chk.code !== 12) return out(`check: ${chk.code} ${chk.text}`, writes, reached);
    const textOf = (f: string): string => (f.endsWith(".gz") ? gunzipSync(real.readFileSync(f)) : real.readFileSync(f)).toString("utf8");
    const text = all.map(textOf).join("");
    // A line that was half there when others came is in as many parts as it was written in.
    if (c.where === "no line break" && (text.split('{"half":').length !== 2 || text.split("1}\n").length !== 2)) return out(`the half line is gone or there twice: ${text}`, writes, reached);
    const have = text.replace('{"half":', c.where === "no line break" ? "" : "$&").replace(c.where === "no line break" ? /^1\}$|1\}$/m : /$^/, "").split("\n").filter((l) => l !== "" && !l.includes('"witness.') && !/^\{"erased":true\} *$/.test(l));
    const left = want.filter((_, i) => !gone.includes(i + 1));
    if ([...have].sort().join("\n") !== left.sort().join("\n")) return out(`lines are ${JSON.stringify(have)}, not ${JSON.stringify(left)}`, writes, reached);
    for (const e of real.readdirSync(dir, { recursive: true, withFileTypes: true })) {
      if (!e.isFile()) continue;
      const p = join(e.parentPath, e.name);
      const bytes = e.name.endsWith(".gz") ? gunzipSync(real.readFileSync(p)) : real.readFileSync(p);
      for (const [what, s] of secrets) if (bytes.includes(s)) return out(`the ${what} is still in ${basename(p)}`, writes, reached);
      if (/^\.|[0-9a-f]{8}-[0-9a-f]{4}/.test(e.name) && e.name !== ".gitignore") return out(`left: ${e.name}`, writes, reached);
    }
    return out(null, writes, reached);
  } catch (e) {
    now.on = false;
    return out(`threw ${(e as Error).stack}`);
  } finally {
    real.rmSync(dir, { recursive: true, force: true });
  }
}

export function drawn(seed: number): Case {
  let s = (seed * 2654435761) >>> 0;
  const rnd = (n: number): number => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = Math.imul(s ^ (s >>> 15), s | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return Math.floor((((t ^ (t >>> 14)) >>> 0) / 2 ** 32) * n);
  };
  const pick = <T>(l: readonly T[]): T => l[rnd(l.length)]!;
  const hits = Array.from({ length: 1 + rnd(3) }, () => ({ event: pick(EVENTS), at: rnd(45) }));
  return { where: pick(WHERE), hits, between: hits.map(() => pick(["nothing", "nothing", "line", "rotate", "witness", "rotate and pack"] as const)) };
}

if (process.argv[1]?.endsWith("witness-erase-moments.ts") === true) {
  hurry();
  const root = real.mkdtempSync(join(tmpdir(), "mo-"));
  const w = await startFakeWitness();
  let bad = 0;
  let cases = 0;
  let reached = 0;
  const kinds = new Map<string, number>();
  const one = async (c: Case, name: string) => {
    const r = await oneErasure(c, w, root);
    cases++;
    if (r.reached) reached++;
    if (r.wrong !== null) {
      const k = r.wrong.slice(0, 50).replace(/\d+/g, "#");
      kinds.set(k, (kinds.get(k) ?? 0) + 1);
      if (++bad <= 6) console.log(`${name}: ${r.wrong.slice(0, 2500)}\n`);
    }
    return r;
  };
  if (process.argv[2] === "every") {
    for (const where of WHERE.filter((x) => process.argv[3] === undefined || x === process.argv[3])) for (const event of EVENTS) for (let at = 0; ; at++) {
      const r = await one({ where, hits: [{ event, at }], between: ["nothing"] }, "every");
      if (!r.reached) break;
    }
  } else for (let i = Number(process.argv[3] ?? 1), end = i + Number(process.argv[2] ?? 300); i < end; i++) await one(drawn(i), `seed ${i}`);
  console.log({ cases, reached, bad }, kinds);
  w.close();
  real.rmSync(root, { recursive: true, force: true });
  process.exit(0);
}
