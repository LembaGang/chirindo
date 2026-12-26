// Every state that a log and its older files can be in, and every way on that a command prints there: each is
// typed as it stands, and after two at most the entries go on record again.

import { appendFileSync, closeSync, existsSync, mkdtempSync, openSync, readFileSync, renameSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startReferenceWitness } from "../src/reference-witness/node.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { hurry, pass } from "./witness-rotation-ways.js";

let root: string;
let w: Awaited<ReturnType<typeof startReferenceWitness>>;
let calm: () => void;
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wa-"));
  w = await startReferenceWitness({ keyId: "w1" });
  calm = hurry();
});
afterAll(async () => {
  calm();
  await w.close();
  rmSync(root, { recursive: true, force: true });
});

async function run(args: string[]): Promise<{ code: number; text: string }> {
  let text = "";
  const say = (t: string): void => void (text += t);
  const flags = new Map<string, string | true>([["witness", w.url], ["witness-key", w.publicKeyHex], ["witness-name", w.name]]);
  const positional: string[] = [];
  const rotated: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--rotated") rotated.push(args[++i]!), flags.set("rotated", args[i]!);
    else if (args[i]!.startsWith("--")) flags.set(args[i]!.slice(2), true);
    else positional.push(args[i]!);
  }
  pass(6_000);
  const code = await runWitnessCli({ positional, flags, multi: new Map([["rotated", rotated]]) }, { out: say, err: say, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, text };
}

// What stands on disk: the log, X read last, what came after it, and what a program has open.
class Case {
  readonly log = join(mkdtempSync(join(root, "t-")), "agent.log");
  held: number[] = [];
  right: string | undefined; // the right files, while others stand in their place
  put = (text: string, file = this.log): void => appendFileSync(file, text);
  look = (): Promise<{ code: number; text: string }> => run([this.log]);
  older = (n: number, z = ""): string => `${this.log}.${n}${z}`;
  hold = (file = this.log): void => void this.held.push(openSync(file, "a"));
  letGo = (): void => this.held.splice(0).forEach((fd) => closeSync(fd));
  rotate = (next = ""): void => {
    for (let i = 8; i > 0; i--) for (const z of ["", ".gz", ".xz"]) if (existsSync(this.older(i, z))) renameSync(this.older(i, z), this.older(i + 1, z));
    renameSync(this.log, this.older(1));
    writeFileSync(this.log, next);
  };
  pack = (n: number): void => {
    writeFileSync(this.older(n, ".gz"), gzipSync(readFileSync(this.older(n))));
    execFileSync("touch", ["-r", this.older(n), this.older(n, ".gz")]);
    rmSync(this.older(n));
  };
  get dir(): string {
    return dirname(this.log);
  }
  copy = (from: string, to: string): void => (rmSync(to, { recursive: true, force: true }), void execFileSync("cp", ["-a", from, to]));
  save = (to: string): void => this.copy(this.dir, `${this.dir}-${to}`);
  bring = (from: string): void => (rmSync(this.dir, { recursive: true }), void execFileSync("cp", ["-a", `${this.dir}-${from}`, this.dir]));
}

// Each piece of advice in a text, as what the reader then does.
function adviceIn(text: string, c: Case): [string, () => Promise<void>][] {
  const out: [string, () => Promise<void>][] = [];
  const add = (what: string, act: () => Promise<unknown> | void): void => void out.push([what, async () => void (await act())]);
  const names = (s: string): string[] => [...s.matchAll(/"([^"]+)"/g)].map((m) => join(c.dir, m[1]!)).filter((f) => existsSync(f));
  const away = (files: string[]): void => {
    const to = mkdtempSync(join(root, "away-"));
    for (const f of files) for (const z of ["", ".gz"]) if (existsSync(f + z)) renameSync(f + z, join(to, basename(f + z)));
  };
  for (const [command] of text.matchAll(/chirindo witness (?:successor (?:--overtaken )?|record )?(?!check|verify)\S+(?: (?:--\S+|<new log>|\/\S+))*/g)) {
    const args = command.replace("<new log>", join(c.dir, "agent-2.log")).split(" ").slice(2);
    if (args[0] === "successor") add(command, async () => (c.letGo(), await run(args)));
    else {
      const line = text.split("\n").find((l) => l.includes(command))!;
      const move = /^If nothing was rotated.*: move (.*?) to another folder/.exec(line)?.[1];
      add(line.slice(0, 200), async () => (move === undefined ? undefined : away(names(move)), await run(args)));
    }
  }
  for (const m of text.matchAll(/^Lines were still written to ("[^"]+") .*?Move them(?:, all but the first (line|\d+ lines) of that file,)? from there|("[^"]+") holds (?:1 line|\d+ lines) that (?:isn't|aren't) on record(?:, behind the first (line|\d+ lines):)?/gm)) {
    const [file] = names(m[1] ?? m[3]!);
    const n = m[2] ?? m[4];
    if (file !== undefined && /from there to the end of/.test(text)) add(`move the lines behind ${n ?? "nothing"} of ${basename(file)} to the end`, () => {
      const rows = (file.endsWith(".gz") ? gunzipSync(readFileSync(file)) : readFileSync(file)).toString().split("\n").slice(0, -1);
      const keep = n === undefined ? 0 : n === "line" ? 1 : parseInt(n);
      const put = (l: string[]): string => l.map((x) => `${x}\n`).join("");
      writeFileSync(file, file.endsWith(".gz") ? gzipSync(put(rows.slice(0, keep))) : put(rows.slice(0, keep)));
      appendFileSync(c.log, put(rows.slice(keep)));
    });
  }
  if (/If one of them isn't part of the log, move it to another folder|If not, move (?:it|them) to another folder|that file isn't part of the log, move it/.test(text)) for (const f of names(text.split("\n")[0]!).filter((x) => x !== c.log)) add(`move ${basename(f)} away`, () => away([f]));
  if (/Unpack it, or pack it with gzip/.test(text)) add("pack it with gzip", () => names(text).filter((f) => f.endsWith(".xz")).forEach((f) => (writeFileSync(f.replace(/xz$/, "gz"), gzipSync("later\n")), rmSync(f))));
  if (/Put the log's (?:files back as they were|newest file back)|put the newest one in its place|bring back|put the right file back/.test(text) && c.right !== undefined) add("put the right files back", () => (rmSync(c.log), c.copy(join(c.right!, "agent.log"), c.log)));
  if (/put it back as it was/.test(text)) add("put the older file back", () => c.copy(join(c.right!, "agent.log.1"), c.older(1)));
  if (/echo >> /.test(text)) add("end the last line", () => c.put("\n"));
  if (/has reopened the log or ended|make that program reopen its log|may still write to/.test(text)) add("end the program", () => c.letGo());
  return out;
}

// Whether entries go on record here again: in the log, or in the one that goes on from it.
async function records(c: Case): Promise<string | null> {
  const next = join(c.dir, "agent-2.log");
  const log = existsSync(next) ? next : c.log;
  const looked = await run([log]);
  if (looked.code !== 0) return looked.text;
  const r = await run(["record", log, "goes on"]);
  return r.code === 0 ? null : r.text;
}

// X = the file read last, Y the one after it, Z the next: as in the table of round 7.
const states: [string, (c: Case) => Promise<void>][] = [
  ["X, edited", async (c) => (c.put("one\ntwo\n"), await c.look(), c.save("right"), (c.right = `${c.dir}-right`), writeFileSync(c.log, "one\nTWO\n"))],
  ["X, cut", async (c) => (c.put("one\ntwo\n"), await c.look(), c.save("right"), (c.right = `${c.dir}-right`), writeFileSync(c.log, "one\n"))],
  ["X, its last line lost its line break", async (c) => (c.put("one\ntwo\n"), await c.look(), truncateSync(c.log, 7))],
  ["X, emptied beside two copies", async (c) => (c.put("one\n"), await c.look(), writeFileSync(c.older(1), "one\ntwo\n"), writeFileSync(c.older(2), "one\nthree\n"), writeFileSync(c.log, ""))],
  ["Y, and a program still has X open", async (c) => (c.put("one\n"), await c.look(), c.hold(), c.rotate("two\n"))],
  ["Y, and a program still has X open that was empty", async (c) => (c.put(""), writeFileSync(c.log, ""), await c.look(), c.hold(), c.rotate("two\n"))],
  ["Z, Y was seen, two programs have X and Y open", async (c) => (c.put("one\n"), await c.look(), c.hold(), c.rotate("two\n"), await c.look(), c.hold(), c.rotate("three\n"))],
  ["Z, and nobody saw Y", async (c) => (c.put("one\n"), await c.look(), c.rotate("two\n"), c.rotate("three\n"))],
  ["Z, nobody saw Y, and a program has X open", async (c) => (c.put("one\n"), await c.look(), c.hold(), c.rotate("two\n"), c.rotate("three\n"))],
  ["Z, nobody saw Y, and all say the same", async (c) => (c.put("ok\n"), await c.look(), c.rotate("ok\nok\n"), await c.look(), c.rotate("ok\n"), c.rotate("ok\n"), rmSync(c.older(3)))],
  ["Z, nobody saw Y, and all were packed at once", async (c) => (c.put("ok\n"), await c.look(), c.rotate("ok\n"), c.pack(1), c.rotate("ok\n"), c.pack(1))],
  ["X packed in a way that isn't read here", async (c) => (c.put("one\n"), await c.look(), rmSync(c.log), c.put("no xz\n", c.older(1, ".xz")), c.put("two\n"))],
  ["Y packed in a way that isn't read here", async (c) => (c.put("one\n"), await c.look(), c.rotate("later\n"), c.rotate("three\n"), rmSync(c.older(1)), c.put("no xz\n", c.older(1, ".xz")))],
  ["Y, and X got more lines", async (c) => (c.put("one\n"), await c.look(), c.rotate("two\n"), await c.look(), c.put("late\n", c.older(1)))],
  ["Y, and X got more lines and was packed", async (c) => (c.put("one\n"), await c.look(), c.rotate("two\n"), await c.look(), c.put("late\n", c.older(1)), c.pack(1))],
  ["Y, and X that was empty got lines", async (c) => (c.put("one\n"), await c.look(), c.rotate(), c.rotate("three\n"), await c.look(), c.put("two\n", c.older(1)))],
  ["X again, and Y had lines on record", async (c) => (c.put("one\n"), await c.look(), c.rotate("two\n"), await c.look(), c.save("right"), (c.right = `${c.dir}-right`), renameSync(c.older(1), c.log))],
  ["X again as another file, and Y had lines on record", async (c) => (c.put("one\nmore\n"), await c.look(), c.rotate("two\n"), await c.look(), c.save("right"), (c.right = `${c.dir}-right`), c.copy(c.older(1), c.log), rmSync(c.older(1)))],
  ["X again or a new file, in a log that says one thing only", async (c) => (c.put("ok\n"), await c.look(), c.rotate(), await c.look(), rmSync(c.older(1)), c.put("ok\n"))],
  ["first run, an older file isn't named", async (c) => (c.put("old\n", c.older(1)), c.put("one\n"), await c.look(), c.put("more\n", c.older(1)))],
  ["first run, the older file is named and still open", async (c) => (c.put("old\n", c.older(1)), c.hold(c.older(1)), c.put("one\n"), void (await run([c.log, "--rotated", c.older(1)])))],
  ["a stray file that nobody named", async (c) => (c.put("one\n"), await c.look(), c.put("stray\n", c.older(1)), c.put("two\n"))],
  ["`state.json` lost", async (c) => (c.put("one\n"), await c.look(), c.rotate("two\n"), await c.look(), rmSync(join(c.dir, ".witness", "agent.log", "state.json")))],
  ["`state.json` lost, and an older file deleted", async (c) => (c.put("one\n"), await c.look(), c.rotate("two\n"), await c.look(), rmSync(join(c.dir, ".witness", "agent.log", "state.json")), rmSync(c.older(1)))],
  ["`leaves` damaged, and an older file deleted", async (c) => (c.put("one\n"), await c.look(), c.rotate("two\n"), await c.look(), writeFileSync(join(c.dir, ".witness", "agent.log", "leaves"), Buffer.alloc(64, 7)), rmSync(c.older(1)))],
  ["an older backup of the log", async (c) => (c.put("one\n"), await c.look(), c.save("old"), c.put("two\n"), await c.look(), c.save("right"), (c.right = `${c.dir}-right`), c.copy(join(`${c.dir}-old`, "agent.log"), c.log))],
  ["an older backup of the log and of all that belongs to it", async (c) => (c.put("one\n"), await c.look(), c.save("old"), c.put("two\n"), await c.look(), c.save("right"), (c.right = `${c.dir}-right`), c.bring("old"))],
  ["the same, and it got a line", async (c) => (c.put("one\n"), await c.look(), c.save("old"), c.put("two\n"), await c.look(), c.save("right"), (c.right = `${c.dir}-right`), c.bring("old"), c.put("wrong\n"))],
  ["the right file is back, and what differs had no receipt", async (c) => (c.put("one\n"), await c.look(), c.save("right"), (c.right = `${c.dir}-right`), c.put("two\n"), await c.look(), writeFileSync(c.log, "one\nTWO\n"))],
  ["an older private folder, and its log's file is deleted", async (c) => (c.put("one\n"), await c.look(), c.copy(join(c.dir, ".witness"), `${c.log}-folder`), c.put("two\n"), c.rotate("three\n"), await c.look(), rmSync(c.older(1)), c.copy(`${c.log}-folder`, join(c.dir, ".witness")))],
  ["the log's folder without the log", async (c) => (c.put("one\n"), await c.look(), rmSync(c.log))],
];
// What is kept here spoilt in each way, beside files spoilt in each way.
const kept: [string, (dir: string, log: string) => void][] = [
  ["nothing", () => undefined],
  ["`leaves` gone", (dir) => (rmSync(join(dir, "leaves")), rmSync(join(dir, "tree")))],
  ["`leaves` cut", (dir) => truncateSync(join(dir, "leaves"), 32)],
  ["`state.json` gone", (dir) => rmSync(join(dir, "state.json"))],
  ["`leaves` and `state.json` gone", (dir) => (rmSync(join(dir, "leaves")), rmSync(join(dir, "state.json")))],
  ["`leaves` and the proof file gone", (dir, log) => (rmSync(join(dir, "leaves")), rmSync(`${log}.witness`))],
];
const beside: [string, (c: Case) => void][] = [
  ["the log edited", (c) => writeFileSync(c.log, "four\nFIVE\n")],
  ["the log cut", (c) => writeFileSync(c.log, "four\n")],
  ["the older file edited", (c) => writeFileSync(c.older(1), "one\nTWO\nthree\n")],
  ["the older file gone", (c) => rmSync(c.older(1))],
  ["both edited", (c) => (writeFileSync(c.log, "four\nFIVE\n"), writeFileSync(c.older(1), "one\nTWO\nthree\n"))],
  ["the log gone", (c) => rmSync(c.log)],
];
for (const [k, spoil] of kept) {
  for (const [f, change] of beside) {
    states.push([`${k}, and ${f}`, async (c) => {
      c.put("one\ntwo\nthree\n");
      await c.look();
      c.rotate("four\nfive\n");
      await c.look();
      c.save("right");
      c.right = `${c.dir}-right`;
      spoil(join(c.dir, ".witness", "agent.log"), c.log);
      change(c);
    }]);
  }
}

describe("each way on that is printed works when it is typed", () => {
  for (const [name, make] of states) {
    it(name, async () => {
      const make1 = async (): Promise<Case> => {
        const c = new Case();
        await make(c);
        return c;
      };
      let c = await make1();
      // An older backup of everything looks right until an entry comes.
      const look = async (): Promise<{ code: number; text: string }> => {
        const r = await c.look();
        return r.code !== 0 || (await records(c)) === null ? r : run(["record", c.log, "goes on"]);
      };
      const first = await look();
      const ways = adviceIn(first.text, c);
      if (first.code !== 0) expect(ways.length, first.text).toBeGreaterThan(0);
      expect([0, 2, 4, 5, 10, 11], first.text).toContain(first.code);
      if ([2, 4, 10, 11].includes(first.code) && !/echo >> |isn't there|may still write to/.test(first.text)) expect(first.text).toMatch(/chirindo witness successor (?:--overtaken )?\S+ <new log>/);
      c.letGo();
      for (let i = 0; first.code !== 0 && i < ways.length; i++) {
        c = await make1();
        const said = await look();
        const [what, act] = adviceIn(said.text, c)[i]!;
        await act();
        let left = await records(c);
        // Once more, by the first thing that the next answer says.
        const then = left === null ? undefined : adviceIn(left, c)[0];
        if (then !== undefined) await then[1](), (left = await records(c));
        c.letGo();
        expect(left, `${name}: ${what}${then === undefined ? "" : `, then ${then[0]}`}\n-- it began with: ${said.text}`).toBe(null);
      }
    }, 60_000);
  }
});
