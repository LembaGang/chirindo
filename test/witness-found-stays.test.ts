// What a check found stays found, whatever else is handed over or goes wrong beside it; and
// what an announced erasure shows, and what it doesn't (docs/spec/witness-log-1.md 8 and 8.1).

import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { jcs } from "../src/vendor/recorder/index.js";
import { addTo, filler, type Erased } from "../src/witness-log/erased.js";
import { noticeLine } from "./witness-erasing.js";
import { makeHandover } from "../src/witness-log/handover.js";
import { fileLine } from "../src/witness-log/partial.js";
import { buildActionReceipt } from "../src/witness-log/receipt.js";
import { keyHash, keyHex, signatureOver, type Strings } from "../src/witness-log/signed.js";
import { parseLogId } from "../src/witness-log/state.js";
import { predecessorLine, successorLine } from "../src/witness-log/successor.js";
import type { WitnessReceipt } from "../src/witness.js";
import { SealedLog, WITNESS, newKey, receipt, type Signer } from "./witness-sealed-helpers.js";
import { announce, cli, proofRows, put, textOf, world, type World } from "./witness-world.js";

let root: string;
let w: World;
const signer: Signer = { id: "w1", key: newKey() };
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wf-"));
  w = await world();
});
afterAll(() => {
  w.close();
  rmSync(root, { recursive: true, force: true });
});
beforeEach(() => {
  w.hook = undefined;
  w.rows = [];
  w.handovers = [];
  w.anchors = [];
});
const fresh = (): string => mkdtempSync(join(root, "t-"));
const ago = (minutes: number): string => new Date(Date.now() - minutes * 60_000).toISOString();
function seen(l: SealedLog, ...counts: number[]): WitnessReceipt[] {
  const out: WitnessReceipt[] = [];
  counts.forEach((n, i) => out.push(receipt(l, n, out.at(-1) ?? null, signer, ago(10 * (counts.length - i)))));
  w.rows.push(...out);
  return out;
}
const later = (l: SealedLog, entry: number): string => {
  const o = { type: "witness.later/1", log_id: l.id, entry: String(entry), public_key: keyHex(l.key) };
  return jcs({ ...o, signature: signatureOver(o, l.key) });
};
const letters = (n: number): string[] => Array.from({ length: n }, (_, i) => `entry ${i + 1}`);
const check = (path: string | string[], flags: Record<string, string | true>) => cli(["check", ...[path].flat()], flags, w, signer);
const json = async (path: string | string[], flags: Record<string, string | true>) => JSON.parse((await check(path, { ...flags, json: true })).out) as Record<string, any>;

// A log whose content was taken out: the lines, and the keys that the owner still hands over.
class Taken {
  readonly l = new SealedLog();
  readonly lines: string[] = [];
  readonly said = new Map<number, Erased>();
  readonly gone = new Map<number, Erased>();
  add(...texts: string[]): this {
    this.l.add(...texts);
    this.lines.push(...texts);
    return this;
  }
  notice(n: number): string {
    return noticeLine(this.l.header, [{ entry: n, leaf: this.l.tree.leaf(n - 1) }], this.l.key);
  }
  // An entry of the log that says that these were erased.
  announce(...n: number[]): this {
    addTo(this.said, announce(this.l, n).values());
    this.lines.push(this.l.entries.at(-1)!.toString());
    return this;
  }
  // When no entry says so, there is a notice in the proof file alone.
  take(...n: number[]): this {
    for (const x of n) {
      this.gone.set(x, this.said.get(x) ?? { entry: x, leaf: this.l.tree.leaf(x - 1), line: this.notice(x) });
      this.lines[x - 1] = filler(this.l.entries[x - 1]!.length).toString();
    }
    return this;
  }
  put(rs: readonly WitnessReceipt[], more: readonly object[] = []): string {
    return put(fresh(), "agent.log", this.lines.map((x) => `${x}\n`).join(""), [...proofRows(this.l, rs, this.gone), ...more]);
  }
}

describe("whatever else goes wrong", () => {
  // The log before this one, and what can be wrong with its files.
  const old = new SealedLog().add("a", "b");
  const was = [receipt(old, 2, null, signer, ago(100))];
  const entries = [predecessorLine("key_lost", was[0]!), ...letters(5)];
  const older = (rows: readonly (object | string)[] = proofRows(old, was), text = textOf(old)): string => put(fresh(), "old.log", text, rows);

  interface Given { lines: string[]; rows: (object | string)[]; flags: Record<string, string | true>; code?: number }
  const beside: Record<string, (g: Given, l: SealedLog) => void> = {
    "nothing": () => {},
    "a line of a later version at the end": (g, l) => void g.lines.push(later(l, g.lines.length + 1)),
    "the older log, in order": (g) => void (g.flags["before"] = older()),
    "the older log with a line of a later version": (g) => void (g.flags["before"] = older(undefined, `${textOf(old)}${later(old, 3)}\n`)),
    "the older log with a damaged proof file": (g) => void (g.flags["before"] = older([...proofRows(old, was), "{"])),
    "the older log with a proof file that is no text": (g) => void (g.flags["before"] = older(["\u0000\u0001"])),
    "the older log without its proof file": (g) => void (g.flags["before"] = put(fresh(), "old.log", textOf(old))),
    "an older log that isn't there": (g) => void (g.flags["before"] = join(root, "none.log")),
    "the older log in a packed file that is none": (g) => void (g.flags["before"] = put(fresh(), "old.log.gz", "no", proofRows(old, was))),
    "the older log with an endless line in its proof file": (g) => void (g.flags["before"] = older([...proofRows(old, was), "x".repeat(1_100_000)])),
    "a damaged line in the proof file": (g) => void g.rows.push("{"),
    "a line in the proof file that names a member twice": (g) => void g.rows.push('{"type":"witness.note/1","a":"1","a":"2"}'),
    "a proof file with an endless line": (g) => void g.rows.push("x".repeat(1_100_000)),
    "a reading key that nobody signed": (g, l) => void g.rows.push({ type: "witness.reading-key/1", log_id: l.id, from: "50", through: "60", nodes: [] }),
    "a Bitcoin proof that is none": (g) => void g.rows.push({ type: "witness.anchor-proof/1", receipt: g.rows.at(-1)!, leaf_index: 0, path: [], batch: { batch: "1" }, ots: { status: "complete", proof_base64: "AAAA" } }, { type: "witness.anchor-proof/1", receipt: "x" }),
    "a key change that nobody signed": (g) => void g.rows.push({ type: "witness.handover/1", from_key: keyHex(signer.key), to_key: "00" }),
    "no answer about the witness's key": () => void (w.hook = (p) => (p.endsWith("/keys") ? { status: 500, body: {} } : undefined)),
    "a witness that doesn't list its receipts": () => void (w.hook = (p) => (p.endsWith("/checkpoints") ? { status: 500, body: {} } : undefined)),
    "a witness whose list ends in an error": () => void (w.hook = (p, q) => (!p.endsWith("/checkpoints") ? undefined : q.get("after") === "7" ? { status: 500, body: {} } : { status: 200, body: { receipts: w.rows.filter((r) => (r as Strings)["session_id"] === q.get("session_id")), next_after: 7 } })),
    "--offline": (g) => void (g.flags["offline"] = true),
    "--max-age": (g) => void (g.flags["max-age"] = "1m"),
    "--bitcoin": (g) => void (g.flags["bitcoin"] = true),
  };

  for (const [what, spoil] of Object.entries(beside)) {
    it(`an entry that was changed, and entries that are missing, are told first beside: ${what}`, async () => {
      for (const [damage, code, first] of [["changed", 10, /^CHANGED: /], ["cut", 11, /^SHORTER: /], ["none", 0, /./]] as const) {
        w.hook = undefined;
        const l = new SealedLog().add(...entries);
        w.rows = [...was];
        const g: Given = { lines: [...entries], rows: proofRows(l, seen(l, 3, 6)), flags: { id: l.id } };
        if (damage === "changed") g.lines[1] = "something else";
        if (damage === "cut") g.lines.length = 4;
        spoil(g, l);
        const path = put(fresh(), "agent.log", g.lines.map((x) => `${x}\n`).join(""), g.rows);
        const r = await check(path, g.flags);
        if (damage === "none") {
          expect([10, 11, 12], r.first).not.toContain(r.code);
          continue;
        }
        // A line of a later version stands after what was compared: how many there are isn't known.
        expect(r, damage).toMatchObject({ code, first: expect.stringMatching(first) });
        expect(await json(path, g.flags)).toMatchObject({ exit: code, verdict: damage === "cut" ? "SHORTER" : "CHANGED" });
        expect(await cli(["keepers", path], { id: l.id }, w, signer)).toMatchObject({ code, first: expect.stringMatching(first) });
      }
    }, 30_000);
  }
});

describe("a line of a kind that only a later version knows", () => {
  it("what stands before it is compared, and --through before it isn't about it", async () => {
    const l = new SealedLog().add(...letters(3));
    l.add(later(l, 4), "after it");
    const rs = seen(l, 2, 5);
    const path = put(fresh(), "agent.log", textOf(l), proofRows(l, rs));
    expect(await check(path, { id: l.id })).toMatchObject({ code: 4, first: "NOT CHECKED: entry 4 is a line of a kind that this version doesn't know. A newer version of the package made it, or somebody with the log's key wrote it. Entries 1 to 2 were compared: unchanged. Entry 3 is covered only together with what comes after. Update the package, and ask the owner." });
    expect(await check(path, { id: l.id, through: "2" })).toMatchObject({ code: 0 });
    // The same words in an entry that nobody signed with the log's key are an entry.
    const m = new SealedLog().add("a", '{"type":"witness.later/1","entry":"2"}');
    expect(await check(put(fresh(), "agent.log", textOf(m), proofRows(m, seen(m, 2))), { id: m.id })).toMatchObject({ code: 0 });
  });
});

describe("what an announced erasure shows", () => {
  it("announced and still there: exit 5, and taken out later it isn't dated before the announcement was all there was", async () => {
    const t = new Taken().add(...letters(4)).announce(3).add("entry 6");
    const rs = seen(t.l, 4, 6);
    const path = t.put(rs);
    expect(await check(path, { id: t.l.id })).toMatchObject({ code: 5, first: "UNCHANGED, but NOT ERASED AS ANNOUNCED: entry 5 says that entry 3 was erased, and its content is still here. The owner can take it out at any time, and the announcement would then look older than the erasure." });
    expect(await json(path, { id: t.l.id })).toMatchObject({ exit: 5, verdict: "UNCHANGED", announcedNotErased: [{ entry: 3, notice: { entry: 5, after: rs[0]!["received_at"], by: rs[1]!["received_at"] } }] });
    const r = await check(t.take(3).put(rs), { id: t.l.id });
    expect(r).toMatchObject({ code: 12 });
    expect(r.out).toContain(`Entry 3 erased: announced in entry 5, which was on record by ${rs[1]!["received_at"]} and not yet at ${rs[0]!["received_at"]}. That dates the announcement: the content can have gone at any time after it.`);
  });

  it("no date from a line that wasn't compared: without a receipt, after what was changed, or behind --through", async () => {
    const t = new Taken().add(...letters(4)).announce(3);
    const rs = seen(t.l, 4);
    t.take(3);
    const path = t.put(rs);
    const r = await json(path, { id: t.l.id });
    expect(r).toMatchObject({ exit: 12, erased: [{ entry: 3, notice: { entry: 5 } }] });
    expect(Object.keys(r["erased"][0].notice)).toEqual(["entry"]);
    expect(r["text"]).toContain("announced in entry 5, which has no receipt yet, so nobody outside can say when.");
    // The receipt after it is for something else than what stands here as entry 5.
    const u = new Taken().add(...letters(4)).add("what the witness saw", "entry 6").take(3);
    const us = seen(u.l, 4, 6);
    u.lines[4] = u.notice(3);
    const c = await json(u.put(us), { id: u.l.id });
    expect(c).toMatchObject({ exit: 10, coveredThrough: 4 });
    expect(c["text"]).not.toContain("on record by " + String(us[1]!["received_at"]));
    // The same line twice: the first one counts, and the second changes no date.
    const v = new Taken().add(...letters(3)).announce(2).add("entry 5").announce(2).take(2);
    const vs = seen(v.l, 3, 4, 6);
    expect((await json(v.put(vs), { id: v.l.id }))["erased"]).toEqual([{ entry: 2, notice: { entry: 4, after: vs[0]!["received_at"], by: vs[1]!["received_at"] } }]);
    const early = await json(v.put(vs), { id: v.l.id, through: "3" });
    expect(early).toMatchObject({ exit: 12, erased: [{ entry: 2 }] });
    expect(early["erased"][0].notice).toEqual({ entry: 4 });
    expect(early["text"]).toContain("entry 4 of the files says so, and that entry wasn't compared with a receipt, so nothing here shows when.");
  });

  it("one that isn't in the files given is a note, and no fault", async () => {
    const t = new Taken().add(...letters(3)).announce(2).add("entry 5");
    const rs = seen(t.l, 3, 5);
    t.take(2);
    const newer = put(fresh(), "agent.log", t.lines.slice(3).map((x) => `${x}\n`).join(""), [...proofRows(t.l, rs, t.gone), fileLine(t.l.tree, 4, "agent.log")]);
    const r = await check(newer, { id: t.l.id, from: "4" });
    expect(r).toMatchObject({ code: 0 });
    expect(r.out).toContain("Entry 4 says that entry 2 was erased. That one isn't in the files you gave.");
    expect(await json(newer, { id: t.l.id, from: "4" })).toMatchObject({ announcedNotGiven: [{ entry: 2 }] });
  });

  it("an older file alone doesn't hold the announcement, and that is no change; with every entry here it is one", async () => {
    const t = new Taken().add(...letters(4)).announce(2).add("entry 6").take(2);
    const rs = seen(t.l, 4, 6);
    const p = t.put(rs);
    const old = put(join(p, ".."), "agent.log.1", t.lines.slice(0, 4).map((x) => `${x}\n`).join(""));
    for (const flags of [{ through: "4" }, { through: "4", receipts: `${p}.witness` }]) {
      const r = await check(old, { id: t.l.id, receipts: `${p}.witness`, ...flags });
      expect(r).toMatchObject({ code: 12, first: expect.stringMatching(/^ERASED: the log's owner removed what entry 2 said/) });
      expect(r.out).toContain("Entry 2 erased: nothing in the files given announces it. Ask for the log's newer files.");
    }
    expect(await check(old, { id: t.l.id, receipts: `${p}.witness` })).toMatchObject({ code: 11 });
    const u = new Taken().add(...letters(4)).take(2);
    expect(await check(u.put(seen(u.l, 4)), { id: u.l.id })).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: entry 2 was taken out after .*, and no later entry of the log announces it\./) });
  });

  it("an erased entry that no receipt covers shows nothing of what stood there, and is told so; without a notice it is an entry like any other", async () => {
    const t = new Taken().add(...letters(3)).announce(3).take(3);
    const r = await check(t.put(seen(t.l, 2)), { id: t.l.id });
    expect(r.first).toMatch(/^ERASED: entry 3 says that it was erased, and no receipt covers it: nothing shows that anything stood there\./);
    expect(r.out).not.toContain("that some entry stood there by then can");
    expect(r.code).toBe(12);
    const u = new Taken().add(...letters(3)).take(3);
    expect(await check(u.put(seen(u.l, 2)), { id: u.l.id })).toMatchObject({ code: 5, first: expect.stringMatching(/^UNCHANGED through entry 2 of 3\. 1 entry NOT COVERED/) });
  });

  it("every erased entry is named, however many groups they make, also when something else is wrong", async () => {
    const every = Array.from({ length: 20 }, (_, i) => 2 * i + 1);
    const t = new Taken().add(...letters(40)).announce(...every).take(...every);
    const rs = seen(t.l, 40, 41);
    const all = `entries ${every.join(", ")}`;
    expect((await check(t.put(rs), { id: t.l.id })).out).toContain(`E${all.slice(1)} erased: announced in entry 41`);
    t.lines[1] = "something else";
    const r = await check(t.put(rs), { id: t.l.id });
    expect(r).toMatchObject({ code: 10 });
    expect(r.out).toContain(all);
  });

  it("and also when the witness can't be asked, or holds nothing: named, and no pass", async () => {
    const t = new Taken().add(...letters(3)).announce(2).take(2);
    const path = t.put(seen(t.l, 3, 4));
    const is = async (code: number, flags: Record<string, string | true> = {}): Promise<void> => {
      const r = await json(path, { id: t.l.id, ...flags });
      expect(r).toMatchObject({ exit: code, erased: [{ entry: 2 }] });
      expect(r["text"]).toMatch(/^NOT CHECKED: [^]*named here whatever else is wrong: entry 2\./);
    };
    w.hook = (p) => (p.endsWith("/checkpoints") ? { status: 500, body: {} } : undefined);
    await is(3);
    w.hook = undefined;
    w.rows = [];
    writeFileSync(`${path}.witness`, "");
    await is(2);
  });

  it("many erased entries take seconds", async () => {
    const n = 6_000;
    const t = new Taken().add(...letters(n));
    const all = Array.from({ length: n }, (_, i) => i + 1);
    t.announce(...all.slice(0, n / 2)).announce(...all.slice(n / 2)).take(...all);
    const path = t.put(seen(t.l, n, n + 2));
    const start = performance.now();
    expect(await check(path, { id: t.l.id })).toMatchObject({ code: 12 });
    // Each line against each announced one took 50 seconds here.
    expect(performance.now() - start).toBeLessThan(20_000);
  }, 60_000);
});

describe("a closed log", () => {
  it("announces erasures after its end, whatever they name, and up to where it is looked at", async () => {
    const t = new Taken().add(...letters(3));
    t.add(successorLine(t.l.header, 4, new SealedLog().id, t.l.key)).announce(2).announce(1);
    const rs = seen(t.l, 4, 5, 6);
    t.take(1, 2);
    const closed = async (flags: Record<string, string>) => (await json(t.put(rs), { id: t.l.id, ...flags }))["closed"] as object;
    expect(await check(t.put(rs), { id: t.l.id })).toMatchObject({ code: 12 });
    for (const flags of [{}, { through: "4" }, { through: "5" }] as Record<string, string>[]) expect(await closed(flags), JSON.stringify(flags)).toMatchObject({ entries_after: 0 });
    // An entry of an older file that wasn't given.
    const newer = put(fresh(), "agent.log", t.lines.slice(2).map((x) => `${x}\n`).join(""), [...proofRows(t.l, rs, t.gone), fileLine(t.l.tree, 3, "agent.log")]);
    const r = await check(newer, { id: t.l.id, from: "3" });
    expect(r).toMatchObject({ code: 0 });
    expect(r.out).not.toContain("went on after it was closed");
    t.add("went on");
    expect(await check(t.put([...rs, ...seen(t.l, 7)]), { id: t.l.id })).toMatchObject({ code: 10, first: expect.stringContaining("this log went on after it was closed: 1 entry after its closing entry 4") });
  });
});

describe("files of a rotated log", () => {
  it("one from the middle missing: the first cause named is that, before the owner has to explain anything", async () => {
    const l = new SealedLog().add(...letters(9));
    const rs = seen(l, 3, 6, 9);
    const dir = fresh();
    const text = (a: number, b: number): string => letters(9).slice(a, b).map((x) => `${x}\n`).join("");
    const newest = put(dir, "agent.log", text(6, 9), [...proofRows(l, rs), fileLine(l.tree, 4, "agent.log.1"), fileLine(l.tree, 7, "agent.log")]);
    const oldest = put(dir, "agent.log.2", text(0, 3));
    const r = await check([oldest, newest], { id: l.id });
    expect(r).toMatchObject({ code: 11, first: expect.stringMatching(/^SHORTER: entries 4 to 6 of the log aren't in the files you gave, by what the proof file says of where each begins\. Entries 1 to 3 and entries 7 to 9 are unchanged\. If these are all of the log's files, something in entries 4 to 6 was changed, removed, added or moved after .*\.$/) });
    // Without a note of where the newest file begins, nothing says so.
    put(dir, "agent.log", text(6, 9), [...proofRows(l, rs), fileLine(l.tree, 4, "agent.log.1")]);
    expect(await check([oldest, newest], { id: l.id })).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: Entries 1 to 3 fit the receipt of .* A file of the log may be missing, or in the wrong place: first ask whether you have all the files\. If you have, .* and the owner has to explain it\.$/) });
  });

  it("one that can't be read to its end: what comes before and after it is compared", async () => {
    const l = new SealedLog().add(...letters(9));
    const rs = seen(l, 3, 6, 9);
    const rows = [...proofRows(l, rs), fileLine(l.tree, 4, "agent.log.1.gz"), fileLine(l.tree, 7, "agent.log")];
    const dir = fresh();
    const files = (one: string[], three: string[]): string[] => [put(dir, "agent.log.2", one.map((x) => `${x}\n`).join("")), put(dir, "agent.log.1.gz", "no such thing"), put(dir, "agent.log", three.map((x) => `${x}\n`).join(""), rows)];
    const [one, three] = [letters(3), letters(9).slice(6)];
    const good = await check(files(one, three), { id: l.id });
    expect(good).toMatchObject({ code: 4, first: expect.stringContaining("agent.log.1.gz") });
    expect(good.first).toContain("Entries 1 to 3 were compared: unchanged.");
    expect(good.out).toContain('In "agent.log": entries 7 to 9 are what the witness saw.');
    expect(await check(files([one[0]!, "changed", one[2]!], three), { id: l.id })).toMatchObject({ code: 10 });
  });
});

describe("receipts and batches handed over", () => {
  it("verify: an entry or a proof file that can't be used doesn't hide a receipt that is no good", async () => {
    const l = new SealedLog().add("a", "b");
    const [r] = seen(l, 2);
    const doc = buildActionReceipt(l.tree, parseLogId(l.id), 1, r!, l.salts.salt(1)!) as unknown as Strings;
    const file = (v: object): string => {
      const p = join(fresh(), "r.json");
      writeFileSync(p, JSON.stringify(v));
      return p;
    };
    const verify = (v: object, flags: Record<string, string | true>) => cli(["verify", file(v)], flags, w, signer);
    const bad = join(fresh(), "x.witness");
    writeFileSync(bad, "{");
    const other = { ...doc, witness_receipt: { ...r!, count: "3" } };
    for (const flags of [{}, { entry: join(root, "none") }, { receipts: bad }] as Record<string, string>[]) {
      const { code, out, err } = await verify(other, flags);
      expect(out + err, JSON.stringify(flags)).toContain("NOT VALID: ");
      expect(code).toBeGreaterThan(0);
    }
    // Sealed, with no salt: no line of the log can be compared, so none is asked for.
    const { salt: _, ...sealed } = doc as Record<string, unknown>;
    const s = await verify(sealed, {});
    expect(s).toMatchObject({ code: 5, first: expect.stringMatching(/^SEALED: .*This receipt holds no salt, .*ask for a receipt that holds the entry\.$/) });
    expect(s.first).not.toContain("--entry");
    // Said once that nobody was asked.
    const off = await verify(doc, { offline: true });
    expect(off.out.split("The witness was NOT asked").length - 1).toBe(1);
  });

  it("two of the witness's key changes that contradict each other, one of them from the log's owner, keep the witness's own", async () => {
    const [k2, k3] = [newKey(), newKey()];
    const make = (toId: string) => makeHandover({ witness: WITNESS, previous: null, from: { id: "w1", hex: keyHex(signer.key) }, toId, reason: "planned", effectiveAt: ago(50), lastBatch: null, next: keyHash(keyHex(k3)) }, k2, signer.key);
    w.handovers = [make("w2")];
    const l = new SealedLog().add("a", "CHANGED");
    const rs = seen(l, 2);
    const flags = { id: l.id, "witness-next-key": keyHash(keyHex(k2)) };
    w.rows = [receipt(l, 2, null, { id: "w2", key: k2 }, ago(5))];
    const at = (text: string) => check(put(fresh(), "agent.log", text, [...proofRows(l, w.rows as WitnessReceipt[]), make("w9")]), flags);
    expect(await at("a\nb\n")).toMatchObject({ code: 10 });
    expect(await at("a\nCHANGED\n")).toMatchObject({ code: 4 });
    expect(rs.length).toBe(1);
  });

  it("offline, a receipt that somebody made with the signature of another doesn't take its place", async () => {
    const l = new SealedLog().add("a", "b");
    const rs = seen(l, 2);
    const false1 = { ...rs[0]!, count: "1" };
    const rows = proofRows(l, rs);
    const path = put(fresh(), "agent.log", "a\nCHANGED\n", [rows[0]!, false1, ...rows.slice(1)]);
    expect(await check(path, { id: l.id, offline: true })).toMatchObject({ code: 10 });
  });
});
