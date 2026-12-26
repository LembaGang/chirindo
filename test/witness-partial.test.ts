// docs/spec/witness-log-1.md section 9: a check of only the newer files of a rotated log,
// and why its hints need no signature.

import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { PartialTree, fileLine, hashesBefore, readFileLine, type FileStart } from "../src/witness-log/partial.js";
import { SaltSource, entryHash, keysFor, sealedLeaf } from "../src/witness-log/seal.js";
import { LogTree, nodeHash, tagged } from "../src/witness-log/tree.js";
import type { WitnessReceipt } from "../src/witness.js";
import { SealedLog, comparePart, newKey, receipts, rnd, type PartResult, type Signer } from "./witness-sealed-helpers.js";

const signer: Signer = { id: "witness_test_1", key: newKey() };
const hint = (log: SealedLog, first: number): FileStart => readFileLine(JSON.parse(JSON.stringify(fileLine(log.tree, first, "agent.log"))))!;
const part = (log: SealedLog, first: number, hints: FileStart[], rs: readonly WitnessReceipt[], entries = log.entries.slice(first - 1), salts = log.salts): PartResult | null =>
  comparePart(entries.map(entryHash), salts, hints, rs);

function randomLog(max: number): { log: SealedLog; counts: number[]; rs: WitnessReceipt[] } {
  const log = new SealedLog();
  const n = 1 + rnd(max);
  // Few different lines, so that repeats are common.
  for (let i = 0; i < n; i++) log.add(`line ${rnd(4)}`);
  const counts = [...new Set(Array.from({ length: 1 + rnd(6) }, () => 1 + rnd(n)))].sort((a, b) => a - b);
  return { log, counts, rs: receipts(log, counts, signer) };
}

describe("starting a tree in the middle", () => {
  it("gives the same root as the whole tree, for every start and size up to 130", () => {
    const log = new SealedLog();
    for (let i = 0; i < 130; i++) log.add(randomBytes(4));
    const roots = Array.from({ length: 131 }, (_, n) => (n === 0 ? "" : tagged(log.tree.root(n))));
    for (let first = 1; first <= 130; first++) {
      const before = hashesBefore(log.tree, first);
      // By hand, from the sizes of the one-bits of first-1.
      let lo = 0;
      const byHand: Buffer[] = [];
      for (let size = 128; size >= 1; size /= 2) {
        if (((first - 1) & size) === 0) continue;
        const sub = new LogTree();
        for (let i = lo; i < lo + size; i++) sub.add(log.tree.leaf(i));
        byHand.push(sub.root());
        lo += size;
      }
      expect(before.map(tagged)).toEqual(byHand.map(tagged));
      const t = new PartialTree(first - 1, before);
      if (first > 1) expect(tagged(t.root())).toBe(roots[first - 1]);
      for (let n = first; n <= 130; n++) {
        t.add(log.tree.leaf(n - 1));
        if (tagged(t.root()) !== roots[n]) throw new Error(`from ${first} at ${n}`);
      }
    }
  }, 30_000);

  it("the same for random larger logs", () => {
    for (let r = 0; r < 6; r++) {
      const n = 1000 + rnd(20_000);
      const tree = new LogTree();
      for (let i = 0; i < n; i++) tree.add(randomBytes(32));
      const first = 1 + rnd(n);
      const t = new PartialTree(first - 1, hashesBefore(tree, first));
      for (let i = first; i <= n; i++) t.add(tree.leaf(i - 1));
      expect(tagged(t.root())).toBe(tagged(tree.root()));
    }
    expect(() => new PartialTree(3, [randomBytes(32)])).toThrow("don't fit");
    expect(() => new PartialTree(0, []).root()).toThrow();
  }, 30_000);
});

describe("an honest log's newer files", () => {
  it("read unchanged through the last receipt, for random logs, splits and receipts", () => {
    let whole = 0;
    for (let t = 0; t < 1500; t++) {
      const { log, counts, rs } = randomLog(90);
      const first = 1 + rnd(log.tree.size);
      const r = part(log, first, [hint(log, 1 + rnd(log.tree.size)), hint(log, first)], rs);
      const top = counts.at(-1)!;
      if (top >= first - 1) {
        // Equal lines can fit an earlier place as well. Either way nothing is amiss.
        expect(r).toEqual({ first: r!.first, through: top, entries: r!.first - 1 + log.tree.size - first + 1 });
        expect(r!.first).toBeLessThanOrEqual(first);
        if (r!.first === first) whole++;
      }
    }
    expect(whole).toBeGreaterThan(500);
  }, 170_000);

  it("files that all begin with the same line are put where they belong", () => {
    const log = new SealedLog();
    const starts: number[] = [];
    for (let f = 0; f < 5; f++) {
      starts.push(log.tree.size + 1);
      log.add('{"event":"started"}', '{"event":"ready"}');
      for (let i = 0; i < 7; i++) log.add(`{"file":${f},"n":${i}}`);
    }
    const rs = receipts(log, [1, 2, 9, 11, 20, 29, 38, 45], signer);
    const hints = starts.map((s) => hint(log, s));
    starts.forEach((s) => expect(part(log, s, hints, rs)).toEqual({ first: s, through: 45, entries: 45 }));
    // Changed: found in its own place, not mistaken for an earlier file.
    const bad = log.entries.slice(starts[2]! - 1);
    bad[12] = Buffer.from("changed");
    expect(part(log, starts[2]!, hints, rs, bad)).toMatchObject({ first: 19, through: 29, misfit: { count: "38" } });
  });

  it("say how much is missing at the end, and where the reading keys stop", () => {
    const log = new SealedLog();
    for (let i = 1; i <= 90; i++) log.add(`e${i}`);
    const rs = receipts(log, [30, 50, 70, 90], signer);
    expect(part(log, 41, [hint(log, 41)], rs, log.entries.slice(40, 80))).toEqual({ first: 41, through: 70, entries: 80, sawMore: 90 });
    const some = new SaltSource(keysFor(log.readingKey, 41, 60));
    expect(part(log, 41, [hint(log, 41)], rs, undefined, some)).toEqual({ first: 41, through: 50, entries: 90, noKey: 61 });
    // A receipt for exactly what comes before shows the place, and covers nothing given.
    expect(part(log, 51, [hint(log, 51)], rs.slice(0, 2))).toEqual({ first: 51, through: 50, entries: 90 });
    expect(part(log, 41, [hint(log, 41)], rs, [])).toBeNull();
  });
});

describe("a changed entry in the files given", () => {
  // Unchanged is claimed for `first` to `through` only: a change there must show.
  // Equal lines can fit another place, where what is claimed is true of that place.
  function hides(r: PartResult | null, changedAt: number): boolean {
    return r !== null && r.through >= changedAt && changedAt >= r.first;
  }

  it("always shows, whatever the split and the receipts", () => {
    let shown = 0;
    for (let t = 0; t < 800; t++) {
      const { log, counts, rs } = randomLog(70);
      const first = 1 + rnd(log.tree.size);
      const n = first + rnd(log.tree.size - first + 1);
      const bad = log.entries.slice(first - 1);
      const kind = rnd(3);
      if (kind === 0) bad[n - first] = Buffer.from("changed");
      else if (kind === 1) bad.splice(n - first, 1);
      else bad.splice(n - first, 0, Buffer.from("added"));
      const r = part(log, first, [hint(log, first)], rs, bad);
      if (r?.first !== first) continue;
      if (hides(r, n)) {
        // Taking out one of two equal lines at the end leaves entry n as it was.
        const same = bad[n - first] !== undefined && bad[n - first]!.equals(log.entries[n - 1]!);
        expect(same, `kind ${kind}, entry ${n}`).toBe(true);
      }
      if (kind === 0 && counts.at(-1)! >= n) {
        expect(Number(r.misfit!["count"])).toBe(counts.find((c) => c >= n));
        shown++;
      }
    }
    expect(shown).toBeGreaterThan(20);
  }, 60_000);

  it("can't be turned into unchanged by any false hint: the owner knows every secret and writes what they like", () => {
    let accepted = 0;
    for (let t = 0; t < 1000; t++) {
      const { log, rs } = randomLog(40);
      const size = log.tree.size;
      const first = 1 + rnd(size);
      const n = first + rnd(size - first + 1);
      const bad = [...log.entries];
      bad[n - 1] = Buffer.from("changed");
      const given = bad.slice(first - 1);
      // A tree over the changed log, and every mix of true and false parts.
      const forged = new LogTree();
      bad.forEach((e, i) => forged.add(sealedLeaf(log.salts.salt(i + 1)!, entryHash(e))));
      const at = Math.min(size, Math.max(1, first + rnd(5) - 2));
      const leafAt = (k: number): Buffer => sealedLeaf(log.salts.salt(k)!, entryHash(given[0]!));
      const sources = [log.tree, forged];
      const hints: FileStart[] = [];
      for (const tree of sources) {
        const before = hashesBefore(tree, at);
        hints.push({ first: at, before, firstLeaf: leafAt(at) });
        if (before.length > 0) {
          hints.push({ first: at, before: before.map((b, i) => (i === rnd(before.length) ? randomBytes(32) : b)), firstLeaf: leafAt(at) });
          hints.push({ first: at, before: [...before].reverse(), firstLeaf: leafAt(at) });
        }
      }
      for (const h of hints) {
        const r = part(log, first, [h], rs, given);
        if (r === null) continue;
        accepted++;
        // Wherever the hint puts the entries, each one called unchanged is the true one there.
        for (let k = r.first; k <= r.through; k++) {
          if (!given[k - r.first]!.equals(log.entries[k - 1]!)) throw new Error(`entry ${k} passed as unchanged`);
        }
      }
    }
    expect(accepted).toBeGreaterThan(100);
  }, 60_000);

  it("a hint that no receipt fits says nothing, also when the leaf is right", () => {
    const log = new SealedLog();
    for (let i = 1; i <= 40; i++) log.add(`e${i}`);
    const rs = receipts(log, [10, 25, 40], signer);
    const right = hint(log, 21);
    expect(part(log, 21, [right], rs)).toEqual({ first: 21, through: 40, entries: 40 });
    expect(part(log, 21, [{ ...right, before: [right.before[0]!, randomBytes(32)] }], rs)).toBeNull();
    const bad = log.entries.slice(20);
    bad[1] = Buffer.from("changed"); // before the first receipt that could show the place
    expect(part(log, 21, [right], rs, bad)).toBeNull();
    expect(part(log, 21, [right], [])).toBeNull();
  });

  it("a false `first` for equal lines is never proven", () => {
    const log = new SealedLog();
    for (let i = 0; i < 64; i++) log.add("ping");
    const rs = receipts(log, [16, 32, 64], signer);
    for (let claim = 1; claim <= 64; claim++) {
      // 20 equal lines given, said to start at `claim`: true wherever they fit.
      const r = part(log, claim, [hint(log, claim)], rs, log.entries.slice(0, 20));
      if (r !== null) expect(r.through).toBeLessThanOrEqual(claim + 19);
    }
    const wrong = { ...hint(log, 33), before: hint(log, 17).before };
    expect(part(log, 33, [wrong], rs)).toEqual({ first: 1, through: 32, entries: 32, sawMore: 64 }); // from entry 1, where they fit
  });
});

describe("the line itself", () => {
  it("reads back, and anything malformed is no hint", () => {
    const log = new SealedLog().add(..."abcdefghijkl");
    const line = fileLine(log.tree, 12, "agent.log");
    expect(line.before).toHaveLength(3);
    expect(readFileLine(line)).toMatchObject({ first: 12 });
    expect(readFileLine({ ...line, later: "x" })).toMatchObject({ first: 12 });
    expect(readFileLine(fileLine(log.tree, 1, "agent.log"))).toMatchObject({ first: 1, before: [] });
    for (const o of [{ type: "x" }, { first: 12 }, { first: "0" }, { first: "11" }, { first: "012" }, { first: "x" }, { before: "x" }, { before: line.before.slice(1) }, { before: [...line.before.slice(1), "sha256:x"] }, { first_leaf: "x" }, { first: String(2 ** 39 + 12) }]) expect(readFileLine({ ...line, ...o }), JSON.stringify(o)).toBeNull();
    for (const v of [null, [], "x", 1]) expect(readFileLine(v)).toBeNull();
    expect(nodeHash(log.tree.root(8), log.tree.leaf(8)).equals(log.tree.root(9))).toBe(true);
  });
});
