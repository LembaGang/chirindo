// The files of hashes beside a log (src/witness-log/store.ts), against the tree in memory.

import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, statSync, truncateSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { LogStore, StoreReader, atOnce, placeOf } from "../src/witness-log/store.js";
import { SaltSource, sealInto, wholeTree } from "../src/witness-log/seal.js";
import { HashList, LogTree, contentHash, nodeHash, tagged } from "../src/witness-log/tree.js";

const dir = mkdtempSync(join(tmpdir(), "wls-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const list = (from: number, to: number) => {
  const l = new HashList();
  for (let i = from; i < to; i++) l.push(contentHash(Buffer.from(`entry ${i}`)));
  return l;
};
// The reading key of the spec's test vectors.
const salts = new SaltSource([wholeTree(Buffer.from(Array.from({ length: 32 }, (_, i) => i)))]);
const grow = (t: LogTree, all: HashList): void => void atOnce(sealInto(t, all, salts));
const sha = (...p: Buffer[]) => createHash("sha256").update(Buffer.concat(p)).digest();

describe("an entry's place in the tree", () => {
  it("is SHA-256(0x00 || salt || SHA-256(entry)), and a pinned root", () => {
    const entries = ["one", "two", "three"].map((x) => Buffer.from(x));
    const t = new LogTree();
    grow(t, new HashList(Buffer.concat(entries.map(contentHash))));
    const [a, b, c] = entries.map((e, i) => sha(Buffer.of(0), salts.salt(i + 1)!, sha(e))) as [Buffer, Buffer, Buffer];
    expect(t.root()).toEqual(sha(Buffer.of(1), sha(Buffer.of(1), a, b), c));
    expect(salts.salt(1)!.toString("hex")).toBe("f26a57142a32dd40e17d7c7b907cddf81affea53c087453763b409650789f0f0");
    expect(tagged(t.root())).toBe("sha256:dbb88c88309e8626f261821729e869352a785e52d8bc0d476c7bcc7e0b307eee");
  });
});

describe("the tree on disk", () => {
  it("is laid out in the order in which its hashes come about", () => {
    // Leaves 0 to 7 with the subtrees they complete: 0, 1 (0-1), 2, 3 (2-3) (0-3), ...
    expect([0, 1, 2, 3, 4, 5, 6, 7].map((i) => placeOf(0, i))).toEqual([0, 1, 3, 4, 7, 8, 10, 11]);
    expect([placeOf(1, 0), placeOf(1, 1), placeOf(2, 0), placeOf(3, 0)]).toEqual([2, 5, 6, 14]);
    // Every place once, for sizes far beyond 32 bits too.
    const seen = new Set<number>();
    for (let k = 0; k < 7; k++) for (let i = 0; i < 64 >> k; i++) seen.add(placeOf(k, i));
    expect([...seen].sort((a, b) => a - b)).toEqual(Array.from({ length: 127 }, (_, i) => i));
    expect(placeOf(0, 2 ** 39)).toBe(2 ** 40 - 1);
  });
  it("gives every root, path and consistency proof that the one in memory gives, however it was added to", () => {
    const store = new LogStore(dir, salts);
    const tree = new LogTree();
    let n = 0;
    const all = new HashList();
    for (const step of [1, 1, 3, 8, 30, 1, 57]) {
      const fresh = list(n, n + step);
      atOnce(store.add(fresh));
      all.push(fresh.bytes);
      grow(tree, all);
      n += step;
      expect(store.root()).toEqual(tree.root());
    }
    const reader = new StoreReader(dir);
    for (const t of [store, reader]) {
      for (let size = 1; size <= n; size++) {
        expect(t.root(size)).toEqual(tree.root(size));
        for (const i of [0, size >> 1, size - 1]) expect(t.path(i, size)).toEqual(tree.path(i, size));
        for (const from of [1, size >> 1, size - 1]) if (from >= 1 && from < size) expect(t.consistency(from, size)).toEqual(tree.consistency(from, size));
      }
      t.close();
    }
    expect(statSync(join(dir, "leaves")).size).toBe(32 * n);
    expect(statSync(join(dir, "tree")).size).toBe(32 * placeOf(0, n));
  });
  it("goes on from any size with a known root, wherever a write stopped", () => {
    const n = statSync(join(dir, "leaves")).size / 32;
    const tree = new LogTree();
    const all = list(0, n);
    grow(tree, all);
    const whole = readFileSync(join(dir, "tree"));
    for (let at = 1; at < n; at += 3) {
      const s = new LogStore(dir, salts);
      expect(s.resume(at, tree.root(at).toString("hex"))).toBe(true);
      expect(s.resume(at, tree.root(at === 1 ? 2 : at - 1).toString("hex"))).toBe(false);
      s.close();
      truncateSync(join(dir, "tree"), Math.max(32 * placeOf(0, at), whole.length - at * 7));
      const again = new LogStore(dir, salts);
      expect(again.resume(at, tree.root(at).toString("hex"))).toBe(true);
      atOnce(again.remake());
      expect(again.root()).toEqual(tree.root());
      again.close();
      expect(readFileSync(join(dir, "tree")).equals(whole)).toBe(true);
    }
  }, 20_000);
  it("a list of hashes compares by whole hashes", () => {
    const a = list(0, 3000);
    const b = new HashList(Buffer.from(a.bytes));
    expect(a.sameUpTo(b)).toBe(3000);
    for (const at of [0, 1023, 1024, 2999]) {
      const c = new HashList(Buffer.from(a.bytes));
      c.bytes[at * 32 + 31]! ^= 1;
      expect(a.sameUpTo(c)).toBe(at);
    }
    expect(a.sameUpTo(a.slice(0, 10))).toBe(10);
    expect(nodeHash(a.at(0), a.at(1))).toEqual(sha(Buffer.of(1), a.at(0), a.at(1)));
  });
});
