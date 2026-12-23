// docs/spec/witness-log-1.md section 5: what the receipts of one log show by themselves.

import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { extendsIn, oneHistory } from "../src/witness-log/history.js";
import { objectHash } from "../src/witness-log/signed.js";
import type { WitnessReceipt } from "../src/witness.js";
import { SealedLog, at, newKey, receipt, receipts, rnd, type Signer } from "./witness-sealed-helpers.js";

const signer: Signer = { id: "witness_test_1", key: newKey() };
const shuffled = <T>(a: readonly T[]): T[] => [...a].sort(() => Math.random() - 0.5);
const log = new SealedLog();
for (let i = 1; i <= 60; i++) log.add(`entry ${i}`);
const chain = receipts(log, [1, 2, 5, 9, 10, 31, 60], signer);

describe("receipts that form one history", () => {
  it("say so in any order, copies included, for every beginning of the list", () => {
    for (let n = 1; n <= chain.length; n++) {
      const h = oneHistory(shuffled([...chain.slice(0, n), chain[0]!]));
      expect(h).toEqual({ one: true, missing: [], contradictions: [], silent: [] });
    }
    expect(oneHistory([]).one).toBe(false);
  });

  it("every receipt left out, but the newest, is named with its exact hash", () => {
    for (let out = 0; out < chain.length - 1; out++) {
      const h = oneHistory(shuffled(chain.filter((_, i) => i !== out)));
      expect(h.one).toBe(false);
      expect(h.contradictions).toEqual([]);
      expect(h.missing).toEqual([{ count: Number(chain[out]!["count"]), sha256: objectHash(chain[out]!), namedBy: chain[out + 1]! }]);
    }
    // Random sets: exactly the receipts just before each gap are named.
    for (let t = 0; t < 200; t++) {
      const keep = chain.map(() => Math.random() < 0.6);
      const want = chain.filter((_, i) => i + 1 < chain.length && !keep[i] && keep[i + 1]).map(objectHash);
      expect(oneHistory(shuffled(chain.filter((_, i) => keep[i]))).missing.map((m) => m.sha256)).toEqual(want);
    }
  });
});

describe("a witness that signed two versions", () => {
  // The attack of the design's review: version A at 12 entries is shown to one person, and
  // entry 13 is signed on top of version B.
  const A = new SealedLog();
  for (let i = 1; i < 12; i++) A.add(`entry ${i}`);
  const r11 = receipt(A, 11, null, signer, at(0));
  A.add("refund 490.00");
  const r12 = receipt(A, 12, r11, signer, at(1));
  const r12b = receipt(A, 12, r11, signer, at(1), { last_entry_hash: "sha256:" + randomBytes(32).toString("hex") });
  const r13 = receipt(A, 13, r12b, signer, at(2));

  it("is shown by the two receipts alone; the counts alone would fit", () => {
    expect(r13["extends_count"]).toBe(r12["count"]);
    const h = oneHistory([r13, r12]);
    expect(h.one).toBe(false);
    expect(h.contradictions).toEqual([{ receipts: [r12, r13], why: "the receipt for 13 entries extends another receipt for 12 entries than this one" }]);
    expect(oneHistory([r12b, r12]).contradictions[0]!.why).toBe("the witness signed two versions of the log with 12 entries");
    // With both versions there, the one that r13 names is no fault of its own.
    expect(oneHistory([r11, r12, r12b, r13]).contradictions).toHaveLength(1);
  });

  it("every other way to break the rule shows too", () => {
    const again = receipt(A, 12, r11, signer, at(5));
    expect(oneHistory([r11, r12, again]).contradictions[0]!.why).toBe("the witness signed two receipts for the same 12 entries");
    const skips = receipt(A, 13, r11, signer, at(3));
    expect(oneHistory([r11, r12, skips]).contradictions[0]!.why).toBe("the witness signed for 13 entries as if its last receipt had been for 11, though it had signed for 12");
    const second = receipt(A, 13, null, signer, at(3));
    expect(oneHistory([r11, second]).contradictions[0]!.why).toContain("as if its last receipt had been for 0");
    const early = receipt(A, 12, r11, signer, at(-1));
    expect(oneHistory([r11, early]).contradictions[0]!.why).toBe("the receipt for 12 entries is dated before the one for 11 that it extends");
    // At the same time is fine.
    expect(oneHistory([r11, receipt(A, 12, r11, signer, at(0))]).one).toBe(true);
  });

  it("random double signing never passes as one history", () => {
    for (let t = 0; t < 300; t++) {
      const cut = 1 + rnd(chain.length - 1);
      const other = receipt(log, Number(chain[cut]!["count"]), chain[cut - 1]!, signer, at(cut), { last_entry_hash: "sha256:" + randomBytes(32).toString("hex") });
      const rest = chain.slice(cut + 1).reduce<WitnessReceipt[]>((l, r) => [...l, receipt(log, Number(r["count"]), l.at(-1)!, signer, r["received_at"]!)], [other]);
      const a = chain[rnd(chain.length - cut) + cut]!;
      const h = oneHistory(shuffled([a, ...chain.slice(0, cut), ...rest]));
      expect(h.contradictions.length, `cut ${cut}`).toBeGreaterThan(0);
      // Two receipts side by side show it by themselves.
      const { receipts: two } = h.contradictions[0]!;
      expect(oneHistory(two).contradictions).toHaveLength(1);
    }
  });
});

describe("receipts that say nothing, or nonsense", () => {
  it("one without both members is listed and is never one history", () => {
    const { extends_count: _c, extends_receipt_sha256: _s, ...old } = chain[0]!;
    expect(extendsIn(old as WitnessReceipt)).toBeUndefined();
    expect(oneHistory([old as WitnessReceipt])).toMatchObject({ one: false, silent: [old] });
  });

  it("only one of the members, or one that is malformed, can't be used", () => {
    const { extends_count: _c, ...noCount } = chain[2]!;
    const { extends_receipt_sha256: _s, ...noHash } = chain[2]!;
    const bad = [noCount, noHash, { ...chain[2]!, extends_count: "5" }, { ...chain[2]!, extends_count: "0" }, { ...chain[2]!, extends_count: "02" }, { ...chain[2]!, extends_receipt_sha256: "" }, { ...chain[0]!, extends_receipt_sha256: objectHash(chain[1]!) }];
    for (const r of bad) {
      expect(extendsIn(r as WitnessReceipt)).toBeNull();
      expect(() => oneHistory([r as WitnessReceipt])).toThrow("malformed");
    }
    expect(() => oneHistory([chain[0]!, receipt(new SealedLog().add("x"), 1, null, signer, at(0))])).toThrow("different logs");
  });
});
