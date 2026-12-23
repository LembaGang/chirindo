// docs/spec/witness-log-1.md section 7: a log that ends and goes on under another ID.

import { describe, expect, it } from "vitest";
import { EntrySplitter } from "../src/witness-log/log.js";
import { checkLink, findClosing, followLogs, isLogId, predecessorLine, readPredecessor, readSuccessor, successorLine, type Closing, type Predecessor } from "../src/witness-log/successor.js";
import { keyHash, keyHex, signatureOver } from "../src/witness-log/signed.js";
import { SealedLog, at, mutations, newKey, receipt, resign, type Signer } from "./witness-sealed-helpers.js";

const signer: Signer = { id: "witness_test_1", key: newKey() };
const buf = (s: string): Buffer => Buffer.from(s);

describe("the closing line", () => {
  const old = new SealedLog().add("a", "b");
  const next = new SealedLog();
  const line = successorLine(old.header, 3, next.id, old.key);

  it("names the successor at its own place, and nowhere else or for another log", () => {
    expect(readSuccessor(buf(line), 3, old.header)).toBe(next.id);
    for (const n of [1, 2, 4]) expect(readSuccessor(buf(line), n, old.header)).toBeNull();
    expect(readSuccessor(buf(line), 3, next.header)).toBeNull();
    // Written by another program, with other spacing.
    expect(readSuccessor(buf(JSON.stringify(JSON.parse(line), null, 1).replace(/\n/g, "")), 3, old.header)).toBe(next.id);
  });

  it("the review's attack: text that a user slips into the log can't close it", () => {
    const o = { type: "witness.successor/1", log_id: old.id, entry: "3", successor: next.id };
    const mallory = newKey();
    const forged = [o, { ...o, signature: "0".repeat(128) }, resign({ ...o, public_key: keyHex(mallory) }, mallory), resign({ ...o, public_key: keyHex(old.key) }, mallory), { ...o, public_key: keyHex(old.key), signature: signatureOver(o, old.key) }];
    for (const f of forged) {
      const entries = new EntrySplitter().push(buf(`user said: hi\n${JSON.stringify(f)}\n`));
      expect(entries).toHaveLength(2);
      expect(readSuccessor(entries[1]!, 3, old.header)).toBeNull();
    }
  });

  it("isn't one when anything in it is changed, when a member is there twice, or when it isn't UTF-8", () => {
    for (const { what, v } of mutations(JSON.parse(line) as never)) expect(readSuccessor(buf(JSON.stringify(v)), 3, old.header), what).toBeNull();
    expect(readSuccessor(buf(line.replace("{", `{"entry":"3",`)), 3, old.header)).toBeNull();
    expect(readSuccessor(Buffer.concat([buf(line.slice(0, -1)), buf(',"x":"'), Buffer.from([0xff]), buf('"}')]), 3, old.header)).toBeNull();
    expect(readSuccessor(buf("null"), 3, old.header)).toBeNull();
    expect(readSuccessor(buf("witness.successor/1"), 3, old.header)).toBeNull();
    // It can't name itself, nor something that is no log ID.
    expect(() => successorLine(old.header, 3, old.id, old.key)).toThrow();
    expect(() => successorLine(old.header, 3, "x", old.key)).toThrow();
    expect(() => successorLine(old.header, 3, next.id, newKey())).toThrow("can't name a successor");
  });

  it("with a recovery key in the header only that key can name a successor", () => {
    const recovery = newKey();
    const log = new SealedLog(keyHash(keyHex(recovery)));
    expect(() => successorLine(log.header, 3, next.id, log.key)).toThrow("can't name a successor");
    expect(readSuccessor(buf(successorLine(log.header, 3, next.id, recovery)), 3, log.header)).toBe(next.id);
  });

  it("the first valid one counts, and entries after it are seen", () => {
    const entries = ["a", line, line, "b"].map(buf);
    expect(findClosing(entries.slice(0, 2), old.header)).toBeNull(); // written as entry 3, and it stands at 2 here
    expect(findClosing([buf("a"), buf("b"), ...entries.slice(1)], old.header)).toEqual({ entry: 3, successor: next.id, recovery: false, after: 2 });
    expect(findClosing([buf("b"), buf(line)], old.header, 2)).toEqual({ entry: 3, successor: next.id, recovery: false, after: 0 });
  });
});

describe("the opening line and what confirms it", () => {
  const old = new SealedLog().add("a", "b");
  const next = new SealedLog();
  old.add(successorLine(old.header, 3, next.id, old.key));
  const r2 = receipt(old, 2, null, signer, at(1));
  const r3 = receipt(old, 3, r2, signer, at(2));
  const r9 = receipt(old, 9, r3, signer, at(3));
  const claim = (reason: Predecessor["reason"], last = r3): Predecessor => readPredecessor(buf(predecessorLine(reason, last)))!;
  const closing = findClosing(old.entries, old.header);

  it("reads back, and anything malformed is an ordinary entry", () => {
    const line = JSON.parse(predecessorLine("closed", r3)) as Record<string, string>;
    expect(claim("closed")).toMatchObject({ logId: old.id, reason: "closed", entries: 3, root: r3["last_entry_hash"] });
    for (const o of [{ log_id: "x" }, { reason: "sold" }, { entries: "0" }, { entries: "03" }, { root: "x" }, { receipt_sha256: "" }, { type: "witness.predecessor/2" }]) expect(readPredecessor(buf(JSON.stringify({ ...line, ...o }))), JSON.stringify(o)).toBeNull();
    expect(readPredecessor(buf("hello"))).toBeNull();
    expect(() => predecessorLine("closed", { ...r3, count: "x" })).toThrow();
  });

  // CHANGED: a line signed with the old log's own key confirmed it, and anybody with a copy of that key can sign one.
  it("closed: confirmed by a line of the recovery key only; what the witness or the old log contradicts is false", () => {
    expect(checkLink(next.id, claim("closed"), [r2, r3], { ...closing!, recovery: true })).toMatchObject({ confirmed: true, disproved: false, later: 0 });
    const own = checkLink(next.id, claim("closed"), [r2, r3], closing);
    expect(own).toMatchObject({ confirmed: false, disproved: false });
    expect(own.text).toContain("whoever had a copy of the old log's key could have done this");
    const no = (why: string, ...a: Parameters<typeof checkLink>): void => {
      const l = checkLink(...a);
      const wrong = /no such receipt|another successor|closed at its entry/.test(why);
      expect(l).toMatchObject({ confirmed: false, disproved: wrong });
      expect(l.text).toContain(`${wrong ? "That is false" : "Not confirmed"}: ${why}`);
    };
    no("the witness holds no such receipt", next.id, claim("closed"), [r2], closing);
    no("only the old log's own last entry can confirm it", next.id, claim("closed"), [r2, r3], undefined);
    no("the old log has no signed closing line", next.id, claim("closed"), [r2, r3], null);
    // Two old logs name one successor, or another log claims this one's end.
    no("the old log names another successor", new SealedLog().id, claim("closed"), [r2, r3], closing);
    no("the old log was closed at its entry 3", next.id, claim("closed", r2), [r2, r3], closing);
    no("the old log went on after it was closed", next.id, claim("closed"), [r2, r3, r9], { ...closing!, after: 6 });
    expect(checkLink(next.id, claim("closed"), [r2, r3, r9], { ...closing!, recovery: true })).toMatchObject({ confirmed: true, later: 1 });
  });

  it("a claim with another root or another receipt than the witness's isn't held", () => {
    for (const p of [{ ...claim("closed"), root: r2["last_entry_hash"]! }, { ...claim("closed"), entries: 2 }, { ...claim("closed"), receiptSha256: claim("closed", r2).receiptSha256 }, { ...claim("closed"), logId: next.id }]) expect(checkLink(next.id, p, [r2, r3], closing).text).toContain("holds no such receipt");
  });

  it("overtaken and key_lost stay claims, unless a recovery key signed the closing line", () => {
    const o = checkLink(next.id, claim("overtaken", r2), [r2, r3], undefined);
    expect(o).toMatchObject({ confirmed: false, later: 1 });
    expect(o.text).toContain("goes on after entry 2 with a version that isn't this log. Either a copy or a thief got ahead, or this log was changed after entry 2. The witness can't tell which.");
    expect(checkLink(next.id, claim("overtaken"), [r2, r3], undefined)).toMatchObject({ disproved: true, text: expect.stringContaining("nobody got ahead of it there") });
    expect(checkLink(next.id, claim("key_lost"), [r2, r3], undefined).text).toContain("nothing signed shows it");

    const recovery = newKey();
    const lost = new SealedLog(keyHash(keyHex(recovery))).add("a", "b");
    const last = receipt(lost, 2, null, signer, at(1));
    lost.add(successorLine(lost.header, 3, next.id, recovery));
    const end = findClosing(lost.entries, lost.header) as Closing;
    expect(end.recovery).toBe(true);
    for (const reason of ["key_lost", "overtaken"] as const) {
      const l = checkLink(next.id, claim(reason, last), [last], end);
      expect(l.confirmed).toBe(true);
      expect(l.text).toContain("whoever holds that log's recovery key says");
      expect(checkLink(next.id, claim(reason, last), [last], { ...end, recovery: false }).confirmed).toBe(false);
      expect(checkLink(next.id, claim(reason, last), [last], { ...end, after: 1 }).confirmed).toBe(false);
    }
  });
});

describe("following logs", () => {
  const walk = (m: Record<string, string>, from = "a") => followLogs(from, async (id) => m[id] ?? null);
  it("ends at the last one, at one already seen, and at 100", async () => {
    expect(await walk({ a: "b", b: "c" })).toEqual({ logs: ["a", "b", "c"], ended: "end" });
    expect(await walk({ a: "b", b: "c", c: "b" })).toEqual({ logs: ["a", "b", "c"], ended: "loop" });
    expect(await walk({ a: "a" })).toEqual({ logs: ["a"], ended: "loop" });
    let asked = 0;
    const r = await followLogs("0", (id) => (asked++, String(Number(id) + 1)));
    expect([r.logs.length, r.ended, asked]).toEqual([100, "limit", 100]);
    const hundred = await followLogs("0", (id) => (id === "99" ? null : String(Number(id) + 1)));
    expect([hundred.logs.length, hundred.ended]).toEqual([100, "end"]);
  });

  it("knows a log ID", () => {
    const { id } = new SealedLog();
    expect(isLogId(id)).toBe(true);
    for (const s of [id + "/x", id.slice(1), id + "A", id.replace("wl1-", "wl2-"), "", null]) expect(isLogId(s)).toBe(false);
  });
});
