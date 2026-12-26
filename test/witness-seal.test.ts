// docs/spec/witness-log-1.md section 2: the log's ID, the salts, and what a reading key
// gives and doesn't give. Keys are made per run; published vectors: witness-spec.test.ts.

import { createHmac, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { jcs } from "../src/vendor/recorder/index.js";
import { MAX_KEYS, SaltSource, checkHeader, checkLogName, checkReadingKeyLine, entryHash, keysFor, keysFromSecret, logIdOf, makeHeader, readingKeyLine, sealedLeaf, sessionIdOf, sessionRule, wholeTree } from "../src/witness-log/seal.js";
import { keyHex, sha256, signatureHolds, thumbprint } from "../src/witness-log/signed.js";
import { LogTree, leafHash, nodeHash, tagged } from "../src/witness-log/tree.js";
import { SealedLog, mutations, newKey, resign, rnd } from "./witness-sealed-helpers.js";

// Written out from the spec's text, apart from the code.
function saltOf(R: Buffer, i: number): Buffer {
  let k = R;
  for (let d = 39; d >= 0; d--) k = createHmac("sha256", k).update(Buffer.concat([Buffer.from("witness-log/1 salt"), Buffer.from([0, Math.floor((i - 1) / 2 ** d) % 2])])).digest();
  return k;
}

describe("the salts", () => {
  const R = randomBytes(32);
  const all = new SaltSource([wholeTree(R)]);

  it("are the ones of the spec, one alone and in order, also far out", () => {
    for (const from of [1, 2, 129, 2 ** 20 - 3, 2 ** 32 - 5, 2 ** 39 - 9]) {
      let i = from;
      for (const s of all.walk(from, from + 12)) {
        expect(s!.equals(saltOf(R, i)), `entry ${i}`).toBe(true);
        expect(all.salt(i)!.equals(s!)).toBe(true);
        i++;
      }
      expect(i).toBe(from + 13);
    }
    expect(all.salt(2 ** 40)).not.toBeNull();
    expect(all.salt(2 ** 40 + 1)).toBeNull();
  });

  it("every range up to 130 needs the fewest keys, which give its salts and no other", () => {
    const N = 130;
    const salts = [...all.walk(1, N + 1)].map((s) => s!.toString("hex"));
    for (let a = 1; a <= N; a++) {
      for (let b = a; b <= N; b++) {
        const keys = keysFor(R, a, b);
        // As few as aligned powers of two allow.
        let fewest = 0;
        for (let i = a; i <= b; fewest++) {
          let size = 1;
          while ((i - 1) % (size * 2) === 0 && i + size * 2 - 1 <= b) size *= 2;
          i += size;
        }
        if (keys.length !== fewest) throw new Error(`${a} to ${b}: ${keys.length} keys, not ${fewest}`);
        const some = new SaltSource(keys);
        let i = Math.max(1, a - 1);
        for (const s of some.walk(i, b + 1)) {
          const want = i >= a && i <= b ? salts[i - 1] : undefined;
          if (s?.toString("hex") !== want) throw new Error(`${a} to ${b}: entry ${i}`);
          i++;
        }
      }
    }
  }, 60_000);

  it("the same for random larger ranges, at the edges and inside, with at most 78 keys", () => {
    for (let t = 0; t < 300; t++) {
      const a = 1 + rnd(2 ** (1 + rnd(39)));
      const b = a + rnd(2 ** (1 + rnd(38)));
      const keys = keysFor(R, a, b);
      expect(keys.length).toBeLessThanOrEqual(MAX_KEYS);
      const some = new SaltSource(keys);
      for (const i of [a, b, a + rnd(b - a + 1)]) expect(some.salt(i)!.equals(all.salt(i)!)).toBe(true);
      for (const i of [a - 1, b + 1]) expect(some.salt(i)).toBeNull();
    }
    expect(keysFor(R, 2, 2 ** 40 - 1)).toHaveLength(MAX_KEYS);
    expect(() => keysFor(R, 3, 2)).toThrow();
    expect(() => keysFor(R, 0, 2)).toThrow();
    expect(() => keysFor(R, 1, 2 ** 40 + 1)).toThrow();
  }, 30_000);

  it("one source from many ranges, in any order, with overlaps and gaps", () => {
    const salts = [...all.walk(1, 405)].map((s) => s!.toString("hex"));
    for (let t = 0; t < 40; t++) {
      const cuts = [...new Set(Array.from({ length: 8 }, () => 1 + rnd(400)))].sort((x, y) => x - y);
      const lines = cuts.slice(1).map((c, i) => ({ from: cuts[i]! + 1, through: c }));
      const left = t % 2 === 0 ? undefined : lines[rnd(lines.length)];
      const nodes = lines.filter((l) => l !== left).flatMap((l) => keysFor(R, l.from, l.through));
      const twice = [...nodes, ...keysFor(R, cuts[2]!, cuts[2]!), ...nodes].sort(() => Math.random() - 0.5);
      const some = new SaltSource(twice);
      const has = (i: number): boolean => i === cuts[2]! || lines.some((l) => l !== left && i >= l.from && i <= l.through);
      let i = 1;
      for (const s of some.walk(1, 405)) {
        if (s?.toString("hex") !== (has(i) ? salts[i - 1] : undefined)) throw new Error(`entry ${i}`);
        i++;
      }
    }
    expect(() => new SaltSource([...keysFor(R, 1, 4), ...keysFor(randomBytes(32), 3, 3)])).toThrow("the reading keys given for entry 3 contradict each other");
  }, 30_000);

  it("1,000,000 in order", () => {
    const t0 = performance.now();
    let n = 0;
    for (const s of all.walk(1, 1_000_000)) n += s!.length;
    const ms = Math.round(performance.now() - t0);
    console.log(`1,000,000 salts in order: ${ms} ms`);
    expect(n).toBe(32_000_000);
    expect(ms).toBeLessThan(60_000);
  }, 90_000);
});

describe("what sealing stops", () => {
  const amounts = Array.from({ length: 400 }, (_, c) => Buffer.from(`{"refund":"${c}.00"}`));

  it("the review's fault 7: a guess at the next entry can't be confirmed from two public roots; unsealed it can", () => {
    const secret = amounts[317]!;
    const open = new LogTree();
    const log = new SealedLog();
    for (let i = 0; i < 8; i++) {
      open.add(leafHash(Buffer.from(`unknown ${i}`)));
      log.add(`unknown ${i}`);
    }
    open.add(leafHash(secret));
    log.add(secret);
    expect(amounts.filter((g) => nodeHash(open.root(8), leafHash(g)).equals(open.root(9)))).toEqual([secret]);
    for (const h of [leafHash, entryHash]) expect(amounts.filter((g) => nodeHash(log.tree.root(8), h(g)).equals(log.tree.root(9)))).toEqual([]);
  });

  it("whoever was handed entries 1 to 20 can't read entry 21 from the public list", () => {
    const log = new SealedLog().add(...amounts.slice(0, 21));
    const given = new SaltSource(checkReadingKeyLine(readingKeyLine(log.header, log.readingKey, 1, 20, log.key), log.header));
    expect(given.salt(20)).not.toBeNull();
    expect(given.salt(21)).toBeNull();
    // Nor does any salt that they can compute open it.
    const target = log.tree.leaf(20).toString("hex");
    const have = [...given.walk(1, 20)].map((s) => s!);
    expect(have.some((s) => amounts.some((g) => sealedLeaf(s, entryHash(g)).toString("hex") === target))).toBe(false);
  });
});

describe("the header and the ID", () => {
  it("a log ID copied under another key doesn't fit the header", () => {
    const log = new SealedLog();
    const other = thumbprint(keyHex(newKey()));
    expect(sessionIdOf(makeHeader(other, log.readingKey))).not.toBe(sessionIdOf(log.header));
    expect(sessionIdOf(makeHeader(log.header.kid, log.readingKey, tagged(randomBytes(32))))).not.toBe(sessionIdOf(log.header));
  });

  it("has one spelling: the three others that decode to the same bytes are refused", () => {
    const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for (let t = 0; t < 200; t++) {
      const id = sessionIdOf(new SealedLog().header);
      expect(sessionRule(id)).toBe("wl1");
      const last = A.indexOf(id.at(-1)!);
      const same = [1, 2, 3].map((d) => id.slice(0, -1) + A[last + d]!);
      for (const s of same) {
        expect(Buffer.from(s.slice(4), "base64url")).toEqual(Buffer.from(id.slice(4), "base64url"));
        expect(sessionRule(s)).toBe("unknown");
      }
      if (t > 20) break;
    }
  });

  it("a later rule, and the UUIDs of drafts, are unknown and not another kind of session", () => {
    for (const s of ["wl1-", "wl2-abc", "wl10-abc", "wl1-6a1912da-50e5-871b-a7aa-000000000000", "wl1-" + "A".repeat(44), "wl1-" + "A".repeat(43) + "\n"]) expect(sessionRule(s), s).toBe("unknown");
    for (const s of ["wl-1", "WL1-x", "chain-1", "xwl1-", ""]) expect(sessionRule(s), s).toBe("none");
  });

  it("anything but exactly the four members is refused", () => {
    const { header } = new SealedLog();
    expect(checkHeader(JSON.parse(jcs(header)))).toEqual(header);
    expect(() => checkHeader({ ...header, note: "x" })).toThrow("update the package");
    for (const { what, v } of mutations(header as never)) {
      // A changed hash or kid is still a header: of another log.
      let id: string | null = null;
      try {
        id = logIdOf(checkHeader(v));
      } catch {
        /* refused */
      }
      expect(id, what).not.toBe(logIdOf(header));
    }
    expect(() => checkHeader({ ...header, recovery_key_sha256: "x" })).toThrow("malformed");
  });
});

describe("a reading-key line", () => {
  const log = new SealedLog();
  const line = readingKeyLine(log.header, log.readingKey, 4, 11, log.key);

  it("gives the salts of its entries", () => {
    const s = new SaltSource(checkReadingKeyLine(JSON.parse(JSON.stringify(line)), log.header));
    for (let i = 4; i <= 11; i++) expect(s.salt(i)).toEqual(log.salts.salt(i));
  });

  it("is refused when anything is changed, and when the log's key didn't sign it", () => {
    for (const { what, v } of mutations(line as never)) expect(() => checkReadingKeyLine(v, log.header), what).toThrow();
    line.keys.forEach((k, i) => {
      for (const { what, v } of mutations(k as never)) expect(() => checkReadingKeyLine({ ...line, keys: line.keys.map((x, j) => (j === i ? v : x)) }, log.header), what).toThrow();
    });
    const stranger = newKey();
    expect(() => checkReadingKeyLine(resign({ ...line, public_key: keyHex(stranger) }, stranger), log.header)).toThrow("wasn't signed by this log's key");
    expect(() => checkReadingKeyLine(resign({ ...line }, stranger), log.header)).toThrow("wasn't signed by this log's key");
    expect(() => checkReadingKeyLine(line, new SealedLog().header)).toThrow("for another log");
  });

  it("is refused, though signed, when its keys don't cover exactly what it says", () => {
    const bad = (o: object): (() => unknown) => () => checkReadingKeyLine(resign({ ...line, ...o }, log.key), log.header);
    expect(bad({ note: "a later version's member" })).not.toThrow();
    for (const o of [{ through: "12" }, { from: "3" }, { keys: line.keys.slice(1) }, { keys: line.keys.slice(0, -1) }, { keys: [...line.keys].reverse() }, { keys: [] }, { from: "04" }, { keys: line.keys.map((k) => ({ ...k, entries: "3" })) }]) expect(bad(o), JSON.stringify(o)).toThrow("malformed");
    // Entries 4 to 5 aren't one key's.
    expect(bad({ from: "4", through: "5", keys: [{ from: "4", entries: "2", key: line.keys[0]!.key }] })).toThrow("malformed");
  });

  it("with all of the reading key, that key must be the one in the header", () => {
    const whole = readingKeyLine(log.header, log.readingKey, 1, 2 ** 40, log.key);
    expect(whole.keys).toHaveLength(1);
    expect(checkReadingKeyLine(whole, log.header)[0]!.key).toEqual(log.readingKey);
    expect(() => checkReadingKeyLine(readingKeyLine(log.header, randomBytes(32), 1, 2 ** 40, log.key), log.header)).toThrow("isn't the one this log was started with");
  });
});

describe("keys from a secret", () => {
  const secret = randomBytes(32).toString("hex");
  const idOf = (s: string, name: string): string => {
    const { privateKey, readingKey } = keysFromSecret(s, name);
    return logIdOf(makeHeader(thumbprint(keyHex(privateKey)), readingKey));
  };

  it("give the same log for the same name and another for every other", () => {
    expect(idOf(secret, "agent.log")).toBe(idOf(secret, "agent.log"));
    expect(new Set([idOf(secret, "agent.log"), idOf(secret, "tenant-b"), idOf(secret, "agent.log "), idOf(randomBytes(32).toString("base64url"), "agent.log")]).size).toBe(4);
    const { privateKey, readingKey } = keysFromSecret(secret, "agent.log");
    const seed = Buffer.from((privateKey.export({ format: "jwk" }) as { d: string }).d, "base64url");
    expect(seed).toEqual(createHmac("sha256", secret).update("witness-log/1 signing key\0agent.log").digest());
    expect(readingKey).toEqual(createHmac("sha256", secret).update("witness-log/1 reading key\0agent.log").digest());
  });

  it("refuse a secret that isn't random enough or a name that isn't plain text", () => {
    for (const s of ["", "short", "0123456789abcdef0123456789abcdef", "a".repeat(42), "correct horse battery staple correct horse battery", "a".repeat(43) + "="]) expect(() => keysFromSecret(s, "x"), s).toThrow("the secret must be random");
    for (const n of ["", "a\nb", "a\0b", "\u007f", "\u0085", "é".repeat(101), "\ud800"]) expect(() => checkLogName(n), JSON.stringify(n)).toThrow("a log's name is");
    for (const n of ["a", "é".repeat(100), "agent log (2).txt"]) expect(checkLogName(n)).toBe(n);
  });
});

describe("signatures", () => {
  it("hold for exactly the signed members, unknown ones and __proto__ included", () => {
    const key = newKey();
    const o = resign(JSON.parse('{"b":"1","a":"é","__proto__":"x","later":"y"}') as Record<string, string>, key);
    expect(Object.keys(o)).toContain("__proto__");
    expect(signatureHolds(o, keyHex(key))).toBe(true);
    for (const { what, v } of mutations(o)) expect(signatureHolds(v, keyHex(key)), what).toBe(false);
    expect(signatureHolds({ ...o, signature: o["signature"]!.toUpperCase() }, keyHex(key))).toBe(false);
    expect(signatureHolds(o, sha256("x").toString("hex"))).toBe(false);
  });
});
