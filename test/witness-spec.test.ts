// The test vectors printed in docs/spec/witness-log-1.md are what the code makes, and a
// verifier in Python that shares no code with it agrees on receipts made here.

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { ed25519PrivateKeyFromSeed, jcs, jcsBytes, signEd25519 } from "../src/vendor/recorder/index.js";
import { EXIT_TABLE } from "../src/witness-log/command.js";
import { erasedLine, hashOfLine, keyLines, noticeLine, readErased, readNotice } from "../src/witness-log/erased.js";
import { followHandovers, handoverFault, makeHandover } from "../src/witness-log/handover.js";
import { oneHistory } from "../src/witness-log/history.js";
import { comparePart, fileLine, readFileLine } from "../src/witness-log/partial.js";
import { SaltSource, checkReadingKeyLine, entryHash, keysFromSecret, logIdOf, makeHeader, readingKeyLine, sealedLeaf, wholeTree } from "../src/witness-log/seal.js";
import { keyHash, keyHex, objectHash, signatureHolds, thumbprint } from "../src/witness-log/signed.js";
import { EXIT } from "../src/witness-log/state.js";
import { predecessorLine, readSuccessor, successorLine } from "../src/witness-log/successor.js";
import { LogTree, tagged } from "../src/witness-log/tree.js";
import type { WitnessReceipt } from "../src/witness.js";
import { SealedLog, WITNESS, newKey, receipts, resign, rnd, type Signer } from "./witness-sealed-helpers.js";

const ROOT = resolve(import.meta.dirname, "..");
const v = JSON.parse(/```json\n([\s\S]*?)```/.exec(readFileSync(join(ROOT, "docs", "spec", "witness-log-1.md"), "utf8"))![1]!);
const seed = (n: number) => ed25519PrivateKeyFromSeed(Buffer.alloc(32, n));
const R = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
const salts = new SaltSource([wholeTree(R)]);

describe("the exit codes", () => {
  it("are one table: the command's help, the README and the spec", () => {
    const codes = Object.values(EXIT).sort((a, b) => a - b);
    const inHelp = [...EXIT_TABLE.matchAll(/^ +(\d+)  \S/gm)].map((m) => Number(m[1]));
    const inTable = (file: string) => {
      const t = /\| exit \| \|\n\|---\|---\|\n((?:\| .*\n)+)/.exec(readFileSync(join(ROOT, file), "utf8"))![1]!;
      return [...t.matchAll(/^\| (\d+) \|/gm)].map((m) => Number(m[1]));
    };
    expect(inHelp).toEqual(codes);
    expect(inTable("README.md")).toEqual(codes);
    expect(inTable("docs/spec/witness-log-1.md")).toEqual(codes);
  });
});

describe("the vectors in the spec", () => {
  it("the design review's: header, ID, salts and a leaf", () => {
    const h = makeHeader(v.id.header.kid, R);
    expect(h).toEqual(v.id.header);
    expect(logIdOf(h)).toBe(v.id.log_id);
    expect(salts.salt(1)!.toString("hex")).toBe(v.id["salt(1)"]);
    expect(salts.salt(2)!.toString("hex")).toBe(v.id["salt(2)"]);
    expect(tagged(sealedLeaf(salts.salt(1)!, entryHash(Buffer.from("a"))))).toBe(v.id['leaf(1, "a")']);
  });

  const h = makeHeader(thumbprint(keyHex(seed(1))), R);
  const tree = new LogTree();
  (v.log.entries as string[]).forEach((e, i) => tree.add(sealedLeaf(salts.salt(i + 1)!, entryHash(Buffer.from(e)))));

  it("a log of three entries, its checkpoint and its receipts", () => {
    expect(v.log).toMatchObject({ public_key: keyHex(seed(1)), header: h, log_id: logIdOf(h), "root(1)": tagged(tree.root(1)), "root(3)": tagged(tree.root(3)) });
    expect(v.log.salts).toEqual([1, 2, 3].map((i) => salts.salt(i)!.toString("hex")));
    expect(v.log.leaves).toEqual([0, 1, 2].map((i) => tagged(tree.leaf(i))));
    expect(v.consistency).toEqual({ from_count: 1, path: tree.consistency(1, 3).map(tagged) });
    const { sig, ...cp } = v.checkpoint;
    expect(sig).toBe(signEd25519(seed(1), jcsBytes(cp)));
    expect(v.witness).toMatchObject({ public_key: keyHex(seed(2)), pledge: keyHash(keyHex(seed(3))) });
    for (const r of v.receipts) expect(signatureHolds(r, v.witness.public_key)).toBe(true);
    expect(v.receipts[1].checkpoint_sha256).toBe(objectHash(v.checkpoint));
    expect(v.receipts[1].extends_receipt_sha256).toBe(objectHash(v.receipts[0]));
    expect(oneHistory(v.receipts).one).toBe(true);
    expect(v.action).toMatchObject({ entry: 2, leaf_hash: v.log.leaves[1], path: tree.path(1, 3).map(tagged), salt: v.log.salts[1], entry_text: v.log.entries[1], witness_receipt: v.receipts[1] });
  });

  it("the lines of a proof file, a log's end and beginning, and a change of the witness's key", () => {
    expect(readingKeyLine(h, R, 2, 3, seed(1))).toEqual(v.reading_key);
    const some = new SaltSource(checkReadingKeyLine(v.reading_key, h));
    expect(fileLine(tree, 3, "agent.log")).toEqual(v.file);
    expect(comparePart([entryHash(Buffer.from(v.log.entries[2]))], some, [readFileLine(v.file)!], v.receipts)).toEqual({ first: 3, through: 3, entries: 3 });
    expect(successorLine(h, 4, v.id.log_id, seed(1))).toBe(jcs(v.closing));
    expect(readSuccessor(Buffer.from(jcs(v.closing)), 4, h)).toBe(v.id.log_id);
    expect(predecessorLine("overtaken", v.receipts[1])).toBe(jcs(v.opening));
    const pin = { id: v.witness.public_key_id, hex: v.witness.public_key };
    expect(makeHandover({ witness: v.witness.name, previous: null, from: pin, toId: "witness_test_2", reason: "planned", effectiveAt: v.handover.effective_at, lastBatch: null, next: keyHash(keyHex(seed(4))) }, seed(3), seed(2))).toEqual(v.handover);
    expect(handoverFault(v.handover, v.witness.name)).toBeNull();
    expect(followHandovers({ name: v.witness.name, url: "", keys: [pin], next: v.witness.pledge }, [v.handover]).eras).toHaveLength(2);
  });

  it("an erased entry: its line, the notice, what the proof file becomes, and a check of the log's leaves with it", () => {
    const e = erasedLine(h, 2, tree.leaf(1), "request", seed(1));
    expect(JSON.parse(e.line)).toEqual(v.erased);
    expect(readErased(Buffer.from(jcs(v.erased)), logIdOf(h))).toEqual(e);
    expect(JSON.parse(noticeLine(h, [e], seed(1)))).toEqual(v.erasure);
    expect(readNotice(Buffer.from(jcs(v.erasure)), logIdOf(h))).toEqual([{ entry: 2, lineSha256: hashOfLine(e) }]);
    const left = new SaltSource([wholeTree(R)]);
    left.drop(2);
    expect(keyLines(h, left, new Map([[2, e]]), 2, 3, seed(1)).map((l) => JSON.parse(l))).toEqual(v.proof_lines_after);
    const some = new SaltSource([...checkReadingKeyLine(readingKeyLine(h, R, 1, 1, seed(1)), h), ...checkReadingKeyLine(v.proof_lines_after[1], h)]);
    const hashes = [v.log.entries[0], e.line, v.log.entries[2]].map((x) => entryHash(Buffer.from(x)));
    expect(comparePart(hashes, some, [], v.receipts, () => new Map([[2, e]]))).toEqual({ first: 1, through: 3, entries: 3 });
    expect(comparePart(hashes, some, [], v.receipts)).toMatchObject({ through: 1, noKey: 2 });
  });

  it("the keys from a secret", () => {
    const { privateKey, readingKey } = keysFromSecret("0".repeat(64), v.from_secret.name);
    expect(logIdOf(makeHeader(thumbprint(keyHex(privateKey)), readingKey))).toBe(v.from_secret.log_id);
  });
});

const python = ["python3", "python"].find((p) => /^Python 3\./.test(spawnSync(p, ["--version"], { encoding: "utf8" }).stdout ?? ""));

describe.skipIf(python === undefined)("the verifier in Python", () => {
  const dir = mkdtempSync(join(tmpdir(), "wpy-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const signer: Signer = { id: "witness_test_1", key: newKey() };
  const script = join(ROOT, "examples", "witness-verify-python", "verify_receipt.py");

  // One process for many receipts: [name, text, entry bytes or null] in, exit codes out.
  const DRIVER = `
import base64, json, sys
sys.path.insert(0, ${JSON.stringify(join(ROOT, "examples", "witness-verify-python"))})
sys.dont_write_bytecode = True
import verify_receipt as v
if ${"BLOCK"}: sys.modules["cryptography"] = None
out = []
for text, entry in json.load(sys.stdin):
    try:
        facts, open_points = v.check(text, sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3]), None if entry is None else base64.b64decode(entry))
        out.append([3 if open_points else 0, " / ".join(open_points)])
    except v.Invalid as e:
        out.append([1, str(e)])
print(json.dumps(out))
`;
  function verify(cases: { doc: unknown; entry?: Buffer }[], block = false): [number, string][] {
    const input = JSON.stringify(cases.map((c) => [typeof c.doc === "string" ? c.doc : JSON.stringify(c.doc), c.entry === undefined ? null : c.entry.toString("base64")]));
    const r = spawnSync(python!, ["-c", DRIVER.replace("BLOCK", block ? "True" : "False"), WITNESS, signer.id, keyHex(signer.key)], { input, encoding: "utf8", maxBuffer: 1 << 26 });
    if (r.status !== 0) throw new Error(r.stderr);
    return JSON.parse(r.stdout) as [number, string][];
  }
  // Without the package the signature can't be checked: 3 in place of 0.
  const signs = spawnSync(python!, ["-c", "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey"]).status === 0;
  const VALID = signs ? 0 : 3;

  const action = (log: SealedLog, entry: number, r: WitnessReceipt) => ({
    type: "witness.action/1",
    log_id: log.id,
    entry,
    leaf_hash: tagged(log.tree.leaf(entry - 1)),
    path: log.tree.path(entry - 1, Number(r["count"])).map(tagged),
    salt: log.salts.salt(entry)!.toString("hex"),
    entry_text: log.entries[entry - 1]!.toString("utf8"),
    witness_receipt: r,
  });

  const log = new SealedLog();
  for (let i = 1; i <= 130; i++) log.add([`{"n":${i},"to":"Zoë \u{1f600}"}`, "plain", '"\\\u0001\u007f\t', "\u2028\ufeff"][i % 4]!);
  const rs = receipts(log, [1, 2, 3, 4, 7, 8, 33, 64, 65, 129, 130], signer);

  it("accepts every entry under every receipt", () => {
    const cases = rs.flatMap((r) => Array.from({ length: Number(r["count"]) }, (_, i) => ({ doc: action(log, i + 1, r) })));
    const got = verify(cases);
    expect(got).toHaveLength(cases.length);
    expect(got.filter(([code]) => code !== VALID)).toEqual([]);
  }, 60_000);

  it("accepts members it doesn't know, signed, whatever order their names sort in", () => {
    const r = resign({ ...rs[5]!, "\u{1f600}": "a", "\ufb33": "b", "__proto__x": "\u0007\u2029", z: "" }, signer.key);
    expect(verify([{ doc: action(log, 5, r) }])[0]![0]).toBe(VALID);
  });

  it("says when the entry can't be compared, and compares bytes given apart", () => {
    const { salt: _s, entry_text: _t, ...sealed } = action(log, 9, rs[7]!);
    const { entry_text: _u, ...salted } = action(log, 9, rs[7]!);
    const got = verify([{ doc: sealed }, { doc: sealed, entry: log.entries[8]! }, { doc: salted }, { doc: salted, entry: log.entries[8]! }, { doc: salted, entry: Buffer.from("other") }]);
    expect(got.map(([c]) => c)).toEqual([3, 3, 3, VALID, 1]);
    expect(got[0]![1]).toContain("sealed: the entry could not be compared");
  });

  it("knows the line of an entry that its owner erased, and takes any other for the entry itself", () => {
    const { entry_text: text, ...salted } = action(log, 9, rs[7]!);
    const { salt: _s, ...sealed } = salted;
    const line = Buffer.from(erasedLine(log.header, 9, log.tree.leaf(8), "request", log.key).line);
    expect(verify([{ doc: sealed, entry: line }, { doc: salted, entry: line }, { doc: { ...salted, entry_text: text }, entry: line }]).map(([c, why]) => [c, why.includes("sealed")])).toEqual([[3, true], [3, true], [VALID, false]]);
    expect(verify([{ doc: { ...salted, entry_text: text }, entry: line }], true)[0]![1]).toContain("the line that says that this entry was erased: its signature was NOT checked");
    if (!signs) return;
    const others = [
      erasedLine(log.header, 10, log.tree.leaf(8), undefined, log.key).line,
      erasedLine(log.header, 9, log.tree.leaf(9), undefined, log.key).line,
      `${line.toString()} `,
      line.toString().replace("request", "mistake"),
      line.toString().replace('"entry":"9",', '"entry":"9","entry":"9",'),
      JSON.stringify(Object.fromEntries(Object.entries(JSON.parse(line.toString()) as object).reverse())),
    ];
    expect(verify(others.map((l) => ({ doc: salted, entry: Buffer.from(l) }))).map(([c]) => c)).toEqual(others.map(() => 1));
  });

  it("without a way to check signatures it never says valid", () => {
    expect(verify([{ doc: action(log, 9, rs[7]!) }], true)).toEqual([[3, 'the signature was NOT checked: install the "cryptography" package']]);
  });

  it.runIf(signs)("refuses every change to a receipt", () => {
    const r = rs[8]!;
    const cases: { doc: unknown; what: string }[] = [];
    for (let t = 0; t < 400; t++) {
      const good = action(log, 1 + rnd(65), r);
      const flip = (s: string): string => {
        const i = rnd(s.length);
        return s.slice(0, i) + (s[i] === "1" ? "2" : "1") + s.slice(i + 1);
      };
      const k = rnd(good.path.length);
      const member = Object.keys(r)[rnd(Object.keys(r).length)]!;
      const doc = [
        { ...good, entry: (good.entry % 65) + 1 },
        { ...good, entry: String(good.entry) },
        { ...good, leaf_hash: flip(good.leaf_hash) },
        { ...good, salt: flip(good.salt) },
        { ...good, entry_text: flip(good.entry_text) },
        { ...good, path: good.path.map((p, i) => (i === k ? flip(p) : p)) },
        { ...good, path: good.path.filter((_, i) => i !== k) },
        { ...good, path: [...good.path, good.path[0]!] },
        { ...good, log_id: flip(good.log_id) },
        { ...good, witness_receipt: { ...r, [member]: r[member] === "" ? "x" : flip(r[member]!) } },
        { ...good, witness_receipt: rs[7]! },
        { ...good, type: "witness.action/2" },
      ];
      const n = rnd(doc.length);
      cases.push({ doc: doc[n], what: `${n} ${member}` });
    }
    const got = verify(cases);
    got.forEach(([code, why], i) => {
      if (code !== 1) throw new Error(`${cases[i]!.what}: ${code} ${why}`);
    });
  }, 30_000);

  it.runIf(signs)("refuses, though signed, what the spec forbids", () => {
    const good = action(log, 5, rs[5]!);
    const signed = (o: object) => ({ ...good, witness_receipt: resign({ ...rs[5]!, ...o }, signer.key) });
    const { extends_count: _c, ...half } = rs[5]!;
    const { extends_count: _d, extends_receipt_sha256: _e, ...old } = rs[5]!;
    const got = verify([
      { doc: signed({ fork: "true" }) },
      { doc: signed({ extends_count: "8" }) },
      { doc: signed({ extends_count: "0" }) },
      { doc: signed({ count: "08" }) },
      { doc: signed({ received_at: "yesterday" }) },
      { doc: { ...good, witness_receipt: resign(half, signer.key) } },
      { doc: JSON.stringify(good).replace('"entry":5', '"entry":5,"entry":5') },
      { doc: "[]" },
      { doc: "{" },
      { doc: { ...good, witness_receipt: resign(old, signer.key) } },
    ]);
    expect(got.map(([c]) => c)).toEqual([1, 1, 1, 1, 1, 1, 1, 1, 1, 3]);
    expect(got.at(-1)![1]).toBe("the witness did not check that this extends its last receipt for the log");
  });

  it("as a command: the spec's own receipt, its exit codes, and an entry in a file", () => {
    const file = join(dir, "receipt.json");
    const run = (doc: unknown, ...more: string[]) => {
      writeFileSync(file, JSON.stringify(doc));
      return spawnSync(python!, [script, file, "--witness", v.witness.name, "--key-id", v.witness.public_key_id, "--key", v.witness.public_key, ...more], { encoding: "utf8" });
    };
    const ok = run(v.action);
    expect(ok.status).toBe(VALID);
    if (signs) expect(ok.stdout).toMatch(/^VALID: entry 2 of log .* The witness had then seen 3 entries\.\n$/);
    const { entry_text, ...rest } = v.action;
    writeFileSync(join(dir, "entry"), entry_text + "\r\n");
    expect(run(rest, "--entry", join(dir, "entry")).status).toBe(VALID);
    expect(run(rest).status).toBe(3);
    writeFileSync(join(dir, "entry"), jcs(v.erased) + "\n");
    expect(run(v.action, "--entry", join(dir, "entry"))).toMatchObject({ status: VALID, stdout: expect.stringMatching(/^ERASED: the log's owner has taken what this entry said out of the log since\.\n/) });
    expect(run({ ...v.action, entry_text: "x" })).toMatchObject({ status: 1, stdout: "INVALID: the entry is not the one this receipt is for\n" });
  }, 30_000);
});
