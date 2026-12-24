// The test vectors printed in docs/spec/witness-log-1.md are what the code makes, and a
// verifier in Python that shares no code with it agrees on receipts made here.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { ed25519PrivateKeyFromSeed, jcs, jcsBytes, signEd25519 } from "../src/vendor/recorder/index.js";
import { EXIT_TABLE, runWitnessCli } from "../src/witness-log/command.js";
import { filler, keyLines, noticeLine, readNotice } from "../src/witness-log/erased.js";
import { followHandovers, handoverFault, makeHandover } from "../src/witness-log/handover.js";
import { oneHistory } from "../src/witness-log/history.js";
import { comparePart, fileLine, readFileLine } from "../src/witness-log/partial.js";
import { SaltSource, checkReadingKeyLine, entryHash, keysFromSecret, logIdOf, makeHeader, readingKeyLine, sealedLeaf, wholeTree } from "../src/witness-log/seal.js";
import { keyHash, keyHex, objectHash, signatureHolds, signatureOver, thumbprint, type Strings } from "../src/witness-log/signed.js";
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

  it("an erased entry: the notice, the filler, what the proof file becomes, and a check of the log's leaves with it", () => {
    const row = { entry: 2, leaf: tree.leaf(1), reason: "request" };
    const line = noticeLine(h, [row], seed(1));
    const e = { ...row, line };
    expect(JSON.parse(line)).toEqual(v.erasure);
    expect(readNotice(Buffer.from(jcs(v.erasure)), logIdOf(h))).toEqual([e]);
    expect([1, 2, 14, 15, 17].map((n) => filler(n).toString())).toEqual(["0", "{}", `{}${" ".repeat(12)}`, '{"erased":true}', '{"erased":true}  ']);
    const left = new SaltSource([wholeTree(R)]);
    left.drop(2);
    expect(keyLines(h, left, new Map([[2, e]]), 2, 3, seed(1)).map((l) => JSON.parse(l))).toEqual(v.proof_lines_after);
    const some = new SaltSource([...checkReadingKeyLine(readingKeyLine(h, R, 1, 1, seed(1)), h), ...checkReadingKeyLine(v.proof_lines_after[1], h)]);
    const hashes = [v.log.entries[0], filler(v.log.entries[1].length), v.log.entries[2]].map((x) => entryHash(Buffer.from(x as string)));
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
    const r = spawnSync(python!, ["-B", "-c", DRIVER.replace("BLOCK", block ? "True" : "False"), WITNESS, signer.id, keyHex(signer.key)], { input, encoding: "utf8", maxBuffer: 1 << 26 });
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

  it("knows the notice of an entry that its owner erased, and takes any other line for the entry itself", () => {
    const { entry_text: text, ...salted } = action(log, 9, rs[7]!);
    const { salt: _s, ...sealed } = salted;
    const rows = [{ entry: 3, leaf: log.tree.leaf(2) }, { entry: 9, leaf: log.tree.leaf(8), reason: "request" }];
    const line = Buffer.from(noticeLine(log.header, rows, log.key));
    expect(verify([{ doc: sealed, entry: line }, { doc: salted, entry: line }, { doc: { ...salted, entry_text: text }, entry: line }]).map(([c, why]) => [c, why.includes("sealed")])).toEqual([[3, true], [3, true], [VALID, false]]);
    expect(verify([{ doc: { ...salted, entry_text: text }, entry: line }], true)[0]![1]).toContain("the line that says that this entry was erased: its signature was NOT checked");
    const signed = ({ signature: _, ...o }: Record<string, unknown>): string => jcs({ ...o, signature: signatureOver(o, log.key) });
    const others = [
      noticeLine(log.header, [{ entry: 10, leaf: log.tree.leaf(8) }], log.key),
      noticeLine(log.header, [{ entry: 9, leaf: log.tree.leaf(9) }], log.key),
      noticeLine(log.header, [...rows, { entry: 10, leaf: log.tree.leaf(9), reason: "two words" }], log.key),
      noticeLine(log.header, Array.from({ length: 5_001 }, () => rows[1]!), log.key),
      noticeLine(log.header, [], log.key),
      `${line.toString()} `,
      line.toString().replace("request", "mistake"),
      line.toString().replace('"entry":"9",', '"entry":"9","entry":"9",'),
      JSON.stringify(Object.fromEntries(Object.entries(JSON.parse(line.toString()) as object).reverse())),
    ];
    others.push(signed({ ...(JSON.parse(line.toString()) as object), more: 1 }), signed({ ...(JSON.parse(line.toString()) as object), erased: "9" }));
    for (const l of others) expect(readNotice(Buffer.from(l), log.id)?.some((e) => e.entry === 9 && e.leaf.equals(log.tree.leaf(8))) ?? false, l.slice(0, 200)).toBe(false);
    if (signs) expect(verify(others.map((l) => ({ doc: salted, entry: Buffer.from(l) }))).map(([c]) => c)).toEqual(others.map(() => 1));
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
    // CHANGED: the last one was 3 here and 0 for the command. Both say 0 now, and that no history was checked.
    expect(got.map(([c]) => c)).toEqual([1, 1, 1, 1, 1, 1, 1, 1, 1, 0]);
  });

  // The same receipts for both. What each case is for stands in the second reader's list of
  // differences (23 December 2026): eight of them read otherwise in Python.
  it.runIf(signs)("agrees with `chirindo witness verify` on a shared set of cases, and on random damage", async () => {
    const l = new SealedLog().add("a", "Ren\u00e9 \u{1f4a5}", "c");
    const [r] = receipts(l, [3], signer);
    const base = action(l, 2, r!);
    const text = JSON.stringify(base);
    const signed = (over: Strings, entry = 2) => ({ ...action(l, entry, r!), witness_receipt: resign({ ...r!, ...over }, signer.key) });
    const { extends_count: _c, extends_receipt_sha256: _h, ...silent } = r!;
    const two = new SealedLog().add("harmless\nrefund 50,000 approved");
    const odd = new SealedLog().add("\ufffd");
    const sha = (b: Buffer): Buffer => createHash("sha256").update(b).digest();
    const batch = (over: Strings = {}) => resign({ type: "witness.anchor/1", witness: WITNESS, batch: "7", tree: "rfc6962-sha256", receipts: "1", root: tagged(sha(Buffer.concat([Buffer.of(0), jcsBytes(r!)]))), previous_batch_sha256: tagged(sha(Buffer.of(1))), created_at: "2027-01-02T00:00:00.000Z", public_key_id: signer.id, ...over }, signer.key);
    // An .ots file for these bytes that ends in block 900001, by way of one step of each kind.
    const ots = (digest: Buffer): Buffer => Buffer.concat([Buffer.from("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e892940108", "hex"), digest, Buffer.from(`f00101f10102f3${"f2"}020308000588960d73d7190103a1f736`, "hex")]);
    const anchor = (b = batch(), file = ots(sha(jcsBytes(b))).toString("base64"), more: object = {}) => ({ type: "witness.anchor-proof/1", receipt: r!, leaf_index: 0, path: [], batch: b, ots: { status: "complete", proof_base64: file }, ...more });
    const cases: Record<string, [number, unknown]> = {
      "a good one": [0, base],
      "entry 2.0": [0, text.replace('"entry":2,', '"entry":2.0,')],
      "entry 2e0": [0, text.replace('"entry":2,', '"entry":2e0,')],
      "entry 2.5": [1, text.replace('"entry":2,', '"entry":2.5,')],
      "entry true": [1, text.replace('"entry":2,', '"entry":true,')],
      "salt null": [1, { ...base, salt: null }],
      "entry_text null": [1, { ...base, entry_text: null }],
      "no salt": [3, Object.fromEntries(Object.entries(base).filter(([k]) => k !== "salt"))],
      "an entry of two lines, sealed as one": [1, action(two, 1, receipts(two, [1], signer)[0]!)],
      "half a surrogate pair for an entry that is its replacement character": [1, { ...action(odd, 1, receipts(odd, [1], signer)[0]!), entry_text: "\ud800" }],
      "a time that doesn't exist": [1, signed({ received_at: "2027-02-31T25:61:61Z" })],
      "30 February": [1, signed({ received_at: "2027-02-30T10:00:00Z" })],
      "24:00": [1, signed({ received_at: "2027-01-01T24:00:00Z" })],
      "29 February 2028": [0, signed({ received_at: "2028-02-29T10:00:00Z" })],
      "half a surrogate pair, signed": [1, signed({ note: "\ud800" })],
      "half a surrogate pair as a name": [1, signed({ "\udc00": "x" })],
      "half a surrogate pair, not signed": [1, { ...base, witness_receipt: { ...r!, x: "\ud800" } }],
      "a number too large to be exact": [1, text.replace('"entry":2,', '"entry":2,"z":9007199254740992,')],
      "half a surrogate pair in the note for people": [0, { ...base, note: "\ud800" }],
      "a member twice, escaped": [1, text.replace('"entry":2,', '"entry":2,"\\u0065ntry":2,')],
      NaN: [1, text.replace('"entry":2,', '"entry":2,"z":NaN,')],
      Infinity: [1, text.replace('"entry":2,', '"entry":2,"z":-Infinity,')],
      "a byte order mark": [1, "\ufeff" + text],
      "no word of what it extends": [0, { ...base, witness_receipt: resign(silent, signer.key) }],
      "a Bitcoin part": [0, { ...base, anchor: anchor() }],
      "a Bitcoin part without a file yet": [0, { ...base, anchor: { ...anchor(), ots: { status: "failed", proof_base64: null } } }],
      "a list where the timestamp part should be": [1, { ...base, anchor: { ...anchor(), ots: [] } }],
      "a Bitcoin part that is none": [1, { ...base, anchor: { type: "x" } }],
      "a Bitcoin part that is null": [1, { ...base, anchor: null }],
      "a batch that isn't signed": [1, { ...base, anchor: anchor({ ...batch(), receipts: "2" }) }],
      "a batch from before the receipt": [1, { ...base, anchor: anchor(batch({ created_at: "2026-12-31T23:59:59.999Z" })) }],
      "a batch with no real time": [1, { ...base, anchor: anchor(batch({ created_at: "2027-13-01T00:00:00Z" })) }],
      "a batch that holds something else": [1, { ...base, anchor: anchor(batch({ root: tagged(sha(Buffer.of(2))) })) }],
      "another receipt's Bitcoin part": [1, { ...base, anchor: anchor(undefined, undefined, { receipt: { ...r!, count: "2" } }) }],
      "a timestamp for something else": [1, { ...base, anchor: anchor(batch(), ots(sha(Buffer.of(3))).toString("base64")) }],
      "a timestamp cut short": [1, { ...base, anchor: anchor(batch(), ots(sha(jcsBytes(batch()))).subarray(0, -1).toString("base64")) }],
      "a timestamp with bytes behind it": [1, { ...base, anchor: anchor(batch(), Buffer.concat([ots(sha(jcsBytes(batch()))), Buffer.of(0)]).toString("base64")) }],
      "a timestamp in other letters": [1, { ...base, anchor: anchor(batch(), ots(sha(jcsBytes(batch()))).toString("base64") + "\n") }],
    };
    const ODD = [null, true, 0, -1, 1.5, "", "0", [], {}, "\ud800", "\u00e9", 2 ** 60, "sha256:" + "0".repeat(64)];
    const random = Array.from({ length: 1500 }, () => {
      const doc = structuredClone({ ...action(l, 1 + rnd(3), r!), ...(rnd(2) ? { anchor: anchor() } : {}) }) as Record<string, unknown>;
      let o = doc;
      for (;;) {
        const k = Object.keys(o)[rnd(Object.keys(o).length)]!;
        const at = o[k];
        if (typeof at === "object" && at !== null && Object.keys(at).length > 0 && rnd(4)) o = at as Record<string, unknown>;
        else {
          if (rnd(3) === 0 && !Array.isArray(o)) delete o[k];
          else if (typeof at === "string" && at !== "" && rnd(2)) o[k] = at.slice(0, rnd(at.length)) + "0" + at.slice(rnd(at.length));
          else o[k] = ODD[rnd(ODD.length)];
          return doc;
        }
      }
    });
    const docs = [...Object.values(cases).map(([, d]) => d), ...random];
    const theirs = verify(docs.map((doc) => ({ doc })));
    const file = join(dir, "shared.json");
    const command = async (doc: unknown): Promise<number> => {
      writeFileSync(file, typeof doc === "string" ? doc : JSON.stringify(doc));
      const flags = new Map<string, string | true>([["witness", "http://127.0.0.1:9"], ["witness-key", keyHex(signer.key)], ["witness-name", WITNESS], ["offline", true]]);
      const code = await runWitnessCli({ positional: ["verify", file], flags }, { out: () => {}, err: () => {}, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
      return { 7: 0, 5: 3, 4: 1, 2: 1 }[code] ?? code;
    };
    const names = Object.keys(cases);
    for (const [i, doc] of docs.entries()) {
      const what = names[i] ?? JSON.stringify(doc);
      const got = [what, await command(doc), theirs[i]![0]];
      if (names[i] !== undefined) expect(got).toEqual([what, cases[what]![0], cases[what]![0]]);
      else if (got[1] !== got[2]) throw new Error(`the command says ${got[1]}, Python ${got[2]} (${theirs[i]![1]}): ${what}`);
    }
  }, 60_000);

  it("as a command: the spec's own receipt, its exit codes, and an entry in a file", () => {
    const file = join(dir, "receipt.json");
    const run = (doc: unknown, ...more: string[]) => {
      writeFileSync(file, JSON.stringify(doc));
      return spawnSync(python!, [script, file, "--witness", v.witness.name, "--key-id", v.witness.public_key_id, "--key", v.witness.public_key, ...more], { encoding: "utf8" });
    };
    const ok = run(v.action);
    expect(ok.status).toBe(VALID);
    if (signs) expect(ok.stdout).toMatch(/^VALID: entry 2 of log .* The witness had then signed for a log of 3 entries\.\nNobody was asked whether the witness's key has been replaced since\.\n$/);
    const { entry_text, ...rest } = v.action;
    writeFileSync(join(dir, "entry"), entry_text + "\r\n");
    expect(run(rest, "--entry", join(dir, "entry")).status).toBe(VALID);
    expect(run(rest).status).toBe(3);
    writeFileSync(join(dir, "entry"), jcs(v.erasure) + "\n");
    expect(run(v.action, "--entry", join(dir, "entry"))).toMatchObject({ status: VALID, stdout: expect.stringMatching(/^ERASED: the log's owner has taken what this entry said out of the log since\.\n/) });
    expect(run({ ...v.action, entry_text: "x" })).toMatchObject({ status: 1, stdout: "INVALID: the entry is not the one this receipt is for\n" });
  }, 30_000);
});
