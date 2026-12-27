// docs/spec/witness-log-1.md section 6: how a witness changes its key, and which receipts
// under the old one still count. Each attack of the design's review has a test.

import { spawnSync } from "node:child_process";
import { createPrivateKey } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { OTEL_WITNESS_PINNED_HEX } from "../src/otel/checkpointer.js";
import { batchKeyFault, followHandovers, handoverFault, judgeReceipts, keyAt, makeHandover, type HandoverReason, type InBatch, type KeyHistory } from "../src/witness-log/handover.js";
import { pinFaults, type PinnedWitness } from "../src/witness-log/pins.js";
import { keyHash, keyHex, objectHash, signatureOver, type Strings } from "../src/witness-log/signed.js";
import type { WitnessReceipt } from "../src/witness.js";
import { SealedLog, WITNESS, at, mutations, newKey, receipt, resign, type Signer } from "./witness-sealed-helpers.js";

const signer = (n: number): Signer => ({ id: `witness_test_${n}`, key: newKey() });
const [k1, k2, k3, k4, thief] = [1, 2, 3, 4, 9].map(signer) as [Signer, Signer, Signer, Signer, Signer];
const pin = (s: Signer) => ({ id: s.id, hex: keyHex(s.key) });
const pledge = (s: Signer) => keyHash(keyHex(s.key));
const pins = (next: Signer | null, ...keys: Signer[]): PinnedWitness => ({ name: WITNESS, url: "https://witness.test", keys: keys.map(pin), next: next === null ? null : pledge(next) });

const batch = (n: number, before: Strings | null, s: Signer, time: string): Strings =>
  resign({ type: "witness.anchor/1", witness: WITNESS, batch: String(n), tree: "rfc6962-sha256", receipts: "1", root: "sha256:" + "0".repeat(64), previous_batch_sha256: before === null ? "" : objectHash(before), created_at: time, public_key_id: s.id }, s.key) as Strings;

function hand(from: Signer, to: Signer, next: Signer, o: { reason?: HandoverReason; previous?: Strings; effective?: string; last?: Strings | null; toId?: string } = {}): Strings {
  return makeHandover({ witness: WITNESS, previous: o.previous ?? null, from: pin(from), toId: o.toId ?? to.id, reason: o.reason ?? "planned", effectiveAt: o.effective ?? at(100), lastBatch: o.last ?? null, next: pledge(next) }, to.key, from.key);
}

const ids = (h: KeyHistory): string[] => h.eras.map((e) => e.id);

describe("a change of key", () => {
  const first = hand(k1, k2, k3);
  const second = hand(k2, k3, k4, { previous: first, reason: "key_lost", effective: at(200) });

  it("is followed from the pinned key as far as the pledges go, in any order", () => {
    for (const list of [[first, second], [second, first], [second, first, second]]) {
      const h = followHandovers(pins(k2, k1), list);
      expect(ids(h)).toEqual([k1.id, k2.id, k3.id]);
      expect(h).toMatchObject({ next: pledge(k4), applied: [first, second], unused: [] });
      expect(h.conflict).toBeUndefined();
      expect([0, 99, 100, 199, 200, 999].map((m) => keyAt(h, at(m)).id)).toEqual([k1.id, k1.id, k2.id, k2.id, k3.id, k3.id]);
    }
    expect(ids(followHandovers(pins(k2, k1), []))).toEqual([k1.id]);
    // A gap ends the walk there: the later key stays unknown.
    expect(followHandovers(pins(k2, k1), [second])).toMatchObject({ applied: [], unused: [{ statement: second }] });
    expect(() => followHandovers(pins(null), [])).toThrow("has no key for the witness");
  });

  it("is refused when anything in it is changed", () => {
    for (const s of [first, second]) {
      expect(handoverFault(s, WITNESS)).toBeNull();
      for (const { what, v } of mutations(s)) expect(handoverFault(v, WITNESS), what).not.toBeNull();
    }
    expect(handoverFault(first, "other.test")).toBe("it is another witness's");
    // A member that a later version adds is accepted, under both signatures.
    const { from_signature: _f, signature: _s, ...body } = first;
    const more: Strings = { ...body, note: "x" };
    more["from_signature"] = signatureOver(more, k1.key);
    expect(handoverFault(resign(more, k2.key), WITNESS)).toBeNull();
  });

  it("a planned one needs the old key's signature, and only that one may have it", () => {
    expect(handoverFault(resign({ ...first, from_signature: "" }, k2.key), WITNESS)).toContain("doesn't fit its reason");
    expect(handoverFault(resign({ ...first, from_signature: signatureOver(first, thief.key, ["from_signature", "signature"]) }, k2.key), WITNESS)).toContain("doesn't fit its reason");
    expect(handoverFault(resign({ ...first, reason: "key_stolen" }, k2.key), WITNESS)).toContain("doesn't fit its reason");
    expect(() => makeHandover({ witness: WITNESS, previous: null, from: pin(k1), toId: "x", reason: "planned", effectiveAt: at(1), lastBatch: null, next: pledge(k3) }, k2.key)).toThrow("doesn't fit its reason");
    expect(() => hand(k1, k2, k3, { toId: "two words" })).toThrow("malformed");
  });

  it("the thief of the key in use can't name another: the pledge is for a key they don't have", () => {
    const h = followHandovers(pins(k2, k1), [hand(k1, thief, k4), first]);
    expect(ids(h)).toEqual([k1.id, k2.id]);
    expect(h.unused).toHaveLength(1);
  });

  it("two different valid ones from one key: neither is used, and both are kept", () => {
    const other = hand(k1, k2, thief, { reason: "key_lost", effective: at(50) });
    const h = followHandovers(pins(k2, k1), [first, other, second]);
    expect(ids(h)).toEqual([k1.id]);
    expect(h.conflict!.statements.map(objectHash).sort()).toEqual([first, other].map(objectHash).sort());
    expect(() => judgeReceipts(h, [])).toThrow("two conflicting ways");
    // The same one twice is no conflict.
    expect(followHandovers(pins(k2, k1), [first, JSON.parse(JSON.stringify(first))]).conflict).toBeUndefined();
  });

  it("neither a key nor its ID comes back", () => {
    expect(ids(followHandovers(pins(k2, k1), [hand(k1, k2, k3, { toId: k1.id })]))).toEqual([k1.id]);
    // Not even as a pledge: the key could never be changed again.
    for (const pledged of [k1, k2]) expect(() => hand(k1, k2, pledged)).toThrow("pledges a key that is or was in use");
    expect(ids(followHandovers(pins(k2, k1), [first, hand(k2, k3, k1, { previous: first, effective: at(200) })]))).toEqual([k1.id, k2.id]);
  });

  // The service stores a change by its own code. What it stores the client has to follow.
  it("the shared cases: the client answers each as the service does", () => {
    const { vectors, witness, first: hex, pledge: next } = JSON.parse(readFileSync(new URL("./fixtures/witness-handover-vectors.json", import.meta.url), "utf8")) as { vectors: { name: string; accept: boolean; statements: Strings[] }[]; witness: string; first: { id: string; hex: string }; pledge: string };
    expect(vectors).toHaveLength(62);
    expect(vectors.filter((v) => v.accept).length).toBeGreaterThan(5);
    for (const v of vectors) {
      const h = followHandovers({ name: witness, url: "https://witness.test", keys: [hex], next }, v.statements);
      expect(h.conflict === undefined && h.applied.length === v.statements.length, v.name).toBe(v.accept);
    }
  });

  it("the next one must go on from the one before: hash, time and batches", () => {
    const b1 = batch(1, null, k1, at(1));
    const b2 = batch(2, b1, k1, at(2));
    const a = hand(k1, k2, k3, { last: b2 });
    const ok = { previous: a, effective: at(200), last: b2 };
    expect(ids(followHandovers(pins(k2, k1), [a, hand(k2, k3, k4, ok)]))).toHaveLength(3);
    for (const o of [{ ...ok, previous: { ...first } }, { ...ok, effective: at(100) }, { ...ok, last: b1 }, { ...ok, last: null }, { ...ok, last: batch(2, null, k1, at(2)) }]) {
      const s = hand(k2, k3, k4, o);
      expect(handoverFault(s, WITNESS)).toBeNull();
      expect(ids(followHandovers(pins(k2, k1), [a, s]))).toHaveLength(2);
    }
  });
});

describe("a newer package", () => {
  const first = hand(k1, k2, k3, { reason: "key_stolen" });
  const second = hand(k2, k3, k4, { previous: first, effective: at(200) });

  it("wins over any handover, and still learns when and why a key ended", () => {
    const other = hand(k1, thief, k4);
    const h = followHandovers(pins(k3, k1, k2), [other, first]);
    expect(ids(h)).toEqual([k1.id, k2.id]);
    expect(h).toMatchObject({ applied: [first], unused: [{ statement: other }], eras: [{ end: { reason: "key_stolen", at: at(100) } }, { from: at(100) }] });
    expect(ids(followHandovers(pins(k3, k1, k2), [first, second]))).toEqual([k1.id, k2.id, k3.id]);
    // Without a statement the keys still hold, and nobody says when the first one ended.
    expect(followHandovers(pins(k3, k1, k2), []).eras[0]!.end).toBeUndefined();
    expect(keyAt(followHandovers(pins(k3, k1, k2), []), at(0)).id).toBe(k2.id);
    // Both keys lost: the release alone brings the next one, and its statement fits then.
    const rescue = hand(k1, k4, k3, { reason: "key_lost" });
    expect(ids(followHandovers(pins(k2, k1), [rescue]))).toEqual([k1.id]);
    expect(followHandovers(pins(k3, k1, k4), [rescue])).toMatchObject({ applied: [rescue], unused: [] });
  });

  it("the later statement says which of two earlier ones is true; without it they are a conflict", () => {
    // Whoever steals key 2 once it is in use can sign the change to it anew.
    const false1 = hand(k1, k2, thief, { reason: "key_lost", effective: at(150) });
    const h = followHandovers(pins(k3, k1, k2), [false1, first, second]);
    expect(h.conflict).toBeUndefined();
    expect(h.applied).toEqual([first, second]);
    expect(followHandovers(pins(k4, k1, k2, k3), [false1, first, second]).applied).toEqual([first, second]);
    expect(followHandovers(pins(k3, k1, k2), [false1, first]).conflict!.statements).toHaveLength(2);
    expect(followHandovers(pins(k3, k1, k2), [false1, second]).applied).toEqual([second]);
  });

  it("KNOWN LIMIT: older pins that are shown only the thief's statements follow them", () => {
    const false1 = hand(k1, k2, thief, { reason: "key_lost", effective: at(150) });
    expect(ids(followHandovers(pins(k2, k1), [false1, hand(k2, thief, k4, { previous: false1, effective: at(160) })]))).toContain(thief.id);
    // Seeing the true one once is enough to stop.
    expect(followHandovers(pins(k2, k1), [false1, first]).conflict).toBeDefined();
  });
});

describe("receipts under an old key", () => {
  const log = new SealedLog();
  for (let i = 1; i <= 9; i++) log.add(`entry ${i}`);
  const a = receipt(log, 1, null, k1, at(10));
  const b = receipt(log, 2, a, k1, at(20));
  const c = receipt(log, 3, b, k1, at(30));
  const late = receipt(log, 4, c, k1, at(101)); // one minute after the change
  const d = receipt(log, 5, late, k2, at(120));
  const forged = receipt(log, 7, null, k1, at(5)); // the thief's, dated in January
  const none: Strings[] = [];
  const names = (rs: { receipt: WitnessReceipt }[]): string[] => rs.map((x) => x.receipt["count"]!).sort();
  const counted = (rs: WitnessReceipt[]): string[] => rs.map((r) => r["count"]!).sort();
  const judge = (reason: HandoverReason, rs: WitnessReceipt[], proofs: InBatch[] = [], list = none, last: Strings | null = null) =>
    judgeReceipts(followHandovers(pins(k2, k1), [hand(k1, k2, k3, { reason, last })]), rs, proofs, list);

  it("without any change all of the one key's count, and another key's can't be used", () => {
    const j = judgeReceipts(followHandovers(pins(k2, k1), []), [a, b, c, a, d]);
    expect(counted(j.good)).toEqual(["1", "2", "3"]);
    expect(names(j.unusable)).toEqual(["5"]);
    expect(j.unusable[0]!.why).toContain("isn't known here (\"witness_test_2\")");
  });

  it("after a planned change or a lost key they count when dated before it", () => {
    for (const reason of ["planned", "key_lost"] as const) {
      const j = judge(reason, [a, b, c, late]);
      expect(counted(j.good)).toEqual(["1", "2", "3"]);
      expect(j.setAside).toEqual([{ receipt: late, why: `it was signed under witness_test_1 after ${at(100)}, when another key had taken over` }]);
      expect(j.unusable).toEqual([]);
    }
  });

  it("an honest one from a moment too late counts once a receipt that counts names it", () => {
    expect(counted(judge("planned", [a, b, c, late, d]).good)).toEqual(["1", "2", "3", "4", "5"]);
  });

  it("after a theft the date shows nothing: the backdated receipt is set aside and the check goes on", () => {
    const j = judge("key_stolen", [a, b, c, late, d, forged]);
    // Receipt 5 under the new key names 4, which names 3, and so on.
    expect(counted(j.good)).toEqual(["1", "2", "3", "4", "5"]);
    expect(names(j.setAside)).toEqual(["7"]);
    expect(j.setAside[0]!.why).toContain("was stolen, and neither a batch nor a later receipt vouches for it");
    // With one missing in between, nothing shows that the earlier ones are honest.
    expect(counted(judge("key_stolen", [a, b, d, forged]).good)).toEqual(["5"]);
    expect(counted(judge("key_stolen", [a, b, c]).good)).toEqual([]);
  });

  it("a stolen key's receipt counts in a batch of the chain up to the last genuine one, or in a later key's", () => {
    const b1 = batch(1, null, k1, at(15));
    const b2 = batch(2, b1, k1, at(35));
    const b3 = batch(3, b2, k2, at(130));
    const inB = (r: WitnessReceipt, s: Strings): InBatch => ({ receipt: objectHash(r), batch: s });
    expect(counted(judge("key_stolen", [a, c], [inB(a, b1)], [b1, b2], b2).good)).toEqual(["1"]);
    expect(counted(judge("key_stolen", [c], [inB(c, b2)], none, b2).good)).toEqual(["3"]);
    // The statements in between show that batch 1 belongs to the chain.
    expect(counted(judge("key_stolen", [a], [inB(a, b1)], none, b2).good)).toEqual([]);
    expect(counted(judge("key_stolen", [late], [inB(late, b3)], none, b2).good)).toEqual(["4"]);
    // The review's attack: the thief makes a batch too, dated before the change.
    const own = batch(3, b2, k1, at(5));
    const j = judge("key_stolen", [forged], [inB(forged, own)], [b1, b2, own], b2);
    expect(counted(j.good)).toEqual([]);
    expect(names(j.setAside)).toEqual(["7"]);
    // A batch that only says that it is from the new key.
    const says = { ...own, public_key_id: k2.id };
    expect(counted(judge("key_stolen", [forged], [inB(forged, says)], none, b2).good)).toEqual([]);
    // Something else that the new key signed isn't a batch.
    const notBatch = resign({ ...b3, type: "witness.checkpoint/1" }, k2.key) as Strings;
    expect(counted(judge("key_stolen", [forged], [inB(forged, notBatch)], none, b2).good)).toEqual([]);
  });

  it("one under the new key and dated before it was in use is set aside", () => {
    const early = receipt(log, 6, d, k2, at(99));
    expect(judge("planned", [early]).setAside[0]!.why).toBe("it is dated before witness_test_2 was in use");
  });

  it("two thefts: a receipt under the second stolen key vouches only when it counts itself", () => {
    const h1 = hand(k1, k2, k3, { reason: "key_stolen" });
    const h2 = hand(k2, k3, k4, { reason: "key_stolen", previous: h1, effective: at(200) });
    const h = followHandovers(pins(k2, k1), [h1, h2]);
    expect(counted(judgeReceipts(h, [a, b, c, late, d]).good)).toEqual([]);
    const e = receipt(log, 6, d, k3, at(210));
    expect(counted(judgeReceipts(h, [a, b, c, late, d, e]).good)).toEqual(["1", "2", "3", "4", "5", "6"]);
  });

  it("one that was altered, or is another witness's, can't be used", () => {
    for (const { what, v } of mutations(a)) expect(judge("planned", [v as WitnessReceipt]).good, what).toEqual([]);
    expect(judge("planned", [receipt(log, 1, null, k1, at(1), { witness: "other.test" })]).unusable[0]!.why).toBe("it is not a receipt of this witness");
  });
});

describe("the batches across a change of key", () => {
  const b1 = batch(1, null, k1, at(15));
  const b2 = batch(2, b1, k1, at(35));
  const b3 = batch(3, b2, k2, at(130));
  const h = followHandovers(pins(k2, k1), [hand(k1, k2, k3, { last: b2 })]);

  it("each number belongs to one key, and the last one is the one named", () => {
    for (const s of [b1, b2, b3]) expect(batchKeyFault(h, s)).toBeNull();
    expect(batchKeyFault(h, batch(3, b2, k1, at(40)))).toBe("batch 3 was signed under \"witness_test_1\", not under the witness's key for it");
    expect(batchKeyFault(h, batch(2, b1, k2, at(130)))).toContain('batch 2 was signed under "witness_test_2"');
    expect(batchKeyFault(h, batch(2, b1, k1, at(36)))).toBe("batch 2 is not the one that the witness named as the last under witness_test_1");
    expect(batchKeyFault(h, { ...b3, receipts: "2" })).toBe("the signature on batch 3 does not verify");
  });

  it("a key that signed no batch has none, and without a statement each pinned key may be right", () => {
    const twice = followHandovers(pins(k2, k1), [...h.applied, hand(k2, k3, k4, { previous: h.applied[0]!, effective: at(200), last: b2 })]);
    expect(ids(twice)).toHaveLength(3);
    expect(batchKeyFault(twice, batch(3, b2, k3, at(210)))).toBeNull();
    expect(batchKeyFault(twice, b3)).toContain("not under the witness's key for it");
    const open = followHandovers(pins(k3, k1, k2), []);
    for (const s of [b1, b2, b3]) expect(batchKeyFault(open, s)).toBeNull();
    expect(batchKeyFault(open, batch(3, b2, k3, at(1)))).not.toBeNull();
  });
});

describe("what a release needs", () => {
  const ROOT = resolve(import.meta.dirname, "..");
  const tmp = mkdtempSync(join(tmpdir(), "wnk-"));
  afterAll(() => rmSync(tmp, { recursive: true, force: true }));
  const node = (...args: string[]) => spawnSync(process.execPath, args, { encoding: "utf8", cwd: tmp });

  it("the pins: a key of its own and a pledge for the next", () => {
    expect(pinFaults(pins(k2, k1))).toEqual([]);
    expect(pinFaults(pins(k3, k1, k2))).toEqual([]);
    const says = (p: PinnedWitness): string => pinFaults(p).join(" ");
    expect(pinFaults(pins(null))).toHaveLength(2);
    expect(says(pins(k2))).toContain("no key is pinned");
    expect(says(pins(null, k1))).toContain("no next key is pledged");
    expect(says(pins(k1, k1))).toContain("already in use");
    expect(says(pins(k2, k1, k1))).toContain("pinned twice");
    expect(says({ ...pins(k2), keys: [{ id: "witness_2026_v1", hex: OTEL_WITNESS_PINNED_HEX }] })).toContain("used for nothing else");
    expect(says({ ...pins(k2), keys: [{ ...pin(k1), id: "key_2026_v1" }] })).toContain("used for nothing else");
    expect(says({ ...pins(k2), keys: [{ id: "x", hex: "" }] })).toContain("malformed");
    expect(says({ ...pins(k2, k1), next: "x" })).toContain("the pledge is not");
  });

  it("the check refuses a build without them, one line for each, and passes one that has them", () => {
    const build = (p: PinnedWitness): string => {
      const root = mkdtempSync(join(tmp, "b-"));
      mkdirSync(join(root, "dist", "witness-log"), { recursive: true });
      writeFileSync(join(root, "package.json"), '{"type":"module"}');
      writeFileSync(join(root, "dist", "witness-log", "pins.js"), `export const HEADLESS_ORACLE = ${JSON.stringify(p)};\nexport const pinFaults = (p) => [...(p.keys.length ? [] : ["no key"]), ...(p.next ? [] : ["no pledge"])];\n`);
      return root;
    };
    const run = (root: string) => node(join(ROOT, "scripts", "check-witness-pins.mjs"), root);
    expect(run(build(pins(null)))).toMatchObject({ status: 1, stderr: "Not ready to publish: no key.\nNot ready to publish: no pledge.\n" });
    expect(run(build(pins(k2, k1)))).toMatchObject({ status: 0, stderr: "" });
    expect(run(tmp)).toMatchObject({ status: 1, stderr: "Not ready to publish: dist/witness-log/pins.js (missing).\n" });
  }, 30_000);

  it("the release workflow runs it before it uploads the package, and the release gate runs it for a package to publish", () => {
    const flow = readFileSync(join(ROOT, ".github", "workflows", "release.yml"), "utf8");
    const check = flow.indexOf("run: node scripts/check-witness-pins.mjs");
    expect(check).toBeGreaterThan(flow.indexOf("run: npm run build"));
    expect(check).toBeLessThan(flow.indexOf("upload-artifact"));
    expect(readFileSync(join(ROOT, "scripts", "release-gate.mjs"), "utf8")).toMatch(/source\.mode !== "registry"\) \{\n\s+const pins = await pinFindings\(installed\);/);
  });

  it("the next key is made outside git, printed only as its hash, and never replaced", () => {
    const script = join(ROOT, "scripts", "witness-next-key.mjs");
    const out = join(tmp, "safe", "place");
    const r = node(script, "--out", out);
    expect(r).toMatchObject({ status: 0, stderr: "" });
    const path = join(out, "witness-next-key.private.json");
    const doc = JSON.parse(readFileSync(path, "utf8")) as { public_key: string; jwk: { d: string } };
    expect(r.stdout).toBe(`${keyHash(doc.public_key)}\n`);
    expect(pinFaults({ ...pins(null, k1), next: r.stdout.trim() })).toEqual([]);
    if (process.platform !== "win32") expect(statSync(path).mode & 0o777).toBe(0o600);
    expect(node(script, "--out", out)).toMatchObject({ status: 2, stdout: "" });
    expect(JSON.parse(readFileSync(path, "utf8"))).toEqual(doc);

    const repo = join(tmp, "repo");
    mkdirSync(join(repo, ".git"), { recursive: true });
    symlinkSync(repo, join(tmp, "link"));
    for (const inside of [repo, join(repo, "new", "folder"), join(tmp, "link", "new")]) {
      const no = node(script, "--out", inside);
      expect(no).toMatchObject({ status: 2, stdout: "" });
      expect(no.stderr).toContain("inside a git repository");
    }
    expect(node(script)).toMatchObject({ status: 2, stdout: "" });
  }, 30_000);

  it("the next key goes onto two sticks at once, in the form that the service takes, or nothing is made", () => {
    const script = join(ROOT, "scripts", "witness-next-key.mjs");
    const [one, two] = [join(tmp, "one"), join(tmp, "two")];
    const file = "witness-next-key.private.json";
    const r = node(script, "--out", one, "--out", two);
    expect(r).toMatchObject({ status: 0, stderr: "" });
    const text = readFileSync(join(one, file), "utf8");
    expect(readFileSync(join(two, file), "utf8")).toBe(text);
    const doc = JSON.parse(text) as { public_key: string; private_key_hex: string; jwk: { d: string; x: string } };
    expect(doc.private_key_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(Buffer.from(doc.jwk.d, "base64url").toString("hex")).toBe(doc.private_key_hex);
    // A key made from those 64 characters alone has the public half that was pledged.
    const made = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(doc.private_key_hex, "hex")]), format: "der", type: "pkcs8" });
    expect(r.stdout).toBe(`${keyHash(keyHex(made))}\n`);
    expect(r.stdout + r.stderr).not.toContain(doc.private_key_hex);

    // One of the two is taken, or can't be used, or they are one: nothing is written anywhere.
    const three = join(tmp, "three");
    writeFileSync(join(tmp, "a file"), "");
    for (const [a, b] of [[three, one], [one, three], [three, three], [three, join(tmp, "one", "..", "three")], [join(tmp, "a file", "x"), three]] as const) {
      expect(node(script, "--out", a, "--out", b)).toMatchObject({ status: 2, stdout: "" });
      expect(existsSync(join(three, file))).toBe(false);
    }
    // The second place fails only when it is written to: the first copy is named, to be deleted.
    const late = node(script, "--out", three, "--out", join(tmp, "a file", "x"));
    expect(late).toMatchObject({ status: 2, stdout: "" });
    expect(late.stderr).toContain(`Delete ${JSON.stringify(join(three, file)).slice(1, -1)} and begin again`);
    for (const bad of [["--out"], ["--out", one, "--out"], ["--out", "--out"], ["--out", one, "--out", two, "--out", three], ["--to", three]]) expect(node(script, ...bad)).toMatchObject({ status: 2, stdout: "" });
  }, 30_000);
});
