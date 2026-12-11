// The issuer-pack checker reads witness/<session>.receipts.json and checks it
// against its chain under the witness key the pack carries, and checks that
// witness/witness-key.json and witness/witness-key.jwk name the same key. Before
// this fix the receipts file was only matched to a chain by name and never read,
// so any content (a junk file, an empty file, receipts signed by another key)
// gave VERDICT OK, and the two key files were never compared.
//
// Keys are made in memory. Every pack here is the fixture pack with witness
// members added and the manifest re-signed by the fixture's own provider key,
// so the manifest, its signature and the instruction all pass and only the
// witness members decide the result.

import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { checkIssuerPack, type PackCheck } from "../src/issuer/pack.js";
import { quoteName, readZip } from "../src/issuer/zip.js";
import { contentOf, entryHashOfCanonical, jcsBytes, parseChainJsonl } from "../src/vendor/recorder/index.js";
import { cleanupTmpDir, runCli } from "./helpers.js";
import { buildFixture, bytesOf, resign, type Fixture } from "./issuer-pack-fixture.js";
import { signWitnessReceipt } from "./witness-stub.js";

const CLI_TIMEOUT = 60_000;
const WITNESS_NAME = "stub.invalid";
const KEY_ID = "key_test_v1";

let good: Fixture;
beforeAll(async () => {
  good = await buildFixture();
}, 120_000);
afterAll(() => {
  if (good !== undefined) cleanupTmpDir(good.root);
});

interface WitnessKey {
  priv: KeyObject;
  hex: string;
  x: string;
}
function witnessKey(): WitnessKey {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const x = (publicKey.export({ format: "jwk" }) as { x: string }).x;
  return { priv: privateKey, hex: Buffer.from(x, "base64url").toString("hex"), x };
}

// The one chain the fixture carries: its member name, session, kid and the
// entry hash of each record.
function chainOf(zip: Buffer): { member: string; session: string; kid: string; hashes: string[] } {
  const z = readZip(zip);
  const members = [...z.keys()].filter((k) => /^chains\/[0-9a-f]{32}\.jsonl$/.test(k));
  expect(members).toHaveLength(1);
  const member = members[0]!;
  const { records } = parseChainJsonl(z.get(member)!.toString("utf8"));
  return {
    member,
    session: member.slice("chains/".length, -".jsonl".length),
    kid: records[0]!.kid,
    hashes: records.map((r) => entryHashOfCanonical(jcsBytes(contentOf(r)))),
  };
}

// Receipts a witness signed with `key` for every count of the chain.
function receiptsFor(zip: Buffer, key: WitnessKey, edit: (fields: Record<string, string>) => void = () => {}): Record<string, string>[] {
  const c = chainOf(zip);
  return c.hashes.map((h, i) => {
    const fields: Record<string, string> = {
      type: "witness.checkpoint/1",
      witness: WITNESS_NAME,
      received_at: `2026-11-05T12:00:0${i}.000Z`,
      kid: c.kid,
      session_id: c.session,
      count: String(i + 1),
      last_entry_hash: h,
      fork: "false",
      public_key_id: KEY_ID,
    };
    edit(fields);
    return signWitnessReceipt(fields, key.priv);
  });
}

const keyMembers = (key: WitnessKey, json: Record<string, unknown> = {}): Record<string, Buffer> => ({
  "witness/witness-key.jwk": bytesOf({ kty: "OKP", crv: "Ed25519", x: key.x, kid: KEY_ID }),
  "witness/witness-key.json": bytesOf({ public_key_hex: key.hex, public_key_id: KEY_ID, witness_name: WITNESS_NAME, ...json }),
});

// The fixture pack with `add` set as members (a null value deletes one), the
// manifest updated and re-signed by the fixture's provider key.
function withMembers(add: Record<string, Buffer | null>): Buffer {
  return resign(good.zip, good.provider.priv, (z, manifest) => {
    for (const [p, b] of Object.entries(add)) {
      if (b === null) {
        z.delete(p);
        continue;
      }
      z.set(p, b);
      const listed = manifest["members"] as { path: string }[];
      if (!listed.some((m) => m.path === p)) listed.push({ path: p });
    }
  });
}

const receiptsMember = (zip: Buffer) => `witness/${chainOf(zip).session}.receipts.json`;
const sidecarMember = (zip: Buffer) => `witness/${chainOf(zip).session}.witness.ndjson`;
const last = (lines: string[]) => lines[lines.length - 1];
const chainLines = (c: PackCheck) => c.checks.filter((k) => k.id === "chain");
const otherNonPass = (c: PackCheck) => c.checks.filter((k) => k.state !== "PASS" && k.id !== "chain" && k.id !== "witness-key");

async function expectFail(zip: Buffer, chainState: "FAIL" | "NOT-VERIFIED", chainMessage: RegExp): Promise<PackCheck> {
  const c = await checkIssuerPack(zip);
  expect(otherNonPass(c)).toEqual([]);
  expect(chainLines(c).map((k) => k.state)).toContain(chainState);
  expect(chainLines(c).filter((k) => k.state === chainState).map((k) => k.message).some((m) => chainMessage.test(m))).toBe(true);
  expect([c.verdict, c.ok, last(c.lines)]).toEqual(["FAIL", false, "VERDICT FAIL"]);
  return c;
}

describe("issuer-pack check: witness/<session>.receipts.json is read and checked", () => {
  it("WR-01 receipts signed by the pack's witness key for the chain pass, and the line says what was witnessed", async () => {
    const key = witnessKey();
    const zip = withMembers({ [receiptsMember(good.zip)]: bytesOf(receiptsFor(good.zip, key)), ...keyMembers(key) });
    const c = await checkIssuerPack(zip);
    expect(c.checks.filter((k) => k.state !== "PASS")).toEqual([]);
    const n = chainOf(good.zip).hashes.length;
    expect(chainLines(c)).toHaveLength(1);
    expect(chainLines(c)[0]!.message).toContain(`WITNESSED through count ${n}`);
    expect(chainLines(c)[0]!.message).toContain(`witness key ${key.hex}`);
    expect(chainLines(c)[0]!.message).toContain(quoteName(receiptsMember(good.zip)));
    expect(c.checks.filter((k) => k.id === "witness-key").map((k) => k.state)).toEqual(["PASS"]);
    expect([c.verdict, c.ok, last(c.lines)]).toEqual(["OK", true, "VERDICT OK"]);
  });

  it("WR-02 a receipts file of junk text fails", async () => {
    const key = witnessKey();
    await expectFail(withMembers({ [receiptsMember(good.zip)]: Buffer.from("this is not a receipts file\n"), ...keyMembers(key) }), "FAIL", /does not read as JSON/);
  });

  it("WR-03 an empty receipts file (0 bytes) fails", async () => {
    const key = witnessKey();
    await expectFail(withMembers({ [receiptsMember(good.zip)]: Buffer.alloc(0), ...keyMembers(key) }), "FAIL", /does not read as JSON/);
  });

  it("WR-04 a receipts file that is JSON but not a list fails", async () => {
    const key = witnessKey();
    for (const junk of [{ receipts: [] }, "receipts", 42, null]) {
      await expectFail(withMembers({ [receiptsMember(good.zip)]: bytesOf(junk), ...keyMembers(key) }), "FAIL", /is not a JSON list of witness receipts/);
    }
  });

  it("WR-05 an empty list of receipts fails: it witnesses nothing", async () => {
    const key = witnessKey();
    await expectFail(withMembers({ [receiptsMember(good.zip)]: bytesOf([]), ...keyMembers(key) }), "FAIL", /NO WITNESS/);
  });

  it("WR-06 a list of junk entries fails", async () => {
    const key = witnessKey();
    await expectFail(withMembers({ [receiptsMember(good.zip)]: bytesOf([1, "two", { three: 3 }]), ...keyMembers(key) }), "FAIL", /UNVERIFIABLE/);
  });

  it("WR-07 receipts signed by another key under the pack's key id fail as TAMPERED", async () => {
    const key = witnessKey();
    const other = witnessKey();
    await expectFail(withMembers({ [receiptsMember(good.zip)]: bytesOf(receiptsFor(good.zip, other)), ...keyMembers(key) }), "FAIL", /TAMPERED — witness receipt at count 1 invalid/);
  });

  it("WR-08 receipts naming another key id fail as a key mismatch", async () => {
    const key = witnessKey();
    const other = witnessKey();
    const zip = withMembers({ [receiptsMember(good.zip)]: bytesOf(receiptsFor(good.zip, other, (f) => (f["public_key_id"] = "key_other"))), ...keyMembers(key) });
    await expectFail(zip, "FAIL", /UNVERIFIABLE — witness key mismatch at count 1/);
  });

  it("WR-09 genuine receipts with one changed after signing fail", async () => {
    const key = witnessKey();
    const rs = receiptsFor(good.zip, key);
    rs[0]!["received_at"] = "2020-01-01T00:00:00.000Z";
    await expectFail(withMembers({ [receiptsMember(good.zip)]: bytesOf(rs), ...keyMembers(key) }), "FAIL", /TAMPERED — witness receipt at count 1 invalid/);
  });

  it("WR-10 receipts signed by the right key for another chain's hashes fail", async () => {
    const key = witnessKey();
    const rs = receiptsFor(good.zip, key, (f) => (f["last_entry_hash"] = `sha256:${"0".repeat(64)}`));
    await expectFail(withMembers({ [receiptsMember(good.zip)]: bytesOf(rs), ...keyMembers(key) }), "FAIL", /last_entry_hash mismatch/);
  });

  it("WR-11 receipts for another witness name fail", async () => {
    const key = witnessKey();
    const rs = receiptsFor(good.zip, key, (f) => (f["witness"] = "someone-else.example"));
    await expectFail(withMembers({ [receiptsMember(good.zip)]: bytesOf(rs), ...keyMembers(key) }), "FAIL", /TAMPERED/);
  });

  it("WR-12 a receipts file with no witness key in the pack is NOT-VERIFIED, never OK, and says it was not checked", async () => {
    const key = witnessKey();
    const p = receiptsMember(good.zip);
    const c = await checkIssuerPack(withMembers({ [p]: bytesOf(receiptsFor(good.zip, key)) }));
    expect(c.checks.filter((k) => k.state !== "PASS")).toEqual([
      { id: "chain", state: "NOT-VERIFIED", message: expect.stringContaining(`witness receipts ${quoteName(p)} is in the pack but was not checked, because the witness key is not in the pack (missing witness/witness-key.json and witness/witness-key.jwk)`) },
    ]);
    expect(c.lines.filter((l) => l.includes("no witness sidecar"))).toEqual([]);
    expect([c.verdict, c.ok, last(c.lines)]).toEqual(["NOT-VERIFIED", false, "VERDICT NOT-VERIFIED"]);
  });

  it("WR-13 the CLI exits 1 with VERDICT FAIL for a junk receipts file, and 0 with VERDICT OK for a genuine one", { timeout: 3 * CLI_TIMEOUT }, async () => {
    const key = witnessKey();
    const junk = withMembers({ [receiptsMember(good.zip)]: Buffer.from("garbage"), ...keyMembers(key) });
    const genuine = withMembers({ [receiptsMember(good.zip)]: bytesOf(receiptsFor(good.zip, key)), ...keyMembers(key) });
    const run = (zip: Buffer, name: string) => {
      const p = join(good.root, name);
      writeFileSync(p, zip);
      const r = runCli(["issuer-pack-check", p], { timeoutMs: CLI_TIMEOUT });
      return [r.status, r.stdout.trimEnd().split("\n").pop()];
    };
    expect(run(junk, "wr-13-junk.zip")).toEqual([1, "VERDICT FAIL"]);
    expect(run(genuine, "wr-13-genuine.zip")).toEqual([0, "VERDICT OK"]);
  });
});

describe("issuer-pack check: the two witness key files name one key", () => {
  it("WK-01 public_key_hex that names another key than witness-key.jwk fails, and no witness evidence is checked under either", async () => {
    const key = witnessKey();
    const other = witnessKey();
    const zip = withMembers({ [receiptsMember(good.zip)]: bytesOf(receiptsFor(good.zip, key)), ...keyMembers(key, { public_key_hex: other.hex }) });
    const c = await checkIssuerPack(zip);
    expect(c.checks.filter((k) => k.id === "witness-key")).toEqual([
      { id: "witness-key", state: "FAIL", message: `witness/witness-key.json public_key_hex ${other.hex} is not the key in witness/witness-key.jwk (${key.hex})` },
    ]);
    expect(chainLines(c).map((k) => k.state)).toEqual(["NOT-VERIFIED"]);
    expect(chainLines(c)[0]!.message).toContain("because the witness key files in the pack do not read or do not agree");
    expect([c.verdict, c.ok, last(c.lines)]).toEqual(["FAIL", false, "VERDICT FAIL"]);
  });

  it("WK-02 public_key_id that differs from the JWK's kid fails", async () => {
    const key = witnessKey();
    const zip = withMembers({ [receiptsMember(good.zip)]: bytesOf(receiptsFor(good.zip, key)), ...keyMembers(key, { public_key_id: "key_other" }) });
    const c = await checkIssuerPack(zip);
    expect(c.checks.filter((k) => k.id === "witness-key")).toEqual([
      { id: "witness-key", state: "FAIL", message: `witness/witness-key.json public_key_id "key_other" is not the kid in witness/witness-key.jwk ("${KEY_ID}")` },
    ]);
    expect(c.verdict).toBe("FAIL");
  });

  it("WK-03 a witness-key.json of junk fails, with or without witness evidence in the pack", async () => {
    const key = witnessKey();
    for (const evidence of [true, false]) {
      const zip = withMembers({
        ...(evidence ? { [receiptsMember(good.zip)]: bytesOf(receiptsFor(good.zip, key)) } : {}),
        ...keyMembers(key),
        "witness/witness-key.json": Buffer.from("garbage"),
      });
      const c = await checkIssuerPack(zip);
      expect(c.checks.filter((k) => k.id === "witness-key").map((k) => [k.state, k.message.startsWith("witness/witness-key.json does not read")])).toEqual([["FAIL", true]]);
      expect(c.verdict).toBe("FAIL");
    }
  });

  it("WK-04 a witness-key.jwk of junk fails", async () => {
    const key = witnessKey();
    const zip = withMembers({ [receiptsMember(good.zip)]: bytesOf(receiptsFor(good.zip, key)), ...keyMembers(key), "witness/witness-key.jwk": Buffer.from("[]") });
    const c = await checkIssuerPack(zip);
    expect(c.checks.filter((k) => k.id === "witness-key").map((k) => [k.state, k.message.startsWith("witness/witness-key.jwk does not read")])).toEqual([["FAIL", true]]);
    expect(c.verdict).toBe("FAIL");
  });

  it("WK-05 a witness_name that is not a string fails", async () => {
    const key = witnessKey();
    const zip = withMembers({ [receiptsMember(good.zip)]: bytesOf(receiptsFor(good.zip, key)), ...keyMembers(key, { witness_name: 7 }) });
    const c = await checkIssuerPack(zip);
    expect(c.checks.filter((k) => k.id === "witness-key").map((k) => k.state)).toEqual(["FAIL"]);
    expect(c.verdict).toBe("FAIL");
  });
});

describe("issuer-pack check: a pack with both a sidecar and a receipts file checks both", () => {
  const sidecarOf = (rs: Record<string, string>[]) =>
    Buffer.from(rs.map((r) => JSON.stringify({ checkpoint: { count: Number(r["count"]) }, witness_receipt: r, witness_error: null })).join("\n") + "\n", "utf8");

  it("WB-01 a genuine sidecar and a genuine receipts file pass, one line each", async () => {
    const key = witnessKey();
    const rs = receiptsFor(good.zip, key);
    const c = await checkIssuerPack(withMembers({ [sidecarMember(good.zip)]: sidecarOf(rs), [receiptsMember(good.zip)]: bytesOf(rs), ...keyMembers(key) }));
    expect(c.checks.filter((k) => k.state !== "PASS")).toEqual([]);
    expect(chainLines(c)).toHaveLength(2);
    expect(c.verdict).toBe("OK");
  });

  it("WB-02 a genuine sidecar does not cover for a junk receipts file", async () => {
    const key = witnessKey();
    const rs = receiptsFor(good.zip, key);
    await expectFail(withMembers({ [sidecarMember(good.zip)]: sidecarOf(rs), [receiptsMember(good.zip)]: Buffer.from("garbage"), ...keyMembers(key) }), "FAIL", /does not read as JSON/);
  });

  it("WB-03 a genuine receipts file does not cover for a junk sidecar", async () => {
    const key = witnessKey();
    const rs = receiptsFor(good.zip, key);
    await expectFail(withMembers({ [sidecarMember(good.zip)]: Buffer.from("garbage\n"), [receiptsMember(good.zip)]: bytesOf(rs), ...keyMembers(key) }), "FAIL", /UNVERIFIABLE/);
  });
});
