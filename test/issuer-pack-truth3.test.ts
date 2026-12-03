// Truth fixes 3 (2026-12-03), rulings R1, R2, R3, R5 and R7: a member under a
// folder that differs from chains/, witness/, instructions/ or keys/ only by
// case or Unicode normalization fails (R1); the alias key lowers first, so the
// small and capital sharp s are one name (R2); a witness sidecar the pack
// carries without the witness key is NOT-VERIFIED and is never called absent
// (R3); a manifest that lists one path twice fails (R5); a manifest with no
// members list fails (R7). Keys are made in memory. No pack file is written:
// every check runs on bytes in memory.

import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { checkIssuerPack, type PackCheck } from "../src/issuer/pack.js";
import { quoteName, readZip, writeZip } from "../src/issuer/zip.js";
import { jcs } from "../src/vendor/recorder/index.js";
import { cleanupTmpDir } from "./helpers.js";
import { buildFixture, bytesOf, jsonOf, newKey, NOW, publicJwkOf, resign, type Fixture, type Obj } from "./issuer-pack-fixture.js";

const WRITER_OK = /^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/;

let good: Fixture;
beforeAll(async () => {
  good = await buildFixture();
}, 120_000);
afterAll(() => {
  if (good !== undefined) cleanupTmpDir(good.root);
});

const nonPass = (c: PackCheck) => c.checks.filter((k) => k.state !== "PASS");
const last = (lines: string[]) => lines[lines.length - 1];
const chainOf = (zip: Buffer) => [...readZip(zip).keys()].filter((k) => /^chains\/[0-9a-f]{32}\.jsonl$/.test(k));
const sessionOf = (chain: string) => chain.slice("chains/".length, -".jsonl".length);

// A zip with these members; every name writeZip would refuse is written under
// a same-length placeholder that must occur exactly twice (local header and
// central directory), then patched byte for byte. The CRC covers the data only.
// (The same helper as test/issuer-pack-hardening.test.ts, copied, not imported.)
function craftZip(entries: [string, Buffer][]): Buffer {
  const patches: { ph: Buffer; name: Buffer }[] = [];
  const list = entries.map(([name, data], i) => {
    if (WRITER_OK.test(name) && !name.split("/").some((s) => s === "." || s === "..")) return { path: name, data };
    const len = Buffer.byteLength(name, "utf8");
    const tag = `Ph${i}Z`;
    expect([name, len >= tag.length]).toEqual([name, true]);
    const ph = (tag + "Q".repeat(len)).slice(0, len);
    patches.push({ ph: Buffer.from(ph, "utf8"), name: Buffer.from(name, "utf8") });
    return { path: ph, data };
  });
  const zip = writeZip(list, new Date(NOW));
  const out = Buffer.from(zip);
  for (const { ph, name } of patches) {
    const at: number[] = [];
    for (let i = zip.indexOf(ph); i !== -1; i = zip.indexOf(ph, i + 1)) at.push(i);
    expect([ph.toString("utf8"), at.length]).toEqual([ph.toString("utf8"), 2]);
    for (const i of at) name.copy(out, i);
  }
  return out;
}

// The fixture pack with MANIFEST.json replaced by `manifestBytes`, not re-signed.
function withManifest(manifestBytes: Buffer): Buffer {
  const z = readZip(good.zip);
  z.set("MANIFEST.json", manifestBytes);
  return writeZip([...z.entries()].map(([path, data]) => ({ path, data })), new Date(NOW));
}

// The fixture pack re-signed with `add` set as members and listed in the manifest.
function withMembers(add: Record<string, Buffer>): Buffer {
  return resign(good.zip, good.provider.priv, (z, m) => {
    for (const [p, b] of Object.entries(add)) {
      z.set(p, b);
      (m["members"] as Obj[]).push({ path: p });
    }
  });
}

// The non-PASS entries must be exactly `expected`, so no test passes for another reason.
async function expectOnly(zip: Buffer, expected: { id: string; state: string; message: string }[], verdict: "FAIL" | "NOT-VERIFIED" = "FAIL"): Promise<PackCheck> {
  const c = await checkIssuerPack(zip);
  expect(nonPass(c)).toEqual(expected);
  expect([c.verdict, c.ok, last(c.lines)]).toEqual([verdict, false, `VERDICT ${verdict}`]);
  return c;
}

const folderFail = (name: string, folder: string) => ({
  id: "member-names",
  state: "FAIL",
  message: `${quoteName(name)}: a member under a folder that differs from ${folder} only by case or Unicode normalization`,
});

describe("TF3 R1 issuer-pack check: a folder spelled by another case", () => {
  it("TF3-R1-01 a member under Chains/ whose bytes do not verify fails the pack", async () => {
    // Control: the fixture, whose folders are spelled exactly, has no non-PASS entry.
    expect(nonPass(await checkIssuerPack(good.zip))).toEqual([]);
    const own = chainOf(good.zip).map(sessionOf);
    let hex = randomBytes(16).toString("hex");
    while (own.includes(hex)) hex = randomBytes(16).toString("hex");
    const name = `Chains/${hex}.jsonl`;
    await expectOnly(withMembers({ [name]: Buffer.from("this does not verify\n") }), [folderFail(name, "chains/")]);
  });

  it("TF3-R1-02 a member under Witness/ fails the pack", async () => {
    await expectOnly(withMembers({ "Witness/notes.txt": Buffer.from("notes\n") }), [folderFail("Witness/notes.txt", "witness/")]);
  });

  it("TF3-R1-03 a member under INSTRUCTIONS/ fails the pack", async () => {
    await expectOnly(withMembers({ "INSTRUCTIONS/x": Buffer.from("{}\n") }), [folderFail("INSTRUCTIONS/x", "instructions/")]);
  });

  it("TF3-R1-04 a member under Keys/ fails the pack", async () => {
    await expectOnly(withMembers({ "Keys/x": Buffer.from("{}\n") }), [folderFail("Keys/x", "keys/")]);
  });
});

describe("TF3 R2 issuer-pack check: the alias key lowers first", () => {
  it("TF3-R2-01 a zip holding both the small and the capital sharp s is refused", async () => {
    const small = "\u00df.txt";
    const capital = "\u1e9e.txt";
    // Control: upper-then-lower keeps the two apart (the key before R2);
    // lower-upper-lower folds them to one.
    expect([small.toUpperCase().toLowerCase() === capital.toUpperCase().toLowerCase(), small.toLowerCase().toUpperCase().toLowerCase() === capital.toLowerCase().toUpperCase().toLowerCase()]).toEqual([false, true]);
    const zip = craftZip([
      [small, Buffer.from("1")],
      [capital, Buffer.from("2")],
    ]);
    await expectOnly(zip, [
      { id: "member-names", state: "FAIL", message: `unsafe member name ${quoteName(capital)}: differs from ${quoteName(small)} only by case, Unicode normalization or a ::$DATA suffix; nothing was written to disk` },
    ]);
  });
});

describe("TF3 R3 issuer-pack check: a witness sidecar the pack cannot check", () => {
  const ABSENT = " (no witness sidecar in the pack)";
  async function notChecked(add: (session: string) => Record<string, Buffer>, missing: string): Promise<void> {
    const [chain] = chainOf(good.zip);
    const session = sessionOf(chain!);
    // Control: with no sidecar in the pack, the chain keeps today's PASS line.
    const plain = (await checkIssuerPack(good.zip)).checks.filter((k) => k.id === "chain");
    expect(plain.map((k) => [k.state, k.message.endsWith(ABSENT)])).toEqual([["PASS", true]]);
    const chainText = plain[0]!.message.slice(0, -ABSENT.length);
    const sidecar = `witness/${session}.witness.ndjson`;
    const c = await expectOnly(
      withMembers(add(session)),
      [{ id: "chain", state: "NOT-VERIFIED", message: `${chainText}; witness sidecar ${quoteName(sidecar)} is in the pack but was not checked, because the witness key is not in the pack (missing ${missing})` }],
      "NOT-VERIFIED",
    );
    expect(c.lines.filter((l) => l.includes("no witness sidecar"))).toEqual([]);
    expect(c.lines.filter((l) => l.startsWith("NOT-VERIFIED ") && l.includes("was not checked"))).toHaveLength(1);
  }

  it("TF3-R3-01 a sidecar with no witness key member is NOT-VERIFIED and says it was not checked", async () => {
    await notChecked((s) => ({ [`witness/${s}.witness.ndjson`]: Buffer.from("this is not a sidecar\n") }), "witness/witness-key.json and witness/witness-key.jwk");
  });

  it("TF3-R3-02 a sidecar with only witness/witness-key.jwk is NOT-VERIFIED and says it was not checked", async () => {
    await notChecked(
      (s) => ({ [`witness/${s}.witness.ndjson`]: Buffer.from("this is not a sidecar\n"), "witness/witness-key.jwk": bytesOf(publicJwkOf(newKey())) }),
      "witness/witness-key.json",
    );
  });
});

describe("TF3 R5 issuer-pack check: a path listed twice", () => {
  it("TF3-R5-01 a manifest that lists one path twice fails and prints no member count", async () => {
    const listed = jsonOf(readZip(good.zip).get("MANIFEST.json")!)["members"] as Obj[];
    const n = listed.length;
    const first = listed.findIndex((m) => m["path"] === "pack.json");
    expect(first).toBeGreaterThanOrEqual(0);
    // Control: the fixture prints its own count.
    expect((await checkIssuerPack(good.zip)).lines).toContain(`OK ${n} members match the manifest`);
    const zip = resign(good.zip, good.provider.priv, (_z, m) => {
      (m["members"] as Obj[]).push({ path: "pack.json" });
    });
    const c = await expectOnly(zip, [{ id: "manifest", state: "FAIL", message: `MANIFEST.json members[${n}].path ${quoteName("pack.json")} is already listed at members[${first}]` }]);
    expect(c.lines.filter((l) => l.includes("members match the manifest"))).toEqual([]);
    expect(c.lines.filter((l) => l.includes(`${n + 1} members`))).toEqual([]);
  });
});

describe("TF3 R7 issuer-pack check: a manifest with no members list", () => {
  const notList = [{ id: "manifest", state: "FAIL", message: "MANIFEST.json members is not a list" }];

  it("TF3-R7-01 a MANIFEST.json that is {} fails: members is not a list", async () => {
    await expectOnly(withManifest(Buffer.from("{}")), notList);
  });

  it("TF3-R7-02 a MANIFEST.json without members fails: members is not a list", async () => {
    const manifest = jsonOf(readZip(good.zip).get("MANIFEST.json")!);
    delete manifest["members"];
    expect(Object.keys(manifest).length).toBeGreaterThan(0);
    await expectOnly(withManifest(Buffer.from(jcs(manifest), "utf8")), notList);
  });
});
