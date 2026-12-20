// Truth fixes 2 (2026-12-03): the issuer-pack checker refuses control,
// separator and bidi characters in names and quotes every name it prints
// (B-1); crafted packs give a FAIL result with its VERDICT line, never a
// crash (S1); aliased names, misnamed chains, stray witness members and a
// pack with no chain fail (S2); and the ruled behaviours that had no test (S4,
// N2). Keys are made in memory; pack files go only into this file's temp folder.

import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { checkIssuerPack, type PackCheck } from "../src/issuer/pack.js";
import { quoteName, readZip, unsafeNameReason, writeZip } from "../src/issuer/zip.js";
import { jcs, publicKeyBase64Url } from "../src/vendor/recorder/index.js";
import { cleanupTmpDir, makeTmpDir, runCli } from "./helpers.js";
import { buildFixture, bytesOf, jsonOf, newKey, NOW, publicJwkOf, resign, type Fixture, type Obj } from "./issuer-pack-fixture.js";

const CLI_TIMEOUT = 60_000;
// L-18 widened the usage line with the grant and key history options.
const USAGE =
  "usage: chirindo issuer-pack-check <pack.zip> [--expect-thumbprint <thumbprint>]... [--expect-grant-issuer-thumbprint <thumbprint>]... [--expect-key-history-observer <thumbprint>]... [--key-history-witness-key <hex|jwk-file> [--key-history-witness-name <name>] [--key-history-witness <base-url>]] [--require-grant-key-history] [--json]\n";
// The refused set as the ruling states it, written out here rather than
// imported, so a narrowed set in the code fails these tests.
const REFUSED = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/;
const WRITER_OK = /^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/;

let good: Fixture;
let work: string;
beforeAll(async () => {
  good = await buildFixture();
  work = makeTmpDir("chirindo-truth-hardening-");
}, 120_000);
afterAll(() => {
  if (good !== undefined) cleanupTmpDir(good.root);
  if (work !== undefined) cleanupTmpDir(work);
});

const nonPass = (c: PackCheck) => c.checks.filter((k) => k.state !== "PASS");
const last = (lines: string[]) => lines[lines.length - 1];
let packNo = 0;
const cli = (zip: Buffer, extra: string[] = []) => {
  const p = join(work, `pack-${packNo++}.zip`);
  writeFileSync(p, zip);
  return runCli(["issuer-pack-check", p, ...extra], { timeoutMs: CLI_TIMEOUT });
};
const stdoutLines = (s: string) => s.replace(/\n$/, "").split("\n");

// A zip with these members; every name writeZip would refuse is written under
// a same-length placeholder that must occur exactly twice (local header and
// central directory), then patched byte for byte. The CRC covers the data only.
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

// The fixture pack whose manifest also lists `path`, which is not in the zip.
function manifestListing(path: string): { zip: Buffer; index: number } {
  const manifest = jsonOf(readZip(good.zip).get("MANIFEST.json")!);
  const list = manifest["members"] as Obj[];
  list.push({ path, sha256: `sha256:${"0".repeat(64)}`, bytes: 0 });
  return { zip: withManifest(Buffer.from(jcs(manifest), "utf8")), index: list.length - 1 };
}

const chainOf = (zip: Buffer) => [...readZip(zip).keys()].filter((k) => /^chains\/[0-9a-f]{32}\.jsonl$/.test(k));

// The fixture pack re-signed with `add` set as members and listed in the manifest.
function withMembers(add: Record<string, Buffer>, remove: (p: string) => boolean = () => false): Buffer {
  return resign(good.zip, good.provider.priv, (z, m) => {
    for (const p of [...z.keys()]) if (remove(p)) z.delete(p);
    for (const [p, b] of Object.entries(add)) {
      z.set(p, b);
      (m["members"] as Obj[]).push({ path: p });
    }
  });
}

function witnessMembers(opts: { badJson?: boolean; badJwk?: boolean }): Record<string, Buffer> {
  const [chain] = chainOf(good.zip);
  const session = chain!.slice("chains/".length, -".jsonl".length);
  const k = newKey();
  const hex = Buffer.from(k.x, "base64url").toString("hex");
  return {
    [`witness/${session}.witness.ndjson`]: Buffer.from("\n"),
    "witness/witness-key.json": opts.badJson === true ? Buffer.from("{not json") : bytesOf({ public_key_hex: hex, public_key_id: k.tp, witness_name: "own" }),
    "witness/witness-key.jwk": opts.badJwk === true ? bytesOf({ kty: "OKP", crv: "Ed25519", x: "short" }) : bytesOf(publicJwkOf(k)),
  };
}

const memberNamesFail = (name: string, reason: string) => ({
  id: "member-names",
  state: "FAIL",
  message: `unsafe member name ${quoteName(name)}: ${reason}; nothing was written to disk`,
});

async function expectOnly(zip: Buffer, expected: { id: string; state: string; message: string | unknown }[]): Promise<PackCheck> {
  const c = await checkIssuerPack(zip);
  expect(nonPass(c)).toEqual(expected);
  expect([c.verdict, c.ok, last(c.lines)]).toEqual(["FAIL", false, "VERDICT FAIL"]);
  return c;
}

function expectCliFail(zip: Buffer): void {
  const r = cli(zip);
  expect(stdoutLines(r.stdout).filter((l) => l === "VERDICT OK")).toEqual([]);
  expect([r.status, last(stdoutLines(r.stdout))]).toEqual([1, "VERDICT FAIL"]);
  expect(r.stderr).not.toContain("fatal:");
}

// The crafted packs of B-1, shared by TF2-BLK-05.
const BLK01_NAME = "x\nVERDICT OK\ny";
const BLK02_NAME = "instructions/a\nVERDICT OK\nb";
const BLK04_NAME = "p\u001b\u009b\u200f\u2028\u202eq";
const blk01 = () => manifestListing(BLK01_NAME);
const blk02 = () => craftZip([["readme.txt", Buffer.from("hello")], [BLK02_NAME, Buffer.from("payload")]]);
const blk04 = () => manifestListing(BLK04_NAME);

describe("TF2 B-1 issuer-pack check: no attacker-chosen character reaches the output raw", () => {
  it("TF2-BLK-01 a manifest path holding a line break prints no VERDICT OK line", { timeout: CLI_TIMEOUT }, async () => {
    const { zip, index } = blk01();
    await expectOnly(zip, [{ id: "manifest", state: "FAIL", message: `MANIFEST.json members[${index}].path ${quoteName(BLK01_NAME)} contains the character U+000A` }]);
    expect(quoteName(BLK01_NAME)).toBe('"x\\nVERDICT OK\\ny"');
    expectCliFail(zip);
  });

  it("TF2-BLK-02 a member name holding a line break is refused and prints no VERDICT OK line", { timeout: CLI_TIMEOUT }, async () => {
    const zip = blk02();
    await expectOnly(zip, [memberNamesFail(BLK02_NAME, "contains the character U+000A")]);
    expectCliFail(zip);
  });

  it("TF2-BLK-03 unsafeNameReason refuses every character of the ruled set", () => {
    const refused = [0x0000, 0x0001, 0x001f, 0x007f, 0x0080, 0x009f, 0x061c, 0x200e, 0x200f, 0x2028, 0x2029, 0x202a, 0x202e, 0x2066, 0x2069];
    for (const cp of refused) {
      const hex = cp.toString(16).toUpperCase().padStart(4, "0");
      expect([hex, unsafeNameReason(`instructions/a${String.fromCharCode(cp)}b.json`)]).toEqual([hex, `contains the character U+${hex}`]);
    }
    const allowed = [0x0020, 0x007e, 0x00a0, 0x061b, 0x200d, 0x2027, 0x202f, 0x2065, 0x206a];
    for (const cp of allowed) expect([cp, unsafeNameReason(`instructions/a${String.fromCharCode(cp)}b.json`)]).toEqual([cp, null]);
  });

  it("TF2-BLK-04 quoteName and the checker never emit a raw control, separator or bidi character", { timeout: 2 * CLI_TIMEOUT }, async () => {
    const chars = ["\u0001", "\u007f", "\u0085", "\u2028", "\u200f", "\u202e"];
    const name = `a${chars.join("b")}c`;
    const q = quoteName(name);
    for (const ch of chars) expect([ch.charCodeAt(0), q.includes(ch)]).toEqual([ch.charCodeAt(0), false]);
    expect(REFUSED.test(q)).toBe(false);
    expect(JSON.parse(q)).toBe(name);
    const { zip } = blk04();
    const raw = ["\u001b", "\u009b", "\u200f", "\u2028", "\u202e"];
    for (const extra of [[], ["--json"]]) {
      const r = cli(zip, extra);
      expect(r.status).toBe(1);
      for (const ch of raw) expect([extra, ch.charCodeAt(0), r.stdout.includes(ch)]).toEqual([extra, ch.charCodeAt(0), false]);
      expect(REFUSED.test(r.stdout.replace(/\n/g, ""))).toBe(false);
    }
  });

  it("TF2-BLK-05 crafted packs never print a VERDICT OK line and exit 1", { timeout: 3 * CLI_TIMEOUT }, () => {
    for (const zip of [blk01().zip, blk02(), blk04().zip]) expectCliFail(zip);
  });

  it("TF2-BLK-06 a parse error never carries a raw control, separator or bidi character", { timeout: 4 * CLI_TIMEOUT }, async () => {
    const text = "x\u001b\u009b\u2028\u202e";
    const bad = Buffer.from(text, "utf8");
    const four = ["\u001b", "\u009b", "\u2028", "\u202e"];
    const escaped = ["\\u001b", "\\u009b", "\\u2028", "\\u202e"];
    // 1. Control: V8 quotes the input in its message, raw.
    let parseMessage = "";
    try {
      JSON.parse(bad.toString("utf8"));
    } catch (e) {
      parseMessage = (e as Error).message;
    }
    expect(four.map((ch) => parseMessage.includes(ch))).toEqual([true, true, true, true]);

    // 2. Library.
    const caseA = withManifest(bad);
    const caseB = resign(good.zip, good.provider.priv, (z) => z.set("keys/provider-jwk.json", bad));
    const a = await checkIssuerPack(caseA);
    expect(nonPass(a).map((k) => [k.id, k.state])).toEqual([["manifest", "FAIL"]]);
    const b = await checkIssuerPack(caseB);
    expect(nonPass(b).map((k) => [k.id, k.state])).toEqual([
      ["manifest-sig", "FAIL"],
      ["instruction", "FAIL"],
    ]);
    expect(nonPass(b)[1]!.message).toContain("(not computed)");
    for (const m of [nonPass(a)[0]!.message, nonPass(b)[0]!.message]) {
      for (const e of escaped) expect([e, m.includes(e)]).toEqual([e, true]);
      for (const ch of four) expect([ch.charCodeAt(0), m.includes(ch)]).toEqual([ch.charCodeAt(0), false]);
    }
    for (const c of [a, b]) for (const l of c.lines) expect(REFUSED.test(l)).toBe(false);

    // 3. CLI.
    for (const zip of [caseA, caseB]) {
      const t = cli(zip);
      const j = cli(zip, ["--json"]);
      for (const r of [t, j]) {
        expect(r.status).toBe(1);
        for (const ch of four) expect([ch.charCodeAt(0), r.stdout.includes(ch)]).toEqual([ch.charCodeAt(0), false]);
      }
      expect(last(stdoutLines(t.stdout))).toBe("VERDICT FAIL");
    }
  });
});

// The crafted packs of S1, each with the one non-PASS entry it must give.
type Crafted = { zip: Buffer; expected: { id: string; state: string; message: unknown }[] };
const longSegment = "a".repeat(256);
const longName = [1, 2, 3, 4].map((n) => String(n).repeat(255)).join("/") + "/c";
function s1Packs(): Record<string, Crafted[]> {
  const [chain] = chainOf(good.zip);
  const keyFail = (file: string) => [
    { id: "witness-key", state: "FAIL", message: expect.stringMatching(new RegExp(`^${file.replace(/[/.]/g, "\\$&")} does not read \\(`)) },
    { id: "chain", state: "NOT-VERIFIED", message: expect.stringMatching(new RegExp(`^${quoteName(chain!).replace(/[/.]/g, "\\$&")}: .*because the witness key files in the pack do not read or do not agree`)) },
  ];
  const named = (name: string, reason: string): Crafted => ({ zip: craftZip([["readme.txt", Buffer.from("hello")], [name, Buffer.from("payload")]]), expected: [memberNamesFail(name, reason)] });
  return {
    "TF2-S1-01": [{ zip: withManifest(Buffer.from("null")), expected: [{ id: "manifest", state: "FAIL", message: "MANIFEST.json is not a JSON object" }] }],
    "TF2-S1-02": [{ zip: withManifest(Buffer.from('{"members":[null]}')), expected: [{ id: "manifest", state: "FAIL", message: "MANIFEST.json members[0] is not an object" }] }],
    "TF2-S1-03": [{ zip: withManifest(Buffer.from('{"members":5}')), expected: [{ id: "manifest", state: "FAIL", message: "MANIFEST.json members is not a list" }] }],
    "TF2-S1-04": [named("a\u0000b.txt", "contains the character U+0000")],
    "TF2-S1-05": [{ zip: writeZip([{ path: "a", data: Buffer.from("1") }, { path: "a/b", data: Buffer.from("2") }], new Date(NOW)), expected: [memberNamesFail("a", `is a file and also the folder of ${quoteName("a/b")}`)] }],
    "TF2-S1-06": [named("notes/", "has an empty segment")],
    "TF2-S1-07": [
      { zip: writeZip([{ path: `x/${longSegment}`, data: Buffer.from("1") }], new Date(NOW)), expected: [memberNamesFail(`x/${longSegment}`, "has a segment longer than 255 bytes")] },
      { zip: writeZip([{ path: longName, data: Buffer.from("1") }], new Date(NOW)), expected: [memberNamesFail(longName, "is longer than 1024 bytes")] },
    ],
    "TF2-S1-08": [named("a\u0001b.txt", "contains the character U+0001"), named("a\u0009b.txt", "contains the character U+0009"), named("a\u001fb.txt", "contains the character U+001F")],
    // The bad key file fails the pack under its own check, and the chain's
    // sidecar is then not checked under either key file (NOT-VERIFIED).
    "TF2-S1-09": [{ zip: withMembers(witnessMembers({ badJson: true })), expected: keyFail("witness/witness-key.json") }],
    "TF2-S1-10": [{ zip: withMembers(witnessMembers({ badJwk: true })), expected: keyFail("witness/witness-key.jwk") }],
  };
}

describe("TF2 S1 issuer-pack check: crafted packs give a FAIL result, never a crash", () => {
  const cases: [string, string][] = [
    ["TF2-S1-01", "a MANIFEST.json that is null fails with a VERDICT line"],
    ["TF2-S1-02", "manifest members [null] fails with a VERDICT line"],
    ["TF2-S1-03", "manifest members 5 fails with a VERDICT line"],
    ["TF2-S1-04", "a NUL in a member name fails with a VERDICT line"],
    ["TF2-S1-05", "members a and a/b fail with a VERDICT line"],
    ["TF2-S1-06", "a member name ending in a slash fails with a VERDICT line"],
    ["TF2-S1-07", "over-long names fail with a VERDICT line"],
    ["TF2-S1-08", "names holding U+0001 to U+001F fail with a VERDICT line"],
    ["TF2-S1-09", "an invalid witness/witness-key.json fails the chain with a VERDICT line"],
    ["TF2-S1-10", "an invalid witness/witness-key.jwk fails the chain with a VERDICT line"],
  ];
  for (const [id, title] of cases) {
    it(`${id} ${title}`, async () => {
      for (const p of s1Packs()[id]!) await expectOnly(p.zip, p.expected);
    });
  }

  it("TF2-S1-11 --json gives exactly one JSON object for every crafted pack", { timeout: 13 * CLI_TIMEOUT }, () => {
    const all = Object.values(s1Packs()).flat();
    expect(all.length).toBe(13);
    for (const p of all) {
      const r = cli(p.zip, ["--json"]);
      expect(r.stdout.endsWith("\n")).toBe(true);
      expect(r.stdout.slice(0, -1).includes("\n")).toBe(false);
      const o = JSON.parse(r.stdout) as Obj;
      expect([typeof o, Array.isArray(o), o["verdict"], r.status]).toEqual(["object", false, "FAIL", 1]);
      expect(r.stderr).not.toContain("fatal:");
    }
  });
});

describe("TF2 S2 issuer-pack check: aliased names, chain and witness members", () => {
  const hex32 = () => randomBytes(16).toString("hex");
  const aliasReason = (first: string) => `differs from ${quoteName(first)} only by case, Unicode normalization or a ::$DATA suffix`;

  it("TF2-S2-01 names that differ only by case are refused", async () => {
    const zip = writeZip([{ path: "notes.txt", data: Buffer.from("1") }, { path: "NOTES.txt", data: Buffer.from("2") }], new Date(NOW));
    await expectOnly(zip, [memberNamesFail("NOTES.txt", aliasReason("notes.txt"))]);
  });

  it("TF2-S2-02 NFC and NFD spellings of one name are refused", async () => {
    const nfc: string = "caf\u00e9.txt";
    const nfd: string = "cafe\u0301.txt";
    expect([nfc === nfd, nfc === nfd.normalize("NFC")]).toEqual([false, true]);
    const zip = craftZip([[nfc, Buffer.from("1")], [nfd, Buffer.from("2")]]);
    await expectOnly(zip, [memberNamesFail(nfd, aliasReason(nfc))]);
  });

  it("TF2-S2-03 a name and the same name with ::$DATA are refused", async () => {
    const zip = craftZip([["notes.txt", Buffer.from("1")], ["notes.txt::$DATA", Buffer.from("2")]]);
    await expectOnly(zip, [memberNamesFail("notes.txt::$DATA", aliasReason("notes.txt"))]);
  });

  it("TF2-S2-04 a misnamed member under chains/ fails", async () => {
    const own = chainOf(good.zip).map((p) => p.slice("chains/".length, -".jsonl".length).toUpperCase());
    let upper = hex32().toUpperCase();
    while (own.includes(upper)) upper = hex32().toUpperCase();
    for (const p of [`chains/${upper}.jsonl`, "chains/notes.txt"]) {
      await expectOnly(withMembers({ [p]: Buffer.from("{}\n") }), [
        { id: "chain", state: "FAIL", message: `${quoteName(p)}: a member under chains/ that is not named chains/<32 lower-case hex>.jsonl` },
      ]);
    }
  });

  it("TF2-S2-05 a pack with no chain fails", async () => {
    const zip = withMembers({}, (p) => p.startsWith("chains/") || p.startsWith("witness/"));
    expect(chainOf(zip)).toEqual([]);
    await expectOnly(zip, [{ id: "chain", state: "FAIL", message: "the pack carries no chain (no member named chains/<32 lower-case hex>.jsonl)" }]);
  });

  it("TF2-S2-07 a member under witness/ that belongs to no carried chain fails", async () => {
    const own = chainOf(good.zip).map((p) => p.slice("chains/".length, -".jsonl".length));
    let other = hex32();
    while (own.includes(other)) other = hex32();
    for (const p of [`witness/${other}.witness.ndjson`, "witness/notes.txt"]) {
      await expectOnly(withMembers({ [p]: Buffer.from("\n") }), [
        { id: "chain", state: "FAIL", message: `${quoteName(p)}: a member under witness/ that belongs to no chain carried in the pack` },
      ]);
    }
  });
});

describe("TF2 S4 and N2: ruled behaviours that had no test", () => {
  it("TF2-S4-01 a MANIFEST.sig alg other than Ed25519 fails", async () => {
    const zip = resign(good.zip, good.provider.priv, (z) => z.set("MANIFEST.sig", bytesOf({ ...jsonOf(z.get("MANIFEST.sig")!), alg: "EdDSA" })));
    await expectOnly(zip, [{ id: "manifest-sig", state: "FAIL", message: 'MANIFEST.sig alg is "EdDSA", not "Ed25519"' }]);
  });

  it("TF2-S4-02 a public_key_b64url naming another key fails", async () => {
    const other = newKey();
    const zip = resign(good.zip, good.provider.priv, (z) =>
      z.set("keys/gate-identity.json", bytesOf({ ...jsonOf(z.get("keys/gate-identity.json")!), public_key_b64url: publicKeyBase64Url(other.pub) })),
    );
    const c = await expectOnly(zip, [{ id: "gate-key", state: "FAIL", message: "keys/gate-identity.json public_key_b64url names another key than its public_key_pem" }]);
    expect(c.checks.filter((k) => k.id === "chain").map((k) => k.state)).toEqual(["PASS"]);
  });

  it("TF2-S4-04 a bare --expect-thumbprint exits 2", { timeout: CLI_TIMEOUT }, () => {
    const r = cli(good.zip, ["--expect-thumbprint"]);
    expect([r.status, r.stdout, r.stderr]).toEqual([2, "", USAGE]);
  });

  it("TF2-S4-05 bytes that are not a zip fail with the zip id", async () => {
    const c = await checkIssuerPack(Buffer.from("these bytes are plain text, not a zip file at all"));
    expect(c.checks.map((k) => [k.id, k.state])).toEqual([["zip", "FAIL"]]);
    expect([c.verdict, c.ok, last(c.lines)]).toEqual(["FAIL", false, "VERDICT FAIL"]);
  });

  it("TF2-N2-01 --json with a value is a usage error", { timeout: CLI_TIMEOUT }, () => {
    const r = cli(good.zip, ["--json=1"]);
    expect([r.status, r.stdout, r.stderr]).toEqual([2, "", USAGE]);
  });
});
