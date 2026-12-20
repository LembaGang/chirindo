// L-08: every gate receipt signs the digest of the policy that decided it.
//
// A receipt of a decision the proxy's policy file made carries
// gate.policy_digest = "sha256:" + hex(SHA-256(JCS(the policy as parsed))),
// inside the signed bytes. `chirindo verify --policy <file>` recomputes it and
// fails on a mismatch; without --policy the digest is reported present and
// unchecked, never as passed; a chain written before the member existed still
// verifies and is reported "policy digest absent".
//
// The expected digests here are computed independently of src/policy.ts
// (node:crypto over the recorder's JCS), and this file imports nothing that
// L-08 added, so it runs unchanged against the code before L-08 and fails
// there (the red proof in the L-08 commit).

import { createHash, createPublicKey } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  IDENTITY_FILENAME,
  jcsBytes,
  parseChainJsonl,
  runVerify,
  writeIdentity,
} from "../src/vendor/recorder/index.js";
import { runProxy } from "../src/proxy.js";
import { loadPolicy, type Policy } from "../src/policy.js";
import { CHAIN_84B52D7 } from "./fixtures/purchase-check-84b52d7.js";
import { GATE } from "./purchase-helpers.js";
import {
  CLI_E2E_TIMEOUT_MS,
  cleanupTmpDir,
  collectJsonLines,
  initIdentity,
  makeClientPipes,
  makeFakeDownstream,
  makeTmpDir,
  runCli,
  writeLine,
} from "./helpers.js";

const LEGACY_V0_DIR = join(import.meta.dirname, "fixtures", "legacy-v0");

// The digest of a policy file's bytes, computed without src/policy.ts.
function expectedDigest(policyText: string): string {
  return "sha256:" + createHash("sha256").update(jcsBytes(JSON.parse(policyText))).digest("hex");
}

// Two policy texts that differ in exactly one byte ("deletE" vs "deletF").
const POLICY_A = '{"deny":[{"tool":"deletE","reason":"no deletes"}],"note":"L-08"}\n';
const POLICY_B = '{"deny":[{"tool":"deletF","reason":"no deletes"}],"note":"L-08"}\n';

function gateOf(rec: unknown): Record<string, unknown> {
  return (rec as { gate: Record<string, unknown> }).gate;
}

// Drive the real proxy (fake downstream that answers `echo`) through the
// given calls, re-reading the policy file before each call as the CLI does.
// `between[i]` runs before call i, so a test can edit the policy mid-session.
async function runSession(
  dir: string,
  policyPath: string | null,
  calls: string[],
  between: Array<(() => void) | undefined> = [],
): Promise<string> {
  mkdirSync(dir, { recursive: true });
  const identity = await initIdentity(dir);
  const chainPath = join(dir, "chain.jsonl");
  const { clientIn, clientOut } = makeClientPipes();
  const downstream = makeFakeDownstream();
  const handle = runProxy({
    clientIn,
    clientOut,
    spawnDownstream: () => downstream.downstream,
    loadPolicy: (): Policy | null => {
      if (policyPath === null) return null;
      try {
        return loadPolicy(policyPath);
      } catch {
        return null;
      }
    },
    identity,
    sessionId: "sess-l08",
    serverLabel: "fake",
    chainPath,
    now: () => "2026-12-20T09:00:00.000Z",
    log: () => {},
  });
  downstream.fromClient.on("data", (chunk: Buffer | string) => {
    for (const line of chunk.toString("utf8").split("\n").filter((l) => l.trim())) {
      const req = JSON.parse(line) as { id: number; method: string };
      if (req.method === "tools/call") {
        downstream.toClient.write(
          JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { content: [{ type: "text", text: "ok" }], isError: false } }) + "\n",
        );
      }
    }
  });
  for (const [i, tool] of calls.entries()) {
    between[i]?.();
    const id = i + 1;
    const answered = collectJsonLines(clientOut, (latest) => (latest as { id?: unknown }).id === id);
    writeLine(clientIn, { jsonrpc: "2.0", id, method: "tools/call", params: { name: tool, arguments: { n: i } } });
    await answered;
  }
  downstream.exit(0);
  await handle.done;
  return chainPath;
}

const records = (chainPath: string): unknown[] => parseChainJsonl(readFileSync(chainPath, "utf8")).records;

describe("L-08: gate receipts sign the policy that decided them", () => {
  let tmp: string;
  beforeEach(() => {
    tmp = makeTmpDir("l08-");
  });
  afterEach(() => cleanupTmpDir(tmp));

  it("an ALLOW and a DENY receipt each carry gate.policy_digest, the JCS sha256 of the policy, and the chain verifies", async () => {
    const policyPath = join(tmp, "policy.json");
    writeFileSync(policyPath, POLICY_A, "utf8");
    const chainPath = await runSession(join(tmp, "a"), policyPath, ["echo", "deletE"]);
    const recs = records(chainPath);
    expect(recs.map((r) => gateOf(r)["result"])).toEqual(["act", "halt"]);
    for (const r of recs) expect(gateOf(r)["policy_digest"]).toBe(expectedDigest(POLICY_A));
    expect(runVerify({ chainPath, identityPath: join(tmp, "a", IDENTITY_FILENAME) })).toMatchObject({ kind: "valid", count: 2 });
  });

  it("changing one byte of the policy changes the digest the receipt signs", async () => {
    expect(POLICY_A.length).toBe(POLICY_B.length);
    expect([...POLICY_A].filter((c, i) => c !== POLICY_B[i]).length).toBe(1);
    const pa = join(tmp, "a.json");
    const pb = join(tmp, "b.json");
    writeFileSync(pa, POLICY_A, "utf8");
    writeFileSync(pb, POLICY_B, "utf8");
    const da = gateOf(records(await runSession(join(tmp, "a"), pa, ["echo"]))[0])["policy_digest"];
    const db = gateOf(records(await runSession(join(tmp, "b"), pb, ["echo"]))[0])["policy_digest"];
    expect(da).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(db).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(da).toBe(expectedDigest(POLICY_A));
    expect(db).toBe(expectedDigest(POLICY_B));
    expect(da).not.toBe(db);
  });

  it("the digest is over the policy's content, not its formatting: reformatted text signs the same digest", async () => {
    const reformatted = JSON.stringify({ note: "L-08", deny: [{ reason: "no deletes", tool: "deletE" }] }, null, 4);
    const p1 = join(tmp, "p1.json");
    const p2 = join(tmp, "p2.json");
    writeFileSync(p1, POLICY_A, "utf8");
    writeFileSync(p2, reformatted, "utf8");
    const d1 = gateOf(records(await runSession(join(tmp, "1"), p1, ["echo"]))[0])["policy_digest"];
    const d2 = gateOf(records(await runSession(join(tmp, "2"), p2, ["echo"]))[0])["policy_digest"];
    expect(d1).toBe(expectedDigest(POLICY_A));
    expect(d2).toBe(d1);
  });

  it("the digest is inside the signed bytes: rewriting it breaks verification", async () => {
    const policyPath = join(tmp, "policy.json");
    writeFileSync(policyPath, POLICY_A, "utf8");
    const chainPath = await runSession(join(tmp, "a"), policyPath, ["echo"]);
    const text = readFileSync(chainPath, "utf8");
    expect(text).toContain(expectedDigest(POLICY_A));
    writeFileSync(chainPath, text.replace(expectedDigest(POLICY_A), expectedDigest(POLICY_B)), "utf8");
    expect(runVerify({ chainPath, identityPath: join(tmp, "a", IDENTITY_FILENAME) }).kind).toBe("tampered");
  });

  it("a fail-closed deny (no policy could be loaded) names no policy: no policy_digest member", async () => {
    const chainPath = await runSession(join(tmp, "a"), null, ["echo"]);
    const [rec] = records(chainPath);
    expect(gateOf(rec)["result"]).toBe("halt");
    expect(Object.keys(gateOf(rec))).not.toContain("policy_digest");
  });

  it("each decision signs the policy in force when it was made: a policy edited mid-session gives each receipt its own digest", async () => {
    const policyPath = join(tmp, "policy.json");
    writeFileSync(policyPath, POLICY_A, "utf8");
    const chainPath = await runSession(join(tmp, "a"), policyPath, ["echo", "echo"], [
      undefined,
      () => writeFileSync(policyPath, POLICY_B, "utf8"),
    ]);
    expect(records(chainPath).map((r) => gateOf(r)["policy_digest"])).toEqual([
      expectedDigest(POLICY_A),
      expectedDigest(POLICY_B),
    ]);
  });
});

describe("L-08: chirindo verify reads gate.policy_digest", () => {
  let tmp: string;
  beforeEach(() => {
    tmp = makeTmpDir("l08-cli-");
  });
  afterEach(() => cleanupTmpDir(tmp));

  async function chainUnderA(): Promise<{ chainPath: string; key: string; pa: string; pb: string }> {
    const pa = join(tmp, "a.json");
    const pb = join(tmp, "b.json");
    writeFileSync(pa, POLICY_A, "utf8");
    writeFileSync(pb, POLICY_B, "utf8");
    const chainPath = await runSession(join(tmp, "s"), pa, ["echo", "deletE"]);
    return { chainPath, key: join(tmp, "s", IDENTITY_FILENAME), pa, pb };
  }

  it("--policy with the policy that decided: VALID, POLICY DIGEST MATCHED, exit 0", async () => {
    const { chainPath, key, pa } = await chainUnderA();
    const r = runCli(["verify", chainPath, "--key", key, "--policy", pa]);
    expect(r.status).toBe(0);
    const lines = r.stdout.trimEnd().split("\n");
    expect(lines[0]).toMatch(/^VALID — 2 entries, chain intact/);
    expect(lines.at(-1)).toBe(`POLICY DIGEST MATCHED — 2 of 2 entries signed the digest of ${pa} (${expectedDigest(POLICY_A)})`);
  }, CLI_E2E_TIMEOUT_MS);

  it("--policy with a policy one byte different: POLICY DIGEST MISMATCH on the first line, exit 1", async () => {
    const { chainPath, key, pb } = await chainUnderA();
    const r = runCli(["verify", chainPath, "--key", key, "--policy", pb]);
    expect(r.status).toBe(1);
    const lines = r.stdout.trimEnd().split("\n");
    expect(lines[0]).toBe(
      `POLICY DIGEST MISMATCH — entry 0: gate.policy_digest ${expectedDigest(POLICY_A)} is not the digest of ${pb} (${expectedDigest(POLICY_B)}); the receipts were not decided under the policy given`,
    );
    expect(r.stdout).not.toContain("MATCHED");
  }, CLI_E2E_TIMEOUT_MS);

  it("no --policy: the digest is reported present and unchecked, never as matched, and the exit is the chain's", async () => {
    const { chainPath, key } = await chainUnderA();
    const r = runCli(["verify", chainPath, "--key", key]);
    expect(r.status).toBe(0);
    expect(r.stdout.trimEnd().split("\n").at(-1)).toBe(
      `POLICY DIGEST PRESENT, UNCHECKED — 2 of 2 entries carry gate.policy_digest (${expectedDigest(POLICY_A)}); pass --policy <file> to check it against the policy`,
    );
    expect(r.stdout).not.toContain("MATCHED");
  }, CLI_E2E_TIMEOUT_MS);

  it("--policy is repeatable: a session that spans two policies matches only when both are given", async () => {
    const pa = join(tmp, "a.json");
    const pb = join(tmp, "b.json");
    writeFileSync(pa, POLICY_A, "utf8");
    writeFileSync(pb, POLICY_B, "utf8");
    const live = join(tmp, "live.json");
    writeFileSync(live, POLICY_A, "utf8");
    const chainPath = await runSession(join(tmp, "s"), live, ["echo", "echo"], [undefined, () => writeFileSync(live, POLICY_B, "utf8")]);
    const key = join(tmp, "s", IDENTITY_FILENAME);
    const one = runCli(["verify", chainPath, "--key", key, "--policy", pa]);
    expect(one.status).toBe(1);
    expect(one.stdout).toMatch(/^POLICY DIGEST MISMATCH — entry 1: /);
    const both = runCli(["verify", chainPath, "--key", key, "--policy", pa, "--policy", pb]);
    expect(both.status).toBe(0);
    expect(both.stdout).toContain("POLICY DIGEST MATCHED — 2 of 2 entries");
  }, CLI_E2E_TIMEOUT_MS);

  it("--policy naming a file that is not a policy is a usage error (exit 2)", async () => {
    const { chainPath, key } = await chainUnderA();
    const bad = join(tmp, "bad.json");
    writeFileSync(bad, '{"allow":[]}', "utf8");
    const r = runCli(["verify", chainPath, "--key", key, "--policy", bad]);
    expect(r.status).toBe(2);
    expect(r.stdout).toBe("");
  }, CLI_E2E_TIMEOUT_MS);

  it("an old-format v1 chain (written by appendReceipt at 84b52d7, no policy_digest) still verifies and is reported POLICY DIGEST ABSENT", () => {
    const dir = join(tmp, "old");
    mkdirSync(dir);
    writeIdentity(dir, GATE.priv, createPublicKey(GATE.priv));
    const chainPath = join(dir, "chain.jsonl");
    writeFileSync(chainPath, CHAIN_84B52D7, "utf8");
    const pa = join(tmp, "a.json");
    writeFileSync(pa, POLICY_A, "utf8");
    for (const extra of [[], ["--policy", pa]]) {
      const r = runCli(["verify", chainPath, "--key", join(dir, IDENTITY_FILENAME), ...extra]);
      expect([extra, r.status]).toEqual([extra, 0]);
      const lines = r.stdout.trimEnd().split("\n");
      expect(lines[0]).toMatch(/^VALID — 2 entries, chain intact/);
      expect(lines.at(-1)).toMatch(/^POLICY DIGEST ABSENT — none of the 2 entries carries gate.policy_digest/);
    }
  }, CLI_E2E_TIMEOUT_MS);

  it("the legacy evidence.action/0 fixture still verifies and is reported POLICY DIGEST ABSENT", () => {
    const r = runCli(["verify", join(LEGACY_V0_DIR, "chain.jsonl"), "--key", join(LEGACY_V0_DIR, "identity.json")]);
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/^VALID — /);
    expect(r.stdout.trimEnd().split("\n").at(-1)).toMatch(/^POLICY DIGEST ABSENT — /);
  }, CLI_E2E_TIMEOUT_MS);
});
