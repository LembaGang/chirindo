// B-525 13.1 in-suite check and D17 (i).
//
// The two b525_proxy_receipts records in conformance/vectors-v1.json were
// built by conformance/verify-harness/build-fixture.mjs from dist primitives
// with agent pinned to version 0.0.0. Here the same two records are built
// through appendReceipt, which stamps GATE_VERSION into agent.version, so this
// file, and only this file among the B-525 tests, mocks src/version.ts to
// "0.0.0" (the pattern of test/purchase-receipts-vector.test.ts) and asserts
// the mock took effect, so it cannot silently pass against the real version.

import { createPublicKey } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { afterAll, describe, expect, it, vi } from "vitest";
import { GATE_AGENT, appendReceipt } from "../src/receipt.js";
import {
  IDENTITY_FILENAME,
  PRIVATE_KEY_FILENAME,
  buildIdentityFile,
  contentOf,
  ed25519PrivateKeyFromSeed,
  entryHashOfCanonical,
  jcs,
  jcsBytes,
  loadFullIdentity,
  parseChainJsonl,
  runVerify,
  sha256Hex,
  writeIdentity,
} from "../src/vendor/recorder/index.js";
import { cleanupTmpDir, makeTmpDir } from "./helpers.js";

vi.mock("../src/version.js", () => ({ GATE_VERSION: "0.0.0" }));

const REPO = resolve(import.meta.dirname, "..");
const vectors = JSON.parse(readFileSync(join(REPO, "conformance", "vectors-v1.json"), "utf8")) as {
  b525_proxy_receipts: {
    session_id: string;
    kid: string;
    signing_jwk_public: { kty: string; crv: string; x: string };
    inputs: Array<{
      ts: string;
      server: string;
      tool_name: string;
      arguments: unknown;
      error?: unknown;
      payment?: unknown;
      result?: unknown;
      x402_status?: "settle_reported_success";
    }>;
    records: Array<Record<string, unknown> & { sig: string }>;
    jcs: string[];
    entry_hashes: string[];
  };
};
const sec = vectors.b525_proxy_receipts;

const dirs: string[] = [];
afterAll(() => dirs.forEach(cleanupTmpDir));

describe("13.1: the two B-525 vector records through appendReceipt", () => {
  it("equal the frozen section in JCS, entry_hash and sig", () => {
    expect(GATE_AGENT.version).toBe("0.0.0");
    const dir = makeTmpDir("b525-vector-");
    dirs.push(dir);
    // The public test seed of the section (32 bytes of 0x07), never a real key.
    const priv = ed25519PrivateKeyFromSeed(Buffer.alloc(32, 7));
    writeIdentity(dir, priv, createPublicKey(priv));
    const identity = loadFullIdentity(join(dir, IDENTITY_FILENAME), join(dir, PRIVATE_KEY_FILENAME));
    expect(identity.kid).toBe(sec.kid);
    const chainPath = join(dir, "chain.jsonl");
    for (const inp of sec.inputs) {
      appendReceipt({
        chainPath,
        sessionId: sec.session_id,
        identity,
        server: inp.server,
        toolName: inp.tool_name,
        toolArgs: inp.arguments,
        decision: { kind: "allow" },
        ts: inp.ts,
        ...(inp.result !== undefined ? { toolResult: inp.result } : {}),
        ...(inp.error !== undefined ? { downstreamError: { kind: "jsonrpc_error" as const, value: inp.error } } : {}),
        ...(inp.payment !== undefined
          ? { paymentHash: "sha256:" + sha256Hex(Buffer.from(jcs(inp.payment), "utf8")) }
          : {}),
        ...(inp.x402_status !== undefined ? { x402Status: inp.x402_status } : {}),
      });
    }
    const records = parseChainJsonl(readFileSync(chainPath, "utf8")).records;
    expect(records).toHaveLength(2);
    records.forEach((r, i) => {
      const canon = jcsBytes(contentOf(r));
      expect(canon.toString("utf8")).toBe(sec.jcs[i]);
      expect(entryHashOfCanonical(canon)).toBe(sec.entry_hashes[i]);
      expect(r.sig).toBe(sec.records[i]!.sig);
    });
    expect(records[0]!.event.outcome).toBe("errored");
    expect(records[1]!.event.outcome).toBe("executed");
  });
});

describe("D17 (i): the exported chain verifies in-suite", () => {
  it("runVerify returns VALID with delivery none for the section exported as export-b525-chain.mjs does", () => {
    // The same two files conformance/verify-harness/export-b525-chain.mjs
    // writes, built here in-process from src/ (that script loads dist/, which
    // no test may depend on: the suite must pass from a checkout with no
    // dist/). The script itself is run against built verifiers for D17 (ii).
    const out = makeTmpDir("b525-export-");
    dirs.push(out);
    const { kty, crv, x } = sec.signing_jwk_public;
    const publicKey = createPublicKey({ key: { kty, crv, x }, format: "jwk" });
    writeFileSync(join(out, "chain.jsonl"), sec.records.map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");
    writeFileSync(join(out, "identity.json"), JSON.stringify(buildIdentityFile(publicKey), null, 2) + "\n", "utf8");
    const v = runVerify({ chainPath: join(out, "chain.jsonl"), identityPath: join(out, "identity.json") });
    expect(v).toMatchObject({ kind: "valid", count: 2, delivery: "none" });
  });
});
