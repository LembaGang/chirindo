// B-525 D15 (tamper) and D16 (the explicit input and its boundary guards).

import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { appendReceipt, type ReceiptInputs } from "../src/receipt.js";
import { IDENTITY_FILENAME, readChainFileOrEmpty, runVerify } from "../src/vendor/recorder/index.js";
import { cleanupTmpDir, initIdentity, makeTmpDir } from "./helpers.js";
import { loadFixture, startB525 } from "./b525-helpers.js";

let tmp: string;
beforeEach(() => {
  tmp = makeTmpDir("b525-guards-");
});
afterEach(() => cleanupTmpDir(tmp));

const PH = "sha256:" + "a".repeat(64);

async function base(): Promise<Omit<ReceiptInputs, "decision">> {
  const identity = await initIdentity(tmp);
  return { chainPath: join(tmp, "c.jsonl"), sessionId: "s", identity, server: "srv", toolName: "t", toolArgs: {} };
}

describe("D16: appendReceipt guards", () => {
  it("throws for every combination the spec lists", async () => {
    const b = await base();
    const allow = { kind: "allow" } as const;
    const deny = { kind: "deny", reason: "r" } as const;
    const throwing: Array<[string, Partial<ReceiptInputs>]> = [
      ["downstreamError with deny", { decision: deny, downstreamError: { kind: "jsonrpc_error" } }],
      ["downstreamError with a toolResult", { decision: allow, toolResult: { content: [] }, downstreamError: { kind: "jsonrpc_error" } }],
      ["downstreamError with a null toolResult", { decision: allow, toolResult: null, downstreamError: { kind: "unusable" } }],
      ['"unusable" with a value', { decision: allow, downstreamError: { kind: "unusable", value: {} } as never }],
      ['"unusable" with an x402Status', { decision: allow, downstreamError: { kind: "unusable" }, x402Status: "payment_required" }],
      ["a malformed payment_hash", { decision: allow, toolResult: {}, paymentHash: "sha256:ABC" }],
      ["a payment_hash with deny", { decision: deny, paymentHash: PH }],
      ["an x402_status outside the labels", { decision: allow, toolResult: {}, x402Status: "paid" as never }],
      ["jsonrpc_error with settle_reported_success", { decision: allow, downstreamError: { kind: "jsonrpc_error" }, x402Status: "settle_reported_success", paymentHash: PH }],
      ["jsonrpc_error with settle_reported_failure", { decision: allow, downstreamError: { kind: "jsonrpc_error" }, x402Status: "settle_reported_failure", paymentHash: PH }],
      ["jsonrpc_error with indeterminate", { decision: allow, downstreamError: { kind: "jsonrpc_error" }, x402Status: "indeterminate" }],
      ["settle_reported_success with no payment_hash", { decision: allow, toolResult: {}, x402Status: "settle_reported_success" }],
      ["settle_reported_failure with no payment_hash", { decision: allow, toolResult: {}, x402Status: "settle_reported_failure" }],
      ...(["payment_required", "settle_reported_success", "settle_reported_failure", "indeterminate"] as const).map(
        (s): [string, Partial<ReceiptInputs>] => [`${s} with no answer`, { decision: allow, x402Status: s, paymentHash: PH }],
      ),
      ["settle_reported_success with a jsonrpc_error and no toolResult", { decision: allow, x402Status: "settle_reported_success", paymentHash: PH, downstreamError: { kind: "jsonrpc_error", value: {} } }],
      ["settle_reported_failure with a jsonrpc_error and no toolResult", { decision: allow, x402Status: "settle_reported_failure", paymentHash: PH, downstreamError: { kind: "jsonrpc_error", value: {} } }],
    ];
    for (const [name, extra] of throwing) {
      expect(() => appendReceipt({ ...b, ...extra } as ReceiptInputs), name).toThrow(/receipt refused/);
    }
    // Review note 3: a deny decision with any x402Status throws, with or
    // without a toolResult, and the message pins that it is this guard that
    // refuses it, not a later one (such as "with no payment_hash").
    for (const s of ["payment_required", "settle_reported_success", "settle_reported_failure", "indeterminate"] as const) {
      for (const withResult of [true, false]) {
        const extra: Partial<ReceiptInputs> = {
          decision: deny,
          x402Status: s,
          ...(withResult ? { toolResult: {} } : {}),
        };
        expect(() => appendReceipt({ ...b, ...extra } as ReceiptInputs), `deny ${s} ${withResult}`).toThrow(
          /receipt refused: x402_status on a deny receipt/,
        );
      }
    }
    // None of them wrote anything.
    expect(readChainFileOrEmpty(b.chainPath).records).toHaveLength(0);
  });

  it("accepts the allowed combinations, and allow with no result and no downstreamError is executed", async () => {
    const b = await base();
    const allow = { kind: "allow" } as const;
    const ok: Array<Partial<ReceiptInputs>> = [
      { decision: allow, downstreamError: { kind: "jsonrpc_error" }, x402Status: "payment_required" },
      { decision: allow, toolResult: {}, x402Status: "indeterminate" }, // T4, T8, T10: no payment_hash
      { decision: allow },
    ];
    for (const extra of ok) appendReceipt({ ...b, ...extra } as ReceiptInputs);
    const rs = readChainFileOrEmpty(b.chainPath).records;
    expect(rs.map((r) => r.event.outcome)).toEqual(["errored", "executed", "executed"]);
    expect(rs[2]!.event).not.toHaveProperty("result_hash");
  });
});

describe("D15: tamper", () => {
  for (const member of ["payment_hash", "x402_status", "error_hash"] as const) {
    it(`changing ${member} in a written receipt makes verify report "signature invalid"`, async () => {
      const g = await startB525(tmp);
      const f = loadFixture(member === "error_hash" ? "T12-32042-x402" : "T3");
      g.send(f.client);
      await g.settle();
      g.answer(f.downstream);
      await g.settle();
      await g.stop();
      const before = runVerify({ chainPath: g.chainPath, identityPath: join(tmp, IDENTITY_FILENAME) });
      expect(before.kind).toBe("valid");
      const raw = readFileSync(g.chainPath, "utf8");
      const rec = JSON.parse(raw) as { event: Record<string, unknown> };
      expect(rec.event).toHaveProperty(member);
      rec.event[member] = member === "x402_status" ? "indeterminate" : "sha256:" + "0".repeat(64);
      writeFileSync(g.chainPath, JSON.stringify(rec) + "\n");
      const after = runVerify({ chainPath: g.chainPath, identityPath: join(tmp, IDENTITY_FILENAME) });
      expect(after).toMatchObject({ kind: "tampered", reason: "signature invalid" });
    });
  }
});
