// B-525 D24: a throw inside the evidence derivation never costs a receipt.
// The partial mock keeps every other export of src/x402-status.ts, including
// the label list appendReceipt's guard reads.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { X402_STATUS_LABELS } from "../src/x402-status.js";
import { cleanupTmpDir, makeTmpDir } from "./helpers.js";
import { event, loadFixture, startB525 } from "./b525-helpers.js";

vi.mock("../src/x402-status.js", async (orig) => ({
  ...(await orig<typeof import("../src/x402-status.js")>()),
  deriveAnswerEvidence: () => {
    throw new Error("injected");
  },
}));

let tmp: string;
beforeEach(() => {
  tmp = makeTmpDir("b525-derive-");
});
afterEach(() => cleanupTmpDir(tmp));

describe("D24: derivation throw", () => {
  it("the mock keeps the label list", () => {
    expect(X402_STATUS_LABELS).toHaveLength(4);
  });

  it("a result answer is receipted with result_hash and no x402_status and relayed; an error answer is errored with neither", async () => {
    const g = await startB525(tmp);
    const t3 = loadFixture("T3");
    g.send(t3.client);
    await g.settle();
    g.answer(t3.downstream);
    await g.settle();
    const t12 = loadFixture("T12-402");
    g.send({ ...t12.client, id: 8 });
    await g.settle();
    const errLine = t12.downstream.replace('"id":7', '"id":8');
    g.answer(errLine);
    await g.settle();
    const rs = g.receipts();
    expect(rs).toHaveLength(2);
    expect(g.handle.receiptCount()).toBe(2);
    const a = event(rs[0]!);
    expect(a["outcome"]).toBe("executed");
    expect(a["result_hash"]).toBe(t3.expect.result_hash);
    expect(a).not.toHaveProperty("x402_status");
    const b = event(rs[1]!);
    expect(b["outcome"]).toBe("errored");
    expect(b).not.toHaveProperty("error_hash");
    expect(b).not.toHaveProperty("x402_status");
    expect(g.toClient).toEqual([t3.downstream, errLine]);
    expect(g.logs.filter((l) => l.includes("could not be derived (injected)"))).toHaveLength(2);
    await g.stop();
  });
});
