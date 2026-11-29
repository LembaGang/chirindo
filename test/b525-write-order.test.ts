// B-525 D10 and D27 (i), (ii): sidecar write order and the L4 receipt-failure
// answer, by fault injection (not file permissions, so it holds as root):
// appendRecordLine throws on its first call while armed, then delegates to
// the real one.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { encodeMessage, withheldToolResult } from "../src/rpc.js";
import { cleanupTmpDir, makeTmpDir } from "./helpers.js";
import { event, loadFixture, recompute, startB525, toolsCall } from "./b525-helpers.js";

const fault = vi.hoisted(() => ({ armed: false, thrown: 0 }));
vi.mock("../src/vendor/recorder/index.js", async () => {
  const actual = await vi.importActual<typeof import("../src/vendor/recorder/index.js")>("../src/vendor/recorder/index.js");
  return {
    ...actual,
    appendRecordLine: (...a: Parameters<typeof actual.appendRecordLine>) => {
      if (fault.armed) {
        fault.armed = false;
        fault.thrown += 1;
        throw new Error("injected appendRecordLine failure");
      }
      return actual.appendRecordLine(...a);
    },
  };
});

const PAYMENT = (loadFixture("T3").client.params["_meta"] as Record<string, unknown>)["x402/payment"];
const RESULT = (id: number) => JSON.stringify({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: "ok" }] } });
const GATE_FAILED = (id: number) => encodeMessage(withheldToolResult(id, "gate receipt could not be written")).trimEnd();

let tmp: string;
beforeEach(() => {
  tmp = makeTmpDir("b525-order-");
  fault.armed = false;
  fault.thrown = 0;
});
afterEach(() => cleanupTmpDir(tmp));

describe("D10: write order", () => {
  it("(i) a paid L4 answer whose append fails leaves one sidecar line, no record, and the withheld answer", async () => {
    const g = await startB525(tmp);
    fault.armed = true;
    g.send(toolsCall(7, { payment: PAYMENT }));
    await g.settle();
    g.answer(RESULT(7));
    await g.settle();
    expect(fault.thrown).toBe(1);
    expect(g.receipts()).toHaveLength(0);
    expect(g.sidecarLines()).toHaveLength(1);
    expect(g.toClient).toEqual([GATE_FAILED(7)]);
    await g.stop();
  });

  it("(ii) a retry with a later ts reuses the orphan's seq with another entry_hash; the recompute picks only the new line", async () => {
    const ts = ["2026-11-29T10:00:00.000Z", "2026-11-29T10:00:05.000Z"];
    let k = 0;
    const g = await startB525(tmp, { extra: { now: () => ts[Math.min(k++, 1)]! } });
    fault.armed = true;
    g.send(toolsCall(7, { payment: PAYMENT }));
    await g.settle();
    g.answer(RESULT(7));
    await g.settle();
    g.send(toolsCall(8, { payment: PAYMENT }));
    await g.settle();
    g.answer(RESULT(7).replace('"id":7', '"id":8'));
    await g.settle();
    const rs = g.receipts();
    const lines = g.sidecarLines();
    expect(rs).toHaveLength(1);
    expect(lines).toHaveLength(2);
    const orphan = JSON.parse(lines[0]!) as Record<string, unknown>;
    const fresh = JSON.parse(lines[1]!) as Record<string, unknown>;
    expect(orphan["seq"]).toBe(0);
    expect(rs[0]!.seq).toBe(0);
    expect(fresh["entry_hash"]).not.toBe(orphan["entry_hash"]);
    expect(recompute(rs, lines)).toEqual([{ seq: 0, matched: [1] }]);
    expect(event(rs[0]!)["payment_hash"]).toBe(orphan["payment_hash"]);
    await g.stop();
  });

  it("(iii) with a fixed ts and the same call, the retry's entry_hash equals the orphan's; both lines match and agree", async () => {
    const g = await startB525(tmp, { extra: { now: () => "2026-11-29T10:00:00.000Z" } });
    fault.armed = true;
    g.send(toolsCall(7, { payment: PAYMENT }));
    await g.settle();
    g.answer(RESULT(7));
    await g.settle();
    g.send(toolsCall(7, { payment: PAYMENT }));
    await g.settle();
    g.answer(RESULT(7));
    await g.settle();
    const rs = g.receipts();
    const lines = g.sidecarLines();
    expect(rs).toHaveLength(1);
    expect(lines).toHaveLength(2);
    expect(lines[0]).toBe(lines[1]);
    expect(recompute(rs, lines)).toEqual([{ seq: 0, matched: [0, 1] }]);
    await g.stop();
  });
});

describe("D27: the L4 receipt-failure answer", () => {
  it("(i) an unpaid L4 result: no receipt, not relayed, the exact withheld answer", async () => {
    const g = await startB525(tmp);
    fault.armed = true;
    g.send(toolsCall(7));
    await g.settle();
    g.answer(RESULT(7));
    await g.settle();
    expect(g.receipts()).toHaveLength(0);
    expect(g.toClient).toEqual([GATE_FAILED(7)]);
    const m = JSON.parse(g.toClient[0]!) as { result: { isError: boolean; content: { type: string; text: string }[] } };
    expect(m.result.isError).toBe(true);
    expect(m.result.content).toEqual([
      {
        type: "text",
        text:
          "[gate withheld] this call was forwarded to the server and may have run and may have been paid for; " +
          "do not assume it did not run. gate receipt could not be written; result withheld (fail-closed)",
      },
    ]);
    expect(m.result.content[0]!.text).not.toContain("[gate denied]");
    expect(g.sidecarLines()).toHaveLength(0);
    await g.stop();
  });

  it("(ii) the same for an L4 JSON-RPC error answer", async () => {
    const g = await startB525(tmp);
    fault.armed = true;
    g.send(toolsCall(7));
    await g.settle();
    g.answer('{"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"Method not found"}}');
    await g.settle();
    expect(g.receipts()).toHaveLength(0);
    expect(g.toClient).toEqual([GATE_FAILED(7)]);
    await g.stop();
  });
});
