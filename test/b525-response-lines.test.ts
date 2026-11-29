// B-525 D5, D6, D26, D27 (iii): the response-line rules L3, L5 and L8
// (spec section 7) and the closed-id bound.

import { mkdirSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { denyToolResult, encodeMessage, withheldToolResult } from "../src/rpc.js";
import { sidecarPath } from "../src/payment-sidecar.js";
import { cleanupTmpDir, makeTmpDir } from "./helpers.js";
import { WITHHELD_PREFIX, event, loadFixture, startB525, textOf, toolsCall } from "./b525-helpers.js";

let tmp: string;
beforeEach(() => {
  tmp = makeTmpDir("b525-lines-");
});
afterEach(() => {
  vi.useRealTimers();
  cleanupTmpDir(tmp);
});

const PAYMENT = (loadFixture("T3").client.params["_meta"] as Record<string, unknown>)["x402/payment"];
const PAID_HASH = loadFixture("T3").expect.payment_hash!;
const MIN = 60_000;

const RESULT_7 = '{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"late"}]}}';
const METHOD_RESULT_7 = '{"jsonrpc":"2.0","id":7,"method":"x","result":{"content":[]}}';
const METHOD_ERROR_7 = '{"jsonrpc":"2.0","id":7,"method":"x","error":{"code":-32000,"message":"m"}}';
const REQUEST_7 = '{"jsonrpc":"2.0","id":7,"method":"sampling/createMessage","params":{"messages":[],"maxTokens":10}}';

const L5_SHAPES: Array<[string, string]> = [
  ["method plus result", METHOD_RESULT_7],
  ["method plus an object error, no result", METHOD_ERROR_7],
  ['result plus "error": null', '{"jsonrpc":"2.0","id":7,"result":{"content":[]},"error":null}'],
  ["result plus an object error", '{"jsonrpc":"2.0","id":7,"result":{"content":[]},"error":{"code":1,"message":"m"}}'],
  ["neither result nor error", '{"jsonrpc":"2.0","id":7}'],
  ['"error": "boom"', '{"jsonrpc":"2.0","id":7,"error":"boom"}'],
];

const WITHHELD_WRITTEN = encodeMessage(withheldToolResult(7, "the server's answer was not a JSON-RPC response")).trimEnd();

describe("D5: L3, a downstream request under a pending id", () => {
  it("(i) is relayed raw with no receipt; the real answer then gets the one ALLOW receipt", async () => {
    const g = await startB525(tmp);
    g.send(toolsCall(7));
    await g.settle();
    g.answer(REQUEST_7);
    await g.settle();
    expect(g.toClient).toEqual([REQUEST_7]);
    expect(g.receipts()).toHaveLength(0);
    g.answer(RESULT_7);
    await g.settle();
    expect(g.toClient).toEqual([REQUEST_7, RESULT_7]);
    const rs = g.receipts();
    expect(rs).toHaveLength(1);
    expect(event(rs[0]!)["outcome"]).toBe("executed");
    expect(event(rs[0]!)).toHaveProperty("result_hash");
    expect(g.handle.receiptCount()).toBe(1);
    await g.stop();
  });

  it("(ii) method plus result under the pending id is an L5 close, not relayed", async () => {
    const g = await startB525(tmp);
    g.send(toolsCall(7));
    await g.settle();
    g.answer(METHOD_RESULT_7);
    await g.settle();
    expect(g.toClient).toEqual([WITHHELD_WRITTEN]);
    expect(event(g.receipts()[0]!)["outcome"]).toBe("errored");
    await g.stop();
  });
});

describe("D6: L5 closes", () => {
  for (const [shape, line] of L5_SHAPES) {
    for (const paid of [false, true]) {
      it(`${shape}, ${paid ? "paid" : "unpaid"}`, async () => {
        const g = await startB525(tmp);
        g.send(paid ? toolsCall(7, { payment: PAYMENT }) : toolsCall(7));
        await g.settle();
        g.answer(line);
        await g.settle();
        // Not relayed; the withheld answer instead.
        expect(g.toClient).toHaveLength(1);
        expect(g.toClient[0]).toBe(WITHHELD_WRITTEN);
        const text = textOf(g.toClient[0]!)!;
        expect(text.startsWith(WITHHELD_PREFIX)).toBe(true);
        expect(text).not.toContain("[gate denied]");
        // One ALLOW receipt, errored, no result_hash, error_hash, x402_status.
        const rs = g.receipts();
        expect(rs).toHaveLength(1);
        const e = event(rs[0]!);
        expect(e["decision"]).toBe("allow");
        expect(e["outcome"]).toBe("errored");
        expect(e).not.toHaveProperty("result_hash");
        expect(e).not.toHaveProperty("error_hash");
        expect(e).not.toHaveProperty("x402_status");
        if (paid) {
          expect(e["payment_hash"]).toBe(PAID_HASH);
          expect(g.sidecarLines()).toHaveLength(1);
          expect(g.logs.some((l) => l.startsWith("[proxy] CLOSE id=7") && l.includes(`payment_hash=${PAID_HASH}`))).toBe(true);
        } else {
          expect(e).not.toHaveProperty("payment_hash");
          expect(g.sidecarLines()).toHaveLength(0);
        }
        // The pending entry is gone: later lines under id 7 hit L8.
        const before = g.logs.length;
        for (const late of [RESULT_7, METHOD_RESULT_7, METHOD_ERROR_7]) g.answer(late);
        await g.settle();
        expect(g.toClient).toHaveLength(1);
        const drops = g.logs.slice(before).filter((l) => l.startsWith("[proxy] DROP downstream line with id=7"));
        expect(drops).toHaveLength(3);
        expect(g.receipts()).toHaveLength(1);
        // A downstream request (method, neither result nor error) is relayed.
        g.answer(REQUEST_7);
        await g.settle();
        expect(g.toClient).toEqual([WITHHELD_WRITTEN, REQUEST_7]);
        // A new client tools/call with id 7 is refused with -32600 and a DENY receipt.
        const fwd = g.forwarded.length;
        g.send(toolsCall(7));
        await g.settle();
        expect(g.forwarded).toHaveLength(fwd);
        const refusal = JSON.parse(g.toClient[2]!) as { id: unknown; error: { code: number; message: string } };
        expect(refusal.id).toBe(7);
        expect(refusal.error.code).toBe(-32600);
        expect(refusal.error.message).toBe(
          "Invalid Request: a tools/call with this id was closed by the gate and the id is not yet reusable",
        );
        const after = g.receipts();
        expect(after).toHaveLength(2);
        expect(event(after[1]!)["decision"]).toBe("deny");
        expect(event(after[1]!)).not.toHaveProperty("payment_hash");
        await g.stop();
      });
    }
  }

  it("with the sidecar write failing, an L5 close writes no receipt and says so in the withheld answer", async () => {
    const g = await startB525(tmp);
    mkdirSync(sidecarPath(g.chainPath), { recursive: true });
    g.send(toolsCall(7, { payment: PAYMENT }));
    await g.settle();
    g.answer('{"jsonrpc":"2.0","id":7}');
    await g.settle();
    expect(g.receipts()).toHaveLength(0);
    expect(g.toClient).toEqual([
      encodeMessage(
        withheldToolResult(7, "the server's answer was not a JSON-RPC response and the gate receipt could not be written"),
      ).trimEnd(),
    ]);
    expect(textOf(g.toClient[0]!)).toContain("gate receipt could not be written");
    expect(g.logs.some((l) => l.includes("receipt write FAILED") && l.includes(PAID_HASH))).toBe(true);
    await g.stop();
  });

  it("denyToolResult's bytes for its remaining caller equal the literal taken at a885f850", () => {
    // Captured from the base tree's dist/rpc.js (scratch log denyToolResult_base_literal.txt).
    expect(encodeMessage(denyToolResult(7, "policy says no"))).toBe(
      '{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"[gate denied] policy says no"}],"isError":true}}\n',
    );
  });
});

describe("D26: the closed-id bound", () => {
  const clock = () => {
    let t = 1_000_000;
    return { now: () => t, advance: (ms: number) => (t += ms) };
  };
  const close = async (g: Awaited<ReturnType<typeof startB525>>, id: number) => {
    g.send(toolsCall(id));
    await g.settle();
    g.answer(JSON.stringify({ jsonrpc: "2.0", id }));
    await g.settle();
  };

  it("(i) a late result is dropped at t+14:59 and relayed raw with no receipt at t+15:01", async () => {
    const c = clock();
    const g = await startB525(tmp, { extra: { clockMs: c.now } });
    await close(g, 7);
    c.advance(14 * MIN + 59_000);
    g.answer(RESULT_7);
    await g.settle();
    expect(g.toClient).toHaveLength(1);
    expect(g.logs.some((l) => l.startsWith("[proxy] DROP downstream line with id=7"))).toBe(true);
    c.advance(2_000);
    g.answer(RESULT_7);
    await g.settle();
    expect(g.toClient).toEqual([WITHHELD_WRITTEN, RESULT_7]);
    expect(g.receipts()).toHaveLength(1);
    await g.stop();
  });

  it("(ii) after 1025 closes the first id is evicted (relayed) and the 2nd and 1025th are dropped", async () => {
    const c = clock();
    const g = await startB525(tmp, { extra: { clockMs: c.now } });
    const N = 1025;
    // Calls and answers in two bursts, one id each; ids 1000..2024.
    g.send(Array.from({ length: N }, (_, k) => JSON.stringify(toolsCall(1000 + k))).join("\n"));
    await g.settle();
    expect(g.forwarded).toHaveLength(N);
    g.answer(Array.from({ length: N }, (_, k) => JSON.stringify({ jsonrpc: "2.0", id: 1000 + k })).join("\n"));
    for (let i = 0; i < 400 && g.toClient.length < N; i++) await g.settle();
    expect(g.toClient).toHaveLength(N);
    const late = (id: number) => JSON.stringify({ jsonrpc: "2.0", id, result: { content: [] } });
    g.answer(late(1000));
    g.answer(late(1001));
    g.answer(late(1000 + N - 1));
    await g.settle();
    expect(g.toClient.slice(N)).toEqual([late(1000)]);
    const drops = g.logs.filter((l) => l.startsWith("[proxy] DROP downstream line"));
    expect(drops.map((l) => /id=(\d+)/.exec(l)![1])).toEqual(["1001", String(1000 + N - 1)]);
    await g.stop();
  }, 180_000);

  it("(iii) reuse within the bound is refused; a client response is forwarded; after age-out the id is usable", async () => {
    const c = clock();
    const g = await startB525(tmp, { extra: { clockMs: c.now } });
    await close(g, 7);
    let fwd = g.forwarded.length;
    // tools/call reuse: -32600 with id 7 and a DENY receipt, not forwarded.
    g.send(toolsCall(7));
    await g.settle();
    expect(g.forwarded).toHaveLength(fwd);
    const r1 = JSON.parse(g.toClient.at(-1)!) as { id: unknown; error: { code: number } };
    expect([r1.id, r1.error.code]).toEqual([7, -32600]);
    expect(g.receipts()).toHaveLength(2);
    expect(event(g.receipts()[1]!)["decision"]).toBe("deny");
    // ping reuse: -32600 with id 7, no receipt, not forwarded.
    g.send({ jsonrpc: "2.0", id: 7, method: "ping" });
    await g.settle();
    expect(g.forwarded).toHaveLength(fwd);
    const r2 = JSON.parse(g.toClient.at(-1)!) as { id: unknown; error: { code: number; message: string } };
    expect([r2.id, r2.error.code, r2.error.message]).toEqual([
      7,
      -32600,
      "Invalid Request: this id was closed by the gate and is not yet reusable",
    ]);
    expect(g.receipts()).toHaveLength(2);
    // A client response (no method) with id 7, to a downstream request: forwarded.
    const resp = '{"jsonrpc":"2.0","id":7,"result":{"role":"assistant","content":{"type":"text","text":"hi"}}}';
    g.send(resp);
    await g.settle();
    expect(g.forwarded.at(-1)).toBe(resp);
    fwd = g.forwarded.length;
    // After age-out: a tools/call with id 7 is allowed, forwarded and receipted.
    c.advance(15 * MIN + 1_000);
    g.send(toolsCall(7));
    await g.settle();
    expect(g.forwarded).toHaveLength(fwd + 1);
    g.answer(RESULT_7);
    await g.settle();
    expect(g.toClient.at(-1)).toBe(RESULT_7);
    const rs = g.receipts();
    expect(rs).toHaveLength(3);
    expect(event(rs[2]!)["outcome"]).toBe("executed");
    await g.stop();
  });

  it("(iv) the default clock is monotonic: moving Date.now() an hour does not age a closed id out", async () => {
    const g = await startB525(tmp);
    await close(g, 7);
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() + 60 * MIN);
    g.answer(RESULT_7);
    await g.settle();
    expect(g.toClient).toEqual([WITHHELD_WRITTEN]);
    expect(g.logs.some((l) => l.startsWith("[proxy] DROP downstream line with id=7"))).toBe(true);
    vi.useRealTimers();
    await g.stop();
  });

  it("(v) lazy age-out on the client side: with no downstream line, a reuse at t+16 min is accepted", async () => {
    const c = clock();
    const g = await startB525(tmp, { extra: { clockMs: c.now } });
    await close(g, 7);
    const fwd = g.forwarded.length;
    c.advance(16 * MIN);
    g.send(toolsCall(7));
    await g.settle();
    expect(g.forwarded).toHaveLength(fwd + 1);
    g.answer(RESULT_7);
    await g.settle();
    const rs = g.receipts();
    expect(rs).toHaveLength(2);
    expect(event(rs[1]!)["decision"]).toBe("allow");
    expect(event(rs[1]!)["outcome"]).toBe("executed");
    await g.stop();
  });
});

describe("D27 (iii): the policy deny still says [gate denied]", () => {
  it("a policy-denied call gets denyToolResult's text", async () => {
    const g = await startB525(tmp, { policy: { deny: [{ tool: "get_weather", reason: "no weather" }] } });
    g.send(toolsCall(7));
    await g.settle();
    expect(g.forwarded).toHaveLength(0);
    expect(g.toClient).toEqual([encodeMessage(denyToolResult(7, "no weather")).trimEnd()]);
    expect(textOf(g.toClient[0]!)!.startsWith("[gate denied] ")).toBe(true);
    await g.stop();
  });
});
