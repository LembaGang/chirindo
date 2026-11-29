// B-525 D4, D7, D11, D12: the x402_status decision table (spec section 6.4),
// one test per fixture in test/fixtures/x402-mcp/ (T6 one per listed cause,
// T7 one per listed writer). Expected hashes in the fixtures were computed
// with @truestamp/canonify 2.1.0 (conformance/verify-harness/
// build-x402-mcp-fixtures.mjs), not with chirindo's canonicalizer.

import { createHash } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { jcs, resultHash } from "../src/vendor/recorder/index.js";
import { cleanupTmpDir, makeTmpDir } from "./helpers.js";
import { event, loadFixture, loadFixtures, startB525, toolsCall } from "./b525-helpers.js";

const sha = (t: string) => "sha256:" + createHash("sha256").update(Buffer.from(t, "utf8")).digest("hex");

let tmp: string;
beforeEach(() => {
  tmp = makeTmpDir("b525-table-");
});
afterEach(() => cleanupTmpDir(tmp));

const fixtures = loadFixtures();

describe("D4: one test per table row", () => {
  it("covers every row T1..T16, nine T6 causes and three T7 writers", () => {
    const rows = new Set(fixtures.map((f) => f.row));
    for (let i = 1; i <= 16; i++) expect(rows.has(`T${i}`)).toBe(true);
    expect(fixtures.filter((f) => f.row === "T6")).toHaveLength(9);
    expect(fixtures.filter((f) => f.row === "T7")).toHaveLength(3);
  });

  for (const f of fixtures) {
    it(`${f.name} (${f.row}): ${f.description}`, async () => {
      const g = await startB525(tmp);
      g.send(f.client);
      await g.settle();
      expect(g.forwarded).toHaveLength(1);
      g.answer(f.downstream);
      await g.settle();
      const rs = g.receipts();
      expect(rs).toHaveLength(1);
      const e = event(rs[0]!);
      expect(e["decision"]).toBe("allow");
      expect(e["outcome"]).toBe(f.expect.outcome);
      if (f.expect.x402_status === null) expect(e).not.toHaveProperty("x402_status");
      else expect(e["x402_status"]).toBe(f.expect.x402_status);
      if (f.expect.error_hash === null) expect(e).not.toHaveProperty("error_hash");
      else expect(e["error_hash"]).toBe(f.expect.error_hash);
      if (f.expect.payment_hash === null) expect(e).not.toHaveProperty("payment_hash");
      else expect(e["payment_hash"]).toBe(f.expect.payment_hash);
      if (f.expect.result_hash === null) expect(e).not.toHaveProperty("result_hash");
      else expect(e["result_hash"]).toBe(f.expect.result_hash);
      // An L4 answer is relayed unchanged.
      expect(g.toClient).toEqual([f.downstream]);
      // D11: the sidecar recomputes the payment_hash, for paid fixtures only.
      const side = g.sidecarLines();
      if (f.paid) {
        expect(side).toHaveLength(1);
        const l = JSON.parse(side[0]!) as Record<string, unknown>;
        const pj = l["payment_jcs"] as string;
        expect(pj).toBe(f.expect.payment_jcs);
        expect(sha(pj)).toBe(e["payment_hash"]);
        expect(sha(pj)).toBe(f.expect.payment_hash);
        expect(jcs(JSON.parse(pj))).toBe(pj);
        expect(l["seq"]).toBe(rs[0]!.seq);
      } else {
        expect(side).toHaveLength(0);
      }
      await g.stop();
    });
  }
});

describe("D7: duplicate-member downstream lines", () => {
  it("a duplicate `success` inside the settle response: no x402_status, lenient result_hash, stderr names it", async () => {
    const g = await startB525(tmp);
    const f = loadFixture("T3");
    g.send(f.client);
    await g.settle();
    const line =
      '{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"ok"}],"isError":false,' +
      '"_meta":{"x402/payment-response":{"success":false,"success":true,"network":"eip155:84532"}}}}';
    g.answer(line);
    await g.settle();
    const [r] = g.receipts();
    const e = event(r!);
    expect(e).not.toHaveProperty("x402_status");
    expect(e["outcome"]).toBe("executed");
    expect(e["result_hash"]).toBe(resultHash((JSON.parse(line) as { result: unknown }).result));
    expect(g.logs.some((l) => l.includes("duplicate_member") && l.includes("success"))).toBe(true);
    await g.stop();
  });

  it("an error answer with a duplicate member: errored, no error_hash, no x402_status", async () => {
    const g = await startB525(tmp);
    g.send(toolsCall(7));
    await g.settle();
    g.answer('{"jsonrpc":"2.0","id":7,"error":{"code":402,"code":402,"message":"Payment required","data":{"x402Version":2,"accepts":[]}}}');
    await g.settle();
    const e = event(g.receipts()[0]!);
    expect(e["outcome"]).toBe("errored");
    expect(e).not.toHaveProperty("error_hash");
    expect(e).not.toHaveProperty("x402_status");
    await g.stop();
  });
});

describe("D12: request_commitment ignores the payment", () => {
  it("a paid and an unpaid allowed call with equal server, tool and arguments commit equally", async () => {
    const g = await startB525(tmp);
    const paid = loadFixture("T2");
    g.send(toolsCall(1));
    await g.settle();
    g.answer('{"jsonrpc":"2.0","id":1,"result":{"content":[]}}');
    await g.settle();
    g.send({ ...paid.client, id: 2 });
    await g.settle();
    g.answer('{"jsonrpc":"2.0","id":2,"result":{"content":[]}}');
    await g.settle();
    const [a, b] = g.receipts();
    expect(event(a!)).not.toHaveProperty("payment_hash");
    expect(event(b!)["payment_hash"]).toBe(paid.expect.payment_hash);
    expect(a!.request_commitment).toBe(b!.request_commitment);
    expect(a!.gate!.request_commitment).toBe(b!.gate!.request_commitment);
    await g.stop();
  });
});
