// B-525 D8, D9, D13, D14, D23: the payment-preimage sidecar (spec section 8).

import { mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { encodeMessage, withheldToolResult } from "../src/rpc.js";
import { sidecarDir, sidecarPath } from "../src/payment-sidecar.js";
import { witnessPubFromRaw, type WitnessTarget } from "../src/witness.js";
import { cleanupTmpDir, makeTmpDir } from "./helpers.js";
import { event, loadFixture, recompute, startB525, textOf, toolsCall } from "./b525-helpers.js";
import { STUB_WITNESS_NAME, startStubWitness } from "./witness-stub.js";

const T3 = loadFixture("T3");
const PAYMENT = (T3.client.params["_meta"] as Record<string, unknown>)["x402/payment"] as {
  payload: { signature: string };
};
const PAID_HASH = T3.expect.payment_hash!;
const RESULT = (id: number) => JSON.stringify({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: "ok" }] } });

let tmp: string;
beforeEach(() => {
  tmp = makeTmpDir("b525-sidecar-");
});
afterEach(() => {
  vi.restoreAllMocks();
  cleanupTmpDir(tmp);
});

describe("D8: sidecar modes", () => {
  it.skipIf(process.platform === "win32")("directory 0700, file 0600 after a paid call", async () => {
    const g = await startB525(tmp);
    g.send(toolsCall(7, { payment: PAYMENT }));
    await g.settle();
    g.answer(RESULT(7));
    await g.settle();
    expect(g.receipts()).toHaveLength(1);
    expect(statSync(sidecarDir(g.chainPath)).mode & 0o777).toBe(0o700);
    expect(statSync(sidecarPath(g.chainPath)).mode & 0o777).toBe(0o600);
    await g.stop();
  });
});

describe("D9: sidecar write failure", () => {
  it("a directory at the sidecar path: no receipt, the withheld answer, not relayed, payment_hash on stderr", async () => {
    const g = await startB525(tmp);
    mkdirSync(sidecarPath(g.chainPath), { recursive: true });
    g.send(toolsCall(7, { payment: PAYMENT }));
    await g.settle();
    g.answer(RESULT(7));
    await g.settle();
    expect(g.receipts()).toHaveLength(0);
    expect(g.handle.receiptCount()).toBe(0);
    expect(g.toClient).toEqual([encodeMessage(withheldToolResult(7, "gate receipt could not be written")).trimEnd()]);
    const text = textOf(g.toClient[0]!)!;
    expect(text.startsWith("[gate withheld]")).toBe(true);
    expect(text).not.toContain("[gate denied]");
    const fail = g.logs.find((l) => l.includes("receipt write FAILED"));
    expect(fail).toBeDefined();
    expect(fail).toContain(`payment_hash=${PAID_HASH}`);
    expect(fail).toContain(sidecarPath(g.chainPath));
    await g.stop();
  });
});

describe("D13: deny and refusal receipts never carry payment_hash", () => {
  it("a policy-denied paid call", async () => {
    const g = await startB525(tmp, { policy: { deny: [{ tool: "get_weather", reason: "no" }] } });
    g.send(toolsCall(7, { payment: PAYMENT }));
    await g.settle();
    const [r] = g.receipts();
    expect(event(r!)["decision"]).toBe("deny");
    expect(event(r!)).not.toHaveProperty("payment_hash");
    expect(g.sidecarLines()).toHaveLength(0);
    expect(g.forwarded).toHaveLength(0);
    await g.stop();
  });

  it("a paid call refused for an unsafe integer", async () => {
    const g = await startB525(tmp);
    const line = JSON.stringify(toolsCall(7, { payment: PAYMENT })).replace('"city":"Harare"', '"city":"Harare","n":9007199254740993');
    g.send(line);
    await g.settle();
    const [r] = g.receipts();
    expect(event(r!)["decision"]).toBe("deny");
    expect(event(r!)).not.toHaveProperty("payment_hash");
    expect(g.sidecarLines()).toHaveLength(0);
    expect(g.forwarded).toHaveLength(0);
    expect((JSON.parse(g.toClient[0]!) as { error: { code: number } }).error.code).toBe(-32600);
    await g.stop();
  });
});

describe("D14: nothing of the payment reaches the witness", () => {
  it("no checkpoint POST body holds payment_jcs, payment_hash or the payment's signature", async () => {
    const stub = await startStubWitness();
    const bodies: string[] = [];
    const realFetch = globalThis.fetch;
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      if (init?.method === "POST" && typeof init.body === "string") bodies.push(init.body);
      return realFetch(input, init);
    });
    const witness: WitnessTarget = {
      baseUrl: stub.url,
      name: STUB_WITNESS_NAME,
      pinned: { pubObj: witnessPubFromRaw(Buffer.from(stub.publicKeyHex, "hex")), hex: stub.publicKeyHex, id: stub.keyId },
    };
    const g = await startB525(tmp, { extra: { checkpointEvery: 1, witness } });
    for (const id of [1, 2]) {
      g.send(toolsCall(id, { payment: PAYMENT }));
      await g.settle();
      g.answer(RESULT(id));
      await g.settle();
    }
    await g.handle.finalCheckpoint(3_000);
    await g.stop();
    await stub.close();
    expect(g.receipts()).toHaveLength(2);
    expect(g.sidecarLines()).toHaveLength(2);
    expect(bodies.length).toBeGreaterThan(0);
    expect(stub.posts).toBe(bodies.length);
    for (const b of bodies) {
      expect(b).not.toContain("payment_jcs");
      expect(b).not.toContain("payment_hash");
      expect(b).not.toContain(PAYMENT.payload.signature);
      expect(b).not.toContain(PAID_HASH.slice("sha256:".length));
    }
  });
});

describe("D23: the newline guard", () => {
  it("(i) a fragment with no final newline is closed, kept byte for byte, and skipped by the reader", async () => {
    const g = await startB525(tmp);
    const p = sidecarPath(g.chainPath);
    mkdirSync(sidecarDir(g.chainPath), { recursive: true });
    const fragment = '{"format":"chirindo-x402-preimage/1","seq":0,"entry_ha';
    writeFileSync(p, fragment);
    g.send(toolsCall(7, { payment: PAYMENT }));
    await g.settle();
    g.answer(RESULT(7));
    await g.settle();
    const raw = readFileSync(p, "utf8");
    expect(raw.startsWith(fragment + "\n")).toBe(true);
    const lines = raw.split("\n");
    expect(lines).toHaveLength(3); // fragment, the new line, "" after its "\n"
    expect(lines[2]).toBe("");
    expect(g.logs.filter((l) => l.includes("had no final newline"))).toHaveLength(1);
    expect(recompute(g.receipts(), g.sidecarLines())).toEqual([{ seq: 0, matched: [1] }]);
    await g.stop();
  });

  it("(ii) a complete line that lost its final newline stays byte for byte and still matches its record", async () => {
    const g = await startB525(tmp);
    const p = sidecarPath(g.chainPath);
    g.send(toolsCall(7, { payment: PAYMENT }));
    await g.settle();
    g.answer(RESULT(7));
    await g.settle();
    const first = readFileSync(p, "utf8");
    expect(first.endsWith("\n")).toBe(true);
    const line0 = first.slice(0, -1);
    writeFileSync(p, line0); // a power loss took only the "\n"
    g.send(toolsCall(8, { payment: PAYMENT }));
    await g.settle();
    g.answer(RESULT(8));
    await g.settle();
    const raw = readFileSync(p, "utf8");
    expect(raw.startsWith(line0 + "\n")).toBe(true);
    expect(raw.endsWith("\n")).toBe(true);
    expect(g.sidecarLines()[0]).toBe(line0);
    expect(recompute(g.receipts(), g.sidecarLines())).toEqual([
      { seq: 0, matched: [0] },
      { seq: 1, matched: [1] },
    ]);
    await g.stop();
  });

  it("a file that already ends in a newline gets no guard line", async () => {
    const g = await startB525(tmp);
    for (const id of [1, 2]) {
      g.send(toolsCall(id, { payment: PAYMENT }));
      await g.settle();
      g.answer(RESULT(id));
      await g.settle();
    }
    expect(g.logs.some((l) => l.includes("had no final newline"))).toBe(false);
    expect(g.sidecarLines()).toHaveLength(2);
    await g.stop();
  });
});
