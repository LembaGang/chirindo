// One deadline and one size limit for every answer from the network (src/ask.ts): a witness, or
// whoever stands in its way, that sends a byte now and then, or without end, holds nothing up.

import { spawn } from "node:child_process";
import { createServer, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { snapshotKeySet } from "../src/issuer-records/key-history.js";
import { verifyPaymentAttestation } from "../src/payment.js";
import { getJson } from "../src/witness-log/fetch.js";
import { readBlocks } from "../src/witness-log/receipt.js";
import { collectReceiptsFromWitness, fetchWitnessKey, fetchWitnessQuota } from "../src/witness.js";
import { TSX_LOADER_URL } from "./helpers.js";

const every = (ms: number, res: ServerResponse, f: () => void): void => {
  const t = setInterval(f, ms);
  res.on("close", () => clearInterval(t));
};
let server: Server;
let url: string;
let open = 0;
let dir: string;
beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "ask-"));
  server = createServer((req, res) => {
    const way = req.url!.split("/")[1]!;
    if (way === "silent") return; // not even headers
    res.writeHead(200, { "content-type": "application/json" });
    if (way === "drip") every(100, res, () => res.write(" "));
    else if (way === "flood") every(5, res, () => void (res.writableLength < 1 << 23 && res.write(Buffer.alloc(1 << 20, 32))));
    else if (way === "cut") res.write('{"receipts":['), setTimeout(() => res.destroy(), 50);
    else res.end(way === "rubbish" ? "\u0000<html>" : "{}");
  });
  server.on("connection", (s) => {
    open++;
    s.on("close", () => open--);
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => {
  server.closeAllConnections();
  server.close();
  rmSync(dir, { recursive: true, force: true });
});

// A process that collects its garbage all the time, asks once and has nothing else to do.
function asks(code: string): Promise<{ said: string; ms: number }> {
  const src = (f: string): string => JSON.stringify(pathToFileURL(fileURLToPath(new URL(`../src/${f}`, import.meta.url))).href);
  const script = join(dir, `${Math.random().toString(36).slice(2)}.mjs`);
  writeFileSync(script, `const { getJson } = await import(${src("witness-log/fetch.ts")});\nconst { witnessCheckpoint, fetchWitnessQuota } = await import(${src("witness.ts")});\nsetInterval(() => globalThis.gc(), 20).unref();\nconst t = Date.now();\nconst r = await (async () => ${code})();\nconsole.log(JSON.stringify(r), Date.now() - t);\n`);
  return new Promise((done) => {
    const c = spawn(process.execPath, ["--expose-gc", "--import", TSX_LOADER_URL, script], { stdio: ["ignore", "pipe", "inherit"] });
    let said = "";
    let at = 0;
    c.stdout.on("data", (d) => ((said += d), (at = Date.now())));
    const kill = setTimeout(() => c.kill("SIGKILL"), 20_000);
    c.on("exit", () => {
      clearTimeout(kill);
      done({ said: said.trim() || "NEVER ENDED", ms: at === 0 ? Infinity : Date.now() - at });
    });
  });
}

describe("an answer that doesn't end", () => {
  it("ends at the deadline, and the process with it, whatever the garbage collection takes away", async () => {
    const got = await Promise.all(["drip", "silent"].flatMap((way) => [
      asks(`getJson("${url}/${way}", 1500, 1000)`),
      asks(`witnessCheckpoint({}, (await import("node:crypto")).generateKeyPairSync("ed25519").publicKey, { baseUrl: "${url}/${way}", name: "w" }, 1500)`),
    ]));
    for (const { said, ms } of got) {
      expect(said).toMatch(/took too long|witness_timeout/);
      const took = Number(/(\d+)$/.exec(said)![1]);
      expect(took).toBeGreaterThan(1_400);
      expect(took).toBeLessThan(4_000);
      expect(ms).toBeLessThan(2_000); // nothing left open kept it
    }
    await expect.poll(() => open, { timeout: 3_000 }).toBe(0);
  }, 40_000);

  it("a caller that stops ends it at once", async () => {
    const stop = new AbortController();
    setTimeout(() => stop.abort(), 100);
    const t = Date.now();
    expect(await getJson(`${url}/drip`, 60_000, 1000, stop.signal)).toMatchObject({ kind: "none" });
    expect(await getJson(`${url}/drip`, 60_000, 1000, stop.signal)).toMatchObject({ kind: "none" }); // stopped before it began
    expect(Date.now() - t).toBeLessThan(2_000);
  });
});

describe("an answer that is too long", () => {
  it("is read up to a limit and no further, in every place that asks", async () => {
    const before = process.memoryUsage().rss;
    const base = `${url}/flood`;
    expect(await getJson(base, 9_000, 1 << 20)).toMatchObject({ why: "the witness's answer was too long" });
    expect(await collectReceiptsFromWitness(base, "k", "s")).toMatchObject({ ok: false, reason: expect.stringContaining("longer than") });
    expect(await fetchWitnessKey(base, "k")).toMatchObject({ ok: false, reason: expect.stringContaining("longer than") });
    expect(await fetchWitnessQuota(base, "k")).toBeNull();
    await expect(readBlocks(1, [base])).rejects.toThrow("longer than");
    await expect(snapshotKeySet({ jwksUrl: base })).rejects.toMatchObject({ code: "too-large" });
    expect(process.memoryUsage().rss - before).toBeLessThan(400 << 20);
    await expect.poll(() => open, { timeout: 10_000 }).toBe(0);
  }, 30_000);
  it("the payment check stops too", async () => {
    const att = Object.fromEntries((await import("../src/payment.js")).PAYMENT_ATTESTATION_FIELDS.map((f) => [f, "x"]));
    const v = await verifyPaymentAttestation({ ...att, signature: "x", type: "witness-payment-attestation/0.1", network: "base", amount_units: "1" } as never, { keysUrl: `${url}/flood`, payTo: `0x${"1".repeat(40)}`, rpcUrl: [] } as never);
    expect(JSON.stringify(v)).toContain("longer than");
  }, 30_000);
});

it("cut off, or rubbish: an error and no more", async () => {
  // Where the connection is to be closed, fetch can take what came before the cut for all of it.
  expect(await getJson(`${url}/cut`, 5_000, 1000)).toMatchObject({ kind: "none", why: expect.stringMatching(/^the witness( could not be reached|'s answer was not JSON)$/) });
  expect(await getJson(`${url}/rubbish`, 5_000, 1000)).toMatchObject({ kind: "none", why: "the witness's answer was not JSON" });
});
