// Two reference witnesses, run by "different parties" (different keys, names
// and ports), behind the existing issuer-records adapter with require: 2.
// Everything goes through the existing client paths: the adapter's
// witnessCheckpoint, prove(), and verifyIssuerProof reading each witness
// online. Nothing here reimplements the client. Loopback only.

import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { openIssuerRecords, verifyIssuerProof, type IssuerProofResult, type IssuerRecords } from "../src/issuer-records/index.js";
import { rfc7638Thumbprint } from "../src/vendor/recorder/index.js";
import { startReferenceWitness, type RunningWitness } from "../src/reference-witness/node.js";
import { CLI_ENTRY, TSX_CLI, cleanupTmpDir, makeTmpDir } from "./helpers.js";
import { ISS, testClock, writeToken } from "./issuer-records-helpers.js";

const dirs: string[] = [];
const closers: (() => Promise<void>)[] = [];
afterEach(async () => {
  for (const c of closers.splice(0)) await c().catch(() => {});
  for (const d of dirs.splice(0)) cleanupTmpDir(d);
});
function tmp(): string {
  const d = makeTmpDir("ref-witness-interop-");
  dirs.push(d);
  return d;
}
async function witness(opts: Parameters<typeof startReferenceWitness>[0]): Promise<RunningWitness> {
  const w = await startReferenceWitness(opts);
  closers.push(w.close);
  return w;
}

// The adapter as an issuer would configure it: Headless Oracle's witness
// would be one entry, here both are reference witnesses. Witness A is pinned
// by the public key file its data directory holds (which carries its key id),
// witness B by its hex key alone.
function openTwo(dir: string, a: RunningWitness, b: RunningWitness, clock = testClock()): IssuerRecords {
  const h = openIssuerRecords({
    dir,
    issuer: ISS,
    witnesses: [
      { baseUrl: a.url, name: a.name, pinnedKey: a.publicKeyPath ?? a.publicKeyHex },
      { baseUrl: b.url, name: b.name, pinnedKey: b.publicKeyHex },
    ],
    require: 2,
    checkpointEvery: { records: 1_000_000, seconds: 3600 },
    now: clock.now,
  });
  closers.push(() => h.close());
  return h;
}

// The CLI as a child that does not block this process: the witnesses it
// reads are served from here, which a spawnSync would stall.
function runCliAsync(args: string[]): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((done) => {
    const c = spawn(process.execPath, [TSX_CLI, CLI_ENTRY, ...args], { stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    c.stdout.on("data", (d: Buffer) => (stdout += d.toString("utf8")));
    c.stderr.on("data", (d: Buffer) => (stderr += d.toString("utf8")));
    c.on("exit", (status) => done({ status, stdout, stderr }));
  });
}

function keys(...ws: RunningWitness[]) {
  return ws.map((w) => ({ name: w.name, publicKeyHex: w.publicKeyHex, keyId: w.keyId, baseUrl: w.url }));
}
function check(r: IssuerProofResult, id: string) {
  return r.checks.find((c) => c.id === id)!;
}

describe("reference witness interop: two operators, require 2", () => {
  it("two reference witnesses cover every head, and the proof verifies OK with both required", { timeout: 30_000 }, async () => {
    const a = await witness({ dir: tmp(), name: "witness-a.example" });
    const b = await witness({ name: "witness-b.example" });
    expect(a.publicKeyHex).not.toBe(b.publicKeyHex);
    const h = openTwo(tmp(), a, b);
    for (let i = 0; i < 3; i++) writeToken(h, `other-${i}`, ["1.00"]);
    writeToken(h, "jti-both", ["10.00", "5.00"]);
    await h.checkpointNow();
    const st = h.status();
    expect(st.witnesses.map((w) => [w.name, w.failures_total, w.unwitnessed.length])).toEqual([
      ["witness-a.example", 0, 0],
      ["witness-b.example", 0, 0],
    ]);

    const bundle = h.prove({ iss: ISS, jti: "jti-both" });
    const seg = bundle.segments[0]!;
    expect(new Set(seg.receipts.map((r) => r["witness"]))).toEqual(new Set(["witness-a.example", "witness-b.example"]));
    const r = await verifyIssuerProof(bundle, { witnessKeys: keys(a, b), require: 2, issuerKeyThumbprint: rfc7638Thumbprint(h.publicKey) });
    expect(r.verdict, JSON.stringify(r.checks, null, 1)).toBe("OK");
    expect(r.checks.filter((c) => c.state !== "info").map((c) => [c.id, c.state])).toEqual([
      ["bundle", "pass"],
      ["records", "pass"],
      ["chain", "pass"],
      ["issuer-key", "pass"],
      ["coverage", "pass"],
      ["receipt-consistency", "pass"],
      ["receipt-completeness", "pass"],
    ]);
    expect(check(r, "coverage").detail).toContain("covered by witness-a.example, witness-b.example");
    // The same check from the command line, as the README gives it: witness A
    // pinned by its public key file (which carries its key id), B by hex.
    const bundlePath = join(tmp(), "proof.json");
    writeFileSync(bundlePath, JSON.stringify(bundle));
    const cli = await runCliAsync([
      "issuer-proof-check", bundlePath, "--require", "2", "--expect-thumbprint", rfc7638Thumbprint(h.publicKey),
      "--witness-key", a.publicKeyPath!, "--witness", a.url, "--witness-name", a.name,
      "--witness-key", b.publicKeyHex, "--witness", b.url, "--witness-name", b.name,
    ]);
    expect(cli.stdout.trim().split("\n").pop(), cli.stdout + cli.stderr).toBe("VERDICT OK");
    expect(cli.status).toBe(0);
    // Each witness was read online, independently of the bundle.
    expect(check(r, "receipt-completeness").detail).toMatch(/witness-a\.example, session .*receipt\(s\) read/);
    expect(check(r, "receipt-completeness").detail).toMatch(/witness-b\.example, session .*receipt\(s\) read/);
  });

  it("with one witness stopped before the final checkpoint, the proof reports the shortfall; the witness catches up once back", async () => {
    const a = await witness({ name: "witness-a.example" });
    const bDir = tmp();
    const b = await witness({ dir: bDir, name: "witness-b.example" });
    const h = openTwo(tmp(), a, b);
    writeToken(h, "jti-short", ["10.00"]);
    await h.checkpointNow();
    expect(h.status().witnesses.map((w) => w.failures_total)).toEqual([0, 0]);

    // Witness B goes away; the token gets one more charge; the final
    // checkpoint reaches A only.
    const bPort = Number(new URL(b.url).port);
    await b.close();
    h.append({ type: "charge", iss: ISS, jti: "jti-short", amount: "5.00", currency: "USD", at: "2026-12-20T10:05:00Z" });
    await h.checkpointNow();
    const st = h.status();
    expect(st.witnesses[0]!.failures_total).toBe(0);
    expect(st.witnesses[1]!.failures_total).toBe(1);
    expect(st.witnesses[1]!.failures[0]!.error).toBe("witness_unreachable");
    expect(st.witnesses[1]!.unwitnessed).toHaveLength(1);

    const tp = rfc7638Thumbprint(h.publicKey);
    const short = await verifyIssuerProof(h.prove({ iss: ISS, jti: "jti-short" }), { witnessKeys: keys(a, b), require: 2, issuerKeyThumbprint: tp });
    expect(short.verdict).toBe("NOT-VERIFIED");
    expect(check(short, "coverage").state).toBe("not-verified");
    expect(check(short, "coverage").detail).toMatch(/1 of the 2 required witness\(es\) signed a head at or after the last record/);
    // Nothing in it is contradicted: the shortfall is missing coverage, not tampering.
    expect(short.checks.some((c) => c.state === "fail")).toBe(false);

    // The same proof with one witness required reads OK on A alone.
    const one = await verifyIssuerProof(h.prove({ iss: ISS, jti: "jti-short" }), { witnessKeys: keys(a), require: 1, issuerKeyThumbprint: tp });
    expect(one.verdict, JSON.stringify(one.checks, null, 1)).toBe("OK");

    // B restarts from its data directory on the same address; the adapter's
    // next round sends it the head it missed, and two witnesses cover it again.
    const back = await witness({ dir: bDir, port: bPort });
    expect([back.url, back.publicKeyHex]).toEqual([b.url, b.publicKeyHex]);
    await h.checkpointNow();
    expect(h.status().witnesses[1]!.unwitnessed).toHaveLength(0);
    const ok = await verifyIssuerProof(h.prove({ iss: ISS, jti: "jti-short" }), { witnessKeys: keys(a, back), require: 2, issuerKeyThumbprint: tp });
    expect(ok.verdict, JSON.stringify(ok.checks, null, 1)).toBe("OK");
  });
});
