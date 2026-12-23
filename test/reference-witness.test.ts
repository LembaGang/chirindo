// The reference witness (src/reference-witness): its library, its file store
// and its CLI, exercised through the chirindo witness client (src/witness.ts)
// wherever the client has a code path for it. Every key is generated at run
// time; nothing listens beyond 127.0.0.1.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  RECORD_VERSION,
  generateKeyPair,
  jcsBytes,
  publicKeyBase64Url,
  rfc7638Thumbprint,
  signEd25519,
  type SignedCheckpoint,
} from "../src/vendor/recorder/index.js";
import type { KeyObject } from "node:crypto";
import {
  DEFAULT_WITNESS_KEY_ID,
  checkReceiptsWindow,
  collectReceiptsFromWitness,
  verifyWitnessSignature,
  witnessCheckpoint,
  witnessPubFromRaw,
  type WitnessTarget,
} from "../src/witness.js";
import {
  DEFAULT_REFERENCE_KEY_ID,
  MemoryWitnessStore,
  createReferenceWitness,
  flatJcs,
  generateWitnessJwk,
  importWitnessKey,
  verifyReceipt,
} from "../src/reference-witness/core.js";
import {
  CONFIG_FILE,
  PRIVATE_KEY_FILE,
  PUBLIC_KEY_FILE,
  RECEIPTS_FILE,
  serveHandler,
  startReferenceWitness,
  type RunningWitness,
} from "../src/reference-witness/node.js";
import { cleanupTmpDir, makeTmpDir, CLI_ENTRY } from "./helpers.js";

const dirs: string[] = [];
const closers: (() => Promise<void>)[] = [];
afterEach(async () => {
  for (const c of closers.splice(0)) await c().catch(() => {});
  for (const d of dirs.splice(0)) cleanupTmpDir(d);
});
function tmp(): string {
  const d = makeTmpDir("ref-witness-");
  dirs.push(d);
  return d;
}
async function witness(opts: Parameters<typeof startReferenceWitness>[0] = {}): Promise<RunningWitness> {
  const w = await startReferenceWitness({ name: "witness-a.example", ...opts });
  closers.push(w.close);
  return w;
}
function target(w: RunningWitness, pinned = true): WitnessTarget {
  return {
    baseUrl: w.url,
    name: w.name,
    ...(pinned ? { pinned: { pubObj: witnessPubFromRaw(Buffer.from(w.publicKeyHex, "hex")), hex: w.publicKeyHex, id: w.keyId } } : {}),
  };
}

// An issuer key and a checkpoint signed with it, as chirindo's recorder signs one.
function issuer() {
  const { privateKey, publicKey } = generateKeyPair();
  return { privateKey, publicKey, kid: rfc7638Thumbprint(publicKey) };
}
function checkpoint(
  iss: { privateKey: KeyObject; kid: string },
  o: { session?: string; count?: number; hash?: string; ts?: string } = {},
): SignedCheckpoint {
  const content = {
    v: RECORD_VERSION,
    type: "checkpoint" as const,
    session_id: o.session ?? "session-1",
    count: o.count ?? 3,
    last_entry_hash: o.hash ?? "sha256:" + "ab".repeat(32),
    ts: o.ts ?? "2026-12-20T10:00:00.000Z",
    kid: iss.kid,
  };
  return { ...content, sig: signEd25519(iss.privateKey, jcsBytes(content)) };
}
function body(cp: unknown, pub: KeyObject): string {
  return JSON.stringify({ checkpoint: cp, public_key_jwk: { kty: "OKP", crv: "Ed25519", x: publicKeyBase64Url(pub) } });
}
async function post(url: string, text: string, headers: Record<string, string> = {}) {
  const res = await fetch(`${url}/v1/witness/checkpoints`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: text,
  });
  return { status: res.status, body: (await res.json()) as Record<string, string> };
}

describe("reference witness: accepts, countersigns and stores", () => {
  it("a valid checkpoint gets a 201 receipt the client accepts and verifies", async () => {
    const clock = () => new Date("2026-12-20T11:00:00.000Z");
    const w = await witness({ now: clock });
    const iss = issuer();
    const cp = checkpoint(iss);
    const out = await witnessCheckpoint(cp, iss.publicKey, target(w));
    expect(out.error).toBeNull();
    const r = out.receipt!;
    expect(r).toEqual({
      type: "witness.checkpoint/1",
      witness: "witness-a.example",
      received_at: "2026-12-20T11:00:00.000Z",
      kid: iss.kid,
      session_id: "session-1",
      count: "3",
      last_entry_hash: cp.last_entry_hash,
      checkpoint_ts: cp.ts,
      checkpoint_sha256: "sha256:" + createHash("sha256").update(jcsBytes(cp)).digest("hex"),
      fork: "false",
      public_key_id: DEFAULT_WITNESS_KEY_ID,
      signature: r["signature"],
    });
    expect(Object.keys(r)).toEqual([
      "type", "witness", "received_at", "kid", "session_id", "count", "last_entry_hash",
      "checkpoint_ts", "checkpoint_sha256", "fork", "public_key_id", "signature",
    ]);
    expect(verifyWitnessSignature(r, witnessPubFromRaw(Buffer.from(w.publicKeyHex, "hex")))).toBe(true);
    expect(await verifyReceipt(r, w.publicKeyHex)).toBe(true);
  });

  it("an unpinned client fetches the key from GET /v5/keys and accepts the receipt", async () => {
    const w = await witness();
    const iss = issuer();
    const out = await witnessCheckpoint(checkpoint(iss), iss.publicKey, target(w, false));
    expect(out.error).toBeNull();
    const keys = (await (await fetch(`${w.url}/v5/keys`)).json()) as { keys: { key_id: string; public_key: string }[] };
    expect(keys.keys).toEqual([{ key_id: w.keyId, public_key: w.publicKeyHex, algorithm: "Ed25519" }]);
  });

  it("the default key id is the one the client assumes for a pinned key that names none", () => {
    expect(DEFAULT_REFERENCE_KEY_ID).toBe(DEFAULT_WITNESS_KEY_ID);
  });

  it("resubmitting a head returns the first receipt with 200, even with another ts", async () => {
    let t = Date.parse("2026-12-20T11:00:00.000Z");
    const w = await witness({ now: () => new Date((t += 1000)) });
    const iss = issuer();
    const first = await post(w.url, body(checkpoint(iss), iss.publicKey));
    expect(first.status).toBe(201);
    const again = await post(w.url, body(checkpoint(iss), iss.publicKey));
    expect(again.status).toBe(200);
    expect(again.body).toEqual(first.body);
    // Same identity, later ts: still the first receipt, which the client accepts.
    const later = checkpoint(iss, { ts: "2026-12-20T12:00:00.000Z" });
    const out = await witnessCheckpoint(later, iss.publicKey, target(w));
    expect(out.receipt).toEqual(first.body);
    expect(out.receipt!["checkpoint_ts"]).not.toBe(later.ts);
    const listed = await collectReceiptsFromWitness(w.url, iss.kid, "session-1");
    expect(listed).toEqual({ ok: true, receipts: [first.body] });
  });

  it("a second head at the same (kid, session_id, count) is stored with fork true, and the client reads TAMPERED fork", async () => {
    const w = await witness();
    const iss = issuer();
    const a = await witnessCheckpoint(checkpoint(iss, { hash: "sha256:" + "aa".repeat(32) }), iss.publicKey, target(w));
    const b = await witnessCheckpoint(checkpoint(iss, { hash: "sha256:" + "bb".repeat(32) }), iss.publicKey, target(w));
    expect(a.receipt!["fork"]).toBe("false");
    expect(b.receipt!["fork"]).toBe("true");
    // Another count, or another session, is no fork.
    const c = await witnessCheckpoint(checkpoint(iss, { count: 4, hash: "sha256:" + "cc".repeat(32) }), iss.publicKey, target(w));
    const d = await witnessCheckpoint(checkpoint(iss, { session: "session-2", hash: "sha256:" + "bb".repeat(32) }), iss.publicKey, target(w));
    expect([c.receipt!["fork"], d.receipt!["fork"]]).toEqual(["false", "false"]);

    const got = await collectReceiptsFromWitness(w.url, iss.kid, "session-1");
    expect(got.ok).toBe(true);
    const receipts = (got as { receipts: Record<string, string>[] }).receipts;
    expect(receipts.map((r) => [r["count"], r["last_entry_hash"]!.slice(7, 9)])).toEqual([["3", "aa"], ["3", "bb"], ["4", "cc"]]);
    const hashes = ["sha256:" + "01".repeat(32), "sha256:" + "02".repeat(32), "sha256:" + "aa".repeat(32)];
    const chk = checkReceiptsWindow(
      receipts,
      { kid: iss.kid, sessionId: "session-1", startCount: 1, entryHashes: hashes },
      target(w).pinned!,
      w.name,
    );
    expect(chk).toMatchObject({ kind: "tampered", count: 3, reason: "fork" });
  });
});

describe("reference witness: refuses what it must not countersign", () => {
  it("a bad signature, a wrong kid, a bad key and bad fields are 400 with their codes, and nothing is stored", async () => {
    const w = await witness();
    const iss = issuer();
    const cp = checkpoint(iss);
    const flip = (s: string) => (s[0] === "A" ? "B" : "A") + s.slice(1);
    const other = issuer();
    const cases: [string, string][] = [
      [body({ ...cp, sig: flip(cp.sig) }, iss.publicKey), "bad_signature"],
      [body({ ...cp, count: 4 }, iss.publicKey), "bad_signature"],
      [body(cp, other.publicKey), "kid_mismatch"],
      [body({ ...cp, sig: Buffer.from(cp.sig, "base64url").toString("hex").slice(0, 86) }, iss.publicKey), "bad_signature"],
      [JSON.stringify({ checkpoint: cp, public_key_jwk: { kty: "OKP", crv: "Ed25519", x: "x" } }), "bad_jwk"],
      [JSON.stringify({ checkpoint: cp, public_key_jwk: { kty: "OKP", crv: "Ed25519", x: publicKeyBase64Url(iss.publicKey), kid: "k" } }), "bad_jwk"],
      [body({ ...cp, count: 0 }, iss.publicKey), "bad_checkpoint_field"],
      [body({ ...cp, count: "3" }, iss.publicKey), "bad_checkpoint_field"],
      [body({ ...cp, last_entry_hash: "sha256:XYZ" }, iss.publicKey), "bad_checkpoint_field"],
      [body({ ...cp, ts: "yesterday" }, iss.publicKey), "bad_checkpoint_field"],
      [body({ ...cp, v: "evidence.action/0" }, iss.publicKey), "bad_checkpoint_field"],
      [body({ ...cp, extra: "x" }, iss.publicKey), "bad_checkpoint_shape"],
      [body("not an object", iss.publicKey), "bad_checkpoint_shape"],
      [JSON.stringify({ checkpoint: cp }), "bad_request"],
      [JSON.stringify({ checkpoint: cp, public_key_jwk: {}, more: 1 }), "bad_request"],
      ["[]", "bad_request"],
      ["{not json", "bad_request"],
    ];
    for (const [text, code] of cases) {
      const r = await post(w.url, text);
      expect([r.status, r.body["error"]], `${code}: ${text.slice(0, 80)}`).toEqual([400, code]);
      expect(r.body["docs"]).toBe(`${w.url}/v1/witness/spec`);
    }
    const listed = await collectReceiptsFromWitness(w.url, iss.kid, "session-1");
    expect(listed).toEqual({ ok: true, receipts: [] });
    // The client turns a refusal into an error code, never a receipt.
    const out = await witnessCheckpoint({ ...cp, sig: flip(cp.sig) }, iss.publicKey, target(w));
    expect(out).toEqual({ receipt: null, error: "bad_signature" });
  });

  it("a wrong content type, an oversized body and an Authorization header are refused", async () => {
    const w = await witness();
    const iss = issuer();
    const ok = body(checkpoint(iss), iss.publicKey);
    expect((await post(w.url, ok, { "content-type": "text/plain" })).body["error"]).toBe("bad_request");
    const big = ok.slice(0, -1) + `,"pad":"${"x".repeat(5000)}"}`;
    expect(await post(w.url, big)).toMatchObject({ status: 400, body: { error: "bad_request" } });
    // A body far over the limit is refused without being read whole.
    const huge = await new Promise<number>((done, fail) => {
      const u = new URL(w.url);
      const req = request(
        { host: u.hostname, port: Number(u.port), method: "POST", path: "/v1/witness/checkpoints", headers: { "content-type": "application/json" } },
        (res) => {
          res.resume();
          done(res.statusCode ?? 0);
        },
      );
      req.on("error", fail);
      req.write("x".repeat(64 * 1024));
      req.write("y".repeat(64 * 1024));
      req.end();
    });
    expect(huge).toBe(400);
    // This witness has no accounts: a key meant for another witness is refused.
    const auth = await post(w.url, ok, { authorization: "Bearer ho_live_" + "0".repeat(64) });
    expect([auth.status, auth.body["error"]]).toEqual([401, "invalid_key"]);
    expect(await collectReceiptsFromWitness(w.url, iss.kid, "session-1")).toEqual({ ok: true, receipts: [] });
  });

  it("GET refuses malformed queries and serves an unknown session as an empty list", async () => {
    const w = await witness();
    const kid = issuer().kid;
    const get = async (q: string) => (await fetch(`${w.url}/v1/witness/checkpoints?${q}`)).status;
    expect(await get("session_id=s")).toBe(400);
    expect(await get(`kid=${kid}`)).toBe(400);
    expect(await get("kid=short&session_id=s")).toBe(400);
    expect(await get(`kid=${kid}&session_id=${"s".repeat(129)}`)).toBe(400);
    expect(await get(`kid=${kid}&session_id=s&after=3:abc`)).toBe(400);
    expect(await get(`kid=${kid}&session_id=s&after=99999999999999999999:sha256:${"a".repeat(64)}`)).toBe(400);
    const r = await fetch(`${w.url}/v1/witness/checkpoints?kid=${kid}&session_id=s`);
    expect(r.headers.get("access-control-allow-origin")).toBe("*");
    expect(await r.json()).toEqual({ kid, session_id: "s", receipts: [] });
    expect((await fetch(`${w.url}/nothing`)).status).toBe(404);
    expect((await fetch(`${w.url}/v5/keys`, { method: "POST" })).status).toBe(405);
    const spec = (await (await fetch(`${w.url}/v1/witness/spec`)).json()) as Record<string, unknown>;
    expect(spec).toMatchObject({ version: "witness-spec/0.5", witness: w.name, public_key: w.publicKeyHex, public_key_id: w.keyId });
  });

  it("the listing pages by next_after, and the client follows every page", async () => {
    const key = await importWitnessKey(await generateWitnessJwk());
    const store = new MemoryWitnessStore();
    const served = await serveHandler(createReferenceWitness({ name: "paged.example", key, store, pageSize: 2 }));
    closers.push(served.close);
    const iss = issuer();
    const t: WitnessTarget = { baseUrl: served.url, name: "paged.example", pinned: { pubObj: witnessPubFromRaw(Buffer.from(key.publicKeyHex, "hex")), hex: key.publicKeyHex, id: key.keyId } };
    for (let c = 1; c <= 5; c++) {
      const out = await witnessCheckpoint(checkpoint(iss, { count: c, hash: "sha256:" + String(c).repeat(64) }), iss.publicKey, t);
      expect(out.error).toBeNull();
    }
    const first = (await (await fetch(`${served.url}/v1/witness/checkpoints?kid=${iss.kid}&session_id=session-1`)).json()) as Record<string, unknown>;
    expect(first["next_after"]).toBe("2:sha256:" + "2".repeat(64));
    const all = await collectReceiptsFromWitness(served.url, iss.kid, "session-1");
    expect(all.ok && all.receipts.map((r) => (r as Record<string, string>)["count"])).toEqual(["1", "2", "3", "4", "5"]);
    // latest=1: the newest only, in the same form. Not together with after, and no other value.
    const get = async (q: string) => {
      const r = await fetch(`${served.url}/v1/witness/checkpoints?kid=${iss.kid}&${q}`);
      return [r.status, (await r.json()) as unknown];
    };
    expect(await get("session_id=session-1&latest=1")).toEqual([200, { kid: iss.kid, session_id: "session-1", receipts: all.ok && all.receipts.slice(-1) }]);
    expect(await get("session_id=other&latest=1")).toEqual([200, { kid: iss.kid, session_id: "other", receipts: [] }]);
    for (const q of ["latest=0", "latest=", `latest=1&after=${first["next_after"]}`]) expect((await get(`session_id=session-1&${q}`))[0], q).toBe(400);
  });
});

describe("reference witness: canonical bytes and keys", () => {
  it("flatJcs equals the recorder's RFC 8785 bytes for a checkpoint and a receipt, and refuses nested values", async () => {
    const iss = issuer();
    const cp = checkpoint(iss, { session: "s\u00e9\u2028\"q\"" });
    expect(Buffer.from(flatJcs(cp as unknown as Record<string, unknown>), "utf8").equals(jcsBytes(cp))).toBe(true);
    const r = { z: "1", a: "\u00fc", B: "\ud83d\ude00", "\u00e9": "x" };
    expect(Buffer.from(flatJcs(r), "utf8").equals(jcsBytes(r))).toBe(true);
    expect(() => flatJcs({ a: { b: 1 } })).toThrow(/not a string/);
    expect(() => flatJcs({ a: 1.5 })).toThrow(/not a string/);
  });

  it("importWitnessKey refuses a key whose d does not belong to its x, and anything not a private Ed25519 JWK", async () => {
    const a = await generateWitnessJwk();
    const b = await generateWitnessJwk();
    await expect(importWitnessKey({ ...a, d: b.d })).rejects.toThrow(/does not match/);
    await expect(importWitnessKey({ kty: "OKP", crv: "Ed25519", x: a.x })).rejects.toThrow(/private JWK/);
    await expect(importWitnessKey(null)).rejects.toThrow(/private JWK/);
    const k = await importWitnessKey(a, "key_custom");
    expect(k.keyId).toBe("key_custom");
    expect(k.publicKeyHex).toBe(Buffer.from(a.x, "base64url").toString("hex"));
  });
});

describe("reference witness: the data directory", () => {
  it("keeps its key, name and receipts across a restart; the public key file pins key and key id", async () => {
    const dir = tmp();
    const w1 = await witness({ dir, name: "witness-b.example" });
    expect(statSync(join(dir, PRIVATE_KEY_FILE)).mode & 0o777).toBe(0o600);
    const iss = issuer();
    const first = await witnessCheckpoint(checkpoint(iss), iss.publicKey, target(w1));
    expect(first.error).toBeNull();
    await w1.close();

    const w2 = await startReferenceWitness({ dir });
    closers.push(w2.close);
    expect([w2.name, w2.publicKeyHex, w2.keyId]).toEqual([w1.name, w1.publicKeyHex, w1.keyId]);
    const again = await post(w2.url, body(checkpoint(iss), iss.publicKey));
    expect([again.status, again.body]).toEqual([200, first.receipt]);
    const pub = JSON.parse(readFileSync(join(dir, PUBLIC_KEY_FILE), "utf8")) as Record<string, string>;
    expect(pub).toEqual({ kty: "OKP", crv: "Ed25519", x: Buffer.from(w1.publicKeyHex, "hex").toString("base64url"), kid: w1.keyId });
    expect(readFileSync(join(dir, PUBLIC_KEY_FILE), "utf8")).not.toMatch(/"d"/);
    expect(JSON.parse(readFileSync(join(dir, CONFIG_FILE), "utf8"))).toMatchObject({ name: "witness-b.example", key_id: w1.keyId });
    expect(readFileSync(join(dir, RECEIPTS_FILE), "utf8").trim().split("\n")).toHaveLength(1);
    await w2.close();

    // The name and key id are fixed at first start.
    await expect(startReferenceWitness({ dir, name: "renamed.example" })).rejects.toThrow(/named witness-b.example/);
    await expect(startReferenceWitness({ dir, keyId: "key_other" })).rejects.toThrow(/key id/);
  });

  it("refuses to start on a damaged receipts file, or on receipts with no key", async () => {
    const dir = tmp();
    const w = await witness({ dir });
    await w.close();
    appendFileSync(join(dir, RECEIPTS_FILE), "{not json\n");
    await expect(startReferenceWitness({ dir })).rejects.toThrow(/line 1 is not JSON/);
    writeFileSync(join(dir, RECEIPTS_FILE), JSON.stringify({ a: "b" }) + "\n");
    await expect(startReferenceWitness({ dir })).rejects.toThrow(/not a witness receipt/);
    const bare = tmp();
    writeFileSync(join(bare, RECEIPTS_FILE), "");
    await expect(startReferenceWitness({ dir: bare })).rejects.toThrow(/no witness-key.private.jwk/);
    expect(existsSync(join(bare, PRIVATE_KEY_FILE))).toBe(false);
  });
});

describe("chirindo witness-serve", () => {
  const LOADER = pathToFileURL(join(import.meta.dirname, "..", "node_modules", "tsx", "dist", "loader.mjs")).href;
  function start(args: string[]) {
    const child = spawn(process.execPath, ["--import", LOADER, CLI_ENTRY, "witness-serve", ...args], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    let err = "";
    child.stdout.on("data", (c: Buffer) => (out += c.toString("utf8")));
    child.stderr.on("data", (c: Buffer) => (err += c.toString("utf8")));
    const exited = new Promise<number | null>((r) => child.on("exit", (code) => r(code)));
    return { child, out: () => out, err: () => err, exited };
  }

  it("prints its key and URL, serves the protocol, and stops cleanly on SIGTERM", async () => {
    const dir = tmp();
    const c = start(["--port", "0", "--data", dir, "--name", "cli.example"]);
    let gone = false;
    void c.exited.then(() => (gone = true));
    const deadline = Date.now() + 20_000;
    while (!gone && !c.out().includes("\n") && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
    const line = JSON.parse(c.out().split("\n")[0]!) as Record<string, string>;
    expect(line).toMatchObject({ witness: "cli.example", key_id: DEFAULT_WITNESS_KEY_ID, public_key_jwk: join(dir, PUBLIC_KEY_FILE) });
    expect(line["public_key"]).toMatch(/^[0-9a-f]{64}$/);
    const iss = issuer();
    const out = await witnessCheckpoint(checkpoint(iss), iss.publicKey, {
      baseUrl: line["listening"]!,
      name: "cli.example",
      pinned: { pubObj: witnessPubFromRaw(Buffer.from(line["public_key"]!, "hex")), hex: line["public_key"]!, id: line["key_id"]! },
    });
    expect(out.error).toBeNull();
    c.child.kill("SIGTERM");
    expect(await c.exited).toBe(0);
    expect(c.err()).toContain("witness-serve exiting");
  }, 30_000);

  it("refuses bad flags with exit 2 before listening", async () => {
    for (const args of [["--port", "70000"], ["--name"], ["--key-id", "bad id"], ["extra"]]) {
      const c = start(args);
      expect(await c.exited, args.join(" ")).toBe(2);
      expect(c.out()).toBe("");
    }
  }, 30_000);
});
