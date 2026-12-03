// Fixtures for the truth-fixes issuer-pack tests (B2, B2b, B2c): one
// purchase-check directory per pack, keys generated in memory, no witness
// and no network. The builder takes the provider key as a PEM file, so it is
// written into the test's own temp folder (as test/issuer-pack.test.ts does)
// and never read back or printed.

import { createHash, createPublicKey, generateKeyPairSync, sign as edSign, type KeyObject } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildIssuerPack, type IssuerPackResult } from "../src/issuer/pack.js";
import { readZip, writeZip } from "../src/issuer/zip.js";
import { createPurchaseCheck } from "../src/purchase/check.js";
import { mapCrossmintOrderIntent } from "../src/purchase/mappers.js";
import { jcsSha256, signInstruction } from "../src/purchase/m6.js";
import { jcs, rfc7638Thumbprint, writeIdentity } from "../src/vendor/recorder/index.js";
import { makeTmpDir } from "./helpers.js";

export type Obj = Record<string, unknown>;
export const NOW = "2026-11-06T09:00:00.000Z";

export interface Keypair {
  priv: KeyObject;
  pub: KeyObject;
  x: string;
  tp: string;
}

export function newKey(): Keypair {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return { priv: privateKey, pub: publicKey, x: (publicKey.export({ format: "jwk" }) as { x: string }).x, tp: rfc7638Thumbprint(publicKey) };
}

export interface Fixture {
  root: string;
  zip: Buffer;
  provider: Keypair;
  gate: Keypair;
}

// A pack for one customer instruction. With `badSignature`, the instruction's
// text is changed after signing, so every decision is a step-2 deny
// (instruction-invalid:bad-signature) and the pack carries an instruction
// that does not verify under its principal.
export async function buildFixture(opts: { badSignature?: boolean } = {}): Promise<Fixture> {
  const root = makeTmpDir("chirindo-truth-pack-");
  const dir = join(root, "provider");
  const inputs = join(root, "inputs");
  mkdirSync(join(inputs, "instructions"), { recursive: true });
  const provider = newKey();
  const gate = newKey();
  writeIdentity(dir, gate.priv, gate.pub);
  const body = mapCrossmintOrderIntent(
    { paymentMethodId: "pm_123", amount: { value: "150.00", currency: "USD" }, merchant: { name: "Acme Store", url: "https://acme.example.com", countryCode: "US" }, description: "Weekly grocery purchases", expiresAt: "2026-11-12T00:00:00.000Z" },
    { principalKey: provider.priv, agentKids: [gate.tp], maxUses: 2, approvedAt: "2026-11-05T11:00:00.000Z" },
  ) as Obj;
  const signed = signInstruction(body, provider.priv) as Obj;
  if (opts.badSignature === true) signed["text"] = `${String(signed["text"])} (changed after signing)`;
  const text = JSON.stringify(signed);
  let n = 0;
  const pc = createPurchaseCheck({ dir, now: () => new Date(Date.parse("2026-11-05T12:00:00.000Z") + 1000 * n++).toISOString() });
  for (const [id, total] of [["A-1", "12000"], ["A-2", "5000"]] as const) {
    pc.check({ instruction: text, order: { merchant_id: "https://acme.example.com", merchant_order_id: id, currency: "USD", total_minor: total, items: [{ sku: "GROCERIES", quantity: 1, unit_price_minor: total, name: "GROCERIES" }] } });
  }
  await pc.close();
  const digest = jcsSha256(JSON.parse(text));
  writeFileSync(join(inputs, "instructions", "crossmint.json"), text);
  writeFileSync(join(inputs, "request.json"), JSON.stringify({ requester: "Example Issuing Bank", reference: "RFI-2026-0001", received: "2026-11-06" }));
  writeFileSync(join(inputs, "consent.json"), JSON.stringify({ [digest]: { reference: "consent-crossmint-001" } }));
  const keyFile = join(inputs, "provider.pem");
  writeFileSync(keyFile, provider.priv.export({ format: "pem", type: "pkcs8" }));
  const r: IssuerPackResult = await buildIssuerPack({
    dir,
    selection: { kind: "instruction", sha256: digest },
    instructionsDir: join(inputs, "instructions"),
    requestFile: join(inputs, "request.json"),
    consentFile: join(inputs, "consent.json"),
    providerKeyFile: keyFile,
    now: NOW,
  });
  if (!r.ok) throw new Error(`expected a pack, got ${r.refusal}: ${r.message}`);
  return { root, zip: r.zip, provider, gate };
}

export const members = (zip: Buffer) => readZip(zip);
export const jsonOf = (b: Buffer) => JSON.parse(b.toString("utf8")) as Obj;
export const bytesOf = (o: unknown) => Buffer.from(JSON.stringify(o), "utf8");

// The pack after `edit` changes its members (MANIFEST.json included, as an
// object), with every manifest entry brought up to date and MANIFEST.json
// re-signed by `signer` (its MANIFEST.sig kid set to `sigKid`). A member the
// edit deletes is taken out of the manifest too.
export function resign(zip: Buffer, signer: KeyObject, edit: (z: Map<string, Buffer>, manifest: Obj) => void, sigKid?: string): Buffer {
  const z = readZip(zip);
  const manifest = jsonOf(z.get("MANIFEST.json")!);
  edit(z, manifest);
  manifest["members"] = (manifest["members"] as { path: string }[])
    .filter((m) => z.has(m.path))
    .map((m) => {
      const b = z.get(m.path)!;
      return { ...m, sha256: `sha256:${createHash("sha256").update(b).digest("hex")}`, bytes: b.length };
    });
  const mBytes = Buffer.from(jcs(manifest), "utf8");
  const sig = jsonOf(z.get("MANIFEST.sig")!);
  sig["sig"] = edSign(null, mBytes, signer).toString("base64url");
  if (sigKid !== undefined) sig["kid"] = sigKid;
  z.set("MANIFEST.json", mBytes);
  z.set("MANIFEST.sig", bytesOf(sig));
  return writeZip([...z.entries()].map(([path, data]) => ({ path, data })), new Date(NOW));
}

export function publicJwkOf(k: Keypair): Obj {
  return { kty: "OKP", crv: "Ed25519", x: createPublicKey(k.priv).export({ format: "jwk" }).x, kid: k.tp };
}

// A zip with one member whose name is `unsafe`: written under a same-length
// placeholder, which must occur exactly twice (local header and central
// directory), then patched byte for byte. The CRC covers the data only.
export function zipWithName(unsafe: string): { zip: Buffer; placeholderCount: number } {
  const len = Buffer.byteLength(unsafe, "utf8");
  const placeholder = "Q".repeat(len);
  const zip = writeZip(
    [
      { path: "readme.txt", data: Buffer.from("hello") },
      { path: placeholder, data: Buffer.from("payload") },
    ],
    new Date(NOW),
  );
  const ph = Buffer.from(placeholder, "utf8");
  const at: number[] = [];
  for (let i = zip.indexOf(ph); i !== -1; i = zip.indexOf(ph, i + 1)) at.push(i);
  const out = Buffer.from(zip);
  for (const i of at) Buffer.from(unsafe, "utf8").copy(out, i);
  return { zip: out, placeholderCount: at.length };
}
