// Export the b525_proxy_receipts section of conformance/vectors-v1.json as a
// chain a verifier can read (B-525 D17):
//   <outdir>/chain.jsonl    the two signed records, one JSON line each
//   <outdir>/identity.json  buildIdentityFile(publicKey) for the section's key
// The public key is rebuilt from the section's JWK; no private key is read or
// written. Needs `npm run build` first (dist/vendor/recorder/identity.js).
//
// Run: node conformance/verify-harness/export-b525-chain.mjs <outdir>

import { createPublicKey } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, "..", "..");
const outdir = process.argv[2];
if (!outdir) {
  console.error("usage: node export-b525-chain.mjs <outdir>");
  process.exit(2);
}
const { buildIdentityFile } = await import(
  "file:///" + resolve(REPO, "dist", "vendor", "recorder", "identity.js").replace(/\\/g, "/")
);
const fixture = JSON.parse(readFileSync(resolve(REPO, "conformance", "vectors-v1.json"), "utf8"));
const sec = fixture.b525_proxy_receipts;
if (sec === undefined) {
  console.error("vectors-v1.json has no b525_proxy_receipts section");
  process.exit(2);
}
const { kty, crv, x } = sec.signing_jwk_public;
const publicKey = createPublicKey({ key: { kty, crv, x }, format: "jwk" });
mkdirSync(outdir, { recursive: true });
writeFileSync(join(outdir, "chain.jsonl"), sec.records.map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");
writeFileSync(join(outdir, "identity.json"), JSON.stringify(buildIdentityFile(publicKey), null, 2) + "\n", "utf8");
console.log(`wrote ${join(outdir, "chain.jsonl")} (${sec.records.length} records) and ${join(outdir, "identity.json")}`);
