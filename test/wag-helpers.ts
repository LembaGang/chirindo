// Made-up Workload Identity Providers for the WAG-01 tests: an EC P-256 key
// each, generated in memory, signing grants (draft-carleton-workload-authz-grant-02).

import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import type { WagIssuer } from "../src/wag/verify.js";

export interface TestIssuer {
  iss: string;
  kid: string;
  priv: KeyObject;
  entry: WagIssuer;
}

export function newIssuer(iss = "https://wip.example", kid = "k1"): TestIssuer {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return { iss, kid, priv: privateKey, entry: { iss, jwks: { keys: [{ ...publicKey.export({ format: "jwk" }), kid, use: "sig" }] } } };
}

export const AS = "https://as.provider.example";
const b64 = (v: unknown) => Buffer.from(JSON.stringify(v), "utf8").toString("base64url");
export const secs = (iso: string) => Math.floor(Date.parse(iso) / 1000);

// A grant from `issuer` naming `sub`, issued at iat and expiring at exp (Z instants).
export function grantOf(issuer: TestIssuer, o: { sub?: string; jti?: string; iat: string; exp: string; scope?: string; aud?: string; header?: Record<string, unknown>; claims?: Record<string, unknown> }): string {
  const header = { typ: "oauth-wag+jwt", alg: "ES256", kid: issuer.kid, ...(o.header ?? {}) };
  const payload = {
    iss: issuer.iss,
    sub: o.sub ?? "agent/7f3d9as3",
    aud: o.aud ?? AS,
    iat: secs(o.iat),
    exp: secs(o.exp),
    jti: o.jti ?? "jti-1",
    nickname: "Booking helper",
    ...(o.scope !== undefined ? { scope: o.scope } : {}),
    ...(o.claims ?? {}),
  };
  const input = `${b64(header)}.${b64(payload)}`;
  return `${input}.${sign("sha256", Buffer.from(input), { key: issuer.priv, dsaEncoding: "ieee-p1363" }).toString("base64url")}`;
}
