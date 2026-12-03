// Truth fixes 2 (2026-12-03), S2: the checker writes only files it names
// itself, never a path built from a member name. This file mocks node:fs for
// the whole file, so it stands alone: every function of the real module is
// kept, and while the flag is set the calls that write are recorded before
// the real one runs. The fixture is built with the flag off, because the
// builder itself uses mkdtempSync and copyFileSync.

import { basename, dirname } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

const rec = vi.hoisted(() => ({ on: false, mkdir: [] as string[], write: [] as string[], other: [] as string[] }));
vi.mock("node:fs", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:fs")>();
  const wrapped = {
    mkdirSync: ((p: unknown, ...a: unknown[]) => {
      if (rec.on) rec.mkdir.push(String(p));
      return (real.mkdirSync as (...x: unknown[]) => unknown)(p, ...a);
    }) as typeof real.mkdirSync,
    writeFileSync: ((p: unknown, ...a: unknown[]) => {
      if (rec.on) rec.write.push(String(p));
      return (real.writeFileSync as (...x: unknown[]) => unknown)(p, ...a);
    }) as typeof real.writeFileSync,
  } as Record<string, unknown>;
  for (const name of ["copyFileSync", "appendFileSync", "openSync", "mkdtempSync", "renameSync"] as const) {
    const fn = real[name] as (...x: unknown[]) => unknown;
    wrapped[name] = (...a: unknown[]) => {
      if (rec.on) rec.other.push(name);
      return fn(...a);
    };
  }
  return { ...real, ...wrapped, default: { ...real, ...wrapped } };
});

import { checkIssuerPack } from "../src/issuer/pack.js";
import { cleanupTmpDir } from "./helpers.js";
import { buildFixture, bytesOf, newKey, publicJwkOf, resign, type Fixture, type Obj } from "./issuer-pack-fixture.js";
import { readZip } from "../src/issuer/zip.js";

let good: Fixture;
beforeAll(async () => {
  good = await buildFixture();
}, 120_000);
afterAll(() => {
  if (good !== undefined) cleanupTmpDir(good.root);
});

describe("TF2 S2 issuer-pack check: the files it writes", () => {
  it("TF2-S2-06 the checker writes only the files it names itself", async () => {
    const chain = [...readZip(good.zip).keys()].find((k) => /^chains\/[0-9a-f]{32}\.jsonl$/.test(k))!;
    const session = chain.slice("chains/".length, -".jsonl".length);
    const k = newKey();
    const zip = resign(good.zip, good.provider.priv, (z, m) => {
      const add: Record<string, Buffer> = {
        [`witness/${session}.witness.ndjson`]: Buffer.from("\n"),
        "witness/witness-key.json": bytesOf({ public_key_hex: Buffer.from(k.x, "base64url").toString("hex"), public_key_id: "own-witness", witness_name: "own" }),
        "witness/witness-key.jwk": bytesOf(publicJwkOf(k)),
      };
      for (const [p, b] of Object.entries(add)) {
        z.set(p, b);
        (m["members"] as Obj[]).push({ path: p });
      }
    });
    rec.on = true;
    try {
      await checkIssuerPack(zip);
    } finally {
      rec.on = false;
    }
    expect(rec.mkdir).toHaveLength(1);
    const dir = rec.mkdir[0]!;
    expect(basename(dir).startsWith("chirindo-issuer-check-")).toBe(true);
    for (const p of rec.write) expect([p, dirname(p)]).toEqual([p, dir]);
    expect(new Set(rec.write.map((p) => basename(p)))).toEqual(new Set(["gate-identity.json", "chain-0.jsonl", "sidecar-0.ndjson", "witness-key.jwk"]));
    expect(rec.other).toEqual([]);
  });
});
