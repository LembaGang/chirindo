// scripts/key-history-keys.mjs and scripts/key-history-job.mjs: (1) every
// import() of a computed path goes through pathToFileURL, because on Windows
// import() refuses a plain C:\ path (ERR_UNSUPPORTED_ESM_URL_SCHEME), which
// broke every key-history-keys subcommand there; (2) check-key tells a kept
// backup key that still yields the pledged kid from one that does not.
// Needs `npm run build` first, as CI does.

import { execFileSync } from "node:child_process";
import { createPublicKey, generateKeyPairSync, type KeyObject } from "node:crypto";
import { pathToFileURL } from "node:url";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { cleanupTmpDir } from "./helpers.js";

const ROOT = join(import.meta.dirname, "..");
const KEYS = join(ROOT, "scripts", "key-history-keys.mjs");
const dirs: string[] = [];
afterAll(() => dirs.forEach(cleanupTmpDir));

function run(args: string[]): { code: number; out: Record<string, unknown> | null; err: string } {
  try {
    const stdout = execFileSync(process.execPath, [KEYS, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    return { code: 0, out: JSON.parse(stdout), err: "" };
  } catch (e) {
    const x = e as { status: number; stdout: string; stderr: string };
    let out: Record<string, unknown> | null = null;
    try {
      out = JSON.parse(x.stdout);
    } catch {
      out = null;
    }
    return { code: x.status, out, err: x.stderr };
  }
}

function newKey(): { dir: string; kid: string } {
  const base = mkdtempSync(join(tmpdir(), "chirindo-check-key-"));
  dirs.push(base);
  const dir = join(base, "k");
  const r = run(["new-key", "--out", dir]);
  expect(r.code).toBe(0);
  return { dir, kid: r.out!["kid"] as string };
}

describe("key-history scripts import compiled modules by file URL", () => {
  it("no import() in either script takes a bare path", () => {
    for (const f of ["key-history-keys.mjs", "key-history-job.mjs"]) {
      const src = readFileSync(join(ROOT, "scripts", f), "utf8");
      const calls: string[] = [];
      for (let i = src.indexOf("await import("); i !== -1; i = src.indexOf("await import(", i + 1)) {
        // The argument of import(): up to its matching parenthesis.
        let depth = 0;
        const start = i + "await import(".length;
        let j = start;
        for (; j < src.length; j++) {
          if (src[j] === "(") depth++;
          else if (src[j] === ")") {
            if (depth === 0) break;
            depth--;
          }
        }
        calls.push(src.slice(start, j).trim());
      }
      expect(calls.length, f).toBeGreaterThan(0);
      for (const c of calls) expect([f, c.startsWith("pathToFileURL(") && c.endsWith(".href")]).toEqual([f, true]);
    }
  });
});

describe("key-history-keys check-key", () => {
  it("a kept key that yields the pledged kid: exit 0, and only kids are printed", () => {
    const k = newKey();
    const r = run(["check-key", "--key-dir", k.dir, "--pledged-kid", k.kid]);
    expect(r.code).toBe(0);
    expect(r.out).toMatchObject({ ok: true, key_kid: k.kid, identity_kid: k.kid, pledged_kid: k.kid, problems: [] });
    expect(JSON.stringify(r.out)).not.toContain("PRIVATE KEY");
  });

  it("a copy given as a file (as restored from a password manager) is checked the same way", () => {
    const k = newKey();
    expect(run(["check-key", "--key-file", join(k.dir, "private-key.pem"), "--pledged-kid", k.kid]).code).toBe(0);
  });

  it("another key than the pledged one: exit 1, naming both kids", () => {
    const k = newKey();
    const other = newKey();
    const r = run(["check-key", "--key-dir", k.dir, "--pledged-kid", other.kid]);
    expect(r.code).toBe(1);
    expect(r.out!["ok"]).toBe(false);
    expect(String((r.out!["problems"] as string[])[0])).toContain(other.kid);
  });

  // A kid begins with "-" about one time in 64. The script read
  // "--pledged-kid -abc..." as an ambiguous option and exited 2, which made the
  // tests here that pass a fresh kid fail at random (CI run 50665454777).
  it("a pledged kid that begins with '-' is read as the kid, not as an option", () => {
    const k = newKey();
    const r = run(["check-key", "--key-dir", k.dir, "--pledged-kid", "-not-this-key"]);
    expect([r.code, r.err]).toEqual([1, ""]);
    expect(r.out!["pledged_kid"]).toBe("-not-this-key");
    expect(String((r.out!["problems"] as string[])[0])).toContain("the pledge names -not-this-key");
  });

  it("a key whose own kid begins with '-' checks OK against it", async () => {
    const { rfc7638Thumbprint } = (await import(pathToFileURL(join(ROOT, "dist", "vendor", "recorder", "index.js")).href)) as { rfc7638Thumbprint: (k: KeyObject) => string };
    let key: KeyObject | undefined;
    let kid = "";
    for (let i = 0; i < 4000 && !kid.startsWith("-"); i++) {
      key = generateKeyPairSync("ed25519").privateKey;
      kid = rfc7638Thumbprint(createPublicKey(key));
    }
    expect(kid.startsWith("-")).toBe(true);
    const base = mkdtempSync(join(tmpdir(), "chirindo-check-key-"));
    dirs.push(base);
    const file = join(base, "private-key.pem");
    writeFileSync(file, key!.export({ format: "pem", type: "pkcs8" }));
    const r = run(["check-key", "--key-file", file, "--pledged-kid", kid]);
    expect([r.code, r.err]).toEqual([0, ""]);
    expect(r.out).toMatchObject({ ok: true, key_kid: kid, pledged_kid: kid });
  });

  it("an identity.json that does not match its private key: exit 1", () => {
    const k = newKey();
    const other = newKey();
    writeFileSync(join(k.dir, "identity.json"), readFileSync(join(other.dir, "identity.json")));
    const r = run(["check-key", "--key-dir", k.dir, "--pledged-kid", k.kid]);
    expect(r.code).toBe(1);
    expect((r.out!["problems"] as string[]).join(" ")).toContain("identity.json names");
  });

  it("reads the pledge from a history's records.jsonl: the newest record that names a next key wins", () => {
    const k = newKey();
    const old = newKey();
    const base = mkdtempSync(join(tmpdir(), "chirindo-check-key-h-"));
    dirs.push(base);
    const lines = [
      { count: 1, record: { type: "keyset" } },
      { count: 2, record: { type: "key-commitment", next_kid: old.kid } },
      { count: 3, record: { type: "key-commitment", next_kid: k.kid } },
    ];
    writeFileSync(join(base, "records.jsonl"), lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
    expect(run(["check-key", "--key-dir", k.dir, "--dir", base]).code).toBe(0);
    expect(run(["check-key", "--key-dir", old.dir, "--dir", base]).code).toBe(1);
  });

  it("a file that is not a private key, or both or neither source: exit 2", () => {
    const k = newKey();
    expect(run(["check-key", "--key-file", join(k.dir, "identity.json"), "--pledged-kid", k.kid]).code).toBe(2);
    expect(run(["check-key", "--key-dir", k.dir, "--key-file", join(k.dir, "private-key.pem"), "--pledged-kid", k.kid]).code).toBe(2);
    expect(run(["check-key", "--pledged-kid", k.kid]).code).toBe(2);
    expect(run(["check-key", "--key-dir", k.dir]).code).toBe(2);
  });
});

// L-18b: the job reads a grant issuers file for key histories, so an entry's
// jwks_url must be a JWKS URL there too. The issuer key is made on each run.
describe("key-history-job --grant-issuers checks each entry's jwks_url", () => {
  const JOB = join(ROOT, "scripts", "key-history-job.mjs");
  const issuersWith = (extra: Record<string, unknown>) => {
    const base = mkdtempSync(join(tmpdir(), "chirindo-job-issuers-"));
    dirs.push(base);
    const jwk = { ...generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "jwk" }), kid: "k1", use: "sig" };
    const file = join(base, "grant-issuers.json");
    writeFileSync(file, JSON.stringify([{ iss: "https://wip.example", jwks: { keys: [jwk] }, ...extra }]));
    return { base, file };
  };
  const job = (args: string[]) => {
    try {
      execFileSync(process.execPath, [JOB, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
      return { code: 0, err: "" };
    } catch (e) {
      const x = e as { status: number; stderr: string };
      return { code: x.status, err: x.stderr };
    }
  };

  it("a jwks_url that is not a JWKS URL: usage error (exit 2), naming the entry; nothing observed", () => {
    const { base, file } = issuersWith({ jwks_url: "http://wip.example/jwks.json" });
    const r = job(["--phase", "observe", "--dir", join(base, "history"), "--grant-issuers", file, "--witness-key", "0".repeat(64)]);
    expect(r.code).toBe(2);
    expect(r.err).toContain("issuers[0].jwks_url is not a JWKS URL (not https");
  });

  it("a valid jwks_url passes the file check (the run then stops on the missing observer identity, as any run would)", () => {
    const { base, file } = issuersWith({ jwks_url: "https://wip.example/.well-known/jwks.json" });
    const r = job(["--phase", "observe", "--dir", join(base, "history"), "--grant-issuers", file, "--witness-key", "0".repeat(64)]);
    expect(r.code).toBe(2);
    expect(r.err).not.toContain("jwks_url");
  });
});
