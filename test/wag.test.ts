// WAG-01 A: the grant reader against the committed vectors in
// test/fixtures/wag/ (made by test/fixtures/wag/generate.mjs, made-up keys).

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { WAG_PROBLEMS, agentKey, readIssuers, typOk, verifyWag, type WagIssuer } from "../src/wag/index.js";
import { ROOT } from "./trial-helpers.js";
import { AS, grantOf, newIssuer, secs } from "./wag-helpers.js";

const FIX = join(ROOT, "test", "fixtures", "wag");
const read = (p: string) => readFileSync(join(FIX, p), "utf8");
interface Case {
  name: string;
  file: string;
  at: string;
  expect: string;
  requiredScope?: string;
}
const cases = JSON.parse(read("cases.json")) as { audiences: string[]; cases: Case[]; identity: string[]; identity_at: string };
const issuers = JSON.parse(read("issuers.json")) as WagIssuer[];
const opts = (at: string, extra: Partial<{ requiredScope: string }> = {}) => ({ issuers, audiences: cases.audiences, at, ...extra });

describe("WAG vectors", () => {
  for (const c of cases.cases) {
    it(`${c.name}: ${c.expect}`, () => {
      const r = verifyWag(read(c.file), opts(c.at, c.requiredScope !== undefined ? { requiredScope: c.requiredScope } : {}));
      if (c.expect === "ok") {
        expect(r.ok).toBe(true);
        if (r.ok) {
          expect(r.grant).toMatchObject({ iss: "https://wip.example", sub: "agent/7f3d9as3", aud: "https://as.saas.example", jti: "7d0f5a2b-93c8-4f0e-9c33-1b6a0e6d5f10", iat: 1785271680, exp: 1785271980, scope: ["tickets:read", "comments:write"] });
          expect(r.grant.sha256).toMatch(/^sha256:[0-9a-f]{64}$/);
        }
      } else {
        expect(r).toMatchObject({ ok: false, problem: c.expect });
      }
    });
  }

  it("every problem word but too-large, not-a-string, header-not-strict-json and claim-wrong-type is given by a committed vector", () => {
    const given = new Set(cases.cases.map((c) => c.expect));
    const rest = WAG_PROBLEMS.filter((p) => !given.has(p));
    expect(rest.sort()).toEqual(["claim-wrong-type", "header-not-strict-json", "not-a-string", "too-large"]);
  });

  it("the remaining problems: not a string, too large, a header that is not JSON, a wrong claim type", () => {
    const at = cases.identity_at;
    expect(verifyWag(42, opts(at))).toEqual({ ok: false, problem: "not-a-string" });
    expect(verifyWag("a".repeat(20_000), opts(at))).toEqual({ ok: false, problem: "too-large" });
    const pos = read("vectors/positive-es256.jwt").split(".");
    expect(verifyWag([Buffer.from("{").toString("base64url"), pos[1], pos[2]].join("."), opts(at))).toEqual({ ok: false, problem: "header-not-strict-json" });
    // A signature over changed claims fails before the claims are read.
    const p = JSON.parse(Buffer.from(pos[1]!, "base64url").toString()) as Record<string, unknown>;
    p["exp"] = "soon";
    expect(verifyWag([pos[0], Buffer.from(JSON.stringify(p)).toString("base64url"), pos[2]].join("."), opts(at))).toEqual({ ok: false, problem: "bad-signature" });
  });

  it("typ is a media type: ASCII case folded, application/ implied, nothing else", () => {
    expect(typOk("oauth-wag+jwt")).toBe(true);
    expect(typOk("application/oauth-wag+jwt")).toBe(true);
    expect(typOk("Application/OAuth-WAG+JWT")).toBe(true);
    expect(typOk("OAUTH-WAG+JWT")).toBe(true);
    for (const bad of ["application/jwt", "oauth-wag+jwt; extra", "oauth-wag+jwt;extra", " oauth-wag+jwt", "oauth-wag+jwt ", "text/oauth-wag+jwt", "application/application/oauth-wag+jwt", "", "JWT", 1, null, undefined]) {
      expect(typOk(bad), String(bad)).toBe(false);
    }
  });

  it("an iat or exp that is not a whole number (RFC 7519 allows it) is refused as payload-not-strict-json, even with a good signature", () => {
    const wip = newIssuer();
    const o = { issuers: [wip.entry], audiences: [AS], at: "2026-11-05T12:00:00.000Z" };
    const base = { iat: "2026-11-05T11:59:50Z", exp: "2026-11-05T12:04:50Z" };
    expect(verifyWag(grantOf(wip, base), o)).toMatchObject({ ok: true });
    expect(verifyWag(grantOf(wip, { ...base, claims: { iat: secs(base.iat) + 0.5 } }), o)).toEqual({ ok: false, problem: "payload-not-strict-json" });
    expect(verifyWag(grantOf(wip, { ...base, claims: { exp: secs(base.exp) + 0.25 } }), o)).toEqual({ ok: false, problem: "payload-not-strict-json" });
  });

  it("a grant outside its time still names its agent, so a deny can record which agent it was", () => {
    const r = verifyWag(read("vectors/at-exactly-exp.jwt"), opts("2026-07-28T20:53:00.000Z"));
    expect(r.ok).toBe(false);
    expect(!r.ok && r.grant?.sub).toBe("agent/7f3d9as3");
  });

  it("no result and no error carries the grant's text", () => {
    for (const c of cases.cases) {
      const text = read(c.file);
      const out = JSON.stringify(verifyWag(text, opts(c.at)));
      for (const part of text.split(".").filter((s) => s.length > 8)) expect(out.includes(part)).toBe(false);
    }
  });

  it("invalid options throw; a private key in a JWK Set is refused", () => {
    expect(() => verifyWag("x", { ...opts(cases.identity_at), audiences: [] })).toThrow(TypeError);
    expect(() => verifyWag("x", { ...opts("2026-07-28T20:53:00+00:00") })).toThrow(TypeError);
    expect(() => readIssuers([{ iss: "http://wip.example", jwks: issuers[0]!.jwks }])).toThrow(/https/);
    const priv = { ...(issuers[0]!.jwks as { keys: Record<string, unknown>[] }).keys[0]!, d: "AAAA" };
    expect(() => readIssuers([{ iss: "https://wip.example", jwks: { keys: [priv] } }])).toThrow(/private/);
  });
});

describe("WAG identity: the agent is (iss, sub), never sub alone, never nickname", () => {
  const grants = cases.identity.map((f) => {
    const r = verifyWag(read(f), opts(cases.identity_at));
    if (!r.ok) throw new Error(`${f}: ${r.problem}`);
    return r.grant;
  });
  it("two grants with the same nickname and different sub are two agents", () => {
    expect(grants[0]!.sub).not.toBe(grants[1]!.sub);
    expect(agentKey(grants[0]!)).not.toBe(agentKey(grants[1]!));
  });
  it("the same sub under two issuers is two agents", () => {
    expect(grants[2]!.sub).toBe(grants[3]!.sub);
    expect(grants[2]!.iss).not.toBe(grants[3]!.iss);
    expect(agentKey(grants[2]!)).not.toBe(agentKey(grants[3]!));
  });
  it("the same (iss, sub) is one agent, whatever the jti", () => {
    expect(agentKey({ iss: "https://wip.example", sub: "agent/7f3d9as3" })).toBe(agentKey(grants[2]!));
  });
});
