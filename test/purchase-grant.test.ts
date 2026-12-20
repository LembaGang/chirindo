// WAG-01 B: the purchase check's grant option. Unset, nothing changes (every
// other purchase test runs without it, the 84b52d7 receipt vector included).
// Set, the grant is a second, separate input: its findings are in
// check.grant and check.grant_reasons, never in check.reasons.

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { createPurchaseCheck } from "../src/purchase/check.js";
import { GRANT_INVALID_PROBLEMS, GRANT_REASON_PATTERNS, PURCHASE_REASON_PATTERNS, grantReasonPatterns, reasonPatterns } from "../src/purchase/reasons.js";
import { agentKey } from "../src/wag/verify.js";
import { readChainFile, runVerify } from "../src/vendor/recorder/index.js";
import { cleanupTmpDir } from "./helpers.js";
import { AT, checkDir, checkOf, clockAt, constraintsOf, openCheck, order, recordsOf, signedText, type Obj } from "./purchase-helpers.js";
import { ROOT } from "./trial-helpers.js";
import { AS, grantOf, newIssuer } from "./wag-helpers.js";

const dirs: string[] = [];
afterAll(() => dirs.forEach(cleanupTmpDir));

const WIP = newIssuer();
const GRANT_OPT = { issuers: [WIP.entry], audiences: [AS], mode: "require" as const };
const IAT = "2026-11-05T11:59:50Z";
const EXP = "2026-11-05T12:04:50Z";
const GRANT = grantOf(WIP, { iat: IAT, exp: EXP, scope: "purchase" });
const MANY = () => signedText((b) => (constraintsOf(b)["max_uses"] = 5));
const ref = (id: string) => order((o) => (o["merchant_order_id"] = id));

function open(clock = clockAt(), grant: typeof GRANT_OPT | null = GRANT_OPT, dir = checkDir()) {
  dirs.push(dir);
  const pc = openCheck(dir, clock, grant !== null ? { grant: { issuers: grant.issuers, audiences: grant.audiences } } : {});
  return { pc, dir, clock };
}

// Every file under dir, by path relative to it.
function files(dir: string, rel = ""): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  for (const n of readdirSync(join(dir, rel))) {
    const p = rel === "" ? n : `${rel}/${n}`;
    if (statSync(join(dir, p)).isDirectory()) for (const [k, v] of files(dir, p)) out.set(k, v);
    else out.set(p, readFileSync(join(dir, p)));
  }
  return out;
}

const grantReasonsOk = (rs: readonly string[]) => rs.forEach((r) => expect([r, grantReasonPatterns(r).length, reasonPatterns(r).length]).toEqual([r, 1, 0]));

describe("WAG-01: the grant option of the purchase check", () => {
  it("a valid grant: allow, a purchase-check/0.2 receipt naming the agent (iss, sub), args with grant_sha256, the grant stored by its sha256", async () => {
    const { pc, dir } = open();
    const r = pc.check({ instruction: MANY(), order: ref("G-1"), grant: GRANT });
    expect([r.decision, r.reasons, r.grant_reasons, r.grant_jti_prior_decisions]).toEqual(["allow", [], [], 0]);
    await pc.close();
    const rec = recordsOf(dir, pc.session_id)[0]!;
    const c = checkOf(rec);
    expect(c["v"]).toBe("purchase-check/0.2");
    expect(c["grant_reasons"]).toEqual([]);
    const g = c["grant"] as Obj;
    expect(g).toEqual({
      iss: WIP.iss,
      sub: "agent/7f3d9as3",
      agent: agentKey({ iss: WIP.iss, sub: "agent/7f3d9as3" }),
      aud: AS,
      jti: "jti-1",
      iat: Date.parse(IAT) / 1000,
      exp: Date.parse(EXP) / 1000,
      scope: ["purchase"],
      sha256: g["sha256"],
    });
    const hex = (g["sha256"] as string).slice(7);
    expect(readFileSync(join(dir, "purchase-grants", pc.session_id, `${hex}.jwt`), "utf8")).toBe(GRANT);
    const args = [...files(join(dir, "purchase-args")).values()].map((b) => JSON.parse(b.toString()) as Obj);
    expect(args[0]!["grant_sha256"]).toBe(g["sha256"]);
    expect(runVerify({ chainPath: join(dir, "purchase-chains", `${pc.session_id}.jsonl`), identityPath: join(dir, "identity.json") }).kind).toBe("valid");
  });

  it("no grant: deny grant-missing, the instruction's reasons empty and kept apart", async () => {
    const { pc, dir } = open();
    const r = pc.check({ instruction: MANY(), order: ref("G-2") });
    expect([r.decision, r.reasons, r.grant_reasons, r.grant]).toEqual(["deny", [], ["grant-missing"], null]);
    await pc.close();
    const c = checkOf(recordsOf(dir, pc.session_id)[0]!);
    expect([c["v"], c["reasons"], c["grant_reasons"], c["grant"]]).toEqual(["purchase-check/0.2", [], ["grant-missing"], null]);
    expect((recordsOf(dir, pc.session_id)[0]!.event as unknown as Obj)["decision"]).toBe("deny");
  });

  it("a grant that does not verify: grant-invalid:<problem>, no agent named, nothing stored", async () => {
    const { pc, dir } = open();
    const bad = grantOf(WIP, { iat: IAT, exp: EXP, header: { typ: "JWT" } });
    const r = pc.check({ instruction: MANY(), order: ref("G-3"), grant: bad });
    expect([r.decision, r.grant_reasons, r.grant]).toEqual(["deny", ["grant-invalid:wrong-typ"], null]);
    const other = pc.check({ instruction: MANY(), order: ref("G-4"), grant: grantOf(newIssuer(), { iat: IAT, exp: EXP }) });
    expect(other.grant_reasons).toEqual(["grant-invalid:bad-signature"]);
    expect(pc.check({ instruction: MANY(), order: ref("G-5"), grant: 42 as never }).grant_reasons).toEqual(["grant-invalid:not-a-string"]);
    await pc.close();
    expect(existsSync(join(dir, "purchase-grants", pc.session_id))).toBe(false);
  });

  it("judged at the decision's own time: grant-expired at exp, grant-not-yet-valid before iat, each naming the agent", async () => {
    const clock = clockAt("2026-11-05T12:04:50.000Z");
    const { pc } = open(clock);
    const late = pc.check({ instruction: MANY(), order: ref("G-6"), grant: GRANT });
    expect([late.decision, late.reasons, late.grant_reasons, late.grant?.sub]).toEqual(["deny", [], ["grant-expired"], "agent/7f3d9as3"]);
    clock.t = "2026-11-05T12:04:49.999Z";
    expect(pc.check({ instruction: MANY(), order: ref("G-7"), grant: GRANT }).decision).toBe("allow");
    const early = pc.check({ instruction: MANY(), order: ref("G-8"), grant: grantOf(WIP, { iat: "2026-11-05T12:04:51Z", exp: "2026-11-05T12:09:00Z", jti: "j-early" }) });
    expect(early.grant_reasons).toEqual(["grant-not-yet-valid"]);
    await pc.close();
  });

  it("the instruction's reasons and the grant's reasons are both kept, never merged", async () => {
    const { pc, dir } = open();
    const r = pc.check({ instruction: MANY(), order: order((o) => ((o["merchant_order_id"] = "G-9"), (o["total_minor"] = "30001"))), grant: grantOf(WIP, { iat: IAT, exp: EXP, aud: "https://as.other.example" }) });
    expect([r.decision, r.reasons, r.grant_reasons]).toEqual(["deny", ["limit-exceeded:max_total_minor"], ["grant-invalid:aud-unknown"]]);
    // A step 1 refusal writes nothing, and still answers for the grant.
    const s1 = pc.check({ instruction: "{", order: ref("G-10") });
    expect([s1.receipt, s1.reasons, s1.grant_reasons]).toEqual([null, ["instruction-invalid:syntax"], ["grant-missing"]]);
    await pc.close();
    const c = checkOf(recordsOf(dir, pc.session_id)[0]!);
    expect([c["reasons"], c["grant_reasons"]]).toEqual([["limit-exceeded:max_total_minor"], ["grant-invalid:aud-unknown"]]);
  });

  it("jti reuse is counted per (iss, jti), not denied (Section 9 leaves replay open)", async () => {
    const { pc } = open();
    const a = pc.check({ instruction: MANY(), order: ref("J-1"), grant: GRANT });
    const b = pc.check({ instruction: MANY(), order: ref("J-2"), grant: GRANT });
    const c = pc.check({ instruction: MANY(), order: ref("J-3"), grant: GRANT });
    expect([a, b, c].map((x) => [x.decision, x.grant_jti_prior_decisions])).toEqual([["allow", 0], ["allow", 1], ["allow", 2]]);
    await pc.close();
  });

  it("a repeat is returned only with a grant that verifies now", async () => {
    const { pc } = open();
    expect(pc.check({ instruction: MANY(), order: ref("R-1"), grant: GRANT }).decision).toBe("allow");
    expect(pc.check({ instruction: MANY(), order: ref("R-1"), grant: GRANT }).repeat).toBe(true);
    const none = pc.check({ instruction: MANY(), order: ref("R-1") });
    expect([none.repeat, none.decision, none.grant_reasons]).toEqual([false, "deny", ["grant-missing"]]);
    await pc.close();
  });

  it("a restart rebuilds a session holding purchase-check/0.1 and 0.2 records, and counts their uses", async () => {
    const dir = checkDir();
    const clock = clockAt();
    const one = open(clock, null, dir);
    const once = signedText((b) => (constraintsOf(b)["max_uses"] = 2));
    expect(one.pc.check({ instruction: once, order: ref("M-1") }).decision).toBe("allow");
    await one.pc.close();
    const two = open(clock, GRANT_OPT, dir);
    expect(two.pc.check({ instruction: once, order: ref("M-2"), grant: GRANT }).decision).toBe("allow");
    await two.pc.close();
    // Third session: both chains rebuild; max_uses 2 is spent across them.
    const three = open(clock, GRANT_OPT, dir);
    const r = three.pc.check({ instruction: once, order: ref("M-3"), grant: GRANT });
    expect([r.decision, r.reasons, r.grant_reasons]).toEqual(["deny", ["uses-exhausted"], []]);
    // The repeat of M-2 (a 0.2 allow) is found by the rebuild.
    expect(three.pc.check({ instruction: once, order: ref("M-2"), grant: GRANT }).repeat).toBe(true);
    await three.pc.close();
    const versions = readdirSync(join(dir, "purchase-chains"))
      .filter((n) => n.endsWith(".jsonl"))
      .flatMap((n) => readChainFile(join(dir, "purchase-chains", n)).records.map((x) => checkOf(x)["v"]));
    expect(new Set(versions)).toEqual(new Set(["purchase-check/0.1", "purchase-check/0.2"]));
    // And a session without the option still opens on the 0.2 records.
    const four = open(clock, null, dir);
    expect(four.pc.check({ instruction: once, order: ref("M-4") }).reasons).toEqual(["uses-exhausted"]);
    await four.pc.close();
  });

  it("invalid grant options throw at construction", () => {
    const dir = checkDir();
    dirs.push(dir);
    const bad = [
      { ...GRANT_OPT, mode: "warn" },
      { ...GRANT_OPT, audiences: [] },
      { ...GRANT_OPT, issuers: [{ iss: "http://wip.example", jwks: WIP.entry.jwks }] },
      { ...GRANT_OPT, requiredScope: "two words" },
    ];
    for (const grant of bad) expect(() => createPurchaseCheck({ dir, grant: grant as never })).toThrow(/createPurchaseCheck: grant/);
  });

  it("no receipt, args file, log line or answer carries the raw grant; only purchase-grants/ holds it", async () => {
    const { pc, dir } = open();
    const results = [
      pc.check({ instruction: MANY(), order: ref("S-1"), grant: GRANT }),
      pc.check({ instruction: "{", order: ref("S-2"), grant: GRANT }),
      pc.check({ instruction: MANY(), order: ref("S-3"), grant: GRANT.replace("eyJ", "eyK") }),
    ];
    await pc.close();
    const parts = [GRANT, ...GRANT.split(".")];
    let hits = 0;
    for (const [p, b] of files(dir)) {
      if (p.startsWith("purchase-grants/")) continue;
      for (const s of parts) if (b.toString("utf8").includes(s)) hits++;
    }
    for (const s of parts) for (const x of [...results.map((r) => JSON.stringify(r)), ...pc.logs]) if (x.includes(s)) hits++;
    expect(hits).toBe(0);
  });
});

describe("WAG-01: the vocabulary of check.grant_reasons", () => {
  it("four patterns, disjoint from the fifteen of check.reasons, which are unchanged", () => {
    expect(PURCHASE_REASON_PATTERNS).toHaveLength(15);
    expect(GRANT_REASON_PATTERNS.map((p) => p.prefix)).toEqual(["grant-missing", "grant-invalid:", "grant-expired", "grant-not-yet-valid"]);
    expect(GRANT_INVALID_PROBLEMS).not.toContain("expired");
    for (const w of GRANT_INVALID_PROBLEMS) grantReasonsOk([`grant-invalid:${w}`]);
    for (const s of ["grant-invalid:", "grant-invalid:expired", "grant-expired ", "expired", "not-yet-valid", "grant-missing:x"]) expect([s, grantReasonPatterns(s)]).toEqual([s, []]);
  });

  it("a corpus through createPurchaseCheck produces every grant pattern, each reason matching exactly one", async () => {
    const clock = clockAt();
    const { pc } = open(clock);
    const produced: string[] = [];
    const run = (grant: string | undefined, id: string) => produced.push(...pc.check({ instruction: MANY(), order: ref(id), ...(grant !== undefined ? { grant } : {}) }).grant_reasons!);
    run(undefined, "V-1");
    run(grantOf(WIP, { iat: IAT, exp: EXP, header: { alg: "none" } }), "V-2");
    run(grantOf(WIP, { iat: "2026-11-05T12:01:00Z", exp: "2026-11-05T12:09:00Z" }), "V-3");
    clock.t = "2026-11-05T12:05:00.000Z";
    run(GRANT, "V-4");
    await pc.close();
    grantReasonsOk(produced);
    const hit = new Set(produced.flatMap((r) => grantReasonPatterns(r).map((p) => p.prefix)));
    expect([...hit].sort()).toEqual(GRANT_REASON_PATTERNS.map((p) => p.prefix).sort());
  });

  it("docs/purchase-check-grant-reasons.md lists the version, every grant prefix and every word", () => {
    const doc = readFileSync(join(ROOT, "docs", "purchase-check-grant-reasons.md"), "utf8");
    expect(doc).toContain("`purchase-check/0.2`");
    for (const p of GRANT_REASON_PATTERNS) expect(doc).toContain(`| \`${p.prefix}\` |`);
    for (const w of GRANT_INVALID_PROBLEMS) expect(doc).toContain(`| \`${w}\` |`);
    expect(readFileSync(join(ROOT, "docs", "purchase-check-reasons.md"), "utf8")).toContain("purchase-check-grant-reasons.md");
  });
});

void AT;
