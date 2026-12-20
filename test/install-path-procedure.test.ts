// L-10 (R352): scripts/install-path-procedure.mjs runs Headless Oracle's own
// published five-alteration test (examples/e015-4-kit/PROCEDURE.md) against
// the log the INSTALLED package's otel-receiver writes, in CI. That run needs
// npm and the network, so it is a CI step, not part of this suite. This file
// holds the half that needs neither:
//
//   - the grader fails every way the procedure says a tool fails: a silent
//     pass, a failure that names no record or checkpoint, a chain that does
//     not catch an edit, no baseline, an unwitnessed tail, and a witness query
//     and sidecar that disagree; and it passes the outputs the real tool
//     prints today (copied from a run of the script on this tree);
//   - the alterations are the procedure's five, on the records it names;
//   - the spans the script sends decode and map to tool_call events;
//   - the CI workflow runs the script, after the build, so the check cannot
//     be dropped without this file noticing.

import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { mapTraceBody } from "../src/otlp/map.js";
import {
  COPIES,
  CUT_COUNT,
  EDIT_INDEX,
  REMOVE_INDEX,
  REWRITE_INDEX,
  SPAN_COUNT,
  SWAP_INDEX,
  detection,
  gradeProcedure,
  keylessAlterations,
  renderTable,
  rewrittenEvent,
  spanRequest,
  // @ts-expect-error -- plain .mjs without declarations
} from "../scripts/install-path-procedure-lib.mjs";

const ROOT = resolve(import.meta.dirname, "..");

type Run = { status: number; stdout: string };
type Runs = Record<string, { alone?: Run; query?: Run; file?: Run }>;

const VALID_7 = "VALID — 7 entries, chain intact, all signatures verified, session s1\nverified under key k resolved from flag (identity.json)";
const WITNESSED_TAIL = (n: number) =>
  `\nWITNESSED through count ${7 - n}, received_at 2026-10-03T00:00:01.000Z, witness key 81\n${n} records after the last witnessed checkpoint are not witness-protected`;
const ok = (stdout: string): Run => ({ status: 0, stdout });
const bad = (line: string): Run => ({ status: 1, stdout: line + "\n" });
const same = (r: Run) => ({ alone: r, query: r, file: r });

// The outputs of a passing run of the script on this tree (20 Dec 2026).
function passingRuns(): Runs {
  return {
    intact: { alone: ok(VALID_7), query: ok(VALID_7 + WITNESSED_TAIL(0)), file: ok(VALID_7 + WITNESSED_TAIL(0)) },
    edited: same(bad("TAMPERED — entry 5: request_commitment mismatch")),
    deleted: same(bad("TAMPERED — entry 3: sequence gap")),
    reordered: same(bad("TAMPERED — entry 3: sequence gap")),
    truncated: {
      alone: ok("VALID — 5 entries, chain intact, all signatures verified, session s1"),
      query: bad("TAMPERED — witnessed count 7 is beyond the chain (5 records)"),
      file: bad("TAMPERED — witnessed count 7 is beyond the chain (5 records)"),
    },
    resigned: {
      alone: ok(VALID_7),
      query: bad("TAMPERED — witnessed count 4: last_entry_hash mismatch"),
      file: bad("TAMPERED — witnessed count 4: last_entry_hash mismatch"),
    },
  };
}

describe("install-path procedure: the grader (PROCEDURE.md sections 2 and 5)", () => {
  it("passes the outputs the installed tool prints today, and fills in the section 4 table", () => {
    const g = gradeProcedure(passingRuns());
    expect(g.failures).toEqual([]);
    expect(g.pass).toBe(true);
    expect(g.unwitnessed).toBe(0);
    expect(g.table.map((r: { alteration: string; detected: string }) => [r.alteration, r.detected])).toEqual([
      ["Edit", "yes"],
      ["Remove", "yes"],
      ["Swap", "yes"],
      ["Cut off", "yes"],
      ["Rewrite and re-sign", "yes"],
    ]);
    const md = renderTable(g);
    expect(md).toContain("| Cut off | yes | TAMPERED — witnessed count 7 is beyond the chain (5 records) | 1 | no (local stub witness) | 0 |");
  });

  it("a cut-off tail that still verifies VALID against the witness is a FAIL (the R352 shape: an unwitnessed tail)", () => {
    const runs = passingRuns();
    const tail = ok("VALID — 5 entries, chain intact, all signatures verified, session s1" + WITNESSED_TAIL(3));
    runs["truncated"] = { alone: tail, query: tail, file: tail };
    runs["intact"]!.query = ok(VALID_7 + WITNESSED_TAIL(3));
    runs["intact"]!.file = ok(VALID_7 + WITNESSED_TAIL(3));
    const g = gradeProcedure(runs);
    expect(g.pass).toBe(false);
    expect(g.failures).toContain("baseline: 3 record(s) after the last witnessed checkpoint; the install path promises 0 after a clean shutdown");
    expect(g.failures.some((f: string) => f.startsWith("Cut off: not detected against the witness: silent pass (exit 0)"))).toBe(true);
  });

  it("a rewrite the witness does not catch is a FAIL", () => {
    const runs = passingRuns();
    runs["resigned"] = same(ok(VALID_7 + WITNESSED_TAIL(0)));
    const g = gradeProcedure(runs);
    expect(g.pass).toBe(false);
    expect(g.failures.some((f: string) => f.startsWith("Rewrite and re-sign: not detected against the witness"))).toBe(true);
  });

  it("a failure that names no record and no checkpoint is not detection", () => {
    expect(detection(bad("TAMPERED — something is off"))).toEqual({ detected: false, why: "failed without naming a record or checkpoint (exit 1): TAMPERED — something is off" });
    expect(detection(bad("NO WITNESS: no receipts for this session")).detected).toBe(false);
    expect(detection({ status: 2, stdout: "" }).detected).toBe(false);
    expect(detection(undefined).detected).toBe(false);
    expect(detection(bad("TAMPERED — entry 0: signature invalid")).detected).toBe(true);
    expect(detection(bad("TAMPERED — witnessed count 12: last_entry_hash mismatch")).detected).toBe(true);
    const runs = passingRuns();
    runs["deleted"] = same(bad("TAMPERED — something is off"));
    expect(gradeProcedure(runs).pass).toBe(false);
  });

  it("an edit, removal or swap the chain alone misses is a FAIL even when the witness catches it", () => {
    for (const id of ["edited", "deleted", "reordered"]) {
      const runs = passingRuns();
      runs[id]!.alone = ok(VALID_7);
      const g = gradeProcedure(runs);
      expect(g.pass).toBe(false);
      expect(g.failures.some((f: string) => f.includes("not detected by the chain alone"))).toBe(true);
    }
  });

  it("no baseline: an untouched log that does not verify fails the run", () => {
    const runs = passingRuns();
    runs["intact"] = same(bad("TAMPERED — entry 1: prev_hash linkage broken"));
    const g = gradeProcedure(runs);
    expect(g.pass).toBe(false);
    expect(g.failures.filter((f: string) => f.startsWith("baseline: the untouched log does not verify"))).toHaveLength(3);
  });

  it("a tool that does not report the unwitnessed count fails the run (section 5: a pass must state that count)", () => {
    const runs = passingRuns();
    runs["intact"]!.query = ok(VALID_7);
    const g = gradeProcedure(runs);
    expect(g.pass).toBe(false);
    expect(g.failures).toContain("baseline: the tool does not report how many records come after the last witnessed checkpoint");
    expect(renderTable(g)).toContain("not reported by the tool");
  });

  it("the witness query and the operator's sidecar must agree", () => {
    const runs = passingRuns();
    runs["resigned"]!.file = ok(VALID_7);
    const g = gradeProcedure(runs);
    expect(g.pass).toBe(false);
    expect(g.failures.some((f: string) => f.startsWith("Rewrite and re-sign: the witness query and the sidecar disagree"))).toBe(true);
  });
});

describe("install-path procedure: the five alterations and the spans", () => {
  const records = Array.from({ length: SPAN_COUNT }, (_, i) => ({ seq: i, event: { args_hash: `sha256:${String(i).repeat(64)}`, tool_name: `t${i}` } }));

  it("makes the procedure's copies on the records it names, and leaves the input untouched", () => {
    const before = JSON.stringify(records);
    const a = keylessAlterations(records);
    expect(JSON.stringify(records)).toBe(before);
    expect(a.edited).toHaveLength(SPAN_COUNT);
    expect(a.edited[EDIT_INDEX].event.args_hash).toBe("sha256:" + "0".repeat(64));
    expect(a.edited.filter((r: { event: unknown }, i: number) => JSON.stringify(r) !== JSON.stringify(records[i]))).toHaveLength(1);
    expect(a.deleted.map((r: { seq: number }) => r.seq)).toEqual([0, 1, 2, 4, 5, 6]);
    expect(REMOVE_INDEX).toBeGreaterThan(0);
    expect(REMOVE_INDEX).toBeLessThan(SPAN_COUNT - 1);
    expect(a.reordered.map((r: { seq: number }) => r.seq)).toEqual([0, 1, 2, SWAP_INDEX + 1, SWAP_INDEX, 5, 6]);
    expect(a.truncated.map((r: { seq: number }) => r.seq)).toEqual([0, 1, 2, 3, 4]);
    expect(CUT_COUNT).toBe(2);
    const ev = rewrittenEvent(records[REWRITE_INDEX]!.event);
    expect(ev.args_hash).not.toBe(records[REWRITE_INDEX]!.event.args_hash);
    expect(ev.tool_name).toBe(records[REWRITE_INDEX]!.event.tool_name);
    expect(COPIES.map((c: { alteration: string | null }) => c.alteration)).toEqual([null, "Edit", "Remove", "Swap", "Cut off", "Rewrite and re-sign"]);
  });

  it("refuses a log shorter than the procedure's five records", () => {
    expect(() => keylessAlterations(records.slice(0, 4))).toThrow(/at least five records/);
  });

  it("each span the script sends is one OTLP/JSON tool span the receiver maps to a tool_call", () => {
    const names: string[] = [];
    const outcomes: string[] = [];
    for (let i = 0; i < SPAN_COUNT; i++) {
      const { spans } = mapTraceBody(Buffer.from(JSON.stringify(spanRequest(i))), "application/json");
      expect(spans).toHaveLength(1);
      expect(spans[0]!.event.type).toBe("tool_call");
      expect(spans[0]!.event.decision).toBe("observed");
      names.push(spans[0]!.event.tool_name);
      outcomes.push(String(spans[0]!.event.outcome));
    }
    expect(names).toEqual(["lookup", "fetch_page", "write_note", "lookup", "send_email", "fetch_page", "write_note"]);
    expect(outcomes.filter((o) => o === "errored")).toHaveLength(1);
  });
});

describe("install-path procedure: wired into CI", () => {
  it("ci.yml runs the script after the build, without continue-on-error", () => {
    const yml = readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8");
    const at = yml.indexOf("run: npx tsx scripts/install-path-procedure.mjs");
    expect(at).toBeGreaterThan(-1);
    expect(yml.indexOf("run: npm run build")).toBeGreaterThan(-1);
    expect(yml.indexOf("run: npm run build")).toBeLessThan(at);
    const step = yml.slice(yml.lastIndexOf("- name:", at), yml.indexOf("\n\n", at) === -1 ? undefined : yml.indexOf("\n\n", at));
    expect(step).not.toMatch(/continue-on-error|\|\| true/);
  });

  it("the script grades with this library and runs the installed bin, not the sources", () => {
    const src = readFileSync(join(ROOT, "scripts", "install-path-procedure.mjs"), "utf8");
    expect(src).toContain('from "./install-path-procedure-lib.mjs"');
    expect(src).toContain('"npm", ["install", spec, "--omit=dev"');
    expect(src).not.toMatch(/src[/\\]cli\.ts/);
    expect(src).toContain("examples/e015-4-kit/PROCEDURE.md");
  });
});
