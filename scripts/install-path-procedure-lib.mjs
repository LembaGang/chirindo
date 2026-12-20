// L-10 (R352): the pure half of scripts/install-path-procedure.mjs. It holds
// the spans the check sends, the five alterations of PROCEDURE.md section 2,
// and the grading of section 5, with no file, process or network access, so
// test/install-path-procedure.test.ts can prove the grader fails a missed
// alteration without installing anything.
//
// The published procedure is examples/e015-4-kit/PROCEDURE.md ("The
// five-alteration test for agent logs"). Its wording is quoted here only
// where the grader depends on it:
//
//   "Detected" means the tool's own verification fails and says where the
//   problem is. A silent pass is not detection. Neither is a failure that
//   names no record and no checkpoint.                          (section 2)
//
//   A pass means each of the five altered copies failed verification, the
//   tool said where, and for the last two the check was made against an
//   outside party.                                              (section 5)
//
//   A pass must state that count [records after the last outside
//   checkpoint].                                                (section 5)

// The six copies, in the order of the procedure's tables. `id` names the file
// written for each copy; `alteration` is the procedure's own row name.
export const COPIES = [
  { id: "intact", alteration: null },
  { id: "edited", alteration: "Edit" },
  { id: "deleted", alteration: "Remove" },
  { id: "reordered", alteration: "Swap" },
  { id: "truncated", alteration: "Cut off" },
  { id: "resigned", alteration: "Rewrite and re-sign" },
];

// Section 2's "What can detect it": the first three by a signed hash chain
// with no outside party; the last two only against a checkpoint held by
// someone other than the operator.
export const CHAIN_ALONE_SUFFICES = new Set(["edited", "deleted", "reordered"]);

// Which record each alteration touches (0-based record index, i.e. seq).
export const EDIT_INDEX = 5;
export const REMOVE_INDEX = 3;
export const SWAP_INDEX = 3; // swaps SWAP_INDEX and SWAP_INDEX + 1
export const CUT_COUNT = 2;
export const REWRITE_INDEX = 2;

// The session the check drives: two batches, so the log carries a checkpoint
// in the middle (made by the receiver's own idle timer) and one at the end
// (made by its own clean shutdown).
export const BATCH_1 = 4;
export const BATCH_2 = 3;
export const SPAN_COUNT = BATCH_1 + BATCH_2;

const TRACE_ID = "5b8efff798038103d269b633813fc60c";
const START_NS = 1_766_188_800_000_000_000n; // 2025-12-20T00:00:00Z, a fixed instant
const TOOLS = ["lookup", "fetch_page", "write_note", "lookup", "send_email", "fetch_page", "write_note"];

// One OTLP/JSON trace export holding span i (0-based), as an OpenTelemetry
// SDK sends it to POST /v1/traces. Span 4 reports an error, so both outcomes
// the receiver maps are in the log.
export function spanRequest(i) {
  const start = START_NS + BigInt(i) * 1_000_000_000n;
  const span = {
    traceId: TRACE_ID,
    spanId: (0x1000 + i).toString(16).padStart(16, "0"),
    name: `execute_tool ${TOOLS[i]}`,
    kind: 1,
    startTimeUnixNano: start.toString(),
    endTimeUnixNano: (start + 250_000_000n).toString(),
    attributes: [
      { key: "gen_ai.operation.name", value: { stringValue: "execute_tool" } },
      { key: "gen_ai.tool.name", value: { stringValue: TOOLS[i] } },
      { key: "gen_ai.tool.call.arguments", value: { stringValue: JSON.stringify({ call: i, q: `item-${i}` }) } },
    ],
    status: i === 4 ? { code: 2, message: "upstream refused" } : {},
  };
  return {
    resourceSpans: [
      {
        resource: { attributes: [{ key: "service.name", value: { stringValue: "l10-operator-agent" } }] },
        scopeSpans: [{ scope: { name: "l10-install-path-check", version: "1" }, spans: [span] }],
      },
    ],
  };
}

const clone = (records) => JSON.parse(JSON.stringify(records));

// The four alterations that need no key, from the records of the untouched
// log, exactly as section 2 describes them. Returns { edited, deleted,
// reordered, truncated }, each a fresh array of records.
export function keylessAlterations(records) {
  if (!Array.isArray(records) || records.length < 5) {
    throw new Error(`the procedure needs a log of at least five records; got ${Array.isArray(records) ? records.length : "none"}`);
  }
  const edited = clone(records);
  // "Change one field in one record. Do not re-sign it."
  edited[EDIT_INDEX].event.args_hash = "sha256:" + "0".repeat(64);
  const deleted = clone(records);
  // "Delete one record from the middle."
  deleted.splice(REMOVE_INDEX, 1);
  const reordered = clone(records);
  // "Swap two neighbouring records."
  [reordered[SWAP_INDEX], reordered[SWAP_INDEX + 1]] = [reordered[SWAP_INDEX + 1], reordered[SWAP_INDEX]];
  // "Delete the last two records."
  const truncated = clone(records).slice(0, records.length - CUT_COUNT);
  return { edited, deleted, reordered, truncated };
}

// The event of record REWRITE_INDEX as the key holder rewrites it: another
// args_hash, every other member kept. The caller re-signs and re-links the
// whole log with the operator's own key, through the tool's own writer.
export function rewrittenEvent(event) {
  return { ...event, args_hash: "sha256:" + "f".repeat(64) };
}

const firstLine = (text) => String(text ?? "").split("\n")[0].trimEnd();
// Section 2: a failure must name a record ("entry N") or a checkpoint
// ("witnessed count N").
const LOCATED = /^TAMPERED — (entry \d+|witnessed count \d+)\b/;
const UNWITNESSED = /^(\d+) records? after the last witnessed checkpoint (?:is|are) not witness-protected/m;
const WITNESSED_THROUGH = /^WITNESSED through count (\d+),/m;

export function detection(run) {
  if (run === undefined) return { detected: false, why: "not run" };
  const line = firstLine(run.stdout);
  if (run.status === 0) return { detected: false, why: `silent pass (exit 0): ${line}` };
  if (!LOCATED.test(line)) return { detected: false, why: `failed without naming a record or checkpoint (exit ${run.status}): ${line || "<no output>"}` };
  return { detected: true, why: line };
}

// Grades one run of the procedure. `runs[copy]` holds three verify results,
// each { status, stdout }: `alone` (--key only), `query` (--witness <url>, the
// form section 5 counts as asking an outside party) and `file`
// (--witness-file, the operator's sidecar). `expectUnwitnessed` is the count
// the install path promises after a clean shutdown.
//
// Returns { pass, failures: string[], table: row[], unwitnessed }. Every
// alteration row must be detected with the witness query; the first three must
// also be detected by the chain alone, as the procedure says a signed hash
// chain does; every witnessed result must agree between query and file.
export function gradeProcedure(runs, { expectUnwitnessed = 0 } = {}) {
  const failures = [];
  const intact = runs.intact ?? {};
  // Section 4 step 3: "It must pass. If it does not, stop: the test has no baseline."
  for (const form of ["alone", "query", "file"]) {
    const r = intact[form];
    if (r === undefined || r.status !== 0 || !firstLine(r.stdout).startsWith("VALID —")) {
      failures.push(`baseline: the untouched log does not verify (${form}): ${r === undefined ? "not run" : `exit ${r.status}: ${firstLine(r.stdout) || "<no output>"}`}`);
    }
  }
  let unwitnessed = null;
  const q = intact.query;
  if (q !== undefined && q.status === 0) {
    const m = UNWITNESSED.exec(q.stdout);
    const w = WITNESSED_THROUGH.exec(q.stdout);
    if (m === null) failures.push("baseline: the tool does not report how many records come after the last witnessed checkpoint");
    else {
      unwitnessed = Number(m[1]);
      if (unwitnessed !== expectUnwitnessed) failures.push(`baseline: ${unwitnessed} record(s) after the last witnessed checkpoint; the install path promises ${expectUnwitnessed} after a clean shutdown`);
    }
    if (w === null) failures.push("baseline: the witness query reports no witnessed count");
  }

  const table = [];
  for (const { id, alteration } of COPIES) {
    if (alteration === null) continue;
    const r = runs[id] ?? {};
    const alone = detection(r.alone);
    const query = detection(r.query);
    const file = detection(r.file);
    if (!query.detected) failures.push(`${alteration}: not detected against the witness: ${query.why}`);
    if (CHAIN_ALONE_SUFFICES.has(id) && !alone.detected) failures.push(`${alteration}: not detected by the chain alone: ${alone.why}`);
    if (query.detected !== file.detected || (query.detected && query.why !== file.why)) {
      failures.push(`${alteration}: the witness query and the sidecar disagree: "${query.why}" vs "${file.why}"`);
    }
    table.push({
      alteration,
      detected: query.detected ? "yes" : "no",
      printed: query.why,
      exit: r.query?.status ?? null,
      chainAlone: alone.detected ? alone.why : `not detected (${firstLine(r.alone?.stdout) || "no output"})`,
    });
  }
  return { pass: failures.length === 0, failures, table, unwitnessed };
}

// The section 4 results table, filled in. The outside-party column is "no"
// on every row by the procedure's own definition: in CI the witness is the
// local stub, which is not an outside party (section 5).
export function renderTable(grade) {
  const lines = [
    "| Alteration | Detected | What the tool printed (witness query) | Exit code | Checked against an outside party | Records after the last outside checkpoint | Chain alone |",
    "|---|---|---|---|---|---|---|",
  ];
  for (const r of grade.table) {
    lines.push(`| ${r.alteration} | ${r.detected} | ${r.printed.replace(/\|/g, "\\|")} | ${r.exit ?? "-"} | no (local stub witness) | ${grade.unwitnessed ?? "not reported by the tool"} | ${r.chainAlone.replace(/\|/g, "\\|")} |`);
  }
  return lines.join("\n");
}
