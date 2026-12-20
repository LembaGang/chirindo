#!/usr/bin/env node
// L-10 (R352): the install path an outside operator would use must pass
// Headless Oracle's own published test before it ships.
//
// Lesson R352: "B-481's one-line install failed HO's own published test." A
// design that changes what a witness, worker or log receives is checked
// against HO's own published procedure. This script is that check, standing:
// examples/e015-4-kit/PROCEDURE.md ("The five-alteration test for agent
// logs") run against the log that the installed package writes, not against
// the repository's sources.
//
//   npx tsx scripts/install-path-procedure.mjs            # pack this tree, as CI does
//   npx tsx scripts/install-path-procedure.mjs --from-registry latest
//                                                        # what operators get today
//
// tsx is needed only for the local stub witness (test/witness-stub.ts); the
// receiver and the verifier under test are the INSTALLED package's own
// `chirindo` bin, run with plain node.
//
// What it does:
//   1. npm run build, npm pack, and npm install the tarball into an empty
//      directory with --omit=dev, the way an operator installs it (or, with
//      --from-registry <spec>, @headlessoracle/chirindo@<spec> from npm).
//   2. Runs the installed bin's `chirindo otel-receiver` from that directory
//      with its defaults (data dir ./.gate, signing key created on first
//      start, retained spans), except the witness: a local stub witness on
//      127.0.0.1 with its key pinned, in place of Headless Oracle's live
//      service (CI never sends checkpoints to production). Port 0.
//   3. Sends 4 OpenTelemetry tool spans over OTLP/HTTP JSON, waits for the
//      receiver's own idle checkpoint (count 4, about 10 s), sends 3 more,
//      and stops it with SIGTERM, as an operator's Ctrl-C does; the receiver
//      sends its shutdown checkpoint (count 7).
//   4. Makes the procedure's six copies of that log (section 2): untouched,
//      Edit, Remove, Swap, Cut off, and Rewrite and re-sign. The rewrite uses
//      the operator's own key from ./.gate and the installed package's own
//      record writer (dist/otel/append.js).
//   5. Verifies every copy with the installed bin three ways: the chain alone
//      (--key), against the witness by query (--witness <url>, the form the
//      procedure counts) and against the sidecar (--witness-file).
//   6. Grades by sections 2 and 5 (scripts/install-path-procedure-lib.mjs)
//      and prints the section 4 table.
//
// Exit codes: 0 PROCEDURE PASS, 1 PROCEDURE FAIL (an alteration undetected,
// no baseline, the unwitnessed count missing or not 0, or a receiver that did
// not stop cleanly on SIGTERM), 2 harness error
// (npm, install, the receiver would not start, a wait timed out).
//
// The CI run is not an independent check, in the procedure's own words: the
// witness is a local stub, which section 5 does not count as an outside
// party. It proves the install path's log, verifier and checkpoints catch
// all five alterations; it does not test Headless Oracle's witness.

import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { STUB_WITNESS_NAME, startStubWitness } from "../test/witness-stub.ts";
import {
  BATCH_1,
  COPIES,
  REWRITE_INDEX,
  SPAN_COUNT,
  gradeProcedure,
  keylessAlterations,
  renderTable,
  rewrittenEvent,
  spanRequest,
} from "./install-path-procedure-lib.mjs";

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PKG_NAME = "@headlessoracle/chirindo";
const WAIT_MS = 60_000;
const EXIT_WAIT_MS = 30_000;

const argv = process.argv.slice(2);
let registrySpec = null;
let keep = false;
for (let i = 0; i < argv.length; i++) {
  if (argv[i] === "--from-registry" && typeof argv[i + 1] === "string") registrySpec = argv[++i];
  else if (argv[i] === "--keep") keep = true;
  else {
    process.stderr.write("usage: npx tsx scripts/install-path-procedure.mjs [--from-registry <version|tag>] [--keep]\n");
    process.exit(2);
  }
}

const say = (l) => process.stdout.write(l + "\n");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
class HarnessError extends Error {}

// `npm` is a .cmd shim on Windows and needs shell:true; node must not get it.
function sh(cmd, args, cwd) {
  try {
    return execFileSync(cmd, args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], shell: process.platform === "win32" && cmd === "npm" });
  } catch (e) {
    throw new HarnessError(`${cmd} ${args.join(" ")} failed (exit ${e.status}): ${String(e.stderr ?? e.message).trim().split("\n").slice(-5).join(" | ")}`);
  }
}

async function waitFor(pred, what, timeoutMs = WAIT_MS) {
  const t0 = Date.now();
  while (!(await pred())) {
    if (Date.now() - t0 > timeoutMs) throw new HarnessError(`timed out after ${timeoutMs / 1000} s waiting for ${what}`);
    await sleep(50);
  }
}

function runBin(bin, args, cwd) {
  return new Promise((done) => {
    const child = spawn(process.execPath, [bin, ...args], { cwd, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (c) => (stdout += c));
    child.stderr.on("data", (c) => (stderr += c));
    child.on("exit", (status) => done({ status, stdout, stderr }));
  });
}

const witnessedCounts = (sidecar) =>
  existsSync(sidecar)
    ? readFileSync(sidecar, "utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l)).filter((l) => l.witness_receipt).map((l) => l.checkpoint.count)
    : [];

async function main() {
  const work = mkdtempSync(join(tmpdir(), "chirindo-l10-"));
  let stub = null;
  let receiver = null;
  const extraFailures = [];
  try {
    // ---- 1. install as an operator does ------------------------------------
    let spec;
    if (registrySpec === null) {
      sh("npm", ["run", "build"], REPO);
      const packed = JSON.parse(sh("npm", ["pack", "--json", "--pack-destination", work], REPO));
      spec = join(work, packed[0].filename);
    } else {
      spec = `${PKG_NAME}@${registrySpec}`;
    }
    const op = join(work, "operator");
    mkdirSync(op);
    writeFileSync(join(op, "package.json"), JSON.stringify({ name: "operator", private: true }) + "\n");
    sh("npm", ["install", spec, "--omit=dev", "--no-audit", "--no-fund"], op);
    const pkgRoot = join(op, "node_modules", ...PKG_NAME.split("/"));
    const meta = JSON.parse(readFileSync(join(pkgRoot, "package.json"), "utf8"));
    const binRel = typeof meta.bin === "string" ? meta.bin : meta.bin?.chirindo;
    if (typeof binRel !== "string") throw new HarnessError(`the installed package declares no chirindo bin (bin: ${JSON.stringify(meta.bin)})`);
    const bin = join(pkgRoot, binRel);
    if (!existsSync(bin)) throw new HarnessError(`the installed package's bin ${binRel} is not in the package`);
    say(`[install] ${meta.name}@${meta.version} from ${registrySpec === null ? "this tree (npm pack)" : `the registry (${registrySpec})`} into a clean directory, --omit=dev; bin ${binRel}`);

    // ---- 2. the receiver, as installed, against a local stub witness -------
    stub = await startStubWitness();
    const witnessArgs = ["--witness", stub.url, "--witness-key", stub.publicKeyHex, "--witness-name", STUB_WITNESS_NAME];
    receiver = spawn(process.execPath, [bin, "otel-receiver", "--port", "0", ...witnessArgs], { cwd: op, stdio: ["ignore", "pipe", "pipe"] });
    let rOut = "";
    let rErr = "";
    receiver.stdout.on("data", (c) => (rOut += c));
    receiver.stderr.on("data", (c) => (rErr += c));
    const receiverExit = new Promise((r) => receiver.on("exit", (code, signal) => r({ code, signal })));
    let started = null;
    await waitFor(() => {
      if (receiver.exitCode !== null) throw new HarnessError(`otel-receiver exited ${receiver.exitCode} before listening:\n${rErr}`);
      const line = rOut.split("\n").find((l) => l.startsWith("{"));
      if (line !== undefined) started = JSON.parse(line);
      return started !== null;
    }, "otel-receiver to print its listening line");
    const chain = started.chain;
    const sidecar = `${chain}.witness.ndjson`;
    say(`[receiver] listening ${started.listening}, session ${started.session_id}`);

    // ---- 3. an agent's spans, in two batches -------------------------------
    const postSpan = async (i) => {
      const res = await fetch(new URL("/v1/traces", started.listening), {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(spanRequest(i)),
      });
      await res.arrayBuffer();
      if (res.status !== 200) throw new HarnessError(`POST /v1/traces span ${i} answered ${res.status}`);
    };
    for (let i = 0; i < BATCH_1; i++) await postSpan(i);
    await waitFor(() => witnessedCounts(sidecar).includes(BATCH_1), `the receiver's idle checkpoint at count ${BATCH_1}`);
    for (let i = BATCH_1; i < SPAN_COUNT; i++) await postSpan(i);
    // The receiver promises one checkpoint at shutdown within 10 s. One that
    // has not exited 30 s after SIGTERM is killed, as an operator would, and
    // the log is graded as it stands: that is a finding, not a harness error.
    receiver.kill("SIGTERM");
    let exitTimer;
    const exit = await Promise.race([receiverExit, new Promise((r) => (exitTimer = setTimeout(() => r(null), EXIT_WAIT_MS)))]);
    clearTimeout(exitTimer);
    if (exit === null) {
      extraFailures.push(`the installed otel-receiver did not exit within ${EXIT_WAIT_MS / 1000} s of SIGTERM; killed, so it wrote no shutdown checkpoint`);
      receiver.kill("SIGKILL");
      await receiverExit;
    } else if (exit.code !== 0) {
      extraFailures.push(`the installed otel-receiver exited ${exit.code ?? exit.signal} on SIGTERM`);
    }
    receiver = null;
    say(`[receiver] stopped; witnessed counts in the sidecar: ${witnessedCounts(sidecar).join(", ") || "none"}`);
    const shutdownLine = rErr.split("\n").find((l) => l.includes("witness at shutdown"));
    if (shutdownLine !== undefined) say(`[receiver] ${shutdownLine.replace(/^\[chirindo\] otel-receiver: /, "")}`);

    // ---- 4. the six copies ---------------------------------------------------
    const recorder = await import(pathToFileURL(join(pkgRoot, "dist", "vendor", "recorder", "index.js")).href);
    const { openObservedWriter } = await import(pathToFileURL(join(pkgRoot, "dist", "otel", "append.js")).href);
    const records = recorder.readChainFile(chain).records;
    if (records.length !== SPAN_COUNT) throw new HarnessError(`the receiver wrote ${records.length} records for ${SPAN_COUNT} spans`);
    const copiesDir = join(work, "copies");
    mkdirSync(copiesDir);
    const copyPath = (id) => join(copiesDir, `${id}.jsonl`);
    const write = (id, recs) => writeFileSync(copyPath(id), recorder.serializeChainJsonl({ records: recs, checkpoint: null }), "utf8");
    writeFileSync(copyPath("intact"), readFileSync(chain));
    for (const [id, recs] of Object.entries(keylessAlterations(records))) write(id, recs);
    // Rewrite and re-sign: the operator's own key, the package's own writer,
    // the same session, agent and timestamps; one record's event changed.
    const gate = join(op, ".gate");
    const identityPath = join(gate, recorder.IDENTITY_FILENAME);
    const identity = recorder.loadFullIdentity(identityPath, join(gate, recorder.PRIVATE_KEY_FILENAME));
    const writer = openObservedWriter({
      chainPath: copyPath("resigned"),
      sessionId: records[0].session_id,
      agent: records[0].agent,
      kid: identity.kid,
      privateKey: identity.privateKey,
      publicKey: identity.publicKey,
    });
    records.forEach((r, i) => writer.append(i === REWRITE_INDEX ? rewrittenEvent(r.event) : r.event, r.ts));

    // ---- 5. verify every copy with the installed bin -------------------------
    const runs = {};
    for (const { id } of COPIES) {
      const base = ["verify", copyPath(id), "--key", identityPath];
      runs[id] = {
        alone: await runBin(bin, base, op),
        query: await runBin(bin, [...base, ...witnessArgs], op),
        file: await runBin(bin, [...base, "--witness-file", sidecar, "--witness-key", stub.publicKeyHex, "--witness-name", STUB_WITNESS_NAME], op),
      };
    }

    // ---- 6. grade ------------------------------------------------------------
    const grade = gradeProcedure(runs);
    if (extraFailures.length > 0) {
      grade.failures.unshift(...extraFailures);
      grade.pass = false;
    }
    say("");
    say(`Untouched log, against the witness: ${runs.intact.query.stdout.trim().split("\n").join(" / ")}`);
    say("");
    say(renderTable(grade));
    say("");
    if (grade.pass) {
      say(`PROCEDURE PASS: all five alterations of examples/e015-4-kit/PROCEDURE.md detected in the log the installed otel-receiver wrote (local stub witness, not an outside party).`);
      return 0;
    }
    for (const f of grade.failures) say(`FAIL  ${f}`);
    say(`PROCEDURE FAIL: the install path does not pass Headless Oracle's own published test (${grade.failures.length} finding(s)).`);
    return 1;
  } finally {
    if (receiver !== null) receiver.kill("SIGKILL");
    if (stub !== null) await stub.close();
    if (keep) say(`[kept] ${work}`);
    else rmSync(work, { recursive: true, force: true });
  }
}

try {
  process.exitCode = await main();
} catch (e) {
  process.stderr.write(`HARNESS ERROR: ${e instanceof HarnessError ? e.message : (e?.stack ?? String(e))}\n`);
  process.exitCode = 2;
}
