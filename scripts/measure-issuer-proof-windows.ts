// Measures the size of an issuer-records proof (kyapay-issuer-proof/2, one
// window per record) on a chain generated locally at a given yearly volume,
// next to the size a build 2 proof (kyapay-issuer-proof/1, one stretch from the
// token's first record to the covering head after its last) would have on the
// SAME chain. Dev-only: it uses the in-process stub witness (test/witness-stub.ts),
// never the live witness, and writes
// examples/kyapay-issuer-records/windows-output.txt.
//
//   npx tsx scripts/measure-issuer-proof-windows.ts
//
// The chain: one UTC day at the given volume, records evenly spaced in time
// (a simulated clock, not the wall clock). Every record is an issuance record
// for a made-up token (the same shape as the demo's unrelated records), except
// one token's 5 records: verification, authorization, issuance (relying on
// both), charge, charge. Two placements, each on its own chain:
//   "spread": at 10%, 30%, 50%, 70% and 90% of the day's records;
//   "largest": near those points, each the first record after a 300 s tick,
//     so each window runs a whole checkpoint period: the largest proof a
//     5-record token can have at that volume.
// Checkpoints follow the adapter's defaults, driven by the script because the
// adapter's own timer runs on the wall clock: one every 1,000 records, and one
// at every 300 s tick of the simulated clock when the head has moved. Sizes
// are UTF-8 bytes of JSON.stringify(bundle) (compact, the basis of build 2's
// figures, which multiplied chain-file bytes per entry by records a day) and
// of JSON.stringify(bundle, null, 2) (what the demo writes to disk).

import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readChainFileOrEmpty, rfc7638Thumbprint } from "../src/vendor/recorder/index.js";
import {
  DEFAULT_CHECKPOINT_RECORDS,
  DEFAULT_CHECKPOINT_SECONDS,
  PROOF_VERSION_V1,
  openIssuerRecords,
  verifyIssuerProof,
  type IssuerProofBundle,
} from "../src/issuer-records/index.js";
import { startStubWitness } from "../test/witness-stub.js";

const ISS = "https://example.net/pay_token_issuer";
const JTI = "measure-token";
const DAY_START = Date.parse("2026-12-21T00:00:00.000Z");
const fmt = (n: number) => Math.round(n).toLocaleString("en-US");
const mb = (n: number) => (n / 1e6).toFixed(2);

type Placement = "spread" | "largest";

interface Result {
  yearly: number;
  placement: Placement;
  perDay: number;
  secondsPerRecord: number;
  checkpoints: number;
  positions: number[];
  windows: { start: number; end: number; entries: number; records: number }[];
  v2Compact: number;
  v2Pretty: number;
  v1Entries: number;
  v1Compact: number;
  verdict: string;
  seconds: number;
}

async function measure(yearly: number, placement: Placement): Promise<Result> {
  const began = Date.now();
  const perDay = Math.floor(yearly / 365);
  const dtMs = 86_400_000 / perDay;
  const w = await startStubWitness();
  const dir = mkdtempSync(join(tmpdir(), "issuer-windows-"));
  let simMs = DAY_START;
  const h = openIssuerRecords({
    dir,
    issuer: ISS,
    witnesses: [{ baseUrl: w.url, name: "stub.invalid", pinnedKey: w.publicKeyHex }],
    // The script drives the defaults itself on the simulated clock.
    checkpointEvery: { records: Number.MAX_SAFE_INTEGER, seconds: 2_000_000 }, // under the 2^31 ms setInterval limit
    now: () => new Date(simMs),
  });
  try {
    const tickMs = DEFAULT_CHECKPOINT_SECONDS * 1000;
    const positions = [0.1, 0.3, 0.5, 0.7, 0.9].map((f) =>
      placement === "spread"
        ? Math.floor(perDay * f)
        : // the first record at or after the tick nearest f of the day
          Math.ceil((Math.round((f * 86_400_000) / tickMs) * tickMs) / dtMs),
    );
    const commitments: string[] = [];
    let checkpoints = 0;
    let since = 0;
    let lastHead = 0;
    let nextTick = DAY_START + DEFAULT_CHECKPOINT_SECONDS * 1000;
    const checkpoint = async () => {
      const head = h.status().count;
      since = 0;
      if (head === lastHead) return; // only when the head has moved
      await h.checkpointNow();
      lastHead = head;
      checkpoints++;
    };
    for (let n = 0; n < perDay; n++) {
      simMs = DAY_START + n * dtMs;
      while (simMs >= nextTick) {
        await checkpoint();
        nextTick += DEFAULT_CHECKPOINT_SECONDS * 1000;
      }
      const k = positions.indexOf(n);
      if (k === 0) {
        commitments.push(
          h.append({ type: "verification", verifier: "https://verifier.example.info", verification_id: "ver-measure", subject: "payment_method", result: "verified" })
            .commitment,
        );
      } else if (k === 1) {
        commitments.push(
          h.append({
            type: "authorization",
            sub_claims: ["sti.verification_id"],
            target: "aud-measure",
            authorized_by: "principal-measure",
            authorized_at: new Date(simMs).toISOString(),
            how: "made-up in-app consent",
          }).commitment,
        );
      } else if (k === 2) {
        h.append({
          type: "issuance",
          iss: ISS,
          jti: JTI,
          iat: 1766275200,
          exp: 1766361600,
          sub: randomUUID(),
          aud: randomUUID(),
          tsi: randomUUID(),
          hid_id: null,
          apd_id: null,
          aid_id: null,
          relied_on: commitments,
        });
      } else if (k >= 3) {
        h.append({ type: "charge", iss: ISS, jti: JTI, amount: k === 3 ? "10.00" : "5.00", currency: "USD", at: new Date(simMs).toISOString() });
      } else {
        h.append({
          type: "issuance",
          iss: ISS,
          jti: randomUUID(),
          iat: 1766275200,
          exp: 1766361600,
          sub: randomUUID(),
          aud: randomUUID(),
          tsi: randomUUID(),
          hid_id: null,
          apd_id: null,
          aid_id: null,
          relied_on: [],
        });
      }
      if (++since >= DEFAULT_CHECKPOINT_RECORDS) await checkpoint();
    }
    // The tick after the last record covers it.
    await checkpoint();

    const bundle = h.prove({ iss: ISS, jti: JTI });
    const tp = rfc7638Thumbprint(h.publicKey);
    const r = await verifyIssuerProof(bundle, {
      witnessKeys: [{ name: "stub.invalid", publicKeyHex: w.publicKeyHex, baseUrl: w.url }],
      issuerKeyThumbprint: tp,
    });
    const v2Compact = Buffer.byteLength(JSON.stringify(bundle));
    const v2Pretty = Buffer.byteLength(JSON.stringify(bundle, null, 2));
    const windows = bundle.segments.map((s) => ({ start: s.start_count, end: s.end_count, entries: s.entries.length, records: s.records.length }));

    // The build 2 proof on the same chain: one segment from the token's first
    // record to the first covered head at or after its last, with every
    // receipt in that range. Its entries are summed one by one rather than
    // serialized in one string, which at 100M a year would pass 200 MB.
    const sid = bundle.segments[0]!.session_id;
    const first = bundle.segments[0]!.start_count;
    const end = bundle.segments[bundle.segments.length - 1]!.end_count;
    const all = readChainFileOrEmpty(join(dir, "chains", `${sid}.jsonl`)).records;
    const v1Skeleton: IssuerProofBundle = {
      ...bundle,
      v: PROOF_VERSION_V1,
      segments: [
        {
          session_id: sid,
          start_count: first,
          end_count: end,
          records: bundle.segments.flatMap((s) => s.records),
          entries: [],
          receipts: w.rows.filter((x) => Number(x["count"]) >= first && Number(x["count"]) <= end),
        },
      ],
    };
    let v1Compact = Buffer.byteLength(JSON.stringify(v1Skeleton));
    for (let c = first; c <= end; c++) v1Compact += Buffer.byteLength(JSON.stringify(all[c - 1])) + (c > first ? 1 : 0);
    return {
      yearly,
      placement,
      perDay,
      secondsPerRecord: dtMs / 1000,
      checkpoints,
      positions: positions.map((p) => p + 1),
      windows,
      v2Compact,
      v2Pretty,
      v1Entries: end - first + 1,
      v1Compact,
      verdict: r.verdict,
      seconds: (Date.now() - began) / 1000,
    };
  } finally {
    await h.close().catch(() => {});
    await w.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

const results: Result[] = [];
for (const yearly of [10_000_000, 100_000_000]) {
  for (const placement of ["spread", "largest"] as const) {
    const r = await measure(yearly, placement);
    results.push(r);
    console.error(`${fmt(yearly)}/yr ${placement}: ${r.seconds.toFixed(0)} s, v2 ${mb(r.v2Compact)} MB, build-2 shape ${mb(r.v1Compact)} MB, ${r.verdict}`);
  }
}

const out =
  `Proof size, one window per record (kyapay-issuer-proof/2)\n` +
  `=========================================================\n` +
  `Measured by scripts/measure-issuer-proof-windows.ts on chains generated locally (Node ${process.version},\n` +
  `${process.platform}) with the in-process stub witness, not the live witness. Each chain is one full UTC\n` +
  `day at the stated volume, records evenly spaced on a simulated clock. One token's 5 records sit at\n` +
  `10%, 30%, 50%, 70% and 90% of the day ("spread"), or near those points, each the first record after\n` +
  `a 300 s tick, so each window runs a whole checkpoint period ("largest": the largest proof a 5-record\n` +
  `token can have at that volume). Every other record is an issuance record for a made-up token.\n` +
  `Checkpoints at the adapter's defaults (every ${fmt(DEFAULT_CHECKPOINT_RECORDS)} records, and at each ${DEFAULT_CHECKPOINT_SECONDS} s tick when the\n` +
  `head has moved), driven on the simulated clock. Bytes are UTF-8 bytes of the proof's JSON: compact\n` +
  `(the basis of build 2's 25 MB and 245 MB, which multiplied chain-file bytes per entry by a day's\n` +
  `records) and indented by 2 (as the demo writes proofs to disk). Each proof was checked online\n` +
  `against the stub witness.\n\n` +
  results
    .map(
      (r) =>
        `${fmt(r.yearly)} records a year, ${r.placement} (${fmt(r.perDay)} in the day, one every ${r.secondsPerRecord.toFixed(3)} s; ${fmt(r.checkpoints)} checkpoints):\n` +
        `  the token's records at counts ${r.positions.join(", ")}\n` +
        `  windows (counts, entries): ${r.windows.map((x) => `${x.start}..${x.end} (${fmt(x.entries)})`).join(", ")}\n` +
        `  this proof (one window per record):  ${fmt(r.v2Compact)} bytes compact (${mb(r.v2Compact)} MB), ${fmt(r.v2Pretty)} indented (${mb(r.v2Pretty)} MB); check: VERDICT ${r.verdict}\n` +
        `  build 2's shape on the same chain:   ${fmt(r.v1Entries)} entries, ${fmt(r.v1Compact)} bytes compact (${mb(r.v1Compact)} MB)\n` +
        `  build 2's published estimate:        about ${r.yearly === 10_000_000 ? "25" : "245"} MB (a token whose records span a whole day)\n`,
    )
    .join("\n");
writeFileSync(join("examples", "kyapay-issuer-records", "windows-output.txt"), out);
process.stdout.write(out);
