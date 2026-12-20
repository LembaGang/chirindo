// L-08: reading gate.policy_digest back out of a verified chain.
//
// Every receipt of a decision a policy file made signs the policy's digest as
// gate.policy_digest (src/receipt.ts, src/policy.ts). `chirindo verify` reads
// it after the chain verifies (only then are the members known to be the
// signer's) and reports one of four states, never "passed" without a policy
// file to compare:
//
//   absent     no entry carries the member: receipts written before it
//              existed, or receipts no policy file decided (refusals before
//              any policy is read, the trial recorder, the purchase check)
//   unchecked  entries carry it and no --policy file was given
//   matched    every entry that carries it names the digest of a --policy file
//   mismatch   an entry names a digest that no --policy file has: the verdict
//              fails (exit 1), whatever the chain's own verdict
//
// Entries without the member never fail the check: an old chain verifies as
// before and is reported "policy digest absent".

import { readChainFile } from "./vendor/recorder/index.js";

export interface SuppliedPolicy {
  path: string;
  digest: string;
}

export type PolicyDigestReport =
  | { state: "absent"; entries: number; supplied: SuppliedPolicy[] }
  | { state: "unchecked"; entries: number; carrying: number; digests: string[] }
  | { state: "matched"; entries: number; carrying: number; digests: string[]; supplied: SuppliedPolicy[] }
  | { state: "mismatch"; entries: number; seq: number; digest: string; supplied: SuppliedPolicy[] }
  | { state: "malformed"; seq: number };

const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;

// The policy digest a record signed, or null when it carries none. A member
// that is present but not a digest string is reported, never skipped.
function digestOf(record: unknown): string | null | { malformed: true } {
  if (record === null || typeof record !== "object") return null;
  const gate = (record as Record<string, unknown>)["gate"];
  if (gate === null || typeof gate !== "object") return null;
  if (!Object.prototype.hasOwnProperty.call(gate, "policy_digest")) return null;
  const d = (gate as Record<string, unknown>)["policy_digest"];
  return typeof d === "string" && DIGEST_RE.test(d) ? d : { malformed: true };
}

export function checkPolicyDigests(
  records: readonly unknown[],
  supplied: SuppliedPolicy[],
): PolicyDigestReport {
  const allowed = new Set(supplied.map((s) => s.digest));
  const seen: string[] = [];
  let carrying = 0;
  for (const [seq, record] of records.entries()) {
    const d = digestOf(record);
    if (d === null) continue;
    if (typeof d !== "string") return { state: "malformed", seq };
    carrying += 1;
    if (!seen.includes(d)) seen.push(d);
    if (supplied.length > 0 && !allowed.has(d)) {
      return { state: "mismatch", entries: records.length, seq, digest: d, supplied };
    }
  }
  if (carrying === 0) return { state: "absent", entries: records.length, supplied };
  if (supplied.length === 0) return { state: "unchecked", entries: records.length, carrying, digests: seen };
  return { state: "matched", entries: records.length, carrying, digests: seen, supplied };
}

export function checkPolicyDigestsOfChain(
  chainPath: string,
  supplied: SuppliedPolicy[],
): PolicyDigestReport {
  return checkPolicyDigests(readChainFile(chainPath).records, supplied);
}

// One line for the verify output, and whether it fails the verdict.
export function formatPolicyDigestReport(r: PolicyDigestReport): { line: string; fails: boolean } {
  const files = (s: SuppliedPolicy[]) => s.map((p) => `${p.path} (${p.digest})`).join(", ");
  switch (r.state) {
    case "absent":
      return {
        line:
          `POLICY DIGEST ABSENT — none of the ${r.entries} entries carries gate.policy_digest ` +
          `(written before policy digests, or not decided by a policy file)` +
          (r.supplied.length > 0 ? `; --policy was not compared with anything` : ""),
        fails: false,
      };
    case "unchecked":
      return {
        line:
          `POLICY DIGEST PRESENT, UNCHECKED — ${r.carrying} of ${r.entries} entries carry gate.policy_digest ` +
          `(${r.digests.join(", ")}); pass --policy <file> to check it against the policy`,
        fails: false,
      };
    case "matched":
      return {
        line:
          `POLICY DIGEST MATCHED — ${r.carrying} of ${r.entries} entries signed the digest of ${files(r.supplied)}` +
          (r.carrying < r.entries ? `; ${r.entries - r.carrying} entries carry no policy digest` : ""),
        fails: false,
      };
    case "mismatch":
      return {
        line:
          `POLICY DIGEST MISMATCH — entry ${r.seq}: gate.policy_digest ${r.digest} is not the digest of ` +
          `${files(r.supplied)}; the receipts were not decided under the policy given`,
        fails: true,
      };
    case "malformed":
      return {
        line: `POLICY DIGEST MALFORMED — entry ${r.seq}: gate.policy_digest is not "sha256:" and 64 lowercase hex digits`,
        fails: true,
      };
  }
}
