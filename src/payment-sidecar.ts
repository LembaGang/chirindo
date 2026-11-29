// The x402 payment-preimage sidecar (B-525; docs/spec/proxy-payment-evidence.md
// section 8).
//
// A receipt's payment_hash is "sha256:" + hex(SHA-256(JCS(v))), v being the
// value of the request's params._meta["x402/payment"]. The hash alone cannot
// be recomputed by anyone who lacks v, so for each allowed receipt that
// carries payment_hash the proxy appends one line holding jcs(v) to
//   <dir of chain>/x402-preimages/<chain file name>.x402.ndjson
// BEFORE the receipt is appended (src/receipt.ts beforeAppend). If the
// receipt append then fails or the process dies, the line is an orphan: its
// entry_hash matches no record, and the next receipt reuses the seq.
//
// The file holds still-submittable payment authorizations (an `exact` EVM
// payment carries a signed EIP-3009 authorization valid until validBefore).
// It never leaves the machine: no code here or in the witness reads it.
// Modes 0700 / 0600 apply where the OS honours them, and only at creation.

import { appendFileSync, closeSync, existsSync, fstatSync, mkdirSync, openSync, readSync } from "node:fs";
import { basename, dirname, join } from "node:path";

export const SIDECAR_FORMAT = "chirindo-x402-preimage/1";

export function sidecarDir(chainPath: string): string {
  return join(dirname(chainPath), "x402-preimages");
}

export function sidecarPath(chainPath: string): string {
  return join(sidecarDir(chainPath), basename(chainPath) + ".x402.ndjson");
}

export interface SidecarLine {
  seq: number;
  entryHash: string;
  sessionId: string;
  paymentHash: string;
  paymentJcs: string;
}

// The line's bytes, members in the documented order, plus "\n".
export function sidecarLineText(l: SidecarLine): string {
  return (
    JSON.stringify({
      format: SIDECAR_FORMAT,
      seq: l.seq,
      entry_hash: l.entryHash,
      session_id: l.sessionId,
      payment_hash: l.paymentHash,
      payment_jcs: l.paymentJcs,
    }) + "\n"
  );
}

// Append one line. Throws on any failure (the caller then writes no receipt
// and withholds the result).
//
// Newline guard: neither the chain nor this file is fsynced, so after a power
// loss the file's tail can be a fragment or a complete line that lost only
// its "\n" (possibly the only preimage of a signed payment_hash). Nothing is
// ever cut: if the last byte is not "\n", one "\n" is appended first. A
// fragment then stands as its own line, which readers skip because it does
// not parse; a complete line keeps its bytes and still matches its record.
export function appendSidecarLine(chainPath: string, line: SidecarLine, log: (m: string) => void): void {
  const dir = sidecarDir(chainPath);
  const path = sidecarPath(chainPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (existsSync(path)) {
    const fd = openSync(path, "r");
    let last: number | null = null;
    try {
      const size = fstatSync(fd).size;
      if (size > 0) {
        const b = Buffer.alloc(1);
        readSync(fd, b, 0, 1, size - 1);
        last = b[0]!;
      }
    } finally {
      closeSync(fd);
    }
    if (last !== null && last !== 0x0a) {
      appendFileSync(path, "\n", { mode: 0o600 });
      log(`[proxy] x402 sidecar ${path}: its last line had no final newline; closed it with "\\n" (no byte removed)`);
    }
  }
  appendFileSync(path, sidecarLineText(line), { mode: 0o600 });
}
