// Build test/fixtures/x402-mcp/*.json (B-525 D4), one file per case of the
// x402_status decision table (docs/spec/proxy-payment-evidence.md section 6.4).
//
// Each file holds the client's tools/call, the downstream's raw answer line
// and the expected receipt members. The expected hashes are LITERALS computed
// here with @truestamp/canonify 2.1.0 (this harness's pinned reference JCS),
// never with chirindo's own canonicalizer, so the in-suite test compares
// chirindo's bytes against an independent implementation.
//
// Every shape is SYNTHETIC: built from the x402 MCP payment wrapper's answer
// shapes and the x402 MCP transport spec as cited in the B-525 spec's table,
// not captured from a live server. The payment values are fake (a signature of
// repeated "ab" bytes); none is submittable anywhere.
//
// Run: node conformance/verify-harness/build-x402-mcp-fixtures.mjs
// It rewrites the directory's *.json deterministically.

import { canonify } from "@truestamp/canonify";
import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = resolve(HERE, "..", "..", "test", "fixtures", "x402-mcp");

const h = (text) => "sha256:" + createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
const hashOf = (value) => h(canonify(value));

const NETWORK = "eip155:84532";
const ASSET = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const PAY_TO = "0x" + "11".repeat(20);
const PAYER = "0x" + "22".repeat(20);
const SIG = "0x" + "ab".repeat(65);

const requirement = { scheme: "exact", network: NETWORK, amount: "10000", asset: ASSET, payTo: PAY_TO, maxTimeoutSeconds: 60, extra: { name: "USDC", version: "2" } };
const PAYMENT = {
  x402Version: 2,
  accepted: requirement,
  payload: {
    signature: SIG,
    authorization: { from: PAYER, to: PAY_TO, value: "10000", validAfter: "0", validBefore: "1767225600", nonce: "0x" + "00".repeat(31) + "01" },
  },
};
const NOT_A_PAYLOAD = { note: "not an x402 payment payload" };
const pr = (error) => ({ x402Version: 2, error, resource: { url: "mcp://tool/get_weather", description: "Tool: get_weather", mimeType: "application/json" }, accepts: [requirement] });
const settle = (success, extra = {}) => ({ success, network: NETWORK, payer: PAYER, transaction: success ? "0x" + "cd".repeat(32) : "", ...extra });
const okContent = [{ type: "text", text: "Sunny, 31C" }];

const ID = 7;
const ARGS = { city: "Harare" };
const call = (payment) => ({
  jsonrpc: "2.0",
  id: ID,
  method: "tools/call",
  params: { name: "get_weather", arguments: ARGS, ...(payment !== undefined ? { _meta: { "x402/payment": payment } } : {}) },
});
const resultLine = (result) => JSON.stringify({ jsonrpc: "2.0", id: ID, result });
const errorLine = (error) => JSON.stringify({ jsonrpc: "2.0", id: ID, error });
// PaymentRequired as the payment wrapper writes it: structuredContent plus the
// same object as JSON text in content[0], isError true.
const prResult = (error, extra = {}) => ({ structuredContent: pr(error), content: [{ type: "text", text: JSON.stringify(pr(error)) }], isError: true, ...extra });

const cases = [];
function add(name, row, description, { paid, payment, line, x402_status, outcome, kind }) {
  const value = paid ? (payment ?? PAYMENT) : undefined;
  const lenient = JSON.parse(line);
  const expect = {
    x402_status: x402_status ?? null,
    outcome,
    payment_hash: value !== undefined ? hashOf(value) : null,
    payment_jcs: value !== undefined ? canonify(value) : null,
    result_hash: kind === "result" ? hashOf(lenient.result) : null,
    error_hash: null,
  };
  cases.push({ name, row, description, paid, client: call(value), downstream: line, expect, kind });
}

// T1 / T2: plain results.
add("T1", "T1", "result, isError not true, no settle member, unpaid", { paid: false, line: resultLine({ content: okContent, isError: false }), outcome: "executed", kind: "result" });
add("T2", "T2", "result, isError not true, no settle member, paid", { paid: true, line: resultLine({ content: okContent, isError: false }), outcome: "executed", kind: "result" });
// T3: settled after the handler, reported in result._meta.
add("T3", "T3", "result with _meta settle response success true, paid", {
  paid: true,
  line: resultLine({ content: okContent, isError: false, _meta: { "x402/payment-response": settle(true) } }),
  x402_status: "settle_reported_success", outcome: "executed", kind: "result",
});
// T4: a settle member on an unpaid call.
add("T4", "T4", "result with a well-formed settle member, unpaid", {
  paid: false,
  line: resultLine({ content: okContent, isError: false, _meta: { "x402/payment-response": settle(true) } }),
  x402_status: "indeterminate", outcome: "executed", kind: "result",
});
// T5: PaymentRequired, unpaid; only in content[0].text, to exercise that branch.
add("T5", "T5", "PaymentRequired in content[0].text only, isError true, unpaid", {
  paid: false,
  line: resultLine({ content: [{ type: "text", text: JSON.stringify(pr("Payment required to access this tool")) }], isError: true }),
  x402_status: "payment_required", outcome: "executed", kind: "result",
});
add("T5-structured", "T5", "PaymentRequired in structuredContent and content[0].text, unpaid", {
  paid: false, line: resultLine(prResult("Payment required to access this tool")),
  x402_status: "payment_required", outcome: "executed", kind: "result",
});
// T6: paid, answered with PaymentRequired; one fixture per listed cause. The
// bytes do not tell which cause; the error text differs only as a wrapper's
// message would.
const t6 = [
  ["T6-not-a-payload", "the member's value is not a payment payload", "Payment required to access this tool", NOT_A_PAYLOAD],
  ["T6-no-match", "no matching payment requirements", "No matching payment requirements found"],
  ["T6-extension-invalid", "payment extension invalid", "Invalid payment extension"],
  ["T6-verify-failed", "payment verification failed", "Payment verification failed: invalid_signature"],
  ["T6-before-settle-failed", "before-handler settlement failed", "Payment settlement failed: insufficient_funds"],
  ["T6-before-settle-threw", "before-handler settlement threw", "Payment settlement failed: facilitator unreachable"],
  ["T6-hook-blocked", "a hook blocked the call", "Payment blocked by hook"],
  ["T6-after-settle-failed", "after-handler settlement failed", "Payment settlement failed: transaction reverted"],
  ["T6-after-settle-threw", "after-handler settlement threw", "Payment settlement failed: facilitator timeout"],
];
for (const [name, cause, message, payment] of t6) {
  add(name, "T6", `PaymentRequired answer to a paid call: ${cause}`, {
    paid: true, payment, line: resultLine(prResult(message)),
    x402_status: "payment_required", outcome: "executed", kind: "result",
  });
}
// T7: settle reported failure; one fixture per listed writer.
add("T7-structured", "T7", "settle failure in structuredContent (with PaymentRequired), paid", {
  paid: true,
  line: resultLine({ structuredContent: { ...pr("Payment settlement failed: transaction reverted"), "x402/payment-response": settle(false, { errorReason: "transaction_reverted" }) }, content: [{ type: "text", text: "settlement failed" }], isError: true }),
  x402_status: "settle_reported_failure", outcome: "executed", kind: "result",
});
add("T7-meta-after-abort", "T7", "after-settle abort: settle failure in result._meta, isError true, paid", {
  paid: true,
  line: resultLine({ content: [{ type: "text", text: "aborted after settlement" }], isError: true, _meta: { "x402/payment-response": settle(false, { errorReason: "aborted" }) } }),
  x402_status: "settle_reported_failure", outcome: "executed", kind: "result",
});
add("T7-meta-failed-cancel", "T7", "failed cancel: settle failure in result._meta, isError true, paid", {
  paid: true,
  line: resultLine({ content: [{ type: "text", text: "handler failed; cancel failed" }], isError: true, _meta: { "x402/payment-response": settle(false, { errorReason: "cancel_failed" }) } }),
  x402_status: "settle_reported_failure", outcome: "executed", kind: "result",
});
// T8: as T7, unpaid.
add("T8", "T8", "settle failure in result._meta, isError true, unpaid", {
  paid: false,
  line: resultLine({ content: [{ type: "text", text: "aborted after settlement" }], isError: true, _meta: { "x402/payment-response": settle(false) } }),
  x402_status: "indeterminate", outcome: "executed", kind: "result",
});
// T9: success true on an isError result, paid.
add("T9", "T9", "settle success true in result._meta on an isError result, paid", {
  paid: true,
  line: resultLine({ content: [{ type: "text", text: "handler failed after settlement" }], isError: true, _meta: { "x402/payment-response": settle(true) } }),
  x402_status: "indeterminate", outcome: "executed", kind: "result",
});
// T10: malformed settle member, and M and S disagreeing.
add("T10-malformed", "T10", "settle member with a non-boolean success, paid", {
  paid: true,
  line: resultLine({ content: okContent, isError: false, _meta: { "x402/payment-response": { success: "yes" } } }),
  x402_status: "indeterminate", outcome: "executed", kind: "result",
});
add("T10-disagree", "T10", "M and S both present with different success, unpaid", {
  paid: false,
  line: resultLine({ structuredContent: { "x402/payment-response": settle(false) }, content: [{ type: "text", text: "x" }], isError: true, _meta: { "x402/payment-response": settle(true) } }),
  x402_status: "indeterminate", outcome: "executed", kind: "result",
});
// T11: a tool error with no x402 signal.
add("T11", "T11", "isError result with no PaymentRequired and no settle member, paid", {
  paid: true, line: resultLine({ content: [{ type: "text", text: "boom" }], isError: true }),
  outcome: "executed", kind: "result",
});
// T12: JSON-RPC errors carrying PaymentRequired.
add("T12-402", "T12", "JSON-RPC error code 402 with PaymentRequired data, unpaid", {
  paid: false, line: errorLine({ code: 402, message: "Payment required", data: pr("Payment required to access this tool") }),
  x402_status: "payment_required", outcome: "errored", kind: "error",
});
add("T12-32042-x402", "T12", "JSON-RPC error code -32042 with PaymentRequired under data.x402, paid", {
  paid: true, line: errorLine({ code: -32042, message: "Payment required", data: { x402: pr("Payment required to access this tool") } }),
  x402_status: "payment_required", outcome: "errored", kind: "error",
});
// T13: a JSON-RPC error with no x402 signal.
add("T13", "T13", "JSON-RPC error -32601 with no PaymentRequired, unpaid", {
  paid: false, line: errorLine({ code: -32601, message: "Method not found" }),
  outcome: "errored", kind: "error",
});
// T14: a result answer whose line fails the strict parse (a duplicate member
// inside the tool content), so no label even though a settle member is there.
add("T14", "T14", "result answer with a duplicate member in the content, paid", {
  paid: true,
  line: `{"jsonrpc":"2.0","id":${ID},"result":{"content":[{"type":"text","text":"a","text":"b"}],"isError":false,"_meta":{"x402/payment-response":${JSON.stringify(settle(true))}}}}`,
  outcome: "executed", kind: "result",
});
// T15: an error answer whose line fails the strict parse.
add("T15", "T15", "error answer with a duplicate member, unpaid", {
  paid: false, line: `{"jsonrpc":"2.0","id":${ID},"error":{"code":-32603,"message":"a","message":"b"}}`,
  outcome: "errored", kind: "error",
});
// T16: an error whose `error` holds a non-finite number, or nests too deep.
add("T16-nonfinite", "T16", "402 error with PaymentRequired data and a number too large for a double, paid", {
  paid: true,
  line: `{"jsonrpc":"2.0","id":${ID},"error":{"code":402,"message":"Payment required","data":${JSON.stringify(pr("Payment required")).slice(0, -1)},"big":1e400}}}`,
  x402_status: "payment_required", outcome: "errored", kind: "error",
});
add("T16-depth", "T16", "error nesting past MAX_VALUE_DEPTH (128), no PaymentRequired, unpaid", {
  paid: false,
  line: `{"jsonrpc":"2.0","id":${ID},"error":{"code":-32603,"message":"deep","data":${"[".repeat(130)}${"]".repeat(130)}}}`,
  outcome: "errored", kind: "error",
});

// error_hash for the error rows where section 5.2 allows it.
for (const c of cases) {
  if (c.kind === "error" && ["T12-402", "T12-32042-x402", "T13"].includes(c.name)) {
    c.expect.error_hash = hashOf(JSON.parse(c.downstream).error);
  }
}
// Sanity: T16-nonfinite's data really is Infinity under JSON.parse.
if (JSON.parse(cases.find((c) => c.name === "T16-nonfinite").downstream).error.data.big !== Infinity) {
  throw new Error("T16-nonfinite fixture lost its non-finite number");
}

mkdirSync(OUT, { recursive: true });
for (const f of readdirSync(OUT)) if (f.endsWith(".json")) rmSync(join(OUT, f));
for (const c of cases) {
  const { kind, ...file } = c;
  writeFileSync(join(OUT, `${c.name}.json`), JSON.stringify({ ...file, kind }, null, 2) + "\n", "utf8");
}
console.log(`wrote ${cases.length} fixtures to ${OUT}`);
for (const c of cases) console.log(`  ${c.name.padEnd(26)} ${String(c.expect.x402_status).padEnd(24)} ${c.expect.outcome}`);
