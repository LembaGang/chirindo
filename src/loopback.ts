// L-05 (R373): the one rule every loopback HTTP server chirindo ships applies
// to a request a web page made. Shared by the OpenTelemetry receiver
// (src/otel/receiver.ts), the purchase check's endpoint (src/purchase/http.ts)
// and the trial recorder's endpoint (src/trial/http.ts);
// test/loopback-conformance.test.ts starts each of them from one list and
// fails when a server source file is missing from it.
//
// Each of those servers, before it reads a token or a body:
//   - refuses a request whose Host is not its bound loopback address and port
//     (DNS rebinding);
//   - refuses a request that carries an Origin header, or a Sec-Fetch-Site
//     other than "none" (a user typing the URL), with 403
//     { "error": "cross-origin" } and Connection: close. A browser adds one or
//     the other to every request a page makes, including the "no-cors" kind
//     that needs no preflight; the callers these servers exist for (an OTLP
//     SDK, a provider's backend, curl) send neither;
//   - takes a body only as a non-simple media type (application/json, or
//     application/x-protobuf on the OTLP routes), so a page cannot send one
//     as text/plain, a form or multipart without a preflight;
//   - answers OPTIONS 405, and never sends an Access-Control-* header on any
//     answer, so a preflight never succeeds.

import type { IncomingMessage } from "node:http";

export type WebPageSignal = "origin" | "sec-fetch-site";

// A request a web page made: it carries Origin (any value, "null" and the
// empty string included), or a Sec-Fetch-Site other than "none". Returns which
// header gave it away, or undefined for a request no page made.
export function fromWebPage(headers: IncomingMessage["headers"]): WebPageSignal | undefined {
  if (headers.origin !== undefined) return "origin";
  const s = headers["sec-fetch-site"];
  if (s !== undefined && String(s).toLowerCase() !== "none") return "sec-fetch-site";
  return undefined;
}

// The error code of that refusal, the same on every server.
export const CROSS_ORIGIN = "cross-origin";
