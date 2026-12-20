// L-05 (R373): every loopback HTTP server chirindo ships refuses requests a
// web page made. One list, LOOPBACK_SERVERS, names each server and how to
// start it; every server on it is held to the same rule (src/loopback.ts):
//
//   - a request with an Origin header (any value) is 403 cross-origin, with
//     Connection: close, even when it carries the right token, and before the
//     token is read (so without one it is still 403, not 401);
//   - a request with Sec-Fetch-Site other than "none" is 403 the same way;
//   - OPTIONS on each route is 405, and a browser preflight (Origin plus
//     Access-Control-Request-*) is 403; neither answer, nor any other answer
//     here, carries an Access-Control-* header;
//   - a body sent as text/plain (or as the other two "simple" types a page can
//     send without a preflight) is 415 on each route that takes a body;
//   - a legitimate caller (no Origin, Sec-Fetch-Site absent or "none", the
//     right media type and token) is not refused by any of these.
//
// The guard at the end reads every .ts file under src/: a file that creates a
// server (createServer or createSecureServer) and is not some entry's source,
// nor on the short PUBLIC_SERVERS list below with its reason, fails this test,
// so a new server cannot ship without being held to the rule or exempted in
// writing.

import { mkdtempSync, readdirSync, readFileSync, statSync } from "node:fs";
import type { IncomingHttpHeaders } from "node:http";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { createOtelReceiver, OTEL_ROUTES, type OtelReceiverOptions } from "../src/otel/receiver.js";
import { createPurchaseServer } from "../src/purchase/http.js";
import { createTrialServer } from "../src/trial/http.js";
import { createTrialRecorder } from "../src/trial/index.js";
import { cleanupTmpDir } from "./helpers.js";
import { AT, checkDir, openCheck } from "./purchase-helpers.js";
import { httpCall, newDataDir, ROOT, type HttpReply } from "./trial-helpers.js";

const TOKEN = "l05-".padEnd(40, "x");

interface Route {
  path: string;
  method: "GET" | "POST";
  // For a route that takes a body: a body and media type a legitimate caller sends.
  body?: { text: string; type: string };
}

interface Started {
  url: string;
  host: string;
  // Headers a legitimate caller sends on every request (the token).
  auth: Record<string, string>;
  routes: Route[];
  close(): Promise<void>;
}

interface LoopbackServerEntry {
  // The CLI command that starts it.
  name: string;
  // The file under src/ that creates its server.
  source: string;
  start(): Promise<Started>;
}

const dirs: string[] = [];
afterAll(() => dirs.forEach(cleanupTmpDir));

// The tests bind 127.0.0.1 only: the ::1 bind fails as on a machine without IPv6.
const noV6: NonNullable<OtelReceiverOptions["listen6"]> = async () => {
  throw Object.assign(new Error("test: no ::1"), { code: "EAFNOSUPPORT" });
};

// THE list. Every loopback HTTP server chirindo ships has one entry.
export const LOOPBACK_SERVERS: LoopbackServerEntry[] = [
  {
    name: "chirindo otel-receiver",
    source: "src/otel/receiver.ts",
    async start() {
      const dir = mkdtempSync(join(tmpdir(), "chirindo-l05-otel-"));
      dirs.push(dir);
      const r = createOtelReceiver({ dir: join(dir, "gate"), port: 0, token: TOKEN, retain: true, log: () => undefined, listen6: noV6 });
      const l = await r.listen();
      return {
        url: l.url,
        host: new URL(l.url).host,
        auth: { authorization: `Bearer ${TOKEN}` },
        routes: OTEL_ROUTES.map((path) => ({ path, method: "POST" as const, body: { text: "{}", type: "application/json" } })),
        close: () => r.close(),
      };
    },
  },
  {
    name: "chirindo purchase-check",
    source: "src/purchase/http.ts",
    async start() {
      const dir = checkDir("chirindo-l05-purchase-");
      dirs.push(dir);
      const pc = openCheck(dir, { now: () => AT });
      const server = createPurchaseServer({ check: pc, host: "127.0.0.1", port: 0, token: TOKEN });
      const { url } = await server.listen();
      return {
        url,
        host: new URL(url).host,
        auth: { authorization: `Bearer ${TOKEN}` },
        routes: [{ path: "/v1/check", method: "POST", body: { text: "{}", type: "application/json" } }],
        close: async () => {
          await server.close();
          await pc.close();
        },
      };
    },
  },
  {
    name: "chirindo trial-recorder",
    source: "src/trial/http.ts",
    async start() {
      const { dir } = newDataDir("chirindo-l05-trial-");
      dirs.push(dir);
      const recorder = createTrialRecorder({ dir, serverLabel: "l05", logger: () => {} });
      const server = createTrialServer({ recorder, host: "127.0.0.1", port: 0, token: TOKEN });
      const { url } = await server.listen();
      return {
        url,
        host: new URL(url).host,
        auth: { authorization: `Bearer ${TOKEN}` },
        routes: [
          { path: "/record", method: "POST", body: { text: "{}", type: "application/json" } },
          { path: "/await", method: "POST", body: { text: '{"entry_hash":"sha256:00","max_ms":1}', type: "application/json" } },
          { path: "/gap", method: "POST", body: { text: "{}", type: "application/json" } },
          { path: "/health", method: "GET" },
        ],
        close: async () => {
          await server.close();
          await recorder.close();
        },
      };
    },
  },
];

const accessControl = (h: IncomingHttpHeaders) => Object.keys(h).filter((k) => k.toLowerCase().startsWith("access-control-"));
const errorOf = (r: HttpReply): unknown => {
  try {
    return (JSON.parse(r.body) as Record<string, unknown>)["error"];
  } catch {
    return undefined;
  }
};

// A request on a route as a legitimate caller would make it, with `over`
// headers laid on top (a value of null removes that header).
function call(s: Started, route: Route, over: Record<string, string | null> = {}, method: string = route.method): Promise<HttpReply> {
  const headers: Record<string, string> = { host: s.host, ...s.auth };
  if (route.body !== undefined) headers["content-type"] = route.body.type;
  for (const [k, v] of Object.entries(over)) {
    if (v === null) delete headers[k];
    else headers[k] = v;
  }
  return httpCall(s.url, { method, path: route.path, headers, ...(route.body !== undefined && method === "POST" ? { body: route.body.text } : {}) });
}

const label = (e: LoopbackServerEntry, r: Route, what: string) => `${e.name} ${r.method} ${r.path}: ${what}`;

describe.each(LOOPBACK_SERVERS.map((e) => [e.name, e] as const))("loopback conformance: %s", (_name, entry) => {
  const withServer = (f: (s: Started) => Promise<void>) => async () => {
    const s = await entry.start();
    try {
      await f(s);
    } finally {
      await s.close();
    }
  };

  it(
    "a legitimate caller is not refused as a web page, nor on its media type",
    withServer(async (s) => {
      for (const route of s.routes) {
        for (const over of [{}, { "sec-fetch-site": "none" }, { "sec-fetch-site": "None" }]) {
          const r = await call(s, route, over);
          expect([label(entry, route, JSON.stringify(over)), r.status === 403 || r.status === 415 || r.status === 401]).toEqual([label(entry, route, JSON.stringify(over)), false]);
          expect([label(entry, route, "access-control"), accessControl(r.headers)]).toEqual([label(entry, route, "access-control"), []]);
        }
      }
    }),
  );

  it(
    "a request with an Origin header is 403 cross-origin, with or without the token, and Connection: close",
    withServer(async (s) => {
      for (const route of s.routes) {
        for (const origin of ["https://evil.example", "null", "", `http://${s.host}`]) {
          for (const auth of [{}, { authorization: null }]) {
            const what = `Origin ${JSON.stringify(origin)}${"authorization" in auth ? " no token" : ""}`;
            const r = await call(s, route, { origin, ...auth });
            expect([label(entry, route, what), r.status, errorOf(r), r.headers["connection"], accessControl(r.headers)]).toEqual([
              label(entry, route, what),
              403,
              "cross-origin",
              "close",
              [],
            ]);
          }
        }
      }
    }),
  );

  it(
    "a request with Sec-Fetch-Site other than none is 403 cross-origin",
    withServer(async (s) => {
      for (const route of s.routes) {
        for (const site of ["cross-site", "same-site", "same-origin", "Cross-Site"]) {
          const r = await call(s, route, { "sec-fetch-site": site });
          expect([label(entry, route, site), r.status, errorOf(r), r.headers["connection"], accessControl(r.headers)]).toEqual([label(entry, route, site), 403, "cross-origin", "close", []]);
        }
      }
    }),
  );

  it(
    "OPTIONS is 405 and a browser preflight is 403; neither carries an Access-Control-* header",
    withServer(async (s) => {
      for (const route of s.routes) {
        const plain = await call(s, route, {}, "OPTIONS");
        expect([label(entry, route, "OPTIONS"), plain.status, errorOf(plain), accessControl(plain.headers)]).toEqual([label(entry, route, "OPTIONS"), 405, "method-not-allowed", []]);
        const preflight = await call(
          s,
          route,
          { origin: "https://evil.example", "access-control-request-method": "POST", "access-control-request-headers": "authorization, content-type", authorization: null, "content-type": null },
          "OPTIONS",
        );
        expect([label(entry, route, "preflight"), preflight.status, errorOf(preflight), accessControl(preflight.headers)]).toEqual([label(entry, route, "preflight"), 403, "cross-origin", []]);
      }
    }),
  );

  it(
    "a body sent as text/plain, a form or multipart is 415",
    withServer(async (s) => {
      const bodied = s.routes.filter((r) => r.body !== undefined);
      expect(bodied.length).toBeGreaterThan(0);
      for (const route of bodied) {
        for (const type of ["text/plain", "text/plain;charset=UTF-8", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"]) {
          const r = await call(s, route, { "content-type": type });
          expect([label(entry, route, type), r.status, accessControl(r.headers)]).toEqual([label(entry, route, type), 415, []]);
        }
      }
    }),
  );
});

// Every .ts file under src/.
function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...sourceFiles(p));
    else if (name.endsWith(".ts")) out.push(relative(ROOT, p).split("\\").join("/"));
  }
  return out.sort();
}
const CREATES_SERVER = /\bcreate(?:Secure)?Server\s*\(/;

// Servers that are public by design, not loopback servers holding a token,
// so the loopback rule does not apply to them. Each needs a reason.
const PUBLIC_SERVERS: { source: string; reason: string }[] = [
  {
    source: "src/reference-witness/node.ts",
    reason:
      "chirindo witness-serve: a checkpoint witness another party runs on the open network, as Headless Oracle's hosted witness is. It takes no token (a request with Authorization is refused), answers any Host it is reached by, and serves its public listing with access-control-allow-origin: * so anyone can compare receipts. A submitted checkpoint is accepted only under the issuer key's own signature.",
  },
];

describe("loopback conformance: the list is complete", () => {
  it("every src file that creates a server is some entry's source, and every entry's source creates one", () => {
    const creating = sourceFiles(join(ROOT, "src")).filter((f) => CREATES_SERVER.test(readFileSync(join(ROOT, f), "utf8")));
    const listed = [...new Set(LOOPBACK_SERVERS.map((e) => e.source))].sort();
    const exempt = PUBLIC_SERVERS.map((e) => e.source);
    // A server file on neither list: add a LOOPBACK_SERVERS entry (and hold it to src/loopback.ts).
    expect(creating.filter((f) => !listed.includes(f) && !exempt.includes(f))).toEqual([]);
    // An entry whose source no longer creates a server: the list has gone stale.
    expect(listed.filter((f) => !creating.includes(f))).toEqual([]);
    expect(exempt.filter((f) => !creating.includes(f))).toEqual([]);
    // No file on both lists, and every exemption says why.
    expect(exempt.filter((f) => listed.includes(f))).toEqual([]);
    for (const e of PUBLIC_SERVERS) expect([e.source, e.reason.length >= 40]).toEqual([e.source, true]);
    expect(creating.length).toBeGreaterThanOrEqual(3);
  });

  it("the guard's pattern finds a server it has not been told about", () => {
    for (const text of ['const s = createServer((req, res) => {});', "http2.createSecureServer({})", "net.createServer ()"]) expect([text, CREATES_SERVER.test(text)]).toEqual([text, true]);
    for (const text of ["closedPortUrl()", "request(url)", "// a server"]) expect([text, CREATES_SERVER.test(text)]).toEqual([text, false]);
  });
});
