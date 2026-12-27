// Loaded into every program that the tests start (vitest.config.ts, NODE_OPTIONS): a
// connection to anywhere but this machine is refused at once and written down, and
// scripts/only-this-machine.mjs then fails the run. Why: with a pinned key a test that
// forgets to name its own witness asks the real one, at each run, and a receipt there is
// kept for good.
"use strict";
const net = require("node:net");
const { appendFileSync } = require("node:fs");

const report = process.env.CHIRINDO_TESTS_OUTSIDE;
// Names under .test, .example, .invalid and .localhost belong to nobody (RFC 2606): a test that
// uses one says itself where it leads.
const here = (host) => host === undefined || host === null || /^(127(\.\d{1,3}){3}|::1|0\.0\.0\.0|::|::ffff:127(\.\d{1,3}){3}|(.*\.)?(localhost|test|example|invalid))$/i.test(String(host));
const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  const first = Array.isArray(args[0]) ? args[0][0] : args[0];
  const o = first !== null && typeof first === "object" ? first : typeof args[1] === "string" ? { host: args[1], port: first } : { path: typeof first === "string" ? first : undefined };
  const { host } = o;
  if (o.path || here(host)) return connect.apply(this, args);
  if (report) appendFileSync(report, `${host}:${o.port ?? ""} from ${process.argv.slice(1).join(" ").slice(0, 300)}${globalThis.__vitest_worker__ ? ` (${globalThis.__vitest_worker__.filepath ?? ""})` : ""}\n`);
  process.nextTick(() => this.destroy(Object.assign(new Error(`tests reach this machine only, not ${host}`), { code: "ECONNREFUSED" })));
  return this;
};
