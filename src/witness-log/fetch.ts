// One GET with a time limit and a size limit. It never throws.

import { TooLong, ask } from "../ask.js";

export type Got = { kind: "ok"; status: 200; body: Record<string, unknown> } | { kind: "none"; status: number; why: string; waitMs?: number };

export async function getJson(url: string, timeoutMs: number, maxBytes: number, stop?: AbortSignal): Promise<Got> {
  let status = 0;
  try {
    const res = await ask(url, { timeoutMs, maxBytes, stop });
    status = res.status;
    if (status !== 200) {
      const told = Number(res.headers.get("retry-after") ?? NaN);
      return { kind: "none", status, why: `the witness answered ${status}`, ...(told >= 0 ? { waitMs: told * 1000 } : {}) };
    }
    const body: unknown = JSON.parse(res.text);
    if (typeof body !== "object" || body === null || Array.isArray(body)) return { kind: "none", status, why: "the witness's answer is malformed" };
    return { kind: "ok", status: 200, body: body as Record<string, unknown> };
  } catch (e) {
    return { kind: "none", status, why: e instanceof TooLong ? "the witness's answer was too long" : (e as Error).name === "TimeoutError" ? "the witness took too long" : e instanceof SyntaxError ? "the witness's answer was not JSON" : "the witness could not be reached" };
  }
}
