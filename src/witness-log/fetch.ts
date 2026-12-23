// One GET with a time limit and a size limit. It never throws.

export type Got = { kind: "ok"; status: 200; body: Record<string, unknown> } | { kind: "none"; status: number; why: string; waitMs?: number };

export async function getJson(url: string, timeoutMs: number, maxBytes: number, stop?: AbortSignal): Promise<Got> {
  // Not AbortSignal.any: Node 20.0 to 20.2 lack it.
  const ends = new AbortController();
  const timer = setTimeout(() => ends.abort(new DOMException("timeout", "TimeoutError")), timeoutMs);
  const onStop = (): void => ends.abort(new Error("stopped"));
  if (stop?.aborted) onStop();
  else stop?.addEventListener("abort", onStop, { once: true });
  let status = 0;
  try {
    const res = await fetch(url, { redirect: "error", headers: { connection: "close" }, signal: ends.signal });
    status = res.status;
    const parts: Uint8Array[] = [];
    let size = 0;
    for await (const c of (res.body ?? []) as AsyncIterable<Uint8Array>) {
      if ((size += c.length) > maxBytes) return { kind: "none", status, why: "the witness's answer was too long" };
      parts.push(c);
    }
    if (status !== 200) {
      const told = Number(res.headers.get("retry-after") ?? NaN);
      return { kind: "none", status, why: `the witness answered ${status}`, ...(told >= 0 ? { waitMs: told * 1000 } : {}) };
    }
    const body: unknown = JSON.parse(Buffer.concat(parts).toString("utf8"));
    if (typeof body !== "object" || body === null || Array.isArray(body)) return { kind: "none", status, why: "the witness's answer is malformed" };
    return { kind: "ok", status: 200, body: body as Record<string, unknown> };
  } catch (e) {
    return { kind: "none", status, why: (e as Error).name === "TimeoutError" ? "the witness took too long" : e instanceof SyntaxError ? "the witness's answer was not JSON" : "the witness could not be reached" };
  } finally {
    clearTimeout(timer);
    stop?.removeEventListener("abort", onStop);
  }
}
