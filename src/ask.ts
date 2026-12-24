// One request over the network, with one deadline for all of it, the answer's last byte
// included, and a limit on how much is read.

export interface Asked {
  status: number;
  text: string;
  headers: Headers;
}

export interface AskOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs: number;
  maxBytes: number;
  redirect?: "error" | "manual";
  // Ends it early.
  stop?: AbortSignal | undefined;
  fetch?: ((url: string, init: RequestInit) => Promise<Response>) | undefined;
}

// Its answer was longer than maxBytes.
export class TooLong extends Error {}

// Throws an error named TimeoutError at the deadline. A signal alone doesn't bring that about: once
// the headers are there, a garbage collection can take away what connects fetch's own signal
// with the one given, and the body is then waited for without end. So this waits for the
// deadline itself, and cancels the body itself. It asks for connection: close and clears its
// timer, so that nothing is left open once it settles.
export async function ask(url: string, o: AskOptions): Promise<Asked> {
  const { fetch: go = fetch, stop } = o;
  const ends = new AbortController();
  let body: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let end!: (why: unknown) => void;
  const ended = new Promise<never>((_, no) => {
    end = (why) => {
      no(why);
      ends.abort(why);
      body?.cancel(why).catch(() => {});
    };
  });
  const timer = setTimeout(() => end(new DOMException("The operation was aborted due to timeout", "TimeoutError")), o.timeoutMs);
  const onStop = (): void => end(stop?.reason ?? new Error("stopped"));
  const answer = async (): Promise<Asked> => {
    const res = await go(url, { ...(o.method === undefined ? {} : { method: o.method }), ...(o.body === undefined ? {} : { body: o.body }), headers: { ...o.headers, connection: "close" }, redirect: o.redirect ?? "error", signal: ends.signal });
    body = res.body?.getReader();
    const parts: Uint8Array[] = [];
    let size = 0;
    for (let r = await body?.read(); r?.done === false; r = await body?.read()) {
      if ((size += r.value.length) > o.maxBytes) throw new TooLong(`the answer is longer than ${o.maxBytes} bytes`);
      parts.push(r.value);
    }
    return { status: res.status, text: new TextDecoder().decode(Buffer.concat(parts)), headers: res.headers };
  };
  if (stop?.aborted) onStop();
  else stop?.addEventListener("abort", onStop, { once: true });
  try {
    const got = answer();
    got.catch(() => {}); // it may fail after the deadline
    return await Promise.race([got, ended]);
  } catch (e) {
    end(e);
    throw e;
  } finally {
    clearTimeout(timer);
    stop?.removeEventListener("abort", onStop);
  }
}
