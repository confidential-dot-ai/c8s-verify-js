// Sends every request through the shared attest-pq session that
// refresh-session.ts stores in KV. It imports only the holder entry point: no
// WASM, no ML-KEM, so it runs on Workers.

import { openHolder, type Holder } from "@confidential.ai/c8s-verify/holder";

export interface Env {
  // Holds the shared session: a secret that decrypts the session's traffic.
  SESSIONS: KVNamespace;
  UPSTREAM_BASE_URL: string; // e.g. "https://api.confidential.ai"
}

const KV_KEY = "c8s:session";
// The router refuses a sealed request over 8 MiB; refuse a larger upload unread.
const MAX_UPLOAD_BYTES = 8 << 20;
// Statuses whose Response must have a null body.
const NULL_BODY = [101, 204, 205, 304];

// The holder of this isolate and the KV value it was opened from. A replaced
// holder is dropped, not closed, so requests still in flight on it finish.
let current: { raw: string; holder: Promise<Holder> } | undefined;

const unavailable = (error: string) => Response.json({ error }, { status: 503 });

/** The holder of the session in KV, or the 503 to answer while there is none. */
async function holder(env: Env): Promise<Holder | Response> {
  let raw: string | null;
  try {
    raw = await env.SESSIONS.get(KV_KEY);
  } catch {
    return unavailable("session_unavailable");
  }
  if (raw === null) {
    return unavailable("session_missing");
  }
  if (current?.raw !== raw) {
    const value = raw;
    current = {
      raw,
      holder: Promise.resolve().then(() =>
        openHolder(JSON.parse(value), { baseUrl: env.UPSTREAM_BASE_URL }),
      ),
    };
  }
  let h: Holder;
  try {
    h = await current.holder;
  } catch {
    return unavailable("session_invalid");
  }
  // An ended session stays refused until the refresher stores a new one.
  return h.ended === undefined ? h : unavailable("session_ended");
}

/** The request body, or undefined when it exceeds `max` bytes. */
async function readUpload(request: Request, max: number): Promise<Uint8Array | undefined> {
  if (Number(request.headers.get("content-length") ?? 0) > max) {
    return undefined;
  }
  const chunks: Uint8Array[] = [];
  let length = 0;
  if (request.body !== null) {
    for await (const chunk of request.body) {
      length += chunk.length;
      if (length > max) {
        return undefined;
      }
      chunks.push(chunk);
    }
  }
  const out = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

export default {
  // Seal the request into the shared session, so the TLS leg to the router
  // carries only ciphertext. Without a live session, answer 503.
  async fetch(request: Request, env: Env): Promise<Response> {
    const h = await holder(env);
    if (h instanceof Response) {
      return h;
    }
    let body: Uint8Array | undefined;
    if (request.method !== "GET" && request.method !== "HEAD") {
      body = await readUpload(request, MAX_UPLOAD_BYTES);
      if (body === undefined) {
        return Response.json({ error: "upload_too_large" }, { status: 413 });
      }
    }
    const url = new URL(request.url);
    const headers = [...request.headers].filter(([name]) => name.toLowerCase() !== "host");
    const failed = () =>
      h.ended === undefined
        ? Response.json({ error: "tunnel_failed" }, { status: 502 })
        : unavailable("session_ended");
    let res;
    try {
      res = await h.fetch(url.pathname + url.search, { method: request.method, headers, body });
    } catch {
      return failed();
    }
    if (!NULL_BODY.includes(res.status)) {
      // A response cut short errors this stream, which aborts the client's response.
      return new Response(res.body, { status: res.status, headers: res.headersList });
    }
    // No body to forward, but the response must still end with its final frame.
    try {
      for await (const _ of res.body) {
        // Discarded.
      }
    } catch {
      return failed();
    }
    return new Response(null, { status: res.status, headers: res.headersList });
  },
};
