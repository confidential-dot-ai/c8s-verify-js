// Sends every request through the shared attest-pq session that
// refresh-session.ts stores in KV. It imports only the holder entry point: no
// WASM, no ML-KEM, so it runs on Workers.

import { openHolder, type Holder } from "@confidential.ai/c8s-verify/holder";
import { forward, unavailable } from "./forward";

export interface Env {
  // Holds the shared session: a secret that decrypts the session's traffic.
  SESSIONS: KVNamespace;
  UPSTREAM_BASE_URL: string; // e.g. "https://api.confidential.ai"
}

const KV_KEY = "c8s:session";

// The holder of this isolate and the KV value it was opened from. A replaced
// holder is dropped, not closed, so requests still in flight on it finish.
let current: { raw: string; holder: Promise<Holder> } | undefined;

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

export default {
  // Seal the request into the shared session, so the TLS leg to the router
  // carries only ciphertext. Without a live session, answer 503.
  async fetch(request: Request, env: Env): Promise<Response> {
    const h = await holder(env);
    return h instanceof Response ? h : forward(request, h);
  },
};
