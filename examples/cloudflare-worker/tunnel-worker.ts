// Sends every request through the shared attest-pq session that
// refresh-session.ts stores in KV. It imports only the holder entry point: no
// WASM, so it runs on Workers.

import { openHolder, type Holder } from "@confidential.ai/c8s-verify/holder";
import { forward, unavailable } from "./forward";
import { parseRecord } from "./refresh";
import {
  RETIRED_KEY,
  SESSION_KEY,
  SIGNAL_KEY,
  expectOf,
  toHex,
  type SessionRecord,
  type Signal,
} from "./session-record";

export interface Env {
  // Holds the shared session: a secret that decrypts the session's traffic.
  SESSIONS: KVNamespace;
  UPSTREAM_BASE_URL: string; // e.g. "https://api.confidential.ai"
}

// The holder of this isolate and the KV value it was opened from. A replaced
// holder is dropped, not closed, so requests still in flight on it finish.
let current: { raw: string; holder: Promise<Holder> } | undefined;

/** The holder of the session in KV, or the 503 to answer while there is none. */
async function holder(env: Env, ctx: ExecutionContext): Promise<Holder | Response> {
  let raw: string | null;
  try {
    raw = await env.SESSIONS.get(SESSION_KEY);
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
      holder: Promise.resolve().then(async () => {
        const record = JSON.parse(value) as SessionRecord;
        const h = await openHolder(record.session, { baseUrl: env.UPSTREAM_BASE_URL });
        // The digests the refresher verified since the handshake; a strict session names none.
        if (h.followDigests) {
          h.expect = expectOf(record);
        }
        return h;
      }),
    };
  }
  try {
    return await current.holder;
  } catch {
    ctx.waitUntil(signalInvalid(env, raw));
    return unavailable("session_invalid");
  }
}

/** Tell the refresher that this Worker cannot open the stored session, when the record names one. */
async function signalInvalid(env: Env, raw: string): Promise<void> {
  const sessionId = parseRecord(raw)?.session.sessionId;
  if (sessionId !== undefined) {
    await signal(env, RETIRED_KEY, {
      sessionId,
      code: "session_invalid",
    });
  }
}

/** Tell the refresher what the session needs under `key`, writing KV only when that changes. */
async function signal(env: Env, key: string, s: Signal): Promise<void> {
  const value = JSON.stringify(s);
  if ((await env.SESSIONS.get(key)) !== value) {
    await env.SESSIONS.put(key, value, {
      expirationTtl: 60 * 60,
    });
  }
}

export default {
  // Seal the request into the shared session, so the TLS leg to the router
  // carries only ciphertext. Without a live session, answer 503.
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const h = await holder(env, ctx);
    if (h instanceof Response) {
      return h;
    }
    // An ended session stays refused until the refresher stores a new one.
    const res =
      h.ended === undefined
        ? await forward(request, h, (refusal) =>
            ctx.waitUntil(
              signal(env, SIGNAL_KEY, {
                sessionId: h.sessionId,
                code: refusal.code,
                ...(refusal.routeDigest !== undefined && { routeDigest: toHex(refusal.routeDigest) }),
                ...(refusal.taCertPem !== undefined && { taCertPem: refusal.taCertPem }),
              }),
            ),
          )
        : unavailable("session_ended");
    // The router retired the session, or a digest refusal ended a strict one: the refresher runs a new handshake.
    if (h.ended === "channel_error" || h.ended === "route_digest_changed" || h.ended === "router_digest_changed") {
      ctx.waitUntil(
        signal(env, RETIRED_KEY, {
          sessionId: h.sessionId,
          code: "session_ended",
        }),
      );
    }
    return res;
  },
};
