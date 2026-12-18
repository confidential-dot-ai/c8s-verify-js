// Seals every request to the router key of the record refresh-key.ts stores
// in KV. It imports only the sender entry point: no WASM, so it runs on
// Workers.

import { openSender, type Sender } from "@confidential.ai/c8s-verify/sender";
import { MAX_UPLOAD_BYTES, forward, unavailable } from "./forward";
import { KEY_KEY, RETIRED_KEY, SIGNAL_KEY, parseHttpsBaseUrl, toHex, type Signal } from "./key-store";
import { parseRecord } from "./refresh";

export interface Env {
  // Holds the key record: no secret, but whoever writes it picks the key requests are sealed to.
  KEYS: KVNamespace;
  UPSTREAM_BASE_URL: string; // e.g. "https://api.confidential.ai"
  MAX_UPLOAD_BYTES?: string; // default 1 MiB
}

// The sender of this isolate and the KV value it was opened from. A replaced
// sender is dropped, not closed, so requests still in flight on it finish.
let current: { raw: string; baseUrl: string; sender?: Sender } | undefined;

/** The sender of the record in KV and that record, or the 503 to answer while there is none. */
async function sender(
  env: Env,
  baseUrl: string,
  ctx: ExecutionContext,
): Promise<{ raw: string; sender?: Sender } | Response> {
  let raw: string | null;
  try {
    raw = await env.KEYS.get(KEY_KEY);
  } catch {
    return unavailable("record_unavailable");
  }
  if (raw === null) {
    return unavailable("record_missing");
  }
  if (current?.raw !== raw || current.baseUrl !== baseUrl) {
    current = { raw, baseUrl };
    try {
      current.sender = openSender(JSON.parse(raw), { baseUrl });
    } catch {
      // Reported below.
    }
  }
  if (current.sender === undefined) {
    // On every request, so a failed KV write is retried; signal() writes only a change.
    ctx.waitUntil(retire(env, raw, "record_invalid"));
    return unavailable("record_invalid");
  }
  return current;
}

/** Tell the refresher to replace the record `raw`, when it names one. */
async function retire(env: Env, raw: string, code: string): Promise<void> {
  const record = parseRecord(raw);
  if (record !== undefined) {
    await signal(env, RETIRED_KEY, { keyId: record.keyId, expiresAt: record.expiresAt, code });
  }
}

/** Tell the refresher what the record needs under `key`, writing KV only when that changes. */
async function signal(env: Env, key: string, s: Signal): Promise<void> {
  const value = JSON.stringify(s);
  if ((await env.KEYS.get(key)) !== value) {
    await env.KEYS.put(key, value, {
      expirationTtl: 60 * 60,
    });
  }
}

export default {
  // Seal the request to the router key, so the TLS leg to the router carries
  // only ciphertext. Without a live sender, answer 503.
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const base = parseHttpsBaseUrl(env.UPSTREAM_BASE_URL);
    if (base === undefined) {
      return Response.json({ error: "config_invalid" }, { status: 500 });
    }
    const maxUpload = env.MAX_UPLOAD_BYTES === undefined ? undefined : Number(env.MAX_UPLOAD_BYTES);
    if (maxUpload !== undefined && !(maxUpload > 0 && maxUpload <= MAX_UPLOAD_BYTES)) {
      return Response.json({ error: "config_invalid" }, { status: 500 });
    }
    const opened = await sender(env, base.toString(), ctx);
    if (opened instanceof Response) {
      return opened;
    }
    const { raw } = opened;
    const s = opened.sender!;
    // openSender accepted it, so it parses.
    const record = parseRecord(raw)!;
    // An ended sender stays refused until the refresher stores a new record.
    const res =
      s.ended === undefined
        ? await forward(
            request,
            s,
            (refusal) =>
              ctx.waitUntil(
                signal(env, SIGNAL_KEY, {
                  keyId: record.keyId,
                  expiresAt: record.expiresAt,
                  code: refusal.code,
                  ...(refusal.routeDigest !== undefined && { routeDigest: toHex(refusal.routeDigest) }),
                  ...(refusal.taCertPem !== undefined && { taCertPem: refusal.taCertPem }),
                }),
              ),
            maxUpload,
          )
        : unavailable("sender_ended");
    // The router no longer knows the key (HTTP 401, which anyone on the path
    // can forge), or the record expired: the refresher runs a handshake and
    // stores a new record only once one verified. Nothing is deleted.
    if (s.ended === "channel_error" || s.ended === "expired") {
      ctx.waitUntil(retire(env, raw, "sender_ended"));
    }
    return res;
  },
};
