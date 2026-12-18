// Seals every request to the router key of the record refresh-key.ts stores
// in KV and signs. It imports only the sender entry point: no WASM, so it
// runs on Workers.

import { openSender, verifyKeyRecord, type Sender } from "@confidential.ai/c8s-verify/sender";
import { MAX_UPLOAD_BYTES, forward, unavailable } from "./forward";
import { KEY_KEY, RETIRED_KEY, SIGNAL_KEY, parseHttpsBaseUrl, toHex, type Signal } from "./key-store";
import { parseRecord } from "./refresh";

export interface Env {
  // Holds the key record: no secret, and used only if signed with RECORD_PUBLIC_KEY's private key.
  KEYS: KVNamespace;
  UPSTREAM_BASE_URL: string; // e.g. "https://api.confidential.ai"
  RECORD_PUBLIC_KEY: string; // the refresher's Ed25519 record key, 32 bytes of base64url
  MAX_UPLOAD_BYTES?: string; // default 1 MiB
}

// The sender of this isolate and the KV value it was opened from. A replaced
// sender is dropped, not closed, so requests still in flight on it finish.
let current:
  | { raw: string; baseUrl: string; recordKey: string; sender: Promise<Sender | undefined> }
  | undefined;

/** A sender of the record `raw` once its signature verified, or undefined when it may not be used. */
async function open(raw: string, baseUrl: string, recordKey: string): Promise<Sender | undefined> {
  try {
    const record: unknown = JSON.parse(raw);
    await verifyKeyRecord(record, { recordKey });
    return openSender(record, { baseUrl, recordKey });
  } catch {
    return undefined;
  }
}

/** Whether `s` is the canonical unpadded base64url of 32 bytes: the last of 43 characters leaves 2 bits, which must be zero. */
function isRecordKey(s: string): boolean {
  return /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(s);
}

/** The sender of the record in KV and that record, or the 503 to answer while there is none. */
async function sender(
  env: Env,
  baseUrl: string,
  recordKey: string,
  ctx: ExecutionContext,
): Promise<{ raw: string; sender: Sender } | Response> {
  let raw: string | null;
  try {
    raw = await env.KEYS.get(KEY_KEY);
  } catch {
    return unavailable("record_unavailable");
  }
  if (raw === null) {
    return unavailable("record_missing");
  }
  if (current?.raw !== raw || current.baseUrl !== baseUrl || current.recordKey !== recordKey) {
    current = { raw, baseUrl, recordKey, sender: open(raw, baseUrl, recordKey) };
  }
  const s = await current.sender;
  if (s === undefined) {
    // On every request, so a failed KV write is retried; signal() writes only a change.
    ctx.waitUntil(retire(env, raw, "record_invalid"));
    return unavailable("record_invalid");
  }
  return { raw, sender: s };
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
    // Without the record key, whoever can write KV would pick the key requests are sealed to.
    const recordKey = env.RECORD_PUBLIC_KEY?.trim();
    if (base === undefined || recordKey === undefined || !isRecordKey(recordKey)) {
      return Response.json({ error: "config_invalid" }, { status: 500 });
    }
    const maxUpload = env.MAX_UPLOAD_BYTES === undefined ? undefined : Number(env.MAX_UPLOAD_BYTES);
    if (maxUpload !== undefined && !(maxUpload > 0 && maxUpload <= MAX_UPLOAD_BYTES)) {
      return Response.json({ error: "config_invalid" }, { status: 500 });
    }
    const opened = await sender(env, base.toString(), recordKey, ctx);
    if (opened instanceof Response) {
      return opened;
    }
    const { raw, sender: s } = opened;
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
