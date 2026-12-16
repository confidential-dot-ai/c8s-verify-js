import wasm from "@confidential.ai/c8s-verify/wasm/attestation_wasm_bg.wasm";
import { createPublishedClient, initVerifier } from "@confidential.ai/c8s-verify";
import { openHolder, type Holder } from "@confidential.ai/c8s-verify/holder";
import { fetchIntelTdxCollateral } from "./collateral";
import { OPERATOR_KEYS_PEM, TA_IMAGES_JSON } from "./pins";

export interface Env {
  // Holds the shared session: a secret that decrypts the session's traffic.
  SESSIONS: KVNamespace;
  UPSTREAM_BASE_URL: string; // e.g. "https://api.confidential.ai"
  FMSPC: string;             // e.g. "70a06d070000"
  PCK_CA?: string;           // "platform" or "processor" (default "platform")
}

const KV_KEY = "c8s:session";
// Statuses whose Response must have a null body.
const NULL_BODY = [101, 204, 205, 304];

let wasmReady: Promise<void> | undefined;
// The holder of this isolate and the KV value it was opened from.
let current: { raw: string; holder: Holder } | undefined;

function ensureWasm(): Promise<void> {
  return (wasmReady ??= initVerifier(wasm));
}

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
    current?.holder.close();
    current = undefined;
    try {
      current = { raw, holder: await openHolder(JSON.parse(raw), { baseUrl: env.UPSTREAM_BASE_URL }) };
    } catch {
      return unavailable("session_invalid");
    }
  }
  // An ended session stays refused until the cron stores a new one.
  return current.holder.ended === undefined ? current.holder : unavailable("session_ended");
}

export default {
  // Cron Trigger: "* * * * *" (every 1 minute). Each run verifies the router,
  // runs a fresh attest-pq handshake and stores the shared session in KV; a
  // failed run leaves the previous session in place until it ends.
  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(
      (async () => {
        await ensureWasm();
        const tdxCollateral = await fetchIntelTdxCollateral(env.FMSPC, env.PCK_CA ?? "platform");
        const session = await createPublishedClient({
          baseUrl: env.UPSTREAM_BASE_URL,
          taImages: TA_IMAGES_JSON,
          operatorKeys: OPERATOR_KEYS_PEM,
          tdxCollateral,
        }).connect({ shareable: true });
        try {
          await env.SESSIONS.put(KV_KEY, JSON.stringify(session.share()), {
            // KV drops the value once the router's maximum age has passed.
            expirationTtl: 5 * 60 * 60,
          });
        } finally {
          session.close();
        }
      })().catch((err) => console.error("connect cron failed (KV not updated)", String(err))),
    );
  },

  // Request time: seal the request into the shared session, so the TLS leg to
  // the router carries only ciphertext. Without a live session, answer 503.
  async fetch(request: Request, env: Env): Promise<Response> {
    const h = await holder(env);
    if (h instanceof Response) {
      return h;
    }
    const url = new URL(request.url);
    const headers = [...request.headers].filter(([name]) => name.toLowerCase() !== "host");
    const body =
      request.method === "GET" || request.method === "HEAD"
        ? undefined
        : new Uint8Array(await request.arrayBuffer());
    let res;
    try {
      res = await h.fetch(url.pathname + url.search, { method: request.method, headers, body });
    } catch {
      return h.ended === undefined
        ? Response.json({ error: "tunnel_failed" }, { status: 502 })
        : unavailable("session_ended");
    }
    if (NULL_BODY.includes(res.status)) {
      await res.body.cancel();
      return new Response(null, { status: res.status, headers: res.headersList });
    }
    return new Response(res.body, { status: res.status, headers: res.headersList });
  },
};
