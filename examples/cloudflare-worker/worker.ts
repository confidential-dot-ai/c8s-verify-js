import wasm from "@confidential.ai/c8s-verify/wasm/attestation_wasm_bg.wasm";
import { createPublishedClient, initVerifier } from "@confidential.ai/c8s-verify";
import { fetchIntelTdxCollateral } from "./collateral";
import { OPERATOR_KEYS_PEM, TA_IMAGES_JSON } from "./pins";
import { type CachedVerdict, validateCachedVerdict } from "./verdict"

export interface Env {
  VERDICTS: KVNamespace;
  UPSTREAM_BASE_URL: string;   // e.g. "https://api.confidential.ai"
  VERDICT_TTL_SECONDS?: string // e.g. "300"; absent means 300
  FMSPC?: string;              // default DEFAULT_FMSPC
  PCK_CA?: string;             // "platform" or "processor"; default "platform"
}

const KV_KEY = "c8s:verdict";
/** How long a request of the cron may take. */
const TIMEOUT_MS = 15_000;
// The Intel TDX platform of api.confidential.ai. Set FMSPC for another cluster.
const DEFAULT_FMSPC = "70a06d070000";
let wasmReady: Promise<void> | undefined;

function ensureWasm(): Promise<void> {
  return (wasmReady ??= initVerifier(wasm));
}

export default {
  // Cron Trigger: "* * * * *" (every 1 minute).
  // Writes KV only on a verified verdict; a failed cron leaves the previous
  // verdict in place until VERDICT_TTL_SECONDS expires.
  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(
      (async () => {
        await ensureWasm();
        const tdxCollateral = await fetchIntelTdxCollateral(env.FMSPC ?? DEFAULT_FMSPC, env.PCK_CA ?? "platform");
        const v = await createPublishedClient({
          baseUrl: env.UPSTREAM_BASE_URL,
          taImages: TA_IMAGES_JSON,
          operatorKeys: OPERATOR_KEYS_PEM,
          tdxCollateral,
          // Follows no redirect (a 3xx fails) and gives up after TIMEOUT_MS.
          fetch: (input, init) =>
            fetch(input, { ...init, redirect: "manual", signal: init?.signal ?? AbortSignal.timeout(TIMEOUT_MS) }),
        }).attestLB();

        if (v.verdict !== "verified" || !v.servingLeafSha256) {
          throw new Error(`unexpected verdict: ${v.verdict}`);
        }
        const cached: CachedVerdict = {
          verdict: v.verdict,
          trust_class: v.trustClass,
          serving_leaf_sha256: v.servingLeafSha256,
          at: Date.now(),
        };
        await env.VERDICTS.put(KV_KEY, JSON.stringify(cached));
      })().catch((err) => console.error("attestLB cron failed (KV not updated)", String(err))),
    );
  },

  // Request-time gate: refuses with 503 unless KV holds a verified
  // specific-cluster verdict aged 0..VERDICT_TTL_SECONDS. Forwarded HTTPS
  // traffic relies on Web PKI because Workers fetch() cannot inspect the peer
  // TLS certificate; use connect()
  // (attest-pq) if you need a cryptographically bound channel over fetch().
  async fetch(request: Request, env: Env): Promise<Response> {
    let raw: string | null;
    try {
      raw = await env.VERDICTS.get(KV_KEY);
    } catch {
      return Response.json({ error: "verdict_unavailable" }, { status: 503 });
    }
    const error = validateCachedVerdict(raw, Date.now(), env.VERDICT_TTL_SECONDS)
    if (error !== undefined) {
      return Response.json(
        { error },
        {
          status: 503,
        },
      )
    }

    const reqUrl = new URL(request.url);
    const base = new URL(env.UPSTREAM_BASE_URL);
    const upstream = new URL(base.toString());
    upstream.pathname = base.pathname.replace(/\/$/, "") + reqUrl.pathname;
    upstream.search = reqUrl.search;
    if (upstream.origin !== base.origin) {
      return Response.json({ error: "invalid_upstream_path" }, { status: 400 });
    }

    const headers = new Headers(request.headers);
    headers.delete("host");

    // A redirect goes back to the client unfollowed; the client's disconnect aborts the request.
    return fetch(upstream.toString(), {
      method: request.method,
      headers,
      body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
      redirect: "manual",
      signal: request.signal,
    });
  },
};
