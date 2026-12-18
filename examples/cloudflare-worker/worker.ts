import wasm from "@confidential.ai/c8s-verify/wasm/attestation_wasm_bg.wasm";
import {
  C8sVerifyError,
  createPublishedClient,
  initVerifier,
  type C8sClient,
} from "@confidential.ai/c8s-verify";
import { fetchIntelTdxCollateral, type TdxCollateral } from "./collateral";
import { passesToBackend } from "./forward";
import { CHAIN_FLOOR_KEY, parseChainFloor, parseHttpsBaseUrl } from "./key-store";
import { OPERATOR_KEYS_PEM, TA_IMAGES_JSON } from "./pins";
import {
  type CachedVerdict,
  ttlSecondsValue,
  upstreamKey,
  validateCachedVerdict,
} from "./verdict";

export interface Env {
  VERDICTS: KVNamespace;
  UPSTREAM_BASE_URL: string;     // e.g. "https://api.confidential.ai"
  VERDICT_TTL_SECONDS?: string;  // e.g. "300"; absent means 300, max 3600
  FMSPC?: string;                // default DEFAULT_FMSPC
  PCK_CA?: string;               // "platform" or "processor"; default "platform"
  ROUTER_WORKLOAD_NAME?: string; // optional workload name pin on the router's mesh leaf
}

const KV_KEY = "c8s:verdict";
/** How long a request of the cron may take. */
const TIMEOUT_MS = 15_000;
/** Minimum Cloudflare KV expirationTtl in seconds. */
const MIN_KV_EXPIRATION_TTL_SECONDS = 60;
// Statuses whose Response must have a null body.
const NULL_BODY = [101, 204, 205, 304];
// The Intel TDX platform of api.confidential.ai. Set FMSPC for another cluster.
const DEFAULT_FMSPC = "70a06d070000";
let wasmReady: Promise<void> | undefined;
// Hoisted client for this isolate so steady-state cron runs extend the kept
// chain instead of walking from genesis every minute.
let cachedClient:
  | {
      baseUrl: string;
      workloadName: string | undefined;
      collateral: TdxCollateral;
      client: C8sClient;
    }
  | undefined;

function ensureWasm(): Promise<void> {
  return (wasmReady ??= initVerifier(wasm));
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

function sameCollateral(a: TdxCollateral, b: TdxCollateral): boolean {
  return (
    a.tcbInfo === b.tcbInfo &&
    a.tcbInfoIssuerChain === b.tcbInfoIssuerChain &&
    a.qeIdentity === b.qeIdentity &&
    a.qeIdentityIssuerChain === b.qeIdentityIssuerChain &&
    a.pckCrlIssuerChain === b.pckCrlIssuerChain &&
    bytesEqual(a.pckCrl, b.pckCrl) &&
    bytesEqual(a.rootCaCrl, b.rootCaCrl)
  );
}

function readWorkloadName(raw: string | undefined): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const trimmed = raw.trim();
  if (trimmed === "") {
    throw new Error("config_invalid: ROUTER_WORKLOAD_NAME must not be blank when set");
  }
  return trimmed;
}

export default {
  // Cron Trigger: "* * * * *" (every 1 minute).
  // Writes KV only on a verified verdict; deletes the cached verdict on
  // C8sVerifyError so a verification failure revokes access immediately.
  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(
      (async () => {
        const base = parseHttpsBaseUrl(env.UPSTREAM_BASE_URL);
        if (base === undefined) {
          throw new Error("config_invalid: UPSTREAM_BASE_URL must be an https: URL");
        }
        const ttlSeconds = ttlSecondsValue(env.VERDICT_TTL_SECONDS);
        if (ttlSeconds === undefined) {
          throw new Error("config_invalid: VERDICT_TTL_SECONDS is invalid");
        }
        const workloadName = readWorkloadName(env.ROUTER_WORKLOAD_NAME);
        await ensureWasm();
        const tdxCollateral = await fetchIntelTdxCollateral(env.FMSPC ?? DEFAULT_FMSPC, env.PCK_CA ?? "platform");
        const baseUrl = base.toString();
        const kvFloor = parseChainFloor(await env.VERDICTS.get(CHAIN_FLOOR_KEY));
        let client: C8sClient;
        if (
          cachedClient !== undefined &&
          cachedClient.baseUrl === baseUrl &&
          cachedClient.workloadName === workloadName &&
          sameCollateral(cachedClient.collateral, tdxCollateral) &&
          (kvFloor === undefined ||
            (cachedClient.client.chainFloor !== undefined &&
              cachedClient.client.chainFloor.genesis === kvFloor.genesis &&
              cachedClient.client.chainFloor.seq >= kvFloor.seq))
        ) {
          client = cachedClient.client;
        } else {
          const priorFloor =
            cachedClient !== undefined && cachedClient.baseUrl === baseUrl
              ? cachedClient.client.chainFloor
              : undefined;
          const chainFloor =
            kvFloor !== undefined && priorFloor !== undefined && kvFloor.genesis === priorFloor.genesis
              ? priorFloor.seq > kvFloor.seq
                ? priorFloor
                : kvFloor
              : (kvFloor ?? priorFloor);
          client = createPublishedClient({
            baseUrl,
            taImages: TA_IMAGES_JSON,
            operatorKeys: OPERATOR_KEYS_PEM,
            tdxCollateral,
            ...(workloadName !== undefined && { workloadName }),
            ...(chainFloor !== undefined && { chainFloor }),
            // Follows no redirect (a 3xx fails) and gives up after TIMEOUT_MS.
            fetch: (input, init) =>
              fetch(input, { ...init, redirect: "manual", signal: init?.signal ?? AbortSignal.timeout(TIMEOUT_MS) }),
          });
          cachedClient = { baseUrl, workloadName, collateral: tdxCollateral, client };
        }

        let v;
        try {
          v = await client.attestLB();
        } catch (err) {
          if (err instanceof C8sVerifyError) {
            await env.VERDICTS.delete(KV_KEY).catch(() => undefined);
          }
          throw err;
        }

        if (v.verdict !== "verified" || !v.servingLeafSha256) {
          await env.VERDICTS.delete(KV_KEY).catch(() => undefined);
          throw new Error(`unexpected verdict: ${v.verdict}`);
        }
        const nextFloor = client.chainFloor;
        if (nextFloor !== undefined && (kvFloor === undefined || nextFloor.seq > kvFloor.seq)) {
          await env.VERDICTS.put(CHAIN_FLOOR_KEY, JSON.stringify(nextFloor));
        }
        const cached: CachedVerdict = {
          verdict: v.verdict,
          trust_class: v.trustClass,
          serving_leaf_sha256: v.servingLeafSha256,
          upstream: upstreamKey(base),
          at: Date.now(),
        };
        await env.VERDICTS.put(KV_KEY, JSON.stringify(cached), {
          expirationTtl: Math.max(MIN_KV_EXPIRATION_TTL_SECONDS, Math.ceil(ttlSeconds)),
        });
      })().catch((err) => console.error("attestLB cron failed", String(err).slice(0, 500))),
    );
  },

  // Request-time gate: refuses with 503 unless KV holds a verified
  // specific-cluster verdict for this upstream aged within VERDICT_TTL_SECONDS.
  // Forwarded HTTPS traffic relies on Web PKI because Workers fetch() cannot
  // inspect the peer TLS certificate; use connect() (attest-pq) if you need a
  // cryptographically bound channel over fetch().
  async fetch(request: Request, env: Env): Promise<Response> {
    const base = parseHttpsBaseUrl(env.UPSTREAM_BASE_URL);
    if (base === undefined) {
      return Response.json({ error: "config_invalid" }, { status: 500 });
    }
    let raw: string | null;
    try {
      raw = await env.VERDICTS.get(KV_KEY);
    } catch {
      return Response.json({ error: "verdict_unavailable" }, { status: 503 });
    }
    const error = validateCachedVerdict(raw, Date.now(), env.VERDICT_TTL_SECONDS, upstreamKey(base));
    if (error !== undefined) {
      return Response.json(
        { error },
        {
          status: 503,
        },
      );
    }

    const reqUrl = new URL(request.url);
    const upstream = new URL(base.toString());
    upstream.pathname = base.pathname.replace(/\/$/, "") + reqUrl.pathname;
    upstream.search = reqUrl.search;
    if (upstream.origin !== base.origin) {
      return Response.json({ error: "invalid_upstream_path" }, { status: 400 });
    }

    const headers = new Headers();
    for (const [name, value] of request.headers) {
      if (passesToBackend(name)) {
        headers.append(name, value);
      }
    }

    // A redirect goes back to the client unfollowed; the client's disconnect aborts the request.
    const upstreamRes = await fetch(upstream.toString(), {
      method: request.method,
      headers,
      body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
      redirect: "manual",
      signal: request.signal,
    });
    if (upstreamRes.headers.has("cache-control")) {
      return upstreamRes;
    }
    const outHeaders = new Headers(upstreamRes.headers);
    outHeaders.append("cache-control", "no-store");
    return new Response(NULL_BODY.includes(upstreamRes.status) ? null : upstreamRes.body, {
      status: upstreamRes.status,
      statusText: upstreamRes.statusText,
      headers: outHeaders,
    });
  },
};
