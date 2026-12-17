import wasm from "@confidential.ai/c8s-verify/wasm/attestation_wasm_bg.wasm";
import { C8sVerifyError, createPublishedClient, initVerifier, type TdxCollateral } from "@confidential.ai/c8s-verify";
import { OPERATOR_KEYS_PEM, TA_IMAGES_JSON } from "./pins";
import { type CachedVerdict, validateCachedVerdict } from "./verdict"

export interface Env {
  VERDICTS: KVNamespace;
  UPSTREAM_BASE_URL: string;   // e.g. "https://api.confidential.ai"
  VERDICT_TTL_SECONDS?: string // e.g. "300"; absent means 300
}

const KV_KEY = "c8s:verdict";
let wasmReady: Promise<void> | undefined;

function ensureWasm(): Promise<void> {
  return (wasmReady ??= initVerifier(wasm));
}

// Intel collateral for the URLs the verifier asked for (the FMSPC and the PCK
// CA come from the quote itself, so nothing here is configured per cluster).
async function fetchIntelCollateral(urls: string[]): Promise<TdxCollateral> {
  const c: Partial<TdxCollateral> = {};
  for (const url of urls) {
    const res = await fetch(url);
    if (!res.ok) throw new Error(`Intel PCS fetch failed: ${url}: HTTP ${res.status}`);
    const body = new Uint8Array(await res.arrayBuffer());
    const chain = (name: string) => decodeURIComponent(res.headers.get(name) ?? "");
    if (url.includes("/tdx/certification/v4/tcb?")) {
      c.tcbInfo = new TextDecoder().decode(body);
      c.tcbInfoIssuerChain = chain("TCB-Info-Issuer-Chain");
    } else if (url.endsWith("/tdx/certification/v4/qe/identity")) {
      c.qeIdentity = new TextDecoder().decode(body);
      c.qeIdentityIssuerChain = chain("SGX-Enclave-Identity-Issuer-Chain");
    } else if (url.includes("/sgx/certification/v4/pckcrl?")) {
      c.pckCrl = body;
      c.pckCrlIssuerChain = chain("SGX-PCK-CRL-Issuer-Chain");
    } else if (url.endsWith("/IntelSGXRootCA.der")) {
      c.rootCaCrl = body;
    } else {
      throw new Error(`unexpected collateral URL ${url}`);
    }
  }
  return c as TdxCollateral;
}

// The URLs a collateral_required error lists, wherever it sits in the cause
// chain (the Trust Authority's check wraps it).
function missingCollateral(err: unknown): string[] | undefined {
  for (let e = err; e instanceof Error; e = e.cause) {
    if (e instanceof C8sVerifyError && e.code === "collateral_required") {
      const missing = (e.details as { missing?: unknown } | undefined)?.missing;
      if (Array.isArray(missing)) return missing.map(String);
    }
  }
  return undefined;
}

// The collateral URLs this isolate learned, so later runs fetch them up front.
let collateralUrls: string[] = [];

async function attest(env: Env) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const tdxCollateral = collateralUrls.length > 0 ? await fetchIntelCollateral(collateralUrls) : undefined;
    try {
      return await createPublishedClient({
        baseUrl: env.UPSTREAM_BASE_URL,
        taImages: TA_IMAGES_JSON,
        operatorKeys: OPERATOR_KEYS_PEM,
        ...(tdxCollateral ? { tdxCollateral } : {}),
      }).attestLB();
    } catch (err) {
      const missing = missingCollateral(err);
      if (missing === undefined) throw err;
      collateralUrls = [...new Set([...collateralUrls, ...missing])];
    }
  }
  throw new Error("the verifier kept asking for collateral");
}

export default {
  // Cron Trigger: "* * * * *" (every 1 minute).
  // Writes KV only on a verified verdict; a failed cron leaves the previous
  // verdict in place until VERDICT_TTL_SECONDS expires.
  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(
      (async () => {
        await ensureWasm();
        const v = await attest(env);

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

    return fetch(upstream.toString(), {
      method: request.method,
      headers,
      body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
    });
  },
};
