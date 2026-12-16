import wasm from "c8s-verify/wasm/attestation_wasm_bg.wasm";
import { createPublishedClient, initVerifier, type TdxCollateral } from "c8s-verify";
import { OPERATOR_KEYS_PEM, TA_IMAGES_JSON } from "./pins";

export interface Env {
  VERDICTS: KVNamespace;
  UPSTREAM_BASE_URL: string;   // e.g. "https://api.confidential.ai"
  VERDICT_TTL_SECONDS: string; // e.g. "300"
  FMSPC: string;               // e.g. "70a06d070000"
  PCK_CA?: string;             // "platform" or "processor" (default "platform")
}

interface CachedVerdict {
  verdict: string;
  trust_class: string;
  serving_leaf_sha256: string;
  at: number;
}

const KV_KEY = "c8s:verdict";
let wasmReady: Promise<void> | undefined;

function ensureWasm(): Promise<void> {
  return (wasmReady ??= initVerifier(wasm));
}

async function fetchIntelTdxCollateral(fmspc: string, pckCa: string): Promise<TdxCollateral> {
  const ca = pckCa === "processor" ? "processor" : "platform";
  const [tcbRes, qeRes, pckCrlRes, rootCrlRes] = await Promise.all([
    fetch(`https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=${fmspc}`),
    fetch("https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity"),
    fetch(`https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=${ca}&encoding=der`),
    fetch("https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"),
  ]);
  for (const res of [tcbRes, qeRes, pckCrlRes, rootCrlRes]) {
    if (!res.ok) throw new Error(`Intel PCS fetch failed: HTTP ${res.status}`);
  }
  const [tcbInfo, qeIdentity, pckCrlBuf, rootCrlBuf] = await Promise.all([
    tcbRes.text(),
    qeRes.text(),
    pckCrlRes.arrayBuffer(),
    rootCrlRes.arrayBuffer(),
  ]);
  return {
    tcbInfo,
    tcbInfoIssuerChain: decodeURIComponent(tcbRes.headers.get("TCB-Info-Issuer-Chain") ?? ""),
    qeIdentity,
    qeIdentityIssuerChain: decodeURIComponent(qeRes.headers.get("SGX-Enclave-Identity-Issuer-Chain") ?? ""),
    pckCrl: new Uint8Array(pckCrlBuf),
    pckCrlIssuerChain: decodeURIComponent(pckCrlRes.headers.get("SGX-PCK-CRL-Issuer-Chain") ?? ""),
    rootCaCrl: new Uint8Array(rootCrlBuf),
  };
}

export default {
  // Cron Trigger: "* * * * *" (every 1 minute).
  // Writes KV only on a verified verdict; a failed cron leaves the previous
  // verdict in place until VERDICT_TTL_SECONDS expires.
  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(
      (async () => {
        await ensureWasm();
        const tdxCollateral = await fetchIntelTdxCollateral(env.FMSPC, env.PCK_CA ?? "platform");
        const v = await createPublishedClient({
          baseUrl: env.UPSTREAM_BASE_URL,
          taImages: TA_IMAGES_JSON,
          operatorKeys: OPERATOR_KEYS_PEM,
          tdxCollateral,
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

  // Request-time gate: refuses with 503 if KV is missing, unparseable, or older
  // than VERDICT_TTL_SECONDS. Forwarded HTTPS traffic relies on Web PKI because
  // Workers fetch() cannot inspect the peer TLS certificate; use connect()
  // (attest-pq) if you need a cryptographically bound channel over fetch().
  async fetch(request: Request, env: Env): Promise<Response> {
    let raw: string | null;
    try {
      raw = await env.VERDICTS.get(KV_KEY);
    } catch {
      return Response.json({ error: "verdict_unavailable" }, { status: 503 });
    }
    if (!raw) {
      return Response.json({ error: "verdict_missing" }, { status: 503 });
    }
    let cached: CachedVerdict;
    try {
      cached = JSON.parse(raw) as CachedVerdict;
    } catch {
      return Response.json({ error: "verdict_invalid" }, { status: 503 });
    }
    const maxAgeSec = Number(env.VERDICT_TTL_SECONDS || "300");
    if (typeof cached.at !== "number" || (Date.now() - cached.at) / 1000 > maxAgeSec) {
      return Response.json({ error: "verdict_stale" }, { status: 503 });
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
