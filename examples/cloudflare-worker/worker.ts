import wasm from "c8s-verify/wasm/attestation_wasm_bg.wasm";
import { C8sClient, initVerifier, type TdxCollateral } from "c8s-verify";
import { OPERATOR_KEYS_PEM, TA_IMAGES_JSON } from "./pins";

export interface Env {
  VERDICTS: KVNamespace;
  UPSTREAM_BASE_URL: string;   // e.g. "https://api.confidential.ai"
  VERDICT_TTL_SECONDS: string; // e.g. "300"
  FMSPC: string;               // e.g. "70a06d070000"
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

async function fetchIntelTdxCollateral(fmspc: string): Promise<TdxCollateral> {
  const [tcbRes, qeRes, pckCrlRes, rootCrlRes] = await Promise.all([
    fetch(`https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=${fmspc}`),
    fetch("https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity"),
    fetch("https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform&encoding=der"),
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
  // Cron Trigger: "* * * * *" (every 1 minute)
  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(
      (async () => {
        await ensureWasm();
        const tdxCollateral = await fetchIntelTdxCollateral(env.FMSPC);
        const v = await new C8sClient({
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

  // Hot path: read KV, fail closed if missing/stale, forward normal fetch() with SSE streaming
  async fetch(request: Request, env: Env): Promise<Response> {
    const raw = await env.VERDICTS.get(KV_KEY);
    const maxAgeSec = Number(env.VERDICT_TTL_SECONDS || "300");
    if (!raw) {
      return Response.json({ error: "verdict_missing" }, { status: 503 });
    }
    const cached = JSON.parse(raw) as CachedVerdict;
    if ((Date.now() - cached.at) / 1000 > maxAgeSec) {
      return Response.json({ error: "verdict_stale" }, { status: 503 });
    }

    const url = new URL(request.url);
    const upstream = new URL(url.pathname + url.search, env.UPSTREAM_BASE_URL);
    const headers = new Headers(request.headers);
    headers.delete("host");

    return fetch(upstream.toString(), {
      method: request.method,
      headers,
      body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
    });
  },
};
