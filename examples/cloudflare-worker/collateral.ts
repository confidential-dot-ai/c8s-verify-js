// Intel PCS collateral for the TDX verifier, shared by worker.ts and refresh-session.ts.

import type { TdxCollateral } from "@confidential.ai/c8s-verify";

/** How long the four requests may take. */
const TIMEOUT_MS = 15_000;

export async function fetchIntelTdxCollateral(fmspc: string, pckCa: string): Promise<TdxCollateral> {
  const ca = pckCa === "processor" ? "processor" : "platform";
  // "manual", which Workers take without a compatibility flag: a redirect is not followed, and fails as not ok.
  const init: RequestInit = { redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS) };
  const [tcbRes, qeRes, pckCrlRes, rootCrlRes] = await Promise.all([
    fetch(`https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=${fmspc}`, init),
    fetch("https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity", init),
    fetch(`https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=${ca}&encoding=der`, init),
    fetch("https://certificates.trustedservices.intel.com/IntelSGXRootCA.der", init),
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
