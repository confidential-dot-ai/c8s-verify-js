// Intel PCS collateral for the TDX verifier, shared by worker.ts and refresh-session.ts.

import type { TdxCollateral } from "@confidential.ai/c8s-verify";

export async function fetchIntelTdxCollateral(fmspc: string, pckCa: string): Promise<TdxCollateral> {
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
