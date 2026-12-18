// Intel PCS collateral for the TDX verifier, shared by worker.ts and refresh-key.ts.
// Imports nothing, so tests can drive it directly from the source tree.

/** Matches `TdxCollateral` from `@confidential.ai/c8s-verify`. */
export interface TdxCollateral {
  tcbInfo: string;
  tcbInfoIssuerChain: string;
  qeIdentity: string;
  qeIdentityIssuerChain: string;
  pckCrl: Uint8Array;
  pckCrlIssuerChain: string;
  rootCaCrl: Uint8Array;
}

/** How long the four requests may take. */
const TIMEOUT_MS = 15_000;
const FMSPC_HEX = /^[0-9a-f]{12}$/i;
const PCK_CAS = new Set(["platform", "processor"]);

export async function fetchIntelTdxCollateral(fmspc: string, pckCa: string): Promise<TdxCollateral> {
  if (!FMSPC_HEX.test(fmspc)) {
    throw new Error("config_invalid: FMSPC must be 12 hex characters");
  }
  if (!PCK_CAS.has(pckCa)) {
    throw new Error('config_invalid: PCK_CA must be "platform" or "processor"');
  }
  const normalizedFmspc = fmspc.toLowerCase();
  // "manual", which Workers take without a compatibility flag: a redirect is not followed, and fails as not ok.
  const init: RequestInit = { redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS) };
  const [tcbRes, qeRes, pckCrlRes, rootCrlRes] = await Promise.all([
    fetch(`https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=${normalizedFmspc}`, init),
    fetch("https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity", init),
    fetch(`https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=${pckCa}&encoding=der`, init),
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
