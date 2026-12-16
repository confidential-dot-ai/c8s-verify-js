// Vendor collateral the caller supplies. The verifier does no network I/O,
// and neither AMD KDS nor Intel PCS sends CORS headers, so the caller
// fetches them.

import { fail } from "./errors.js"

/**
 * Intel PCS v4 collateral for a TDX quote. Nothing here is trusted on
 * transport: the verifier checks Intel's signatures on every item, that the
 * TCB Info is the TDX one for the quote's FMSPC, and that each item is
 * current. Pass the bodies verbatim: the signatures cover their exact bytes.
 */
export interface TdxCollateral {
  /** Body of `GET /tdx/certification/v4/tcb?fmspc=<fmspc>`. */
  tcbInfo: string | Uint8Array
  /** PEM of that response's `TCB-Info-Issuer-Chain` header, URL-decoded. */
  tcbInfoIssuerChain: string
  /** Body of `GET /tdx/certification/v4/qe/identity`. */
  qeIdentity: string | Uint8Array
  /** PEM of that response's `SGX-Enclave-Identity-Issuer-Chain` header, URL-decoded. */
  qeIdentityIssuerChain: string
  /**
   * Body of `GET /sgx/certification/v4/pckcrl?ca=platform|processor`, for the
   * CA that issued the quote's PCK certificate: DER bytes or a PEM string.
   */
  pckCrl: string | Uint8Array
  /** PEM of that response's `SGX-PCK-CRL-Issuer-Chain` header, URL-decoded. */
  pckCrlIssuerChain: string
  /** Intel SGX Root CA CRL: DER bytes or a PEM string. */
  rootCaCrl: string | Uint8Array
}

/** The vendor collateral a caller supplies. */
export interface CallerCollateral {
  /** AMD KDS VCEK CRL, DER. */
  snpCrl?: Uint8Array
  /** AMD KDS VLEK CRL, DER. */
  snpVlekCrl?: Uint8Array
  tdxCollateral?: TdxCollateral
}

const TDX_BODIES = ["tcbInfo", "qeIdentity", "pckCrl", "rootCaCrl"] as const
const TDX_CHAINS = ["tcbInfoIssuerChain", "qeIdentityIssuerChain", "pckCrlIssuerChain"] as const

function validateAmdCrl(
  name: string,
  crl: Uint8Array | undefined,
  isSnp: boolean,
  platform: string,
) {
  if (crl === undefined) {
    return
  }
  if (!isSnp) {
    fail(
      "invalid_request",
      `${name} requires an SNP platform (got ${JSON.stringify(platform)}): the AMD KDS CRL vouches for SNP endorsement keys only`,
    )
  }
  if (!(crl instanceof Uint8Array) || crl.length === 0) {
    fail("invalid_request", `${name} must be the non-empty DER bytes of the AMD KDS CRL`)
  }
}

/** Validate caller collateral before any evidence is read. */
export function validateCollateral(
  isSnp: boolean,
  isTdx: boolean,
  platform: string,
  c: CallerCollateral,
): void {
  validateAmdCrl("snpCrl", c.snpCrl, isSnp, platform)
  validateAmdCrl("snpVlekCrl", c.snpVlekCrl, isSnp, platform)
  const tdx = c.tdxCollateral
  if (tdx === undefined) {
    return
  }
  if (!isTdx) {
    fail(
      "invalid_request",
      `tdxCollateral requires a TDX platform (got ${JSON.stringify(platform)})`,
    )
  }
  if (tdx === null || typeof tdx !== "object") {
    fail("invalid_request", "tdxCollateral must be an object")
  }
  for (const field of TDX_BODIES) {
    const v: unknown = tdx[field]
    if (!((typeof v === "string" || v instanceof Uint8Array) && v.length > 0)) {
      fail("invalid_request", `tdxCollateral.${field} must be a non-empty string or byte array`)
    }
  }
  for (const field of TDX_CHAINS) {
    const v: unknown = tdx[field]
    if (!(typeof v === "string" && v.length > 0)) {
      fail("invalid_request", `tdxCollateral.${field} must be a non-empty PEM string`)
    }
  }
}
