// Vendor collateral the caller supplies, handed to the WASM verifier as the
// responses to the URLs it names. WASM does no network I/O, and neither AMD
// KDS nor Intel PCS sends CORS headers, so the caller fetches them.

import { bytesToBase64, utf8ToBytes } from "./base64.js";
import { fail } from "./errors.js";

/**
 * Intel PCS v4 collateral for a TDX quote. Nothing here is trusted on
 * transport: the verifier checks Intel's signatures on every item, that the
 * TCB Info is the TDX one for the quote's FMSPC, and that each item is
 * current. Pass the bodies verbatim: the signatures cover their exact bytes.
 */
export interface TdxCollateral {
  /** Body of `GET /tdx/certification/v4/tcb?fmspc=<fmspc>`. */
  tcbInfo: string | Uint8Array;
  /** PEM of that response's `TCB-Info-Issuer-Chain` header, URL-decoded. */
  tcbInfoIssuerChain: string;
  /** Body of `GET /tdx/certification/v4/qe/identity`. */
  qeIdentity: string | Uint8Array;
  /** PEM of that response's `SGX-Enclave-Identity-Issuer-Chain` header, URL-decoded. */
  qeIdentityIssuerChain: string;
  /**
   * Body of `GET /sgx/certification/v4/pckcrl?ca=platform|processor`, for the
   * CA that issued the quote's PCK certificate: DER bytes or a PEM string.
   */
  pckCrl: string | Uint8Array;
  /** PEM of that response's `SGX-PCK-CRL-Issuer-Chain` header, URL-decoded. */
  pckCrlIssuerChain: string;
  /** Intel SGX Root CA CRL: DER bytes or a PEM string. */
  rootCaCrl: string | Uint8Array;
}

/** A vendor response as the WASM verifier takes it. */
export interface HeldResponse {
  url: string;
  /** Standard base64 of the body. */
  body: string;
  issuer_chain?: string;
}

const TDX_FIELDS = [
  "tcbInfo",
  "tcbInfoIssuerChain",
  "qeIdentity",
  "qeIdentityIssuerChain",
  "pckCrl",
  "pckCrlIssuerChain",
  "rootCaCrl",
] as const;

/** Validate caller collateral before any evidence is read. */
export function validateCollateral(
  isSnp: boolean,
  isTdx: boolean,
  platform: string,
  snpCrl: Uint8Array | undefined,
  tdxCollateral: TdxCollateral | undefined,
): void {
  if (snpCrl !== undefined) {
    if (!isSnp) {
      fail(
        "invalid_request",
        `snpCrl requires an SNP platform (got ${JSON.stringify(platform)}): the AMD KDS CRL vouches for SNP endorsement keys only`,
      );
    }
    if (!(snpCrl instanceof Uint8Array) || snpCrl.length === 0) {
      fail("invalid_request", "snpCrl must be the non-empty DER bytes of the AMD KDS CRL");
    }
  }
  if (tdxCollateral === undefined) return;
  if (!isTdx) {
    fail(
      "invalid_request",
      `tdxCollateral requires a TDX platform (got ${JSON.stringify(platform)})`,
    );
  }
  if (tdxCollateral === null || typeof tdxCollateral !== "object") {
    fail("invalid_request", "tdxCollateral must be an object");
  }
  for (const field of TDX_FIELDS) {
    const v: unknown = tdxCollateral[field];
    if (!((typeof v === "string" || v instanceof Uint8Array) && v.length > 0)) {
      fail("invalid_request", `tdxCollateral.${field} must be a non-empty string or byte array`);
    }
  }
}

function base64(v: string | Uint8Array): string {
  return bytesToBase64(typeof v === "string" ? utf8ToBytes(v) : v);
}

/**
 * The caller's collateral as responses to the URLs the verifier `needed`,
 * matched by URL shape. A needed URL the caller supplied nothing for fails
 * with `collateral_required`: the verdict cannot be reached without it.
 */
export function heldCollateral(
  needed: string[],
  snpCrl: Uint8Array | undefined,
  tdx: TdxCollateral | undefined,
): HeldResponse[] {
  const held: HeldResponse[] = [];
  const missing: string[] = [];
  for (const url of needed) {
    const piece = responseFor(url, snpCrl, tdx);
    if (piece === undefined) missing.push(url);
    else held.push({ url, ...piece });
  }
  if (missing.length > 0) {
    fail(
      "collateral_required",
      `the verifier needs collateral the evidence does not carry and the policy does not supply: ${missing.join(", ")}`,
      { details: { missing } },
    );
  }
  return held;
}

function responseFor(
  url: string,
  snpCrl: Uint8Array | undefined,
  tdx: TdxCollateral | undefined,
): Omit<HeldResponse, "url"> | undefined {
  if (/^https:\/\/kdsintf\.amd\.com\/vcek\/v1\/[A-Za-z]+\/crl$/.test(url)) {
    return snpCrl && { body: bytesToBase64(snpCrl) };
  }
  if (tdx === undefined) return undefined;
  if (/\/tdx\/certification\/v4\/tcb\?fmspc=[0-9a-fA-F]{12}$/.test(url)) {
    return { body: base64(tdx.tcbInfo), issuer_chain: tdx.tcbInfoIssuerChain };
  }
  if (url.endsWith("/tdx/certification/v4/qe/identity")) {
    return { body: base64(tdx.qeIdentity), issuer_chain: tdx.qeIdentityIssuerChain };
  }
  if (/\/sgx\/certification\/v4\/pckcrl\?ca=(platform|processor)$/.test(url)) {
    return { body: base64(tdx.pckCrl), issuer_chain: tdx.pckCrlIssuerChain };
  }
  if (url.endsWith("/IntelSGXRootCA.der")) return { body: base64(tdx.rootCaCrl) };
  return undefined;
}
