// Typed errors for the c8s-verify flow. Codes mirror the c8s error envelope
// (pkg/types/error_codes.go) where they overlap, plus client-side codes for
// checks the browser performs that the server never sees.

export type C8sErrorCode =
  | "invalid_request"
  | "nonce_mismatch"
  | "verification_failed"
  | "report_data_mismatch"
  | "measurement_denied"
  // A TDX measurement policy that is not platform-complete where completeness
  // is required: a deployment-class verdict rests entirely on the measurement
  // pins, and MRTD covers only the TDVF firmware — without the tdxImage tuple
  // (mrtd+rtmr1+rtmr2) the guest kernel and rootfs are unmeasured. Distinct
  // from invalid_request: the policy shape is fine, it is the combination of
  // platform and trust class that makes it insufficient, which is a verdict
  // decision rather than an input-validation one.
  | "measurement_incomplete"
  // An RTMR[1]/RTMR[2] image-tuple register check ran and failed — either the
  // register differs from the pin, or the verified claims carry no well-formed
  // value to compare (absent/malformed claims fail closed, never pass). Same
  // shape as rtmr3_denied, which stays separate: RTMR[3] pins the runtime
  // operator-key/workload chain (deployment identity), while RTMR[1]/[2] pin
  // the guest image, and a caller telling "wrong image" from "wrong
  // deployment" needs the codes to differ.
  | "rtmr_denied"
  | "rtmr3_denied"
  // The verified SNP reported TCB is below the pinned minimum (minTcb): a
  // genuine report from genuine silicon, running platform firmware older than
  // the policy floor. Distinct from measurement_denied — the image is fine,
  // the platform security level is not.
  | "tcb_denied"
  // The revocation collateral check ran and rejected: a certificate in the
  // endorsement chain (SNP: the VEK's ASK/ASVK; TDX: the PCK chain) is
  // revoked, or a piece of collateral is outside its thisUpdate..nextUpdate
  // window (no grace), or below its version floor. Collateral that is not
  // the vendor's fails as verification_failed. details.failures names the
  // rules broken.
  | "collateral_denied"
  // The verifier needs collateral the caller did not supply (snpCrl,
  // snpVlekCrl, tdxCollateral); details.missing lists the vendor URLs.
  | "collateral_required"
  | "invalid_cert"
  | "cert_chain"
  | "identity_binding"
  | "key_binding"
  // A key record a sender may not use: it expires further ahead than a record
  // lasts, the clock is not a finite number, or a required signature is
  // missing or does not verify. details.reason: "lifetime", "clock",
  // "unsigned" or "signature".
  | "key_record_denied"
  | "channel_error"
  // Matched-workload policy: enforcing a workload/allowlist pin against the
  // stamp on the chain-verified mesh leaf. "_denied" means a check ran and
  // failed; "_not_attested" means the leaf never carried the stamp, which is
  // an upgrade/lifecycle state (an unstamped leaf is issued mid-lifecycle by
  // design) rather than forged data — conflating them would send an operator
  // hunting a breach when the pod is simply not yet named.
  | "workload_not_attested"
  // A stamp is present but is not the one canonical v1 encoding, or violates
  // the name/version/digest grammar. Distinct from absence: a verifier must
  // not read damage as "not stamped", and an unpinned diagnostic may report
  // only that an unparseable extension exists, never any field from it.
  | "workload_invalid"
  // The stamped name is not the pinned workloadName. Everything about the
  // stamp is genuine and CA-vouched; it names a different workload.
  | "workload_denied"
  // The stamped name does not resolve in the pinned allowlist document. The
  // digest check normally catches skew first, so reaching this means a
  // document that hashes right yet omits the entry — never acceptable.
  | "workload_unresolved"
  // The stamped allowlist digest is not SHA-256 of the pinned canonical
  // bytes: the TA decided the match under a different policy document than the
  // one the caller holds.
  | "allowlist_denied"
  // The response binds a route digest outside the pinned routeDigests set,
  // or other than the digest of the operator-signed manifest the router
  // publishes: the router applied a manifest other than the ones the caller
  // accepts. details: expected (hex digests accepted), got (hex digest bound).
  | "route_denied"
  // Operator-key route checks (routeOperatorKeys). "_unavailable": the route
  // publication could not be fetched (network, 404 when publication is off,
  // any other status). "_invalid": the body exceeds 4 MiB or is not a
  // well-formed envelope. "_denied": the envelope does not verify under the
  // operator keys, or the rollback floor refuses the attested manifest
  // (details.reason "below_floor" or "revision_conflict").
  | "route_manifest_unavailable"
  | "route_manifest_invalid"
  | "route_manifest_denied"
  // Session.fetch refused a request the attested manifest routes to no
  // backend; the router would answer it 404.
  | "route_unmatched"
  // pinPolicies judged the node's measured policy history. "_absent": no
  // policy replayed against RTMR[3], so a node that does not measure proves
  // nothing about what it enforced. "_not_pinned": a replayed entry, or the
  // policy the leaf was issued under, is not pinned (details.digest).
  | "policy_history_absent"
  | "policy_history_not_pinned"
  // C8sClient.connect got a "partial" verdict without allowPartial
  // (details.notProven).
  | "policy_history_unproven"
  // The evidence commits an init-data digest other than initDataHash.
  | "init_data_denied"
  // sandboxId is set but the chain-verified mesh leaf names another pod
  // sandbox, names none, or carries a malformed sandbox-ID extension.
  | "sandbox_denied"
  // taImages: the chain or the Trust Authority's mesh CA evidence the router
  // publishes could not be read, does not verify, or pins no router check.
  | "published_denied"
  | "unsupported"

export interface C8sErrorOptions {
  cause?: unknown
  details?: Record<string, unknown>
}

export class C8sVerifyError extends Error {
  readonly code: C8sErrorCode
  readonly details: Record<string, unknown>

  constructor(code: C8sErrorCode, message: string, opts: C8sErrorOptions = {}) {
    super(
      message,
      opts.cause !== undefined
        ? {
            cause: opts.cause,
          }
        : undefined,
    )
    this.name = "C8sVerifyError"
    this.code = code
    this.details = opts.details ?? {}
  }
}

/**
 * Helper to throw a typed error in one expression.
 */
export function fail(code: C8sErrorCode, message: string, opts?: C8sErrorOptions): never {
  throw new C8sVerifyError(code, message, opts)
}

/**
 * Format an untrusted wire value for an error message: JSON-quoted and
 * truncated to at most `maxChars` characters so control characters and
 * oversized strings stay bounded in logs and errors.
 */
export function quoteWire(value: unknown, maxChars = 128): string {
  if (typeof value === "string") {
    const truncated = value.length > maxChars
    const quoted = JSON.stringify(truncated ? value.slice(0, maxChars) : value)
    if (!truncated && quoted.length <= maxChars + 2) {
      return quoted
    }
    let end = Math.min(quoted.length - 1, maxChars)
    let backslashes = 0
    for (let i = end - 1; i >= 1 && quoted[i] === "\\"; i--) {
      backslashes++
    }
    if (backslashes % 2 === 1) {
      end--
    }
    return `${quoted.slice(0, end)}…"`
  }
  if (value === null || typeof value === "boolean" || typeof value === "number") {
    return String(value)
  }
  return Array.isArray(value) ? "<array>" : `<${typeof value}>`
}
