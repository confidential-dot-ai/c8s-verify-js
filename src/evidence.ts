import { fail } from "./errors.js"
import type { SnpEvidence, TdxEvidence } from "./evidence-types.js"
import { verifyEvidence, type EvidenceResult, type VerifyEvidenceOptions } from "./verify.js"

const IMAGE_AND_REPORT = [
  "measurements",
  "expectedReportData",
  "initDataHash",
  "allowUnpinned",
] as const
const SNP = [
  ...IMAGE_AND_REPORT,
  "minTcb",
  "snpCrl",
  "snpVlekCrl",
  "generation",
  "hostDataBinding",
] as const
const TDX = [
  ...IMAGE_AND_REPORT,
  "tdxCollateral",
  "tdxTcbStatuses",
  "tdxImage",
  "expectedRtmr3",
  "rtmrs",
  "rtmr3Binding",
  "operatorPublicKeyPem",
  "measuredPolicies",
  "pinPolicies",
  "nonceBound",
] as const

type OptionsFor<K extends keyof VerifyEvidenceOptions> = Pick<VerifyEvidenceOptions, K> &
  Partial<Record<Exclude<keyof VerifyEvidenceOptions, K>, never>>

export type VerifySnpEvidenceOptions = OptionsFor<(typeof SNP)[number]>
export type VerifyTdxEvidenceOptions = OptionsFor<(typeof TDX)[number]>

function platformOptions(
  platform: "snp" | "tdx",
  allowed: readonly string[],
  options: VerifyEvidenceOptions,
): VerifyEvidenceOptions {
  if (!options || typeof options !== "object") {
    fail("invalid_request", "verification options are required")
  }
  const prototype: unknown = Object.getPrototypeOf(options)
  if (prototype !== Object.prototype && prototype !== null) {
    fail("invalid_request", "verification options must be a plain object")
  }
  for (const key of Reflect.ownKeys(options)) {
    if (typeof key !== "string" || !allowed.includes(key)) {
      fail("invalid_request", `${platform} verification does not accept ${String(key)}`)
    }
    const field = Object.getOwnPropertyDescriptor(options, key)
    if (!field?.enumerable || !("value" in field)) {
      fail("invalid_request", `${key} must be an enumerable data property`)
    }
  }
  const selected = { ...options, platform }
  if (selected.expectedReportData !== undefined) {
    if (!(selected.expectedReportData instanceof Uint8Array)) {
      fail("invalid_request", "expectedReportData must be a Uint8Array")
    }
    if (selected.expectedReportData.length === 0) {
      fail("invalid_request", "expectedReportData must not be empty")
    }
  }
  return selected
}

export async function verifySnpEvidence(
  evidence: SnpEvidence,
  options: VerifySnpEvidenceOptions,
): Promise<EvidenceResult> {
  return verifyEvidence(evidence, platformOptions("snp", SNP, options))
}

export async function verifyTdxEvidence(
  evidence: TdxEvidence,
  options: VerifyTdxEvidenceOptions,
): Promise<EvidenceResult> {
  return verifyEvidence(evidence, platformOptions("tdx", TDX, options))
}
