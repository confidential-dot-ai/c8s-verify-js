import { fail } from "./errors.js"
import { isUint8Array } from "./hardware.js"
import type { AzSnpEvidence, AzTdxEvidence, SnpEvidence, TdxEvidence } from "./evidence-types.js"
import { verifyEvidence, type EvidenceResult, type VerifyEvidenceOptions } from "./verify.js"

const IMAGE_AND_REPORT = ["measurements", "expectedReportData", "initDataHash"] as const
const AZURE_SNP = [...IMAGE_AND_REPORT, "minTcb", "snpCrl", "snpVlekCrl"] as const
const SNP = [...AZURE_SNP, "generation", "hostDataBinding"] as const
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

export type AzureSnpEvidence = Required<Omit<AzSnpEvidence, "version">> & { version: number }
export type AzureTdxEvidence = Required<AzTdxEvidence>

export type VerifySnpEvidenceOptions = OptionsFor<(typeof SNP)[number]>
export type VerifyAzureSnpEvidenceOptions = OptionsFor<(typeof AZURE_SNP)[number]>
export type VerifyTdxEvidenceOptions = OptionsFor<(typeof TDX)[number]>

function platformOptions(
  platform: "snp" | "az-snp" | "tdx" | "az-tdx",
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
  if (selected.expectedReportData !== undefined && !isUint8Array(selected.expectedReportData)) {
    fail("invalid_request", "expectedReportData must be a Uint8Array")
  }
  return selected
}

export async function verifySnpEvidence(
  evidence: SnpEvidence,
  options: VerifySnpEvidenceOptions,
): Promise<EvidenceResult> {
  if (evidence && typeof evidence === "object" && "hcl_report" in evidence) {
    fail("invalid_request", "use verifyAzureSnpEvidence for Azure evidence")
  }
  return verifyEvidence(evidence, platformOptions("snp", SNP, options))
}

export async function verifyAzureSnpEvidence(
  evidence: AzureSnpEvidence,
  options: VerifyAzureSnpEvidenceOptions,
): Promise<EvidenceResult> {
  return verifyEvidence(evidence, platformOptions("az-snp", AZURE_SNP, options))
}

export async function verifyTdxEvidence(
  evidence: TdxEvidence,
  options: VerifyTdxEvidenceOptions,
): Promise<EvidenceResult> {
  return verifyEvidence(evidence, platformOptions("tdx", TDX, options))
}

export async function verifyAzureTdxEvidence(
  evidence: AzureTdxEvidence,
  options: VerifyTdxEvidenceOptions,
): Promise<EvidenceResult> {
  return verifyEvidence(evidence, platformOptions("az-tdx", TDX, options))
}
