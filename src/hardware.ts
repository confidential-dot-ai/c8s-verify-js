// The boundary to the hardware verifier: the client's pins as one typed
// request for the expected platform, and the verifier's answers as
// c8s-verify errors.

import {
  verifyHardware,
  type AcceptedTcbStatus,
  type CollateralUsed,
  type HardwareRequest,
  type HardwareResult,
  type LaunchPin,
  type Platform,
  type Rtmr3Binding,
  type SnpCollateral,
  type SnpTcb,
  type TdxCollateral as IntelRecords,
  type VerifyHardware,
} from "@confidential.ai/attestation-js"
import { utf8ToBytes } from "./base64.js"
import { C8sVerifyError, fail } from "./errors.js"
import type { CallerCollateral, TdxCollateral } from "./collateral.js"
import type { Evidence } from "./evidence-types.js"
import { failOmittedChecks, rejectWith, verifierFailure } from "./hardware-failure.js"
import type { RtmrPins } from "./pins.js"
import type { TdxTcbStatus } from "./tdx-tcb.js"

export type { HardwareResult, VerifyHardware }

/** The reported SEV-SNP TCB, or the TDX TEE TCB SVN (hex). */
export type TcbClaim = ({ type: "Snp" } & SnpTcb) | { type: "Tdx"; tcb_svn: string }

/** The authenticated measurements and platform facts of verified evidence. */
export interface HardwareClaims {
  launch_digest: string
  report_data: string
  signed_data: string
  init_data: string
  tcb: TcbClaim
  platform_data: Readonly<Record<string, unknown>>
}

type AmdGeneration = NonNullable<SnpCollateral["generation"]>

const AMD_GENERATIONS: ReadonlyMap<string, AmdGeneration> = new Map([
  ["milan", "Milan"],
  ["genoa", "Genoa"],
  ["turin", "Turin"],
])

/** The claims of `result` under their attestation-rs names. */
export function hardwareClaims(result: HardwareResult): HardwareClaims {
  const { launchDigest, reportData, signedData, initData, platformData } = result.claims
  return {
    launch_digest: launchDigest,
    report_data: reportData,
    signed_data: signedData,
    init_data: initData,
    tcb: tcbClaim(result),
    platform_data: platformData,
  }
}

function tcbClaim(result: HardwareResult): TcbClaim {
  if ("reportedTcb" in result) {
    return {
      type: "Snp",
      ...result.reportedTcb,
    }
  }
  return {
    type: "Tdx",
    tcb_svn: result.tcbSvn,
  }
}

// Kept out of the public API so a C8sClient cannot be made to skip the quote.
const clientVerifiers = new WeakMap<object, VerifyHardware>()

/** Make `client` verify hardware evidence with `verify`. Tests only. */
export function injectVerifier<T extends object>(client: T, verify: VerifyHardware): T {
  clientVerifiers.set(client, verify)
  return client
}

/** The hardware verifier `client` uses: an injected one, else the package's. */
export function verifierOf(client: object): VerifyHardware {
  return clientVerifiers.get(client) ?? verifyHardware
}

/** What the hardware verifier is asked to enforce. */
export interface HardwarePolicy extends CallerCollateral {
  platform: string
  evidence: Evidence
  /** The freshness anchor to enforce, when enforced. */
  reportData?: Uint8Array
  initData?: Uint8Array
  /** Accepted launch digests (lowercase hex); empty accepts any. */
  measurements: string[]
  /** RTMR pins (lowercase hex) compared exactly. */
  rtmrs: RtmrPins
  minTcb?: SnpTcb
  tcbStatuses?: readonly TdxTcbStatus[]
  /** The SEV-SNP generation, declared or pinned, the VEK chain must be AMD's for. */
  generation?: string
  rtmr3Pin?: Rtmr3Binding
  hostDataPin?: LaunchPin
}

type RequestFor<P extends Platform> = Extract<HardwareRequest, { platform: P }>

/** A request for the expected platform and the checks its result must list. */
interface PreparedRequest {
  request: HardwareRequest
  checks: string[]
}

/**
 * Verify the evidence with every pin in `policy` in the request, then check
 * the result lists each of them: a check the verifier did not report fails
 * closed, so a pin it ignored can never read as a pin that held.
 */
export async function verifyHardwareWith(
  verify: VerifyHardware,
  policy: HardwarePolicy,
): Promise<HardwareResult> {
  policy = {
    ...policy,
    reportData: snapshotBytes("the challenge", policy.reportData, 1, 64),
    initData: snapshotBytes("initDataHash", policy.initData, 32, 32),
  }
  const { request, checks } = prepareRequest(policy)
  let result: HardwareResult
  try {
    result = await verify(request)
  } catch (e) {
    if (e instanceof C8sVerifyError) {
      throw e
    }
    verifierFailure(e, policy)
  }
  if (result.platform !== policy.platform) {
    fail("verification_failed", `unexpected platform ${result.platform}, want ${policy.platform}`)
  }
  const listed: readonly string[] = Array.isArray(result.checks) ? result.checks : []
  const unchecked = checks.filter((check) => !listed.includes(check))
  if (unchecked.length > 0) {
    failOmittedChecks(unchecked, policy)
  }
  // Every platform needs revocation data current at the point of use.
  const outdated = outdatedCollateral(result.collateral)
  if (outdated.length > 0) {
    rejectWith(
      {
        failures: outdated,
      },
      policy,
    )
  }
  checkGeneration(result, policy.generation)
  return result
}

// The intrinsic getters read a typed array's internal slots in any realm.
const TypedArray = Object.getPrototypeOf(Uint8Array.prototype) as object

/** Whether `value` is a Uint8Array from any realm. */
export function isUint8Array(value: unknown): value is Uint8Array {
  return Reflect.get(TypedArray, Symbol.toStringTag, value) === "Uint8Array"
}

/**
 * A copy of caller bytes taken before verification starts, so writes or a
 * transfer while it is pending change nothing it reports. Bytes from any realm
 * qualify; anything else passes through for the verifier to reject.
 */
export function snapshotBytes(
  name: string,
  bytes: Uint8Array | undefined,
  min: number,
  max: number,
): Uint8Array | undefined {
  if (!isUint8Array(bytes)) {
    return bytes
  }
  const length = Reflect.get(TypedArray, "byteLength", bytes) as number
  if (length < min || length > max) {
    fail("invalid_request", `${name} must be ${min} to ${max} bytes, got ${length}`)
  }
  return new Uint8Array(bytes)
}

/** The one place the expected platform selects a request shape. */
function prepareRequest(p: HardwarePolicy): PreparedRequest {
  switch (p.platform) {
    case "snp":
      refuseTdxPins(p)
      return {
        request: {
          platform: "snp",
          evidence: wireEvidence<"snp">(p.evidence),
          requirements: { ...snpRequirements(p), ...hostDataRequirement(p) },
          collateral: amdRecords(p),
        },
        checks: snpChecks(p),
      }
    case "az-snp":
      refuseTdxPins(p)
      refuseForeignPins(p.platform, {
        generation: p.generation,
        hostDataPin: p.hostDataPin,
      })
      return {
        request: {
          platform: "az-snp",
          evidence: wireEvidence<"az-snp">(p.evidence),
          requirements: { ...snpRequirements(p), ...initDataRequirement(p) },
          collateral: amdRecords(p),
        },
        checks: snpChecks(p),
      }
    case "tdx":
      refuseSnpPins(p)
      refuseForeignPins(p.platform, {
        generation: p.generation,
      })
      return {
        request: {
          platform: "tdx",
          evidence: wireEvidence<"tdx">(withoutUndefinedEventLog(p.evidence)),
          requirements: tdxRequirements(p),
          ...intelCollateral(p.tdxCollateral),
        },
        checks: tdxChecks(p),
      }
    case "az-tdx":
      refuseSnpPins(p)
      refuseForeignPins(p.platform, {
        generation: p.generation,
      })
      return {
        request: {
          platform: "az-tdx",
          evidence: wireEvidence<"az-tdx">(p.evidence),
          requirements: tdxRequirements(p),
          ...intelCollateral(p.tdxCollateral),
        },
        checks: tdxChecks(p),
      }
  }
  fail("invalid_request", `unsupported platform ${JSON.stringify(p.platform)}`)
}

/** Refuse TDX-only pins: an SNP request cannot carry them. */
function refuseTdxPins(p: HardwarePolicy): void {
  refuseForeignPins(p.platform, {
    "rtmrs[1]": p.rtmrs[1],
    "rtmrs[2]": p.rtmrs[2],
    "rtmrs[3]": p.rtmrs[3],
    rtmr3Pin: p.rtmr3Pin,
    tcbStatuses: p.tcbStatuses,
  })
}

/** Refuse SNP-only pins: a TDX request cannot carry them. */
function refuseSnpPins(p: HardwarePolicy): void {
  refuseForeignPins(p.platform, {
    minTcb: p.minTcb,
    hostDataPin: p.hostDataPin,
  })
}

/** Fail before the verifier runs if any of `pins` is set, so none goes unchecked. */
function refuseForeignPins(platform: string, pins: Record<string, unknown>): void {
  const set = Object.keys(pins).filter((name) => pins[name] !== undefined)
  if (set.length > 0) {
    fail(
      "invalid_request",
      `${platform} does not enforce ${set.join(", ")}: they pin another platform`,
    )
  }
}

/** Untrusted evidence, typed as the expected platform's; the verifier parses it. */
function wireEvidence<P extends Platform>(evidence: Evidence): RequestFor<P>["evidence"] {
  return evidence as RequestFor<P>["evidence"]
}

/**
 * `evidence` without an explicitly undefined `cc_eventlog`, which the verifier
 * refuses as a value; every other property keeps its descriptor for the
 * verifier's own checks.
 */
function withoutUndefinedEventLog(evidence: Evidence): Evidence {
  try {
    if (!hasUndefinedEventLog(evidence)) {
      return evidence
    }
    const own = Object.getOwnPropertyDescriptors(evidence)
    delete own.cc_eventlog
    return Object.create(Object.getPrototypeOf(evidence) as object | null, own) as Evidence
  } catch {
    return evidence
  }
}

/** Whether non-array `evidence` has an own `cc_eventlog` data property holding undefined. */
function hasUndefinedEventLog(evidence: Evidence): boolean {
  if (Array.isArray(evidence)) {
    return false
  }
  const eventLog = Object.getOwnPropertyDescriptor(evidence, "cc_eventlog")
  return eventLog !== undefined && "value" in eventLog && eventLog.value === undefined
}

function sharedRequirements(p: HardwarePolicy) {
  return {
    ...(p.reportData !== undefined
      ? {
          challenge: p.reportData,
        }
      : {}),
    ...(p.measurements.length > 0
      ? {
          measurements: [...p.measurements] as [string, ...string[]],
        }
      : {}),
  }
}

function snpRequirements(p: HardwarePolicy) {
  return {
    ...sharedRequirements(p),
    ...(p.minTcb !== undefined
      ? {
          minTcb: tcbFloor(p.minTcb),
        }
      : {}),
  }
}

function initDataRequirement(p: HardwarePolicy) {
  return p.initData !== undefined
    ? {
        initDataHash: p.initData,
      }
    : {}
}

function hostDataRequirement(p: HardwarePolicy) {
  if (p.hostDataPin === undefined) {
    return initDataRequirement(p)
  }
  if (p.initData !== undefined) {
    fail("invalid_request", "hostDataBinding excludes initDataHash: both pin HOSTDATA")
  }
  return {
    hostDataBinding: p.hostDataPin,
  }
}

function register3Requirement(p: HardwarePolicy) {
  const rtmr3 = p.rtmrs[3]
  if (p.rtmr3Pin === undefined) {
    return rtmr3 !== undefined ? { rtmr3 } : {}
  }
  if (rtmr3 !== undefined) {
    fail(
      "invalid_request",
      "rtmr3Binding excludes expectedRtmr3, operatorPublicKeyPem and rtmrs[3]: they pin the same register",
    )
  }
  return {
    rtmr3Binding: p.rtmr3Pin,
  }
}

function tdxRequirements(p: HardwarePolicy): RequestFor<"tdx">["requirements"] {
  const { 1: rtmr1, 2: rtmr2 } = p.rtmrs
  return {
    ...sharedRequirements(p),
    ...initDataRequirement(p),
    ...(p.tcbStatuses !== undefined
      ? {
          acceptedTcbStatuses: [...p.tcbStatuses] as [AcceptedTcbStatus, ...AcceptedTcbStatus[]],
        }
      : {}),
    ...(rtmr1 !== undefined ? { rtmr1 } : {}),
    ...(rtmr2 !== undefined ? { rtmr2 } : {}),
    ...register3Requirement(p),
  }
}

function amdRecords(p: HardwarePolicy): SnpCollateral {
  return {
    ...(p.snpCrl !== undefined
      ? {
          snpCrl: p.snpCrl,
        }
      : {}),
    ...(p.snpVlekCrl !== undefined
      ? {
          snpVlekCrl: p.snpVlekCrl,
        }
      : {}),
    ...(p.generation !== undefined
      ? {
          generation: amdGeneration(p.generation),
        }
      : {}),
  }
}

/** AMD's name for a declared or pinned SNP generation. */
function amdGeneration(generation: string): AmdGeneration {
  const amd = AMD_GENERATIONS.get(generation.toLowerCase())
  if (amd === undefined) {
    fail("invalid_request", `unknown SNP generation ${JSON.stringify(generation)}`)
  }
  return amd
}

function intelCollateral(c: TdxCollateral | undefined): { collateral?: IntelRecords } {
  if (c === undefined) {
    return {}
  }
  const bytes = (body: string | Uint8Array) => (typeof body === "string" ? utf8ToBytes(body) : body)
  return {
    collateral: {
      tcbInfo: bytes(c.tcbInfo),
      tcbInfoIssuerChain: c.tcbInfoIssuerChain,
      qeIdentity: bytes(c.qeIdentity),
      qeIdentityIssuerChain: c.qeIdentityIssuerChain,
      pckCrl: bytes(c.pckCrl),
      pckCrlIssuerChain: c.pckCrlIssuerChain,
      rootCaCrl: bytes(c.rootCaCrl),
    },
  }
}

function tcbFloor({ bootloader, tee, snp, microcode, fmc }: SnpTcb): SnpTcb {
  return { bootloader, tee, snp, microcode, ...(fmc === undefined ? {} : { fmc }) }
}

/** The checks an SNP result must list for `p`. */
function snpChecks(p: HardwarePolicy): string[] {
  const checks = ["crl_ok"]
  if (p.reportData !== undefined) {
    checks.push("report_data_match")
  }
  if (p.initData !== undefined) {
    // Azure uses the same check name for the signed PCR 8 binding.
    checks.push("host_data_match")
  }
  if (p.measurements.length > 0) {
    checks.push("launch_digest_match")
  }
  if (p.minTcb !== undefined) {
    checks.push("min_tcb_met")
  }
  if (p.hostDataPin !== undefined) {
    checks.push("host_data_binding_match")
  }
  return checks
}

/** The checks a TDX result must list for `p`. */
function tdxChecks(p: HardwarePolicy): string[] {
  const checks = ["crl_ok", "tcb_status_accepted"]
  if (p.reportData !== undefined) {
    checks.push("report_data_match")
  }
  if (p.initData !== undefined) {
    checks.push("init_data_match")
  }
  if (p.measurements.length > 0) {
    checks.push("mrtd_match")
  }
  for (const i of [1, 2, 3] as const) {
    if (p.rtmrs[i] !== undefined) {
      checks.push(`rtmr_match[${i}]`)
    }
  }
  if (p.rtmr3Pin !== undefined) {
    checks.push("rtmr3_binding_match")
  }
  return checks
}

/**
 * The collateral the result used outside its validity window. A result that
 * lists no collateral fails too: every route needs some.
 */
function outdatedCollateral(used: unknown): string[] {
  const records = Array.isArray(used) ? (used as readonly Partial<CollateralUsed>[]) : []
  if (records.length === 0) {
    return ["collateral none listed"]
  }
  return records
    .filter((record) => !isCurrent(record))
    .map((record) => `collateral ${String(record?.name)} not current`)
}

/** Whether the verifier marked `record` both current and not stale. */
function isCurrent(record: Partial<CollateralUsed> | undefined): boolean {
  const expiry = record?.nextUpdateUnixSeconds
  return (
    record?.current === true &&
    record.stale === false &&
    typeof expiry === "number" &&
    Number.isSafeInteger(expiry) &&
    Math.floor(Date.now() / 1000) <= expiry
  )
}

/** Require the VEK chain the verifier used to be AMD's for `generation`. */
function checkGeneration(result: HardwareResult, generation: string | undefined): void {
  if (generation === undefined) {
    return
  }
  const used = "generation" in result ? result.generation : undefined
  if (used?.toLowerCase() !== generation.toLowerCase()) {
    fail(
      "verification_failed",
      `the verifier did not check the VEK against AMD's ${generation} chain, the declared or pinned generation`,
      {
        details: { generation, used },
      },
    )
  }
}
