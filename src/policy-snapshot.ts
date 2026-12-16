import { resolveBinding, type Rtmr3Binding } from "./binding.js"
import type { TdxCollateral } from "./collateral.js"
import { C8sVerifyError, fail } from "./errors.js"
import { isUint8Array, snapshotBytes } from "./hardware.js"
import { requireTdxImage, type TdxImage } from "./manifest.js"
import { validateMeasuredPolicies } from "./rtmr3.js"
import type { SnpMinTcb, VerifyEvidenceOptions, VerifyPolicy } from "./verify.js"

type Copy = (value: unknown) => unknown

/** A private copy of `value`, its bytes moved off any caller or shared buffer. */
function copyBytes(value: unknown): unknown {
  if (isUint8Array(value)) {
    return new Uint8Array(value)
  }
  return structuredClone(value)
}

function copyByteList(value: unknown): unknown {
  if (Array.isArray(value)) {
    return Array.from(
      {
        length: value.length,
      },
      (_, i) => copyBytes(value[i]),
    )
  }
  return structuredClone(value)
}

/** Each entry read by index, so hidden or inherited entries survive and holes read as undefined. */
function copyStringList(value: unknown): unknown {
  if (Array.isArray(value)) {
    return Array.from(
      {
        length: value.length,
      },
      (_, i): unknown => value[i],
    )
  }
  return structuredClone(value)
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object"
}

function copyMinTcb(value: unknown): unknown {
  if (!isRecord(value)) {
    return structuredClone(value)
  }
  const { bootloader, tee, snp, microcode, fmc } = value as Partial<SnpMinTcb>
  return { bootloader, tee, snp, microcode, fmc }
}

/**
 * Own enumerable keys, undefined values included, plus any other register
 * 1-3 by name, each read once; malformed pins stay for the resolver to reject.
 */
function copyRtmrs(value: unknown): unknown {
  if (!isRecord(value) || Array.isArray(value)) {
    return value
  }
  const copy = Object.create(null) as Record<string, unknown>
  const own = Object.keys(value)
  for (const key of own) {
    copy[key] = value[key]
  }
  for (const key of ["1", "2", "3"]) {
    if (!own.includes(key)) {
      copyInheritedRegister(copy, value, key)
    }
  }
  return copy
}

function copyInheritedRegister(
  copy: Record<string, unknown>,
  rtmrs: Record<string, unknown>,
  key: string,
): void {
  if (key in rtmrs) {
    copy[key] = rtmrs[key]
  }
}

/** The image tuple's fields, read once and left for the verifier to validate in order. */
function copyTdxImage(value: unknown): unknown {
  if (!isRecord(value) || Array.isArray(value)) {
    return value
  }
  const { mrtd, rtmr1, rtmr2 } = value as Partial<TdxImage>
  return { mrtd, rtmr1, rtmr2 }
}

function copyRtmr3Binding(value: unknown): unknown {
  if (!isRecord(value)) {
    return structuredClone(value)
  }
  return resolveBinding("rtmr3Binding", value)
}

function copyHostDataBinding(value: unknown): unknown {
  if (!isRecord(value)) {
    return structuredClone(value)
  }
  const { anchor, anchorDigest, extends: extended, journal } = value as Rtmr3Binding
  return {
    anchor: copyBytes(anchor),
    anchorDigest,
    extends: extended,
    journal,
  }
}

function copyTdxCollateral(value: unknown): unknown {
  if (!isRecord(value)) {
    return structuredClone(value)
  }
  const c = value as Partial<TdxCollateral>
  return {
    tcbInfo: copyBytes(c.tcbInfo),
    tcbInfoIssuerChain: c.tcbInfoIssuerChain,
    qeIdentity: copyBytes(c.qeIdentity),
    qeIdentityIssuerChain: c.qeIdentityIssuerChain,
    pckCrl: copyBytes(c.pckCrl),
    pckCrlIssuerChain: c.pckCrlIssuerChain,
    rootCaCrl: copyBytes(c.rootCaCrl),
  }
}

const POLICY_KEYS: Record<keyof VerifyPolicy, Copy> = {
  measurements: copyStringList,
  platform: structuredClone,
  generation: structuredClone,
  requireFreshness: structuredClone,
  meshCaPem: structuredClone,
  allowlist: copyBytes,
  workloadName: structuredClone,
  at: structuredClone,
  expectedRtmr3: structuredClone,
  operatorPublicKeyPem: structuredClone,
  rtmrs: copyRtmrs,
  rtmr3Binding: copyRtmr3Binding,
  hostDataBinding: copyHostDataBinding,
  pinPolicies: copyByteList,
  initDataHash: structuredClone,
  sandboxId: structuredClone,
  tdxImage: (value) => requireTdxImage("tdxImage", value as TdxImage),
  routeDigests: structuredClone,
  minTcb: copyMinTcb,
  snpCrl: copyBytes,
  snpVlekCrl: copyBytes,
  tdxCollateral: copyTdxCollateral,
  tdxTcbStatuses: copyStringList,
}

const keep: Copy = (value) => value

type EvidenceSnapshot = Omit<VerifyEvidenceOptions, "measuredPolicies">

/** Report data is read first, so no later getter can rewrite the challenge before it is copied. */
const EVIDENCE_KEYS: Record<keyof EvidenceSnapshot, Copy> = {
  expectedReportData: (value) => snapshotBytes("the challenge", value as Uint8Array, 1, 64),
  generation: POLICY_KEYS.generation,
  measurements: POLICY_KEYS.measurements,
  platform: POLICY_KEYS.platform,
  expectedRtmr3: POLICY_KEYS.expectedRtmr3,
  operatorPublicKeyPem: POLICY_KEYS.operatorPublicKeyPem,
  rtmrs: POLICY_KEYS.rtmrs,
  rtmr3Binding: POLICY_KEYS.rtmr3Binding,
  hostDataBinding: POLICY_KEYS.hostDataBinding,
  pinPolicies: POLICY_KEYS.pinPolicies,
  initDataHash: POLICY_KEYS.initDataHash,
  nonceBound: keep,
  tdxImage: copyTdxImage,
  minTcb: POLICY_KEYS.minTcb,
  snpCrl: POLICY_KEYS.snpCrl,
  snpVlekCrl: POLICY_KEYS.snpVlekCrl,
  tdxCollateral: POLICY_KEYS.tdxCollateral,
  tdxTcbStatuses: POLICY_KEYS.tdxTcbStatuses,
}

function copyKey(
  options: Record<string, unknown>,
  key: string,
  copy: Copy,
  label: string,
): unknown {
  try {
    const value = options[key]
    if (value === undefined) {
      return undefined
    }
    return copy(value)
  } catch (cause) {
    if (cause instanceof C8sVerifyError) {
      throw cause
    }
    fail("invalid_request", `${label} ${key} could not be read`, {
      cause,
    })
  }
}

/** A private copy of `options` holding the keys of `copiers`, each read exactly once. */
function snapshotKeys<T extends object>(
  options: T,
  copiers: Record<keyof T & string, Copy>,
  label: string,
): T {
  const snapshot: Record<string, unknown> = {}
  for (const [key, copy] of Object.entries<Copy>(copiers)) {
    const value = copyKey(options as Record<string, unknown>, key, copy, label)
    if (value !== undefined) {
      snapshot[key] = value
    }
  }
  return snapshot as T
}

/**
 * A private copy of the caller's policy, each key read exactly once.
 * INVARIANT: a verification decides on this copy only, so a caller editing
 * its policy while verification is pending cannot change the outcome.
 */
export function snapshotPolicy(policy: VerifyPolicy): VerifyPolicy {
  if (!policy) {
    return policy
  }
  return snapshotKeys(policy, POLICY_KEYS, "verification policy")
}

/** {@link snapshotPolicy} for direct evidence verification options. */
export function snapshotEvidenceOptions(options: VerifyEvidenceOptions): EvidenceSnapshot {
  return snapshotKeys<EvidenceSnapshot>(options, EVIDENCE_KEYS, "verification options")
}

/** The caller's measured policy list, read once and only when an RTMR[3] pin needs it. */
export function readMeasuredPolicies(options: VerifyEvidenceOptions): string[] {
  const read = copyKey(
    options as Record<string, unknown>,
    "measuredPolicies",
    validateMeasuredPolicies,
    "verification options",
  )
  return (read as string[] | undefined) ?? []
}
