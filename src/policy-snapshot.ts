import { resolveBinding, type Rtmr3Binding } from "./binding.js"
import type { TdxCollateral } from "./collateral.js"
import { C8sVerifyError, fail } from "./errors.js"
import { isUint8Array } from "./hardware.js"
import { requireTdxImage, type TdxImage } from "./manifest.js"
import type { SnpMinTcb, VerifyPolicy } from "./verify.js"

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

/** Own enumerable keys plus registers 1-3 by name, each read once. */
function copyRtmrs(value: unknown): unknown {
  if (!isRecord(value) || Array.isArray(value)) {
    return structuredClone(value)
  }
  const copy: Record<string, unknown> = {}
  for (const key of new Set([...Object.keys(value), "1", "2", "3"])) {
    const pin = value[key]
    if (pin !== undefined) {
      copy[key] = structuredClone(pin)
    }
  }
  return copy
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
  measurements: structuredClone,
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
  tdxTcbStatuses: structuredClone,
}

function copyPolicyKey(policy: VerifyPolicy, key: keyof VerifyPolicy): unknown {
  try {
    const value: unknown = policy[key]
    if (value === undefined) {
      return undefined
    }
    const copy = POLICY_KEYS[key]
    return copy(value)
  } catch (cause) {
    if (cause instanceof C8sVerifyError) {
      throw cause
    }
    fail("invalid_request", `verification policy ${key} could not be read`, {
      cause,
    })
  }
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
  const snapshot: Record<string, unknown> = {}
  for (const key of Object.keys(POLICY_KEYS) as (keyof VerifyPolicy)[]) {
    const value = copyPolicyKey(policy, key)
    if (value !== undefined) {
      snapshot[key] = value
    }
  }
  return snapshot
}
