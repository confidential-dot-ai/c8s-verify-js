import { fail } from "./errors.js"
import type { VerifyPolicy } from "./verify.js"

const POLICY_KEYS: Record<keyof VerifyPolicy, true> = {
  measurements: true,
  platform: true,
  generation: true,
  requireFreshness: true,
  meshCaPem: true,
  allowlist: true,
  workloadName: true,
  at: true,
  expectedRtmr3: true,
  operatorPublicKeyPem: true,
  rtmrs: true,
  rtmr3Binding: true,
  hostDataBinding: true,
  pinPolicies: true,
  initDataHash: true,
  sandboxId: true,
  tdxImage: true,
  routeDigests: true,
  minTcb: true,
  snpCrl: true,
  snpVlekCrl: true,
  tdxCollateral: true,
  tdxTcbStatuses: true,
}

function copyPolicyKey(policy: VerifyPolicy, key: keyof VerifyPolicy): unknown {
  try {
    return structuredClone(policy[key])
  } catch (cause) {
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
