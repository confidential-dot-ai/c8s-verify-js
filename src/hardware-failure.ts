// The hardware verifier's answers as c8s-verify errors: each broken rule
// fails with the code of the most significant one.

import type { HardwareFailure } from "@confidential.ai/attestation-js"
import { bytesToHex } from "./base64.js"
import { fail, type C8sErrorCode } from "./errors.js"
import type { HardwarePolicy } from "./hardware.js"

type Rejection = Extract<HardwareFailure, { kind: "policy_rejected" }>
type MissingCollateral = Extract<HardwareFailure, { kind: "collateral_required" }>

/** What a verifier rejection may carry, read from an untrusted throw. */
type VerifierFailure = { kind?: unknown } & Partial<Omit<Rejection, "kind">> &
  Partial<Omit<MissingCollateral, "kind">>

/** The rules a result or rejection broke, and what the evidence showed. */
export interface BrokenRules {
  failures: string[]
  firmware?: Rejection["firmware"]
  observed?: Rejection["observed"]
}

/** Map a verifier rejection to its typed failure. */
export function verifierFailure(e: unknown, policy: HardwarePolicy): never {
  const failure = (e ?? {}) as VerifierFailure
  const message = messageOf(e)
  if (failure.kind === "policy_rejected") {
    rejectWith(brokenRules(failure), policy, e)
  }
  if (failure.kind === "collateral_required") {
    fail("collateral_required", `the verifier lacks collateral: ${message}`, {
      details: Array.isArray(failure.missing)
        ? {
            missing: failure.missing.map(String),
          }
        : {},
      cause: e,
    })
  }
  if (failure.kind === "invalid_request") {
    fail("invalid_request", `the verifier refused the request: ${message}`, {
      cause: e,
    })
  }
  fail("verification_failed", `hardware attestation failed: ${message}`, {
    cause: e,
  })
}

function messageOf(e: unknown): string {
  return String((e as { message?: unknown })?.message ?? e)
}

/** The rules a policy rejection names, with the expired record named as a collateral rule. */
function brokenRules(failure: VerifierFailure): BrokenRules {
  const failures = Array.isArray(failure.failures) ? failure.failures.map(String) : []
  if (Array.isArray(failure.expired) && failure.expired.length > 0) {
    const index = failures.indexOf("collateral expired")
    if (index >= 0) {
      failures.splice(index, 1)
    }
    for (const name of failure.expired) {
      failures.push(`collateral ${String(name)}`)
    }
  }
  if (failure.belowFloor) {
    failures.push(`collateral ${failure.belowFloor}`)
  }
  return {
    failures,
    firmware: failure.firmware,
    observed: failure.observed,
  }
}

type Denial = [code: C8sErrorCode, message: string, details?: Record<string, unknown>]

/** The failure each client rule reports when broken. */
const DENIALS = {
  collateral: ({ failures }) => [
    "collateral_denied",
    `a certificate in the endorsement chain is revoked, or the revocation collateral is out of date (${failures.join(", ")})`,
  ],
  tcbStatus: ({ firmware }, policy) => {
    const accepted: readonly string[] = policy.tcbStatuses ?? ["UpToDate"]
    const status =
      firmware?.currentStatus && !accepted.includes(firmware.currentStatus)
        ? firmware.currentStatus
        : firmware?.status
    return [
      "tcb_denied",
      `TDX TCB status is ${status ?? "unreported"}, not one of the accepted ${accepted.join(", ")}: genuine silicon, but platform firmware or configuration the policy does not accept`,
      {
        status,
        fmspc: firmware?.fmspc,
        accepted: [...accepted],
      },
    ]
  },
  minTcb: (_, policy) => [
    "tcb_denied",
    "an SNP TCB is below the pinned minimum: genuine silicon, but platform firmware older than the policy floor",
    {
      minTcb: policy.minTcb,
    },
  ],
  paravisorMeasurement: (_, policy) => [
    "measurement_incomplete",
    `${policy.platform} requires measurements, the paravisor's launch digest, to check expectedReportData or initDataHash: the paravisor's vTPM signs both`,
    {
      platform: policy.platform,
    },
  ],
  reportData: ({ observed }, policy) =>
    policy.platform.startsWith("az-")
      ? [
          "report_data_mismatch",
          "the signed TPM nonce does not match the challenge",
          {
            expected: policy.reportData && bytesToHex(policy.reportData),
          },
        ]
      : [
          "report_data_mismatch",
          "report_data does not bind the expected session and identity transcript (stale or substituted evidence)",
          {
            expected: policy.reportData && bytesToHex(policy.reportData),
            got: observed?.reportData,
          },
        ],
  hostDataBinding: ({ observed }) => [
    "init_data_denied",
    "HOSTDATA is not the hostDataBinding pin's: the guest was launched with another anchor",
    {
      got: observed?.initData,
    },
  ],
  initData: (_, policy) => [
    "init_data_denied",
    "the evidence does not authenticate the expected initDataHash",
    {
      expected: policy.initData && bytesToHex(policy.initData),
    },
  ],
  measurement: ({ observed }, policy) => [
    "measurement_denied",
    `launch digest ${observed?.launchDigest} is not in the allowlist`,
    {
      measurement: observed?.launchDigest,
      allowed: policy.measurements,
    },
  ],
  rtmr1: ({ observed }, policy) => imageRegisterDenial(1, policy, observed),
  rtmr2: ({ observed }, policy) => imageRegisterDenial(2, policy, observed),
  rtmr3: ({ observed }, policy) => [
    "rtmr3_denied",
    "RTMR[3] does not match the pinned value: this is a genuine TEE, but not the deployment the pin was taken from",
    {
      register: "rtmr_3",
      ...(policy.rtmrs[3] !== undefined
        ? {
            expected: policy.rtmrs[3],
          }
        : {}),
      got: observed?.rtmrs?.[3],
    },
  ],
} satisfies Record<string, (broken: BrokenRules, policy: HardwarePolicy) => Denial>

type Rule = keyof typeof DENIALS

/** Client rules, most significant first: a rejection reports the first one broken. */
const RULES_BY_SIGNIFICANCE: readonly Rule[] = [
  "collateral",
  "tcbStatus",
  "minTcb",
  "paravisorMeasurement",
  "reportData",
  "hostDataBinding",
  "initData",
  "measurement",
  "rtmr1",
  "rtmr2",
  "rtmr3",
]

/** The client rule each verifier check, or requirement it refuses to check, enforces. */
const RULE_OF_CHECK: ReadonlyMap<string, Rule> = new Map([
  ["crl_ok", "collateral"],
  ["tcb_status_accepted", "tcbStatus"],
  ["min_tcb_met", "minTcb"],
  ["tpm_measurement_required", "paravisorMeasurement"],
  ["report_data_match", "reportData"],
  ["host_data_binding_match", "hostDataBinding"],
  ["init_data_match", "initData"],
  ["host_data_match", "initData"],
  ["launch_digest_match", "measurement"],
  ["mrtd_match", "measurement"],
  ["rtmr_match[1]", "rtmr1"],
  ["rtmr_match[2]", "rtmr2"],
  ["rtmr_match[3]", "rtmr3"],
  ["rtmr3_binding_match", "rtmr3"],
])

function imageRegisterDenial(
  register: 1 | 2,
  policy: HardwarePolicy,
  observed: BrokenRules["observed"],
): Denial {
  const part = register === 1 ? "kernel" : "rootfs"
  return [
    "rtmr_denied",
    `RTMR[${register}] (guest ${part}) is not the pinned value: the TD is not running the pinned guest image, even though its launch digest may match`,
    {
      register: `rtmr_${register}`,
      expected: policy.rtmrs[register],
      got: observed?.rtmrs?.[register],
    },
  ]
}

/** The client rule a failure names: a verifier check, or a collateral record. */
function ruleOf(failure: string): Rule | undefined {
  return failure.startsWith("collateral ") ? "collateral" : RULE_OF_CHECK.get(failure)
}

function mostSignificantRule(failures: readonly string[]): Rule | undefined {
  const broken = new Set(failures.map(ruleOf))
  return RULES_BY_SIGNIFICANCE.find((rule) => broken.has(rule))
}

/**
 * Fail with the code of the most significant broken rule. `details.failures`
 * lists every rule the verifier names.
 */
export function rejectWith(broken: BrokenRules, policy: HardwarePolicy, cause?: unknown): never {
  const { failures } = broken
  const rule = mostSignificantRule(failures)
  const [code, message, details]: Denial =
    rule === undefined
      ? ["verification_failed", `the verifier rejected the evidence: ${failures.join(", ")}`]
      : DENIALS[rule](broken, policy)
  fail(code, message, {
    details: { ...details, failures },
    cause,
  })
}

/** Fail a result that omits the `unchecked` checks with the most significant one's code. */
export function failOmittedChecks(unchecked: string[], policy: HardwarePolicy): never {
  const rule = mostSignificantRule(unchecked)
  const code = rule
    ? DENIALS[rule](
        {
          failures: unchecked,
        },
        policy,
      )[0]
    : "verification_failed"
  fail(code, `verifier omitted required checks: ${unchecked.join(", ")}`, {
    details: {
      failures: unchecked,
    },
  })
}
