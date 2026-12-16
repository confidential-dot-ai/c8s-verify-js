// The boundary to the hardware verifier: the client's pins as one typed
// request for the expected platform, and the verifier's answers as
// c8s-verify errors.

import {
  verifyHardware,
  type HardwareResult,
  type LaunchPin,
  type Rtmr3Binding,
  type SnpCollateral,
  type SnpTcb,
  type VerifyHardware,
} from "@confidential.ai/attestation-js"
import type { CallerCollateral } from "./collateral.js"
import type { Evidence } from "./evidence-types.js"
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

export const AMD_GENERATIONS: ReadonlyMap<string, AmdGeneration> = new Map([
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
