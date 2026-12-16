import type { FirmwareAssessment } from "@confidential.ai/attestation-js"
// TDX TCB-status policy: the TCB levels the caller accepts, enforced by the
// hardware verifier and checked again against its result.

import { fail } from "./errors.js"

/**
 * Intel's TDX TCB status levels, as Intel PCS names them, and
 * `NoMatchingLevel`: the quote's TCB is below every level Intel lists.
 */
export type TdxTcbStatus =
  | "UpToDate"
  | "SWHardeningNeeded"
  | "ConfigurationNeeded"
  | "ConfigurationAndSWHardeningNeeded"
  | "OutOfDate"
  | "OutOfDateConfigurationNeeded"
  | "Revoked"
  | "NoMatchingLevel"

const TCB_STATUSES: readonly TdxTcbStatus[] = [
  "UpToDate",
  "SWHardeningNeeded",
  "ConfigurationNeeded",
  "ConfigurationAndSWHardeningNeeded",
  "OutOfDate",
  "OutOfDateConfigurationNeeded",
  "Revoked",
  "NoMatchingLevel",
]

/** Statuses no policy may accept. */
const REFUSED: readonly TdxTcbStatus[] = ["Revoked", "NoMatchingLevel"]

/** Accepted when the caller names no levels. */
const DEFAULT_ACCEPTED: readonly TdxTcbStatus[] = ["UpToDate"]

/** The TCB status a verdict evaluated from Intel's collateral. */
export interface TdxTcbResult {
  status: TdxTcbStatus
  /** The TCB status after a TD-preserving update, when the quote reports one. */
  currentStatus?: TdxTcbStatus
  /** The platform's FMSPC, from its PCK certificate (hex). */
  fmspc: string
  /** Intel security advisories listed for the matched TCB level. */
  advisoryIds: string[]
}

/** The `tcb_status` block of the WASM verifier's result. */
export interface WasmTcbStatus {
  tcb_status: string
  fmspc: string
  advisory_ids: string[]
}

/**
 * Validate the accepted TDX TCB statuses, failing closed on anything the
 * verifier could not enforce. Returns them, the default `["UpToDate"]` when
 * unset, or undefined off TDX.
 */
export function validateTdxTcbPolicy(
  isTdx: boolean,
  platform: string,
  accepted: TdxTcbStatus[] | undefined,
): readonly TdxTcbStatus[] | undefined {
  if (!isTdx) {
    if (accepted !== undefined) {
      fail(
        "invalid_request",
        `tdxTcbStatuses requires a TDX platform (got ${JSON.stringify(platform)})`,
      )
    }
    return undefined
  }
  if (accepted === undefined) {
    return DEFAULT_ACCEPTED
  }
  if (!Array.isArray(accepted) || accepted.length === 0) {
    fail("invalid_request", "tdxTcbStatuses must list at least one TCB status")
  }
  for (const status of accepted) {
    if (!TCB_STATUSES.includes(status) || REFUSED.includes(status)) {
      fail(
        "invalid_request",
        `tdxTcbStatuses: ${JSON.stringify(status)} is not an acceptable TDX TCB status`,
      )
    }
  }
  return accepted
}

/**
 * Check the verdict's TCB status against the accepted ones. The verifier
 * enforces them already; a verdict without a status, or with one outside the
 * list, means it did not, and fails closed.
 */
export function enforceTdxTcb(
  tcb: WasmTcbStatus | null | undefined,
  accepted: readonly TdxTcbStatus[],
): TdxTcbResult {
  if (tcb == null) {
    fail(
      "collateral_denied",
      "the verifier evaluated no TDX TCB status — refusing to report a TCB policy that was never enforced",
    )
  }
  const status = tcb.tcb_status as TdxTcbStatus
  const result = {
    status,
    fmspc: tcb.fmspc,
    advisoryIds: tcb.advisory_ids ?? [],
  }
  const denied = unacceptedStatus(result, accepted)
  if (denied !== undefined) {
    fail(
      "tcb_denied",
      `TDX TCB status is ${denied}, not one of the accepted ${accepted.join(", ")}: genuine silicon, but platform firmware or configuration the policy does not accept`,
      {
        details: { ...result, accepted },
      },
    )
  }
  return result
}

export function tdxTcbResult(firmware: FirmwareAssessment): TdxTcbResult {
  const { status, currentStatus, fmspc } = firmware
  return {
    status,
    ...(currentStatus !== undefined ? { currentStatus } : {}),
    fmspc,
    advisoryIds: [...firmware.advisoryIds],
  }
}

/** The launch or current TCB status the policy does not accept, if any. */
function unacceptedStatus(
  result: TdxTcbResult,
  accepted: readonly TdxTcbStatus[],
): TdxTcbStatus | undefined {
  if (!accepted.includes(result.status)) {
    return result.status
  }
  if (result.currentStatus !== undefined && !accepted.includes(result.currentStatus)) {
    return result.currentStatus
  }
  return undefined
}
