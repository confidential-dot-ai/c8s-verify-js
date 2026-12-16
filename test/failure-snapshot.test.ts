// Rejection details are copies: mutating them changes neither the default
// TDX TCB policy nor the challenge a pending verification reports.

import { test } from "node:test"
import assert from "node:assert/strict"
import { runInNewContext } from "node:vm"

import { verifyHardwareWith, type HardwarePolicy, type VerifyHardware } from "../src/hardware.js"
import { enforceTdxTcb, validateTdxTcbPolicy, type TdxTcbStatus } from "../src/tdx-tcb.js"
import type { FirmwareAssessment } from "@confidential.ai/attestation-js"
import { C8sVerifyError } from "../src/errors.js"
import { verifySnpEvidence } from "../src/evidence.js"

const FIRMWARE: FirmwareAssessment = {
  status: "OutOfDate",
  moduleStatus: "UpToDate",
  qeStatus: "UpToDate",
  fmspc: "00906ed50000",
  advisoryIds: [],
}

function tdxPolicy(): HardwarePolicy {
  return {
    platform: "tdx",
    evidence: {},
    measurements: [],
    rtmrs: {},
    tcbStatuses: validateTdxTcbPolicy(true, "tdx", undefined),
  }
}

function rejecting(failure: string): VerifyHardware {
  return () =>
    Promise.reject(
      Object.assign(new Error("policy rejected"), {
        kind: "policy_rejected",
        failures: [failure],
        firmware: FIRMWARE,
        observed: {},
      }),
    )
}

function caught(fn: () => unknown): C8sVerifyError {
  try {
    fn()
  } catch (e) {
    assert.ok(e instanceof C8sVerifyError)
    return e
  }
  assert.fail("expected a rejection")
}

async function rejection(p: Promise<unknown>): Promise<C8sVerifyError> {
  try {
    await p
  } catch (e) {
    assert.ok(e instanceof C8sVerifyError)
    return e
  }
  assert.fail("expected a rejection")
}

function appendOutOfDate(e: C8sVerifyError): void {
  ;(e.details.accepted as string[]).push("OutOfDate")
}

test("mutating a verifier TCB rejection does not widen the default policy", async () => {
  const e = await rejection(verifyHardwareWith(rejecting("tcb_status_accepted"), tdxPolicy()))
  assert.equal(e.code, "tcb_denied")
  appendOutOfDate(e)
  assert.deepEqual(validateTdxTcbPolicy(true, "tdx", undefined), ["UpToDate"])
  const again = await rejection(verifyHardwareWith(rejecting("tcb_status_accepted"), tdxPolicy()))
  assert.deepEqual(again.details.accepted, ["UpToDate"])
})

test("mutating an enforced TCB rejection does not widen the default policy", () => {
  const accepted = validateTdxTcbPolicy(true, "tdx", undefined)!
  assert.ok(Object.isFrozen(accepted))
  appendOutOfDate(caught(() => enforceTdxTcb(FIRMWARE, accepted)))
  assert.throws(
    () => enforceTdxTcb(FIRMWARE, validateTdxTcbPolicy(true, "tdx", undefined)!),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "tcb_denied",
  )
})

/** A verifier that lets the test act while it is pending, then rejects the report data. */
function pendingReportDataRejection(whilePending: () => void): VerifyHardware {
  return async () => {
    await Promise.resolve()
    whilePending()
    throw Object.assign(new Error("policy rejected"), {
      kind: "policy_rejected",
      failures: ["report_data_match"],
      observed: {
        reportData: "ff".repeat(64),
      },
    })
  }
}

function challengePolicy(challenge: Uint8Array): HardwarePolicy {
  return {
    platform: "snp",
    evidence: {},
    measurements: [],
    rtmrs: {},
    reportData: challenge,
  }
}

test("a report-data rejection reports the challenge as it was when verification began", async () => {
  const challenge = new Uint8Array(64).fill(0xab)
  const verify = pendingReportDataRejection(() => challenge.fill(0))
  const e = await rejection(verifyHardwareWith(verify, challengePolicy(challenge)))
  assert.equal(e.code, "report_data_mismatch")
  assert.equal(e.details.expected, "ab".repeat(64))
})

test("transferring the challenge while verification is pending still yields a typed rejection", async () => {
  const challenge = new Uint8Array(64).fill(0xcd)
  const verify = pendingReportDataRejection(() =>
    structuredClone(challenge.buffer, {
      transfer: [challenge.buffer],
    }),
  )
  const e = await rejection(verifyHardwareWith(verify, challengePolicy(challenge)))
  assert.equal(e.code, "report_data_mismatch")
  assert.equal(e.details.expected, "cd".repeat(64))
})

test("mutating the caller's TCB list does not widen the validated policy", () => {
  const listed: TdxTcbStatus[] = ["UpToDate"]
  const accepted = validateTdxTcbPolicy(true, "tdx", listed)!
  listed.push("OutOfDate")
  assert.ok(Object.isFrozen(accepted))
  assert.throws(
    () => enforceTdxTcb(FIRMWARE, accepted),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "tcb_denied",
  )
})

test("a challenge from another realm is snapshotted too", async () => {
  const challenge = runInNewContext("new Uint8Array(64).fill(0xab)") as Uint8Array
  assert.equal(challenge instanceof Uint8Array, false)
  const verify = pendingReportDataRejection(() => challenge.fill(0))
  const e = await rejection(verifyHardwareWith(verify, challengePolicy(challenge)))
  assert.equal(e.details.expected, "ab".repeat(64))
})

test("a platform API accepts a challenge from another realm and refuses other typed arrays", async () => {
  const snpError = (expectedReportData: unknown) =>
    rejection(
      verifySnpEvidence({} as never, {
        expectedReportData: expectedReportData as Uint8Array,
        measurements: [],
      }),
    )
  const local = await snpError(new Uint8Array(64))
  const foreign = await snpError(runInNewContext("new Uint8Array(64)"))
  assert.deepEqual([foreign.code, foreign.message], [local.code, local.message])
  for (const other of [new Uint16Array(32), runInNewContext("new Uint16Array(32)")]) {
    assert.equal((await snpError(other)).message, "expectedReportData must be a Uint8Array")
  }
})

test("a challenge transferred before verification begins is an invalid request", async () => {
  const challenge = new Uint8Array(64)
  structuredClone(challenge.buffer, {
    transfer: [challenge.buffer],
  })
  const verify = pendingReportDataRejection(() => undefined)
  const e = await rejection(verifyHardwareWith(verify, challengePolicy(challenge)))
  assert.equal(e.code, "invalid_request")
})

test("an init-data rejection reports the pin as it was when verification began", async () => {
  const initData = new Uint8Array(32).fill(0xab)
  const verify: VerifyHardware = async () => {
    await Promise.resolve()
    initData.fill(0)
    throw Object.assign(new Error("policy rejected"), {
      kind: "policy_rejected",
      failures: ["init_data_match"],
      observed: {},
    })
  }
  const e = await rejection(verifyHardwareWith(verify, { ...tdxPolicy(), initData }))
  assert.equal(e.code, "init_data_denied")
  assert.equal(e.details.expected, "ab".repeat(32))
})
