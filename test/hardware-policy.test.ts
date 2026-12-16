// Pins the expected platform does not enforce are refused before the hardware
// verifier runs; each platform's defaults still reach it.

import { test } from "node:test"
import assert from "node:assert/strict"

import { verifyHardwareWith, type VerifyHardware } from "../src/hardware.js"
import { C8sVerifyError } from "../src/errors.js"

const POLICY = {
  evidence: {},
  measurements: [],
  rtmrs: {},
}
const BINDING_PIN = {
  anchorDigest: "ee".repeat(32),
}

/** A verifier that records whether it ran, then refuses. */
function refusing(): { verify: VerifyHardware; ran: () => boolean } {
  let ran = false
  const verify: VerifyHardware = () => {
    ran = true
    return Promise.reject(new Error("refused"))
  }
  return {
    verify,
    ran: () => ran,
  }
}

function hasCode(code: string): (e: unknown) => boolean {
  return (e) => e instanceof C8sVerifyError && e.code === code
}

test("a pin for another platform is refused before the verifier runs", async () => {
  const cases = [
    {
      platform: "snp",
      rtmrs: {
        3: "04".repeat(48),
      },
    },
    {
      platform: "az-snp",
      rtmr3Pin: BINDING_PIN,
    },
    {
      platform: "snp",
      tcbStatuses: ["UpToDate"] as const,
    },
    {
      platform: "tdx",
      minTcb: {
        bootloader: 1,
        tee: 2,
        snp: 3,
        microcode: 4,
      },
    },
    {
      platform: "az-tdx",
      hostDataPin: BINDING_PIN,
    },
    {
      platform: "az-snp",
      generation: "milan",
    },
    {
      platform: "az-snp",
      hostDataPin: BINDING_PIN,
    },
    {
      platform: "tdx",
      generation: "milan",
    },
  ]
  for (const c of cases) {
    const { verify, ran } = refusing()
    await assert.rejects(
      verifyHardwareWith(verify, { ...POLICY, ...c }),
      hasCode("invalid_request"),
    )
    assert.equal(ran(), false, c.platform)
  }
})

test("only a TDX event log that is an undefined value is dropped from the request", async () => {
  const sent: unknown[] = []
  const verify: VerifyHardware = (request) => {
    sent.push(request.evidence)
    return Promise.reject(new Error("refused"))
  }
  const evidence = {
    quote: "q",
    cc_eventlog: undefined,
  }
  const accessor = Object.defineProperty({ ...evidence }, "cc_eventlog", {
    enumerable: true,
    get: () => undefined,
  })
  const quote = Object.defineProperty({ ...evidence }, "quote", {
    enumerable: true,
    get: () => "q",
  })
  for (const sample of [accessor, quote]) {
    await assert.rejects(
      verifyHardwareWith(verify, {
        ...POLICY,
        platform: "tdx",
        evidence: sample,
      }),
      hasCode("verification_failed"),
    )
  }
  assert.equal(sent[0], accessor)
  assert.equal(Object.hasOwn(sent[1] as object, "cc_eventlog"), false)
  assert.equal(typeof Object.getOwnPropertyDescriptor(sent[1], "quote")?.get, "function")
})

test("TDX evidence that is an array reaches the verifier as given", async () => {
  const evidence = Object.assign([1, 2, 3], {
    cc_eventlog: undefined,
  })
  let sent: unknown
  const verify: VerifyHardware = (request) => {
    sent = request.evidence
    return Promise.reject(new Error("refused"))
  }
  await assert.rejects(
    verifyHardwareWith(verify, {
      ...POLICY,
      platform: "tdx",
      evidence: evidence as never,
    }),
    hasCode("verification_failed"),
  )
  assert.equal(sent, evidence)
})

test("each platform's defaults reach the verifier", async () => {
  const cases = [
    {
      platform: "snp",
      rtmrs: {
        1: undefined,
        2: undefined,
        3: undefined,
      },
    },
    {
      platform: "tdx",
      tcbStatuses: ["UpToDate"] as const,
    },
    {
      platform: "snp",
      generation: "milan",
      hostDataPin: BINDING_PIN,
    },
    {
      platform: "az-snp",
      initData: new Uint8Array(32),
    },
  ]
  for (const c of cases) {
    const { verify, ran } = refusing()
    await assert.rejects(
      verifyHardwareWith(verify, { ...POLICY, ...c }),
      hasCode("verification_failed"),
    )
    assert.equal(ran(), true, c.platform)
  }
})

test("challenge and initDataHash are refused past their hardware widths", async () => {
  const cases = [
    {
      reportData: new Uint8Array(65),
    },
    {
      initData: new Uint8Array(31),
    },
    {
      initData: new Uint8Array(33),
    },
  ]
  for (const c of cases) {
    const { verify, ran } = refusing()
    await assert.rejects(
      verifyHardwareWith(verify, {
        ...POLICY,
        platform: "tdx",
        ...c,
      }),
      hasCode("invalid_request"),
    )
    assert.equal(ran(), false)
  }
})

test("challenge and initDataHash at their hardware widths reach the verifier", async () => {
  const { verify, ran } = refusing()
  await assert.rejects(
    verifyHardwareWith(verify, {
      ...POLICY,
      platform: "tdx",
      reportData: new Uint8Array(64),
      initData: new Uint8Array(32),
    }),
    hasCode("verification_failed"),
  )
  assert.equal(ran(), true)
})
