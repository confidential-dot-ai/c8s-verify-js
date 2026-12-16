// TDX TCB-status policy: caller-supplied Intel PCS collateral, verified
// against Intel's signatures and the clock, and the TCB levels the caller
// accepts.

import { test } from "node:test"
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { verifyHardware, type FirmwareAssessment } from "@confidential.ai/attestation-js"
import { verifyAttestation, verifyEvidence, verifyEvidenceWith } from "../src/verify.js"
import type { HardwareResult, VerifyHardware } from "../src/hardware.js"
import { enforceTdxTcb } from "../src/tdx-tcb.js"
import { C8sVerifyError } from "../src/errors.js"
import { generateNonce } from "../src/nonce.js"
import type { Evidence } from "../src/evidence-types.js"
import { buildBundle } from "./helpers.js"
import { hardwareVerify, OCT_2026, pinClock, tdxCollateral } from "./collateral.js"

const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures")

// tdx-bundle.json's quote is from a c8s node with FMSPC 00a06d080000.
const TDX_IMAGE = {
  mrtd: "9309eaae9c151e766de0f97b1d1aaeb76b8c8c366080803943fb566521c8f0cf00a142d8b7b0683ed1d42c5a27198ba1",
  rtmr1:
    "e0aaa1f273b80e1e4e5032b789f34fc3f78c88719717b266cb3152aa4bc6490f13fe3a9cea8e00b48a3719074e06c05a",
  rtmr2:
    "15d4452b636e411b9c85a9fdb8b9c75b8ac7abb7eafe846aed987495a8b44b3b22a9681521961b382bdfe170efc4adeb",
}

async function evidence(): Promise<Evidence> {
  return JSON.parse(await readFile(join(FIX, "c8s-verify-v1", "tdx-bundle.json"), "utf8"))
    .evidence as Evidence
}

const collateral = () => tdxCollateral("00a06d080000")

function code(c: string) {
  return (e: unknown) => e instanceof C8sVerifyError && e.code === c
}

test("supplied collateral reports the evaluated TCB status", async (t) => {
  pinClock(OCT_2026, t)
  const r = await verifyEvidence(await evidence(), {
    platform: "tdx",
    tdxImage: TDX_IMAGE,
    tdxCollateral: collateral(),
  })
  assert.deepEqual(r.tdxTcb, {
    status: "UpToDate",
    fmspc: "00a06d080000",
    advisoryIds: [],
  })
})

test("without collateral verification fails with collateral_required", async (t) => {
  pinClock(OCT_2026, t)
  await assert.rejects(
    verifyEvidence(await evidence(), {
      platform: "tdx",
      tdxImage: TDX_IMAGE,
    }),
    (e: unknown) =>
      code("collateral_required")(e) &&
      ((e as C8sVerifyError).details.missing as string[]).length === 4,
  )
})

test("a TCB status outside the accepted set fails with tcb_denied", async (t) => {
  pinClock(OCT_2026, t)
  await assert.rejects(
    verifyEvidence(await evidence(), {
      platform: "tdx",
      tdxImage: TDX_IMAGE,
      tdxCollateral: collateral(),
      tdxTcbStatuses: ["SWHardeningNeeded", "OutOfDate"],
    }),
    (e: unknown) => code("tcb_denied")(e) && (e as C8sVerifyError).details.status === "UpToDate",
  )
})

test("only an UpToDate TCB is accepted unless the policy lists more", async (t) => {
  pinClock(OCT_2026, t)
  // An Azure TD whose TDX module Intel grades OutOfDate.
  const { evidence: az } = JSON.parse(
    await readFile(join(FIX, "az-tdx-evidence.json"), "utf8"),
  ) as { evidence: Evidence }
  const opts = {
    platform: "az-tdx",
    tdxCollateral: tdxCollateral("00806f050000"),
  }
  await assert.rejects(
    verifyEvidence(az, opts),
    (e: unknown) =>
      code("tcb_denied")(e) &&
      (e as C8sVerifyError).details.status === "OutOfDate" &&
      ((e as C8sVerifyError).details.failures as string[]).includes("tcb_status_accepted"),
  )
  const r = await verifyEvidence(az, {
    ...opts,
    tdxTcbStatuses: ["UpToDate", "OutOfDate"],
  })
  assert.equal(r.tdxTcb?.status, "OutOfDate")
})

test("the verifier's own default accepts only an UpToDate TCB", async (t) => {
  pinClock(OCT_2026, t)
  const { evidence: az } = JSON.parse(
    await readFile(join(FIX, "az-tdx-evidence.json"), "utf8"),
  ) as { evidence: Evidence }
  const collateral = {
    tdxCollateral: tdxCollateral("00806f050000"),
  }
  await assert.rejects(hardwareVerify("az-tdx", az, {}, collateral), (e: unknown) => {
    const { kind, failures, firmware } = e as {
      kind?: string
      failures: string[]
      firmware?: FirmwareAssessment
    }
    return (
      kind === "policy_rejected" &&
      failures.join() === "tcb_status_accepted" &&
      firmware?.status === "OutOfDate"
    )
  })
})

const namesExpiredRecord = (e: unknown) =>
  code("collateral_denied")(e) &&
  ((e as C8sVerifyError).details.failures as string[]).some((f) =>
    /^collateral (tcb-info|qe-identity|pck-crl|root-crl)/.test(f),
  )

test("expired collateral fails with collateral_denied", async (t) => {
  pinClock(new Date("2027-10-20T00:00:00Z"), t)
  await assert.rejects(
    verifyEvidence(await evidence(), {
      platform: "tdx",
      tdxImage: TDX_IMAGE,
      tdxCollateral: collateral(),
    }),
    namesExpiredRecord,
  )
})

test("collateral inside attestation-rs's grace window fails with collateral_denied", async (t) => {
  pinClock(new Date("2026-11-15T00:00:00Z"), t)
  await assert.rejects(
    verifyEvidence(await evidence(), {
      platform: "tdx",
      tdxImage: TDX_IMAGE,
      tdxCollateral: collateral(),
    }),
    (e: unknown) =>
      namesExpiredRecord(e) &&
      e instanceof C8sVerifyError &&
      (e.details.failures as string[]).includes("collateral tcb-info 00a06d080000"),
  )
})

test("forged collateral fails as not genuine", async (t) => {
  pinClock(OCT_2026, t)
  const good = collateral()
  const tcbInfo = (good.tcbInfo as string).replace('"OutOfDate"', '"UpToDate"')
  assert.notEqual(tcbInfo, good.tcbInfo)
  for (const c of [
    { ...good, tcbInfo },
    {
      ...good,
      pckCrl: good.rootCaCrl,
    },
    {
      ...good,
      tcbInfoIssuerChain: good.pckCrlIssuerChain,
    },
  ]) {
    await assert.rejects(
      verifyEvidence(await evidence(), {
        platform: "tdx",
        tdxImage: TDX_IMAGE,
        tdxCollateral: c,
      }),
      code("verification_failed"),
    )
  }
})

test("an evidence failure is not reported as a collateral failure", async (t) => {
  pinClock(OCT_2026, t)
  await assert.rejects(
    verifyEvidence(await evidence(), {
      platform: "tdx",
      tdxImage: TDX_IMAGE,
      tdxCollateral: collateral(),
      expectedReportData: new Uint8Array(64).fill(0xff),
    }),
    code("report_data_mismatch"),
  )
})

test("an explicitly undefined event log verifies as an omitted one", async (t) => {
  pinClock(OCT_2026, t)
  const { quote } = (await evidence()) as { quote: string }
  const omitted = {
    quote,
  }
  const undefinedLog = {
    quote,
    cc_eventlog: undefined,
  }
  for (const ev of [omitted, undefinedLog]) {
    const r = await verifyEvidence(ev, {
      platform: "tdx",
      tdxImage: TDX_IMAGE,
      tdxCollateral: collateral(),
    })
    assert.equal(r.tdxTcb?.status, "UpToDate", JSON.stringify(Object.keys(ev)))
  }
})

test("TCB policies the verifier could not enforce are refused upfront", async () => {
  const good = collateral()
  const ev = await evidence()
  for (const opts of [
    {
      platform: "snp",
      generation: "genoa",
      tdxCollateral: good,
    },
    {
      platform: "snp",
      generation: "genoa",
      tdxTcbStatuses: ["UpToDate" as const],
    },
    {
      platform: "tdx",
      tdxImage: TDX_IMAGE,
      tdxCollateral: good,
      tdxTcbStatuses: [],
    },
    ...(["Revoked", "NoMatchingLevel"] as const).map((status) => ({
      platform: "tdx",
      tdxImage: TDX_IMAGE,
      tdxCollateral: good,
      tdxTcbStatuses: [status],
    })),
    {
      platform: "tdx",
      tdxImage: TDX_IMAGE,
      tdxCollateral: {
        ...good,
        pckCrl: "",
      },
    },
    {
      platform: "tdx",
      tdxImage: TDX_IMAGE,
      tdxCollateral: {
        ...good,
        pckCrlIssuerChain: "",
      },
    },
    ...(["tcbInfoIssuerChain", "qeIdentityIssuerChain", "pckCrlIssuerChain"] as const).map(
      (field) => ({
        platform: "tdx",
        tdxImage: TDX_IMAGE,
        tdxCollateral: {
          ...good,
          [field]: new TextEncoder().encode(good[field]) as unknown,
        },
      }),
    ),
  ]) {
    await assert.rejects(verifyEvidence(ev, opts), code("invalid_request"), JSON.stringify(opts))
  }
})

test("verifyAttestation surfaces the TCB status on the result", async (t) => {
  pinClock(OCT_2026, t)
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce, {
    evidence: await evidence(),
    platform: "tdx",
  })
  const base = {
    platform: "tdx",
    requireFreshness: false,
    tdxImage: TDX_IMAGE,
    meshCaPem,
  }
  const r = await verifyAttestation(bundle, nonce, {
    ...base,
    tdxCollateral: collateral(),
    tdxTcbStatuses: ["UpToDate", "SWHardeningNeeded"],
  })
  assert.equal(r.tdxTcb?.status, "UpToDate")
  await assert.rejects(verifyAttestation(bundle, nonce, base), code("collateral_required"))
})

// The hardware verifier's result is checked, not trusted: each stub below
// stands in for a verifier build that returned something it should not have.
test("verifier answers that cannot be a sound verdict fail closed", async (t) => {
  pinClock(OCT_2026, t)
  const real = verifyHardware as (request: unknown) => Promise<HardwareResult>
  const withoutFirmware = async (request: unknown) => {
    const out: Partial<HardwareResult> = { ...(await real(request)) }
    delete (out as { firmware?: unknown }).firmware
    return out
  }
  const cases: {
    name: string
    verify: (request: unknown) => Promise<unknown>
    want: string
    message: string
  }[] = [
    {
      name: "collateral the verifier still lacks",
      verify: () =>
        Promise.reject(
          Object.assign(new Error("needs the TCB info"), {
            kind: "collateral_required",
          }),
        ),
      want: "collateral_required",
      message: "the verifier lacks collateral",
    },
    {
      name: "a result for another platform",
      verify: async (request) => ({
        ...(await real(request)),
        platform: "az-tdx",
      }),
      want: "verification_failed",
      message: "unexpected platform az-tdx",
    },
    {
      name: "a passing result without a TCB status",
      verify: withoutFirmware,
      want: "collateral_denied",
      message: "evaluated no TDX TCB status",
    },
  ]
  for (const c of cases) {
    await assert.rejects(
      verifyEvidenceWith(c.verify as VerifyHardware, await evidence(), {
        platform: "tdx",
        tdxImage: TDX_IMAGE,
        tdxCollateral: collateral(),
      }),
      (e: unknown) => code(c.want)(e) && (e as Error).message.includes(c.message),
      c.name,
    )
  }
})

test("enforceTdxTcb refuses a status outside the accepted set and a missing one", () => {
  const tcb: FirmwareAssessment = {
    fmspc: "00a06d080000",
    status: "OutOfDate",
    moduleStatus: "OutOfDate",
    qeStatus: "UpToDate",
    advisoryIds: ["INTEL-SA-1"],
  }
  assert.deepEqual(enforceTdxTcb(tcb, ["UpToDate", "OutOfDate"]), {
    status: "OutOfDate",
    fmspc: "00a06d080000",
    advisoryIds: ["INTEL-SA-1"],
  })
  assert.throws(() => enforceTdxTcb(tcb, ["UpToDate"]), code("tcb_denied"))
  const below = {
    ...tcb,
    status: "NoMatchingLevel",
  } as unknown as FirmwareAssessment
  assert.throws(
    () => enforceTdxTcb(below, ["UpToDate", "OutOfDate"]),
    (e: unknown) =>
      code("tcb_denied")(e) && (e as C8sVerifyError).details.status === "NoMatchingLevel",
  )
  const absent = null as unknown as undefined
  assert.throws(() => enforceTdxTcb(absent, ["UpToDate"]), code("collateral_denied"))
  for (const field of ["status", "moduleStatus", "qeStatus", "fmspc", "advisoryIds"] as const) {
    const malformed: Partial<FirmwareAssessment> = { ...tcb }
    delete malformed[field]
    assert.throws(
      () => enforceTdxTcb(malformed as FirmwareAssessment, ["UpToDate", "OutOfDate"]),
      code("collateral_denied"),
      field,
    )
  }
  assert.throws(() => enforceTdxTcb(undefined, ["UpToDate"]), code("collateral_denied"))
})

test("enforceTdxTcb checks and reports the current TCB status as well", () => {
  const tcb: FirmwareAssessment = {
    fmspc: "00a06d080000",
    status: "UpToDate",
    currentStatus: "OutOfDate",
    moduleStatus: "UpToDate",
    qeStatus: "UpToDate",
    advisoryIds: [],
  }
  assert.deepEqual(enforceTdxTcb(tcb, ["UpToDate", "OutOfDate"]), {
    status: "UpToDate",
    currentStatus: "OutOfDate",
    fmspc: "00a06d080000",
    advisoryIds: [],
  })
  assert.throws(
    () => enforceTdxTcb(tcb, ["UpToDate"]),
    (e: unknown) =>
      code("tcb_denied")(e) &&
      (e as Error).message.includes("is OutOfDate") &&
      (e as C8sVerifyError).details.status === "UpToDate" &&
      (e as C8sVerifyError).details.currentStatus === "OutOfDate",
  )
  const revoked = {
    ...tcb,
    currentStatus: "Revoked",
  } as unknown as FirmwareAssessment
  assert.throws(
    () => enforceTdxTcb(revoked, ["UpToDate", "OutOfDate"]),
    (e: unknown) =>
      code("tcb_denied")(e) && (e as C8sVerifyError).details.currentStatus === "Revoked",
  )
})
