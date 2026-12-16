// How the JS options reach the hardware verifier's typed request, and how
// its answers come back as c8s-verify error codes.

import { test } from "node:test"
import assert from "node:assert/strict"

import type { HardwareRequest } from "@confidential.ai/attestation-js"
import { verifyEvidenceWith, type VerifyEvidenceOptions } from "../src/verify.js"
import { type HardwareResult, type VerifyHardware } from "../src/hardware.js"
import { C8sVerifyError } from "../src/errors.js"
import { hexToBytes } from "../src/base64.js"
import { snpCrl, tdxCollateral } from "./collateral.js"

const HEX48 = (b: string) => b.repeat(48)
const HEX32 = (b: string) => b.repeat(32)
const DIGEST = `sha256:${HEX32("cd")}`
const IMAGE = {
  mrtd: HEX48("01"),
  rtmr1: HEX48("02"),
  rtmr2: HEX48("03"),
}
const REPORT_DATA = new Uint8Array(64).fill(7)
const SNP = {
  snpCrl: snpCrl("genoa"),
}
const TDX = {
  tdxCollateral: tdxCollateral("00a06d080000"),
}

/** A verifier that records the request it is handed, then refuses. */
function capturing(): { verify: VerifyHardware; request: () => HardwareRequest } {
  let seen: HardwareRequest | undefined
  const verify = (request: HardwareRequest) => {
    seen = request
    return Promise.reject(
      Object.assign(new Error("captured"), {
        kind: "verification_failed",
      }),
    )
  }
  return {
    verify: verify,
    request: () => seen!,
  }
}

/** A verifier that answers every request with `result`. */
function answering(result: unknown): VerifyHardware {
  return (() => Promise.resolve(result)) as VerifyHardware
}

test("each option reaches the verifier as its platform's requirement", async () => {
  const cases: {
    name: string
    options: VerifyEvidenceOptions
    want: Record<string, unknown>
  }[] = [
    {
      name: "snp freshness, init data, launch digest, TCB floor",
      options: {
        ...SNP,
        expectedReportData: REPORT_DATA,
        initDataHash: HEX32("aa"),
        measurements: [HEX48("BB")],
        minTcb: {
          bootloader: 1,
          tee: 2,
          snp: 3,
          microcode: 4,
        },
      },
      want: {
        challenge: REPORT_DATA,
        initDataHash: hexToBytes(HEX32("aa")),
        measurements: [HEX48("bb")],
        minTcb: {
          bootloader: 1,
          tee: 2,
          snp: 3,
          microcode: 4,
        },
      },
    },
    {
      name: "snp HOSTDATA binding",
      options: {
        ...SNP,
        hostDataBinding: {
          anchorDigest: HEX32("ee"),
        },
      },
      want: {
        hostDataBinding: {
          anchorDigest: HEX32("ee"),
        },
      },
    },
    {
      name: "az-snp init data and launch digest",
      options: {
        ...SNP,
        platform: "az-snp",
        initDataHash: HEX32("aa"),
        measurements: [HEX48("bb")],
      },
      want: {
        initDataHash: hexToBytes(HEX32("aa")),
        measurements: [HEX48("bb")],
      },
    },
    {
      name: "tdx image tuple, RTMR[3], TCB statuses",
      options: {
        ...TDX,
        platform: "tdx",
        expectedReportData: REPORT_DATA,
        initDataHash: HEX32("aa"),
        tdxImage: IMAGE,
        expectedRtmr3: HEX48("04"),
        tdxTcbStatuses: ["UpToDate", "OutOfDate"],
      },
      want: {
        challenge: REPORT_DATA,
        initDataHash: hexToBytes(HEX32("aa")),
        measurements: [IMAGE.mrtd],
        rtmr1: IMAGE.rtmr1,
        rtmr2: IMAGE.rtmr2,
        rtmr3: HEX48("04"),
        acceptedTcbStatuses: ["UpToDate", "OutOfDate"],
      },
    },
    {
      name: "tdx default TCB statuses and an RTMR[3] binding",
      options: {
        ...TDX,
        platform: "tdx",
        tdxImage: IMAGE,
        rtmr3Binding: {
          anchorDigest: HEX48("05"),
          extends: [DIGEST],
        },
      },
      want: {
        measurements: [IMAGE.mrtd],
        rtmr1: IMAGE.rtmr1,
        rtmr2: IMAGE.rtmr2,
        acceptedTcbStatuses: ["UpToDate"],
        rtmr3Binding: {
          anchorDigest: HEX48("05"),
          extends: [DIGEST],
        },
      },
    },
    {
      name: "a journal binding is matched by the verifier",
      options: {
        ...TDX,
        platform: "tdx",
        tdxImage: IMAGE,
        rtmr3Binding: {
          anchor: "launch",
          journal: [DIGEST],
        },
      },
      want: {
        measurements: [IMAGE.mrtd],
        rtmr1: IMAGE.rtmr1,
        rtmr2: IMAGE.rtmr2,
        acceptedTcbStatuses: ["UpToDate"],
        rtmr3Binding: {
          anchor: "launch",
          journal: [DIGEST],
        },
      },
    },
    {
      name: "az-tdx pins",
      options: {
        ...TDX,
        platform: "az-tdx",
        expectedReportData: REPORT_DATA,
        initDataHash: HEX32("aa"),
        tdxImage: IMAGE,
        expectedRtmr3: HEX48("04"),
      },
      want: {
        challenge: REPORT_DATA,
        initDataHash: hexToBytes(HEX32("aa")),
        measurements: [IMAGE.mrtd],
        rtmr1: IMAGE.rtmr1,
        rtmr2: IMAGE.rtmr2,
        rtmr3: HEX48("04"),
        acceptedTcbStatuses: ["UpToDate"],
      },
    },
  ]
  for (const c of cases) {
    const { verify, request } = capturing()
    const evidence = {
      quote: "untouched",
    }
    await assert.rejects(verifyEvidenceWith(verify, evidence, c.options), c.name)
    assert.equal(request().platform, c.options.platform ?? "snp", c.name)
    assert.equal(request().evidence, evidence, c.name)
    assert.deepEqual(request().requirements, c.want, c.name)
  }
})

test("collateral reaches the verifier as its vendor's records", async () => {
  const snp = capturing()
  await assert.rejects(verifyEvidenceWith(snp.verify, {}, SNP))
  assert.deepEqual(snp.request().collateral, SNP)
  const tdx = capturing()
  await assert.rejects(
    verifyEvidenceWith(
      tdx.verify,
      {},
      {
        ...TDX,
        platform: "tdx",
      },
    ),
  )
  const text = (s: string | Uint8Array) => new TextEncoder().encode(s as string)
  assert.deepEqual(tdx.request().collateral, {
    ...TDX.tdxCollateral,
    tcbInfo: text(TDX.tdxCollateral.tcbInfo),
    qeIdentity: text(TDX.tdxCollateral.qeIdentity),
    pckCrl: text(TDX.tdxCollateral.pckCrl),
    rootCaCrl: TDX.tdxCollateral.rootCaCrl,
  })
})

test("each verifier answer maps to its c8s-verify error code", async () => {
  const rejected = (failures: string[], extra: Record<string, unknown> = {}) =>
    Object.assign(new Error("policy rejected"), {
      kind: "policy_rejected",
      failures,
      ...extra,
    })
  const cases: { name: string; thrown: unknown; want: string }[] = [
    {
      name: "report_data",
      thrown: rejected(["report_data_match"]),
      want: "report_data_mismatch",
    },
    {
      name: "RTMR[3]",
      thrown: rejected(["rtmr_match[3]"]),
      want: "rtmr3_denied",
    },
    {
      name: "RTMR[3] binding",
      thrown: rejected(["rtmr3_binding_match"]),
      want: "rtmr3_denied",
    },
    {
      name: "RTMR[1]",
      thrown: rejected(["rtmr_match[1]"]),
      want: "rtmr_denied",
    },
    {
      name: "RTMR[2]",
      thrown: rejected(["rtmr_match[2]"]),
      want: "rtmr_denied",
    },
    {
      name: "init data",
      thrown: rejected(["init_data_match"]),
      want: "init_data_denied",
    },
    {
      name: "HOSTDATA",
      thrown: rejected(["host_data_match"]),
      want: "init_data_denied",
    },
    {
      name: "HOSTDATA binding",
      thrown: rejected(["host_data_binding_match"]),
      want: "init_data_denied",
    },
    {
      name: "MRTD",
      thrown: rejected(["mrtd_match"]),
      want: "measurement_denied",
    },
    {
      name: "launch digest",
      thrown: rejected(["launch_digest_match"]),
      want: "measurement_denied",
    },
    {
      name: "SNP TCB floor",
      thrown: rejected(["min_tcb_met"]),
      want: "tcb_denied",
    },
    {
      name: "unpinned Azure paravisor",
      thrown: rejected(["tpm_measurement_required"]),
      want: "measurement_incomplete",
    },
    {
      name: "TDX TCB status",
      thrown: rejected(["tcb_status_accepted"]),
      want: "tcb_denied",
    },
    {
      name: "revoked chain",
      thrown: rejected(["crl_ok"]),
      want: "collateral_denied",
    },
    {
      name: "outdated collateral",
      thrown: rejected(["collateral tcb-info 00a06d080000"]),
      want: "collateral_denied",
    },
    // Revocation outranks every other broken rule.
    {
      name: "revoked and mismatched",
      thrown: rejected(["report_data_match", "crl_ok"]),
      want: "collateral_denied",
    },
    {
      name: "debug",
      thrown: rejected(["debug"]),
      want: "verification_failed",
    },
    {
      name: "VMPL",
      thrown: rejected(["vmpl"]),
      want: "verification_failed",
    },
    {
      name: "migratable TD",
      thrown: rejected(["migratable"]),
      want: "verification_failed",
    },
    {
      name: "migration agent",
      thrown: rejected(["migrate_ma"]),
      want: "verification_failed",
    },
    {
      name: "missing collateral",
      thrown: Object.assign(new Error("needs a CRL"), {
        kind: "collateral_required",
      }),
      want: "collateral_required",
    },
    {
      name: "bad requirements",
      thrown: Object.assign(new Error("bad"), {
        kind: "invalid_request",
      }),
      want: "invalid_request",
    },
    {
      name: "not genuine",
      thrown: Object.assign(new Error("signature"), {
        kind: "verification_failed",
      }),
      want: "verification_failed",
    },
    {
      name: "unknown kind",
      thrown: Object.assign(new Error("?"), {
        kind: "something_new",
      }),
      want: "verification_failed",
    },
    {
      name: "no kind",
      thrown: new Error("plain"),
      want: "verification_failed",
    },
  ]
  for (const c of cases) {
    const verify = (() => {
      throw c.thrown
    }) as VerifyHardware
    await assert.rejects(
      verifyEvidenceWith(
        verify,
        {},
        {
          ...TDX,
          platform: "tdx",
          tdxImage: IMAGE,
        },
      ),
      (e: unknown) => {
        assert.ok(e instanceof C8sVerifyError, c.name)
        assert.equal(e.code, c.want, c.name)
        const failures = (c.thrown as { failures?: string[] }).failures
        if (failures !== undefined) {
          assert.deepEqual(e.details.failures, failures, c.name)
        }
        return true
      },
      c.name,
    )
  }
})

/** A passing TDX result for the IMAGE pin, with `overrides`. */
function tdxResult(overrides: Record<string, unknown> = {}): HardwareResult {
  return {
    platform: "tdx",
    checks: ["crl_ok", "tcb_status_accepted", "mrtd_match", "rtmr_match[1]", "rtmr_match[2]"],
    firmware: {
      fmspc: "00a06d080000",
      status: "UpToDate",
      moduleStatus: "UpToDate",
      qeStatus: "UpToDate",
      advisoryIds: [],
    },
    tcbSvn: "00",
    collateral: [
      {
        name: "tcb-info x",
        nextUpdateUnixSeconds: Math.floor(Date.now() / 1000) + 60,
        current: true,
        stale: false,
      },
    ],
    claims: {
      launchDigest: IMAGE.mrtd,
      reportData: "00".repeat(64),
      initData: "00".repeat(48),
      signedData: "",
      platformData: {
        rtmr_1: IMAGE.rtmr1,
        rtmr_2: IMAGE.rtmr2,
      },
    },
    ...overrides,
  }
}

const imagePolicy = {
  ...TDX,
  platform: "tdx",
  tdxImage: IMAGE,
}

test("a passing result without current collateral fails closed", async () => {
  const cases = [
    {
      name: "current",
      collateral: tdxResult().collateral,
      want: undefined,
    },
    {
      name: "expired but marked current",
      collateral: [
        {
          name: "tcb-info x",
          current: true,
          stale: false,
          nextUpdateUnixSeconds: 0,
        },
      ],
      want: "collateral tcb-info x not current",
    },
    {
      name: "absent",
      collateral: undefined,
      want: "collateral none listed",
    },
    {
      name: "empty",
      collateral: [],
      want: "collateral none listed",
    },
    {
      name: "stale",
      collateral: [
        {
          name: "tcb-info x",
          current: false,
          stale: true,
        },
      ],
      want: "collateral tcb-info x not current",
    },
    {
      name: "current but stale",
      collateral: [
        {
          name: "tcb-info x",
          current: true,
          stale: true,
        },
      ],
      want: "collateral tcb-info x not current",
    },
    {
      name: "no current field",
      collateral: [
        {
          name: "qe-identity",
        },
      ],
      want: "collateral qe-identity not current",
    },
  ]
  for (const c of cases) {
    const run = verifyEvidenceWith(
      answering(
        tdxResult({
          collateral: c.collateral,
        }),
      ),
      {},
      imagePolicy,
    )
    if (c.want === undefined) {
      assert.equal((await run).ok, true, c.name)
      continue
    }
    await assert.rejects(
      run,
      (e: unknown) =>
        e instanceof C8sVerifyError &&
        e.code === "collateral_denied" &&
        (e.details.failures as string[]).includes(c.want),
      c.name,
    )
  }
})

function boundResult(rtmr3: unknown, extra: Record<string, unknown> = {}): HardwareResult {
  const base = tdxResult()
  return tdxResult({
    checks: [...base.checks, "rtmr3_binding_match"],
    claims: {
      ...base.claims,
      platformData: {
        ...base.claims.platformData,
        rtmr_3: rtmr3,
      },
    },
    ...extra,
  })
}

// An RTMR[3] binding the verifier held must come with the register it held.
test("a held RTMR[3] binding without a well-formed RTMR[3] fails closed", async () => {
  const run = (rtmr3: unknown) =>
    verifyEvidenceWith(
      answering(boundResult(rtmr3)),
      {},
      {
        ...imagePolicy,
        rtmr3Binding: {
          anchorDigest: HEX48("05"),
        },
      },
    )
  assert.deepEqual((await run(HEX48("0a"))).rtmrsPinned, [
    `1:${IMAGE.rtmr1}`,
    `2:${IMAGE.rtmr2}`,
    `3:${HEX48("0a")}`,
  ])
  for (const rtmr3 of [undefined, "zz", HEX48("0A")]) {
    await assert.rejects(
      run(rtmr3),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "rtmr3_denied",
      String(rtmr3),
    )
  }
})
