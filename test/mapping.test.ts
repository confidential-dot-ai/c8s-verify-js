// How the JS options reach the hardware verifier's typed request, and how
// its answers come back as c8s-verify error codes.

import { test } from "node:test"
import assert from "node:assert/strict"
import { isDeepStrictEqual } from "node:util"

import type { HardwareRequest } from "@confidential.ai/attestation-js"
import { verifyEvidenceWith, type VerifyEvidenceOptions } from "../src/verify.js"
import {
  verifyHardwareWith,
  type HardwarePolicy,
  type HardwareResult,
  type VerifyHardware,
} from "../src/hardware.js"
import { C8sVerifyError } from "../src/errors.js"
import { hexToBytes } from "../src/base64.js"
import { snpCrl, tdxCollateral } from "./collateral.js"

const HEX48 = (b: string) => b.repeat(48)
const HEX32 = (b: string) => b.repeat(32)
const DIGEST = `sha256:${HEX32("cd")}`
const DIGEST2 = `sha256:${HEX32("ef")}`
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
function capturing(): {
  verify: VerifyHardware
  called: () => boolean
  request: () => HardwareRequest
} {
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
    called: () => seen !== undefined,
    request: () => {
      assert.ok(seen, "the verifier was not called")
      return seen
    },
  }
}

/** A verifier that answers every request with `result`. */
function answering(result: unknown): VerifyHardware {
  return (() => Promise.resolve(result)) as VerifyHardware
}

test("two pins on one register are refused before the verifier runs", async () => {
  const cases = [
    {
      platform: "snp",
      initData: hexToBytes(HEX32("aa")),
      hostDataPin: {
        anchorDigest: HEX32("ee"),
      },
    },
    {
      platform: "tdx",
      rtmrs: {
        3: HEX48("04"),
      },
      rtmr3Pin: {
        anchorDigest: HEX48("ee"),
      },
    },
  ]
  for (const c of cases) {
    const { verify, called } = capturing()
    await assert.rejects(
      verifyHardwareWith(verify, {
        evidence: {},
        measurements: [],
        rtmrs: {},
        ...c,
      }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      c.platform,
    )
    assert.equal(called(), false, c.platform)
  }
})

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
  const vlek = capturing()
  const VLEK = {
    snpVlekCrl: SNP.snpCrl,
  }
  await assert.rejects(verifyEvidenceWith(vlek.verify, {}, VLEK))
  assert.deepEqual(vlek.request().collateral, VLEK)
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
    const verify = (() => Promise.reject(c.thrown as Error)) as VerifyHardware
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

test("a TCB rejection reports the graded status", async () => {
  const firmware = {
    fmspc: "00a06d080000",
    status: "OutOfDate",
  }
  const verify = (() =>
    Promise.reject(
      Object.assign(new Error("rejected"), {
        kind: "policy_rejected",
        failures: ["tcb_status_accepted"],
        firmware,
      }),
    )) as VerifyHardware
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
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "tcb_denied" &&
      e.details.status === "OutOfDate" &&
      e.details.fmspc === "00a06d080000",
  )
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

test("an inherited FMC minimum reaches the verifier", async () => {
  class Floor {
    bootloader = 1
    tee = 2
    snp = 3
    microcode = 4
    get fmc() {
      return this.microcode + 1
    }
  }
  const probe = capturing()
  await assert.rejects(
    verifyEvidenceWith(
      probe.verify,
      {},
      {
        ...SNP,
        minTcb: new Floor(),
      },
    ),
  )
  assert.deepEqual(probe.request().requirements.minTcb, {
    bootloader: 1,
    tee: 2,
    snp: 3,
    microcode: 4,
    fmc: 5,
  })
})

test("an unchecked SNP minimum cannot satisfy policy", async () => {
  const result = {
    platform: "snp",
    checks: ["crl_ok"],
    collateral: tdxResult().collateral,
  }
  const minTcb = {
    bootloader: 1,
    tee: 2,
    snp: 3,
    microcode: 4,
  }
  await assert.rejects(
    verifyEvidenceWith(answering(result), {}, { ...SNP, minTcb }),
    (e: unknown) =>
      e instanceof C8sVerifyError && e.code === "tcb_denied" && e.message.includes("min_tcb_met"),
  )
})

test("TDX 1.5 can fail on current firmware alone", async () => {
  const reject = rejecting({
    failures: ["tcb_status_accepted"],
    firmware: {
      status: "UpToDate",
      currentStatus: "OutOfDate",
    },
  })
  await assert.rejects(
    verifyEvidenceWith(reject, {}, imagePolicy),
    (e: unknown) =>
      e instanceof C8sVerifyError && e.code === "tcb_denied" && e.details.status === "OutOfDate",
  )
})

// A result is checked, not trusted: one that passed but lists collateral
// that is missing or not current fails closed.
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

// A requested check the result does not list was not enforced, so it fails
// closed with the code of the rule it stands for.
test("a passing result that omits a requested check fails closed", async () => {
  const cases = [
    {
      omit: "mrtd_match",
      want: "measurement_denied",
    },
    {
      omit: "rtmr_match[1]",
      want: "rtmr_denied",
    },
    {
      omit: "tcb_status_accepted",
      want: "tcb_denied",
    },
    {
      omit: "crl_ok",
      want: "collateral_denied",
    },
  ]
  for (const c of cases) {
    const checks = tdxResult().checks.filter((check) => check !== c.omit)
    await assert.rejects(
      verifyEvidenceWith(answering(tdxResult({ checks })), {}, imagePolicy),
      (e: unknown) =>
        e instanceof C8sVerifyError &&
        e.code === c.want &&
        (e.details.failures as string[]).includes(c.omit),
      c.omit,
    )
  }
})

const BINDING_PIN = {
  anchorDigest: HEX32("ee"),
}

/** Policies, each with the checks its pins require and the code each omission fails with. */
const REQUIRED_CHECKS: {
  name: string
  policy: Omit<HardwarePolicy, "evidence">
  codes: Record<string, string>
}[] = [
  {
    name: "snp with init data",
    policy: {
      platform: "snp",
      reportData: REPORT_DATA,
      initData: hexToBytes(HEX32("aa")),
      measurements: [HEX48("bb")],
      rtmrs: {},
      minTcb: {
        bootloader: 1,
        tee: 2,
        snp: 3,
        microcode: 4,
      },
    },
    codes: {
      crl_ok: "collateral_denied",
      report_data_match: "report_data_mismatch",
      host_data_match: "init_data_denied",
      launch_digest_match: "measurement_denied",
      min_tcb_met: "tcb_denied",
    },
  },
  {
    name: "snp with a HOSTDATA binding",
    policy: {
      platform: "snp",
      measurements: [],
      rtmrs: {},
      hostDataPin: BINDING_PIN,
    },
    codes: {
      crl_ok: "collateral_denied",
      host_data_binding_match: "init_data_denied",
    },
  },
  {
    name: "tdx with register pins",
    policy: {
      platform: "tdx",
      reportData: REPORT_DATA,
      initData: hexToBytes(HEX32("aa")),
      measurements: [IMAGE.mrtd],
      rtmrs: {
        1: IMAGE.rtmr1,
        2: IMAGE.rtmr2,
        3: HEX48("04"),
      },
    },
    codes: {
      crl_ok: "collateral_denied",
      tcb_status_accepted: "tcb_denied",
      report_data_match: "report_data_mismatch",
      init_data_match: "init_data_denied",
      mrtd_match: "measurement_denied",
      "rtmr_match[1]": "rtmr_denied",
      "rtmr_match[2]": "rtmr_denied",
      "rtmr_match[3]": "rtmr3_denied",
    },
  },
  {
    name: "tdx with an RTMR[3] binding",
    policy: {
      platform: "tdx",
      measurements: [],
      rtmrs: {},
      rtmr3Pin: {
        anchorDigest: HEX48("ee"),
      },
    },
    codes: {
      crl_ok: "collateral_denied",
      tcb_status_accepted: "tcb_denied",
      rtmr3_binding_match: "rtmr3_denied",
    },
  },
]

test("a passing result that omits any one requested check fails with that check's code", async () => {
  for (const { name, policy, codes } of REQUIRED_CHECKS) {
    const verifyListing = (checks: string[]) =>
      verifyHardwareWith(
        answering({
          platform: policy.platform,
          checks,
          collateral: tdxResult().collateral,
        }),
        {
          ...policy,
          evidence: {},
        },
      )
    const required = Object.keys(codes)
    assert.equal((await verifyListing(required)).platform, policy.platform, name)
    for (const [omit, code] of Object.entries(codes)) {
      await assert.rejects(
        verifyListing(required.filter((check) => check !== omit)),
        (e: unknown) => {
          assert.ok(e instanceof C8sVerifyError)
          assert.equal(e.code, code)
          assert.deepEqual(e.details.failures, [omit])
          return true
        },
        `${name}: ${omit}`,
      )
    }
  }
})

test("the SNP generation reaches the verifier as AMD's name, and an unknown one is refused", async () => {
  const policy = {
    platform: "snp",
    evidence: {},
    measurements: [],
    rtmrs: {},
  }
  const known = capturing()
  await assert.rejects(
    verifyHardwareWith(known.verify, {
      ...policy,
      generation: "GENOA",
    }),
  )
  assert.deepEqual(known.request().collateral, {
    generation: "Genoa",
  })
  const unknown = capturing()
  await assert.rejects(
    verifyHardwareWith(unknown.verify, {
      ...policy,
      generation: "rome",
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
  assert.equal(unknown.called(), false)
})

/** A verifier that rejects every request on policy, carrying `rejection`. */
function rejecting(rejection: Record<string, unknown>): VerifyHardware {
  const error = Object.assign(
    new Error("policy rejected"),
    {
      kind: "policy_rejected",
    },
    rejection,
  )
  return () => Promise.reject(error)
}

test("a policy rejection reports what the evidence showed", async () => {
  const observed = {
    reportData: "0a".repeat(64),
    initData: HEX32("0b"),
    launchDigest: HEX48("0c"),
    rtmrs: [HEX48("10"), HEX48("11"), HEX48("12"), HEX48("13")],
  }
  const snpBinding = {
    ...SNP,
    measurements: [],
    hostDataBinding: {
      anchorDigest: HEX32("ee"),
    },
  }
  const cases = [
    {
      failure: "report_data_match",
      want: "report_data_mismatch",
      got: observed.reportData,
      opts: {
        ...imagePolicy,
        expectedReportData: REPORT_DATA,
      },
    },
    {
      failure: "host_data_binding_match",
      want: "init_data_denied",
      got: observed.initData,
      opts: snpBinding,
    },
    {
      failure: "rtmr_match[1]",
      want: "rtmr_denied",
      got: HEX48("11"),
      opts: imagePolicy,
    },
    {
      failure: "rtmr_match[2]",
      want: "rtmr_denied",
      got: HEX48("12"),
      opts: imagePolicy,
    },
    {
      failure: "rtmr_match[3]",
      want: "rtmr3_denied",
      got: HEX48("13"),
      opts: {
        ...imagePolicy,
        expectedRtmr3: HEX48("04"),
      },
    },
  ]
  for (const c of cases) {
    await assert.rejects(
      verifyEvidenceWith(
        rejecting({
          failures: [c.failure],
          observed,
        }),
        {},
        c.opts,
      ),
      (e: unknown) => e instanceof C8sVerifyError && e.code === c.want && e.details.got === c.got,
      c.failure,
    )
  }
  await assert.rejects(
    verifyEvidenceWith(
      rejecting({
        failures: ["mrtd_match"],
        observed,
      }),
      {},
      imagePolicy,
    ),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "measurement_denied" &&
      e.details.measurement === observed.launchDigest &&
      e.message.includes(observed.launchDigest),
  )
})

test("an expired record is named among the broken rules", async () => {
  const expired = rejecting({
    failures: ["collateral expired"],
    expired: ["tcb-info 00a06d080000", "root-crl"],
  })
  await assert.rejects(
    verifyEvidenceWith(expired, {}, imagePolicy),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "collateral_denied" &&
      isDeepStrictEqual(e.details.failures, [
        "collateral tcb-info 00a06d080000",
        "collateral root-crl",
      ]),
  )
})

test("missing collateral names the records to fetch", async () => {
  const url = "https://kdsintf.amd.com/vcek/v1/Genoa/crl"
  const verify = (() =>
    Promise.reject(
      Object.assign(new Error("AMD CRL required"), {
        kind: "collateral_required",
        missing: [url],
      }),
    )) as VerifyHardware
  await assert.rejects(
    verifyEvidenceWith(verify, {}, SNP),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "collateral_required" &&
      isDeepStrictEqual(e.details.missing, [url]),
  )
})

test("a result reports its claims under their attestation-rs names", async () => {
  const r = await verifyEvidenceWith(answering(tdxResult()), {}, imagePolicy)
  assert.deepEqual(r.claims, {
    launch_digest: IMAGE.mrtd,
    report_data: "00".repeat(64),
    signed_data: "",
    init_data: "00".repeat(48),
    tcb: {
      type: "Tdx",
      tcb_svn: "00",
    },
    platform_data: {
      rtmr_1: IMAGE.rtmr1,
      rtmr_2: IMAGE.rtmr2,
    },
  })
})

/** A result holding an RTMR[3] binding, reporting `platformData.rtmr_3` and `extra`. */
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

// The verifier names the journal prefix the register proves; the result
// reports only that, and only if it is a prefix of the caller's journal.
test("a journal binding reports exactly the measured prefix", async () => {
  const run = (extra: Record<string, unknown>) =>
    verifyEvidenceWith(
      answering(boundResult(HEX48("0a"), extra)),
      {},
      {
        ...imagePolicy,
        rtmr3Binding: {
          anchorDigest: HEX48("05"),
          journal: [DIGEST, DIGEST2],
        },
      },
    )
  assert.deepEqual(
    (
      await run({
        measuredPrefix: [],
      })
    ).rtmr3Extends,
    [],
  )
  assert.deepEqual(
    (
      await run({
        measuredPrefix: [DIGEST],
      })
    ).rtmr3Extends,
    [DIGEST],
  )
  for (const measuredPrefix of [undefined, [DIGEST2], [DIGEST, DIGEST2, DIGEST]]) {
    await assert.rejects(
      run({ measuredPrefix }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "rtmr3_denied",
      JSON.stringify(measuredPrefix),
    )
  }
})
