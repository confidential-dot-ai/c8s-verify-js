// How the JS options reach attestation-rs's generic verify entry, and how
// its answers come back as c8s-verify error codes.

import { test } from "node:test"
import assert from "node:assert/strict"

import { verifyEvidenceWith, type Verifiers, type VerifyEvidenceOptions } from "../src/verify.js"
import { C8sVerifyError } from "../src/errors.js"
import { bytesToBase64, hexToBytes } from "../src/base64.js"
import { snpCrl, tdxCollateral } from "./collateral.js"

const HEX48 = (b: string) => b.repeat(48)
const HEX32 = (b: string) => b.repeat(32)
const b64 = (hex: string) => bytesToBase64(hexToBytes(hex))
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

/** A verifier that records the policies it is handed, then refuses. */
function capturing(): { verifiers: Verifiers; policies: () => Record<string, unknown> } {
  let seen: Record<string, unknown> | undefined
  return {
    verifiers: {
      collateralNeeded: () => Promise.resolve("[]"),
      verify: (_envelope, policies) => {
        seen = JSON.parse(policies) as Record<string, unknown>
        throw Object.assign(new Error("captured"), {
          kind: "verification_failed",
        })
      },
    },
    policies: () => seen!,
  }
}

test("each option reaches the verifier under its platform's param", async () => {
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
        measurements: [HEX48("bb")],
        minTcb: {
          bootloader: 1,
          tee: 2,
          snp: 3,
          microcode: 4,
        },
      },
      want: {
        report_data: bytesToBase64(REPORT_DATA),
        host_data: b64(HEX32("aa")),
        launch_digest: [b64(HEX48("bb"))],
        min_tcb: {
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
        host_data_binding: {
          anchor_digest: b64(HEX32("ee")),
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
        host_data: b64(HEX32("aa")),
        launch_digest: [b64(HEX48("bb"))],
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
        report_data: bytesToBase64(REPORT_DATA),
        init_data: b64(HEX32("aa")),
        mrtd: [b64(IMAGE.mrtd)],
        rtmr1: [b64(IMAGE.rtmr1)],
        rtmr2: [b64(IMAGE.rtmr2)],
        rtmr3: [b64(HEX48("04"))],
        accepted_tcb_statuses: ["UpToDate", "OutOfDate"],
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
        accepted_tcb_statuses: ["UpToDate"],
        rtmr3_binding: {
          anchor_digest: b64(HEX48("05")),
          extends: [DIGEST],
        },
      },
    },
    {
      name: "a journal binding is matched after, not sent",
      options: {
        ...TDX,
        platform: "tdx",
        tdxImage: IMAGE,
        rtmr3Binding: {
          anchorDigest: HEX48("05"),
          journal: [DIGEST],
        },
      },
      want: {
        rtmr3_binding: undefined,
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
        report_data: bytesToBase64(REPORT_DATA),
        init_data: b64(HEX32("aa")),
        mrtd: [b64(IMAGE.mrtd)],
        rtmr1: [b64(IMAGE.rtmr1)],
        rtmr2: [b64(IMAGE.rtmr2)],
        rtmr3: [b64(HEX48("04"))],
      },
    },
  ]
  for (const c of cases) {
    const { verifiers, policies } = capturing()
    await assert.rejects(verifyEvidenceWith(verifiers, {}, c.options), c.name)
    const platform = c.options.platform ?? "snp"
    assert.deepEqual(Object.keys(policies()), [platform], c.name)
    const params = policies()[platform] as Record<string, unknown>
    for (const [key, want] of Object.entries(c.want)) {
      assert.deepEqual(params[key], want, `${c.name}: ${key}`)
    }
  }
})

test("each verifier answer maps to its c8s-verify error code", async () => {
  const rejected = (failures: string[]) =>
    Object.assign(new Error("policy rejected"), {
      kind: "policy_rejected",
      failures,
      result: {
        platform: "tdx",
        passed: false,
        claims: {
          launch_digest: HEX48("01"),
        },
      },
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
        kind: "collateral_unavailable",
      }),
      want: "collateral_required",
    },
    {
      name: "bad params",
      thrown: Object.assign(new Error("bad"), {
        kind: "bad_request",
      }),
      want: "invalid_request",
    },
    {
      name: "other platform",
      thrown: Object.assign(new Error("az-tdx"), {
        kind: "platform_not_allowed",
      }),
      want: "verification_failed",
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
    const verifiers: Verifiers = {
      collateralNeeded: () => Promise.resolve("[]"),
      verify: () => {
        throw c.thrown
      },
    }
    await assert.rejects(
      verifyEvidenceWith(
        verifiers,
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
          assert.ok(e.details.result, c.name)
        }
        return true
      },
      c.name,
    )
  }
})

// A verdict is checked, not trusted: one that passed but lists collateral
// that is missing or not current fails closed.
test("a passing verdict without current collateral fails closed", async () => {
  const verdict = (collateral: unknown) => ({
    platform: "tdx",
    passed: true,
    report_data_match: null,
    mrtd_match: true,
    rtmr_match: [null, true, true, null],
    crl_ok: true,
    tcb_status_accepted: true,
    tcb_status: {
      tcb_status: "UpToDate",
      fmspc: "00a06d080000",
      advisory_ids: [],
    },
    collateral,
    claims: {
      launch_digest: IMAGE.mrtd,
      platform_data: {
        rtmr_1: IMAGE.rtmr1,
        rtmr_2: IMAGE.rtmr2,
      },
    },
  })
  const cases = [
    {
      name: "current",
      collateral: [
        {
          name: "tcb-info x",
          current: true,
        },
      ],
      want: undefined,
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
    const verifiers: Verifiers = {
      collateralNeeded: () => Promise.resolve("[]"),
      verify: () => Promise.resolve(JSON.stringify(verdict(c.collateral))),
    }
    const run = verifyEvidenceWith(
      verifiers,
      {},
      {
        ...TDX,
        platform: "tdx",
        tdxImage: IMAGE,
      },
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

// An RTMR[3] binding the verifier held must come with the register it held.
test("a held RTMR[3] binding without a well-formed RTMR[3] fails closed", async () => {
  const run = (rtmr3: unknown) =>
    verifyEvidenceWith(
      {
        collateralNeeded: () => Promise.resolve("[]"),
        verify: () =>
          Promise.resolve(
            JSON.stringify({
              platform: "tdx",
              passed: true,
              mrtd_match: true,
              rtmr_match: [null, true, true, null],
              rtmr3_binding_match: true,
              crl_ok: true,
              tcb_status_accepted: true,
              tcb_status: {
                tcb_status: "UpToDate",
                fmspc: "00a06d080000",
                advisory_ids: [],
              },
              collateral: [
                {
                  name: "tcb-info x",
                  current: true,
                },
              ],
              claims: {
                launch_digest: IMAGE.mrtd,
                platform_data: {
                  rtmr_1: IMAGE.rtmr1,
                  rtmr_2: IMAGE.rtmr2,
                  rtmr_3: rtmr3,
                },
              },
            }),
          ),
      },
      {},
      {
        ...TDX,
        platform: "tdx",
        tdxImage: IMAGE,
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
