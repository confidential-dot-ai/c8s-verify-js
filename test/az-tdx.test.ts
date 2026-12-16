import { test } from "node:test"
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import {
  verifyAttestation,
  verifyEvidence as verifyEvidenceAnyTime,
  type VerifyEvidenceOptions,
} from "../src/verify.js"
import { generateNonce } from "../src/nonce.js"
import { buildBundle } from "./helpers.js"
import { C8sVerifyError } from "../src/errors.js"
import { verifyAzureTdxEvidence, type AzureTdxEvidence } from "../src/index.js"
import type { Evidence, AzTdxEvidence } from "../src/evidence-types.js"
import { hardwareVerify, OCT_2026, pinClock, tdxCollateral } from "./collateral.js"

pinClock(OCT_2026)
// Intel grades the fixture's TDX module OutOfDate, so every check accepts it.
const COLLATERAL = {
  tdxCollateral: tdxCollateral("00806f050000"),
  tdxTcbStatuses: ["UpToDate" as const, "OutOfDate" as const],
}

function verifyEvidence(evidence: Evidence, opts: VerifyEvidenceOptions) {
  return verifyEvidenceAnyTime(evidence, { ...COLLATERAL, ...opts })
}

// Run from source via tsx; fixtures live alongside this file in test/fixtures.
const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures")

// A recorded Azure TDX (az-tdx) attestation: an HCL report wrapping the TD
// report, the Intel-signed TD quote, and the vTPM quote. Copied verbatim from
// attestation-rs' recorded fixture (test_data/az_tdx/evidence-v1.json), the same
// bundle the Rust and Go verifiers exercise. The envelope is { platform, evidence }.
async function tdxEvidence(): Promise<Evidence> {
  return JSON.parse(await readFile(join(FIX, "az-tdx-evidence.json"), "utf8")).evidence as Evidence
}

// MRTD (TD launch measurement) surfaced by the verifier as claims.launchDigest.
// This is what a client would pin for the workload/node image on Azure TDX.
const TDX_MRTD =
  "024a32b070383331181619fa387cb4d55d1e38879f989933055ccad5bc2db795d1737b66205949d15469dc8c1ba7ab7b"

// --- The hardware verifier on az-tdx: full verification including the vTPM quote ---
//
// It verifies the HCL-wrapped TD report AND the vTPM quote — the TPM
// signature against the AK in the HCL runtime data, the AK->TEE binding, the
// TD quote's ECDSA signature, DCAP chain and Intel collateral, the TD debug
// policy, and the freshness anchor in the quote's extraData.

const requirements = {
  acceptedTcbStatuses: COLLATERAL.tdxTcbStatuses,
}

test("the hardware verifier verifies the TD quote + vTPM quote of a recorded az-tdx bundle", async () => {
  const out = await hardwareVerify("az-tdx", await tdxEvidence(), requirements, COLLATERAL)
  const checks: readonly string[] = out.checks
  assert.equal(out.platform, "az-tdx")
  assert.equal(checks.includes("crl_ok"), true, "TD quote signature + DCAP chain + collateral")
  assert.equal(checks.includes("report_data_match"), false, "no expected anchor → not compared")
  assert.equal("firmware" in out && out.firmware.status, "OutOfDate")
  assert.equal(out.claims.launchDigest, TDX_MRTD, "MRTD surfaces as claims.launchDigest")
})

// The fixture's vTPM quote binds the ASCII nonce "challenge".
const NONCE = new TextEncoder().encode("challenge")

test("the hardware verifier confirms az-tdx freshness with the paravisor's measurement", async () => {
  const pinned = {
    ...requirements,
    challenge: NONCE,
    measurements: [TDX_MRTD],
  }
  const out = await hardwareVerify("az-tdx", await tdxEvidence(), pinned, COLLATERAL)
  const checks: readonly string[] = out.checks
  assert.equal(checks.includes("report_data_match"), true)
  assert.equal(out.challengeBinding, "tpm_nonce")
})

test("the hardware verifier refuses a matching az-tdx anchor without the paravisor's measurement", async () => {
  await assert.rejects(
    hardwareVerify(
      "az-tdx",
      await tdxEvidence(),
      {
        ...requirements,
        challenge: NONCE,
      },
      COLLATERAL,
    ),
    (e: unknown) =>
      (e as { kind?: unknown }).kind === "policy_rejected" &&
      (e as { failures: string[] }).failures.includes("tpm_measurement_required"),
  )
})

test("the hardware verifier fails closed (throws) on an az-tdx freshness mismatch", async () => {
  await assert.rejects(
    hardwareVerify(
      "az-tdx",
      await tdxEvidence(),
      {
        ...requirements,
        challenge: new Uint8Array(48),
      },
      COLLATERAL,
    ),
    (e: unknown) =>
      (e as { kind?: unknown }).kind === "policy_rejected" &&
      (e as { failures: string[] }).failures.includes("report_data_match"),
  )
})

// --- Policy layer routing: verifyEvidence with platform:"az-tdx" ---

test("verifyEvidence(platform:az-tdx) verifies and pins the MRTD", async () => {
  const res = await verifyEvidence(await tdxEvidence(), {
    platform: "az-tdx",
    measurements: [TDX_MRTD],
  })
  assert.equal(res.ok, true)
  assert.equal(res.platform, "az-tdx")
  assert.equal(res.measurement, TDX_MRTD)
})

test("verifyEvidence(platform:az-tdx) needs no generation (TDX collateral is Intel PCS/DCAP)", async () => {
  const res = await verifyEvidence(await tdxEvidence(), {
    platform: "az-tdx",
  })
  assert.equal(res.ok, true)
  assert.equal(res.platform, "az-tdx")
})

test("verifyEvidence(platform:az-tdx) denies an MRTD outside the allowlist", async () => {
  await assert.rejects(
    verifyEvidence(await tdxEvidence(), {
      platform: "az-tdx",
      measurements: ["00".repeat(48)],
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "measurement_denied",
  )
})

test("verifyEvidence(platform:az-tdx) fails closed when the freshness anchor is wrong", async () => {
  await assert.rejects(
    verifyEvidence(await tdxEvidence(), {
      platform: "az-tdx",
      expectedReportData: new Uint8Array(48),
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "report_data_mismatch",
  )
})

test("verifyEvidence(platform:az-tdx) passes with a matching freshness anchor", async () => {
  const res = await verifyEvidence(await tdxEvidence(), {
    platform: "az-tdx",
    measurements: [TDX_MRTD],
    expectedReportData: NONCE,
  })
  assert.equal(res.reportDataMatch, true)
})

test("verifyEvidence(platform:az-tdx) refuses a matching anchor without measurements", async () => {
  await assert.rejects(
    verifyEvidence(await tdxEvidence(), {
      platform: "az-tdx",
      expectedReportData: NONCE,
    }),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "measurement_incomplete" &&
      (e.details.failures as string[]).includes("tpm_measurement_required"),
  )
})

test("verifyEvidence(platform:az-tdx) warns (does not fail) when no anchor is supplied", async () => {
  const res = await verifyEvidence(await tdxEvidence(), {
    platform: "az-tdx",
  })
  assert.equal(res.reportDataMatch, null)
  assert.ok(
    res.warnings.some((w) => w.includes("report_data freshness")),
    "should warn that freshness was not verified",
  )
})

// --- az-tdx is TDX for policy purposes, not a platform of its own ---
//
// MRTD alone covers only the TDVF firmware wherever the TD runs; the guest
// kernel and rootfs live in RTMR[1]/RTMR[2], and the operator-key chain in
// RTMR[3]. az-tdx evidence carries all of them under claims.platform_data,
// exactly as bare TDX does. Refusing the pins here — which the verifier used
// to do, on the strength of the platform tag alone — left an az-tdx
// deployment on MRTD-only policy with no pin available and no warning. The
// recorded fixture's registers are all-zero, so the tuple below is the TD's
// real image tuple, not a placeholder.
const AZ_TDX_ZERO = "00".repeat(48)
const AZ_TDX_IMAGE = {
  mrtd: TDX_MRTD,
  rtmr1: AZ_TDX_ZERO,
  rtmr2: AZ_TDX_ZERO,
}

test("verifyAzureTdxEvidence matches Azure TDX status, image checks and missing-pin warnings", async () => {
  const evidence = (await tdxEvidence()) as AzureTdxEvidence
  for (const options of [
    {},
    {
      tdxImage: AZ_TDX_IMAGE,
      expectedRtmr3: AZ_TDX_ZERO,
    },
  ]) {
    assert.deepEqual(
      await verifyAzureTdxEvidence(evidence, { ...COLLATERAL, ...options }),
      await verifyEvidence(evidence, {
        platform: "az-tdx",
        ...options,
      }),
    )
  }
  const wrongImage = {
    ...AZ_TDX_IMAGE,
    rtmr1: "ff".repeat(48),
  }
  await assert.rejects(
    verifyAzureTdxEvidence(evidence, {
      ...COLLATERAL,
      tdxImage: wrongImage,
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "rtmr_denied",
  )
})

test("verifyEvidence(platform:az-tdx) enforces the full image tuple", async () => {
  const res = await verifyEvidence(await tdxEvidence(), {
    platform: "az-tdx",
    tdxImage: AZ_TDX_IMAGE,
  })
  assert.equal(res.ok, true)
  assert.deepEqual(res.rtmrsPinned, [`1:${AZ_TDX_ZERO}`, `2:${AZ_TDX_ZERO}`])
  assert.ok(!res.warnings.some((w) => w.includes("not platform-complete")))
})

test("verifyEvidence(platform:az-tdx) denies a wrong RTMR[1] even though MRTD matches", async () => {
  await assert.rejects(
    verifyEvidence(await tdxEvidence(), {
      platform: "az-tdx",
      tdxImage: {
        ...AZ_TDX_IMAGE,
        rtmr1: "ff".repeat(48),
      },
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "rtmr_denied",
  )
})

// The vTPM entry point takes no RTMR[3] argument, so the pin is enforced
// against the verified claim. It must hold both ways round: a matching pin
// passes, a wrong one is denied — never quietly reported as enforced.
test("verifyEvidence(platform:az-tdx) enforces an RTMR[3] pin from the verified claims", async () => {
  const res = await verifyEvidence(await tdxEvidence(), {
    platform: "az-tdx",
    tdxImage: AZ_TDX_IMAGE,
    expectedRtmr3: AZ_TDX_ZERO,
  })
  assert.equal(res.ok, true)
  assert.ok(res.rtmrsPinned?.includes(`3:${AZ_TDX_ZERO}`))

  await assert.rejects(
    verifyEvidence(await tdxEvidence(), {
      platform: "az-tdx",
      tdxImage: AZ_TDX_IMAGE,
      expectedRtmr3: "ff".repeat(48),
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "rtmr3_denied",
  )
})

// Without the tuple the policy is incomplete on az-tdx for the same reason it
// is on bare TDX, so the warning has to be there to be acted on.
test("verifyEvidence(platform:az-tdx) warns when the image policy is not platform-complete", async () => {
  const res = await verifyEvidence(await tdxEvidence(), {
    platform: "az-tdx",
    measurements: [TDX_MRTD],
  })
  assert.ok(
    res.warnings.some((w) => w.includes("not platform-complete")),
    `expected the platform-completeness warning, got: ${JSON.stringify(res.warnings)}`,
  )
})

/** `evidence` with its HCL report replaced by `hcl`. */
function withHclReport(evidence: AzTdxEvidence, hcl: Uint8Array): AzTdxEvidence {
  return {
    ...evidence,
    hcl_report: Buffer.from(hcl).toString("base64url"),
  }
}

// The HCL header is host-controlled, so a malformed report must fail closed.
test("az-tdx refuses a malformed HCL report", async () => {
  const evidence = (await tdxEvidence()) as AzTdxEvidence
  const hcl = Buffer.from(evidence.hcl_report!, "base64url")
  const badMagic = Buffer.from(hcl)
  badMagic.writeUInt32LE(0xdeadbeef, 0)
  const { evidence: azSnp } = JSON.parse(
    await readFile(join(FIX, "az-snp-coco-bound.json"), "utf8"),
  )
  const cases = {
    truncated: withHclReport(evidence, hcl.subarray(0, 64)),
    "bad magic": withHclReport(evidence, badMagic),
    empty: withHclReport(evidence, new Uint8Array(0)),
    "az-snp evidence": azSnp,
  }
  for (const [name, malformed] of Object.entries(cases)) {
    await assert.rejects(
      verifyEvidence(malformed, {
        platform: "az-tdx",
      }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "verification_failed",
      name,
    )
  }
})

test("verifyEvidence(platform:az-tdx) rejects tampered evidence (HW verification fails)", async () => {
  const evidence = (await tdxEvidence()) as AzTdxEvidence
  // Flip a byte deep in the HCL report (base64url) — verification must break.
  const h = evidence.hcl_report!
  const i = Math.floor(h.length / 2)
  evidence.hcl_report = h.slice(0, i) + (h[i] === "A" ? "B" : "A") + h.slice(i + 1)
  await assert.rejects(
    verifyEvidence(evidence, {
      platform: "az-tdx",
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "verification_failed",
  )
})

// With a measured list the verifier is not given the RTMR[3] pin; the list is
// replayed against the verified claim exactly as on bare TDX.
test("verifyEvidence(platform:az-tdx) enforces an RTMR[3] pin with a measured list", async () => {
  const measuredPolicies = ["sha256:" + "1".repeat(64)]
  const res = await verifyEvidence(await tdxEvidence(), {
    platform: "az-tdx",
    tdxImage: AZ_TDX_IMAGE,
    expectedRtmr3: AZ_TDX_ZERO,
    measuredPolicies,
  })
  assert.equal(res.ok, true)
  assert.equal(res.measuredPolicies, undefined)

  await assert.rejects(
    verifyEvidence(await tdxEvidence(), {
      platform: "az-tdx",
      tdxImage: AZ_TDX_IMAGE,
      expectedRtmr3: "ff".repeat(48),
      measuredPolicies,
    }),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "rtmr3_denied" &&
      e.message.includes("does not replay"),
  )
})

// The fixture's vTPM quote signs PCR[8] as all zeros. The verifier requires
// PCR[8] = SHA256(0^32 || initDataHash), which no digest satisfies, so the
// fixture can only exercise the denial: a digest, and the raw PCR value itself.
const INIT_DATA_PINS = ["11".repeat(32), "00".repeat(32)]
const isInitDataDenied = (e: unknown) =>
  e instanceof C8sVerifyError && e.code === "init_data_denied"

test("verifyEvidence(platform:az-tdx) denies an initDataHash PCR[8] does not extend to", async () => {
  for (const initDataHash of INIT_DATA_PINS) {
    await assert.rejects(
      verifyEvidence(await tdxEvidence(), {
        platform: "az-tdx",
        measurements: [TDX_MRTD],
        initDataHash,
      }),
      isInitDataDenied,
      initDataHash,
    )
  }
})

test("verifyAttestation(platform:az-tdx) denies an initDataHash PCR[8] does not extend to", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce, {
    evidence: await tdxEvidence(),
    platform: "az-tdx",
  })
  const zero = "00".repeat(48)
  const policy = {
    ...COLLATERAL,
    platform: "az-tdx",
    tdxImage: {
      mrtd: TDX_MRTD,
      rtmr1: zero,
      rtmr2: zero,
    },
    requireFreshness: false,
    meshCaPem,
  }
  assert.equal((await verifyAttestation(bundle, nonce, policy)).verdict, "verified")
  for (const initDataHash of INIT_DATA_PINS) {
    await assert.rejects(
      verifyAttestation(bundle, nonce, { ...policy, initDataHash }),
      isInitDataDenied,
      initDataHash,
    )
  }
})
