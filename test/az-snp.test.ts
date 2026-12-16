import { test } from "node:test"
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import {
  verifyAttestation,
  verifyEvidence as verifyEvidenceAnyTime,
  verifyEvidenceWith,
  type VerifyEvidenceOptions,
} from "../src/verify.js"
import type { VerifyHardware } from "../src/hardware.js"
import { generateNonce } from "../src/nonce.js"
import { buildBundle } from "./helpers.js"
import { base64UrlToBytes, concatBytes } from "../src/base64.js"
import { subtle } from "../src/crypto-env.js"
import { C8sVerifyError } from "../src/errors.js"
import { verifyAzureSnpEvidence, verifySnpEvidence, type AzureSnpEvidence } from "../src/index.js"
import type { Evidence } from "../src/evidence-types.js"
import { hardwareVerify, OCT_2026, pinClock, snpCrl } from "./collateral.js"

// Run from source via tsx; fixtures live alongside this file in test/fixtures.
const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures")
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s)

// Every az-snp fixture is a Milan host.
pinClock(OCT_2026)
const MILAN_CRL = snpCrl("milan")

function verifyEvidence(evidence: Evidence, opts: VerifyEvidenceOptions) {
  return verifyEvidenceAnyTime(evidence, {
    snpCrl: MILAN_CRL,
    ...opts,
  })
}

// Recorded Azure SEV-SNP (az-snp) attestations: an HCL report wrapping the raw
// SNP report, plus a TPM quote and the VCEK, from two distinct Milan hosts.
// Bare SNP takes no Azure wrapper, so the vTPM quote cannot be skipped by
// asking for snp, explicitly or by default.
for (const fixture of ["az-snp-attestation.json", "az-snp-milan-2.json"]) {
  test(`${fixture} does not verify as bare snp`, async () => {
    const att = JSON.parse(await readFile(join(FIX, fixture), "utf8"))
    const failed = (e: unknown) => e instanceof C8sVerifyError && e.code === "verification_failed"
    await assert.rejects(
      verifyEvidence(att.evidence, {
        platform: "snp",
      }),
      failed,
      "explicit snp",
    )
    await assert.rejects(verifyEvidence(att.evidence, {}), failed, "default snp")
  })
}

for (const fixture of ["az-snp-attestation.json", "az-snp-milan-2.json"]) {
  test(`${fixture} verifies as az-snp`, async () => {
    const att = JSON.parse(await readFile(join(FIX, fixture), "utf8"))
    const res = await verifyEvidence(att.evidence, {
      platform: "az-snp",
    })
    assert.equal(res.platform, "az-snp")
  })
}

test("az-snp requires the complete vTPM proof", async () => {
  const withoutQuote: Partial<AzureSnpEvidence> = await cocoEvidence()
  delete withoutQuote.tpm_quote
  await assert.rejects(
    verifyEvidence(withoutQuote, {
      platform: "az-snp",
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "verification_failed",
  )
})

const isVerificationFailed = (e: unknown) =>
  e instanceof C8sVerifyError && e.code === "verification_failed"

/** `evidence` with its HCL report replaced by `hcl`. */
function withHclReport(evidence: AzureSnpEvidence, hcl: Uint8Array): AzureSnpEvidence {
  return {
    ...evidence,
    hcl_report: Buffer.from(hcl).toString("base64url"),
  }
}

// The HCL header is host-controlled, so a malformed report must fail closed.
test("az-snp refuses a malformed HCL report", async () => {
  const evidence = await cocoEvidence()
  const hcl = Buffer.from(evidence.hcl_report, "base64url")
  const badMagic = Buffer.from(hcl)
  badMagic.writeUInt32LE(0xdeadbeef, 0)
  const { evidence: azTdx } = JSON.parse(await readFile(join(FIX, "az-tdx-evidence.json"), "utf8"))
  const cases = {
    truncated: withHclReport(evidence, hcl.subarray(0, 64)),
    "bad magic": withHclReport(evidence, badMagic),
    empty: withHclReport(evidence, new Uint8Array(0)),
    "az-tdx evidence": azTdx,
  }
  for (const [name, malformed] of Object.entries(cases)) {
    await assert.rejects(
      verifyEvidence(malformed, {
        platform: "az-snp",
      }),
      isVerificationFailed,
      name,
    )
  }
})

// --- az-snp: full verification including the vTPM quote ---
//
// The hardware verifier checks the HCL-wrapped SNP report AND the vTPM quote — the
// TPM signature against the AK in the HCL runtime data, the AK→TEE binding,
// and the freshness anchor in the quote's extraData.
//
// az-snp-coco-bound.json is a CoCo az-snp fixture whose vTPM quote binds the
// ASCII nonce "challenge"; its launch measurement is fixed and known. (The
// az-snp-attestation.json fixture above verifies too, but its quote carries an
// empty nonce, so it can't exercise the positive freshness-match path.)
const COCO_MEASUREMENT =
  "9ac48fcac8a2d88aeeff8d427ad4f2be0e3917c748a18bdf52cc317e7fe20308b459d5ef1a12e0c22944eb386d17c315"

async function cocoEvidence(): Promise<AzureSnpEvidence> {
  const { evidence }: { evidence: AzureSnpEvidence } = JSON.parse(
    await readFile(join(FIX, "az-snp-coco-bound.json"), "utf8"),
  )
  return evidence
}

const challenge = (s: string) => ({
  challenge: utf8(s),
})

test("verifyAzureSnpEvidence checks the vTPM challenge and preserves missing-pin warnings", async () => {
  const evidence = await cocoEvidence()
  assert.equal(evidence.version, 1)
  const pinned = {
    measurements: [COCO_MEASUREMENT],
    expectedReportData: utf8("challenge"),
  }
  for (const options of [{}, pinned]) {
    assert.deepEqual(
      await verifyAzureSnpEvidence(evidence, {
        snpCrl: MILAN_CRL,
        ...options,
      }),
      await verifyEvidence(evidence, {
        platform: "az-snp",
        ...options,
      }),
    )
  }
  await assert.rejects(
    verifyAzureSnpEvidence(evidence, {
      snpCrl: MILAN_CRL,
      expectedReportData: utf8("wrong"),
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "report_data_mismatch",
  )
})

test("Azure SNP requires the Azure verifier and excludes bare SNP generation pins", async () => {
  const evidence = await cocoEvidence()
  const invalid = (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request"
  const options = {
    snpCrl: MILAN_CRL,
    generation: "milan",
  }
  // @ts-expect-error Bare SNP would skip the vTPM quote.
  await assert.rejects(verifySnpEvidence(evidence, options), invalid)
  // @ts-expect-error Only bare SNP accepts a generation pin.
  await assert.rejects(verifyAzureSnpEvidence(evidence, options), invalid)
})

test("verifyAzureSnpEvidence enforces the TCB floor and init data", async () => {
  const evidence = await cocoEvidence()
  const minTcb = {
    bootloader: 0,
    tee: 0,
    snp: 0,
    microcode: 255,
  }
  await assert.rejects(
    verifyAzureSnpEvidence(evidence, {
      snpCrl: MILAN_CRL,
      minTcb,
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "tcb_denied",
  )
  await assert.rejects(
    verifyAzureSnpEvidence(evidence, {
      snpCrl: MILAN_CRL,
      initDataHash: "ab".repeat(32),
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "init_data_denied",
  )
})

test("verifyAzureSnpEvidence requires expectedReportData as bytes", async () => {
  const { evidence }: { evidence: AzureSnpEvidence } = JSON.parse(
    await readFile(join(FIX, "az-snp-attestation.json"), "utf8"),
  )
  const digest = await subtle().digest("SHA-384", new TextEncoder().encode("challenge"))
  const options = {
    snpCrl: MILAN_CRL,
    expectedReportData: digest,
  }
  await assert.rejects(
    // @ts-expect-error Web Crypto returns an ArrayBuffer, not a Uint8Array.
    verifyAzureSnpEvidence(evidence, options),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
  await assert.rejects(
    verifyAzureSnpEvidence(evidence, {
      snpCrl: MILAN_CRL,
      expectedReportData: new Uint8Array(digest),
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "report_data_mismatch",
  )
})

test("the hardware verifier checks the vTPM quote and the VEK's revocation", async () => {
  const out = await hardwareVerify(
    "az-snp",
    await cocoEvidence(),
    {},
    {
      snpCrl: MILAN_CRL,
    },
  )
  const checks: readonly string[] = out.checks
  assert.equal(out.platform, "az-snp")
  assert.equal(checks.includes("report_data_match"), false, "no expected anchor → not compared")
  assert.equal(checks.includes("crl_ok"), true)
})

// The client checks the collateral's window itself, not only the verifier.
test("a real az-snp result fails once its CRL's next update has passed", async (t) => {
  const evidence = await cocoEvidence()
  const result = await hardwareVerify(
    "az-snp",
    evidence,
    {},
    {
      snpCrl: MILAN_CRL,
    },
  )
  const answering = (() => Promise.resolve(result)) as VerifyHardware
  const options = {
    platform: "az-snp",
    snpCrl: MILAN_CRL,
  }
  assert.equal((await verifyEvidenceWith(answering, evidence, options)).ok, true)
  const [crl] = result.collateral
  pinClock(new Date((crl.nextUpdateUnixSeconds + 1) * 1000), t)
  await assert.rejects(
    verifyEvidenceWith(answering, evidence, options),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "collateral_denied" &&
      (e.details.failures as string[]).includes(`collateral ${crl.name} not current`),
  )
})

test("the hardware verifier confirms freshness when the quote extraData matches the anchor", async () => {
  const out = await hardwareVerify(
    "az-snp",
    await cocoEvidence(),
    {
      ...challenge("challenge"),
      measurements: [COCO_MEASUREMENT],
    },
    {
      snpCrl: MILAN_CRL,
    },
  )
  const checks: readonly string[] = out.checks
  assert.equal(
    checks.includes("report_data_match"),
    true,
    "quote extraData binds the expected nonce",
  )
  assert.equal(out.challengeBinding, "tpm_nonce")
})

test("the hardware verifier refuses a matching anchor without the paravisor's measurement", async () => {
  await assert.rejects(
    hardwareVerify("az-snp", await cocoEvidence(), challenge("challenge"), {
      snpCrl: MILAN_CRL,
    }),
    (e: unknown) =>
      (e as { kind?: unknown }).kind === "policy_rejected" &&
      (e as { failures: string[] }).failures.includes("tpm_measurement_required"),
  )
})

test("the hardware verifier fails closed (throws) on an az-snp freshness mismatch", async () => {
  await assert.rejects(
    hardwareVerify("az-snp", await cocoEvidence(), challenge("wrong-nonce"), {
      snpCrl: MILAN_CRL,
    }),
    (e: unknown) =>
      (e as { kind?: unknown }).kind === "policy_rejected" &&
      (e as { failures: string[] }).failures.includes("report_data_match"),
  )
})

// --- Policy layer routing: verifyEvidence with platform:"az-snp" ---

test("verifyEvidence(platform:az-snp) passes with a matching freshness anchor", async () => {
  const res = await verifyEvidence(await cocoEvidence(), {
    platform: "az-snp",
    measurements: [COCO_MEASUREMENT],
    expectedReportData: utf8("challenge"),
  })
  assert.equal(res.ok, true)
  assert.equal(res.platform, "az-snp")
  assert.equal(res.measurement, COCO_MEASUREMENT)
  assert.equal(res.reportDataMatch, true)
})

const isParavisorUnpinned = (e: unknown) =>
  e instanceof C8sVerifyError &&
  e.code === "measurement_incomplete" &&
  (e.details.failures as string[]).includes("tpm_measurement_required")

test("verifyEvidence(platform:az-snp) refuses a matching anchor without measurements", async () => {
  await assert.rejects(
    verifyEvidence(await cocoEvidence(), {
      platform: "az-snp",
      expectedReportData: utf8("challenge"),
    }),
    isParavisorUnpinned,
  )
})

test("verifyEvidence(platform:az-snp) needs no generation (auto-detected from CPUID)", async () => {
  // generation is omitted entirely — bare snp would reject this, az-snp must not.
  const res = await verifyEvidence(await cocoEvidence(), {
    platform: "az-snp",
  })
  assert.equal(res.ok, true)
  assert.equal(res.platform, "az-snp")
})

test("verifyEvidence(platform:az-snp) fails closed when the freshness anchor is wrong", async () => {
  await assert.rejects(
    verifyEvidence(await cocoEvidence(), {
      platform: "az-snp",
      expectedReportData: utf8("not-the-nonce"),
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "report_data_mismatch",
  )
})

test("verifyEvidence(platform:az-snp) warns (does not fail) when no anchor is supplied", async () => {
  const res = await verifyEvidence(await cocoEvidence(), {
    platform: "az-snp",
  })
  assert.equal(res.reportDataMatch, null)
  assert.ok(
    res.warnings.some((w) => w.includes("report_data freshness")),
    "should warn that freshness was not verified",
  )
})

test("verifyEvidence(platform:az-snp) denies a measurement outside the allowlist", async () => {
  await assert.rejects(
    verifyEvidence(await cocoEvidence(), {
      platform: "az-snp",
      measurements: ["00".repeat(48)],
      expectedReportData: utf8("challenge"),
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "measurement_denied",
  )
})

test("verifyEvidence(platform:az-snp) rejects tampered evidence (HW signature fails)", async () => {
  const evidence = await cocoEvidence()
  // Flip a byte deep in the HCL report (base64url) — the SNP signature must break.
  const h = evidence.hcl_report
  const i = Math.floor(h.length / 2)
  evidence.hcl_report = h.slice(0, i) + (h[i] === "A" ? "B" : "A") + h.slice(i + 1)
  await assert.rejects(
    verifyEvidence(evidence, {
      platform: "az-snp",
      expectedReportData: utf8("challenge"),
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "verification_failed",
  )
})

// A real pre-release c8s LB bundle captured from a live cluster.
// Unlike the coco fixture's 9-byte ASCII nonce, its vTPM quote binds the
// production 48-byte freshness anchor SHA-384(x25519 ‖ mlkem768 ‖ nonce), so this
// exercises a production-sized quote freshness anchor end to end.
const LB_MEASUREMENT =
  "41f77fe5c1416343f84dbeeded504eb4a2c450861317ed3e4e46cd771c79243a4cbeb3d75ec663e6a7a47bd1f4fab503"

test("verifyEvidence(platform:az-snp) verifies a captured LB freshness anchor", async () => {
  const bundle = JSON.parse(
    await readFile(join(FIX, "c8s-verify-v1", "az-snp-bundle.json"), "utf8"),
  )
  const expected = new Uint8Array(
    await subtle().digest(
      "SHA-384",
      concatBytes(
        base64UrlToBytes(bundle.session_pubkey.x25519),
        base64UrlToBytes(bundle.session_pubkey.mlkem768),
        base64UrlToBytes(bundle.nonce),
      ),
    ),
  )

  await assert.rejects(
    verifyEvidence(bundle.evidence, {
      platform: "az-snp",
      expectedReportData: expected,
    }),
    isParavisorUnpinned,
  )
  const res = await verifyEvidence(bundle.evidence, {
    platform: "az-snp",
    measurements: [LB_MEASUREMENT],
    expectedReportData: expected, // 48-byte SHA-384, carried in the vTPM quote extraData
  })
  assert.equal(res.ok, true)
  assert.equal(res.platform, "az-snp")
  assert.equal(res.reportDataMatch, true, "the quote extraData binds the real session+nonce anchor")

  // A wrong anchor on the same real bundle must fail closed.
  await assert.rejects(
    verifyEvidence(bundle.evidence, {
      platform: "az-snp",
      expectedReportData: new Uint8Array(expected.length),
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "report_data_mismatch",
  )
})

// The fixture's vTPM quote signs PCR[8] as all zeros. The verifier requires
// PCR[8] = SHA256(0^32 || initDataHash), which no digest satisfies, so the
// fixture can only exercise the denial: a digest, and the raw PCR value itself.
const INIT_DATA_PINS = ["11".repeat(32), "00".repeat(32)]
const isInitDataDenied = (e: unknown) =>
  e instanceof C8sVerifyError && e.code === "init_data_denied"

test("verifyEvidence(platform:az-snp) denies an initDataHash PCR[8] does not extend to", async () => {
  for (const initDataHash of INIT_DATA_PINS) {
    await assert.rejects(
      verifyEvidence(await cocoEvidence(), {
        platform: "az-snp",
        measurements: [COCO_MEASUREMENT],
        initDataHash,
      }),
      isInitDataDenied,
      initDataHash,
    )
  }
})

test("verifyAttestation(platform:az-snp) denies an initDataHash PCR[8] does not extend to", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce, {
    evidence: await cocoEvidence(),
    platform: "az-snp",
  })
  const policy = {
    platform: "az-snp",
    measurements: [COCO_MEASUREMENT],
    requireFreshness: false,
    meshCaPem,
    snpCrl: MILAN_CRL,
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
