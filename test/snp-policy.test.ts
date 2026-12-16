// SEV-SNP platform-security policy: the minimum-TCB floor (minTcb) and the
// caller-supplied AMD KDS CRL (snpCrl) every SNP verdict checks the VEK
// against. Measurement pinning alone accepts a genuine, correctly-measured
// guest on unpatched firmware with a revoked endorsement key — these pins are
// what close that gap, so every unenforceable combination must be rejected,
// never silently dropped.

import { test } from "node:test"
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import type { HardwareRequest } from "@confidential.ai/attestation-js"
import { verifyEvidence, verifyEvidenceWith } from "../src/verify.js"
import { C8sVerifyError } from "../src/errors.js"
import type { Evidence } from "../src/evidence-types.js"
import { hardwareVerify, OCT_2026, pinClock, snpCrl } from "./collateral.js"

const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures")

pinClock(OCT_2026)

// CoCo az-snp fixture with a known launch measurement (see az-snp.test.ts).
const COCO_MEASUREMENT =
  "9ac48fcac8a2d88aeeff8d427ad4f2be0e3917c748a18bdf52cc317e7fe20308b459d5ef1a12e0c22944eb386d17c315"
const MILAN_CRL = snpCrl("milan")

async function cocoEvidence(): Promise<Evidence> {
  return JSON.parse(await readFile(join(FIX, "az-snp-coco-bound.json"), "utf8"))
    .evidence as Evidence
}

async function genoaEvidence(): Promise<Evidence> {
  const raw = await readFile(join(FIX, "..", "..", "demo", "fixtures", "snp-evidence-genoa.json"))
  return JSON.parse(raw.toString()).evidence as Evidence
}

function code(c: string) {
  return (e: unknown) => e instanceof C8sVerifyError && e.code === c
}

const base = {
  platform: "az-snp",
  measurements: [COCO_MEASUREMENT],
  snpCrl: MILAN_CRL,
}

// --- minTcb: the floor is enforced against the verified TCB ---

test("a zero minTcb floor passes", async () => {
  const res = await verifyEvidence(await cocoEvidence(), {
    ...base,
    minTcb: {
      bootloader: 0,
      tee: 0,
      snp: 0,
      microcode: 0,
    },
  })
  assert.equal(res.ok, true)
})

test("a reported TCB below the minTcb floor fails closed as tcb_denied", async () => {
  await assert.rejects(
    verifyEvidence(await cocoEvidence(), {
      ...base,
      minTcb: {
        bootloader: 0,
        tee: 0,
        snp: 0,
        microcode: 255,
      },
    }),
    (e: unknown) =>
      code("tcb_denied")(e) &&
      ((e as C8sVerifyError).details.failures as string[]).includes("min_tcb_met"),
  )
})

test("minTcb components outside a u8 (or non-integers) are rejected upfront", async () => {
  for (const microcode of [256, 1.5, -1]) {
    await assert.rejects(
      verifyEvidence(await cocoEvidence(), {
        ...base,
        minTcb: {
          bootloader: 0,
          tee: 0,
          snp: 0,
          microcode,
        },
      }),
      code("invalid_request"),
    )
  }
})

test("minTcb on a TDX platform is rejected rather than silently dropped", async () => {
  await assert.rejects(
    verifyEvidence(
      {},
      {
        platform: "tdx",
        measurements: [COCO_MEASUREMENT],
        minTcb: {
          bootloader: 0,
          tee: 0,
          snp: 0,
          microcode: 0,
        },
      },
    ),
    code("invalid_request"),
  )
})

// --- snpCrl: required, and it must positively verify ---

const missingMilanCrl = (e: unknown) =>
  code("collateral_required")(e) &&
  String((e as C8sVerifyError).details.missing).endsWith("/vcek/v1/Milan/crl")

const failed = (c: string, failure: string) => (e: unknown) =>
  code(c)(e) && ((e as C8sVerifyError).details.failures as string[]).includes(failure)

test("without snpCrl verification fails with collateral_required", async () => {
  await assert.rejects(
    verifyEvidence(await cocoEvidence(), {
      ...base,
      snpCrl: undefined,
    }),
    missingMilanCrl,
  )
})

test("an unparseable snpCrl fails as not genuine", async () => {
  await assert.rejects(
    verifyEvidence(await cocoEvidence(), {
      ...base,
      snpCrl: new Uint8Array(64).fill(0xab),
    }),
    code("verification_failed"),
  )
})

// Without a generation, the CRL for the chain is picked by its issuer.
test("another generation's snpCrl leaves the chain's CRL missing", async () => {
  await assert.rejects(
    verifyEvidence(await cocoEvidence(), {
      ...base,
      snpCrl: snpCrl("genoa"),
    }),
    missingMilanCrl,
  )
})

test("an expired snpCrl fails as collateral_denied", async (t) => {
  pinClock(new Date("2027-10-20T00:00:00Z"), t)
  await assert.rejects(
    verifyEvidence(await cocoEvidence(), base),
    failed("collateral_denied", "collateral amd-crl milan"),
  )
})

// attestation-rs passes a CRL up to 7 days past its nextUpdate; this library
// does not. The Milan CRL's nextUpdate is 2026-11-09T01:00Z.
test("an snpCrl inside attestation-rs's grace window fails as collateral_denied", async (t) => {
  pinClock(new Date("2026-11-10T00:00:00Z"), t)
  await assert.rejects(
    verifyEvidence(await cocoEvidence(), base),
    failed("collateral_denied", "collateral amd-crl milan"),
  )
})

// The two lists are separate collateral: a VCEK CRL must never stand in for
// the VLEK one, nor the other way round.
test("snpCrl reaches the verifier as the VCEK CRL only, snpVlekCrl as the VLEK one", async () => {
  const vcek = snpCrl("genoa")
  const vlek = snpCrl("milan")
  const cases = [
    {
      held: {
        snpCrl: vcek,
      },
      want: {
        snpCrl: vcek,
      },
    },
    {
      held: {
        snpVlekCrl: vlek,
      },
      want: {
        snpVlekCrl: vlek,
      },
    },
    {
      held: {
        snpCrl: vcek,
        snpVlekCrl: vlek,
      },
      want: {
        snpCrl: vcek,
        snpVlekCrl: vlek,
      },
    },
  ]
  for (const c of cases) {
    let seen: HardwareRequest | undefined
    const capture = (request: HardwareRequest) => {
      seen = request
      return Promise.reject(
        Object.assign(new Error("captured"), {
          kind: "verification_failed",
        }),
      )
    }
    await assert.rejects(
      verifyEvidenceWith(capture, await genoaEvidence(), {
        platform: "snp",
        ...c.held,
      }),
    )
    assert.deepEqual(seen?.collateral, c.want, JSON.stringify(Object.keys(c.held)))
  }
})

test("snpVlekCrl is validated like snpCrl", async () => {
  for (const options of [
    {
      ...base,
      snpVlekCrl: new Uint8Array(0),
    },
    {
      ...base,
      snpVlekCrl: "crl" as unknown as Uint8Array,
    },
    {
      platform: "tdx",
      snpVlekCrl: MILAN_CRL,
    },
  ]) {
    await assert.rejects(verifyEvidence(await cocoEvidence(), options), code("invalid_request"))
  }
})

test("an empty snpCrl is rejected upfront", async () => {
  await assert.rejects(
    verifyEvidence(await cocoEvidence(), {
      ...base,
      snpCrl: new Uint8Array(0),
    }),
    code("invalid_request"),
  )
})

test("snpCrl on a TDX platform is rejected", async () => {
  await assert.rejects(
    verifyEvidence(
      {},
      {
        platform: "tdx",
        measurements: [COCO_MEASUREMENT],
        snpCrl: new Uint8Array(64).fill(0xab),
      },
    ),
    code("invalid_request"),
  )
})

// --- generation: a pin on the VEK chain the verifier chose ---

test("a pinned generation must be the one the VEK chains to", async () => {
  const evidence = await genoaEvidence()
  const opts = {
    platform: "snp",
    snpCrl: snpCrl("genoa"),
  }
  assert.equal(
    (
      await verifyEvidence(evidence, {
        ...opts,
        generation: "genoa",
      })
    ).ok,
    true,
  )
  await assert.rejects(
    verifyEvidence(evidence, {
      ...opts,
      generation: "milan",
    }),
    code("verification_failed"),
  )
})

test("the Genoa VCEK cannot use its CRL from the VLEK field", async () => {
  const evidence = await genoaEvidence()
  await assert.rejects(
    verifyEvidence(evidence, {
      platform: "snp",
      snpVlekCrl: snpCrl("genoa"),
    }),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "collateral_required" &&
      JSON.stringify(e.details.missing).includes("/vcek/v1/Genoa/crl"),
  )
})

test("a bare SNP result reports the reported TCB among its claims", async () => {
  const r = await verifyEvidence(await genoaEvidence(), {
    platform: "snp",
    snpCrl: snpCrl("genoa"),
  })
  assert.deepEqual(Object.keys(r.claims).sort(), [
    "init_data",
    "launch_digest",
    "platform_data",
    "report_data",
    "signed_data",
    "tcb",
  ])
  assert.deepEqual(r.claims.tcb, {
    type: "Snp",
    bootloader: 10,
    tee: 0,
    snp: 27,
    microcode: 27,
  })
  assert.equal(r.claims.launch_digest, r.measurement)
})

test("a pinned generation fails as not genuine on another generation's CRL", async () => {
  const evidence = await genoaEvidence()
  for (const [generation, crl] of [
    ["milan", "milan"],
    ["genoa", "milan"],
  ] as const) {
    await assert.rejects(
      verifyEvidence(evidence, {
        platform: "snp",
        snpCrl: snpCrl(crl),
        generation,
      }),
      code("verification_failed"),
      `${generation} pin, ${crl} CRL`,
    )
  }
})

test("a pinned generation reaches the verifier with the CRLs", async () => {
  let seen: HardwareRequest | undefined
  const capture = (request: HardwareRequest) => {
    seen = request
    return Promise.reject(
      Object.assign(new Error("captured"), {
        kind: "verification_failed",
      }),
    )
  }
  const crl = snpCrl("genoa")
  await assert.rejects(
    verifyEvidenceWith(capture, await genoaEvidence(), {
      snpCrl: crl,
      generation: "genoa",
    }),
  )
  assert.deepEqual(seen?.collateral, {
    snpCrl: crl,
    generation: "Genoa",
  })
})

test("a generation pin that names no SEV-SNP generation is refused upfront", async () => {
  const evidence = await genoaEvidence()
  for (const generation of [42, "genao", "Genoa", ""]) {
    await assert.rejects(
      verifyEvidence(evidence, {
        platform: "snp",
        snpCrl: snpCrl("genoa"),
        generation: generation as string,
      }),
      code("invalid_request"),
      JSON.stringify(generation),
    )
  }
})

// --- the hardware verifier on bare SNP ---

test("the hardware verifier enforces the minimum-TCB floor on bare SNP", async () => {
  const evidence = await genoaEvidence()
  const crl = {
    snpCrl: snpCrl("genoa"),
  }
  const zero = {
    bootloader: 0,
    tee: 0,
    snp: 0,
    microcode: 0,
  }
  const ok = await hardwareVerify(
    "snp",
    evidence,
    {
      minTcb: zero,
    },
    crl,
  )
  const checks: readonly string[] = ok.checks
  assert.equal(checks.includes("min_tcb_met"), true)
  assert.equal(checks.includes("crl_ok"), true)
  await assert.rejects(
    hardwareVerify(
      "snp",
      evidence,
      {
        minTcb: {
          ...zero,
          microcode: 255,
        },
      },
      crl,
    ),
    (e: unknown) =>
      (e as { kind?: unknown }).kind === "policy_rejected" &&
      (e as { failures: string[] }).failures.includes("min_tcb_met"),
  )
})

test("the hardware verifier refuses a malformed min TCB rather than dropping it", async () => {
  await assert.rejects(
    hardwareVerify(
      "snp",
      await genoaEvidence(),
      {
        minTcb: {
          tee: 1,
        },
      },
      {
        snpCrl: snpCrl("genoa"),
      },
    ),
    (e: unknown) => (e as { kind?: unknown }).kind === "invalid_request",
  )
})
