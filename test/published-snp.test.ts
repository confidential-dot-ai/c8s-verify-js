// The SEV-SNP family of the published flow, below the client, on the public
// Genoa report. The real WASM verifier decides the signature, the VCEK
// (inline or held), the revocation list, the generation, the TCB, the launch
// measurement and the HOST_DATA claim. Two checks are stand-ins, because the
// fixed report cannot satisfy them: the report-data match, and the Trust
// Authority's HOST_DATA match (the report's HOST_DATA is zero).

import { test } from "node:test"
import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { C8sVerifyError } from "../src/errors.js"
import { base64ToBytes } from "../src/base64.js"
import type { SnpEvidence } from "../src/hcl.js"
import { readMeasurements, type Measurements } from "../src/measurements.js"
import type { SnpImagePin } from "../src/measurements-snp.js"
import type { State } from "../src/published.js"
import { snpFamily, UNMEASURED_HISTORY } from "../src/published-snp.js"
import type { CAEvidence } from "../src/ta-evidence.js"
import {
  verifiersOf,
  verifyEvidenceWith,
  type EvidenceResult,
  type SnpMinTcb,
  type Verifiers,
  type VerifyEvidenceOptions,
} from "../src/verify.js"
import { collateralNeeded, verifyEnvelope } from "../src/wasm-loader.js"
import { DEMO_MEASUREMENTS } from "../demo/config.js"
import { OCT_2026, pinClock, snpCrl } from "./collateral.js"

pinClock(OCT_2026)

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const CAPTURE = (
  JSON.parse(readFileSync(join(ROOT, "demo", "fixtures", "snp-evidence-genoa.json"), "utf8")) as {
    evidence: SnpEvidence
  }
).evidence
const VCEK_URL =
  "https://kdsintf.amd.com/vcek/v1/Genoa/b5f9a4c8280e63c97d288db6648577dc2b848884aa682d7a227ba40e50deb2b0d112b599d87aaccda78d06f4254b1e81c4d953ef3c699db39d4e06013e9fa4ce?blSPL=10&teeSPL=00&snpSPL=27&ucodeSPL=27"
const M = DEMO_MEASUREMENTS[0]
const OTHER = "ab".repeat(48)
const ZERO = "00".repeat(32)
const TA_LAUNCH = "workloads: '{}'\n"
const REPORT_TCB: SnpMinTcb = {
  bootloader: 10,
  tee: 0,
  snp: 27,
  microcode: 27,
}
const ROUTER: VerifyEvidenceOptions = {
  snpCrl: snpCrl("genoa"),
  minTcb: REPORT_TCB,
}
const sha256hex = (s: string) => createHash("sha256").update(s).digest("hex")

/** A measurements document of `tee` naming `entries`. */
const doc = (tee: string, ...entries: Record<string, unknown>[]): Measurements =>
  readMeasurements(
    JSON.stringify({
      schema_version: "2",
      tee,
      measurements: entries.map((entry, i) => ({
        name: `image-${i}`,
        ...entry,
      })),
    }),
    "t",
  )
/** A SEV-SNP document of [measurement, launch_file_digest] entries. */
const snp = (...entries: [string, string?][]) =>
  doc(
    "sev-snp",
    ...entries.map(([measurement, launch_file_digest]) => ({ measurement, launch_file_digest })),
  )
const TA_IMAGES = snp([M])

/** The WASM verifier, standing in for the report-data and HOST_DATA matches the report cannot satisfy. */
const STAND_IN: Verifiers = {
  collateralNeeded,
  async verify(envelope, policiesJson, collateral) {
    const policies = JSON.parse(policiesJson) as Record<string, Record<string, unknown>>
    const [platform] = Object.keys(policies)
    const { report_data, host_data, ...params } = policies[platform]
    const only = {
      [platform]: params,
    }
    const out = JSON.parse(await verifyEnvelope(envelope, JSON.stringify(only), collateral))
    out.report_data_match = report_data === undefined ? null : true
    out.host_data_match = host_data === undefined ? null : true
    return JSON.stringify(out)
  },
}

/** Verify the Trust Authority's evidence as the shared flow does, on a chain accepting one build. */
async function verifyTA(
  taImages = TA_IMAGES,
  router = ROUTER,
  evidence: unknown = {
    platform: "snp",
    evidence: CAPTURE,
  },
  accepted = doc("sev-snp", {
    measurement: M,
    launch_file: TA_LAUNCH,
  }),
) {
  const family = snpFamily(taImages.images as SnpImagePin[], ROUTER)
  const check = family.trustAuthority({ accepted } as State)
  await check(STAND_IN, evidence as CAEvidence, new Uint8Array(64), router)
}

const is = (code: string, cause?: string) => (e: unknown) =>
  e instanceof C8sVerifyError &&
  e.code === code &&
  (cause === undefined || (e.cause as C8sVerifyError | undefined)?.code === cause)

test("the Trust Authority verifies on an accepted build its images name, in one call", async () => {
  await verifyTA()
  await verifyTA(snp([M, sha256hex(TA_LAUNCH)]))
  const below = {
    ...ROUTER,
    minTcb: {
      ...REPORT_TCB,
      snp: 28,
    },
  }
  const azure = {
    platform: "az-snp",
    evidence: CAPTURE,
  }
  const cases: [string, () => Promise<void>, (e: unknown) => boolean][] = [
    ["another image", () => verifyTA(snp([OTHER])), is("published_denied")],
    ["another launch file", () => verifyTA(snp([M, ZERO])), is("published_denied")],
    [
      "a TCB below the floor",
      () => verifyTA(TA_IMAGES, below),
      is("published_denied", "tcb_denied"),
    ],
    [
      "another generation",
      () =>
        verifyTA(TA_IMAGES, {
          ...ROUTER,
          generation: "milan",
        }),
      is("published_denied"),
    ],
    ["an az-snp envelope", () => verifyTA(TA_IMAGES, ROUTER, azure), is("published_denied")],
    [
      "a TDX build",
      () =>
        verifyTA(
          TA_IMAGES,
          ROUTER,
          undefined,
          doc("tdx", {
            mrtd: M,
          }),
        ),
      is("unsupported"),
    ],
  ]
  for (const [name, refused, check] of cases) {
    await assert.rejects(refused(), check, name)
  }
})

test("chainless Trust Authority evidence verifies on a held VCEK, and names the one it lacks", async () => {
  const chainless = {
    attestation_report: CAPTURE.attestation_report,
    cert_chain: null,
  }
  const evidence = {
    platform: "snp",
    evidence: chainless,
  }
  await assert.rejects(verifyTA(TA_IMAGES, ROUTER, evidence), (e: unknown) => {
    assert.ok(is("collateral_required")(e), String(e))
    assert.match((e as Error).message, /^the Trust Authority's evidence: /)
    assert.deepEqual((e as C8sVerifyError).details.missing, [VCEK_URL])
    return true
  })
  const snpVceks = {
    [VCEK_URL]: base64ToBytes(CAPTURE.cert_chain!.vcek),
  }
  await verifyTA(TA_IMAGES, { ...ROUTER, snpVceks }, evidence)
})

test("the router check pins the nodes' measurements, and requires one entry in full", async () => {
  const options = {
    platform: "snp",
    measurements: [M],
    snpCrl: snpCrl("genoa"),
  }
  const verified = await verifyEvidenceWith(verifiersOf({}), CAPTURE, options)
  const family = snpFamily([], ROUTER)
  const check = (nodes: Measurements) => family.routerCheck(nodes, [`sha256:${ZERO}`])
  const crossed = check(snp([M, sha256hex("x")], [OTHER, ZERO]))
  assert.deepEqual(crossed.pins, {
    measurements: [M, OTHER],
  })
  assert.throws(() => crossed.check(verified), is("init_data_denied"))
  const paired = check(snp([M, ZERO])).check(verified)
  assert.equal(paired.verdict, "partial")
  assert.deepEqual(paired.notProven, [UNMEASURED_HISTORY])
  const unclaimed: EvidenceResult = {
    ...verified,
    claims: {
      launch_digest: M,
    },
  }
  assert.throws(() => check(snp([M, ZERO])).check(unclaimed), is("init_data_denied"))
  for (const [field, value] of [
    ["launch_file", "f"],
    ["approver_key", "-----BEGIN PUBLIC KEY-----\n"],
  ]) {
    const claims = {
      ...verified.claims,
      init_data: sha256hex(value),
    }
    const bound = check(
      doc("sev-snp", {
        measurement: M,
        [field]: value,
      }),
    )
    assert.equal(bound.check({ ...verified, claims }).ok, true, field)
  }
  assert.throws(
    () =>
      check(
        doc("tdx", {
          mrtd: M,
          launch_file_digest: M,
        }),
      ),
    is("unsupported"),
  )
})
