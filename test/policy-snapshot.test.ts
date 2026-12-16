// A pending verification decides on the policy it was called with, not on
// later edits to the caller's object.

import { test } from "node:test"
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import {
  verifyHardware,
  type HardwareRequest,
  type HardwareResult,
} from "@confidential.ai/attestation-js"
import { verifyAttestationWith, type VerifyPolicy } from "../src/verify.js"
import type { VerifyHardware } from "../src/hardware.js"
import { C8sVerifyError } from "../src/errors.js"
import { generateNonce } from "../src/nonce.js"
import { DEMO_MEASUREMENTS } from "../demo/config.js"
import { buildBundle } from "./helpers.js"
import { fixtureCollateral, OCT_2026, pinClock } from "./collateral.js"

pinClock(OCT_2026)

const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures")

const readAllowlistBytes = async () =>
  new Uint8Array(await readFile(join(FIX, "ta-allowlist.json")))

/**
 * Runs `edit` while the hardware check is pending, then verifies the recorded
 * fixture as if its report_data bound this check's transcript.
 */
const editingDuringVerify = (edit: () => void) =>
  (async (request: HardwareRequest) => {
    edit()
    const { challenge, ...requirements } = request.requirements as Record<string, unknown>
    const out = await verifyHardware({
      ...request,
      requirements,
    })
    const checks = challenge === undefined ? out.checks : [...out.checks, "report_data_match"]
    return {
      ...out,
      checks,
    } as HardwareResult
  }) as VerifyHardware

test("clearing the allowlist mid-verification still enforces it", async () => {
  const nonce = generateNonce()
  const { bundle } = await buildBundle(nonce)
  const policy: VerifyPolicy = {
    ...fixtureCollateral(),
    measurements: DEMO_MEASUREMENTS,
    allowlist: await readAllowlistBytes(),
  }
  const clearAllowlist = editingDuringVerify(() => {
    delete policy.allowlist
  })
  await assert.rejects(
    verifyAttestationWith(clearAllowlist, bundle, nonce, policy),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "workload_not_attested",
  )
})

test("a mesh CA pin read once stays pinned through the verdict", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  let reads = 0
  const policy = {
    ...fixtureCollateral(),
    measurements: DEMO_MEASUREMENTS,
    requireFreshness: false,
    get meshCaPem() {
      reads += 1
      return reads === 1 ? meshCaPem : undefined
    },
  }
  const result = await verifyAttestationWith(verifyHardware, bundle, nonce, policy)
  assert.equal(reads, 1)
  assert.equal(result.trustClass, "specific-cluster")
})

test("a non-enumerable policy key is honoured", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const policy = Object.freeze(
    Object.defineProperty(
      {
        ...fixtureCollateral(),
        measurements: DEMO_MEASUREMENTS,
        requireFreshness: false,
      },
      "meshCaPem",
      {
        value: meshCaPem,
        enumerable: false,
      },
    ),
  )
  const result = await verifyAttestationWith(verifyHardware, bundle, nonce, policy)
  assert.equal(result.trustClass, "specific-cluster")
})
