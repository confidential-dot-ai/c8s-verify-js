import { test } from "node:test"
import { runInNewContext } from "node:vm"
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import {
  requireVerified,
  verifyAttestation as verifyAttestationAnyTime,
  verifyAttestationWith as verifyAttestationWithAnyTime,
  verifyEvidence as verifyEvidenceAnyTime,
  verifyEvidenceWith as verifyEvidenceWithAnyTime,
  type AttestationBundle,
  type VerifyEvidenceOptions,
  type VerifyPolicy,
} from "../src/verify.js"
import { extendRegister } from "../src/rtmr3.js"
import { generateNonce } from "../src/nonce.js"
import { C8sVerifyError } from "../src/errors.js"
import { verifySnpEvidence, type SnpEvidence } from "../src/index.js"
import { DEMO_MEASUREMENTS } from "../demo/config.js"
import { buildBundle, loadFixtures, quoting as quotingRtmr3, TEST_ROUTE_DIGEST } from "./helpers.js"
import { fixtureCollateral, OCT_2026, pinClock } from "./collateral.js"
import {
  verifyHardware,
  type HardwareRequest,
  type HardwareResult,
} from "@confidential.ai/attestation-js"
import type { VerifyHardware } from "../src/hardware.js"

import {
  base64ToBytes,
  bytesToBase64,
  bytesToBase64Url,
  bytesToHex,
  hexToBytes,
} from "../src/base64.js"
import { certificateHashBase64Url } from "../src/identity.js"
import { fingerprintSHA256 } from "../src/x509.js"
import { allowlistDigestHex } from "../src/workload.js"
import {
  basicConstraintsExt,
  encodeMatchedWorkload,
  extension,
  IA5,
  keyUsageExt,
  mintLeaf,
  mintSelfSigned,
  OID_15_DER,
} from "./mint-cert.js"
import type { Evidence } from "../src/evidence-types.js"

pinClock(OCT_2026)

// Every check below runs with the recorded collateral of its fixture.
const withCollateral = <T extends { platform?: string }>(p: T): T =>
  p && { ...fixtureCollateral(p.platform), ...p }
const verifyAttestation = (
  bundle: AttestationBundle,
  nonce: Uint8Array,
  p: VerifyPolicy,
  ek?: Uint8Array,
) => verifyAttestationAnyTime(bundle, nonce, withCollateral(p), ek)
const verifyAttestationWith = (
  v: VerifyHardware,
  bundle: AttestationBundle,
  nonce: Uint8Array,
  p: VerifyPolicy,
  ek?: Uint8Array,
) => verifyAttestationWithAnyTime(v, bundle, nonce, withCollateral(p), ek)
const verifyEvidence = (evidence: Evidence, o: VerifyEvidenceOptions) =>
  verifyEvidenceAnyTime(evidence, withCollateral(o))
const verifyEvidenceWith = (v: VerifyHardware, evidence: Evidence, o: VerifyEvidenceOptions) =>
  verifyEvidenceWithAnyTime(v, evidence, withCollateral(o))

const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures")

/** The hardware verifier, its result rewritten by `edit`. */
function answeringWith(edit: (out: HardwareResult) => unknown): VerifyHardware {
  return (async (request: HardwareRequest) => edit(await verifyHardware(request))) as VerifyHardware
}

function policy(meshCaPem: string, overrides: Partial<VerifyPolicy> = {}): VerifyPolicy {
  return {
    measurements: DEMO_MEASUREMENTS,
    requireFreshness: false,
    meshCaPem,
    ...overrides,
  }
}

test("verifies a TA-mode attest-pq bundle with ta_cert_pem", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const r = await verifyAttestation(bundle, nonce, policy(meshCaPem))
  assert.equal(r.ok, true)
  assert.equal(r.verdict, "verified")
  assert.equal(r.platform, "snp")
  assert.equal(r.measurement, DEMO_MEASUREMENTS[0])
  assert.equal(r.cert.subjectCN, "lb.demo.c8s.local")
  assert.equal(r.cert.issuerCN, "c8s-demo-mesh-ca")
  assert.equal(r.frontDoorMode, "ta")
  assert.ok(r.warnings.every((warning) => !warning.includes("front_door_mode")))
})

test("reports an unfamiliar signed front-door mode unchanged with a warning", async () => {
  const nonce = generateNonce()
  const mode = "future-mode"
  const { bundle, meshCaPem } = await buildBundle(nonce, {
    frontDoorMode: mode,
  })
  const result = await verifyAttestation(bundle, nonce, policy(meshCaPem))
  assert.equal(result.frontDoorMode, mode)
  assert.ok(result.warnings.some((warning) => warning.includes("unrecognized front_door_mode")))
})

test("rejects a bundle that omits front_door_mode", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  delete (bundle as Partial<AttestationBundle>).front_door_mode
  await assert.rejects(
    () => verifyAttestation(bundle, nonce, policy(meshCaPem)),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "identity_binding",
  )
})

// The advertised mode is what the client commits into its recomputed
// transcript: a bundle minted (signed) under a different mode fails the
// proof-of-possession check, so a relay cannot re-serve it under another mode.
test("rejects a bundle whose advertised front_door_mode differs from the committed one", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce, {
    frontDoorMode: "acme",
    transcriptFrontDoorMode: "ta",
  })
  await assert.rejects(
    () => verifyAttestation(bundle, nonce, policy(meshCaPem)),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "identity_binding",
  )
})

const ROUTE_HEX = bytesToHex(TEST_ROUTE_DIGEST)
const OTHER_ROUTE_HEX = "ab".repeat(32)

test("returns the route digest the transcript commits", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const r = await verifyAttestation(bundle, nonce, policy(meshCaPem))
  assert.equal(r.routeDigest, ROUTE_HEX)
  assert.equal(r.routePolicy, "unverified")
})

test("rejects a missing or malformed route_digest", async () => {
  const cases: Record<string, unknown> = {
    missing: undefined,
    empty: "",
    "upper-case": ROUTE_HEX.toUpperCase(),
    short: ROUTE_HEX.slice(2),
    long: ROUTE_HEX + "00",
    "not hex": "zz".repeat(32),
    "trailing newline": ROUTE_HEX + "\n",
    number: 42,
  }
  for (const [name, value] of Object.entries(cases)) {
    const nonce = generateNonce()
    const { bundle, meshCaPem } = await buildBundle(nonce)
    ;(bundle as unknown as Record<string, unknown>).route_digest = value
    await assert.rejects(
      () => verifyAttestation(bundle, nonce, policy(meshCaPem)),
      (e: unknown) =>
        e instanceof C8sVerifyError &&
        e.code === "identity_binding" &&
        e.details.field === "route_digest",
      name,
    )
  }
})

test("rejects a route_digest the transcript does not commit", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  bundle.route_digest = OTHER_ROUTE_HEX
  await assert.rejects(
    () => verifyAttestation(bundle, nonce, policy(meshCaPem)),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "identity_binding" &&
      e.message.includes("proof-of-possession"),
  )
})

test("accepts a route digest in the pin set", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const r = await verifyAttestation(
    bundle,
    nonce,
    policy(meshCaPem, {
      routeDigests: [OTHER_ROUTE_HEX, ROUTE_HEX],
    }),
  )
  assert.equal(r.routeDigest, ROUTE_HEX)
  assert.equal(r.routePolicy, "pinned")
})

test("pins the committed digest, whichever it is", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce, {
    routeDigest: new Uint8Array(32).fill(0xab),
  })
  const r = await verifyAttestation(
    bundle,
    nonce,
    policy(meshCaPem, {
      routeDigests: [OTHER_ROUTE_HEX],
    }),
  )
  assert.equal(r.routeDigest, OTHER_ROUTE_HEX)
  await assert.rejects(
    () =>
      verifyAttestation(
        bundle,
        nonce,
        policy(meshCaPem, {
          routeDigests: [ROUTE_HEX],
        }),
      ),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "route_denied",
  )
})

test("rejects a route digest outside the pin set, naming both", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  await assert.rejects(
    () =>
      verifyAttestation(
        bundle,
        nonce,
        policy(meshCaPem, {
          routeDigests: [OTHER_ROUTE_HEX],
        }),
      ),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "route_denied" &&
      e.message.includes(ROUTE_HEX) &&
      e.message.includes(OTHER_ROUTE_HEX) &&
      e.details.got === ROUTE_HEX &&
      Array.isArray(e.details.expected),
  )
})

test("a forged route_digest outside the pin set fails the transcript, not the pin", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  bundle.route_digest = OTHER_ROUTE_HEX
  await assert.rejects(
    () =>
      verifyAttestation(
        bundle,
        nonce,
        policy(meshCaPem, {
          routeDigests: [ROUTE_HEX],
        }),
      ),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "identity_binding",
  )
})

test("rejects a malformed route digest pin set", async () => {
  const cases: Record<string, unknown> = {
    empty: [],
    "not an array": ROUTE_HEX,
    "upper-case": [ROUTE_HEX.toUpperCase()],
    short: [ROUTE_HEX.slice(2)],
    "not a string": [42],
  }
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  for (const [name, routeDigests] of Object.entries(cases)) {
    await assert.rejects(
      () =>
        verifyAttestation(
          bundle,
          nonce,
          policy(meshCaPem, {
            routeDigests: routeDigests as string[],
          }),
        ),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      name,
    )
  }
})

test("verifies an acme front-door bundle (recorded evidence)", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce, {
    frontDoorMode: "acme",
  })
  const r = await verifyAttestation(bundle, nonce, policy(meshCaPem))
  assert.equal(r.ok, true)
  assert.equal(r.frontDoorMode, "acme")
})

test("rejects a nonce mismatch", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  await assert.rejects(
    () => verifyAttestation(bundle, generateNonce(), policy(meshCaPem)),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "nonce_mismatch",
  )
})

test("rejects tampered hardware evidence (signature fails)", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce, {
    tamperReport: true,
  })
  await assert.rejects(
    () => verifyAttestation(bundle, nonce, policy(meshCaPem)),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "verification_failed",
  )
})

test("rejects a measurement not in the allowlist", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  await assert.rejects(
    () =>
      verifyAttestation(bundle, nonce, {
        measurements: ["ab".repeat(48)],
        requireFreshness: false,
        meshCaPem,
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "measurement_denied",
  )
})

test("rejects a measurement that is not a SHA-384 hex digest", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  await assert.rejects(
    () =>
      verifyAttestation(
        bundle,
        nonce,
        policy(meshCaPem, {
          measurements: ["deadbeef"],
        }),
      ),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
})

test("enforces freshness binding when required (fixture is not live-bound)", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  await assert.rejects(
    () =>
      verifyAttestation(
        bundle,
        nonce,
        policy(meshCaPem, {
          requireFreshness: true,
        }),
      ),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "report_data_mismatch",
  )
})

test("rejects when the pinned anchor is the wrong cert", async () => {
  const nonce = generateNonce()
  const { bundle } = await buildBundle(nonce)
  const { leafPem } = await loadFixtures()
  // Pin the leaf instead of the CA. The proof names the real CA, so selection
  // must fail before the chain can be accepted against the wrong anchor.
  await assert.rejects(
    () => verifyAttestation(bundle, nonce, policy(leafPem)),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "identity_binding",
  )
})

test("verifies the mesh proof even when recorded evidence disables freshness", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem, transcript } = await buildBundle(nonce)
  const result = await verifyAttestation(bundle, nonce, policy(meshCaPem))
  assert.equal(result.identityBound, false)
  assert.ok(result.warnings.some((w) => w.includes("freshness binding not enforced")))
  // The KDF context is the verified transcript even without hardware freshness.
  assert.deepEqual(result.keyAgreementContext, transcript)
})

// Soft mode keeps the transcript out of the verifier, which would reject on
// a mismatch; a bare SNP report that binds it must still read as bound.
test("soft mode on bare SNP reports a report_data that binds the transcript", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem, transcript } = await buildBundle(nonce)
  const padded = new Uint8Array(64)
  padded.set(transcript)
  const cases = [
    {
      name: "bound",
      reportData: bytesToHex(padded),
      want: true,
    },
    {
      name: "other transcript",
      reportData: "ab".repeat(64),
      want: false,
    },
    {
      name: "malformed claim",
      reportData: "zz",
      want: false,
    },
  ]
  for (const c of cases) {
    const binding = answeringWith((out) => ({
      ...out,
      claims: {
        ...out.claims,
        reportData: c.reportData,
      },
    }))
    const r = await verifyAttestationWith(binding, bundle, nonce, policy(meshCaPem))
    assert.equal(r.reportDataMatch, c.want, c.name)
    assert.equal(r.identityBound, c.want, c.name)
    assert.equal(
      r.warnings.some((w) => w.includes("freshness binding not enforced")),
      !c.want,
      c.name,
    )
  }
})

test("rejects key-exchange substitution after the mesh leaf signs", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  bundle.xwing_ct = bytesToBase64Url(new Uint8Array(1120).fill(0x55))
  await assert.rejects(
    () => verifyAttestation(bundle, nonce, policy(meshCaPem)),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "identity_binding",
  )
})

test("rejects a bundle that does not echo the client's encapsulation key", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  await assert.rejects(
    () => verifyAttestation(bundle, nonce, policy(meshCaPem), new Uint8Array(1216).fill(0x77)),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "key_binding",
  )
})

// --- protocol gates (all fail before / independently of the hardware verifier) ---

test("rejects an unexpected bundle version", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  bundle.version = "c8s/attest-pq/v2"
  await assert.rejects(
    () => verifyAttestation(bundle, nonce, policy(meshCaPem)),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "identity_binding",
  )
})

// Cross-endpoint and stale-server rejection: an attest-lb response is a
// different trust decision (native clients binding the outer TLS leaf), and a
// pre-cutover c8s-verify/v1 bundle is a server this client must not adapt to.
// Both carry otherwise-plausible evidence, so the version gate has to be the
// thing that stops them.
test("rejects attest-lb and retired c8s-verify/v1 bundle versions", async () => {
  for (const version of ["c8s/attest-lb/v1", "c8s-verify/v1"]) {
    const nonce = generateNonce()
    const { bundle, meshCaPem } = await buildBundle(nonce)
    bundle.version = version
    await assert.rejects(
      () => verifyAttestation(bundle, nonce, policy(meshCaPem)),
      (e: unknown) =>
        e instanceof C8sVerifyError && e.code === "identity_binding" && e.message.includes(version),
      `version ${version} must be rejected`,
    )
  }
})

test("rejects a bundle missing its identity proof", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const malformed = {
    ...bundle,
    identity_proof: undefined,
  } as unknown as AttestationBundle
  await assert.rejects(
    () => verifyAttestation(malformed, nonce, policy(meshCaPem)),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "identity_binding",
  )
})

test("rejects a bundle missing its certificate chain", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  delete (bundle as Partial<AttestationBundle>).ta_cert_pem
  await assert.rejects(() => verifyAttestation(bundle, nonce, policy(meshCaPem)), {
    code: "identity_binding",
    message: "attestation response omitted ta_cert_pem",
  })
})

test("rejects a pre-v0.109.0 attest-pq bundle with only cds_cert_pem", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce, {
    frontDoorMode: "cds",
  })
  const { ta_cert_pem, ...rest } = bundle
  const oldBundle = {
    ...rest,
    cds_cert_pem: ta_cert_pem,
  }
  await assert.rejects(
    () => verifyAttestation(oldBundle as unknown as AttestationBundle, nonce, policy(meshCaPem)),
    {
      name: "C8sVerifyError",
      code: "identity_binding",
      message: "attestation response omitted ta_cert_pem",
    },
  )
})

test("requires a mesh CA pinned out of band", async () => {
  const nonce = generateNonce()
  const { bundle } = await buildBundle(nonce)
  await assert.rejects(
    () => verifyAttestation(bundle, nonce, policy("")),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "identity_binding",
  )
})

test("rejects a proof naming an unpinned mesh CA", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  bundle.identity_proof.mesh_ca_sha256 = bytesToBase64Url(new Uint8Array(32).fill(0x07))
  await assert.rejects(
    () => verifyAttestation(bundle, nonce, policy(meshCaPem)),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "identity_binding",
  )
})

test("accepts padded base64url identity-proof fields", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const pad = (s: string): string => s + "=".repeat((4 - (s.length % 4)) % 4)
  bundle.identity_proof.leaf_sha256 = pad(bundle.identity_proof.leaf_sha256)
  bundle.identity_proof.mesh_ca_sha256 = pad(bundle.identity_proof.mesh_ca_sha256)
  bundle.identity_proof.signature = pad(bundle.identity_proof.signature)
  const result = await verifyAttestation(bundle, nonce, policy(meshCaPem))
  assert.equal(result.ok, true)
})

test("rejects a leaf that does not chain to the pinned mesh CA", async () => {
  const nonce = generateNonce()
  const { bundle } = await buildBundle(nonce)
  // Pin the (non-CA) leaf as the anchor and point the proof at it so CA
  // selection succeeds; the chain check must then reject leaf-signed-by-leaf.
  const { leafPem, leafDer } = await loadFixtures()
  bundle.identity_proof.mesh_ca_sha256 = await certificateHashBase64Url(leafDer)
  await assert.rejects(
    () => verifyAttestation(bundle, nonce, policy(leafPem)),
    (e: unknown) =>
      e instanceof C8sVerifyError && (e.code === "cert_chain" || e.code === "invalid_cert"),
  )
})

test("requires a non-empty measurement allowlist", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  await assert.rejects(
    () =>
      verifyAttestation(bundle, nonce, {
        measurements: [],
        meshCaPem,
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
})

test("rejects a bundle with malformed base64url fields with a typed error", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  bundle.xwing_ct = "!!not-base64url!!"
  await assert.rejects(
    () => verifyAttestation(bundle, nonce, policy(meshCaPem)),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
})

// --- verifyEvidence: bare SNP evidence (no bundle / nonce / session / cert) ---

test("verifyEvidence defaults to SNP and warns about both missing pins", async () => {
  const { snpEvidence } = await loadFixtures()
  const result = await verifyEvidence(snpEvidence, {})
  assert.equal(result.platform, "snp")
  assert.equal(result.verdict, "verified")
  assert.equal(result.warnings.length, 2)
  assert.ok(result.warnings.some((warning) => warning.includes("measurement allowlist")))
  assert.ok(result.warnings.some((warning) => warning.includes("expectedReportData")))
})

test("verifyEvidence ignores measured policies on SNP without a register pin", async () => {
  const { snpEvidence } = await loadFixtures()
  const result = await verifyEvidence(snpEvidence, {
    platform: "snp",
    measurements: DEMO_MEASUREMENTS,
    measuredPolicies: ["not a digest"],
  })
  assert.equal(result.measuredPolicies, undefined)
  assert.equal(result.verdict, "verified")
})

test("verifyEvidence does not read measured policies on SNP without a register pin", async () => {
  const { snpEvidence } = await loadFixtures()
  const options = withCollateral<VerifyEvidenceOptions>({
    measurements: DEMO_MEASUREMENTS,
  })
  Object.defineProperty(options, "measuredPolicies", {
    get() {
      throw new Error("measuredPolicies was read")
    },
    enumerable: true,
  })
  assert.equal((await verifyEvidenceAnyTime(snpEvidence, options)).verdict, "verified")
})

test("a later option getter cannot rewrite the challenge sent to the verifier", async () => {
  const { snpEvidence } = await loadFixtures()
  const challenge = new Uint8Array(64)
  let sent: unknown
  const capture = (async (request: HardwareRequest) => {
    sent = (request.requirements as Record<string, unknown>).challenge
    return verifyHardware(request)
  }) as VerifyHardware
  const options = withCollateral<VerifyEvidenceOptions>({
    expectedReportData: challenge,
  })
  Object.defineProperty(options, "hostDataBinding", {
    get() {
      challenge.fill(1)
      return undefined
    },
    enumerable: true,
  })
  await assert.rejects(verifyEvidenceWithAnyTime(capture, snpEvidence, options))
  assert.deepEqual(sent, new Uint8Array(64))
})

test("verifyEvidence refuses a TDX collateral policy on SNP", async () => {
  const { snpEvidence } = await loadFixtures()
  await assert.rejects(
    verifyEvidence(snpEvidence, {
      platform: "snp",
      tdxTcbStatuses: ["UpToDate"],
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
})

test("verifySnpEvidence matches SNP checks and missing-pin warnings", async () => {
  const { snpEvidence } = await loadFixtures()
  const evidence = snpEvidence as SnpEvidence
  const { snpCrl } = fixtureCollateral("snp")
  const pinned = {
    snpCrl,
    measurements: DEMO_MEASUREMENTS,
    generation: "genoa",
  }
  for (const options of [{ snpCrl }, pinned]) {
    assert.deepEqual(
      await verifySnpEvidence(evidence, options),
      await verifyEvidence(evidence, {
        ...options,
        platform: "snp",
      }),
    )
  }
  await assert.rejects(
    verifySnpEvidence(evidence, {
      snpCrl,
      measurements: ["ab".repeat(48)],
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "measurement_denied",
  )
})

test("verifySnpEvidence rejects a platform override, misplaced checks and misspelled pins", async () => {
  const { snpEvidence } = await loadFixtures()
  const evidence = snpEvidence as SnpEvidence
  const { snpCrl } = fixtureCollateral("snp")
  const invalid = (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request"
  for (const platform of ["snp", "tdx", undefined]) {
    const options = { snpCrl, platform }
    // @ts-expect-error The function selects the platform.
    await assert.rejects(verifySnpEvidence(evidence, options), invalid)
  }
  await assert.rejects(
    verifySnpEvidence(evidence, {
      snpCrl,
      // @ts-expect-error SNP has no RTMR[3].
      measuredPolicies: [],
    }),
    invalid,
  )
  await assert.rejects(
    verifySnpEvidence(evidence, {
      snpCrl,
      // @ts-expect-error JavaScript callers can misspell a pin.
      measurement: [],
    }),
    invalid,
  )
  // @ts-expect-error Options are required.
  await assert.rejects(verifySnpEvidence(evidence), invalid)
})

test("verifySnpEvidence refuses options that would lose a measurement pin when copied", async () => {
  const { snpEvidence } = await loadFixtures()
  const { snpCrl } = fixtureCollateral("snp")
  const measurements = ["ab".repeat(48)]
  const inherited = Object.assign(Object.create({ measurements }), { snpCrl })
  const hidden = Object.defineProperty({ snpCrl }, "measurements", {
    value: measurements,
  })
  const symbol = {
    snpCrl,
    [Symbol("measurements")]: measurements,
  }
  const getter = {
    snpCrl,
    get measurements() {
      return measurements
    },
  }
  for (const options of [inherited, hidden, symbol, getter]) {
    await assert.rejects(
      verifySnpEvidence(snpEvidence as SnpEvidence, options),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
    )
  }
})

test("verifyEvidence verifies bare SNP evidence", async () => {
  const { snpEvidence } = await loadFixtures()
  const r = await verifyEvidence(snpEvidence, {
    generation: "genoa",
    measurements: DEMO_MEASUREMENTS,
  })
  assert.equal(r.ok, true)
  assert.equal(r.platform, "snp")
  assert.equal(r.measurement, DEMO_MEASUREMENTS[0])
  // No expected binding supplied -> warns rather than fails.
  assert.ok(r.warnings.some((w) => w.includes("expectedReportData")))
})

test("verifyEvidence rejects a measurement not in the allowlist", async () => {
  const { snpEvidence } = await loadFixtures()
  await assert.rejects(
    () =>
      verifyEvidence(snpEvidence, {
        generation: "genoa",
        measurements: ["ab".repeat(48)],
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "measurement_denied",
  )
})

test("a policy rejection names the most significant rule and carries every broken one", async () => {
  const { snpEvidence } = await loadFixtures()
  await assert.rejects(
    () =>
      verifyEvidence(snpEvidence, {
        measurements: ["ab".repeat(48)],
        expectedReportData: new Uint8Array(48),
      }),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "report_data_mismatch" &&
      [...(e.details.failures as string[])].sort().join() ===
        "launch_digest_match,report_data_match",
  )
})

test("verifyEvidence rejects tampered hardware evidence", async () => {
  const { snpEvidence } = await loadFixtures()
  const evidence = JSON.parse(JSON.stringify(snpEvidence))
  const rep = base64ToBytes(evidence.attestation_report)
  rep[200] ^= 0x01
  evidence.attestation_report = bytesToBase64(rep)
  await assert.rejects(
    () =>
      verifyEvidence(evidence, {
        generation: "genoa",
        measurements: DEMO_MEASUREMENTS,
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "verification_failed",
  )
})

test("verifyEvidence enforces an explicit report_data binding", async () => {
  const { snpEvidence } = await loadFixtures()
  await assert.rejects(
    () =>
      verifyEvidence(snpEvidence, {
        generation: "genoa",
        measurements: DEMO_MEASUREMENTS,
        expectedReportData: new Uint8Array(48), // will not match the fixture's report_data
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "report_data_mismatch",
  )
})

test("verifyEvidence takes a generation pin on bare SNP only", async () => {
  const { snpEvidence } = await loadFixtures()
  const r = await verifyEvidence(snpEvidence, {
    measurements: DEMO_MEASUREMENTS,
  })
  assert.equal(r.measurement, DEMO_MEASUREMENTS[0])
  await assert.rejects(
    () =>
      verifyEvidence(snpEvidence, {
        platform: "az-snp",
        generation: "genoa",
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
  const pinned = {
    measurements: DEMO_MEASUREMENTS,
  }
  assert.equal(
    (
      await verifyEvidence(snpEvidence, {
        ...pinned,
        generation: "genoa",
      })
    ).ok,
    true,
  )
  await assert.rejects(
    () =>
      verifyEvidence(snpEvidence, {
        ...pinned,
        generation: "milan",
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "verification_failed",
  )
})

test("verifyEvidence rejects missing options with a typed error", async () => {
  const { snpEvidence } = await loadFixtures()
  await assert.rejects(
    () => verifyEvidence(snpEvidence, undefined as unknown as VerifyEvidenceOptions),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
})

test("rejects a platform the verifier does not dispatch on", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const { snpEvidence } = await loadFixtures()
  for (const platform of ["sev", "gcp-tdx", "SNP", " snp", ""]) {
    await assert.rejects(
      () => verifyAttestation(bundle, nonce, policy(meshCaPem, { platform })),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      platform,
    )
    await assert.rejects(
      () =>
        verifyEvidence(snpEvidence, {
          platform,
          generation: "genoa",
          measurements: DEMO_MEASUREMENTS,
        }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      platform,
    )
  }
})

test("rejects an at that is not a valid Date", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  for (const at of [new Date(Number.NaN), "2026-10-06T00:00:00Z", 1791244800, null]) {
    await assert.rejects(
      () =>
        verifyAttestation(
          bundle,
          nonce,
          policy(meshCaPem, {
            at: at as Date,
          }),
        ),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      String(at),
    )
  }
})

// A multi-block meshCaPem means "each of these is independently trusted as an
// anchor", and selectPinnedCA anchors to whichever one the proof names. That is
// the documented contract, and also what a caller gets by accident if they pass
// a chain the SERVER handed them — at which point the pin is not a pin. It
// still verifies (the named block really is pinned), but it must not do so
// quietly.
test("warns when meshCaPem pins more than one certificate", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const { leafPem } = await loadFixtures()
  // A second, unrelated block alongside the real anchor.
  const r = await verifyAttestation(bundle, nonce, policy(meshCaPem + leafPem))
  assert.equal(r.ok, true)
  assert.ok(
    r.warnings.some((w) => w.includes("pins 2 certificates and each is independently trusted")),
    `expected a multi-anchor warning, got: ${JSON.stringify(r.warnings)}`,
  )
})

test("a single-certificate meshCaPem produces no anchor warning", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const r = await verifyAttestation(bundle, nonce, policy(meshCaPem))
  assert.ok(!r.warnings.some((w) => w.includes("independently trusted")))
})

// ---------------------------------------------------------------------------
// Anchors and trust class
// ---------------------------------------------------------------------------

/** The fixture allowlist's exact canonical bytes. */
const readAllowlistBytes = async () =>
  new Uint8Array(await readFile(join(FIX, "ta-allowlist.json")))

/** A leaf minted on the fixture mesh CA, stamped with the given extnValue. */
async function stampedLeaf(extnValue: Uint8Array) {
  const { caDer, caKeyPem } = await loadFixtures()
  return mintLeaf(caDer, caKeyPem, {
    extensions: [extension(OID_15_DER, extnValue)],
  })
}

/** A stamp whose digest commits the fixture allowlist bytes. */
async function stampFor(name: string): Promise<Uint8Array> {
  const digestHex = await allowlistDigestHex(await readAllowlistBytes())
  return encodeMatchedWorkload(
    name,
    "7",
    new Uint8Array(digestHex.match(/../g)!.map((b) => parseInt(b, 16))),
  )
}

/**
 * The hardware verifier, with the report bound to the check's transcript: the
 * recorded fixtures predate it, and a derived mesh CA needs the binding.
 */
const transcriptBound = (async (request: HardwareRequest) => {
  const { challenge, ...requirements } = request.requirements as Record<string, unknown>
  const out = await verifyHardware({ ...request, requirements })
  const checks = challenge === undefined ? out.checks : [...out.checks, "report_data_match"]
  return { ...out, checks } as HardwareResult
}) as VerifyHardware

test("requires an anchor: neither meshCaPem nor allowlist is a policy error", async () => {
  const nonce = generateNonce()
  const { bundle } = await buildBundle(nonce)
  await assert.rejects(
    () =>
      verifyAttestation(bundle, nonce, {
        measurements: DEMO_MEASUREMENTS,
      }),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "identity_binding" &&
      e.message.includes("requires an anchor"),
  )
})

test("rejects an empty allowlist pin and an empty workloadName pin", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  await assert.rejects(
    () =>
      verifyAttestation(bundle, nonce, {
        measurements: DEMO_MEASUREMENTS,
        allowlist: new Uint8Array(0),
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
  await assert.rejects(
    () =>
      verifyAttestation(
        bundle,
        nonce,
        policy(meshCaPem, {
          workloadName: "",
        }),
      ),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
})

test("a pinned meshCaPem yields a specific-cluster verdict", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const r = await verifyAttestation(bundle, nonce, policy(meshCaPem))
  assert.equal(r.trustClass, "specific-cluster")
  assert.equal(r.workload, undefined, "no workload pin, so the stamp is not read")
})

test("allowlist-only anchor: derives the CA from the served chain, deployment-class", async () => {
  const nonce = generateNonce()
  const leaf = await stampedLeaf(await stampFor("sglang-dev"))
  const { bundle } = await buildBundle(nonce, { leaf })
  const allowlist = await readAllowlistBytes()
  const r = await verifyAttestationWith(transcriptBound, bundle, nonce, {
    measurements: DEMO_MEASUREMENTS,
    allowlist,
  })
  assert.equal(r.trustClass, "deployment-class")
  assert.ok(r.workload)
  assert.equal(r.workload.name, "sglang-dev")
  assert.equal(r.workload.allowlistVersion, "7")
  assert.equal(r.workload.allowlistDigestHex, await allowlistDigestHex(allowlist))
  // The anchor really is the fixture CA — selected from the served chain by
  // the transcript commitment, not assumed.
  const { caDer } = await loadFixtures()
  assert.equal(r.cert.caSha256, await fingerprintSHA256(caDer))
})

test("both anchors together: specific-cluster plus the stamp checks", async () => {
  const nonce = generateNonce()
  const leaf = await stampedLeaf(await stampFor("sglang-dev"))
  const { bundle, meshCaPem } = await buildBundle(nonce, { leaf })
  const r = await verifyAttestation(
    bundle,
    nonce,
    policy(meshCaPem, {
      allowlist: await readAllowlistBytes(),
      workloadName: "sglang-dev",
    }),
  )
  assert.equal(r.trustClass, "specific-cluster")
  assert.equal(r.workload?.name, "sglang-dev")
})

test("derivation fails closed when the served chain carries no matching CA", async () => {
  const nonce = generateNonce()
  const leaf = await stampedLeaf(await stampFor("sglang-dev"))
  const { bundle } = await buildBundle(nonce, { leaf })
  // Serve the leaf alone: the proof commits the real CA, but nothing served
  // matches it, so there is no anchor to derive.
  bundle.ta_cert_pem = leaf.leafPem
  await assert.rejects(
    async () =>
      verifyAttestation(bundle, nonce, {
        measurements: DEMO_MEASUREMENTS,
        allowlist: await readAllowlistBytes(),
      }),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "identity_binding" &&
      e.message.includes("cannot be derived"),
  )
})

// With no pinned CA, only report_data binding the transcript ties the served
// CA to the TEE. A replayed genuine report plus a self-minted CA and stamped
// leaf must not verify.
test("a derived mesh CA requires the freshness binding", async () => {
  const nonce = generateNonce()
  const ca = mintSelfSigned({
    subjectCN: "minted-mesh-ca",
    extensions: [basicConstraintsExt(true), keyUsageExt(true)],
  })
  const leaf = mintLeaf(ca.leafDer, ca.leafKeyPem, {
    extensions: [extension(OID_15_DER, await stampFor("sglang-dev"))],
  })
  const { bundle } = await buildBundle(nonce, {
    leaf,
    ca: {
      pem: ca.leafPem,
      der: ca.leafDer,
    },
  })
  const allowlist = await readAllowlistBytes()
  await assert.rejects(
    () =>
      verifyAttestation(bundle, nonce, {
        measurements: DEMO_MEASUREMENTS,
        requireFreshness: false,
        allowlist,
      }),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "invalid_request" &&
      e.message.includes("requires meshCaPem"),
  )
  await assert.rejects(
    () =>
      verifyAttestation(bundle, nonce, {
        measurements: DEMO_MEASUREMENTS,
        allowlist,
      }),
    isCode("report_data_mismatch"),
  )
})

// ---------------------------------------------------------------------------
// Workload policy on the chain-verified leaf
// ---------------------------------------------------------------------------

test("workload pin against an unstamped leaf fails with workload_not_attested", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  await assert.rejects(
    () =>
      verifyAttestation(
        bundle,
        nonce,
        policy(meshCaPem, {
          workloadName: "api",
        }),
      ),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "workload_not_attested",
  )
})

test("allowlist pin against an unstamped leaf fails with workload_not_attested", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  await assert.rejects(
    async () =>
      verifyAttestation(
        bundle,
        nonce,
        policy(meshCaPem, {
          allowlist: await readAllowlistBytes(),
        }),
      ),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "workload_not_attested",
  )
})

test("a matching workloadName pin passes and surfaces the stamp", async () => {
  const nonce = generateNonce()
  // The golden-vector stamp: name "api", version "7", digest 0x11*32. With no
  // allowlist pinned the digest is not checked — there is nothing to check it
  // against.
  const leaf = await stampedLeaf(encodeMatchedWorkload("api", "7", new Uint8Array(32).fill(0x11)))
  const { bundle, meshCaPem } = await buildBundle(nonce, { leaf })
  const r = await verifyAttestation(
    bundle,
    nonce,
    policy(meshCaPem, {
      workloadName: "api",
    }),
  )
  assert.equal(r.workload?.name, "api")
  assert.equal(r.workload?.allowlistDigestHex, "11".repeat(32))
})

test("a mismatched workloadName pin fails with workload_denied", async () => {
  const nonce = generateNonce()
  const leaf = await stampedLeaf(await stampFor("sglang-dev"))
  const { bundle, meshCaPem } = await buildBundle(nonce, { leaf })
  await assert.rejects(
    () =>
      verifyAttestation(
        bundle,
        nonce,
        policy(meshCaPem, {
          workloadName: "sglang-kimi-k3",
        }),
      ),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "workload_denied",
  )
})

test("a stamped digest that is not the pinned bytes fails with allowlist_denied", async () => {
  const nonce = generateNonce()
  // Golden-vector digest (0x11*32) can never be SHA-256 of the fixture bytes.
  const leaf = await stampedLeaf(encodeMatchedWorkload("api", "7", new Uint8Array(32).fill(0x11)))
  const { bundle, meshCaPem } = await buildBundle(nonce, { leaf })
  // workloadName would ALSO mismatch — the digest check must come first, so a
  // policy-skew failure is reported as such rather than as a name mismatch.
  await assert.rejects(
    async () =>
      verifyAttestation(
        bundle,
        nonce,
        policy(meshCaPem, {
          allowlist: await readAllowlistBytes(),
          workloadName: "other",
        }),
      ),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "allowlist_denied",
  )
})

test("a stamped name absent from the pinned document fails with workload_unresolved", async () => {
  const nonce = generateNonce()
  // Digest matches the pinned bytes; the name resolves nowhere in them. The
  // name-pin check passes first ("api" == "api"), so what fails is resolution.
  const leaf = await stampedLeaf(await stampFor("api"))
  const { bundle, meshCaPem } = await buildBundle(nonce, { leaf })
  await assert.rejects(
    async () =>
      verifyAttestation(
        bundle,
        nonce,
        policy(meshCaPem, {
          allowlist: await readAllowlistBytes(),
          workloadName: "api",
        }),
      ),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "workload_unresolved",
  )
})

test("a malformed stamp fails with workload_invalid, never reads as absent", async () => {
  const nonce = generateNonce()
  const damaged = new Uint8Array([...(await stampFor("sglang-dev")), 0x00]) // trailing byte
  const leaf = await stampedLeaf(damaged)
  const { bundle, meshCaPem } = await buildBundle(nonce, { leaf })
  await assert.rejects(
    () =>
      verifyAttestation(
        bundle,
        nonce,
        policy(meshCaPem, {
          workloadName: "sglang-dev",
        }),
      ),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "workload_invalid",
  )
})

// ---------------------------------------------------------------------------
// TDX measurement-policy completeness: the mrtd+rtmr1+rtmr2 image tuple
// ---------------------------------------------------------------------------

// MRTD covers only the TDVF firmware; the guest kernel and rootfs live in
// RTMR[1]/RTMR[2], so an image pin is only complete as the tdxImage tuple. A
// deployment-class verdict rests entirely on the measurement policy, so an
// MRTD-only policy is rejected there; with a pinned mesh CA cluster identity
// does not depend on the measurement pins, so the gap is a prominent warning.

const TDX_MRTD =
  "9309eaae9c151e766de0f97b1d1aaeb76b8c8c366080803943fb566521c8f0cf00a142d8b7b0683ed1d42c5a27198ba1"
// The image tuple of the TD that produced the recorded fixture (RTMR[1] =
// guest kernel, RTMR[2] = guest rootfs).
const TDX_IMAGE = {
  mrtd: TDX_MRTD,
  rtmr1:
    "e0aaa1f273b80e1e4e5032b789f34fc3f78c88719717b266cb3152aa4bc6490f13fe3a9cea8e00b48a3719074e06c05a",
  rtmr2:
    "15d4452b636e411b9c85a9fdb8b9c75b8ac7abb7eafe846aed987495a8b44b3b22a9681521961b382bdfe170efc4adeb",
}

async function tdxEvidence() {
  const { evidence } = JSON.parse(
    await readFile(join(FIX, "c8s-verify-v1", "tdx-bundle.json"), "utf8"),
  )
  return evidence
}

test("reportVersion is the verified SNP report's version, and 0 on TDX", async () => {
  const { snpEvidence } = await loadFixtures()
  const bare = await verifyEvidence(snpEvidence, {
    measurements: DEMO_MEASUREMENTS,
  })
  assert.equal(bare.reportVersion, 5)
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  assert.equal((await verifyAttestation(bundle, nonce, policy(meshCaPem))).reportVersion, 5)

  const { evidence: azSnp } = JSON.parse(
    await readFile(join(FIX, "az-snp-coco-bound.json"), "utf8"),
  )
  // The SNP report follows the 32-byte HCL header.
  const want = Buffer.from(azSnp.hcl_report, "base64url").readUInt32LE(32)
  const az = await verifyEvidence(azSnp, {
    platform: "az-snp",
  })
  assert.equal(az.reportVersion, want)
  // The HCL header's request type is unauthenticated, and the az-snp verifier
  // does not read it; reading the version must not either.
  const hcl = Buffer.from(azSnp.hcl_report, "base64url")
  hcl.writeUInt32LE(3, 12)
  const odd = await verifyEvidence(
    {
      ...azSnp,
      hcl_report: hcl.toString("base64url"),
    },
    {
      platform: "az-snp",
    },
  )
  assert.equal(odd.reportVersion, want)

  const tdx = await verifyEvidence(await tdxEvidence(), {
    platform: "tdx",
    tdxImage: TDX_IMAGE,
  })
  assert.equal(tdx.reportVersion, 0)
})

test("TDX deployment-class verdict rejects an MRTD-only measurement policy", async () => {
  const nonce = generateNonce()
  const leaf = await stampedLeaf(await stampFor("sglang-dev"))
  const { bundle } = await buildBundle(nonce, {
    leaf,
    evidence: await tdxEvidence(),
    platform: "tdx",
  })
  await assert.rejects(
    async () =>
      verifyAttestationWith(quoting({}), bundle, nonce, {
        measurements: [TDX_MRTD],
        platform: "tdx",
        allowlist: await readAllowlistBytes(),
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "measurement_incomplete",
  )
})

test("TDX deployment-class verdict passes with the full image tuple pinned", async () => {
  const nonce = generateNonce()
  const leaf = await stampedLeaf(await stampFor("sglang-dev"))
  const { bundle } = await buildBundle(nonce, {
    leaf,
    evidence: await tdxEvidence(),
    platform: "tdx",
  })
  const r = await verifyAttestationWith(quoting({}), bundle, nonce, {
    platform: "tdx",
    tdxImage: TDX_IMAGE,
    allowlist: await readAllowlistBytes(),
  })
  assert.equal(r.trustClass, "deployment-class")
  assert.equal(r.measurement, TDX_MRTD)
  assert.deepEqual(r.rtmrsPinned, [`1:${TDX_IMAGE.rtmr1}`, `2:${TDX_IMAGE.rtmr2}`])
  assert.ok(!r.warnings.some((w) => w.includes("not platform-complete")))
})

test("SNP rejects a TDX image before checking for conflicting measurements", async () => {
  const { snpEvidence } = await loadFixtures()
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce, {
    platform: "snp",
    evidence: snpEvidence,
  })
  const pins = {
    platform: "snp",
    measurements: DEMO_MEASUREMENTS,
    tdxImage: TDX_IMAGE,
  }
  const wrongPlatform = (e: unknown) =>
    e instanceof C8sVerifyError &&
    e.code === "invalid_request" &&
    e.message.startsWith("tdxImage requires a TDX platform")
  await assert.rejects(() => verifyEvidence(snpEvidence, pins), wrongPlatform)
  await assert.rejects(
    () => verifyAttestation(bundle, nonce, { ...pins, meshCaPem }),
    wrongPlatform,
  )
})

test("bare TDX evidence checks nonce binding before image settings", async () => {
  const evidence = await tdxEvidence()
  const pins = {
    platform: "tdx",
    nonceBound: true,
  }
  const missingReportData = (e: unknown) =>
    e instanceof C8sVerifyError &&
    e.code === "invalid_request" &&
    e.message.startsWith("nonceBound requires expectedReportData")
  await assert.rejects(
    () =>
      verifyEvidence(evidence, {
        ...pins,
        tdxImage: {
          ...TDX_IMAGE,
          rtmr1: "bad",
        },
      }),
    missingReportData,
  )
  await assert.rejects(
    () =>
      verifyEvidence(evidence, {
        ...pins,
        tdxImage: TDX_IMAGE,
        measurements: [TDX_MRTD],
      }),
    missingReportData,
  )
})

// The tuple pins MRTD exactly. A launch-digest list next to it would admit a
// firmware the tuple's RTMR[1]/RTMR[2] were never measured under, so the two
// are mutually exclusive, as in the c8s and TEErminator verifiers.
test("tdxImage and a measurements list are mutually exclusive", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce, {
    evidence: await tdxEvidence(),
    platform: "tdx",
  })
  for (const measurements of [["ab".repeat(48)], [TDX_MRTD]]) {
    await assert.rejects(
      () =>
        verifyAttestation(bundle, nonce, {
          measurements,
          platform: "tdx",
          requireFreshness: false,
          tdxImage: TDX_IMAGE,
          meshCaPem,
        }),
      (e: unknown) =>
        e instanceof C8sVerifyError &&
        e.code === "invalid_request" &&
        e.message.includes("mutually exclusive"),
    )
  }
})

test("a TDX policy needs measurements or tdxImage", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce, {
    evidence: await tdxEvidence(),
    platform: "tdx",
  })
  await assert.rejects(
    () =>
      verifyAttestation(bundle, nonce, {
        platform: "tdx",
        meshCaPem,
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
})

test("a wrong RTMR[1] fails the tuple with rtmr_denied even though MRTD matches", async () => {
  const nonce = generateNonce()
  const leaf = await stampedLeaf(await stampFor("sglang-dev"))
  const { bundle } = await buildBundle(nonce, {
    leaf,
    evidence: await tdxEvidence(),
    platform: "tdx",
  })
  await assert.rejects(
    async () =>
      verifyAttestationWith(quoting({}), bundle, nonce, {
        platform: "tdx",
        tdxImage: {
          ...TDX_IMAGE,
          rtmr1: "ff".repeat(48),
        },
        allowlist: await readAllowlistBytes(),
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "rtmr_denied",
  )
})

test("TDX specific-cluster verdict without the tuple keeps the prominent warning", async () => {
  const nonce = generateNonce()
  const leaf = await stampedLeaf(await stampFor("sglang-dev"))
  const { bundle, meshCaPem } = await buildBundle(nonce, {
    leaf,
    evidence: await tdxEvidence(),
    platform: "tdx",
  })
  const r = await verifyAttestation(bundle, nonce, {
    measurements: [TDX_MRTD],
    platform: "tdx",
    requireFreshness: false,
    meshCaPem,
  })
  assert.equal(r.trustClass, "specific-cluster")
  assert.ok(
    r.warnings.some((w) => w.includes("not platform-complete")),
    `expected the platform-completeness warning, got: ${JSON.stringify(r.warnings)}`,
  )
  assert.equal(r.rtmrsPinned, undefined)

  // With the tuple pinned the warning goes away.
  const nonce2 = generateNonce()
  const { bundle: bundle2, meshCaPem: meshCaPem2 } = await buildBundle(nonce2, {
    leaf,
    evidence: await tdxEvidence(),
    platform: "tdx",
  })
  const r2 = await verifyAttestation(bundle2, nonce2, {
    platform: "tdx",
    requireFreshness: false,
    tdxImage: TDX_IMAGE,
    meshCaPem: meshCaPem2,
  })
  assert.ok(!r2.warnings.some((w) => w.includes("not platform-complete")))
})

// The completeness rule follows the TEE, not the cloud prefix. az-tdx evidence
// surfaces MRTD as claims.launch_digest and carries the same RTMR registers, so
// an az-tdx deployment-class verdict on an MRTD-only policy leaves the guest
// kernel and rootfs unmeasured exactly as bare TDX would — and used to pass
// silently, with no pin even accepted to close the gap.
test("an az-tdx deployment-class verdict is held to the same image-completeness rule", async () => {
  const azTdxEvidence = JSON.parse(
    await readFile(join(FIX, "az-tdx-evidence.json"), "utf8"),
  ).evidence
  const nonce = generateNonce()
  const leaf = await stampedLeaf(await stampFor("sglang-dev"))
  const { bundle } = await buildBundle(nonce, {
    leaf,
    evidence: azTdxEvidence,
    platform: "az-tdx",
  })
  const azMrtd =
    "024a32b070383331181619fa387cb4d55d1e38879f989933055ccad5bc2db795d1737b66205949d15469dc8c1ba7ab7b"
  const base = {
    measurements: [azMrtd],
    platform: "az-tdx",
    allowlist: await readAllowlistBytes(),
  }
  await assert.rejects(
    () => verifyAttestationWith(transcriptBound, bundle, nonce, base),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "measurement_incomplete",
  )

  // And the tuple that closes the gap is now accepted rather than refused as
  // "not TDX" — the registers are all-zero on the recorded fixture.
  const nonce2 = generateNonce()
  const { bundle: bundle2 } = await buildBundle(nonce2, {
    leaf,
    evidence: azTdxEvidence,
    platform: "az-tdx",
  })
  const zero = "00".repeat(48)
  const r = await verifyAttestationWith(transcriptBound, bundle2, nonce2, {
    ...base,
    measurements: undefined,
    tdxImage: {
      mrtd: azMrtd,
      rtmr1: zero,
      rtmr2: zero,
    },
  })
  assert.equal(r.trustClass, "deployment-class")
  assert.deepEqual(r.rtmrsPinned, [`1:${zero}`, `2:${zero}`])
})

// ---------------------------------------------------------------------------
// The declared SNP generation
// ---------------------------------------------------------------------------
//
// It is the one responder-supplied field feeding a verification decision. The
// VCEK chain authenticates it — a wrong value cannot widen anything, only fail
// — but a caller who wants the mismatch stated rather than inferred can pin it.

test("the declared generation is accepted when it matches the pin, and refused when it does not", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  assert.equal(bundle.generation, "genoa")

  const r = await verifyAttestation(
    bundle,
    nonce,
    policy(meshCaPem, {
      generation: "genoa",
    }),
  )
  assert.equal(r.ok, true)

  await assert.rejects(
    () =>
      verifyAttestation(
        bundle,
        nonce,
        policy(meshCaPem, {
          generation: "milan",
        }),
      ),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "verification_failed" &&
      e.message.includes("declares SNP generation"),
  )
})

// The verifier picks the VEK chain from the report, so the declared value
// must name the chain it used: a rewritten or absent field fails even with no
// pin, as it did when the field selected the chain.
test("a swapped or absent declared generation fails even with no pin", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  for (const generation of ["milan", "turin", "genoa vlek", "", undefined, 42]) {
    await assert.rejects(
      () =>
        verifyAttestation(
          {
            ...bundle,
            generation: generation as string,
          },
          nonce,
          policy(meshCaPem),
        ),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "verification_failed",
      String(generation),
    )
  }
  const r = await verifyAttestation(
    {
      ...bundle,
      generation: "Genoa",
    },
    nonce,
    policy(meshCaPem),
  )
  assert.equal(r.ok, true)
})

// A VLEK chain of the declared generation is that generation's chain.
test("the declared generation accepts its VLEK chain", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const chain = (generation: string) =>
    answeringWith((out) => ({
      ...out,
      generation,
      endorsementKey: "VLEK",
    }))
  for (const pin of [undefined, "genoa"]) {
    const p = policy(
      meshCaPem,
      pin === undefined
        ? {}
        : {
            generation: pin,
          },
    )
    const r = await verifyAttestationWith(chain("Genoa"), bundle, nonce, p)
    assert.equal(r.ok, true)
    await assert.rejects(
      () => verifyAttestationWith(chain("Milan"), bundle, nonce, p),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "verification_failed",
    )
  }
  // The key type is the verifier's, never the declaration's.
  await assert.rejects(
    () =>
      verifyAttestationWith(
        chain("Genoa"),
        {
          ...bundle,
          generation: "genoa vlek",
        },
        nonce,
        policy(meshCaPem),
      ),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "verification_failed",
  )
})

// Same rule as the register pins: a pin the verifier could not enforce is
// refused up front rather than dropped.
test("a generation pin on a platform that has no generation is refused", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  for (const platform of ["az-snp", "tdx", "az-tdx"]) {
    await assert.rejects(
      () =>
        verifyAttestation(
          bundle,
          nonce,
          policy(meshCaPem, {
            platform,
            generation: "genoa",
          }),
        ),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      `platform ${platform} must refuse the generation pin`,
    )
  }
  for (const generation of [42, "genao", "Genoa"]) {
    await assert.rejects(
      () =>
        verifyAttestation(
          bundle,
          nonce,
          policy(meshCaPem, {
            generation: generation as string,
          }),
        ),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      `generation ${JSON.stringify(generation)} must be refused`,
    )
  }
})

// SNP is unaffected by the completeness rule (its launch measurement already
// covers the full image), and — mirroring expectedRtmr3 — an image tuple
// combined with a non-TDX platform is a policy error, never silently ignored.
test("SNP verdicts are unaffected, and a tuple on SNP is refused", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const r = await verifyAttestation(bundle, nonce, policy(meshCaPem))
  assert.equal(r.ok, true)
  assert.equal(r.rtmrsPinned, undefined)
  assert.ok(!r.warnings.some((w) => w.includes("not platform-complete")))

  await assert.rejects(
    () =>
      verifyAttestation(
        bundle,
        nonce,
        policy(meshCaPem, {
          tdxImage: TDX_IMAGE,
        }),
      ),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "invalid_request" &&
      e.message.includes("tdxImage requires a TDX platform"),
  )
})

// The tuple is all-or-nothing at the policy boundary too: verifyAttestation
// refuses a partial or non-lowercase tuple before touching the evidence.
test("verifyAttestation refuses a partial or malformed tuple with invalid_request", async () => {
  const nonce = generateNonce()
  const leaf = await stampedLeaf(await stampFor("sglang-dev"))
  const { bundle, meshCaPem } = await buildBundle(nonce, {
    leaf,
    evidence: await tdxEvidence(),
    platform: "tdx",
  })
  for (const bad of [
    {
      mrtd: TDX_IMAGE.mrtd,
      rtmr1: TDX_IMAGE.rtmr1,
    }, // missing rtmr2
    {
      ...TDX_IMAGE,
      rtmr2: TDX_IMAGE.rtmr2.toUpperCase(),
    },
    {
      ...TDX_IMAGE,
      mrtd: TDX_IMAGE.mrtd.slice(0, 95),
    },
  ]) {
    await assert.rejects(
      () =>
        verifyAttestation(bundle, nonce, {
          measurements: [TDX_MRTD],
          platform: "tdx",
          requireFreshness: false,
          tdxImage: bad as unknown as typeof TDX_IMAGE,
          meshCaPem,
        }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      `tuple ${JSON.stringify(bad).slice(0, 60)}… must be refused`,
    )
  }
})

// ---------------------------------------------------------------------------
// RTMR[3] measured policies on the attest-pq bundle
// ---------------------------------------------------------------------------

// RTMR[3] of the TD that produced the recorded fixture.
const TDX_RTMR3 =
  "21df104d732e863ffd57be4311de7ac2721b29550bc482ec1d2e85d572bfcb9c669b7f498d5910f9ba5a795209f215a6"
const MEASURED = ["sha256:" + "1".repeat(64), "sha256:" + "2".repeat(64)]

async function measuredTdxBundle(nonce: Uint8Array, measured: unknown) {
  const built = await buildBundle(nonce, {
    evidence: await tdxEvidence(),
    platform: "tdx",
  })
  const bundle = {
    ...built.bundle,
    measured_policies: measured,
  } as AttestationBundle
  return {
    bundle,
    meshCaPem: built.meshCaPem,
  }
}

function tdxPolicy(meshCaPem: string, expectedRtmr3?: string): VerifyPolicy {
  return {
    platform: "tdx",
    requireFreshness: false,
    tdxImage: TDX_IMAGE,
    meshCaPem,
    expectedRtmr3,
  }
}

test("the bundle verdict lists the image registers before the deployment register", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await measuredTdxBundle(nonce, MEASURED)
  const result = await verifyAttestation(bundle, nonce, tdxPolicy(meshCaPem, TDX_RTMR3))
  assert.deepEqual(result.rtmrsPinned, [
    `1:${TDX_IMAGE.rtmr1}`,
    `2:${TDX_IMAGE.rtmr2}`,
    `3:${TDX_RTMR3}`,
  ])
})

test("verifyAttestation accepts measured_policies when RTMR[3] equals the pin", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await measuredTdxBundle(nonce, MEASURED)
  const r = await verifyAttestation(bundle, nonce, tdxPolicy(meshCaPem, TDX_RTMR3))
  assert.equal(r.measuredPolicies, undefined)
  assert.equal(r.verdict, "verified")
  assert.equal(r.notProven, undefined)
  assert.ok(r.rtmrsPinned?.includes(`3:${TDX_RTMR3}`))
  assert.ok(!r.warnings.some((w) => w.includes("none judged")))
})

test("verifyAttestation pinPolicies fails a node whose RTMR[3] replays no policy", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await measuredTdxBundle(nonce, MEASURED)
  await assert.rejects(
    () =>
      verifyAttestation(bundle, nonce, {
        ...tdxPolicy(meshCaPem, TDX_RTMR3),
        pinPolicies: MEASURED,
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "policy_history_absent",
  )
})

test("verifyAttestation refuses pinPolicies without an image-backed RTMR[3] pin", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await measuredTdxBundle(nonce, MEASURED)
  const cases: { name: string; policy: VerifyPolicy }[] = [
    {
      name: "no RTMR[3] pin",
      policy: tdxPolicy(meshCaPem),
    },
    {
      name: "expectedRtmr3 without tdxImage",
      policy: {
        ...tdxPolicy(meshCaPem, TDX_RTMR3),
        tdxImage: undefined,
        measurements: [TDX_MRTD],
      },
    },
  ]
  for (const c of cases) {
    await assert.rejects(
      () =>
        verifyAttestation(bundle, nonce, {
          ...c.policy,
          pinPolicies: MEASURED,
        }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      c.name,
    )
  }
})

test("verifyAttestation denies measured_policies that do not replay to RTMR[3]", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await measuredTdxBundle(nonce, MEASURED)
  await assert.rejects(
    () => verifyAttestation(bundle, nonce, tdxPolicy(meshCaPem, "ff".repeat(48))),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "rtmr3_denied" &&
      e.message.includes("does not replay"),
  )
})

test("verifyAttestation refuses malformed or oversized measured_policies under a pin", async () => {
  for (const measured of [
    "sha256:" + "1".repeat(64),
    [MEASURED[0].toUpperCase()],
    ["sha256:" + "1".repeat(65)],
    [null],
    Array.from(
      {
        length: 257,
      },
      () => MEASURED[0],
    ),
  ]) {
    const nonce = generateNonce()
    const { bundle, meshCaPem } = await measuredTdxBundle(nonce, measured)
    await assert.rejects(
      () => verifyAttestation(bundle, nonce, tdxPolicy(meshCaPem, TDX_RTMR3)),
      (e: unknown) =>
        e instanceof C8sVerifyError &&
        e.code === "rtmr3_denied" &&
        e.message.includes("measured policy list is malformed"),
      `list ${JSON.stringify(measured).slice(0, 80)} must be refused`,
    )
  }
})

test("verifyAttestation ignores measured_policies without an RTMR[3] pin", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await measuredTdxBundle(nonce, ["not a digest"])
  const r = await verifyAttestation(bundle, nonce, tdxPolicy(meshCaPem))
  assert.equal(r.ok, true)
  assert.equal(r.measuredPolicies, undefined)
})

// ---------------------------------------------------------------------------
// c8s verify pins: init-data, sandbox ID, register pins by hand and from the
// operator key, and allowlist documents as policy pins
// ---------------------------------------------------------------------------

const isCode = (code: string) => (e: unknown) => e instanceof C8sVerifyError && e.code === code

test("verifyAttestation pins the init-data digest on SNP and TDX", async () => {
  const zero = "00".repeat(32)
  const other = "11".repeat(32)
  const nonce = generateNonce()
  const snp = await buildBundle(nonce)
  const r = await verifyAttestation(
    snp.bundle,
    nonce,
    policy(snp.meshCaPem, {
      initDataHash: zero,
    }),
  )
  assert.equal(r.verdict, "verified")
  await assert.rejects(
    () =>
      verifyAttestation(
        snp.bundle,
        nonce,
        policy(snp.meshCaPem, {
          initDataHash: other,
        }),
      ),
    isCode("init_data_denied"),
  )
  const tdx = await measuredTdxBundle(nonce, undefined)
  const t = await verifyAttestation(tdx.bundle, nonce, {
    ...tdxPolicy(tdx.meshCaPem),
    initDataHash: zero,
  })
  assert.equal(t.verdict, "verified")
  await assert.rejects(
    () =>
      verifyAttestation(tdx.bundle, nonce, {
        ...tdxPolicy(tdx.meshCaPem),
        initDataHash: other,
      }),
    isCode("init_data_denied"),
  )
})

// 1.3.6.1.4.1.66378.1.4
const OID_14_DER = [0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x84, 0x86, 0x4a, 0x01, 0x04]

test("verifyAttestation pins the mesh leaf's sandbox ID under a pinned mesh CA", async () => {
  const { caDer, caKeyPem } = await loadFixtures()
  const nonce = generateNonce()
  const sandboxed = await buildBundle(nonce, {
    leaf: mintLeaf(caDer, caKeyPem, {
      extensions: [extension(OID_14_DER, IA5("pod-1"))],
    }),
  })
  const r = await verifyAttestation(
    sandboxed.bundle,
    nonce,
    policy(sandboxed.meshCaPem, {
      sandboxId: "pod-1",
    }),
  )
  assert.equal(r.sandboxId, "pod-1")
  await assert.rejects(
    () =>
      verifyAttestation(
        sandboxed.bundle,
        nonce,
        policy(sandboxed.meshCaPem, {
          sandboxId: "pod-2",
        }),
      ),
    isCode("sandbox_denied"),
  )
  const plain = await buildBundle(nonce)
  const allowlist = await readAllowlistBytes()
  await assert.rejects(
    () =>
      verifyAttestation(
        plain.bundle,
        nonce,
        policy(plain.meshCaPem, {
          sandboxId: "pod-1",
        }),
      ),
    isCode("sandbox_denied"),
  )
  await assert.rejects(
    () =>
      verifyAttestation(plain.bundle, nonce, {
        ...policy(plain.meshCaPem, {
          sandboxId: "pod-1",
          requireFreshness: true,
        }),
        meshCaPem: undefined,
        allowlist,
      }),
    (e: unknown) =>
      isCode("invalid_request")(e) && (e as Error).message.includes("sandboxId requires meshCaPem"),
  )
})

test("verifyAttestation pins RTMR[1] and RTMR[2] by hand", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await measuredTdxBundle(nonce, undefined)
  const base = {
    platform: "tdx",
    requireFreshness: false,
    meshCaPem,
    measurements: [TDX_MRTD],
  }
  const r = await verifyAttestation(bundle, nonce, {
    ...base,
    rtmrs: {
      1: TDX_IMAGE.rtmr1,
      2: TDX_IMAGE.rtmr2,
    },
  })
  assert.deepEqual(r.rtmrsPinned, [`1:${TDX_IMAGE.rtmr1}`, `2:${TDX_IMAGE.rtmr2}`])
  assert.ok(!r.warnings.some((w) => w.includes("not platform-complete")))
  await assert.rejects(
    () =>
      verifyAttestation(bundle, nonce, {
        ...base,
        rtmrs: {
          2: "ff".repeat(48),
        },
      }),
    isCode("rtmr_denied"),
  )
})

test("verifyAttestation takes RTMR[3] as rtmrs[3] or from the operator key", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await measuredTdxBundle(nonce, undefined)
  const r = await verifyAttestation(bundle, nonce, {
    ...tdxPolicy(meshCaPem),
    rtmrs: {
      3: TDX_RTMR3,
    },
  })
  assert.ok(r.rtmrsPinned?.includes(`3:${TDX_RTMR3}`))
  // The fixture TD booted another operator key than the golden vector's.
  const v = JSON.parse(
    await readFile(
      join(FIX, "..", "..", "test-vectors", "rtmr3_measured_policies_vector.json"),
      "utf8",
    ),
  )
  await assert.rejects(
    () =>
      verifyAttestation(bundle, nonce, {
        ...tdxPolicy(meshCaPem),
        operatorPublicKeyPem: v.anchor_pem,
      }),
    isCode("rtmr3_denied"),
  )
  await assert.rejects(
    () =>
      verifyAttestation(bundle, nonce, {
        ...tdxPolicy(meshCaPem, TDX_RTMR3),
        operatorPublicKeyPem: v.anchor_pem,
      }),
    isCode("invalid_request"),
  )
})

test("verifyAttestation accepts allowlist documents as policy pins", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await measuredTdxBundle(nonce, MEASURED)
  const allowlist = await readAllowlistBytes()
  // The fixture TD does not measure its policies, so the pin set is checked
  // and then fails on the empty history.
  await assert.rejects(
    () =>
      verifyAttestation(bundle, nonce, {
        ...tdxPolicy(meshCaPem, TDX_RTMR3),
        pinPolicies: [allowlist],
      }),
    isCode("policy_history_absent"),
  )
})

// ---------------------------------------------------------------------------
// A replayed policy history, end to end. The fixture TD does not measure its
// policies, so the TDX verifier is wrapped: it verifies the real quote, then
// reports RTMR[3] as the seed extended by the history, and the transcript and
// init-data comparisons as the caller sets them.
// ---------------------------------------------------------------------------

interface Quoted {
  history?: string[]
  initDataMatch?: boolean | null
}

function quoting(q: Quoted): VerifyHardware {
  const rtmr3 = bytesToHex(
    (q.history ?? []).reduce((reg, d) => extendRegister(reg, d), hexToBytes(TDX_RTMR3)),
  )
  return quotingRtmr3({
    rtmr3: () => rtmr3,
    ...("initDataMatch" in q
      ? {
          initDataMatch: q.initDataMatch,
        }
      : {}),
  })
}

const allowlistPin = async () => `sha256:${await allowlistDigestHex(await readAllowlistBytes())}`

/** `v`, after running `change` while the hardware verification is pending. */
function changingWhilePending(v: VerifyHardware, change: () => void): VerifyHardware {
  return ((request: HardwareRequest) => {
    change()
    return v(request)
  }) as VerifyHardware
}

/** A live TDX check of a node whose leaf carries `extnValue` (unstamped when absent). */
async function historyCheck(extnValue?: Uint8Array) {
  const nonce = generateNonce()
  const built = await buildBundle(nonce, {
    evidence: await tdxEvidence(),
    platform: "tdx",
    leaf: extnValue === undefined ? undefined : await stampedLeaf(extnValue),
  })
  const policy: VerifyPolicy = {
    platform: "tdx",
    tdxImage: TDX_IMAGE,
    meshCaPem: built.meshCaPem,
    expectedRtmr3: TDX_RTMR3,
  }
  return {
    nonce,
    built,
    policy,
    ek: built.clientKeyPair.ek,
  }
}

test("verifyAttestation judges a replayed policy history", async () => {
  const pin = await allowlistPin()
  const stamp = await stampFor("sglang-dev")
  const allowlist = await readAllowlistBytes()
  const verifiers = quoting({
    history: [pin],
  })

  const live = await historyCheck(stamp)
  const unjudged = await verifyAttestationWith(
    verifiers,
    {
      ...live.built.bundle,
      measured_policies: [pin],
    },
    live.nonce,
    live.policy,
    live.ek,
  )
  assert.equal(unjudged.verdict, "partial")
  assert.deepEqual(unjudged.measuredPolicies, [pin])
  assert.equal(unjudged.notProven?.length, 1)
  assert.throws(() => requireVerified(unjudged), isCode("policy_history_unproven"))

  const judged = await verifyAttestationWith(
    verifiers,
    {
      ...live.built.bundle,
      measured_policies: [pin],
    },
    live.nonce,
    {
      ...live.policy,
      pinPolicies: [allowlist],
    },
    live.ek,
  )
  assert.equal(judged.verdict, "verified")
  assert.equal(judged.notProven, undefined)
  requireVerified(judged)

  const cases: {
    name: string
    extnValue?: Uint8Array
    policy?: Partial<VerifyPolicy>
    ek?: false
  }[] = [
    {
      name: "unstamped leaf",
    },
    {
      name: "no live key exchange",
      extnValue: stamp,
      ek: false,
    },
    {
      name: "freshness not required",
      extnValue: stamp,
      policy: {
        requireFreshness: false,
      },
    },
  ]
  for (const c of cases) {
    const h = await historyCheck(c.extnValue)
    const r = await verifyAttestationWith(
      verifiers,
      {
        ...h.built.bundle,
        measured_policies: [pin],
      },
      h.nonce,
      {
        ...h.policy,
        pinPolicies: [pin],
        ...c.policy,
      },
      c.ek === false ? undefined : h.ek,
    )
    assert.equal(r.verdict, "partial", c.name)
    assert.equal(r.notProven?.length, 1, c.name)
  }
})

test("verifyAttestation leaves a pinned history partial without a pinned mesh CA", async () => {
  const pin = await allowlistPin()
  const allowlist = await readAllowlistBytes()
  const h = await historyCheck(await stampFor("sglang-dev"))
  const r = await verifyAttestationWith(
    quoting({
      history: [pin],
    }),
    {
      ...h.built.bundle,
      measured_policies: [pin],
    },
    h.nonce,
    {
      ...h.policy,
      meshCaPem: undefined,
      allowlist,
      pinPolicies: [pin],
    },
    h.ek,
  )
  assert.equal(r.verdict, "partial")
  assert.ok(r.notProven?.[0].includes("meshCaPem"), JSON.stringify(r.notProven))
})

test("verifyAttestation ignores a mesh CA pinned after the check started", async () => {
  const pin = await allowlistPin()
  const allowlist = await readAllowlistBytes()
  const h = await historyCheck(await stampFor("sglang-dev"))
  const p = withCollateral<VerifyPolicy>({
    ...h.policy,
    meshCaPem: undefined,
    allowlist,
    pinPolicies: [pin],
  })
  const r = await verifyAttestationWithAnyTime(
    changingWhilePending(
      quoting({
        history: [pin],
      }),
      () => {
        p.meshCaPem = h.built.meshCaPem
      },
    ),
    {
      ...h.built.bundle,
      measured_policies: [pin],
    },
    h.nonce,
    p,
    h.ek,
  )
  assert.equal(r.trustClass, "deployment-class")
  assert.equal(r.verdict, "partial")
  assert.ok(r.notProven, "expected notProven reasons")
  assert.equal(r.notProven.length, 1, JSON.stringify(r.notProven))
  assert.match(r.notProven[0], /meshCaPem/)
})

test("verifyAttestation fails a history or leaf policy that is not pinned", async () => {
  const pin = await allowlistPin()
  const other = "sha256:" + "3".repeat(64)
  const cases: {
    name: string
    history: string[]
    pins: string[]
    extnValue: Uint8Array
    code: string
  }[] = [
    {
      name: "unpinned history entry",
      history: [other, pin],
      pins: [pin],
      extnValue: await stampFor("sglang-dev"),
      code: "policy_history_not_pinned",
    },
    {
      name: "unpinned leaf policy",
      history: [other],
      pins: [other],
      extnValue: await stampFor("sglang-dev"),
      code: "policy_history_not_pinned",
    },
    {
      name: "malformed stamp",
      history: [pin],
      pins: [pin],
      extnValue: new Uint8Array([0x30, 0x00]),
      code: "workload_invalid",
    },
  ]
  for (const c of cases) {
    const h = await historyCheck(c.extnValue)
    await assert.rejects(
      verifyAttestationWith(
        quoting({
          history: c.history,
        }),
        {
          ...h.built.bundle,
          measured_policies: c.history,
        },
        h.nonce,
        {
          ...h.policy,
          pinPolicies: c.pins,
        },
        h.ek,
      ),
      isCode(c.code),
      c.name,
    )
  }
})

test("verifyEvidence judges a replayed history by nonceBound", async () => {
  const pin = await allowlistPin()
  const verifiers = quoting({
    history: [pin],
  })
  const opts: VerifyEvidenceOptions = {
    platform: "tdx",
    tdxImage: TDX_IMAGE,
    expectedRtmr3: TDX_RTMR3,
    measuredPolicies: [pin],
    expectedReportData: new Uint8Array(64),
  }
  const evidence = await tdxEvidence()
  const unjudged = await verifyEvidenceWith(verifiers, evidence, opts)
  assert.equal(unjudged.verdict, "partial")
  const stale = await verifyEvidenceWith(verifiers, evidence, {
    ...opts,
    pinPolicies: [pin],
  })
  assert.equal(stale.verdict, "partial")
  const live = await verifyEvidenceWith(verifiers, evidence, {
    ...opts,
    pinPolicies: [pin],
    nonceBound: true,
  })
  assert.equal(live.verdict, "verified")
  assert.deepEqual(live.measuredPolicies, [pin])
})

test("verifyEvidence ignores nonceBound set after the check started", async () => {
  const pin = await allowlistPin()
  const opts = withCollateral<VerifyEvidenceOptions>({
    platform: "tdx",
    tdxImage: TDX_IMAGE,
    expectedRtmr3: TDX_RTMR3,
    measuredPolicies: [pin],
    pinPolicies: [pin],
    expectedReportData: new Uint8Array(64),
    nonceBound: false,
  })
  const r = await verifyEvidenceWithAnyTime(
    changingWhilePending(
      quoting({
        history: [pin],
      }),
      () => {
        opts.nonceBound = true
      },
    ),
    await tdxEvidence(),
    opts,
  )
  assert.equal(r.verdict, "partial")
  assert.ok(r.notProven, "expected notProven reasons")
  assert.equal(r.notProven.length, 1, JSON.stringify(r.notProven))
  assert.match(r.notProven[0], /current policy history/)
})

test("verifyEvidence ignores tdxImage edits made after the check started", async () => {
  const pin = await allowlistPin()
  const options = () =>
    withCollateral<VerifyEvidenceOptions>({
      platform: "tdx",
      tdxImage: {
        ...TDX_IMAGE,
      },
      expectedRtmr3: TDX_RTMR3,
      measuredPolicies: [pin],
    })
  const verifiers = quoting({
    history: [pin],
  })
  const want = await verifyEvidenceWithAnyTime(verifiers, await tdxEvidence(), options())
  const edits: ((opts: VerifyEvidenceOptions) => void)[] = [
    (opts) => {
      Object.assign(opts.tdxImage ?? {}, {
        rtmr1: "00".repeat(48),
      })
    },
    (opts) => {
      delete opts.tdxImage
    },
  ]
  for (const edit of edits) {
    const opts = options()
    const r = await verifyEvidenceWithAnyTime(
      changingWhilePending(verifiers, () => {
        edit(opts)
      }),
      await tdxEvidence(),
      opts,
    )
    assert.deepEqual(r.rtmrsPinned, want.rtmrsPinned)
    assert.deepEqual(r.warnings, want.warnings)
  }
})

test("an az-tdx policy history stays partial: the vTPM nonce does not date the TD quote", async () => {
  const pin = await allowlistPin()
  const verifiers = quoting({
    history: [pin],
  })
  const { evidence } = JSON.parse(await readFile(join(FIX, "az-tdx-evidence.json"), "utf8"))
  const zero = "00".repeat(48)
  const tdxImage = {
    mrtd: "024a32b070383331181619fa387cb4d55d1e38879f989933055ccad5bc2db795d1737b66205949d15469dc8c1ba7ab7b",
    rtmr1: zero,
    rtmr2: zero,
  }
  const nonce = generateNonce()
  const built = await buildBundle(nonce, {
    evidence,
    platform: "az-tdx",
    leaf: await stampedLeaf(await stampFor("sglang-dev")),
  })
  const bundled = await verifyAttestationWith(
    verifiers,
    {
      ...built.bundle,
      measured_policies: [pin],
    },
    nonce,
    {
      platform: "az-tdx",
      tdxImage,
      meshCaPem: built.meshCaPem,
      expectedRtmr3: TDX_RTMR3,
      pinPolicies: [pin],
    },
    built.clientKeyPair.ek,
  )
  assert.equal(bundled.reportDataMatch, true)
  assert.equal(bundled.verdict, "partial")
  assert.ok(bundled.notProven, "expected notProven reasons")
  assert.equal(bundled.notProven.length, 1, JSON.stringify(bundled.notProven))
  assert.match(bundled.notProven[0], /current policy history/)

  const direct = await verifyEvidenceWith(verifiers, evidence, {
    platform: "az-tdx",
    tdxImage,
    expectedRtmr3: TDX_RTMR3,
    measuredPolicies: [pin],
    pinPolicies: [pin],
    expectedReportData: new Uint8Array(64),
    nonceBound: true,
  })
  assert.equal(direct.reportDataMatch, true)
  assert.equal(direct.verdict, "partial")
  assert.ok(direct.notProven, "expected notProven reasons")
  assert.equal(direct.notProven.length, 1, JSON.stringify(direct.notProven))
  assert.match(direct.notProven[0], /current policy history/)
})

test("an init-data mismatch the verifier reports without throwing fails", async () => {
  const want = "00".repeat(32)
  const h = await historyCheck()
  for (const initDataMatch of [false, null]) {
    await assert.rejects(
      verifyAttestationWith(
        quoting({ initDataMatch }),
        h.built.bundle,
        h.nonce,
        {
          ...h.policy,
          initDataHash: want,
        },
        h.ek,
      ),
      isCode("init_data_denied"),
      String(initDataMatch),
    )
    await assert.rejects(
      verifyEvidenceWith(quoting({ initDataMatch }), await tdxEvidence(), {
        platform: "tdx",
        tdxImage: TDX_IMAGE,
        initDataHash: want,
      }),
      isCode("init_data_denied"),
      String(initDataMatch),
    )
  }
})

test("verifyEvidence reads tdxImage once", async () => {
  let reads = 0
  const opts = withCollateral<VerifyEvidenceOptions>({
    platform: "tdx",
  })
  Object.defineProperty(opts, "tdxImage", {
    get: () => {
      reads += 1
      return {
        ...TDX_IMAGE,
        rtmr1: "ff".repeat(48),
      }
    },
  })
  await assert.rejects(
    verifyEvidenceWithAnyTime(quoting({}), await tdxEvidence(), opts),
    isCode("rtmr_denied"),
  )
  assert.equal(reads, 1)
})

test("verifyEvidence enforces inherited and non-enumerable register pins", async () => {
  const wrong = "ff".repeat(48)
  const inherited = Object.assign(
    Object.create({
      2: wrong,
    }) as object,
    {
      1: TDX_IMAGE.rtmr1,
    },
  )
  const hidden = Object.defineProperty(
    {
      1: TDX_IMAGE.rtmr1,
    },
    "2",
    {
      value: wrong,
    },
  )
  for (const rtmrs of [inherited, hidden]) {
    await assert.rejects(
      verifyEvidenceWith(quoting({}), await tdxEvidence(), {
        platform: "tdx",
        measurements: [TDX_IMAGE.mrtd],
        rtmrs,
      }),
      isCode("rtmr_denied"),
    )
  }
})

test("verifyEvidence reads each binding option once", async () => {
  const cases = [
    ["tdx", "rtmr3Binding"],
    ["snp", "hostDataBinding"],
  ] as const
  for (const [platform, key] of cases) {
    let reads = 0
    const opts = withCollateral<VerifyEvidenceOptions>({
      platform,
      tdxImage: platform === "tdx" ? TDX_IMAGE : undefined,
    })
    Object.defineProperty(opts, key, {
      enumerable: true,
      get: () => {
        reads += 1
        return "not a binding"
      },
    })
    await assert.rejects(
      verifyEvidenceWithAnyTime(quoting({}), await tdxEvidence(), opts),
      C8sVerifyError,
    )
    assert.equal(reads, 1, key)
  }
})

test("verifyEvidence pins policies by index, accepting foreign-realm documents", async () => {
  const pin = await allowlistPin()
  const opts: VerifyEvidenceOptions = {
    platform: "tdx",
    tdxImage: TDX_IMAGE,
    expectedRtmr3: TDX_RTMR3,
    measuredPolicies: [pin],
    expectedReportData: new Uint8Array(64),
    nonceBound: true,
  }
  const verifiers = quoting({
    history: [pin],
  })
  const unpinned = [`sha256:${"b".repeat(64)}`]
  unpinned.map = (() => [pin]) as typeof unpinned.map
  await assert.rejects(
    verifyEvidenceWith(verifiers, await tdxEvidence(), {
      ...opts,
      pinPolicies: unpinned,
    }),
    isCode("policy_history_not_pinned"),
  )
  const foreign = runInNewContext("new Uint8Array(b)", {
    b: await readAllowlistBytes(),
  }) as Uint8Array
  const r = await verifyEvidenceWith(verifiers, await tdxEvidence(), {
    ...opts,
    pinPolicies: [foreign],
  })
  assert.equal(r.verdict, "verified")
})
