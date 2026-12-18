// attest-lb: the transcript binds the router's serving TLS leaf instead of an
// over-encryption key exchange; everything else is the attest-pq verdict.

import { test } from "node:test"
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { C8sClient as Client, type C8sClientOptions } from "../src/index.js"
import {
  injectVerifiers,
  verifyAttestation,
  verifyAttestLB as verifyAttestLBAnyTime,
  type AttestationBundle,
  type AttestLBOptions,
  type VerifyPolicy,
} from "../src/verify.js"
import { base64UrlToBytes, bytesToHex, hexToBytes } from "../src/base64.js"
import { C8sVerifyError } from "../src/errors.js"
import { generateNonce } from "../src/nonce.js"
import { DEMO_MEASUREMENTS } from "../demo/config.js"
import { buildBundle, buildLBBundle, quoting, TEST_ROUTE_DIGEST } from "./helpers.js"
import { fixtureCollateral, OCT_2026, pinClock } from "./collateral.js"

pinClock(OCT_2026)

const LEAF = new Uint8Array(32).fill(0xa7)
const OTHER_LEAF = new Uint8Array(32).fill(0x5c)

const withCollateral = (p: VerifyPolicy): VerifyPolicy => ({
  ...fixtureCollateral(p.platform),
  ...p,
})
const verifyAttestLB = (
  bundle: AttestationBundle,
  nonce: Uint8Array,
  p: VerifyPolicy,
  o?: AttestLBOptions,
) => verifyAttestLBAnyTime(bundle, nonce, withCollateral(p), o)

function policy(meshCaPem: string): VerifyPolicy {
  return {
    measurements: DEMO_MEASUREMENTS,
    requireFreshness: false,
    meshCaPem,
  }
}

const code = (want: string) => (e: unknown) => e instanceof C8sVerifyError && e.code === want

test("verifies an acme attest-lb bundle and reports the serving leaf to pin", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildLBBundle(nonce, LEAF)
  const r = await verifyAttestLB(bundle, nonce, policy(meshCaPem))
  assert.equal(r.verdict, "verified")
  assert.equal(r.frontDoorMode, "acme")
  assert.equal(r.servingLeafSha256, bytesToHex(LEAF))
  assert.equal(r.routeDigest, bytesToHex(TEST_ROUTE_DIGEST))
  assert.equal("keyExchange" in r, false)
})

test("an attest-lb response naming a refused platform fails closed", async () => {
  for (const platform of ["az-snp", "az-tdx", "gcp-tdx"]) {
    const nonce = generateNonce()
    const { bundle, meshCaPem } = await buildLBBundle(nonce, LEAF, { platform })
    await assert.rejects(
      verifyAttestLB(bundle, nonce, policy(meshCaPem)),
      code("invalid_request"),
      platform,
    )
  }
})

test("an observed serving leaf must be the one the bundle names", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildLBBundle(nonce, LEAF)
  const ok = await verifyAttestLB(bundle, nonce, policy(meshCaPem), {
    observedServingLeafSha256: LEAF,
  })
  assert.equal(ok.servingLeafSha256, bytesToHex(LEAF))
  await assert.rejects(
    verifyAttestLB(bundle, nonce, policy(meshCaPem), {
      observedServingLeafSha256: OTHER_LEAF,
    }),
    code("identity_binding"),
  )
})

test("a bundle naming another leaf than the transcript signs fails the identity proof", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildLBBundle(nonce, LEAF, {
    signedServingLeafSha256: OTHER_LEAF,
  })
  await assert.rejects(verifyAttestLB(bundle, nonce, policy(meshCaPem)), code("identity_binding"))
})

test("only TEE-held serving keys are accepted", async () => {
  const nonce = generateNonce()
  for (const mode of ["ta", "acme"]) {
    const { bundle, meshCaPem } = await buildLBBundle(nonce, LEAF, {
      frontDoorMode: mode,
    })
    assert.equal((await verifyAttestLB(bundle, nonce, policy(meshCaPem))).frontDoorMode, mode)
  }
  const { bundle, meshCaPem } = await buildLBBundle(nonce, LEAF, {
    frontDoorMode: "webpki",
  })
  await assert.rejects(verifyAttestLB(bundle, nonce, policy(meshCaPem)), code("identity_binding"))
})

test("the nonce must echo ours", async () => {
  const { bundle, meshCaPem } = await buildLBBundle(generateNonce(), LEAF)
  await assert.rejects(
    verifyAttestLB(bundle, generateNonce(), policy(meshCaPem)),
    code("nonce_mismatch"),
  )
})

test("each verifier refuses the other handshake's bundle", async () => {
  const nonce = generateNonce()
  const lb = await buildLBBundle(nonce, LEAF)
  await assert.rejects(
    verifyAttestation(lb.bundle, nonce, withCollateral(policy(lb.meshCaPem))),
    code("invalid_request"),
  )
  const pq = await buildBundle(nonce)
  await assert.rejects(
    verifyAttestLB(
      {
        ...pq.bundle,
        serving_leaf_sha256: lb.bundle.serving_leaf_sha256,
        front_door_mode: "acme",
      },
      nonce,
      policy(pq.meshCaPem),
    ),
    code("identity_binding"),
  )
})

// ---------------------------------------------------------------------------
// C8sClient.attestLB
// ---------------------------------------------------------------------------

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "fixtures")
const TDX_IMAGE = {
  mrtd: "9309eaae9c151e766de0f97b1d1aaeb76b8c8c366080803943fb566521c8f0cf00a142d8b7b0683ed1d42c5a27198ba1",
  rtmr1:
    "e0aaa1f273b80e1e4e5032b789f34fc3f78c88719717b266cb3152aa4bc6490f13fe3a9cea8e00b48a3719074e06c05a",
  rtmr2:
    "15d4452b636e411b9c85a9fdb8b9c75b8ac7abb7eafe846aed987495a8b44b3b22a9681521961b382bdfe170efc4adeb",
}

/** A router answering GET attest-lb for the query's nonce, recording the URL. */
function lbNode(urls: string[]): typeof fetch {
  return async (input) => {
    const url = new URL(input instanceof Request ? input.url : String(input))
    urls.push(url.pathname)
    const nonce = base64UrlToBytes(url.searchParams.get("nonce") ?? "")
    const { evidence } = JSON.parse(
      await readFile(join(FIXTURES, "c8s-verify-v1", "tdx-bundle.json"), "utf8"),
    ) as { evidence: AttestationBundle["evidence"] }
    const { bundle } = await buildLBBundle(nonce, LEAF, {
      evidence,
      platform: "tdx",
    })
    return Response.json(bundle)
  }
}

test("attestLB GETs attest-lb with a fresh nonce and returns the verdict", async () => {
  const { meshCaPem } = await buildLBBundle(generateNonce(), LEAF)
  const urls: string[] = []
  const opts: C8sClientOptions = {
    baseUrl: "http://lb.test",
    meshCaPem,
    platform: "tdx",
    tdxImage: TDX_IMAGE,
    fetch: lbNode(urls),
  }
  const client = injectVerifiers(
    new Client({ ...fixtureCollateral("tdx"), ...opts }),
    quoting({
      rtmr3: () => "00".repeat(48),
    }),
  )
  const r = await client.attestLB(LEAF)
  assert.deepEqual(urls, ["/.well-known/c8s/attest-lb"])
  assert.equal(r.verdict, "verified")
  assert.equal(r.servingLeafSha256, bytesToHex(LEAF))
  await assert.rejects(client.attestLB(OTHER_LEAF), code("identity_binding"))
})

const VECTORS = join(dirname(fileURLToPath(import.meta.url)), "..", "test-vectors")

interface RouteVectors {
  operator_public_key_pem: string
  valid: { envelope: string; route_digest: string; revision: number }[]
}

function lbRouteNode(routeDigests: string[], publications: string[]): typeof fetch {
  let attests = 0
  let fetches = 0
  return async (input) => {
    const url = new URL(input instanceof Request ? input.url : String(input))
    if (url.pathname.endsWith("/.well-known/c8s/routes")) {
      const body = publications[fetches++]
      if (body === undefined) {
        throw new Error("unexpected publication fetch")
      }
      return new Response(body, {
        status: 200,
      })
    }
    if (url.pathname.endsWith("/.well-known/c8s/attest-lb")) {
      const digest = routeDigests[attests++]
      if (digest === undefined) {
        throw new Error("unexpected attest-lb call")
      }
      const nonce = base64UrlToBytes(url.searchParams.get("nonce") ?? "")
      const { evidence } = JSON.parse(
        await readFile(join(FIXTURES, "c8s-verify-v1", "tdx-bundle.json"), "utf8"),
      ) as { evidence: AttestationBundle["evidence"] }
      const { bundle } = await buildLBBundle(nonce, LEAF, {
        evidence,
        platform: "tdx",
        routeDigest: hexToBytes(digest),
      })
      return Response.json(bundle)
    }
    throw new Error(`unexpected fetch ${url}`)
  }
}

test("attestLB re-fetches a mismatched route publication and raises the floor", async () => {
  const v = JSON.parse(
    await readFile(join(VECTORS, "route_v2_vectors.json"), "utf8"),
  ) as RouteVectors
  const [r12, r13] = v.valid
  const { meshCaPem } = await buildLBBundle(generateNonce(), LEAF)
  const client = injectVerifiers(
    new Client({
      ...fixtureCollateral("tdx"),
      baseUrl: "http://lb.test",
      meshCaPem,
      platform: "tdx",
      tdxImage: TDX_IMAGE,
      routeOperatorKeys: v.operator_public_key_pem,
      fetch: lbRouteNode([r13.route_digest], [r12.envelope, r13.envelope]),
    }),
    quoting({
      rtmr3: () => "00".repeat(48),
    }),
  )
  const r = await client.attestLB(LEAF)
  assert.equal(r.routePolicy, "operator-signed")
  assert.ok(!r.warnings.some((w) => w.includes("route policy is unverified")))
  assert.equal(r.routeRevision, r13.revision)
  assert.equal(r.routeDigest, r13.route_digest)
  assert.deepEqual(client.routeFloor, {
    revision: r13.revision,
    digest: r13.route_digest,
  })
})

test("attestLB retries once when the first route publication is below the floor", async () => {
  const v = JSON.parse(
    await readFile(join(VECTORS, "route_v2_vectors.json"), "utf8"),
  ) as RouteVectors
  const [r12, r13] = v.valid
  const { meshCaPem } = await buildLBBundle(generateNonce(), LEAF)
  const client = injectVerifiers(
    new Client({
      ...fixtureCollateral("tdx"),
      baseUrl: "http://lb.test",
      meshCaPem,
      platform: "tdx",
      tdxImage: TDX_IMAGE,
      routeOperatorKeys: v.operator_public_key_pem,
      routeFloor: {
        revision: r13.revision,
        digest: r13.route_digest,
      },
      fetch: lbRouteNode([r12.route_digest, r13.route_digest], [r12.envelope, r13.envelope]),
    }),
    quoting({
      rtmr3: () => "00".repeat(48),
    }),
  )
  const r = await client.attestLB(LEAF)
  assert.equal(r.routeRevision, r13.revision)
  assert.equal(r.routeDigest, r13.route_digest)
  assert.deepEqual(client.routeFloor, {
    revision: r13.revision,
    digest: r13.route_digest,
  })
})

test("verifyAttestLB reports leafObserved and warns when the serving leaf was not observed", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildLBBundle(nonce, LEAF)
  const unobserved = await verifyAttestLB(bundle, nonce, policy(meshCaPem))
  assert.equal(unobserved.leafObserved, false)
  assert.ok(unobserved.warnings.some((w) => w.includes("unpinned")))

  const observed = await verifyAttestLB(bundle, nonce, policy(meshCaPem), {
    observedServingLeafSha256: LEAF,
  })
  assert.equal(observed.leafObserved, true)
  assert.ok(!observed.warnings.some((w) => w.includes("unpinned")))
})

test("verifyAttestLB rejects padded or non-canonical base64url fields", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildLBBundle(nonce, LEAF)
  const padded = structuredClone(bundle)
  padded.serving_leaf_sha256 = `${padded.serving_leaf_sha256}=`
  await assert.rejects(verifyAttestLB(padded, nonce, policy(meshCaPem)), code("invalid_request"))

  const badTrailing = structuredClone(bundle)
  // Flip an unused trailing bit on the 43-char base64url encoding of 32 bytes (43 % 4 === 3 -> 2 trailing bits).
  badTrailing.serving_leaf_sha256 = `${badTrailing.serving_leaf_sha256!.slice(0, -1)}B`
  await assert.rejects(
    verifyAttestLB(badTrailing, nonce, policy(meshCaPem)),
    code("invalid_request"),
  )
})
