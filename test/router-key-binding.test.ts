// The attest-pq report data commits the router key a handshake asks for, and
// a key record names only a pinned workload's key.

import { test } from "node:test"
import assert from "node:assert/strict"

import { C8sClient, C8sVerifyError } from "../src/index.js"
import { base64UrlToBytes, bytesToBase64, bytesToBase64Url } from "../src/base64.js"
import { generateNonce } from "../src/nonce.js"
import {
  injectVerifiers,
  verifyAttestationWith,
  type AttestationBundle,
  type Verifiers,
  type VerifyPolicy,
} from "../src/verify.js"
import type { XWingKeyPair } from "../src/keyagreement.js"
import { collateralNeeded, verifyEnvelope } from "../src/wasm-loader.js"
import { DEMO_MEASUREMENTS, DEMO_ROUTE_DIGEST } from "../demo/config.js"
import { acceptingFreshness, buildBundle, loadFixtures, TEST_ROUTE_DIGEST } from "./helpers.js"
import { fixtureCollateral, OCT_2026, pinClock } from "./collateral.js"
import { encodeMatchedWorkload, extension, mintLeaf, OID_15_DER } from "./mint-cert.js"
import { mintIdentityProof, mintRouterKey } from "./mint-identity.js"

pinClock(OCT_2026)

const key = (fill: number) => ({
  keyId: new Uint8Array(16).fill(fill),
  xwingEk: new Uint8Array(1216).fill(fill),
})

/** The WASM verifier, reporting report_data as matching only when it is `committed`. */
function committing(committed: Uint8Array): Verifiers {
  return {
    collateralNeeded,
    async verify(envelope, policiesJson, collateral) {
      const policies = JSON.parse(policiesJson) as Record<string, Record<string, unknown>>
      const [platform] = Object.keys(policies)
      const { report_data, ...params } = policies[platform]
      const out = JSON.parse(
        await verifyEnvelope(
          envelope,
          JSON.stringify({
            [platform]: params,
          }),
          collateral,
        ),
      )
      out.report_data_match =
        report_data === undefined ? null : report_data === bytesToBase64(committed)
      return JSON.stringify(out)
    },
  }
}

async function policy(overrides: Partial<VerifyPolicy> = {}): Promise<VerifyPolicy> {
  return {
    ...fixtureCollateral("snp"),
    measurements: DEMO_MEASUREMENTS,
    meshCaPem: (await loadFixtures()).meshCaPem,
    ...overrides,
  }
}

const routerKeyOf = (bundle: AttestationBundle) => (bundle as { router_key?: unknown }).router_key

const isCode = (code: string) => (e: unknown) => e instanceof C8sVerifyError && e.code === code

test("report data commits the router key the handshake asked for", async () => {
  const nonce = generateNonce()
  const built = await buildBundle(nonce, {
    routerKey: key(1),
  })
  const ek = built.clientKeyPair.ek
  const hardware = committing(built.transcript)
  const r = await verifyAttestationWith(hardware, built.bundle, nonce, await policy(), ek, {
    routerKey: true,
  })
  assert.equal(r.routerKey?.key.keyId, bytesToBase64Url(key(1).keyId))
  assert.deepEqual(r.routerKey?.key.xwingEk, key(1).xwingEk)
  assert.deepEqual(r.keyAgreementContext, built.transcript)

  // Another key, with the identity proof and the key proof signed by the same
  // leaf over its transcript: only the report data still names the first key.
  const { leafKeyPem, leafDer, caDer } = await loadFixtures()
  const replaced = await mintIdentityProof(
    "ta",
    ek,
    base64UrlToBytes(built.bundle.xwing_ct!),
    built.sessionId,
    nonce,
    leafDer,
    caDer,
    TEST_ROUTE_DIGEST,
    leafKeyPem,
    key(2),
  )
  const bundle: AttestationBundle & { router_key: unknown } = {
    ...built.bundle,
    identity_proof: replaced.proof,
    router_key: await mintRouterKey(key(2).keyId, key(2).xwingEk, replaced.transcript, leafKeyPem),
  }
  await assert.rejects(
    verifyAttestationWith(hardware, bundle, nonce, await policy(), ek, {
      routerKey: true,
    }),
    isCode("report_data_mismatch"),
  )
  // The same bundle verifies against hardware that committed the second key.
  const r2 = await verifyAttestationWith(
    committing(replaced.transcript),
    bundle,
    nonce,
    await policy(),
    ek,
    {
      routerKey: true,
    },
  )
  assert.equal(r2.routerKey?.key.keyId, bytesToBase64Url(key(2).keyId))
})

test("a handshake without the router key commits nine fields and ignores a router_key", async () => {
  const nonce = generateNonce()
  const built = await buildBundle(nonce)
  const bundle = {
    ...built.bundle,
    router_key: routerKeyOf(
      (
        await buildBundle(nonce, {
          routerKey: key(1),
        })
      ).bundle,
    ),
  }
  const r = await verifyAttestationWith(
    committing(built.transcript),
    bundle,
    nonce,
    await policy(),
    built.clientKeyPair.ek,
  )
  assert.equal(r.routerKey, undefined)
  await assert.rejects(
    verifyAttestationWith(
      committing(built.transcript),
      built.bundle,
      nonce,
      await policy(),
      built.clientKeyPair.ek,
      {
        routerKey: true,
      },
    ),
    isCode("key_binding"),
  )
})

test("the router key is read once and needs report data to match", async () => {
  const nonce = generateNonce()
  const built = await buildBundle(nonce, {
    routerKey: key(1),
  })
  const other = routerKeyOf(
    (
      await buildBundle(nonce, {
        routerKey: key(2),
      })
    ).bundle,
  )
  let reads = 0
  const bundle = { ...built.bundle }
  Object.defineProperty(bundle, "router_key", {
    enumerable: true,
    get: () => (++reads === 1 ? routerKeyOf(built.bundle) : other),
  })
  const r = await verifyAttestationWith(
    committing(built.transcript),
    bundle,
    nonce,
    await policy(),
    built.clientKeyPair.ek,
    {
      routerKey: true,
    },
  )
  assert.equal(reads, 1)
  assert.equal(r.routerKey?.key.keyId, bytesToBase64Url(key(1).keyId))

  // Without the freshness check, report data does not bind the key.
  await assert.rejects(
    verifyAttestationWith(
      committing(built.transcript),
      built.bundle,
      nonce,
      await policy({
        requireFreshness: false,
      }),
      built.clientKeyPair.ek,
      {
        routerKey: true,
      },
    ),
    isCode("report_data_mismatch"),
  )
})

/** A client against a router whose leaf is stamped for workload `c8s-router`. */
async function stampedRouter(workloadName?: string): Promise<C8sClient> {
  const { caDer, caKeyPem, meshCaPem } = await loadFixtures()
  const leaf = mintLeaf(caDer, caKeyPem, {
    extensions: [
      extension(
        OID_15_DER,
        encodeMatchedWorkload("c8s-router", "7", new Uint8Array(32).fill(0x11)),
      ),
    ],
  })
  const client = new C8sClient({
    ...fixtureCollateral("snp"),
    baseUrl: "http://lb.test",
    measurements: DEMO_MEASUREMENTS,
    meshCaPem,
    routeDigests: [DEMO_ROUTE_DIGEST],
    ...(workloadName !== undefined && { workloadName }),
    fetch: async (_input, init) => {
      const body = JSON.parse(init?.body as string) as Record<string, string>
      const built = await buildBundle(base64UrlToBytes(body.nonce), {
        leaf,
        clientKeyPair: {
          ek: base64UrlToBytes(body.xwing_ek),
        } as XWingKeyPair,
        routerKey: key(3),
      })
      return Response.json(built.bundle)
    },
  })
  return injectVerifiers(client, acceptingFreshness())
}

test("keyRecord requires a workloadName pin unless opted out", async () => {
  const pinned = await (
    await stampedRouter("c8s-router")
  ).connect({
    routerKey: true,
  })
  assert.equal(pinned.keyRecord().keyId, bytesToBase64Url(key(3).keyId))
  pinned.close()

  const unpinned = await (
    await stampedRouter()
  ).connect({
    routerKey: true,
  })
  assert.throws(
    () => unpinned.keyRecord(),
    (e: unknown) =>
      isCode("invalid_request")(e) && (e as Error).message.includes("allowUnpinnedWorkload"),
  )
  assert.deepEqual(
    unpinned.keyRecord({
      allowUnpinnedWorkload: true,
    }).routerDigests,
    ["11".repeat(32)],
  )
  unpinned.close()
})
