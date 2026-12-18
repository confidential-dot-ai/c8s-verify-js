// Caller policy (routeFloor, minTcb) and attestation response fields are read
// once: a value that changes after it was checked must not reach a decision.

import { test } from "node:test"
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { C8sClient, type C8sClientOptions, type SnpMinTcb } from "../src/index.js"
import {
  verifyAttestation,
  verifyAttestLB,
  verifyEvidence,
  verifyEvidenceWith,
  type AttestationBundle,
  type VerifyPolicy,
} from "../src/verify.js"
import { C8sVerifyError, type C8sErrorCode } from "../src/errors.js"
import { base64UrlToBytes, bytesToBase64Url, bytesToHex } from "../src/base64.js"
import { generateNonce } from "../src/nonce.js"
import type { Evidence } from "../src/hcl.js"
import type { XWingKeyPair } from "../src/keyagreement.js"
import { collateralNeeded, verifyEnvelope } from "../src/wasm-loader.js"
import { DEMO_MEASUREMENTS } from "../demo/config.js"
import { buildBundle, buildLBBundle, loadFixtures, TEST_ROUTE_DIGEST } from "./helpers.js"
import { fixtureCollateral, OCT_2026, pinClock, snpCrl } from "./collateral.js"

pinClock(OCT_2026)

const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures")
const VECTORS = join(dirname(fileURLToPath(import.meta.url)), "..", "test-vectors")
const LEAF = new Uint8Array(32).fill(0xa7)
const DIGEST = "ab".repeat(32)
const FLOOR = {
  revision: 5,
  digest: DIGEST,
}
const ZERO_TCB = {
  bootloader: 0,
  tee: 0,
  snp: 0,
  microcode: 0,
}
const HIGH_TCB = {
  ...ZERO_TCB,
  microcode: 255,
}
const TDX_MRTD =
  "9309eaae9c151e766de0f97b1d1aaeb76b8c8c366080803943fb566521c8f0cf00a142d8b7b0683ed1d42c5a27198ba1"
const TDX = {
  ...fixtureCollateral("tdx"),
  snpCrl: undefined,
  platform: "tdx",
  measurements: [TDX_MRTD],
}
// The CoCo az-snp fixture's launch measurement (see snp-policy.test.ts).
const COCO = {
  platform: "az-snp",
  measurements: [
    "9ac48fcac8a2d88aeeff8d427ad4f2be0e3917c748a18bdf52cc317e7fe20308b459d5ef1a12e0c22944eb386d17c315",
  ],
  snpCrl: snpCrl("milan"),
}

const code = (want: C8sErrorCode) => (e: unknown) => e instanceof C8sVerifyError && e.code === want

/** `base` with `key` answering `first` on its first read and `later` after. */
function shifting<T extends object>(base: T, key: string, first: unknown, later: unknown): T {
  const o = { ...base } as Record<string, unknown>
  delete o[key]
  let reads = 0
  Object.defineProperty(o, key, {
    enumerable: true,
    get: () => (reads++ === 0 ? first : later),
  })
  return o as T
}

/** `base` with each of `keys` throwing when read. */
function throwing<T extends object>(base: T, ...keys: string[]): T {
  const o = { ...base } as Record<string, unknown>
  for (const key of keys) {
    delete o[key]
    Object.defineProperty(o, key, {
      enumerable: true,
      get: () => {
        throw new Error(`${key} read`)
      },
    })
  }
  return o as T
}

const cocoEvidence = async (): Promise<Evidence> =>
  JSON.parse(await readFile(join(FIX, "az-snp-coco-bound.json"), "utf8")).evidence as Evidence

const tdxEvidence = async (): Promise<Evidence> =>
  JSON.parse(await readFile(join(FIX, "c8s-verify-v1", "tdx-bundle.json"), "utf8")).evidence

const policy = (meshCaPem: string, o: Partial<VerifyPolicy> = {}): VerifyPolicy => ({
  ...fixtureCollateral(),
  measurements: DEMO_MEASUREMENTS,
  requireFreshness: false,
  meshCaPem,
  ...o,
})

async function clientOptions(o: Partial<C8sClientOptions> = {}): Promise<C8sClientOptions> {
  return {
    ...fixtureCollateral(),
    baseUrl: "http://lb.test",
    measurements: DEMO_MEASUREMENTS,
    requireFreshness: false,
    meshCaPem: (await loadFixtures()).meshCaPem,
    fetch: () => Promise.reject(new Error("no network")),
    ...o,
  }
}

const operatorKey = async () =>
  (
    JSON.parse(await readFile(join(VECTORS, "route_v2_vectors.json"), "utf8")) as {
      operator_public_key_pem: string
    }
  ).operator_public_key_pem

/** An attest-lb router serving `edit` of a fresh bundle for the query's nonce. */
function lbNode(
  edit: (b: AttestationBundle) => unknown = (b) => b,
  opts?: Parameters<typeof buildLBBundle>[2],
): typeof fetch {
  return async (input) => {
    const url = new URL(input instanceof Request ? input.url : String(input))
    const nonce = base64UrlToBytes(url.searchParams.get("nonce") ?? "")
    return Response.json(edit((await buildLBBundle(nonce, LEAF, opts)).bundle))
  }
}

// --- routeFloor ---

test("the client stores the routeFloor it validated", async () => {
  const routeOperatorKeys = await operatorKey()
  const floor = {
    revision: 5,
    digest: DIGEST,
  }
  for (const routeFloor of [
    shifting(floor, "revision", 5, "evil"),
    shifting(floor, "digest", DIGEST, "not hex"),
  ]) {
    const client = new C8sClient(await clientOptions({ routeOperatorKeys, routeFloor }))
    assert.deepEqual(client.routeFloor, floor)
  }
})

test("the client reads the routeFloor option once", async () => {
  const routeOperatorKeys = await operatorKey()
  const opts = await clientOptions({ routeOperatorKeys })
  const stale = {
    revision: 0,
    digest: DIGEST,
  }
  const client = new C8sClient(shifting(opts, "routeFloor", FLOOR, stale))
  assert.deepEqual(client.routeFloor, FLOOR)
})

test("a routeOperatorKeys option read again cannot drop the floor", async () => {
  const opts = await clientOptions({
    routeFloor: FLOOR,
  })
  const client = new C8sClient(shifting(opts, "routeOperatorKeys", await operatorKey(), undefined))
  assert.deepEqual(client.routeFloor, FLOOR)
})

test("a routeFloor field that throws is an invalid request; other fields are not read", async () => {
  const routeOperatorKeys = await operatorKey()
  const floor = {
    revision: 5,
    digest: DIGEST,
  }
  const broken = await clientOptions({
    routeOperatorKeys,
    routeFloor: throwing(floor, "revision"),
  })
  assert.throws(() => new C8sClient(broken), code("invalid_request"))
  const extra = throwing(
    {
      ...floor,
      note: "",
    },
    "note",
  )
  const client = new C8sClient(
    await clientOptions({
      routeOperatorKeys,
      routeFloor: extra,
    }),
  )
  assert.deepEqual(client.routeFloor, floor)
})

test("a routeFloor option that throws or is callable is an invalid request", async () => {
  const opts = await clientOptions({
    routeOperatorKeys: await operatorKey(),
  })
  assert.throws(() => new C8sClient(throwing(opts, "routeFloor")), code("invalid_request"))
  const callable = Object.assign(() => 0, {
    revision: 5,
    digest: DIGEST,
  })
  assert.throws(
    () =>
      new C8sClient({
        ...opts,
        routeFloor: callable,
      }),
    code("invalid_request"),
  )
})

test("the client enforces the TDX TCB statuses it validated at construction", async () => {
  const fetch = lbNode(undefined, {
    evidence: await tdxEvidence(),
    platform: "tdx",
  })
  const tdxTcbStatuses: NonNullable<C8sClientOptions["tdxTcbStatuses"]> = ["OutOfDate"]
  const client = new C8sClient(await clientOptions({ ...TDX, tdxTcbStatuses, fetch }))
  tdxTcbStatuses[0] = "UpToDate"
  await assert.rejects(client.attestLB(LEAF), code("tcb_denied"))
})

// --- minTcb ---

test("null minTcb is an invalid request on every entry point; undefined is no floor", async () => {
  const minTcb = null as unknown as SnpMinTcb
  await assert.rejects(
    verifyEvidence(await cocoEvidence(), { ...COCO, minTcb }),
    code("invalid_request"),
  )
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  await assert.rejects(
    verifyAttestation(bundle, nonce, policy(meshCaPem, { minTcb })),
    code("invalid_request"),
  )
  assert.throws(
    () =>
      new C8sClient({
        ...COCO,
        baseUrl: "http://lb.test",
        meshCaPem,
        minTcb,
      }),
    code("invalid_request"),
  )
  const res = await verifyEvidence(await cocoEvidence(), {
    ...COCO,
    minTcb: undefined,
  })
  assert.equal(res.ok, true)
})

test("a minTcb option that throws is an invalid request on every entry point", async () => {
  const opts = throwing({ ...COCO }, "minTcb")
  await assert.rejects(verifyEvidence(await cocoEvidence(), opts), code("invalid_request"))
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const checked = throwing(policy(meshCaPem), "minTcb")
  await assert.rejects(verifyAttestation(bundle, nonce, checked), code("invalid_request"))
  const clientOpts = throwing(
    {
      ...COCO,
      baseUrl: "http://lb.test",
      meshCaPem,
    },
    "minTcb",
  )
  assert.throws(() => new C8sClient(clientOpts), code("invalid_request"))
})

test("the verifier enforces the minTcb component that was validated", async () => {
  const minTcb = shifting(HIGH_TCB, "microcode", 255, 0)
  await assert.rejects(
    verifyEvidence(await cocoEvidence(), { ...COCO, minTcb }),
    code("tcb_denied"),
  )
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  await assert.rejects(
    verifyAttestation(
      bundle,
      nonce,
      policy(meshCaPem, {
        minTcb: shifting(HIGH_TCB, "microcode", 255, 0),
      }),
    ),
    code("tcb_denied"),
  )
})

test("a minTcb option read again cannot drop the floor", async () => {
  const opts = shifting({ ...COCO }, "minTcb", HIGH_TCB, undefined)
  await assert.rejects(verifyEvidence(await cocoEvidence(), opts), code("tcb_denied"))
})

test("a minTcb inherited from a prototype is still enforced", async () => {
  const inheritedOption = Object.assign(
    Object.create({
      minTcb: HIGH_TCB,
    }),
    COCO,
  )
  await assert.rejects(verifyEvidence(await cocoEvidence(), inheritedOption), code("tcb_denied"))
  const inheritedComponents = {
    ...COCO,
    minTcb: Object.create(HIGH_TCB) as SnpMinTcb,
  }
  await assert.rejects(
    verifyEvidence(await cocoEvidence(), inheritedComponents),
    code("tcb_denied"),
  )
})

test("the client enforces the minTcb it validated at construction", async () => {
  const minTcb = shifting(HIGH_TCB, "microcode", 255, 0)
  const fetch = lbNode()
  const client = new C8sClient(await clientOptions({ minTcb, fetch }))
  await assert.rejects(client.attestLB(LEAF), code("tcb_denied"))
})

test("an optional fmc reaches the verifier only when set", async () => {
  const sent: unknown[] = []
  const capture = {
    collateralNeeded,
    verify: (envelope: string, policies: string, held: string) => {
      sent.push(JSON.parse(policies)["az-snp"].min_tcb)
      return verifyEnvelope(envelope, policies, held)
    },
  }
  const ok = await verifyEvidenceWith(capture, await cocoEvidence(), {
    ...COCO,
    minTcb: {
      ...ZERO_TCB,
      fmc: undefined,
    },
  })
  assert.equal(ok.ok, true)
  await assert.rejects(
    verifyEvidenceWith(capture, await cocoEvidence(), {
      ...COCO,
      minTcb: {
        ...ZERO_TCB,
        fmc: 0,
      },
    }),
    code("tcb_denied"),
  )
  assert.deepEqual(sent, [
    ZERO_TCB,
    {
      ...ZERO_TCB,
      fmc: 0,
    },
  ])
})

test("an fmc floor of 0 counts even when its getter deletes itself", async () => {
  const minTcb = { ...ZERO_TCB } as SnpMinTcb
  Object.defineProperty(minTcb, "fmc", {
    configurable: true,
    enumerable: true,
    get: () => (delete (minTcb as Partial<SnpMinTcb>).fmc, 0),
  })
  await assert.rejects(
    verifyEvidence(await cocoEvidence(), { ...COCO, minTcb }),
    code("tcb_denied"),
  )
})

test("a minTcb component that throws is an invalid request", async () => {
  const minTcb = throwing(ZERO_TCB, "microcode")
  await assert.rejects(
    verifyEvidence(await cocoEvidence(), { ...COCO, minTcb }),
    code("invalid_request"),
  )
})

// --- attestation response fields ---

test("a null identity_proof is an identity_binding failure on both endpoints", async () => {
  const nonce = generateNonce()
  const pq = await buildBundle(nonce)
  const unproven = (b: AttestationBundle) =>
    JSON.parse(
      JSON.stringify({
        ...b,
        identity_proof: null,
      }),
    )
  await assert.rejects(
    verifyAttestation(unproven(pq.bundle), nonce, policy(pq.meshCaPem)),
    code("identity_binding"),
  )
  const fetch = lbNode(unproven)
  const client = new C8sClient(await clientOptions({ fetch }))
  await assert.rejects(client.attestLB(LEAF), code("identity_binding"))
})

test("a served certificate block that is not base64 is an invalid_cert failure", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const damaged = {
    ...bundle,
    ta_cert_pem: bundle.ta_cert_pem.replace(
      "-----BEGIN CERTIFICATE-----\n",
      "-----BEGIN CERTIFICATE-----\n\t",
    ),
  }
  await assert.rejects(verifyAttestation(damaged, nonce, policy(meshCaPem)), code("invalid_cert"))
})

test("an identity_proof field that throws is an identity_binding failure", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const proof = {
    ...bundle,
    identity_proof: throwing(bundle.identity_proof, "signature"),
  }
  await assert.rejects(verifyAttestation(proof, nonce, policy(meshCaPem)), code("identity_binding"))
})

test("each endpoint reads only its own fields, and measured_policies only under a pin", async () => {
  const nonce = generateNonce()
  const pq = await buildBundle(nonce)
  const pqBundle = throwing(pq.bundle, "serving_leaf_sha256", "measured_policies")
  assert.equal((await verifyAttestation(pqBundle, nonce, policy(pq.meshCaPem))).ok, true)
  const lb = await buildLBBundle(nonce, LEAF)
  const lbBundle = throwing(lb.bundle, "xwing_ek", "xwing_ct", "session_id", "measured_policies")
  assert.equal((await verifyAttestLB(lbBundle, nonce, policy(lb.meshCaPem))).ok, true)
})

test("a nonce changed while verification is pending does not reach the transcript", async () => {
  const nonce = generateNonce()
  const pq = await buildBundle(nonce)
  const pending = verifyAttestation(pq.bundle, nonce, policy(pq.meshCaPem))
  nonce.fill(0)
  assert.equal((await pending).ok, true)
  const lbNonce = generateNonce()
  const lb = await buildLBBundle(lbNonce, LEAF)
  const lbPending = verifyAttestLB(lb.bundle, lbNonce, policy(lb.meshCaPem))
  lbNonce.fill(0)
  assert.equal((await lbPending).ok, true)
})

test("the identity_proof that was checked is the one verified", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const proof = shifting(bundle, "identity_proof", bundle.identity_proof, null)
  assert.equal((await verifyAttestation(proof, nonce, policy(meshCaPem))).ok, true)
})

test("the response read at the call is verified, even with a self-deleting nonce", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const once = {
    ...bundle,
    get nonce(): string {
      return Reflect.deleteProperty(this, "nonce") ? bundle.nonce : ""
    },
  }
  const pending = verifyAttestation(once, nonce, policy(meshCaPem))
  ;[once.generation, once.evidence] = ["milan", null as never]
  assert.equal((await pending).ok, true)
})

test("attest-lb checks the front-door mode its transcript commits", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildLBBundle(nonce, LEAF, {
    frontDoorMode: "webpki",
  })
  const relabelled = shifting(bundle, "front_door_mode", "ta", "webpki")
  await assert.rejects(
    verifyAttestLB(relabelled, nonce, policy(meshCaPem)),
    (e: unknown) =>
      code("identity_binding")(e) && (e as Error).message.includes("proof-of-possession"),
  )
})

test("the route digest pinned is the one the transcript binds", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const bound = bytesToHex(TEST_ROUTE_DIGEST)
  const swapped = shifting(bundle, "route_digest", bound, DIGEST)
  const pinned = policy(meshCaPem, {
    routeDigests: [DIGEST],
  })
  await assert.rejects(verifyAttestation(swapped, nonce, pinned), code("route_denied"))
})

test("a throwing identity_proof is an identity_binding failure after the earlier checks", async () => {
  const nonce = generateNonce()
  const pq = await buildBundle(nonce)
  const lb = await buildLBBundle(nonce, LEAF)
  const pqProof = throwing(pq.bundle, "identity_proof")
  const lbProof = throwing(lb.bundle, "identity_proof")
  const pqPolicy = policy(pq.meshCaPem)
  const lbPolicy = policy(lb.meshCaPem)
  await assert.rejects(verifyAttestation(pqProof, nonce, pqPolicy), code("identity_binding"))
  await assert.rejects(verifyAttestLB(lbProof, nonce, lbPolicy), code("identity_binding"))
  const other = generateNonce()
  await assert.rejects(verifyAttestation(pqProof, other, pqPolicy), code("nonce_mismatch"))
  await assert.rejects(verifyAttestLB(lbProof, other, lbPolicy), code("nonce_mismatch"))
  const noSession = throwing(pq.bundle, "identity_proof")
  delete noSession.session_id
  await assert.rejects(verifyAttestation(noSession, nonce, pqPolicy), code("invalid_request"))
})

/** `bundle` with every field but the handshake's `echo` throwing when read. */
const echoOnly = (bundle: AttestationBundle, ...echo: string[]) =>
  throwing(bundle, ...Object.keys(bundle).filter((key) => !echo.includes(key)))

test("a bad nonce is a nonce_mismatch before reading identity or evidence", async () => {
  const nonce = generateNonce()
  const bad = generateNonce()
  const pq = await buildBundle(nonce)
  const lb = await buildLBBundle(nonce, LEAF)
  const pqEcho = echoOnly(pq.bundle, "nonce", "xwing_ek", "xwing_ct", "session_id")
  const lbEcho = echoOnly(lb.bundle, "nonce", "serving_leaf_sha256")
  await assert.rejects(verifyAttestation(pqEcho, bad, policy(pq.meshCaPem)), code("nonce_mismatch"))
  await assert.rejects(verifyAttestLB(lbEcho, bad, policy(lb.meshCaPem)), code("nonce_mismatch"))
})

test("only bare SNP reads the response generation", async () => {
  const nonce = generateNonce()
  const tdx = await buildLBBundle(nonce, LEAF, {
    evidence: await tdxEvidence(),
    platform: "tdx",
  })
  const tdxBundle = throwing(tdx.bundle, "generation")
  assert.equal((await verifyAttestLB(tdxBundle, nonce, policy(tdx.meshCaPem, TDX))).ok, true)
  const az = await buildBundle(nonce, {
    evidence: await cocoEvidence(),
    platform: "az-snp",
  })
  const azBundle = throwing(az.bundle, "generation")
  assert.equal((await verifyAttestation(azBundle, nonce, policy(az.meshCaPem, COCO))).ok, true)
  const snp = await buildBundle(nonce)
  await assert.rejects(
    verifyAttestation(throwing(snp.bundle, "generation"), nonce, policy(snp.meshCaPem)),
  )
})

test("a key exchange field of any other decoded length is a key_binding failure", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  for (const field of ["xwing_ek", "xwing_ct", "session_id"] as const) {
    const sized = base64UrlToBytes(bundle[field]!)
    const resized = structuredClone(bundle)
    resized[field] = bytesToBase64Url(sized.subarray(1))
    const want = `must be ${sized.length} bytes, got ${sized.length - 1}`
    await assert.rejects(
      verifyAttestation(resized, nonce, policy(meshCaPem)),
      (e: unknown) => code("key_binding")(e) && (e as Error).message.endsWith(want),
    )
  }
})

/** 257 measured policies whose entries count their reads in `reads.count`. */
function overlongMeasured(reads: { count: number }): string[] {
  const list: string[] = []
  list.length = 257
  Object.defineProperty(list, 0, {
    get: () => (reads.count++, "sha256:" + "1".repeat(64)),
  })
  return list
}

test("an overlong measured policy list under a pin is refused before any entry is read", async () => {
  const pin = {
    platform: "tdx",
    measurements: ["ab".repeat(48)],
    expectedRtmr3: "21".repeat(48),
  }
  const reads = {
    count: 0,
  }
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce)
  const measured = {
    ...bundle,
    measured_policies: overlongMeasured(reads),
  }
  await assert.rejects(
    verifyAttestation(measured, nonce, {
      meshCaPem,
      requireFreshness: false,
      ...pin,
    }),
    code("rtmr3_denied"),
  )
  const evidence = {
    platform: "tdx",
  } as unknown as Evidence
  await assert.rejects(
    verifyEvidence(evidence, {
      ...pin,
      measuredPolicies: overlongMeasured(reads),
    }),
    code("rtmr3_denied"),
  )
  assert.equal(reads.count, 0)
})

test("connect keys the session to the session_id it verified", async () => {
  let verified = ""
  const headers: (string | null)[] = []
  const fetch: typeof globalThis.fetch = (_input, init) => {
    headers.push(new Headers(init?.headers).get("x-c8s-session"))
    return Promise.reject(new Error("tunnel closed"))
  }
  // A subclass hands connect a bundle object; one read from the wire is parsed here.
  class Shifting extends C8sClient {
    override async fetchAttestation<K extends { readonly ek: Uint8Array }>(
      nonce: Uint8Array,
      keyPair: K,
    ): Promise<AttestationBundle> {
      const clientKeyPair = {
        ek: keyPair.ek,
      } as XWingKeyPair
      const { bundle } = await buildBundle(nonce, { clientKeyPair })
      verified = bundle.session_id!
      return shifting(bundle, "session_id", verified, "AAAAAAAAAAAAAAAAAAAAAA")
    }
  }
  const session = await new Shifting(await clientOptions({ fetch })).connect()
  assert.equal(session.sessionId, verified)
  await assert.rejects(session.fetch("/"), /tunnel closed/)
  assert.deepEqual(headers, [verified])
})

test("connect takes the session lifetimes from the bundle, capping the maximum age at 5 hours", async () => {
  const connectWith = async (lifetimes: Record<string, unknown>) => {
    const fetch: typeof globalThis.fetch = async (_input, init) => {
      const { nonce, xwing_ek } = JSON.parse(init?.body as string)
      const clientKeyPair = {
        ek: base64UrlToBytes(xwing_ek),
      } as XWingKeyPair
      const { bundle } = await buildBundle(base64UrlToBytes(nonce), { clientKeyPair })
      return Response.json({ ...bundle, ...lifetimes })
    }
    const session = await new C8sClient(await clientOptions({ fetch })).connect()
    return [session.maxAgeSeconds, session.idleTtlSeconds]
  }
  assert.deepEqual(await connectWith({}), [5 * 60 * 60, undefined])
  assert.deepEqual(
    await connectWith({
      session_max_age: 3600,
      session_idle_ttl: 600,
    }),
    [3600, 600],
  )
  assert.deepEqual(
    await connectWith({
      session_max_age: 10 * 86400,
    }),
    [5 * 60 * 60, undefined],
  )
  assert.deepEqual(
    await connectWith({
      session_max_age: -1,
      session_idle_ttl: "600",
    }),
    [5 * 60 * 60, undefined],
  )
})
