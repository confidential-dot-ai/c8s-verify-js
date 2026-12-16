// Caller policy (routeFloor, minTcb) is read once: a value that changes after
// it was checked must not reach a decision.

import { test } from "node:test"
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { C8sClient, type C8sClientOptions, type SnpMinTcb } from "../src/index.js"
import {
  verifyAttestation,
  verifyEvidence,
  verifyEvidenceWith,
  type VerifyPolicy,
} from "../src/verify.js"
import { C8sVerifyError, type C8sErrorCode } from "../src/errors.js"
import { generateNonce } from "../src/nonce.js"
import type { Evidence } from "../src/hcl.js"
import { collateralNeeded, verifyEnvelope } from "../src/wasm-loader.js"
import { DEMO_MEASUREMENTS } from "../demo/config.js"
import { buildBundle, loadFixtures } from "./helpers.js"
import { fixtureCollateral, OCT_2026, pinClock, snpCrl } from "./collateral.js"

pinClock(OCT_2026)

const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures")
const VECTORS = join(dirname(fileURLToPath(import.meta.url)), "..", "test-vectors")
const DIGEST = "ab".repeat(32)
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
