// A pending verification decides on the policy it was called with, not on
// later edits to the caller's object.

import { test } from "node:test"
import { runInNewContext } from "node:vm"
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import {
  verifyHardware,
  type HardwareRequest,
  type HardwareResult,
} from "@confidential.ai/attestation-js"
import { verifyAttestationWith, type SnpMinTcb, type VerifyPolicy } from "../src/verify.js"
import { snapshotPolicy } from "../src/policy-snapshot.js"
import type { TdxImage } from "../src/manifest.js"
import { MAX_EXTENDS } from "../src/binding.js"
import type { VerifyHardware } from "../src/hardware.js"
import { C8sVerifyError } from "../src/errors.js"
import { generateNonce } from "../src/nonce.js"
import { DEMO_MEASUREMENTS } from "../demo/config.js"
import { buildBundle, loadFixtures } from "./helpers.js"
import { encodeMatchedWorkload, extension, mintLeaf, OID_15_DER } from "./mint-cert.js"
import { allowlistDigestHex } from "../src/workload.js"
import { hexToBytes } from "../src/base64.js"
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

const DIGEST = `sha256:${"a".repeat(64)}`

test("nested pins survive the snapshot when inherited or non-enumerable", () => {
  const minTcb = Object.assign(
    Object.create({
      fmc: 2,
    }) as SnpMinTcb,
    {
      bootloader: 1,
      tee: 1,
      snp: 1,
      microcode: 1,
    },
  )
  const rtmr3Binding = Object.defineProperty(
    {
      anchor: "anchor",
    },
    "extends",
    {
      value: [DIGEST],
      enumerable: false,
    },
  )
  const snapshot = snapshotPolicy({ minTcb, rtmr3Binding })
  assert.equal(snapshot.minTcb?.fmc, 2)
  assert.deepEqual(snapshot.rtmr3Binding?.extends, [DIGEST])
})

test("a binding list with an accessor entry or too many entries is refused unread", () => {
  let reads = 0
  const accessor = Object.defineProperty([], 0, {
    get() {
      reads += 1
      return DIGEST
    },
    enumerable: true,
  }) as string[]
  const oversized = new Proxy(new Array<string>(MAX_EXTENDS + 1), {
    get(target, key) {
      if (key !== "length") {
        reads += 1
      }
      return Reflect.get(target, key) as unknown
    },
  })
  for (const list of [accessor, oversized]) {
    assert.throws(
      () =>
        snapshotPolicy({
          rtmr3Binding: {
            anchor: "anchor",
            journal: list,
          },
        }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
    )
  }
  assert.equal(reads, 0)
})

/** A mesh leaf naming `name` under the fixture allowlist's digest. */
async function stampedLeaf(name: string) {
  const { caDer, caKeyPem } = await loadFixtures()
  const digest = hexToBytes(await allowlistDigestHex(await readAllowlistBytes()))
  return mintLeaf(caDer, caKeyPem, {
    extensions: [extension(OID_15_DER, encodeMatchedWorkload(name, "7", digest))],
  })
}

test("overwriting a shared allowlist mid-verification does not change the verdict", async () => {
  const nonce = generateNonce()
  const { bundle } = await buildBundle(nonce, {
    leaf: await stampedLeaf("sglang-dev"),
  })
  const bytes = await readAllowlistBytes()
  const allowlist = new Uint8Array(new SharedArrayBuffer(bytes.length))
  allowlist.set(bytes)
  const policy: VerifyPolicy = {
    ...fixtureCollateral(),
    measurements: DEMO_MEASUREMENTS,
    allowlist,
  }
  const overwrite = editingDuringVerify(() => allowlist.fill(0x20))
  const result = await verifyAttestationWith(overwrite, bundle, nonce, policy)
  assert.equal(result.workload?.name, "sglang-dev")
  assert.equal(result.workload?.allowlistDigestHex, await allowlistDigestHex(bytes))
})

const REG = (c: string) => c.repeat(96)

test("a foreign-realm shared allowlist is copied off its buffer", () => {
  const allowlist = runInNewContext("new Uint8Array(new SharedArrayBuffer(2))") as Uint8Array
  const snapshot = snapshotPolicy({
    allowlist,
    pinPolicies: [allowlist],
  })
  allowlist.fill(1)
  assert.deepEqual(snapshot.allowlist, new Uint8Array(2))
  assert.deepEqual(snapshot.pinPolicies, [new Uint8Array(2)])
})

test("inherited register pins survive the snapshot", () => {
  const rtmrs = Object.assign(
    Object.create({
      2: REG("b"),
      3: REG("c"),
    }) as object,
    {
      1: REG("a"),
    },
  )
  assert.deepEqual(
    { ...snapshotPolicy({ rtmrs }).rtmrs },
    {
      1: REG("a"),
      2: REG("b"),
      3: REG("c"),
    },
  )
})

test("pinPolicies is copied by index, not by its iterator", () => {
  const pinPolicies = [DIGEST]
  const other = [`sha256:${"b".repeat(64)}`]
  pinPolicies[Symbol.iterator] = other.values.bind(other)
  assert.deepEqual(snapshotPolicy({ pinPolicies }).pinPolicies, [DIGEST])
})

test("an image tuple with inherited registers keeps all three", () => {
  const tdxImage = Object.create({
    mrtd: REG("a"),
    rtmr1: REG("b"),
    rtmr2: REG("c"),
  }) as TdxImage
  assert.deepEqual(snapshotPolicy({ tdxImage }).tdxImage, {
    mrtd: REG("a"),
    rtmr1: REG("b"),
    rtmr2: REG("c"),
  })
})

test("explicit undefined and unknown register keys reach validation", () => {
  const rtmrs = JSON.parse('{"1": "x", "__proto__": "y"}') as Record<string, unknown>
  rtmrs[2] = undefined
  rtmrs[7] = undefined
  const copy = snapshotPolicy({ rtmrs }).rtmrs as Record<string, unknown>
  assert.deepEqual(Object.keys(copy).sort(), ["1", "2", "7", "__proto__"])
  assert.equal(Object.getOwnPropertyDescriptor(copy, "__proto__")?.value, "y")
})

test("a hidden or inherited undefined register reaches validation", () => {
  const hidden = Object.defineProperty(
    {
      1: REG("a"),
    },
    2,
    {
      value: undefined,
    },
  )
  const inherited = Object.assign(
    Object.create({
      2: undefined,
    }) as object,
    {
      1: REG("a"),
    },
  )
  const selfDeleting = Object.defineProperty(
    {
      1: REG("a"),
    },
    2,
    {
      get(this: Record<string, unknown>) {
        delete this[2]
        return undefined
      },
      configurable: true,
    },
  )
  for (const rtmrs of [hidden, inherited, selfDeleting]) {
    const copy = snapshotPolicy({ rtmrs }).rtmrs as object
    assert.ok(Object.hasOwn(copy, "2"))
  }
})

test("string lists keep hidden entries and ignore their iterator", () => {
  const list = (value: string) => {
    const hidden = Object.defineProperty([""], 0, {
      value,
      enumerable: false,
    })
    hidden[Symbol.iterator] = [].values.bind([])
    return hidden
  }
  const snapshot = snapshotPolicy({
    measurements: list(REG("a")),
    tdxTcbStatuses: list("UpToDate") as VerifyPolicy["tdxTcbStatuses"],
    routeDigests: list("a".repeat(64)),
  })
  assert.deepEqual(snapshot.measurements, [REG("a")])
  assert.deepEqual(snapshot.tdxTcbStatuses, ["UpToDate"])
  assert.deepEqual(snapshot.routeDigests, ["a".repeat(64)])
})

test("an empty measurement list stays empty", () => {
  assert.deepEqual(
    snapshotPolicy({
      measurements: [],
    }).measurements,
    [],
  )
})

test("a list whose length disagrees with its entries does not empty the allowlist", () => {
  const hidden = new Proxy([REG("a")], {
    get(target, key) {
      return key === "length" ? 0 : (Reflect.get(target, key) as unknown)
    },
  })
  const inverted = new Proxy([] as string[], {
    get(target, key) {
      if (key === "length") {
        return 1
      }
      return key === "0" ? REG("a") : (Reflect.get(target, key) as unknown)
    },
  })
  for (const measurements of [hidden, inverted]) {
    let kept: unknown
    try {
      kept = snapshotPolicy({ measurements }).measurements
    } catch (e) {
      kept = e instanceof C8sVerifyError && e.code
    }
    assert.ok(kept === "invalid_request" || String(kept) === REG("a"), String(kept))
  }
})

test("a sparse list is refused at its first hole, before later entries are read", () => {
  let reads = 0
  const sparse = () =>
    new Proxy(
      Object.defineProperty(new Array<string>(3), 2, {
        get() {
          reads += 1
          throw new Error("read past the hole")
        },
      }),
      {
        ownKeys(target) {
          reads += 1
          return Reflect.ownKeys(target)
        },
      },
    )
  for (const policy of [
    {
      measurements: sparse(),
    },
    {
      tdxTcbStatuses: sparse(),
    },
  ]) {
    assert.throws(
      () => snapshotPolicy(policy as VerifyPolicy),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
    )
  }
  assert.equal(reads, 0)
})

test("a register supplied only by a getter survives the snapshot", () => {
  const rtmrs = new Proxy(
    {
      1: REG("a"),
    },
    {
      get(target, key) {
        return key === "2" ? REG("b") : (Reflect.get(target, key) as unknown)
      },
    },
  )
  assert.equal((snapshotPolicy({ rtmrs }).rtmrs as Record<string, unknown>)[2], REG("b"))
})

test("absent registers are not manufactured", () => {
  const copy = snapshotPolicy({
    rtmrs: {
      1: REG("a"),
    },
  }).rtmrs as object
  assert.deepEqual(Object.keys(copy), ["1"])
})
