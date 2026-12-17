// Recorded from a bare-metal SEV-SNP Genoa lab cluster built from C8s
// 79101276a on 2026-12-17, whose reports carry no certificate chain.

import { test } from "node:test"
import assert from "node:assert/strict"
import { generateKeyPairSync } from "node:crypto"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64,
  bytesToHex,
  hexToBytes,
} from "../src/base64.js"
import { C8sVerifyError } from "../src/errors.js"
import { readMeasurements } from "../src/measurements.js"
import { snpImages } from "../src/measurements-snp.js"
import { derivePublishedPolicy } from "../src/published.js"
import { snpFamily, UNMEASURED_HISTORY } from "../src/published-snp.js"
import {
  verifiersOf,
  verifyAttestation,
  verifyAttestLB,
  type AttestationBundle,
  type VerifyEvidenceOptions,
} from "../src/verify.js"
import { pinClock } from "./collateral.js"

const ROOT = dirname(fileURLToPath(import.meta.url))
const FIX = join(ROOT, "fixtures", "published-snp")
const read = (name: string) => readFile(join(FIX, name), "utf8")
const bytes = async (name: string) => new Uint8Array(await readFile(join(FIX, name)))
const PREFIX = "https://router.test/.well-known/c8s"
const AT = new Date("2026-12-17T10:59:34.357Z")
const REPORTED_TCB = {
  bootloader: 12,
  tee: 0,
  snp: 28,
  microcode: 28,
}
const CHIP_ID_OFFSET = 0x1a0

pinClock(AT)

/** The recorded chain and Trust Authority evidence, `change` applied to a body. */
async function served(change: (name: string, body: string) => string = (_, b) => b) {
  const bodies = new Map<string, string>()
  for (const [path, name] of [
    ["/log?from=0", "log-from-0.json"],
    ["/log?from=9", "log-from-9.json"],
    ["/ca-evidence", "ca-evidence.json"],
  ]) {
    bodies.set(PREFIX + path, change(name, await read(name)))
  }
  return ((url: string) => {
    const body = bodies.get(url)
    return Promise.resolve(
      new Response(body ?? "", {
        status: body === undefined ? 404 : 200,
      }),
    )
  }) as unknown as typeof fetch
}

/** The VCEK URL the verifier names for the recorded reports' chip and TCB. */
async function vcekUrl(): Promise<string> {
  const { bundle } = await recorded("attest-pq")
  const report = base64ToBytes(
    (bundle.evidence as { attestation_report: string }).attestation_report,
  )
  const chip = bytesToHex(report.subarray(CHIP_ID_OFFSET, CHIP_ID_OFFSET + 64))
  return `https://kdsintf.amd.com/vcek/v1/Genoa/${chip}?blSPL=12&teeSPL=00&snpSPL=28&ucodeSPL=28`
}

/** The router collateral the recording verifies under. */
async function routerCollateral(): Promise<VerifyEvidenceOptions> {
  return {
    snpCrl: await bytes("genoa-crl.der"),
    snpVceks: {
      [await vcekUrl()]: await bytes("vcek.der"),
    },
    minTcb: REPORTED_TCB,
  }
}

/** A recorded handshake: the response verbatim, and what the client sent and saw. */
async function recorded(kind: "attest-pq" | "attest-lb") {
  const request = JSON.parse(await read(`${kind}.request.json`)) as Record<string, string>
  return {
    request,
    at: new Date(request.at),
    nonce: base64UrlToBytes(request.nonce),
    bundle: JSON.parse(await read(`${kind}.response.json`)) as AttestationBundle,
  }
}

/** What a derivation changes from the recording. */
interface Derivation {
  router?: VerifyEvidenceOptions
  fetch?: typeof fetch
  taImages?: string
  operatorKeys?: string
}

/** The SEV-SNP family's derivation over the recording, as a published client runs it. */
async function derive(d: Derivation = {}) {
  const collateral = d.router ?? (await routerCollateral())
  const images = readMeasurements(d.taImages ?? (await read("ta-images.json")), "taImages")
  const family = snpFamily(snpImages(images, "taImages"), collateral)
  const keys = d.operatorKeys ?? (await read("operator-keys.pem"))
  const f = d.fetch ?? (await served())
  return derivePublishedPolicy(family, verifiersOf({}), f, PREFIX, keys, collateral, {}, AT)
}

const refused = (code: string, cause?: string) => (e: unknown) => {
  assert.ok(e instanceof C8sVerifyError, String(e))
  assert.equal(e.code, code, e.message)
  if (cause !== undefined) {
    assert.equal((e.cause as C8sVerifyError).code, cause, e.message)
  }
  return true
}

const NODE = {
  measurement:
    "ae698dcfaa2b526e8afb26e889fe93dcb0c2eef946a9eb0f97c935734c668950cddabf1aed00cbad44b257cb2b8ccfca",
  hostData: "441d43973b222fe852683c7b909ad093bd4b3cfb16328d796f19852fbb5a40d3",
}
const ROUTE_DIGEST = "9cb7d1179c4893ccf9f0c0184c07d4c0e5b36b1ade6c07dacfd7d584a3b552e5"

test("the recorded chain and Trust Authority evidence derive the router pins on SEV-SNP", async () => {
  const { pins } = await derive()
  const evidence = JSON.parse(await read("ca-evidence.json")) as { ca_cert: string }
  assert.deepEqual(pins.measurements, [NODE.measurement])
  assert.equal(pins.meshCaPem.trim(), evidence.ca_cert.trim())
  assert.deepEqual(pins.routeDigests, [ROUTE_DIGEST])
  assert.ok(!("initDataHash" in pins) && !("pinPolicies" in pins))
})

test("the recorded attest-pq and attest-lb bundles pass the router check, partial", async () => {
  const collateral = await routerCollateral()
  const { pins, check } = await derive()
  const pq = await recorded("attest-pq")
  const lb = await recorded("attest-lb")
  const policy = (at: Date) => ({
    ...pins,
    ...collateral,
    platform: "snp",
    at,
  })
  const results = [
    check(
      await verifyAttestation(
        pq.bundle,
        pq.nonce,
        policy(pq.at),
        base64UrlToBytes(pq.request.xwing_ek),
      ),
    ),
    check(
      await verifyAttestLB(lb.bundle, lb.nonce, policy(lb.at), {
        observedServingLeafSha256: hexToBytes(lb.request.observed_serving_leaf_sha256),
      }),
    ),
  ]
  for (const r of results) {
    assert.equal(r.platform, "snp")
    assert.equal(r.measurement, NODE.measurement)
    assert.equal(r.claims.init_data, NODE.hostData)
    assert.equal(r.routeDigest, ROUTE_DIGEST)
    assert.equal(r.trustClass, "specific-cluster")
    assert.equal(r.verdict, "partial")
    assert.ok(r.notProven?.includes(UNMEASURED_HISTORY), r.notProven?.join("; "))
    assert.equal(r.measuredPolicies, undefined)
  }
})

test("the recording is refused without its VCEK, off its images, TCB or generation, or tampered", async () => {
  const collateral = await routerCollateral()
  await assert.rejects(
    derive({
      router: {
        ...collateral,
        snpVceks: undefined,
      },
    }),
    (e: unknown) => {
      refused("collateral_required")(e)
      assert.deepEqual((e as C8sVerifyError).details.missing, [
        Object.keys(collateral.snpVceks!)[0],
      ])
      return true
    },
  )
  const otherRelease = await readFile(join(ROOT, "fixtures", "ta-images-sev-snp.json"), "utf8")
  await assert.rejects(
    derive({
      taImages: otherRelease,
    }),
    refused("published_denied"),
  )
  const above = {
    ...collateral,
    minTcb: {
      ...REPORTED_TCB,
      snp: 29,
    },
  }
  await assert.rejects(
    derive({
      router: above,
    }),
    refused("published_denied", "tcb_denied"),
  )
  const milan = {
    ...collateral,
    generation: "milan",
  }
  await assert.rejects(
    derive({
      router: milan,
    }),
    refused("published_denied", "verification_failed"),
  )
  const { publicKey } = generateKeyPairSync("ec", {
    namedCurve: "P-256",
  })
  const foreign = publicKey
    .export({
      type: "spki",
      format: "pem",
    })
    .toString()
  await assert.rejects(
    derive({
      operatorKeys: foreign,
    }),
    refused("published_denied"),
  )
  const tampered = await served((name, body) =>
    name === "ca-evidence.json" ? flipReportByte(body) : body,
  )
  await assert.rejects(
    derive({
      fetch: tampered,
    }),
    refused("published_denied", "verification_failed"),
  )
})

/** The recorded Trust Authority evidence with one byte of its report's measurement flipped. */
function flipReportByte(body: string): string {
  const evidence = JSON.parse(body) as { evidence: string }
  const envelope = JSON.parse(new TextDecoder().decode(base64ToBytes(evidence.evidence))) as {
    evidence: { attestation_report: string }
  }
  const report = base64ToBytes(envelope.evidence.attestation_report)
  report[0x90] ^= 0x01
  envelope.evidence.attestation_report = bytesToBase64(report)
  evidence.evidence = bytesToBase64(new TextEncoder().encode(JSON.stringify(envelope)))
  return JSON.stringify(evidence)
}
