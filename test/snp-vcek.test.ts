// Caller-held VCEKs (snpVceks) for SEV-SNP evidence without a certificate
// chain, through the real WASM verifier on the public Genoa capture.

import { test } from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { createPinnedClient, createPublishedClient } from "../src/index.js"
import { verifyAzureSnpEvidence, verifySnpEvidence } from "../src/evidence.js"
import {
  verifyAttestation,
  verifyEvidence,
  verifyEvidenceWith,
  type VerifyEvidenceOptions,
} from "../src/verify.js"
import { heldCollateral } from "../src/collateral.js"
import { C8sVerifyError } from "../src/errors.js"
import { base64ToBytes, base64UrlToBytes, bytesToBase64, bytesToHex } from "../src/base64.js"
import type { AzureSnpEvidence } from "../src/evidence.js"
import type { SnpEvidence } from "../src/hcl.js"
import { generateNonce } from "../src/nonce.js"
import { collateralNeeded, verifyEnvelope } from "../src/wasm-loader.js"
import { DEMO_MEASUREMENTS } from "../demo/config.js"
import { buildBundle, buildLBBundle } from "./helpers.js"
import { OCT_2026, pinClock, snpCrl } from "./collateral.js"

pinClock(OCT_2026)

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const SNP_DATA = join(ROOT, "vendor", "attestation-rs", "crates", "attestation", "test_data")
const CAPTURE = (
  JSON.parse(readFileSync(join(ROOT, "demo", "fixtures", "snp-evidence-genoa.json"), "utf8")) as {
    evidence: SnpEvidence
  }
).evidence
const VCEK = base64ToBytes(CAPTURE.cert_chain!.vcek)
// The same chip at ucode 28; the capture reports ucode 27.
const OTHER_TCB_VCEK = new Uint8Array(
  readFileSync(join(SNP_DATA, "collateral", "2026-10-14", "amd_vcek_genoa.der")),
)
const CHIP_ID =
  "b5f9a4c8280e63c97d288db6648577dc2b848884aa682d7a227ba40e50deb2b0d112b599d87aaccda78d06f4254b1e81c4d953ef3c699db39d4e06013e9fa4ce"
const vcekUrl = (chipId: string, ucode = "27") =>
  `https://kdsintf.amd.com/vcek/v1/Genoa/${chipId}?blSPL=10&teeSPL=00&snpSPL=27&ucodeSPL=${ucode}`
const VCEK_URL = vcekUrl(CHIP_ID)
const CHIP_ID_OFFSET = 0x1a0

const SNP: VerifyEvidenceOptions = {
  platform: "snp",
  measurements: DEMO_MEASUREMENTS,
  snpCrl: snpCrl("genoa"),
}

function chainless(evidence: SnpEvidence = CAPTURE): SnpEvidence {
  return {
    attestation_report: evidence.attestation_report,
    cert_chain: null,
  }
}

function held(der: Uint8Array, url = VCEK_URL): Record<string, Uint8Array> {
  return {
    [url]: der,
  }
}

function code(want: string) {
  return (e: unknown) => e instanceof C8sVerifyError && e.code === want
}

/** A verifier refusal that names `reason`. */
function refused(reason: string) {
  return (e: unknown) => code("verification_failed")(e) && (e as Error).message.includes(reason)
}

function missing(urls: string[]) {
  return (e: unknown) => {
    assert.ok(code("collateral_required")(e), String(e))
    assert.deepEqual((e as C8sVerifyError).details.missing, urls)
    return true
  }
}

/** The capture's report with its CHIP_ID's first byte changed, and that chip ID. */
function otherChip(): { evidence: SnpEvidence; chipId: string } {
  const report = base64ToBytes(CAPTURE.attestation_report)
  report[CHIP_ID_OFFSET] ^= 0xff
  return {
    evidence: {
      attestation_report: bytesToBase64(report),
      cert_chain: null,
    },
    chipId: bytesToHex(report.subarray(CHIP_ID_OFFSET, CHIP_ID_OFFSET + 64)),
  }
}

test("the capture verifies on its chain, and without it on the VCEK the caller holds", async () => {
  const absent = {
    attestation_report: CAPTURE.attestation_report,
  }
  assert.equal((await verifyEvidence(CAPTURE, SNP)).ok, true)
  for (const evidence of [chainless(), absent]) {
    const r = await verifySnpEvidence(evidence, {
      measurements: DEMO_MEASUREMENTS,
      snpCrl: snpCrl("genoa"),
      snpVceks: held(VCEK),
    })
    assert.equal(r.ok, true)
    assert.equal(r.measurement, DEMO_MEASUREMENTS[0])
  }
})

test("chainless evidence without the VCEK it names fails with collateral_required", async () => {
  for (const snpVceks of [undefined, {}, held(OTHER_TCB_VCEK, vcekUrl(CHIP_ID, "28"))]) {
    await assert.rejects(
      verifyEvidence(chainless(), {
        ...SNP,
        snpVceks,
      }),
      missing([VCEK_URL]),
      JSON.stringify(snpVceks && Object.keys(snpVceks)),
    )
  }
})

test("a held VCEK the verifier refuses fails with verification_failed", async () => {
  const forged = Uint8Array.from(VCEK)
  forged[forged.length - 1] ^= 0x01
  const cases: [Uint8Array, string][] = [
    [OTHER_TCB_VCEK, "microcode SPL 28 does not match report 27"],
    [forged, "chain verify"],
    [new Uint8Array(64).fill(0xab), "chain parse"],
  ]
  for (const [der, reason] of cases) {
    await assert.rejects(
      verifyEvidence(chainless(), {
        ...SNP,
        snpVceks: held(der),
      }),
      refused(reason),
      reason,
    )
  }
})

test("a VCEK held under another chip's URL does not endorse that chip's report", async () => {
  const { evidence, chipId } = otherChip()
  await assert.rejects(
    verifyEvidence(evidence, {
      ...SNP,
      snpVceks: held(VCEK, vcekUrl(chipId)),
    }),
    refused("chip_id does not match"),
  )
})

test("evidence with its own chain is judged on it alone", async () => {
  const evidence = {
    attestation_report: CAPTURE.attestation_report,
    cert_chain: {
      vcek: bytesToBase64(OTHER_TCB_VCEK),
    },
  }
  await assert.rejects(
    verifyEvidence(evidence, {
      ...SNP,
      snpVceks: held(VCEK),
    }),
    refused("microcode SPL 28 does not match report 27"),
  )
})

test("chainless evidence of another generation than pinned fails with verification_failed", async () => {
  const options = {
    ...SNP,
    snpVceks: held(VCEK),
  }
  await assert.rejects(
    verifyEvidence(chainless(), {
      ...options,
      generation: "milan",
    }),
    refused("milan chain"),
  )
  await assert.rejects(
    verifyEvidence(chainless(), {
      ...options,
      snpCrl: snpCrl("milan"),
    }),
    refused("not the Genoa ARK"),
  )
})

// No AMD-signed CRL revokes the Genoa ASK, so a stand-in reports revocation.
test("a verdict that finds the held VCEK's chain revoked fails with collateral_denied", async () => {
  const revoking = {
    collateralNeeded,
    async verify(envelope: string, policies: string, collateral: string) {
      const verdict = JSON.parse(await verifyEnvelope(envelope, policies, collateral)) as object
      return JSON.stringify({
        ...verdict,
        crl_ok: false,
      })
    },
  }
  await assert.rejects(
    verifyEvidenceWith(revoking, chainless(), {
      ...SNP,
      snpVceks: held(VCEK),
    }),
    code("collateral_denied"),
  )
})

test("snpVceks answers VCEK URLs only, each from its own entry", () => {
  const crlUrl = "https://kdsintf.amd.com/vcek/v1/Genoa/crl"
  const cases = {
    "a CRL URL": held(snpCrl("genoa"), crlUrl),
    "an inherited entry": Object.create(held(VCEK)) as Record<string, Uint8Array>,
  }
  for (const [name, snpVceks] of Object.entries(cases)) {
    for (const url of [crlUrl, VCEK_URL]) {
      assert.throws(
        () =>
          heldCollateral([url], {
            snpVceks,
          }),
        code("collateral_required"),
        name,
      )
    }
  }
})

test("snpVceks is refused upfront off bare SNP and in any other shape", async () => {
  const cases: Record<string, VerifyEvidenceOptions> = {
    "on tdx": {
      platform: "tdx",
      snpVceks: held(VCEK),
    },
    "on az-snp": {
      platform: "az-snp",
      snpCrl: snpCrl("milan"),
      snpVceks: held(VCEK),
    },
    "a CRL URL key": {
      ...SNP,
      snpVceks: held(VCEK, "https://kdsintf.amd.com/vcek/v1/Genoa/crl"),
    },
    "an upper-case chip ID": {
      ...SNP,
      snpVceks: held(VCEK, vcekUrl(CHIP_ID.toUpperCase())),
    },
    "an empty value": {
      ...SNP,
      snpVceks: held(new Uint8Array(0)),
    },
    "a base64 value": {
      ...SNP,
      snpVceks: {
        [VCEK_URL]: CAPTURE.cert_chain!.vcek as unknown as Uint8Array,
      },
    },
    "an array": {
      ...SNP,
      snpVceks: [VCEK] as unknown as Record<string, Uint8Array>,
    },
    "a Map": {
      ...SNP,
      snpVceks: new Map([[VCEK_URL, VCEK]]) as unknown as Record<string, Uint8Array>,
    },
    "a string": {
      ...SNP,
      snpVceks: VCEK_URL as unknown as Record<string, Uint8Array>,
    },
  }
  for (const [name, options] of Object.entries(cases)) {
    await assert.rejects(verifyEvidence(chainless(), options), code("invalid_request"), name)
  }
  await assert.rejects(
    verifyAzureSnpEvidence(
      {} as AzureSnpEvidence,
      {
        snpCrl: snpCrl("milan"),
        snpVceks: held(VCEK),
      } as unknown as Parameters<typeof verifyAzureSnpEvidence>[1],
    ),
    code("invalid_request"),
  )
})

test("a published client refuses snpVceks as it refuses snpCrl", () => {
  const published = join(ROOT, "test", "fixtures", "published")
  assert.throws(
    () =>
      createPublishedClient({
        baseUrl: "https://router.test",
        taImages: readFileSync(join(published, "ta-images.json"), "utf8"),
        operatorKeys: readFileSync(join(published, "operator-keys.pem"), "utf8"),
        snpVceks: held(VCEK),
      }),
    (e: unknown) => code("invalid_request")(e) && (e as Error).message.includes("snpVceks"),
  )
})

const LEAF = new Uint8Array(32).fill(0xa7)

/** A router answering attest-lb with the chainless capture. */
const chainlessRouter = (async (input: RequestInfo | URL) => {
  const url = new URL(input instanceof Request ? input.url : String(input))
  const nonce = base64UrlToBytes(url.searchParams.get("nonce") ?? "")
  const { bundle } = await buildLBBundle(nonce, LEAF, {
    evidence: chainless(),
  })
  return Response.json(bundle)
}) as typeof fetch

test("createPinnedClient carries snpVceks to verification", async () => {
  const { meshCaPem } = await buildLBBundle(generateNonce(), LEAF)
  const options = {
    baseUrl: "https://lb.test",
    meshCaPem,
    measurements: DEMO_MEASUREMENTS,
    requireFreshness: false,
    snpCrl: snpCrl("genoa"),
    fetch: chainlessRouter,
  }
  await assert.rejects(createPinnedClient(options).attestLB(LEAF), missing([VCEK_URL]))
  const client = createPinnedClient({
    ...options,
    snpVceks: held(VCEK),
  })
  assert.equal((await client.attestLB(LEAF)).verdict, "verified")
})

test("verifyAttestation carries snpVceks to verification", async () => {
  const nonce = generateNonce()
  const { bundle, meshCaPem } = await buildBundle(nonce, {
    evidence: chainless(),
  })
  const policy = {
    measurements: DEMO_MEASUREMENTS,
    requireFreshness: false,
    meshCaPem,
    snpCrl: snpCrl("genoa"),
    snpVceks: held(VCEK),
  }
  const r = await verifyAttestation(bundle, nonce, policy)
  assert.equal(r.verdict, "verified")
})
