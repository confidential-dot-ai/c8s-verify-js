// Runtime-measurement binding pins (rtmr3Binding, hostDataBinding) and their
// helpers, against the shared TDX RTMR[3] hardware vector: a quote whose
// RTMR[3] is the anchor's seed extended with four workload digests, and the
// guest's five-entry journal, which ran one entry ahead of the quote.

import { test } from "node:test"
import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

import {
  verifyEvidence,
  verifyEvidenceWith,
  type Verifiers,
  type VerifyEvidenceOptions,
} from "../src/verify.js"
import { C8sVerifyError } from "../src/errors.js"
import {
  canonicalDigest,
  hostData,
  launchFileDigest,
  MAX_EXTENDS,
  parseJournal,
  rtmr3Expected,
} from "../src/binding.js"
import { operatorSeed } from "../src/pins.js"
import { extendRegister } from "../src/rtmr3.js"
import { bytesToHex, hexToBytes } from "../src/base64.js"
import { rtmr3_event, rtmr3_extend, rtmr3_seed } from "../src/wasm/attestation_wasm.js"
import { collateralNeeded, initVerifier, verifyEnvelope } from "../src/wasm-loader.js"
import type { Evidence } from "../src/hcl.js"
import {
  DEC_2026,
  HW_DIR,
  OCT_2026,
  pinClock,
  recordedTdxCollateral,
  snpCrl,
} from "./collateral.js"

pinClock(DEC_2026)

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const read = (f: string) => readFileSync(join(HW_DIR, f))
const manifest = JSON.parse(read("manifest.json").toString()) as {
  expected_rtmr3_hex: string
  seed_hex: string
  anchor_sha384_hex: string
  digests: string[]
  journal_digests: string[]
  expected_match_binding_prefix: number
}
const ANCHOR = read("anchor.pem").toString()
const JOURNAL = read("journal.txt").toString()
const EVIDENCE = (JSON.parse(read("evidence.json").toString()) as { evidence: Evidence }).evidence
const BASE: VerifyEvidenceOptions = {
  platform: "tdx",
  tdxCollateral: recordedTdxCollateral(join(HW_DIR, "collateral", "rs-cache", "attestation")),
  expectedReportData: new Uint8Array(read("nonce.bin")),
}
// The vector's guest image, as its quote reports it.
const IMAGE = {
  mrtd: "c78e2b8b2f66207f3807d8d999f51e04f5eab8f7aa02614a86ddd81b61f4e79c5d7616664fcb190b8eaae2e26d60b12a",
  rtmr1:
    "27eede9c0b797520188d6d1bb0e159a11df01253c6e2e86381604cb8ca81a3ec72cfe0f3951b7ff4a719f9a038ab880a",
  rtmr2:
    "e21d86a5d0bc1b06d37aff7de3f152b2be9b8d256100b152b0098c20912da232cb77c74c1f271ef0daf32f6d52d3320c",
}
const PINNED: VerifyEvidenceOptions = {
  ...BASE,
  tdxImage: IMAGE,
}

function code(c: string, failure?: string) {
  return (e: unknown) =>
    e instanceof C8sVerifyError &&
    e.code === c &&
    (failure === undefined || (e.details.failures as string[]).includes(failure))
}

test("the hardware vector verifies offline at its capture time", async () => {
  const r = await verifyEvidence(EVIDENCE, BASE)
  assert.equal(r.reportDataMatch, true)
  assert.equal(r.tdxTcb?.status, "UpToDate")
  assert.equal(r.tdxTcb?.fmspc, "70a06d070000")
  const pd = r.claims.platform_data as Record<string, string>
  assert.equal(pd.rtmr_3, manifest.expected_rtmr3_hex)
})

test("the hardware vector's collateral expires: the clock pin is what keeps it current", async (t) => {
  pinClock(new Date("2027-12-04T10:00:00Z"), t)
  await assert.rejects(verifyEvidence(EVIDENCE, BASE), code("collateral_denied"))
})

test("an RTMR[3] binding pin holds for the anchor and the quoted digests", async () => {
  const cases: { name: string; pin: VerifyEvidenceOptions["rtmr3Binding"]; want: string[] }[] = [
    {
      name: "anchor, exact extends",
      pin: {
        anchor: ANCHOR,
        extends: manifest.digests,
      },
      want: manifest.digests,
    },
    {
      name: "anchor bytes, exact extends",
      pin: {
        anchor: new Uint8Array(read("anchor.pem")),
        extends: manifest.digests,
      },
      want: manifest.digests,
    },
    {
      name: "anchor digest, exact extends",
      pin: {
        anchorDigest: manifest.anchor_sha384_hex,
        extends: manifest.digests,
      },
      want: manifest.digests,
    },
    {
      name: "journal ahead of the quote",
      pin: {
        anchor: ANCHOR,
        journal: manifest.journal_digests,
      },
      want: manifest.journal_digests.slice(0, manifest.expected_match_binding_prefix),
    },
    {
      name: "anchor digest, journal",
      pin: {
        anchorDigest: manifest.anchor_sha384_hex,
        journal: manifest.journal_digests,
      },
      want: manifest.digests,
    },
  ]
  for (const c of cases) {
    const r = await verifyEvidence(EVIDENCE, {
      ...PINNED,
      rtmr3Binding: c.pin,
    })
    assert.deepEqual(r.rtmr3Extends, c.want, c.name)
    assert.deepEqual(
      r.rtmrsPinned,
      [`1:${IMAGE.rtmr1}`, `2:${IMAGE.rtmr2}`, `3:${manifest.expected_rtmr3_hex}`],
      c.name,
    )
  }
})

test("an RTMR[3] binding pin the quote does not hold fails with rtmr3_denied", async () => {
  const other = "-----BEGIN PUBLIC KEY-----\nnot the anchor\n-----END PUBLIC KEY-----\n"
  const cases: { name: string; pin: VerifyEvidenceOptions["rtmr3Binding"]; failure: string }[] = [
    {
      name: "the journal as the exact list",
      pin: {
        anchor: ANCHOR,
        extends: manifest.journal_digests,
      },
      failure: "rtmr3_binding_match",
    },
    {
      name: "one digest short",
      pin: {
        anchor: ANCHOR,
        extends: manifest.digests.slice(0, 3),
      },
      failure: "rtmr3_binding_match",
    },
    {
      name: "wrong anchor",
      pin: {
        anchor: other,
        extends: manifest.digests,
      },
      failure: "rtmr3_binding_match",
    },
    {
      name: "wrong anchor, journal",
      pin: {
        anchor: other,
        journal: manifest.journal_digests,
      },
      failure: "rtmr3_binding_match",
    },
    {
      name: "journal out of order",
      pin: {
        anchor: ANCHOR,
        journal: [...manifest.digests].reverse(),
      },
      failure: "rtmr3_binding_match",
    },
  ]
  for (const c of cases) {
    await assert.rejects(
      verifyEvidence(EVIDENCE, {
        ...PINNED,
        rtmr3Binding: c.pin,
      }),
      (e: unknown) =>
        code("rtmr3_denied", c.failure)(e) &&
        (e as C8sVerifyError).details.got === manifest.expected_rtmr3_hex &&
        (e as C8sVerifyError).details.result !== undefined &&
        !("expected" in (e as C8sVerifyError).details),
      c.name,
    )
  }
})

test("binding pins the verifier could not enforce are refused upfront", async () => {
  const pin = {
    anchor: ANCHOR,
    extends: manifest.digests,
  }
  const cases: { name: string; opts: VerifyEvidenceOptions }[] = [
    {
      name: "rtmr3Binding on SNP",
      opts: {
        platform: "snp",
        rtmr3Binding: pin,
      },
    },
    {
      name: "rtmr3Binding without tdxImage",
      opts: {
        ...BASE,
        rtmr3Binding: pin,
      },
    },
    {
      name: "rtmr3Binding with by-hand rtmrs[1] and rtmrs[2]",
      opts: {
        ...BASE,
        measurements: [IMAGE.mrtd],
        rtmrs: {
          1: IMAGE.rtmr1,
          2: IMAGE.rtmr2,
        },
        rtmr3Binding: pin,
      },
    },
    {
      name: "rtmr3Binding and expectedRtmr3",
      opts: {
        ...PINNED,
        rtmr3Binding: pin,
        expectedRtmr3: manifest.seed_hex,
      },
    },
    {
      name: "anchor and anchorDigest",
      opts: {
        ...PINNED,
        rtmr3Binding: {
          ...pin,
          anchorDigest: manifest.anchor_sha384_hex,
        },
      },
    },
    {
      name: "no anchor",
      opts: {
        ...PINNED,
        rtmr3Binding: {
          extends: manifest.digests,
        },
      },
    },
    {
      name: "empty anchor",
      opts: {
        ...PINNED,
        rtmr3Binding: {
          anchor: "",
        },
      },
    },
    {
      name: "SHA-256 anchor digest on TDX",
      opts: {
        ...PINNED,
        rtmr3Binding: {
          anchorDigest: "ab".repeat(32),
        },
      },
    },
    {
      name: "non-canonical extend",
      opts: {
        ...PINNED,
        rtmr3Binding: {
          anchor: ANCHOR,
          extends: [manifest.digests[0].toUpperCase()],
        },
      },
    },
    {
      name: "extends and journal",
      opts: {
        ...PINNED,
        rtmr3Binding: {
          ...pin,
          journal: manifest.journal_digests,
        },
      },
    },
    {
      name: "too many extends",
      opts: {
        ...PINNED,
        rtmr3Binding: {
          anchor: ANCHOR,
          journal: Array(MAX_EXTENDS + 1).fill(manifest.digests[0]),
        },
      },
    },
    {
      name: "hostDataBinding on TDX",
      opts: {
        ...BASE,
        hostDataBinding: {
          anchor: ANCHOR,
        },
      },
    },
    {
      name: "hostDataBinding on az-snp",
      opts: {
        platform: "az-snp",
        hostDataBinding: {
          anchor: ANCHOR,
        },
      },
    },
    {
      name: "hostDataBinding and initDataHash",
      opts: {
        platform: "snp",
        hostDataBinding: {
          anchor: ANCHOR,
        },
        initDataHash: "00".repeat(32),
      },
    },
    {
      name: "hostDataBinding with extends",
      opts: {
        platform: "snp",
        hostDataBinding: {
          anchor: ANCHOR,
          extends: manifest.digests,
        } as VerifyEvidenceOptions["hostDataBinding"],
      },
    },
  ]
  for (const c of cases) {
    await assert.rejects(verifyEvidence(EVIDENCE, c.opts), code("invalid_request"), c.name)
  }
  await assert.rejects(
    verifyEvidence(EVIDENCE, {
      ...BASE,
      rtmr3Binding: pin,
    }),
    (e: unknown) =>
      code("invalid_request")(e) && (e as Error).message.includes("requires tdxImage"),
  )
})

test("a HOSTDATA binding pin the report does not commit fails with init_data_denied", async (t) => {
  pinClock(OCT_2026, t)
  const genoa = JSON.parse(
    readFileSync(join(ROOT, "demo", "fixtures", "snp-evidence-genoa.json"), "utf8"),
  ) as { evidence: Evidence }
  for (const hostDataBinding of [
    {
      anchor: ANCHOR,
    },
    {
      anchorDigest: "ab".repeat(32),
    },
  ]) {
    await assert.rejects(
      verifyEvidence(genoa.evidence, {
        platform: "snp",
        snpCrl: snpCrl("genoa"),
        hostDataBinding,
      }),
      code("init_data_denied", "host_data_binding_match"),
      JSON.stringify(hostDataBinding),
    )
  }
})

// No signed SNP fixture commits a launch file's HOSTDATA: the genoa report's
// is zero, which the verifier refuses as a pin. The success path runs the
// real verifier without the pin and reports it held.
test("a HOSTDATA binding pin the verifier reports held verifies", async (t) => {
  pinClock(OCT_2026, t)
  const genoa = JSON.parse(
    readFileSync(join(ROOT, "demo", "fixtures", "snp-evidence-genoa.json"), "utf8"),
  ) as { evidence: Evidence }
  const opts: VerifyEvidenceOptions = {
    platform: "snp",
    snpCrl: snpCrl("genoa"),
  }
  await assert.rejects(
    verifyEvidence(genoa.evidence, {
      ...opts,
      hostDataBinding: {
        anchorDigest: "00".repeat(32),
      },
    }),
    (e: unknown) => code("invalid_request")(e) && (e as Error).message.includes("all zero"),
  )
  const sent: unknown[] = []
  const holding: Verifiers = {
    collateralNeeded,
    async verify(envelope, policiesJson, collateral) {
      const { snp } = JSON.parse(policiesJson) as { snp: Record<string, unknown> }
      const { host_data_binding, ...params } = snp
      sent.push(host_data_binding)
      const out = JSON.parse(
        await verifyEnvelope(
          envelope,
          JSON.stringify({
            snp: params,
          }),
          collateral,
        ),
      ) as Record<string, unknown>
      return JSON.stringify({
        ...out,
        host_data_binding_match: true,
      })
    },
  }
  const r = await verifyEvidenceWith(holding, genoa.evidence, {
    ...opts,
    hostDataBinding: {
      anchor: ANCHOR,
    },
  })
  assert.equal(r.ok, true)
  assert.deepEqual(sent, [
    {
      anchor: Buffer.from(ANCHOR).toString("base64"),
    },
  ])
})

test("the binding helpers reproduce the hardware vector", async () => {
  const journal = await parseJournal(JOURNAL)
  assert.deepEqual(journal.digests, manifest.journal_digests)
  assert.deepEqual(journal.skipped, [])
  assert.equal(await rtmr3Expected(ANCHOR, manifest.digests), manifest.expected_rtmr3_hex)
  assert.equal(await rtmr3Expected(ANCHOR, []), manifest.seed_hex)
  assert.equal(await launchFileDigest("tdx", ANCHOR), manifest.anchor_sha384_hex)
  const sha256 = createHash("sha256").update(ANCHOR).digest("hex")
  assert.equal(await launchFileDigest("snp", ANCHOR), sha256)
  assert.equal(await hostData(ANCHOR), sha256)
})

test("the binding helpers refuse malformed input", async () => {
  const digest = manifest.digests[0]
  assert.equal(await canonicalDigest(`registry.example/app@${digest}`), digest)
  for (const bad of ["registry.example/app:latest", digest.toUpperCase(), "sha512:00"]) {
    await assert.rejects(canonicalDigest(bad), code("invalid_request"), bad)
  }
  await assert.rejects(rtmr3Expected(ANCHOR, ["not a digest"]), code("invalid_request"))
  await assert.rejects(launchFileDigest("sev", ANCHOR), code("invalid_request"))
  const partial = await parseJournal(`${JOURNAL}sha256:0123`)
  assert.deepEqual(partial.digests, manifest.journal_digests)
  assert.deepEqual(partial.skipped, ["sha256:0123"])
})

// The client's synchronous RTMR[3] arithmetic must stay byte for byte the
// verifier's.
test("operatorSeed and extendRegister match the verifier's RTMR[3] primitives", async () => {
  await initVerifier()
  const anchorB64 = Buffer.from(ANCHOR).toString("base64")
  assert.equal(operatorSeed(ANCHOR), rtmr3_seed(anchorB64))
  assert.equal(operatorSeed(ANCHOR), manifest.seed_hex)
  let reg = hexToBytes(manifest.seed_hex)
  let wasm = manifest.seed_hex
  for (const d of manifest.digests) {
    reg = extendRegister(reg, d)
    wasm = rtmr3_extend(wasm, rtmr3_event(d))
    assert.equal(bytesToHex(reg), wasm, d)
  }
  assert.equal(wasm, manifest.expected_rtmr3_hex)
})
