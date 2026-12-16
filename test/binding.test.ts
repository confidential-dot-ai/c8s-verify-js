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
import { runInNewContext } from "node:vm"

import {
  verifyHardware,
  type HardwareRequest,
  type HardwareResult,
} from "@confidential.ai/attestation-js"
import { verifyEvidence, verifyEvidenceWith, type VerifyEvidenceOptions } from "../src/verify.js"
import type { VerifyHardware } from "../src/hardware.js"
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
import type { Evidence } from "../src/evidence-types.js"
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
const EMPTY_SHA256 = createHash("sha256").digest("hex")
const EMPTY_SHA384 = createHash("sha384").digest("hex")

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
  assert.equal(r.claims.platform_data.rtmr_3, manifest.expected_rtmr3_hex)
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

test("an RTMR[3] binding pin reads indexed entries, not a custom iterator", async () => {
  const shortIterator = [...manifest.digests]
  shortIterator[Symbol.iterator] = () => manifest.digests.slice(0, 3).values()
  assert.equal(await rtmr3Expected(ANCHOR, shortIterator), manifest.expected_rtmr3_hex)
  const r = await verifyEvidence(EVIDENCE, {
    ...PINNED,
    rtmr3Binding: {
      anchor: ANCHOR,
      extends: shortIterator,
    },
  })
  assert.deepEqual(r.rtmr3Extends, manifest.digests)
})

test("an RTMR[3] binding pin reads extends once", async () => {
  let reads = 0
  const r = await verifyEvidence(EVIDENCE, {
    ...PINNED,
    rtmr3Binding: {
      anchor: ANCHOR,
      get extends() {
        reads += 1
        return reads === 1 ? manifest.digests : []
      },
    },
  })
  assert.equal(reads, 1)
  assert.deepEqual(r.rtmr3Extends, manifest.digests)
})

test("an RTMR[3] binding pin takes anchor bytes from another realm", async () => {
  const foreign = (type: string, bytes: Uint8Array) =>
    runInNewContext(`new ${type}(bytes)`, {
      bytes: [...bytes],
    }) as Uint8Array
  const r = await verifyEvidence(EVIDENCE, {
    ...PINNED,
    rtmr3Binding: {
      anchor: foreign("Uint8Array", read("anchor.pem")),
      extends: manifest.digests,
    },
  })
  assert.deepEqual(r.rtmr3Extends, manifest.digests)
  const detached = new Uint8Array(read("anchor.pem"))
  structuredClone(detached.buffer, {
    transfer: [detached.buffer],
  })
  for (const anchor of [
    foreign("Uint8Array", new Uint8Array()),
    foreign("Uint16Array", read("anchor.pem")),
    detached,
  ]) {
    await assert.rejects(
      verifyEvidence(EVIDENCE, {
        ...PINNED,
        rtmr3Binding: {
          anchor,
          extends: manifest.digests,
        },
      }),
      code("invalid_request"),
    )
  }
})

test("an RTMR[3] binding pin with a missing or accessor entry is refused", async () => {
  const missing = [...manifest.digests]
  Reflect.deleteProperty(missing, 1)
  const accessor = [...manifest.digests]
  Object.defineProperty(accessor, 1, {
    get: () => manifest.digests[1],
  })
  for (const [name, list] of [
    ["missing", missing],
    ["accessor", accessor],
  ] as const) {
    await assert.rejects(
      verifyEvidence(EVIDENCE, {
        ...PINNED,
        rtmr3Binding: {
          anchor: ANCHOR,
          extends: list,
        },
      }),
      (e: unknown) =>
        code("invalid_request")(e) && (e as Error).message.includes("missing or an accessor"),
      name,
    )
    await assert.rejects(rtmr3Expected(ANCHOR, list), code("invalid_request"), name)
  }
})

test("an RTMR[3] binding pin whose length hides entries is refused", async () => {
  const hidden = (length: number) =>
    new Proxy([...manifest.digests], {
      getOwnPropertyDescriptor: (target, key) =>
        key === "length"
          ? {
              value: length,
              writable: true,
              enumerable: false,
              configurable: false,
            }
          : Reflect.getOwnPropertyDescriptor(target, key),
    })
  for (const [list, message] of [
    [hidden(0), "entry beyond its length 0"],
    [hidden(1.5), "at most"],
    [hidden(-1), "at most"],
  ] as const) {
    await assert.rejects(
      verifyEvidence(EVIDENCE, {
        ...PINNED,
        rtmr3Binding: {
          anchor: ANCHOR,
          extends: list,
        },
      }),
      (e: unknown) => code("invalid_request")(e) && (e as Error).message.includes(message),
      message,
    )
  }
})

test("an RTMR[3] binding pin whose descriptors throw fails with invalid_request", async () => {
  const boom = new Error("trap")
  const list = new Proxy([...manifest.digests], {
    getOwnPropertyDescriptor: () => {
      throw boom
    },
  })
  await assert.rejects(
    verifyEvidence(EVIDENCE, {
      ...PINNED,
      rtmr3Binding: {
        anchor: ANCHOR,
        extends: list,
      },
    }),
    (e: unknown) => code("invalid_request")(e) && (e as Error).cause === boom,
  )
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
      name: "all-zero RTMR[3] anchor digest",
      opts: {
        ...PINNED,
        rtmr3Binding: {
          anchorDigest: "00".repeat(48),
        },
      },
    },
    {
      name: "RTMR[3] anchor digest of an empty file",
      opts: {
        ...PINNED,
        rtmr3Binding: {
          anchorDigest: EMPTY_SHA384,
        },
      },
    },
    {
      name: "all-zero HOSTDATA anchor digest",
      opts: {
        platform: "snp",
        hostDataBinding: {
          anchorDigest: "00".repeat(32),
        },
      },
    },
    {
      name: "HOSTDATA anchor digest of an empty file",
      opts: {
        platform: "snp",
        hostDataBinding: {
          anchorDigest: EMPTY_SHA256,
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
  let calls = 0
  const counting = (() => {
    calls++
    return Promise.reject(new Error("reached the verifier"))
  }) as VerifyHardware
  for (const c of cases) {
    await assert.rejects(
      verifyEvidenceWith(counting, EVIDENCE, c.opts),
      code("invalid_request"),
      c.name,
    )
  }
  assert.equal(calls, 0, "a refused pin never reaches the verifier")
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
  const holding = async (request: HardwareRequest): Promise<HardwareResult> => {
    const { hostDataBinding, ...requirements } = request.requirements as Record<string, unknown>
    sent.push(hostDataBinding)
    const out = await verifyHardware({ ...request, requirements })
    return {
      ...out,
      checks: [...out.checks, "host_data_binding_match"],
    } as HardwareResult
  }
  const r = await verifyEvidenceWith(holding as VerifyHardware, genoa.evidence, {
    ...opts,
    hostDataBinding: {
      anchor: ANCHOR,
    },
  })
  assert.equal(r.ok, true)
  assert.deepEqual(sent, [
    {
      anchor: ANCHOR,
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
test("operatorSeed and extendRegister match the verifier's RTMR[3] replay", async () => {
  assert.equal(operatorSeed(ANCHOR), await rtmr3Expected(ANCHOR, []))
  assert.equal(operatorSeed(ANCHOR), manifest.seed_hex)
  let reg = hexToBytes(manifest.seed_hex)
  for (const [i, d] of manifest.digests.entries()) {
    reg = extendRegister(reg, d)
    assert.equal(bytesToHex(reg), await rtmr3Expected(ANCHOR, manifest.digests.slice(0, i + 1)), d)
  }
  assert.equal(bytesToHex(reg), manifest.expected_rtmr3_hex)
})
