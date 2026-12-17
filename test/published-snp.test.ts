// The published flow on bare SEV-SNP, on the public Genoa report: the family
// below the client, then the client over a chain this test signs. The real
// WASM verifier decides the signature, the VCEK (inline or held), the
// revocation list, the generation, the TCB, the launch measurement and the
// HOST_DATA claim. Two checks are stand-ins, because the fixed report cannot
// satisfy them: the report-data match, and the Trust Authority's HOST_DATA
// match (the report's HOST_DATA is zero).

import { test } from "node:test"
import assert from "node:assert/strict"
import { createHash, generateKeyPairSync, sign, X509Certificate } from "node:crypto"
import { readFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import {
  C8sClient,
  createPublishedClient,
  createPublishedSnpClient,
  type C8sClientOptions,
  type PublishedSnpClientOptions,
  type TdxCollateral,
} from "../src/index.js"
import { C8sVerifyError } from "../src/errors.js"
import { base64ToBytes, base64UrlToBytes, bytesToHex } from "../src/base64.js"
import type { Evidence, SnpEvidence } from "../src/hcl.js"
import type { XWingKeyPair } from "../src/keyagreement.js"
import { readMeasurements, type Measurements } from "../src/measurements.js"
import type { SnpImagePin } from "../src/measurements-snp.js"
import type { State } from "../src/published.js"
import { snpFamily, UNMEASURED_HISTORY } from "../src/published-snp.js"
import type { CAEvidence } from "../src/ta-evidence.js"
import {
  injectVerifiers,
  verifiersOf,
  verifyEvidenceWith,
  type EvidenceResult,
  type SnpMinTcb,
  type Verifiers,
  type VerifyEvidenceOptions,
} from "../src/verify.js"
import { collateralNeeded, verifyEnvelope } from "../src/wasm-loader.js"
import { DEMO_MEASUREMENTS } from "../demo/config.js"
import { buildBundle, buildLBBundle, loadFixtures } from "./helpers.js"
import { OCT_2026, pinClock, snpCrl } from "./collateral.js"
import { encodeMatchedWorkload, extension, mintLeaf, OID_15_DER } from "./mint-cert.js"

pinClock(OCT_2026)

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const CAPTURE = (
  JSON.parse(readFileSync(join(ROOT, "demo", "fixtures", "snp-evidence-genoa.json"), "utf8")) as {
    evidence: SnpEvidence
  }
).evidence
const VCEK_URL =
  "https://kdsintf.amd.com/vcek/v1/Genoa/b5f9a4c8280e63c97d288db6648577dc2b848884aa682d7a227ba40e50deb2b0d112b599d87aaccda78d06f4254b1e81c4d953ef3c699db39d4e06013e9fa4ce?blSPL=10&teeSPL=00&snpSPL=27&ucodeSPL=27"
const M = DEMO_MEASUREMENTS[0]
const OTHER = "ab".repeat(48)
const ZERO = "00".repeat(32)
const TA_LAUNCH = "workloads: '{}'\n"
const REPORT_TCB: SnpMinTcb = {
  bootloader: 10,
  tee: 0,
  snp: 27,
  microcode: 27,
}
const ROUTER: VerifyEvidenceOptions = {
  snpCrl: snpCrl("genoa"),
  minTcb: REPORT_TCB,
}
const sha256hex = (s: string) => createHash("sha256").update(s).digest("hex")

/** A measurements document of `tee` naming `entries`. */
const doc = (tee: string, ...entries: Record<string, unknown>[]): Measurements =>
  readMeasurements(
    JSON.stringify({
      schema_version: "2",
      tee,
      measurements: entries.map((entry, i) => ({
        name: `image-${i}`,
        ...entry,
      })),
    }),
    "t",
  )
/** A SEV-SNP document of [measurement, launch_file_digest] entries. */
const snp = (...entries: [string, string?][]) =>
  doc(
    "sev-snp",
    ...entries.map(([measurement, launch_file_digest]) => ({ measurement, launch_file_digest })),
  )
const TA_IMAGES = snp([M])

/** HOST_DATA and report data (hex) the stand-in's reports carry. */
interface Carried {
  hostData: Set<string>
  reportData: Set<string>
}

/**
 * The WASM verifier, deciding the report-data and HOST_DATA matches the
 * report cannot satisfy against what `carried` says the reports carry.
 */
function standIn(carried: Carried): Verifiers {
  const holds = (values: Set<string>, param: unknown) =>
    param === undefined ? null : values.has(bytesToHex(base64ToBytes(param as string)))
  return {
    collateralNeeded,
    async verify(envelope, policiesJson, collateral) {
      const policies = JSON.parse(policiesJson) as Record<string, Record<string, unknown>>
      const [platform] = Object.keys(policies)
      const { report_data, host_data, ...params } = policies[platform]
      const only = {
        [platform]: params,
      }
      const out = JSON.parse(await verifyEnvelope(envelope, JSON.stringify(only), collateral))
      out.report_data_match = holds(carried.reportData, report_data)
      out.host_data_match = holds(carried.hostData, host_data)
      return JSON.stringify(out)
    },
  }
}

/** The family-level Trust Authority's: HOST_DATA of TA_LAUNCH, and the report data verifyTA passes. */
const STAND_IN = standIn({
  hostData: new Set([sha256hex(TA_LAUNCH)]),
  reportData: new Set(["00".repeat(64)]),
})

/** Verify the Trust Authority's evidence as the shared flow does, on a chain accepting one build. */
async function verifyTA(
  taImages = TA_IMAGES,
  router = ROUTER,
  evidence: unknown = {
    platform: "snp",
    evidence: CAPTURE,
  },
  accepted = doc("sev-snp", {
    measurement: M,
    launch_file: TA_LAUNCH,
  }),
) {
  const family = snpFamily(taImages.images as SnpImagePin[], ROUTER)
  const check = family.trustAuthority({ accepted } as State)
  await check(STAND_IN, evidence as CAEvidence, new Uint8Array(64), router)
}

const is = (code: string, cause?: string) => (e: unknown) =>
  e instanceof C8sVerifyError &&
  e.code === code &&
  (cause === undefined || (e.cause as C8sVerifyError | undefined)?.code === cause)

test("the Trust Authority verifies on an accepted build its images name, in one call", async () => {
  await verifyTA()
  await verifyTA(snp([M, sha256hex(TA_LAUNCH)]))
  const below = {
    ...ROUTER,
    minTcb: {
      ...REPORT_TCB,
      snp: 28,
    },
  }
  const azure = {
    platform: "az-snp",
    evidence: CAPTURE,
  }
  const cases: [string, () => Promise<void>, (e: unknown) => boolean][] = [
    ["another image", () => verifyTA(snp([OTHER])), is("published_denied")],
    ["another launch file", () => verifyTA(snp([M, ZERO])), is("published_denied")],
    [
      "a TCB below the floor",
      () => verifyTA(TA_IMAGES, below),
      is("published_denied", "tcb_denied"),
    ],
    [
      "another generation",
      () =>
        verifyTA(TA_IMAGES, {
          ...ROUTER,
          generation: "milan",
        }),
      is("published_denied"),
    ],
    ["an az-snp envelope", () => verifyTA(TA_IMAGES, ROUTER, azure), is("published_denied")],
    [
      "a TDX build",
      () =>
        verifyTA(
          TA_IMAGES,
          ROUTER,
          undefined,
          doc("tdx", {
            mrtd: M,
          }),
        ),
      is("unsupported"),
    ],
  ]
  for (const [name, refused, check] of cases) {
    await assert.rejects(refused(), check, name)
  }
})

test("chainless Trust Authority evidence verifies on a held VCEK, and names the one it lacks", async () => {
  const chainless = {
    attestation_report: CAPTURE.attestation_report,
    cert_chain: null,
  }
  const evidence = {
    platform: "snp",
    evidence: chainless,
  }
  await assert.rejects(verifyTA(TA_IMAGES, ROUTER, evidence), (e: unknown) => {
    assert.ok(is("collateral_required")(e), String(e))
    assert.match((e as Error).message, /^the Trust Authority's evidence: /)
    assert.deepEqual((e as C8sVerifyError).details.missing, [VCEK_URL])
    return true
  })
  const snpVceks = {
    [VCEK_URL]: base64ToBytes(CAPTURE.cert_chain!.vcek),
  }
  await verifyTA(TA_IMAGES, { ...ROUTER, snpVceks }, evidence)
})

test("the router check pins the nodes' measurements, and requires one entry in full", async () => {
  const options = {
    platform: "snp",
    measurements: [M],
    snpCrl: snpCrl("genoa"),
  }
  const verified = await verifyEvidenceWith(verifiersOf({}), CAPTURE, options)
  const family = snpFamily([], ROUTER)
  const check = (nodes: Measurements) => family.routerCheck(nodes, [`sha256:${ZERO}`])
  const crossed = check(snp([M, sha256hex("x")], [OTHER, ZERO]))
  assert.deepEqual(crossed.pins, {
    measurements: [M, OTHER],
  })
  assert.throws(() => crossed.check(verified), is("init_data_denied"))
  const paired = check(snp([M, ZERO])).check(verified)
  assert.equal(paired.verdict, "partial")
  assert.deepEqual(paired.notProven, [UNMEASURED_HISTORY])
  const unclaimed: EvidenceResult = {
    ...verified,
    claims: {
      launch_digest: M,
    },
  }
  assert.throws(
    () => check(snp([M, ZERO])).check(unclaimed),
    (e: unknown) => is("init_data_denied")(e) && String(e).includes("no usable launch measurement"),
  )
  for (const [field, value] of [
    ["launch_file", "f"],
    ["approver_key", "-----BEGIN PUBLIC KEY-----\n"],
  ]) {
    const claims = {
      ...verified.claims,
      init_data: sha256hex(value),
    }
    const bound = check(
      doc("sev-snp", {
        measurement: M,
        [field]: value,
      }),
    )
    assert.equal(bound.check({ ...verified, claims }).ok, true, field)
  }
  assert.throws(
    () =>
      check(
        doc("tdx", {
          mrtd: M,
          launch_file_digest: M,
        }),
      ),
    is("unsupported"),
  )
})

const ALLOWLIST = readFileSync(join(ROOT, "test", "fixtures", "ta-allowlist.json"), "utf8")
const SEED = `workloads: ${JSON.stringify(ALLOWLIST)}\n`
const PREFIX = "https://router.test/.well-known/c8s"
const TDX_QUOTE = (
  JSON.parse(
    readFileSync(join(ROOT, "test", "fixtures", "c8s-verify-v1", "tdx-bundle.json"), "utf8"),
  ) as { evidence: Evidence }
).evidence
const json = (tee: string, ...entries: Record<string, unknown>[]) =>
  JSON.stringify({
    schema_version: "2",
    tee,
    measurements: entries.map((entry, i) => ({
      name: `image-${i}`,
      ...entry,
    })),
  })

/** What the test cluster serves; a test changes it before the client reads it. */
interface Served {
  taEvidence: SnpEvidence
  evidence: Evidence
  platform: string
  allowlist: string
}

/** A cluster the test signs: a SEV-SNP Trust Authority build and nodes entry, on the Genoa report. */
async function snpCluster(
  nodes = json("sev-snp", {
    measurement: M,
    launch_file_digest: ZERO,
  }),
) {
  const { meshCaPem, caDer, caKeyPem } = await loadFixtures()
  const pair = () =>
    generateKeyPairSync("ec", {
      namedCurve: "P-256",
    })
  const spki = {
    type: "spki",
    format: "pem",
  } as const
  const operator = pair()
  const entries: { body: string; sig: string }[] = []
  const hashes: string[] = []
  const add = (type: string, payload: unknown) => {
    const prev = hashes.at(-1) ?? "0".repeat(64)
    const seq = entries.length
    const body = Buffer.from(
      JSON.stringify({
        v: 1,
        cluster: "syn",
        seq,
        prev,
        type,
        payload,
      }),
    )
    const signed = Buffer.concat([Buffer.from("c8s-cds-chain-sign-v1\0"), body])
    const sig = sign("sha256", signed, operator.privateKey).toString("base64")
    entries.push({
      body: body.toString("base64"),
      sig,
    })
    const entry = Buffer.concat([Buffer.from("c8s-cds-chain-entry-v1\0"), body])
    hashes.push(createHash("sha256").update(entry).digest("hex"))
  }
  const accepted = json("sev-snp", {
    measurement: M,
    launch_file: SEED,
  })
  add("genesis", {
    endpoints: ["ta.test:8443"],
    members: [pair().publicKey.export(spki)],
    operator_keys: operator.publicKey.export(spki),
    ca_key: new X509Certificate(meshCaPem).publicKey.export(spki),
    accepted: [
      {
        measurements: accepted,
        version: "v1.0.0",
      },
    ],
  })
  add("nodes", { nodes })
  add("routes", {
    manifest: Buffer.from("m1").toString("base64"),
    token: "t",
  })
  const served: Served = {
    taEvidence: CAPTURE,
    evidence: CAPTURE,
    platform: "snp",
    allowlist: ALLOWLIST,
  }
  const head = () => ({
    seq: entries.length - 1,
    hash: hashes.at(-1),
  })
  const leaf = () => {
    const name = Object.keys(JSON.parse(served.allowlist).workloads)[0]
    const digest = createHash("sha256").update(served.allowlist).digest()
    const stamp = extension(OID_15_DER, encodeMatchedWorkload(name, "1", digest))
    return mintLeaf(caDer, caKeyPem, {
      extensions: [stamp],
    })
  }
  const carried: Carried = {
    hostData: new Set([sha256hex(SEED)]),
    reportData: new Set(),
  }
  const caSpki = new X509Certificate(meshCaPem).publicKey.export({
    type: "spki",
    format: "der",
  })
  const u64 = (n: number) => {
    const out = Buffer.alloc(8)
    out.writeBigUInt64BE(BigInt(n))
    return out
  }
  // The report data the client computes for the Trust Authority, by the published layout.
  const taReportData = (issuedAt: number) =>
    createHash("sha384")
      .update(Buffer.from("c8s-mesh-ca/v1\0\x03syn"))
      .update(createHash("sha256").update(caSpki).digest())
      .update(Buffer.from(hashes[0], "hex"))
      .update(u64(entries.length - 1))
      .update(Buffer.from(hashes.at(-1)!, "hex"))
      .update(u64(issuedAt))
      .digest("hex")
  const caEvidence = () => {
    const envelope = JSON.stringify({
      platform: "snp",
      evidence: served.taEvidence,
    })
    const issuedAt = Math.floor(Date.now() / 1000)
    carried.reportData.add(taReportData(issuedAt))
    return {
      cluster: "syn",
      ca_cert: meshCaPem,
      genesis: hashes[0],
      head: head(),
      issued_at: issuedAt,
      evidence: Buffer.from(envelope).toString("base64"),
    }
  }
  const bundle = async (url: string, init?: RequestInit) => {
    const routeDigest = createHash("sha256").update("m1").digest()
    const { evidence, platform } = served
    if (url.startsWith("/attest-lb?nonce=")) {
      const nonce = base64UrlToBytes(url.slice("/attest-lb?nonce=".length))
      const lb = await buildLBBundle(nonce, new Uint8Array(32), {
        evidence,
        platform,
        routeDigest,
        leaf: leaf(),
      })
      carried.reportData.add(bytesToHex(lb.transcript))
      return lb.bundle
    }
    const { nonce, xwing_ek } = JSON.parse(init?.body as string) as Record<string, string>
    const clientKeyPair = {
      ek: base64UrlToBytes(xwing_ek),
    } as XWingKeyPair
    const opts = {
      evidence,
      platform,
      routeDigest,
      leaf: leaf(),
      clientKeyPair,
    }
    const built = await buildBundle(base64UrlToBytes(nonce), opts)
    carried.reportData.add(bytesToHex(built.transcript))
    return built.bundle
  }
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = (input as string).slice(PREFIX.length)
    const from = /^\/log\?from=(\d+)$/.exec(url)?.[1]
    if (from !== undefined) {
      const page = entries.slice(Number(from), Number(from) + 32)
      return Response.json({
        entries: page,
        head: {
          v: 1,
          cluster: "syn",
          ...head(),
        },
      })
    }
    return Response.json(url === "/ca-evidence" ? caEvidence() : await bundle(url, init))
  }) as typeof globalThis.fetch
  return {
    served,
    fetch,
    verifiers: standIn(carried),
    operatorPem: operator.publicKey.export(spki).toString(),
  }
}

type Cluster = Awaited<ReturnType<typeof snpCluster>>

function snpClient(c: Cluster, options: Partial<PublishedSnpClientOptions> = {}): C8sClient {
  const client = createPublishedSnpClient({
    baseUrl: "https://router.test",
    taImages: json("sev-snp", {
      measurement: M,
    }),
    operatorKeys: c.operatorPem,
    fetch: c.fetch,
    snpCrl: snpCrl("genoa"),
    minTcb: REPORT_TCB,
    ...options,
  })
  return injectVerifiers(client, c.verifiers)
}

test("a SEV-SNP client connects and attests the leaf only as partial: the policy history is not measured", async () => {
  const c = await snpCluster()
  const partial = snpClient(c, {
    allowPartial: true,
  })
  const { attestation } = await partial.connect()
  for (const result of [attestation, await partial.attestLB()]) {
    assert.equal(result.platform, "snp")
    assert.equal(result.verdict, "partial")
    assert.deepEqual(result.notProven, [UNMEASURED_HISTORY])
    assert.equal(result.measuredPolicies, undefined)
  }
  // The kept Trust Authority evidence is not verified again: the router meets the floor alone.
  partial.policy.minTcb = {
    ...REPORT_TCB,
    microcode: 28,
  }
  await assert.rejects(partial.connect(), is("tcb_denied"))
  await assert.rejects(snpClient(c).connect(), is("policy_history_unproven"))
  await assert.rejects(snpClient(c).attestLB(), is("policy_history_unproven"))
})

test("a SEV-SNP client verifies chainless evidence on held VCEKs, and names the one it lacks", async () => {
  const c = await snpCluster()
  c.served.taEvidence = c.served.evidence = {
    ...CAPTURE,
    cert_chain: null,
  }
  await assert.rejects(
    snpClient(c, {
      allowPartial: true,
    }).connect(),
    (e: unknown) => {
      assert.ok(is("collateral_required")(e), String(e))
      assert.deepEqual((e as C8sVerifyError).details.missing, [VCEK_URL])
      return true
    },
  )
  const snpVceks = {
    [VCEK_URL]: base64ToBytes(CAPTURE.cert_chain!.vcek),
  }
  const { attestation } = await snpClient(c, {
    allowPartial: true,
    snpVceks,
  }).connect()
  assert.equal(attestation.verdict, "partial")
})

test("a SEV-SNP client refuses another node image, another family's bundle and a stale leaf", async () => {
  const other = await snpCluster(
    json("sev-snp", {
      measurement: OTHER,
      launch_file_digest: ZERO,
    }),
  )
  await assert.rejects(
    snpClient(other, {
      allowPartial: true,
    }).connect(),
    is("measurement_denied"),
  )
  const c = await snpCluster()
  c.served.platform = "tdx"
  c.served.evidence = TDX_QUOTE
  await assert.rejects(
    snpClient(c, {
      allowPartial: true,
    }).connect(),
    is("verification_failed"),
  )
  c.served.platform = "snp"
  c.served.evidence = CAPTURE
  const policy = JSON.parse(ALLOWLIST) as { workloads: Record<string, unknown> }
  const [name, workload] = Object.entries(policy.workloads)[0]
  const workloads = {
    ...policy.workloads,
    [`${name}-other`]: workload,
  }
  c.served.allowlist = JSON.stringify({ ...policy, workloads })
  await assert.rejects(
    snpClient(c, {
      allowPartial: true,
    }).connect(),
    is("allowlist_denied"),
  )
})

test("the published factories each take one family, and a SEV-SNP client requires its floor and revocation list", async () => {
  const c = await snpCluster()
  const tdx = json("tdx", {
    mrtd: M,
  })
  const names = (factory: string) => (e: unknown) =>
    is("unsupported")(e) && (e as Error).message.includes(factory)
  assert.throws(
    () =>
      snpClient(c, {
        taImages: tdx,
      }),
    names("createPublishedClient"),
  )
  const snp = {
    baseUrl: PREFIX,
    taImages: json("sev-snp", {
      measurement: M,
    }),
    operatorKeys: c.operatorPem,
  }
  assert.throws(() => createPublishedClient(snp), names("createPublishedSnpClient"))
  const floorless = {
    ...snp,
    snpCrl: snpCrl("genoa"),
  }
  // @ts-expect-error A SEV-SNP published client requires minTcb.
  assert.throws(() => createPublishedSnpClient(floorless), is("invalid_request"))
  assert.throws(
    () =>
      new C8sClient({
        ...snp,
        minTcb: REPORT_TCB,
      }),
    is("invalid_request"),
  )
  const options = {
    ...floorless,
    minTcb: REPORT_TCB,
  }
  assert.throws(
    () =>
      createPublishedSnpClient({
        ...options,
        // @ts-expect-error A SEV-SNP published client takes no TDX collateral.
        tdxTcbStatuses: ["UpToDate"],
      }),
    is("invalid_request"),
  )
  assert.throws(
    () =>
      createPublishedSnpClient({
        ...options,
        // @ts-expect-error A SEV-SNP published client takes no taCollateral.
        taCollateral: {},
      }),
    is("invalid_request"),
  )
})

test("the Trust Authority's launch file decides its HOST_DATA, and taImages may pin it", async () => {
  const otherFile = doc("sev-snp", {
    measurement: M,
    launch_file: "workloads: '[]'\n",
  })
  await assert.rejects(
    verifyTA(TA_IMAGES, ROUTER, undefined, otherFile),
    is("published_denied", "init_data_denied"),
  )
  // The same document as taImages pins a launch file no accepted build runs.
  await assert.rejects(verifyTA(otherFile), (e: unknown) => {
    assert.ok(is("published_denied")(e), String(e))
    assert.match((e as Error).message, /no Trust Authority build the chain accepts/)
    return true
  })
})

test("a SEV-SNP client built directly refuses TDX options and the pins the chain derives", async () => {
  const c = await snpCluster()
  const options = {
    baseUrl: PREFIX,
    taImages: json("sev-snp", {
      measurement: M,
    }),
    operatorKeys: c.operatorPem,
    snpCrl: snpCrl("genoa"),
    minTcb: REPORT_TCB,
  }
  const refused: Partial<C8sClientOptions>[] = [
    {
      platform: "tdx",
    },
    {
      tdxCollateral: {} as TdxCollateral,
    },
    {
      initDataHash: ZERO,
    },
    {
      hostDataBinding: {
        anchorDigest: ZERO,
      },
    },
  ]
  for (const extra of refused) {
    assert.throws(
      () => new C8sClient({ ...options, ...extra }),
      is("invalid_request"),
      Object.keys(extra)[0],
    )
  }
})

test("a SEV-SNP client takes snpCrl or snpVlekCrl, and refuses neither", async () => {
  const c = await snpCluster()
  const options = {
    baseUrl: PREFIX,
    taImages: json("sev-snp", {
      measurement: M,
    }),
    operatorKeys: c.operatorPem,
    minTcb: REPORT_TCB,
  }
  const vlek = createPublishedSnpClient({
    ...options,
    snpVlekCrl: snpCrl("genoa"),
  })
  assert.ok(vlek instanceof C8sClient)
  // @ts-expect-error A SEV-SNP published client requires snpCrl or snpVlekCrl.
  assert.throws(() => createPublishedSnpClient(options), is("invalid_request"))
})

test("an SEV-SNP family pins platform snp and requires its own collateral", () => {
  const refused = [
    {
      snpCrl: ROUTER.snpCrl,
    },
    {
      minTcb: REPORT_TCB,
    },
    {
      ...ROUTER,
      platform: "az-snp",
    },
    {
      ...ROUTER,
      taCollateral: {},
    },
  ]
  for (const options of refused) {
    assert.throws(() => snpFamily([], options), is("invalid_request"), JSON.stringify(options))
  }
  assert.equal(snpFamily([], ROUTER).platform, "snp")
  const vlekOnly = {
    minTcb: REPORT_TCB,
    snpVlekCrl: ROUTER.snpCrl,
  }
  assert.equal(snpFamily([], vlekOnly).platform, "snp")
})
