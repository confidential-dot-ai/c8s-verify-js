// Shared test helpers: load fixtures and build attestation bundles the way the
// mock LB does, so verification tests can run without an HTTP server.

import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { generateXWingKeyPair, xwingEncapsulate, type XWingKeyPair } from "../src/keyagreement.js"
import {
  bytesToBase64Url,
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  hexToBytes,
} from "../src/base64.js"
import { DEMO_ROUTE_DIGEST } from "../demo/config.js"
import {
  verifyHardware,
  type HardwareRequest,
  type HardwareResult,
  type VerifyHardware,
} from "@confidential.ai/attestation-js"
import type { AttestationBundle, Verifiers } from "../src/verify.js"
import { collateralNeeded, verifyEnvelope } from "../src/wasm-loader.js"
import type { Evidence } from "../src/hcl.js"
import { decodePEM } from "../src/pem.js"
import { mintIdentityProof, mintLBIdentityProof } from "./mint-identity.js"

// Run from source via tsx (see package.json); this file lives at test/, so the
// repo root is one directory up (test/ -> repo root).
const FIX = join(dirname(fileURLToPath(import.meta.url)), "..", "demo", "fixtures")

export interface Fixtures {
  snpEvidence: Evidence
  meshCaPem: string
  caKeyPem: string
  leafPem: string
  leafKeyPem: string
  leafDer: Uint8Array
  caDer: Uint8Array
}

let fixturesPromise: Promise<Fixtures> | undefined

/**
 * Load the recorded fixtures once per process; the files are immutable and
 * every consumer either treats them as read-only or deep-clones before
 * mutating (see buildBundle). A failed load clears the cache so the next
 * caller retries instead of replaying a stale rejection.
 */
export function loadFixtures(): Promise<Fixtures> {
  fixturesPromise ??= (async () => {
    const [evidenceJson, meshCaPem, caKeyPem, leafPem, leafKeyPem] = await Promise.all([
      readFile(join(FIX, "snp-evidence-genoa.json"), "utf8"),
      readFile(join(FIX, "mesh-ca.crt"), "utf8"),
      readFile(join(FIX, "mesh-ca.key"), "utf8"),
      readFile(join(FIX, "ta-leaf.crt"), "utf8"),
      readFile(join(FIX, "ta-leaf.key"), "utf8"),
    ])
    const evidence = JSON.parse(evidenceJson)
    return {
      snpEvidence: (evidence.evidence ?? evidence) as Evidence,
      meshCaPem,
      caKeyPem,
      leafPem,
      leafKeyPem,
      leafDer: decodePEM(leafPem, "CERTIFICATE")[0],
      caDer: decodePEM(meshCaPem, "CERTIFICATE")[0],
    }
  })().catch((e: unknown) => {
    fixturesPromise = undefined
    throw e
  })
  return fixturesPromise
}

/** The route digest {@link buildBundle} commits unless told otherwise. */
export const TEST_ROUTE_DIGEST = hexToBytes(DEMO_ROUTE_DIGEST)

export interface BuiltBundle {
  bundle: AttestationBundle
  /** The client keypair whose ek the bundle echoes. */
  clientKeyPair: XWingKeyPair
  /** The shared secret the server derived when encapsulating. */
  serverSharedSecret: Uint8Array
  sessionId: Uint8Array
  meshCaPem: string
  transcript: Uint8Array
}

/**
 * Build an attestation bundle for a client-first exchange bound to `nonce`,
 * mirroring the mock LB: generate the client keypair (unless given),
 * encapsulate to it, mint a session id, and commit everything in the
 * transcript. `opts.leaf` substitutes a different mesh leaf (e.g. one minted
 * with a matched-workload stamp via mint-cert.ts) for the fixture leaf; the
 * identity proof is minted with its key so the bundle stays internally
 * consistent. `opts.ca` likewise substitutes the mesh CA the proof commits and
 * the chain serves.
 */
export async function buildBundle(
  nonce: Uint8Array,
  opts: {
    tamperReport?: boolean
    leaf?: { leafPem: string; leafKeyPem: string }
    ca?: { pem: string; der: Uint8Array }
    evidence?: Evidence
    platform?: string
    clientKeyPair?: XWingKeyPair
    // frontDoorMode is the mode the response advertises (default "ta");
    // transcriptFrontDoorMode overrides what the proof/evidence commit, so a
    // test can serve a bundle whose advertised and committed modes disagree.
    frontDoorMode?: string
    transcriptFrontDoorMode?: string
    // routeDigest is the digest the transcript commits (default TEST_ROUTE_DIGEST).
    routeDigest?: Uint8Array
  } = {},
): Promise<BuiltBundle> {
  const fixtures = await loadFixtures()
  const { snpEvidence } = fixtures
  const meshCaPem = opts.ca?.pem ?? fixtures.meshCaPem
  const caDer = opts.ca?.der ?? fixtures.caDer
  const leafPem = opts.leaf?.leafPem ?? fixtures.leafPem
  const leafKeyPem = opts.leaf?.leafKeyPem ?? fixtures.leafKeyPem
  const leafDer = opts.leaf ? decodePEM(leafPem, "CERTIFICATE")[0] : fixtures.leafDer
  const clientKeyPair = opts.clientKeyPair ?? (await generateXWingKeyPair())
  const { ct, sharedSecret } = await xwingEncapsulate(clientKeyPair.ek)
  const sessionId = crypto.getRandomValues(new Uint8Array(16))

  const evidence = JSON.parse(JSON.stringify(opts.evidence ?? snpEvidence))
  if (opts.tamperReport) {
    const rep = base64ToBytes(evidence.attestation_report)
    rep[200] ^= 0x01
    evidence.attestation_report = bytesToBase64(rep)
  }

  const frontDoorMode = opts.frontDoorMode ?? "ta"
  const minted = await mintIdentityProof(
    opts.transcriptFrontDoorMode ?? frontDoorMode,
    clientKeyPair.ek,
    ct,
    sessionId,
    nonce,
    leafDer,
    caDer,
    opts.routeDigest ?? TEST_ROUTE_DIGEST,
    leafKeyPem,
  )
  const bundle: AttestationBundle = {
    ...minted.bundleFields,
    front_door_mode: frontDoorMode,
    platform: opts.platform ?? "snp",
    generation: "genoa",
    nonce: bytesToBase64Url(nonce),
    evidence,
    ta_cert_pem: leafPem.trim() + "\n" + meshCaPem.trim() + "\n",
    xwing_ek: bytesToBase64Url(clientKeyPair.ek),
    xwing_ct: bytesToBase64Url(ct),
    session_id: bytesToBase64Url(sessionId),
  }
  return {
    bundle,
    clientKeyPair,
    serverSharedSecret: sharedSecret,
    sessionId,
    meshCaPem,
    transcript: minted.transcript,
  }
}

/**
 * Build an attest-lb bundle bound to `nonce`, mirroring ta-attest's
 * handleAttestLB: the transcript commits `servingLeafSha256` (the leaf nginx
 * presents) where attest-pq commits the key exchange. `signedServingLeafSha256`
 * overrides what the proof signs, so a test can serve a bundle naming another
 * leaf than the one its transcript commits.
 */
export async function buildLBBundle(
  nonce: Uint8Array,
  servingLeafSha256: Uint8Array,
  opts: {
    evidence?: Evidence
    platform?: string
    frontDoorMode?: string
    signedServingLeafSha256?: Uint8Array
    routeDigest?: Uint8Array
  } = {},
): Promise<{ bundle: AttestationBundle; meshCaPem: string }> {
  const fixtures = await loadFixtures()
  const frontDoorMode = opts.frontDoorMode ?? "acme"
  const minted = await mintLBIdentityProof(
    frontDoorMode,
    nonce,
    opts.signedServingLeafSha256 ?? servingLeafSha256,
    fixtures.leafDer,
    fixtures.caDer,
    opts.routeDigest ?? TEST_ROUTE_DIGEST,
    fixtures.leafKeyPem,
  )
  const bundle: AttestationBundle = {
    ...minted.bundleFields,
    platform: opts.platform ?? "snp",
    generation: "genoa",
    nonce: bytesToBase64Url(nonce),
    evidence: JSON.parse(JSON.stringify(opts.evidence ?? fixtures.snpEvidence)) as Evidence,
    ta_cert_pem: fixtures.leafPem.trim() + "\n" + fixtures.meshCaPem.trim() + "\n",
    serving_leaf_sha256: bytesToBase64Url(servingLeafSha256),
  }
  return {
    bundle,
    meshCaPem: fixtures.meshCaPem,
  }
}

/** How {@link quoting} reports the checks it stands in for. */
export interface Quoted {
  /** RTMR[3] the quote reports, given the pinned value (hex) if any. */
  rtmr3: (pin?: string) => string
  /** The init-data comparison, when pinned; default true. */
  initDataMatch?: boolean | null
}

/**
 * The WASM verifier over a real TDX quote that reports RTMR[3] as
 * `q.rtmr3` and the freshness and init-data checks as `q` says, for a node
 * that measures policies or binds a live nonce. It returns its verdict even
 * when a check it reports broke, as a faulty verifier build would.
 */
export function quoting(q: Quoted): Verifiers {
  return {
    collateralNeeded,
    async verify(envelope, policiesJson, collateral) {
      const policies = JSON.parse(policiesJson) as Record<string, Record<string, unknown>>
      const [platform] = Object.keys(policies)
      const { report_data, init_data, rtmr3, ...params } = policies[platform]
      const out = JSON.parse(
        await verifyEnvelope(
          envelope,
          JSON.stringify({
            [platform]: params,
          }),
          collateral,
        ),
      )
      const pin =
        rtmr3 === undefined ? undefined : bytesToHex(base64ToBytes((rtmr3 as string[])[0]))
      const got = q.rtmr3(pin)
      out.claims.platform_data.rtmr_3 = got
      out.rtmr_match[3] = pin === undefined ? null : pin === got
      out.report_data_match = report_data === undefined ? null : true
      if (init_data !== undefined) {
        out.init_data_match = "initDataMatch" in q ? q.initDataMatch : true
      }
      return JSON.stringify(out)
    },
  }
}

/**
 * The hardware verifier over a real TDX quote that reports RTMR[3] as
 * `q.rtmr3` and the freshness and init-data checks as `q` says, for a node
 * that measures policies or binds a live nonce, binding the challenge as the
 * verifier would. It resolves even when a check it stands in for broke,
 * leaving that check unlisted, as a faulty verifier build would.
 */
export function quotingHardware(q: Quoted): VerifyHardware {
  const verify = async (request: HardwareRequest): Promise<HardwareResult> => {
    const { challenge, initDataHash, rtmr3, ...requirements } = request.requirements as Record<
      string,
      unknown
    >
    const result = await verifyHardware({ ...request, requirements })
    const pin = rtmr3 as string | undefined
    const got = q.rtmr3(pin)
    const initDataMatch = "initDataMatch" in q ? q.initDataMatch : true
    const checks: string[] = [...result.checks]
    if (pin !== undefined && pin === got) {
      checks.push("rtmr_match[3]")
    }
    if (challenge !== undefined) {
      checks.push("report_data_match")
    }
    if (initDataHash !== undefined && initDataMatch === true) {
      checks.push("init_data_match")
    }
    const platformData = {
      ...result.claims.platformData,
      rtmr_3: got,
    }
    const azure = request.platform === "az-snp" || request.platform === "az-tdx"
    const binding =
      challenge === undefined
        ? {}
        : {
            challengeBinding: azure ? "tpm_nonce" : "report_data",
          }
    return {
      ...result,
      ...binding,
      checks,
      claims: { ...result.claims, platformData },
    } as HardwareResult
  }
  return verify as VerifyHardware
}
