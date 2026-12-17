// The published flow on bare SEV-SNP: the Trust Authority and the nodes are
// pinned by their launch measurement and the HOST_DATA their launch binding
// sets, the SHA-256 of the launch file or approver key, or the digest itself.

import { sha256 } from "@noble/hashes/sha2.js"
import { bytesToHex, utf8ToBytes } from "./base64.js"
import { C8sVerifyError, fail } from "./errors.js"
import type { Measurements } from "./measurements.js"
import { snpImages, type SnpImagePin } from "./measurements-snp.js"
import type { PublishedFamily, RouterCheck, SnpTAImage, State } from "./published.js"
import { denied } from "./published-wire.js"
import type { CAEvidence } from "./ta-evidence.js"
import {
  verifyEvidenceWith,
  type EvidenceResult,
  type Verifiers,
  type VerifyEvidenceOptions,
} from "./verify.js"

/** The client options the SEV-SNP family reads at construction. */
export interface SnpFamilyOptions {
  platform?: string
  taCollateral?: unknown
  snpCrl?: Uint8Array
  snpVlekCrl?: Uint8Array
  minTcb?: unknown
  initDataHash?: unknown
  hostDataBinding?: unknown
}

/** The router check's pins from a SEV-SNP nodes entry. */
export interface SnpRouterPins {
  measurements: string[]
}

/** A node entry as the router's verified report must show it. */
interface NodeLaunch {
  measurement: string
  hostData: string
}

export const UNMEASURED_HISTORY =
  "runtime policy history is not measured on SEV-SNP: only the leaf's current allowlist stamp was checked"
const MEASUREMENT = /^[0-9a-f]{96}$/
const HOST_DATA = /^[0-9a-f]{64}$/

/** The published flow on bare SEV-SNP, over the Trust Authority images the caller accepts. */
export function snpFamily(
  taImages: SnpImagePin[],
  options: SnpFamilyOptions,
): PublishedFamily<SnpRouterPins> {
  requireSnpOptions(options)
  return {
    platform: "snp",
    trustAuthority: (state) => {
      const accepted = acceptedTAImages(state, taImages)
      return (verifiers, ...evidence) => verifyTAEvidence(verifiers, accepted, ...evidence)
    },
    routerCheck: (nodes) => nodesCheck(nodes),
  }
}

function requireSnpOptions(options: SnpFamilyOptions): void {
  if (options.platform !== undefined && options.platform !== "snp") {
    fail("invalid_request", `a SEV-SNP published client pins platform snp, not ${options.platform}`)
  }
  const given = (["taCollateral", "initDataHash", "hostDataBinding"] as const).filter(
    (name) => options[name] !== undefined,
  )
  if (given.length > 0) {
    fail("invalid_request", `a SEV-SNP published client takes no ${given.join(", ")}`)
  }
  if (options.minTcb === undefined) {
    fail("invalid_request", "a SEV-SNP published client requires minTcb")
  }
  if (options.snpCrl === undefined && options.snpVlekCrl === undefined) {
    fail("invalid_request", "a SEV-SNP published client requires snpCrl or snpVlekCrl")
  }
}

/**
 * The accepted Trust Authority builds whose launch measurement is one of
 * taImages, and whose launch file agrees where taImages pins one.
 */
function acceptedTAImages(state: State, taImages: SnpImagePin[]): SnpTAImage[] {
  const same = (build: SnpTAImage, image: SnpImagePin) =>
    build.measurement === image.measurement &&
    (image.launchFile === undefined || image.launchFile === build.launchFile) &&
    (image.launchFileDigest === undefined || image.launchFileDigest === sha256Hex(build.launchFile))
  const accepted = snpImages(state.accepted, "the chain's accepted builds").filter((b) =>
    taImages.some((image) => same(b, image)),
  )
  if (accepted.length === 0) {
    denied("no Trust Authority build the chain accepts runs an image taImages names")
  }
  return accepted
}

/**
 * Require the evidence to be bare SEV-SNP and to verify, binding reportData,
 * with the launch measurement of one accepted build and HOST_DATA their
 * shared launch file's.
 */
async function verifyTAEvidence(
  verifiers: Verifiers,
  accepted: SnpTAImage[],
  e: CAEvidence,
  reportData: Uint8Array,
  router: VerifyEvidenceOptions,
): Promise<void> {
  if (e.platform !== "snp") {
    denied(`the Trust Authority's evidence is ${JSON.stringify(e.platform)}, not snp`)
  }
  try {
    await verifyEvidenceWith(verifiers, e.evidence, taCheck(accepted, reportData, router))
  } catch (err) {
    taFailure(err)
  }
}

function taCheck(
  accepted: SnpTAImage[],
  reportData: Uint8Array,
  router: VerifyEvidenceOptions,
): VerifyEvidenceOptions {
  return {
    platform: "snp",
    measurements: accepted.map((image) => image.measurement),
    // INVARIANT: the fold holds every accepted build to one launch file.
    initDataHash: sha256Hex(accepted[0].launchFile),
    expectedReportData: reportData,
    snpCrl: router.snpCrl,
    snpVlekCrl: router.snpVlekCrl,
    snpVceks: router.snpVceks,
    minTcb: router.minTcb,
    generation: router.generation,
  }
}

/** A Trust Authority check failure: `collateral_required` keeps its code and missing URLs. */
function taFailure(err: unknown): never {
  const message = `the Trust Authority's evidence: ${err instanceof Error ? err.message : String(err)}`
  if (err instanceof C8sVerifyError && err.code === "collateral_required") {
    fail("collateral_required", message, {
      cause: err,
      details: err.details,
    })
  }
  fail("published_denied", message, {
    cause: err,
  })
}

/** The router check of a SEV-SNP nodes entry: any of its measurements, then one entry in full. */
function nodesCheck(nodes: Measurements): RouterCheck<SnpRouterPins> {
  const launches = snpImages(nodes, "the chain's nodes entry").map(nodeLaunch)
  return {
    pins: {
      measurements: [...new Set(launches.map((launch) => launch.measurement))],
    },
    check: (result) => unmeasuredHistory(requireOneLaunch(result, launches)),
  }
}

function nodeLaunch(entry: SnpImagePin): NodeLaunch {
  return {
    measurement: entry.measurement,
    hostData: hostDataOf(entry),
  }
}

/** HOST_DATA as runtimemeasure binds it: the digest itself, else SHA-256 of the file or key. */
function hostDataOf(entry: SnpImagePin): string {
  if (entry.launchFileDigest !== undefined) {
    return entry.launchFileDigest
  }
  if (entry.launchFile !== undefined) {
    return sha256Hex(entry.launchFile)
  }
  if (entry.approverKey !== undefined) {
    return sha256Hex(entry.approverKey)
  }
  return denied(`node entry ${JSON.stringify(entry.name)} binds no launch`)
}

/** Require the verified launch measurement and HOST_DATA to equal one node entry together. */
function requireOneLaunch<R extends EvidenceResult>(result: R, launches: NodeLaunch[]): R {
  const verified = verifiedLaunch(result)
  const matches = (launch: NodeLaunch) =>
    launch.measurement === verified.measurement && launch.hostData === verified.hostData
  if (!launches.some(matches)) {
    fail(
      "init_data_denied",
      "the router's launch measurement and HOST_DATA do not equal one entry of the chain's nodes entry",
      {
        details: {
          ...verified,
        },
      },
    )
  }
  return result
}

/** The verified launch measurement and HOST_DATA claims; a missing or malformed one is refused. */
function verifiedLaunch(result: EvidenceResult): NodeLaunch {
  const { launch_digest: measurement, init_data: hostData } = result.claims
  if (typeof hostData !== "string" || !MEASUREMENT.test(measurement) || !HOST_DATA.test(hostData)) {
    fail(
      "init_data_denied",
      "the router's verified report carries no usable launch measurement or HOST_DATA claim",
    )
  }
  return { measurement, hostData }
}

function unmeasuredHistory<R extends EvidenceResult>(result: R): R {
  return {
    ...result,
    verdict: "partial",
    notProven: [...(result.notProven ?? []), UNMEASURED_HISTORY],
  }
}

function sha256Hex(text: string): string {
  return bytesToHex(sha256(utf8ToBytes(text)))
}
