// The published flow on Intel TDX: the Trust Authority and the node are
// pinned by MRTD, RTMR[1], RTMR[2] and the RTMR[3] seed of their launch binding.

import { sha384 } from "@noble/hashes/sha2.js"
import { bytesToHex, hexToBytes, utf8ToBytes } from "./base64.js"
import { validateCollateral } from "./collateral.js"
import { C8sVerifyError, fail } from "./errors.js"
import type { TdxImage } from "./manifest.js"
import type { Measurements } from "./measurements.js"
import type { LaunchFileBinding } from "./measurements-entry.js"
import { tdxImages, type ImagePin, type TdxRegisters } from "./measurements-tdx.js"
import { launchSeed } from "./pins.js"
import type { PublishedFamily, State } from "./published.js"
import { denied } from "./published-wire.js"
import type { CAEvidence } from "./ta-evidence.js"
import { validateTdxTcbPolicy } from "./tdx-tcb.js"
import {
  copyList,
  verifyEvidenceWith,
  type Verifiers,
  type VerifyEvidenceOptions,
} from "./verify.js"

/** An accepted Trust Authority image: its guest registers and launch file pinned (CheckPins). */
export type TAImage = TdxRegisters & { rtmr1: string; rtmr2: string } & LaunchFileBinding

/** The Trust Authority quote's collateral policy, as the router check's. */
export type CollateralPolicy = Pick<VerifyEvidenceOptions, "tdxCollateral" | "tdxTcbStatuses">

/** The Trust Authority's collateral: the caller's `taCollateral`, else the router's. */
interface TACollateral {
  caller?: CollateralPolicy
  router: VerifyEvidenceOptions
}

/** The router check's pins from a TDX nodes entry. */
export interface TdxRouterPins {
  tdxImage: TdxImage
  expectedRtmr3: string
  pinPolicies: string[]
}

const IMAGE_MISMATCH = ["measurement_denied", "rtmr_denied", "rtmr3_denied"]

/**
 * The published flow on TDX, over the Trust Authority images the caller
 * accepts and its `taCollateral`, whose unset fields are the router's.
 */
export function tdxFamily(
  taImages: ImagePin[],
  taCollateral?: CollateralPolicy,
): PublishedFamily<TdxRouterPins> {
  const caller = taCollateral === undefined ? undefined : validTACollateral(taCollateral)
  return {
    platform: "tdx",
    trustAuthority: (state) => {
      const accepted = acceptedTAImages(state, taImages)
      return (verifiers, evidence, reportData, router) =>
        verifyTAEvidence(verifiers, accepted, evidence, reportData, {
          caller,
          router,
        })
    },
    routerCheck: (nodes, history) => ({
      pins: routerPins(nodes, history),
      check: (result) => result,
    }),
  }
}

function validTACollateral(given: CollateralPolicy): CollateralPolicy {
  if (given === null || typeof given !== "object") {
    fail("invalid_request", "taCollateral must be an object")
  }
  const { tdxCollateral } = given
  const tdxTcbStatuses = copyList(given.tdxTcbStatuses)
  validateCollateral(false, true, "tdx", { tdxCollateral })
  validateTdxTcbPolicy(true, "tdx", tdxTcbStatuses)
  return {
    tdxCollateral,
    tdxTcbStatuses,
  }
}

/**
 * The accepted Trust Authority builds whose image is one of taImages: equal
 * MRTD, RTMR[1] and RTMR[2] (published.AcceptedImages), and the launch file
 * where taImages pins one. Refuses accepted builds of another family, or none.
 */
function acceptedTAImages(state: State, taImages: ImagePin[]): TAImage[] {
  const same = (build: TAImage, image: ImagePin) =>
    build.mrtd === image.mrtd &&
    build.rtmr1 === image.rtmr1 &&
    build.rtmr2 === image.rtmr2 &&
    (image.launchFile === undefined || image.launchFile === build.launchFile) &&
    (image.launchFileDigest === undefined ||
      image.launchFileDigest === bytesToHex(sha384(utf8ToBytes(build.launchFile))))
  const accepted = tdxImages(state.accepted, "the chain's accepted builds").filter((b) =>
    taImages.some((image) => same(b, image)),
  )
  if (accepted.length === 0) {
    denied("no Trust Authority build the chain accepts runs an image taImages names")
  }
  return accepted
}

/**
 * Require the evidence to verify, binding reportData, against one of the
 * accepted builds, with RTMR[3] the seed of its launch file.
 */
async function verifyTAEvidence(
  verifiers: Verifiers,
  accepted: TAImage[],
  e: CAEvidence,
  reportData: Uint8Array,
  collateral: TACollateral,
): Promise<void> {
  let last: unknown
  for (const image of accepted) {
    try {
      await verifyEvidenceWith(verifiers, e.evidence, taCheck(image, e, reportData, collateral))
      return
    } catch (err) {
      last = err
      if (!(err instanceof C8sVerifyError) || !IMAGE_MISMATCH.includes(err.code)) {
        break
      }
    }
  }
  throw new C8sVerifyError(
    "published_denied",
    `the Trust Authority's evidence: ${(last as Error).message}`,
    {
      cause: last,
    },
  )
}

function taCheck(
  image: TAImage,
  e: CAEvidence,
  reportData: Uint8Array,
  { caller, router }: TACollateral,
): VerifyEvidenceOptions {
  return {
    tdxCollateral: caller?.tdxCollateral ?? router.tdxCollateral,
    tdxTcbStatuses: caller?.tdxTcbStatuses ?? router.tdxTcbStatuses,
    platform: e.platform,
    tdxImage: {
      mrtd: image.mrtd,
      rtmr1: image.rtmr1,
      rtmr2: image.rtmr2,
    },
    expectedRtmr3: launchSeed(sha384(utf8ToBytes(image.launchFile))),
    expectedReportData: reportData,
  }
}

/** The single node image's registers and launch seed, and the policy history to replay. */
function routerPins(nodes: Measurements, history: string[]): TdxRouterPins {
  const images = tdxImages(nodes, "the chain's nodes entry")
  if (images.length !== 1) {
    fail("unsupported", `the chain pins ${images.length} node images; one is supported`)
  }
  const node = images[0]
  const nodeSeed = seedOf(node)
  if (node.rtmr1 === undefined || node.rtmr2 === undefined || nodeSeed === undefined) {
    denied(`node image ${JSON.stringify(node.name)} leaves RTMR[1] or RTMR[2] unpinned`)
  }
  return {
    tdxImage: {
      mrtd: node.mrtd,
      rtmr1: node.rtmr1,
      rtmr2: node.rtmr2,
    },
    expectedRtmr3: nodeSeed,
    pinPolicies: history,
  }
}

/** The RTMR[3] seed of an image's launch binding, or undefined when it binds none. */
function seedOf(image: ImagePin): string | undefined {
  if (image.launchFileDigest !== undefined) {
    return launchSeed(hexToBytes(image.launchFileDigest))
  }
  if (image.launchFile !== undefined) {
    return launchSeed(sha384(utf8ToBytes(image.launchFile)))
  }
  if (image.approverKey !== undefined) {
    return launchSeed(sha384(utf8ToBytes(image.approverKey)))
  }
  return undefined
}
