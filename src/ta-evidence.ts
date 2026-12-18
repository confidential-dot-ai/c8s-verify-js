// The Trust Authority's evidence over the mesh CA key (c8s published.CAEvidence),
// held to a verified chain and to the Trust Authority images the caller accepts.

import { sha256, sha384 } from "@noble/hashes/sha2.js"
import { readTLV } from "./asn1.js"
import { bytesToHex, concatBytes, constantTimeEqual, hexToBytes, utf8ToBytes } from "./base64.js"
import { C8sVerifyError, fail, quoteWire } from "./errors.js"
import type { Evidence } from "./evidence-types.js"
import { decodeOnePEM } from "./pem.js"
import { launchSeed } from "./pins.js"
import type { CollateralPolicy, ImagePin, State, TAImage } from "./published.js"
import {
  base64,
  decoding,
  denied,
  hash,
  int,
  object,
  stringValue as str,
} from "./published-wire.js"
import { parseStrictJson } from "./strict-json.js"
import { verifyEvidenceWith, type Verifiers } from "./verify.js"
import { assertsCA, parseCertificate } from "./x509.js"

/** The oldest evidence accepted, and how far ahead of this clock, in seconds. */
export const MAX_AGE = 30 * 60
const CLOCK_ALLOWANCE = 5 * 60
const EVIDENCE_DOMAIN = utf8ToBytes("c8s-mesh-ca/v1")

export interface CAEvidence {
  cluster: string
  caCert: string
  genesis: string
  head: { seq: number; hash: string }
  issuedAt: number
  platform: string
  evidence: Evidence
}

/** The evidence and its envelope hold a few fields each; the quote checks it later. */
const MAX_EVIDENCE_VALUES = 256

export function readEvidence(body: Uint8Array): CAEvidence {
  return decoding("the Trust Authority's evidence", () => {
    const get = object(parseStrictJson(body, MAX_EVIDENCE_VALUES), "ca-evidence", [
      "cluster",
      "ca_cert",
      "genesis",
      "head",
      "issued_at",
      "evidence",
    ])
    const head = object(get("head"), "head", ["seq", "hash"])
    const envelope = object(
      parseStrictJson(base64(get("evidence"), "evidence"), MAX_EVIDENCE_VALUES),
      "evidence",
      ["platform", "evidence"],
    )
    const evidence = envelope("evidence")
    if (evidence?.kind !== "object") {
      throw new Error("evidence.evidence must be an object")
    }
    return {
      cluster: str(get("cluster"), "cluster"),
      caCert: str(get("ca_cert"), "ca_cert"),
      genesis: hash(get("genesis"), "genesis"),
      head: {
        seq: int(head("seq"), "head.seq"),
        hash: hash(head("hash"), "head.hash"),
      },
      issuedAt: int(get("issued_at"), "issued_at"),
      platform: str(envelope("platform"), "evidence.platform"),
      evidence: JSON.parse(evidence.text) as Evidence,
    }
  })
}

/**
 * Hold the evidence to the chain (published.CAEvidence.Check): its cluster
 * and genesis, a head the chain holds, exactly one CA certificate, of the
 * genesis CA key, and an issue time at most MAX_AGE before `at`. Returns the
 * certificate's DER and the report data the evidence must bind:
 * SHA-384(domain ‖ 0x00 ‖ u8(len(cluster)) ‖ cluster ‖ SHA-256(CA SPKI DER) ‖
 * genesis ‖ u64be(head seq) ‖ head hash ‖ u64be(issued_at)).
 */
export function checkEvidence(
  state: State,
  e: CAEvidence,
  at: Date,
): { ca: Uint8Array; reportData: Uint8Array } {
  if (e.cluster !== state.cluster) {
    denied(
      `the Trust Authority's evidence is of cluster ${quoteWire(e.cluster)}, the chain of ${quoteWire(state.cluster)}`,
    )
  }
  if (e.genesis !== state.hashes[0]) {
    denied(
      `the Trust Authority's evidence names genesis ${quoteWire(e.genesis)}, the chain's is ${quoteWire(state.hashes[0])}`,
    )
  }
  if (state.hashes[e.head.seq] !== e.head.hash) {
    denied(
      `the chain does not hold the head ${e.head.seq} (${quoteWire(e.head.hash)}) the Trust Authority attested`,
    )
  }
  let der: Uint8Array
  let ca: ReturnType<typeof parseCertificate>
  try {
    der = decodeOnePEM(e.caCert)
    ca = parseCertificate(der)
    if (readTLV(der, 0).end !== der.length) {
      throw new Error("trailing bytes")
    }
  } catch (err) {
    throw new C8sVerifyError(
      "published_denied",
      "the Trust Authority's evidence must carry exactly one CA certificate",
      {
        cause: err,
      },
    )
  }
  if (!assertsCA(ca) || !constantTimeEqual(ca.spki, state.caKey)) {
    denied(
      "the Trust Authority's evidence carries a CA certificate of another key than the genesis names",
    )
  }
  const age = Math.floor(at.getTime() / 1000) - e.issuedAt
  if (age > MAX_AGE) {
    denied(`the Trust Authority's evidence was taken ${age}s ago, more than ${MAX_AGE}s`)
  }
  if (age < -CLOCK_ALLOWANCE) {
    denied(`the Trust Authority's evidence is dated ${-age}s ahead of this clock`)
  }
  const u64 = (n: number) => {
    const out = new Uint8Array(8)
    new DataView(out.buffer).setBigUint64(0, BigInt(n))
    return out
  }
  const cluster = utf8ToBytes(e.cluster)
  const reportData = sha384(
    concatBytes(
      EVIDENCE_DOMAIN,
      Uint8Array.of(0, cluster.length),
      cluster,
      sha256(ca.spki),
      hexToBytes(e.genesis),
      u64(e.head.seq),
      hexToBytes(e.head.hash),
      u64(e.issuedAt),
    ),
  )
  return {
    ca: der,
    reportData,
  }
}

/**
 * Refuse any `taImages` entry carrying `approver_key`: Trust Authority builds
 * bind their launch file, never an approver key, so ignoring it would drop a
 * caller's pin.
 */
export function rejectTaApproverKey(taImages: readonly ImagePin[]): void {
  const withApproverKey = taImages.find((image) => image.approverKey !== undefined)
  if (withApproverKey !== undefined) {
    fail(
      "invalid_request",
      `taImages entry ${quoteWire(withApproverKey.name)} carries approver_key, which is not supported for Trust Authority images`,
    )
  }
}

/**
 * Require the evidence to verify, binding reportData, against an accepted
 * Trust Authority build whose image is one of taImages: equal MRTD, RTMR[1]
 * and RTMR[2] (published.AcceptedImages), and RTMR[3] the build's launch
 * file.
 */
export async function verifyTAEvidence(
  verifiers: Verifiers,
  state: State,
  taImages: ImagePin[],
  e: CAEvidence,
  reportData: Uint8Array,
  collateral: CollateralPolicy,
): Promise<void> {
  rejectTaApproverKey(taImages)
  // The same image, and the launch file where taImages pins one.
  const same = (build: TAImage, image: ImagePin) =>
    build.mrtd === image.mrtd &&
    build.rtmr1 === image.rtmr1 &&
    build.rtmr2 === image.rtmr2 &&
    (image.launchFile ?? build.launchFile) === build.launchFile &&
    (image.launchFileDigest === undefined ||
      image.launchFileDigest === bytesToHex(sha384(utf8ToBytes(build.launchFile))))
  const accepted = state.accepted.filter((b) => taImages.some((image) => same(b, image)))
  if (accepted.length === 0) {
    denied("no Trust Authority build the chain accepts runs an image taImages names")
  }
  let last: unknown
  for (const image of accepted) {
    try {
      await verifyEvidenceWith(verifiers, e.evidence, {
        tdxCollateral: collateral.tdxCollateral,
        tdxTcbStatuses: collateral.tdxTcbStatuses,
        platform: e.platform,
        tdxImage: {
          mrtd: image.mrtd,
          rtmr1: image.rtmr1,
          rtmr2: image.rtmr2,
        },
        expectedRtmr3: launchSeed(sha384(utf8ToBytes(image.launchFile))),
        expectedReportData: reportData,
      })
      return
    } catch (err) {
      last = err
      const code = err instanceof C8sVerifyError ? err.code : undefined
      if (code !== "measurement_denied" && code !== "rtmr_denied" && code !== "rtmr3_denied") {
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
