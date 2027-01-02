// Attest v2 session and TA evidence transcripts and the router key proof message. Every byte
// layout here is defined in attestation-spec PROTOCOL.md §5 and its transcripts.json vectors.

import { sha384 } from "@noble/hashes/sha2.js"
import { concatBytes, utf8ToBytes } from "../base64.js"

export type FrontDoorMode = "ta" | "acme" | "webpki"

const LB_DOMAIN = "c8s/attest/v2/lb"
const PQ_DOMAIN = "c8s/attest/v2/pq"
const ROUTER_KEY_COMMIT_LABEL = "c8s/router-key-commit/v1"
const ROUTER_KEY_PROOF_LABEL = "c8s/router-key-proof/v1"
// A raw NUL-terminated prefix, not length-prefixed: the spec fixes it this way.
const TA_EVIDENCE_DOMAIN = "c8s-ta-evidence/v2\x00"

const DIGEST_BYTES = 32
const NONCE_BYTES = 32
const XWING_EK_BYTES = 1216
const XWING_CT_BYTES = 1120
const SESSION_ID_BYTES = 16
const TRANSCRIPT_BYTES = 48
const REPORT_DATA_BYTES = 64
const MAX_LP_BYTES = 0xffffffff

const TA_MAX_AGE_SECONDS = 1800
const TA_MAX_AHEAD_SECONDS = 300

/** SHA-256 over the DER of the router's mesh leaf certificate and of the TA mesh CA certificate. */
export interface MeshCerts {
  leafSha256: Uint8Array
  caSha256: Uint8Array
}

export interface LbBinding {
  frontDoorMode: Exclude<FrontDoorMode, "webpki">
  nonce: Uint8Array
  servingLeafSha256: Uint8Array
  mesh: MeshCerts
  headHash: Uint8Array
}

export interface RouterKey {
  keyId: string
  xwingEk: Uint8Array
}

export interface PqBinding {
  frontDoorMode: FrontDoorMode
  nonce: Uint8Array
  xwingEk: Uint8Array
  xwingCt: Uint8Array
  sessionId: Uint8Array
  mesh: MeshCerts
  headHash: Uint8Array
  routerKey?: RouterKey
}

export interface TaClaims {
  clusterId: string
  meshCaSpkiSha256: Uint8Array
  genesis: Uint8Array
  head: { seq: number; hash: Uint8Array }
  issuedAt: number
}

/**
 * The 48-byte transcript: SHA-384 of a preimage. The attestation report data and the mesh leaf's
 * ECDSA-SHA384 signature both cover it.
 */
export function transcriptHash(preimage: Uint8Array): Uint8Array {
  return sha384(preimage)
}

export function lbPreimage(b: LbBinding): Uint8Array {
  return concatBytes(
    lpText(LB_DOMAIN),
    lpText(b.frontDoorMode),
    lpChecked(b.nonce, NONCE_BYTES, "nonce"),
    lpChecked(b.servingLeafSha256, DIGEST_BYTES, "serving leaf SHA-256"),
    lpChecked(b.mesh.leafSha256, DIGEST_BYTES, "mesh leaf SHA-256"),
    lpChecked(b.mesh.caSha256, DIGEST_BYTES, "mesh CA SHA-256"),
    lpChecked(b.headHash, DIGEST_BYTES, "head hash"),
  )
}

export function pqPreimage(b: PqBinding): Uint8Array {
  return concatBytes(
    lpText(PQ_DOMAIN),
    lpText(b.frontDoorMode),
    lpChecked(b.nonce, NONCE_BYTES, "nonce"),
    lpChecked(b.xwingEk, XWING_EK_BYTES, "X-Wing encapsulation key"),
    lpChecked(b.xwingCt, XWING_CT_BYTES, "X-Wing ciphertext"),
    lpChecked(b.sessionId, SESSION_ID_BYTES, "session ID"),
    lpChecked(b.mesh.leafSha256, DIGEST_BYTES, "mesh leaf SHA-256"),
    lpChecked(b.mesh.caSha256, DIGEST_BYTES, "mesh CA SHA-256"),
    lpChecked(b.headHash, DIGEST_BYTES, "head hash"),
    // INVARIANT: the optional commit is last and opens with its own label.
    b.routerKey === undefined
      ? new Uint8Array(0)
      : routerKeyFields(ROUTER_KEY_COMMIT_LABEL, b.routerKey),
  )
}

/** The message the mesh leaf signs to prove that the router key belongs to that leaf. */
export function routerKeyProofMessage(key: RouterKey, meshLeafSha256: Uint8Array): Uint8Array {
  return concatBytes(
    routerKeyFields(ROUTER_KEY_PROOF_LABEL, key),
    lpChecked(meshLeafSha256, DIGEST_BYTES, "mesh leaf SHA-256"),
  )
}

export function taPreimage(c: TaClaims): Uint8Array {
  return concatBytes(
    utf8ToBytes(TA_EVIDENCE_DOMAIN),
    lpText(c.clusterId),
    lpChecked(c.meshCaSpkiSha256, DIGEST_BYTES, "mesh CA SPKI SHA-256"),
    lpChecked(c.genesis, DIGEST_BYTES, "genesis"),
    u64be(c.head.seq, "head seq"),
    lpChecked(c.head.hash, DIGEST_BYTES, "head hash"),
    u64be(c.issuedAt, "issued at"),
  )
}

/** Transcript `t` zero-padded to the 64-byte TDX `REPORT_DATA` or SNP `caller_data` field. */
export function callerData(t: Uint8Array): Uint8Array {
  const out = new Uint8Array(REPORT_DATA_BYTES)
  out.set(requireWidth(t, TRANSCRIPT_BYTES, "transcript"))
  return out
}

/**
 * Whether TA evidence with claims `c` is fresh at `evalTime`, in Unix seconds: issued at most
 * 1800 s before it or 300 s after it (clock skew), both bounds inclusive. Non-uint times are stale.
 */
export function taEvidenceFresh(evalTime: number, c: Pick<TaClaims, "issuedAt">): boolean {
  return (
    isUint(evalTime) &&
    isUint(c.issuedAt) &&
    evalTime - TA_MAX_AGE_SECONDS <= c.issuedAt &&
    c.issuedAt <= evalTime + TA_MAX_AHEAD_SECONDS
  )
}

function routerKeyFields(label: string, key: RouterKey): Uint8Array {
  return concatBytes(
    lpText(label),
    lpText(key.keyId),
    lpChecked(key.xwingEk, XWING_EK_BYTES, "router X-Wing encapsulation key"),
  )
}

function lpText(text: string): Uint8Array {
  return lp(utf8ToBytes(text))
}

function lpChecked(bytes: Uint8Array, width: number, name: string): Uint8Array {
  return lp(requireWidth(bytes, width, name))
}

/** `LP(x) = u32be(byte_length(x)) || x`. */
function lp(bytes: Uint8Array): Uint8Array {
  if (bytes.length > MAX_LP_BYTES) {
    throw new Error("transcript: field exceeds the 4-byte length prefix")
  }
  const out = new Uint8Array(4 + bytes.length)
  new DataView(out.buffer).setUint32(0, bytes.length, false)
  out.set(bytes, 4)
  return out
}

function requireWidth(bytes: Uint8Array, width: number, name: string): Uint8Array {
  if (bytes.length !== width) {
    throw new Error(`transcript: ${name} must be ${width} bytes`)
  }
  return bytes
}

/** A JSON uint: an integer from 0 to 2^53-1. */
function isUint(n: number): boolean {
  return Number.isSafeInteger(n) && n >= 0
}

function u64be(n: number, name: string): Uint8Array {
  if (!isUint(n)) {
    throw new Error(`transcript: ${name} must be a JSON uint, an integer from 0 to 2^53-1`)
  }
  const out = new Uint8Array(8)
  new DataView(out.buffer).setBigUint64(0, BigInt(n), false)
  return out
}
