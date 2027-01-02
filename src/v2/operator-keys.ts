// Operator keys: P-256 public keys written as attestation-spec `publicKey` PEM text
// (schemas/common.schema.json).

import { p256 } from "@noble/curves/nist.js"

import { bytesToHex, hexToBytes } from "../base64.js"
import { goBase64, STD_ALPHABET } from "../published-wire.js"

// The spec's `publicKey` pattern, with the base64 body captured.
const PUBLIC_KEY_PEM =
  /^-----BEGIN PUBLIC KEY-----\r?\n((?:[A-Za-z0-9+/]+\r?\n)*[A-Za-z0-9+/]+={0,2}\r?\n)-----END PUBLIC KEY-----(?:\r?\n)?$/

const ID_EC_PUBLIC_KEY = "06072a8648ce3d0201"
const PRIME256V1 = "06082a8648ce3d030107"
// SEQUENCE(89) { SEQUENCE(19) { id-ecPublicKey, prime256v1 }, BIT STRING(66, no unused bits) }
const P256_SPKI_PREFIX = hexToBytes("30593013" + ID_EC_PUBLIC_KEY + PRIME256V1 + "034200")
const UNCOMPRESSED_P256_POINT_BYTES = 65
const NOT_P256_KEY = "operator key is not an uncompressed P-256 public key"

/**
 * Decode operator keys to their SPKI DER, in input order. Refuses a key that is
 * not an uncompressed P-256 SPKI in the spec's PEM form, and two keys with the
 * same DER. Error text never quotes the input.
 */
export function parseOperatorKeys(pems: string[]): Uint8Array[] {
  const keys = pems.map(parseOperatorKey)
  if (new Set(keys.map(bytesToHex)).size !== keys.length) {
    throw new Error("operator keys repeat a key")
  }
  return keys
}

/** The 65-byte point of a P-256 SPKI DER key. Refuses any other key. */
export function p256PublicPoint(der: Uint8Array): Uint8Array {
  if (!isP256Spki(der)) {
    throw new Error(NOT_P256_KEY)
  }
  return der.subarray(P256_SPKI_PREFIX.length)
}

/** Whether `pem` is the spec's `publicKey` PEM text with a body that Go's pem.Decode reads. */
export function isPublicKeyPem(pem: string): boolean {
  return decodePemBody(pem) !== undefined
}

function parseOperatorKey(pem: string): Uint8Array {
  const der = decodePemBody(pem)
  if (der === undefined || !isP256Spki(der)) {
    throw new Error(NOT_P256_KEY)
  }
  return der.slice()
}

// Decodes as Go's encoding/pem does: padded standard base64, line breaks skipped.
function decodePemBody(pem: string): Uint8Array | undefined {
  const body = PUBLIC_KEY_PEM.exec(pem)?.[1]
  if (body === undefined) {
    return undefined
  }
  return goBase64(body, STD_ALPHABET, /* padded */ true)
}

// INVARIANT: one DER text per key is accepted, so keys with equal DER are equal keys.
function isP256Spki(der: Uint8Array): boolean {
  const prefix = der.subarray(0, P256_SPKI_PREFIX.length)
  const point = der.subarray(P256_SPKI_PREFIX.length)
  return bytesToHex(prefix) === bytesToHex(P256_SPKI_PREFIX) && isUncompressedP256Point(point)
}

function isUncompressedP256Point(point: Uint8Array): boolean {
  return point.length === UNCOMPRESSED_P256_POINT_BYTES && isOnP256(point)
}

function isOnP256(point: Uint8Array): boolean {
  try {
    p256.Point.fromBytes(point)
    return true
  } catch {
    return false
  }
}
