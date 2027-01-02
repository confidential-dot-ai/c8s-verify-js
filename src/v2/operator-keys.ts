// Public keys written as attestation-spec `publicKey` PEM text (schemas/common.schema.json):
// operator keys on P-256, and the chain's CA key on P-256, P-384 or P-521.

import { p256, p384, p521 } from "@noble/curves/nist.js"

import { bytesToHex, hexToBytes } from "../base64.js"
import { goBase64, STD_ALPHABET } from "../published-wire.js"

// The spec's `publicKey` pattern, with the base64 body captured.
const PUBLIC_KEY_PEM =
  /^-----BEGIN PUBLIC KEY-----\r?\n((?:[A-Za-z0-9+/]+\r?\n)*[A-Za-z0-9+/]+={0,2}\r?\n)-----END PUBLIC KEY-----(?:\r?\n)?$/

const ID_EC_PUBLIC_KEY = "06072a8648ce3d0201"
const PRIME256V1 = "06082a8648ce3d030107"
const SECP384R1 = "06052b81040022"
const SECP521R1 = "06052b81040023"
const NOT_P256_KEY = "operator key is not an uncompressed P-256 public key"

interface EcKeyForm {
  /** The SPKI DER before the uncompressed point. */
  prefix: Uint8Array
  pointBytes: number
  curve: { Point: { fromBytes(bytes: Uint8Array): unknown } }
}

// SEQUENCE(89) { SEQUENCE(19) { id-ecPublicKey, prime256v1 }, BIT STRING(66, no unused bits) }
const P256_KEY: EcKeyForm = {
  prefix: hexToBytes("30593013" + ID_EC_PUBLIC_KEY + PRIME256V1 + "034200"),
  pointBytes: 65,
  curve: p256,
}

const CA_KEYS: EcKeyForm[] = [
  P256_KEY,
  {
    prefix: hexToBytes("30763010" + ID_EC_PUBLIC_KEY + SECP384R1 + "036200"),
    pointBytes: 97,
    curve: p384,
  },
  {
    prefix: hexToBytes("30819b3010" + ID_EC_PUBLIC_KEY + SECP521R1 + "03818600"),
    pointBytes: 133,
    curve: p521,
  },
]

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
  if (!isEcSpki(der, P256_KEY)) {
    throw new Error(NOT_P256_KEY)
  }
  return der.subarray(P256_KEY.prefix.length)
}

/**
 * Decode a CA key to its SPKI DER. Refuses a key that is not an uncompressed P-256,
 * P-384 or P-521 SPKI in the spec's PEM form. Error text never quotes the input.
 */
export function parseCaKey(pem: string): Uint8Array {
  const der = decodePemBody(pem)
  if (der === undefined || !CA_KEYS.some((form) => isEcSpki(der, form))) {
    throw new Error("CA key is not an uncompressed P-256, P-384 or P-521 public key")
  }
  return der.slice()
}

function parseOperatorKey(pem: string): Uint8Array {
  const der = decodePemBody(pem)
  if (der === undefined || !isEcSpki(der, P256_KEY)) {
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
function isEcSpki(der: Uint8Array, form: EcKeyForm): boolean {
  const prefix = der.subarray(0, form.prefix.length)
  const point = der.subarray(form.prefix.length)
  return (
    bytesToHex(prefix) === bytesToHex(form.prefix) &&
    point.length === form.pointBytes &&
    isOnCurve(form, point)
  )
}

function isOnCurve(form: EcKeyForm, point: Uint8Array): boolean {
  try {
    form.curve.Point.fromBytes(point)
    return true
  } catch {
    return false
  }
}
