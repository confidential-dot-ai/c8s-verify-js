import { test } from "node:test"
import assert from "node:assert/strict"
import { createPublicKey, generateKeyPairSync } from "node:crypto"

import { p256 } from "@noble/curves/nist.js"

import { bytesToBase64, bytesToHex, hexToBytes } from "../src/base64.js"
import { encodePEM } from "../src/pem.js"
import { STD_ALPHABET } from "../src/published-wire.js"
import { parseOperatorKeys } from "../src/v2/operator-keys.js"

const NOT_P256 = /operator key is not an uncompressed P-256 public key$/
const REPEATED = /operator keys repeat a key$/

function ecPublicKeyPem(namedCurve: string): string {
  const { publicKey } = generateKeyPairSync("ec", {
    namedCurve,
  })
  return publicKey.export({
    type: "spki",
    format: "pem",
  }) as string
}

function rsaPublicKeyPem(): string {
  const { publicKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  })
  return publicKey.export({
    type: "spki",
    format: "pem",
  }) as string
}

// A DER element with a short-form length, as hex.
function tlv(tag: string, valueHex: string): string {
  return tag + (valueHex.length / 2).toString(16).padStart(2, "0") + valueHex
}

function spkiHex(algorithm: string, bitString: string): string {
  return tlv("30", algorithm + tlv("03", bitString))
}

function pem(hex: string): string {
  return encodePEM(hexToBytes(hex), "PUBLIC KEY")
}

function pemOfBody(body: string): string {
  return `-----BEGIN PUBLIC KEY-----\n${body}\n-----END PUBLIC KEY-----\n`
}

// Sets an unused bit of the last base64 character, which canonical base64 leaves zero.
function withPadBitSet(body: string): string {
  assert.match(body, /[^=]==$/)
  const last = body.charAt(body.length - 3)
  return body.slice(0, -3) + STD_ALPHABET.charAt(STD_ALPHABET.indexOf(last) + 1) + "=="
}

const ID_EC_PUBLIC_KEY = "06072a8648ce3d0201"
const PRIME256V1 = "06082a8648ce3d030107"
const PRIME239V1 = "06082a8648ce3d030104"
const P256 = tlv("30", ID_EC_PUBLIC_KEY + PRIME256V1)
const NO_UNUSED_BITS = "00"

const SECRET_KEY = p256.utils.randomSecretKey()
const POINT = bytesToHex(p256.getPublicKey(SECRET_KEY, false))
const COMPRESSED_POINT = bytesToHex(p256.getPublicKey(SECRET_KEY, true))
const SPKI = spkiHex(P256, NO_UNUSED_BITS + POINT)
const KEY_DER = hexToBytes(SPKI)
const KEY = pem(SPKI)
const BODY = bytesToBase64(KEY_DER)

test("the test SPKI builder writes a P-256 key as Node reads it", () => {
  const key = createPublicKey(KEY)
  assert.equal(key.asymmetricKeyDetails?.namedCurve, "prime256v1")
  assert.equal(
    bytesToHex(
      key.export({
        type: "spki",
        format: "der",
      }),
    ),
    SPKI,
  )
})

test("a key decodes to its DER, which owns its buffer", () => {
  const [der] = parseOperatorKeys([KEY])
  assert.deepEqual(der, KEY_DER)
  assert.equal(der.byteOffset, 0)
  assert.equal(der.buffer.byteLength, der.length)
})

test("keys keep their input order", () => {
  const other = spkiHex(
    P256,
    NO_UNUSED_BITS + bytesToHex(p256.getPublicKey(p256.utils.randomSecretKey(), false)),
  )
  assert.deepEqual(parseOperatorKeys([KEY, pem(other)]).map(bytesToHex), [SPKI, other])
  assert.deepEqual(parseOperatorKeys([pem(other), KEY]).map(bytesToHex), [other, SPKI])
})

const ACCEPTED: [string, string[]][] = [
  ["CRLF line breaks", [KEY.replaceAll("\n", "\r\n")]],
  ["the body on one line", [pemOfBody(BODY)]],
  ["no newline after the END line", [KEY.trimEnd()]],
  ["a base64 pad bit set", [pemOfBody(withPadBitSet(BODY))]],
]

for (const [name, pems] of ACCEPTED) {
  test(`operator keys with ${name} are accepted`, () => {
    assert.equal(parseOperatorKeys(pems).length, pems.length)
  })
}

const NOT_P256_KEYS: [string, string][] = [
  ["a compressed point", pem(spkiHex(P256, NO_UNUSED_BITS + COMPRESSED_POINT))],
  ["a point off the curve", pem(spkiHex(P256, NO_UNUSED_BITS + "04" + "01".repeat(64)))],
  ["a hybrid point", pem(spkiHex(P256, NO_UNUSED_BITS + POINT.replace(/^04/, "06")))],
  ["a compressed point under the uncompressed header", pem(SPKI.replace(POINT, COMPRESSED_POINT))],
  ["a point one byte short", pem(spkiHex(P256, NO_UNUSED_BITS + POINT.slice(0, -2)))],
  ["unused bits in the BIT STRING", pem(spkiHex(P256, "01" + POINT))],
  [
    "the prime239v1 curve",
    pem(spkiHex(tlv("30", ID_EC_PUBLIC_KEY + PRIME239V1), NO_UNUSED_BITS + POINT)),
  ],
  ["a P-384 key", ecPublicKeyPem("P-384")],
  ["an RSA key", rsaPublicKeyPem()],
  ["a long-form outer length", pem("308159" + SPKI.slice(4))],
  ["an outer length one too long", pem("305a" + SPKI.slice(4))],
  [
    "an extra element in the SPKI",
    pem(tlv("30", P256 + tlv("03", NO_UNUSED_BITS + POINT) + "0500")),
  ],
  [
    "an extra element in the algorithm",
    pem(spkiHex(tlv("30", ID_EC_PUBLIC_KEY + PRIME256V1 + "0500"), NO_UNUSED_BITS + POINT)),
  ],
  ["a byte after the key", pem(SPKI + "00")],
  ["one padding character missing", pemOfBody(BODY.replace(/=$/, ""))],
  ["a blank line in the body", KEY.replace("\n", "\n\n")],
  ["a header line", KEY.replace("\n", "\nProc-Type: 4,ENCRYPTED\n")],
  ["two PEM blocks", KEY + KEY],
  ["the EC PUBLIC KEY label", KEY.replaceAll("PUBLIC KEY", "EC PUBLIC KEY")],
  ["a leading space", ` ${KEY}`],
]

for (const [name, key] of NOT_P256_KEYS) {
  test(`an operator key with ${name} is refused`, () => {
    assert.throws(() => parseOperatorKeys([key]), NOT_P256)
  })
}

const REPEATED_KEYS: [string, string][] = [
  ["the same text", KEY],
  ["CRLF line breaks", KEY.replaceAll("\n", "\r\n")],
  ["the body on one line", pemOfBody(BODY)],
  ["a base64 pad bit set", pemOfBody(withPadBitSet(BODY))],
]

for (const [name, second] of REPEATED_KEYS) {
  test(`one operator key twice, the second with ${name}, is refused`, () => {
    assert.throws(() => parseOperatorKeys([KEY, second]), REPEATED)
  })
}
