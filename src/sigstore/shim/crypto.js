// INVARIANT: implements only the Node `crypto` calls that @sigstore/core 3.2.0 makes.
import { p256, p384 } from "@noble/curves/nist.js"
import { equalBytes } from "@noble/curves/utils.js"
import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js"
import { ASN1Obj } from "@sigstore/core/dist/asn1/index.js"
import { Buffer } from "./buffer.js"

const HASHES = { sha256, sha384, sha512 }
const EC_PUBLIC_KEY = "1.2.840.10045.2.1"
const CURVES = {
  "1.2.840.10045.3.1.7": p256,
  "1.3.132.0.34": p384,
}
// INVARIANT: Node/OpenSSL hash EC signatures with SHA-256 when the caller names no digest.
const EC_DEFAULT_DIGEST = "sha256"

function hashFor(algorithm) {
  const hash = HASHES[algorithm]
  if (!hash) {
    throw new Error(`unsupported digest ${algorithm}`)
  }
  return hash
}

function createHash(algorithm) {
  const hasher = hashFor(algorithm).create()
  return {
    update(data) {
      hasher.update(data)
      return this
    },
    digest() {
      return Buffer.from(hasher.digest())
    },
  }
}

function parseEcSpki(der) {
  const spki = ASN1Obj.parseBuffer(der)
  const algorithm = spki.subs[0].subs[0].toOID()
  const curveOid = algorithm === EC_PUBLIC_KEY ? spki.subs[0].subs[1].toOID() : undefined
  const bits = spki.subs[1].value
  return {
    curve: CURVES[curveOid],
    point: bits.subarray(1),
    unusedBits: bits[0],
  }
}

function createPublicKey(options) {
  if (options.format !== "der" || options.type !== "spki") {
    return {
      supported: false,
    }
  }
  const { curve, point, unusedBits } = parseEcSpki(options.key)
  if (!curve || unusedBits !== 0) {
    return {
      supported: false,
    }
  }
  return {
    supported: true,
    curve,
    point: new Uint8Array(point),
  }
}

function verify(algorithm, data, key, signature) {
  if (!key.supported) {
    throw new Error("unsupported key type")
  }
  const digest = hashFor(algorithm ?? EC_DEFAULT_DIGEST)(data)
  return key.curve.verify(signature, digest, key.point, {
    prehash: false,
    lowS: false,
    format: "der",
  })
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) {
    throw new RangeError("Input buffers must have the same byte length")
  }
  return equalBytes(a, b)
}

export default { createHash, createPublicKey, verify, timingSafeEqual }
