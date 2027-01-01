import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { sha256 } from "@noble/hashes/sha2.js"
import { bytesToHex } from "@noble/hashes/utils.js"

import { base64ToBytes, bytesToUtf8 } from "../src/base64.js"
import { parseCertificate, type Certificate } from "../src/x509.js"

// Assertions compare booleans or digests only, so a failure prints no fixture bytes.
const here = (path: string): URL => new URL(path, import.meta.url)
const shim = (await import(here("../src/sigstore/shim/crypto.js").href)).default
const { Buffer: ShimBuffer } = await import(here("../src/sigstore/shim/buffer.js").href)
const VECTOR_SHA256 = "7806f3c2f9d2018c136eceb42248168b4a7765b0bfe4bf132c414bc1b6e7dc9e"
const vectorFile = readFileSync(here("../test-vectors/sigstore.json"))
const cosign = JSON.parse(vectorFile.toString("utf8")).cases.find(
  (c: any) => c.name === "cosign_checksums_v3_1_7",
)
const decodeJson = (b64: string): any => JSON.parse(bytesToUtf8(base64ToBytes(b64)))
const bundle = decodeJson(cosign.input.bundle_b64)
const trustedRoot = decodeJson(cosign.input.trusted_root_b64)
const leaf = parseCertificate(base64ToBytes(bundle.verificationMaterial.certificate.rawBytes))
const flipLastBit = (b: Uint8Array) => b.map((x, i) => (i === b.length - 1 ? x ^ 1 : x))
const spkiKey = (spki: Uint8Array) =>
  shim.createPublicKey({
    format: "der",
    type: "spki",
    key: spki,
  })

function leafIssuerCertificate(): Certificate {
  const chain = trustedRoot.certificateAuthorities.flatMap((ca: any) => ca.certChain.certificates)
  const certificates = chain.map((c: any) => parseCertificate(base64ToBytes(c.rawBytes)))
  return certificates.find(
    (c: Certificate) => bytesToHex(c.rawSubject) === bytesToHex(leaf.rawIssuer),
  )
}

function ed25519LogKey(): Uint8Array {
  const log = trustedRoot.tlogs.find((t: any) => t.publicKey.keyDetails === "PKIX_ED25519")
  return base64ToBytes(log.publicKey.rawBytes)
}

test("the signature vector is the pinned spec copy", () => {
  assert.equal(bytesToHex(sha256(vectorFile)), VECTOR_SHA256)
})

test("a P-256 leaf key accepts the real signature and rejects it with one bit flipped", () => {
  const key = spkiKey(leaf.spki)
  const artifact = base64ToBytes(cosign.input.artifact_b64)
  const signature = base64ToBytes(bundle.messageSignature.signature)
  assert.equal(shim.verify("sha256", artifact, key, signature), true)
  assert.equal(shim.verify(undefined, artifact, key, signature), true)
  assert.equal(shim.verify("sha256", artifact, key, flipLastBit(signature)), false)
})

test("a P-384 issuer key accepts the leaf's SHA-384 signature and rejects it with one bit flipped", () => {
  const key = spkiKey(leafIssuerCertificate().spki)
  assert.equal(shim.verify("sha384", leaf.tbs, key, leaf.signatureDER), true)
  assert.equal(shim.verify("sha384", leaf.tbs, key, flipLastBit(leaf.signatureDER)), false)
})

test("unsupported keys are refused when verifying", () => {
  const pem = shim.createPublicKey({
    format: "pem",
    type: "spki",
    key: leaf.spki,
  })
  const ed25519 = spkiKey(ed25519LogKey())
  assert.equal(pem.supported, false)
  assert.equal(ed25519.supported, false)
  assert.throws(() => shim.verify("sha256", leaf.tbs, pem, leaf.signatureDER))
  assert.throws(() => shim.verify(undefined, leaf.tbs, ed25519, leaf.signatureDER))
})

test("timingSafeEqual compares equal-length bytes and refuses different lengths", () => {
  assert.equal(shim.timingSafeEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 2)), true)
  assert.equal(shim.timingSafeEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 3)), false)
  assert.throws(() => shim.timingSafeEqual(Uint8Array.of(1), Uint8Array.of(1, 2)), RangeError)
})

test("the Buffer shim encodes large byte arrays as Node does", () => {
  const bytes = new Uint8Array(200_000).map((_, i) => i % 256)
  assert.equal(ShimBuffer.from(bytes).toString("base64"), Buffer.from(bytes).toString("base64"))
  assert.equal(ShimBuffer.from(bytes).toString("ascii"), Buffer.from(bytes).toString("ascii"))
})
