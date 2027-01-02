// Public chain entry vectors, copied byte for byte from
// github.com/confidential-dot-ai/attestation-spec test-vectors/chain.json and
// test-vectors/chains-schemas.json at commit 0c56475593261e5c5c97decb8aa2ac47d0c2f415.
// To bump: copy both files from a newer spec commit, then update that commit and SPEC_VECTORS_SHA256.

import { test } from "node:test"
import assert from "node:assert/strict"
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { p256 } from "@noble/curves/nist.js"

import { base64ToBytes, bytesToBase64, concatBytes, utf8ToBytes } from "../src/base64.js"
import { canonicalize } from "../src/jcs.js"
import { parseStrictJson } from "../src/strict-json.js"
import { MAX_ENTRY_BYTES, readEnvelope, verifyEntry } from "../src/v2/chain-entry.js"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const SPEC_VECTORS_SHA256: Record<string, string> = {
  "chain.json": "b22095bfbce2792e0e3e7ac79fa8800477dab0f058a8a71f6daba86d89161801",
  "chains-schemas.json": "82a3f4c253c2d042ad9fc0fc6b2662b559c5a5a05ed4e4aceb6ac40118d75229",
}
const SIGN_DOMAIN = utf8ToBytes("c8s-public-chain-sign/v2\0")

interface VectorCase<I, E> {
  name: string
  schema?: string
  input: I
  expected: E
}

interface ChainPreimages {
  entry_hash: string
  entry_preimage_b64: string
  signature_preimage_b64: string
}

interface Signer {
  privateKey: KeyObject
  der: Uint8Array
  pem: string
}

const sha256Hex = (data: string | Uint8Array) => createHash("sha256").update(data).digest("hex")

async function readVectors<I, E>(file: string): Promise<VectorCase<I, E>[]> {
  const bytes = await readFile(join(ROOT, "test-vectors", file))
  assert.ok(sha256Hex(bytes) === SPEC_VECTORS_SHA256[file], `${file} is the pinned spec copy`)
  return (JSON.parse(bytes.toString("utf8")) as { cases: VectorCase<I, E>[] }).cases
}

const chainCases = await readVectors<{ chain: string; body_b64: string }, ChainPreimages>(
  "chain.json",
)
const schemaCases = await readVectors<Record<string, unknown>, boolean>("chains-schemas.json")
const bySchema = (schema: string) => schemaCases.filter((c) => c.schema === schema)

function newSigner(namedCurve = "P-256"): Signer {
  const { publicKey, privateKey } = generateKeyPairSync("ec", {
    namedCurve,
  })
  const der = publicKey.export({
    type: "spki",
    format: "der",
  })
  const pem = publicKey.export({
    type: "spki",
    format: "pem",
  }) as string
  return {
    privateKey,
    der: new Uint8Array(der),
    pem,
  }
}

const SIGNER = newSigner()
const OTHER = newSigner()

const ROTATION = {
  v: 2,
  cluster: "c8s-test",
  seq: 1,
  prev: "ab".repeat(32),
  type: "operator_keys",
  payload: {
    keys: [SIGNER.pem],
  },
}

function jcs(doc: unknown): Uint8Array {
  return canonicalize(parseStrictJson(utf8ToBytes(JSON.stringify(doc))))
}

function storedEntry(body: Uint8Array, signature: Uint8Array): Uint8Array {
  return jcs({
    body_b64: bytesToBase64(body),
    sig_b64: bytesToBase64(signature),
  })
}

function signedEnvelope(
  body: Uint8Array,
  signer = SIGNER,
  message = concatBytes(SIGN_DOMAIN, body),
) {
  return readEnvelope(storedEntry(body, sign("sha256", message, signer.privateKey)))
}

const verifiedDoc = (doc: unknown) => verifyEntry(signedEnvelope(jcs(doc)), [SIGNER.der])

function accepts(check: () => unknown): boolean {
  try {
    check()
    return true
  } catch {
    return false
  }
}

function refusalText(check: () => unknown): string {
  try {
    check()
  } catch (e) {
    return String(e)
  }
  // Outside the try, so that an accepted input fails the test.
  assert.fail("accepted")
}

function withS(der: Uint8Array, high: boolean): Uint8Array {
  const sig = p256.Signature.fromBytes(der, "der")
  const flipped = new p256.Signature(sig.r, p256.Point.Fn.ORDER - sig.s)
  return (sig.hasHighS() === high ? sig : flipped).toBytes("der")
}

const chainCase = (chain: string) => {
  const cases = chainCases.filter((c) => c.input.chain === chain)
  assert.equal(cases.length, 1)
  return cases[0]
}

test("a signature over the public vector's sign preimage verifies, with the vector's entry hash", () => {
  assert.equal(chainCases.length, 2)
  const vector = chainCase("public")
  const body = base64ToBytes(vector.input.body_b64)
  const message = base64ToBytes(vector.expected.signature_preimage_b64)
  const { entryHash } = verifyEntry(signedEnvelope(body, SIGNER, message), [SIGNER.der])
  assert.ok(entryHash === vector.expected.entry_hash, "entry hash")
  assert.ok(sha256Hex(base64ToBytes(vector.expected.entry_preimage_b64)) === entryHash, "preimage")
})

test("a private chain entry signature does not verify as a public one", () => {
  const vector = chainCase("private")
  const body = base64ToBytes(vector.input.body_b64)
  const message = base64ToBytes(vector.expected.signature_preimage_b64)
  assert.throws(() => verifyEntry(signedEnvelope(body, SIGNER, message), [SIGNER.der]), /signature/)
})

test("envelope schema vectors", () => {
  const cases = bySchema("envelope.schema.json")
  assert.equal(cases.length, 3)
  for (const c of cases) {
    assert.ok(accepts(() => readEnvelope(jcs(c.input))) === c.expected, c.name)
  }
})

test("the signature is checked before the body is read", () => {
  const body = utf8ToBytes("not JSON")
  // Signed by a key not in the list: refused without reading the body.
  assert.throws(() => verifyEntry(signedEnvelope(body, OTHER), [SIGNER.der]), /signature/)
  assert.throws(() => verifyEntry(signedEnvelope(body), [SIGNER.der]), /canonical/)
})

test("only format version 2 bodies verify", () => {
  assert.ok(accepts(() => verifiedDoc(ROTATION)))
  for (const v of [1, 3, "2", undefined]) {
    assert.throws(() => verifiedDoc({ ...ROTATION, v }), /version 2/)
  }
})

test("only canonical JSON is read, in the envelope and in the body", () => {
  const spaced = utf8ToBytes(JSON.stringify(ROTATION, null, 1))
  assert.throws(() => verifyEntry(signedEnvelope(spaced), [SIGNER.der]), /canonical/)
  const newlined = concatBytes(
    storedEntry(jcs(ROTATION), Uint8Array.of(1, 2, 3)),
    utf8ToBytes("\n"),
  )
  assert.throws(() => readEnvelope(newlined), /canonical/)
})

test("the entry hash is over the exact body bytes, not a re-encoding", () => {
  // Canonical JSON sorts "10" before "9"; JSON.stringify of an object puts "9" first.
  const body = utf8ToBytes('{"10":0,"9":0,"v":2}')
  const { entryHash } = verifyEntry(signedEnvelope(body), [SIGNER.der])
  assert.ok(entryHash === sha256Hex(concatBytes(utf8ToBytes("c8s-public-chain-entry/v2\0"), body)))
})

test("a signed body nested past the parser depth is refused as not canonical", () => {
  const nested = (depth: number) =>
    utf8ToBytes(`{"a":${"[".repeat(depth)}${"]".repeat(depth)},"v":2}`)
  assert.ok(accepts(() => verifyEntry(signedEnvelope(nested(60)), [SIGNER.der])))
  assert.throws(() => verifyEntry(signedEnvelope(nested(100_000)), [SIGNER.der]), /canonical/)
})

test("signatures are strict DER under any of the keys, and a high S verifies", () => {
  const body = jcs(ROTATION)
  const der = sign("sha256", concatBytes(SIGN_DOMAIN, body), SIGNER.privateKey)
  const verifies = (signature: Uint8Array, keys: Uint8Array[]) =>
    accepts(() => verifyEntry({ body, signature }, keys))
  const longLength = concatBytes(Uint8Array.of(0x30, 0x81), der.subarray(1))
  const paddedR = concatBytes(Uint8Array.of(0x30, der[1] + 1, 0x02, der[3] + 1, 0), der.subarray(4))
  const compact = p256.Signature.fromBytes(der, "der").toBytes("compact")
  assert.ok(verifies(der, [OTHER.der, SIGNER.der]), "any of the keys")
  assert.ok(verifies(withS(der, false), [SIGNER.der]), "low S")
  assert.ok(verifies(withS(der, true), [SIGNER.der]), "high S")
  assert.ok(!verifies(concatBytes(der, Uint8Array.of(0)), [SIGNER.der]), "trailing byte")
  assert.ok(!verifies(longLength, [SIGNER.der]), "long-form length")
  assert.ok(!verifies(paddedR, [SIGNER.der]), "zero-padded r")
  assert.ok(!verifies(compact, [SIGNER.der]), "compact r||s")
  assert.ok(!verifies(der, []), "no keys")
  assert.ok(!verifies(der, [SIGNER.der, newSigner("P-384").der]), "a P-384 key")
})

test("keys must be uncompressed P-256 SPKI on the curve", () => {
  const body = jcs(ROTATION)
  const signature = sign("sha256", concatBytes(SIGN_DOMAIN, body), SIGNER.privateKey)
  const otherCurve = SIGNER.der.slice()
  otherCurve[20] ^= 1
  const offCurve = SIGNER.der.slice()
  offCurve[offCurve.length - 1] ^= 1
  for (const key of [otherCurve, offCurve]) {
    assert.throws(() => verifyEntry({ body, signature }, [key]), /P-256/)
  }
})

test("an envelope of at most 2 MiB is read", () => {
  const stored = (bodyChars: number) =>
    jcs({
      body_b64: "A".repeat(bodyChars),
      sig_b64: "c2ln",
    })
  const largest = stored(MAX_ENTRY_BYTES - 32)
  assert.equal(largest.length, MAX_ENTRY_BYTES)
  assert.ok(accepts(() => readEnvelope(largest)))
  assert.throws(() => readEnvelope(stored(MAX_ENTRY_BYTES - 28)), /2 MiB/)
})

test("envelopes hold canonical padded base64", () => {
  const body = bytesToBase64(jcs(ROTATION))
  for (const sig of ["c2lnMQ", "", "c2ln\nMQ==", "-_-_", "c2lnMR=="]) {
    const stored = jcs({
      body_b64: body,
      sig_b64: sig,
    })
    assert.ok(!accepts(() => readEnvelope(stored)), `sig_b64 case ${sig.length}`)
  }
})

test("refusals do not quote the input", () => {
  const marker = "quoted-marker"
  const stored = jcs({
    body_b64: "e30=",
    sig_b64: "c2ln",
    [marker]: 1,
  })
  assert.ok(!refusalText(() => readEnvelope(stored)).includes(marker))
  const badBase64 = jcs({
    body_b64: "e30=",
    sig_b64: marker,
  })
  assert.ok(!refusalText(() => readEnvelope(badBase64)).includes(marker))
})
