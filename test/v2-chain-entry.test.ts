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

import {
  base64ToBytes,
  bytesToBase64,
  concatBytes,
  hexToBytes,
  utf8ToBytes,
} from "../src/base64.js"
import { canonicalize } from "../src/jcs.js"
import { parseStrictJson } from "../src/strict-json.js"
import {
  MAX_ENTRY_BYTES,
  parsePublicEntry,
  readEnvelope,
  verifyEntry,
} from "../src/v2/chain-entry.js"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const SPEC_VECTORS_SHA256: Record<string, string> = {
  "chain.json": "b22095bfbce2792e0e3e7ac79fa8800477dab0f058a8a71f6daba86d89161801",
  "chains-schemas.json": "82a3f4c253c2d042ad9fc0fc6b2662b559c5a5a05ed4e4aceb6ac40118d75229",
}
// The spec vectors' operator key text that is not a public key; see withRealKeys.
const PLACEHOLDER_KEY_SHA256 = "a9db8943a91d0d7ff205d104c475da99f719335f575170819bb8b54f6dc7ff77"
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
// SEQUENCE(57) { SEQUENCE(19) { id-ecPublicKey, prime256v1 }, BIT STRING(34) }
const COMPRESSED_P256_PREFIX = "3039301306072a8648ce3d020106082a8648ce3d030107032200"

const keyOf = (signer: Signer) => ({
  der: signer.der,
  pem: signer.pem,
})

function spkiPem(key: KeyObject): string {
  return key.export({
    type: "spki",
    format: "pem",
  }) as string
}

const pemOf = (der: Uint8Array) =>
  `-----BEGIN PUBLIC KEY-----\n${bytesToBase64(der)}\n-----END PUBLIC KEY-----\n`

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
const parsedDoc = (doc: unknown) => parsePublicEntry(verifiedDoc(doc).body)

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

// Replaces each placeholder key text with a real P-256 key.
function withRealKeys(input: unknown): { doc: unknown; replaced: number } {
  let replaced = 0
  const doc: unknown = JSON.parse(JSON.stringify(input), (_, value: unknown) => {
    if (typeof value === "string" && sha256Hex(value) === PLACEHOLDER_KEY_SHA256) {
      replaced++
      return SIGNER.pem
    }
    return value
  })
  return {
    doc,
    replaced,
  }
}

// A public entry vector's body, with real keys in place of the placeholder.
function specEntry(name: string): Record<string, any> {
  const vector = bySchema("public-entry.schema.json").find((c) => c.name === name)
  assert.ok(vector, name)
  return withRealKeys(vector.input).doc as Record<string, any>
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

test("public entry schema vectors, signed and verified first", () => {
  const cases = bySchema("public-entry.schema.json")
  assert.equal(cases.length, 15)
  let replaced = 0
  for (const c of cases) {
    const { doc, replaced: count } = withRealKeys(c.input)
    replaced += count
    if (c.expected) {
      parsedDoc(doc)
    } else {
      assert.throws(() => parsedDoc(doc), /public entry schema|version 2/, c.name)
    }
  }
  assert.equal(replaced, 11)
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

test("unknown entry types and fields are refused", () => {
  assert.ok(accepts(() => parsedDoc(ROTATION)))
  const refused = {
    "unknown type": {
      ...ROTATION,
      type: "operator_key",
    },
    "unknown entry field": {
      ...ROTATION,
      note: "x",
    },
    "unknown payload field": {
      ...ROTATION,
      payload: {
        ...ROTATION.payload,
        note: "x",
      },
    },
  }
  for (const [name, doc] of Object.entries(refused)) {
    assert.ok(!accepts(() => parsedDoc(doc)), name)
  }
})

test("genesis is entry 0 only, and its key and build sets are non-empty and distinct", () => {
  const genesis = specEntry("public-genesis")
  const withPayload = (change: object) => ({
    ...genesis,
    payload: {
      ...genesis.payload,
      ...change,
    },
  })
  const parsed = parsedDoc(genesis)
  assert.ok(parsed.type === "genesis")
  assert.deepEqual(parsed.payload.operator_keys, [keyOf(SIGNER)])
  const refused = {
    "genesis at seq 1": {
      ...genesis,
      seq: 1,
    },
    "no operator keys": withPayload({
      operator_keys: [],
    }),
    "seven replica slots": withPayload({
      replica_slots: 7,
    }),
    "a repeated build": withPayload({
      accepted_ta: [genesis.payload.accepted_ta[0], genesis.payload.accepted_ta[0]],
    }),
  }
  for (const [name, doc] of Object.entries(refused)) {
    assert.ok(!accepts(() => parsedDoc(doc)), name)
  }
})

test("TDX builds and pools parse, and a pool appears once", () => {
  const tdx = (item: unknown) => ({
    ...(item as object),
    platform: "tdx",
    boot: {
      tdx: {
        mrtd: "a".repeat(96),
        rtmr1: "b".repeat(96),
        rtmr2: "c".repeat(96),
      },
    },
  })
  const ta = specEntry("public-ta")
  const builds = [...ta.payload.builds, tdx(ta.payload.builds[0])]
  const parsedTa = parsedDoc({
    ...ta,
    payload: { builds },
  })
  assert.ok(parsedTa.type === "accepted_ta" && parsedTa.payload.builds[1].platform === "tdx")
  const nodes = specEntry("public-pools")
  const pool = nodes.payload.pools[0]
  const withPools = (pools: unknown[]) => ({
    ...nodes,
    payload: { pools },
  })
  assert.ok(accepts(() => parsedDoc(withPools([pool, tdx(pool)]))))
  assert.ok(accepts(() => parsedDoc(withPools([]))))
  assert.ok(!accepts(() => parsedDoc(withPools([pool, pool]))), "a repeated pool")
})

test("seq is a safe integer and prev is lowercase hex", () => {
  const withSeq = (seq: number) => ({
    ...ROTATION,
    seq,
  })
  assert.ok(accepts(() => parsedDoc(withSeq(2 ** 53 - 1))))
  const unsafe = String(Buffer.from(jcs(withSeq(1)))).replace('"seq":1,', `"seq":${2 ** 53},`)
  assert.throws(() => verifyEntry(signedEnvelope(utf8ToBytes(unsafe)), [SIGNER.der]), /canonical/)
  const upperPrev = {
    ...ROTATION,
    prev: "AB".repeat(32),
  }
  assert.ok(!accepts(() => parsedDoc(upperPrev)), "uppercase prev")
})

test("builds, URLs, CA keys and routes payloads are checked", () => {
  const ta = specEntry("public-ta")
  const genesis = specEntry("public-genesis")
  const build = ta.payload.builds[0]
  const withPayload = (entry: Record<string, any>, payload: unknown) => ({
    ...entry,
    payload,
  })
  const withUrl = (url: string) =>
    withPayload(ta, {
      builds: [
        {
          ...build,
          boot_ref: {
            ...build.boot_ref,
            url,
          },
        },
      ],
    })
  const withCaKey = (body: string) =>
    withPayload(genesis, {
      ...genesis.payload,
      ca_pubkey_pem: `-----BEGIN PUBLIC KEY-----\n${body}\n-----END PUBLIC KEY-----\n`,
    })
  const refused = {
    "no builds": withPayload(ta, {
      builds: [],
    }),
    "an http URL": withUrl("http://x.test/a"),
    "a bad escape in a URL": withUrl("https://x.test/%zz"),
    "a CA key that is not PEM": withCaKey("!"),
    "a CA key body of one character": withCaKey("A"),
    "a CA key body with short padding": withCaKey("A="),
    "a routes payload array": withPayload(specEntry("public-routes"), []),
  }
  for (const [name, doc] of Object.entries(refused)) {
    assert.ok(!accepts(() => parsedDoc(doc)), name)
  }
})

test("a routes payload is the canonical bytes of the signed payload", () => {
  const routes = specEntry("public-routes")
  // Canonical JSON sorts "10" before "9"; JSON.stringify of an object puts "9" first.
  const payload = Object.assign(
    JSON.parse('{"10":0,"9":0,"__proto__":0}') as object,
    routes.payload,
  )
  const entry = parsedDoc({
    ...routes,
    payload,
  })
  assert.ok(entry.type === "routes")
  assert.deepEqual(entry.payload, jcs(payload))
})

test("only bodies that verifyEntry made parse, as they were signed", () => {
  const forged = {
    bytes: jcs(ROTATION),
  }
  assert.throws(() => parsePublicEntry(forged as never), /verifyEntry/)
  const signed = signedEnvelope(jcs(ROTATION))
  const envelope = {
    ...signed,
    body: Buffer.from(signed.body),
  }
  const { body } = verifyEntry(envelope, [SIGNER.der])
  envelope.body.fill(0)
  assert.equal(parsePublicEntry(body).cluster, ROTATION.cluster)
  assert.throws(() => parsePublicEntry({ ...body }), /verifyEntry/)
})

test("an operator key set holds each public key once and only P-256 keys, as DER and text", () => {
  const withKeys = (keys: string[]) => ({
    ...ROTATION,
    payload: { keys },
  })
  const rotation = parsedDoc(withKeys([SIGNER.pem, OTHER.pem]))
  assert.ok(rotation.type === "operator_keys")
  assert.deepEqual(rotation.payload.keys, [keyOf(SIGNER), keyOf(OTHER)])
  const crlf = SIGNER.pem.replaceAll("\n", "\r\n")
  const kept = parsedDoc(withKeys([crlf]))
  assert.ok(kept.type === "operator_keys" && kept.payload.keys[0].pem === crlf)
  assert.throws(() => parsedDoc(withKeys([SIGNER.pem, crlf])), /repeat a key/)
  assert.throws(() => parsedDoc(withKeys([newSigner("P-384").pem])), /P-256/)
})

test("a CA key is an uncompressed P-256, P-384 or P-521 key, as DER and text", () => {
  const genesis = specEntry("public-genesis")
  const withCa = (pem: string) => ({
    ...genesis,
    payload: {
      ...genesis.payload,
      ca_pubkey_pem: pem,
    },
  })
  for (const curve of ["P-256", "P-384", "P-521"]) {
    const ca = newSigner(curve)
    const crlf = ca.pem.replaceAll("\n", "\r\n")
    const entry = parsedDoc(withCa(crlf))
    assert.ok(entry.type === "genesis")
    assert.deepEqual(entry.payload.ca_pubkey_pem, {
      der: ca.der,
      pem: crlf,
    })
  }
  const offCurve = SIGNER.der.slice()
  offCurve[offCurve.length - 1] ^= 1
  const compressed = concatBytes(hexToBytes(COMPRESSED_P256_PREFIX), SIGNER.der.subarray(26, 59))
  compressed[26] = 2
  const refused = {
    "an RSA key": spkiPem(
      generateKeyPairSync("rsa", {
        modulusLength: 2048,
      }).publicKey,
    ),
    "an Ed25519 key": spkiPem(generateKeyPairSync("ed25519").publicKey),
    "a P-224 key": newSigner("P-224").pem,
    "a body that is not SPKI": pemOf(new Uint8Array(3)),
    "an off-curve point": pemOf(offCurve),
    "a compressed point": pemOf(compressed),
  }
  for (const [name, pem] of Object.entries(refused)) {
    assert.throws(() => parsedDoc(withCa(pem)), /CA key is not/, name)
  }
})

test("a wide body that fails the schema gets the schema refusal", () => {
  const wide = {
    ...ROTATION,
    payload: {
      keys: new Array<number>(600_000).fill(0),
    },
  }
  assert.throws(() => parsedDoc(wide), /public entry schema/)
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
  const entry = {
    ...ROTATION,
    [marker]: 1,
  }
  assert.ok(!refusalText(() => parsedDoc(entry)).includes(marker))
})
