// Trust anchor vectors, copied byte for byte from
// github.com/confidential-dot-ai/attestation-spec test-vectors/boot-schemas.json at commit
// 0c56475593261e5c5c97decb8aa2ac47d0c2f415.
// To bump: copy the file from a newer spec commit, then update that commit and SPEC_VECTORS_SHA256.

import { test } from "node:test"
import assert from "node:assert/strict"
import { createHash, generateKeyPairSync } from "node:crypto"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { utf8ToBytes } from "../src/base64.js"
import { canonicalize } from "../src/jcs.js"
import { decodeOnePEM } from "../src/pem.js"
import { parseStrictJson } from "../src/strict-json.js"
import { parseOperatorKeys } from "../src/v2/operator-keys.js"
import { MAX_TRUST_ANCHOR_BYTES, parseTrustAnchor } from "../src/v2/trust-anchor.js"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const SPEC_VECTORS_SHA256 = "3650f7021012c2e2245e2a232dd888971546b301b1f8cd03d96748cb59410259"
const SPEC_ANCHOR_CASES = 20
const SPEC_CANONICAL_ANCHOR_CASES = 4
// Most vectors carry one operator key text that decodes to 3 bytes: they test structure only.
const PLACEHOLDER_KEY_SHA256 = "07cca1b4e524d2b2aa62ecb08839dc0007cb22fae438ef2c8f01699bf9f398fe"

const SCHEMA_MISMATCH = /trust anchor does not match its schema$/
const NOT_P256 = /operator key is not an uncompressed P-256 public key$/
const REPEATED = /operator keys repeat a key$/

type Doc = Record<string, unknown>

interface VectorCase<I, E> {
  name: string
  schema?: string
  input: I
  expected: E
}

const sha256Hex = (data: string | Uint8Array) => createHash("sha256").update(data).digest("hex")
const bootBytes = await readFile(join(ROOT, "test-vectors", "boot-schemas.json"))
const canonicalBytes = await readFile(join(ROOT, "test-vectors", "canonical.json"))
const anchorCases = (
  JSON.parse(bootBytes.toString("utf8")) as { cases: VectorCase<Doc, boolean>[] }
).cases.filter((c) => c.schema === "trust-anchor.schema.json")
const canonicalCases = (
  JSON.parse(canonicalBytes.toString("utf8")) as {
    cases: VectorCase<{ raw: string }, { canonical: boolean }>[]
  }
).cases.filter((c) => c.name.startsWith("anchor-"))

function operatorKeysOf(raw: string): string[] {
  return (JSON.parse(raw) as { operator_keys: string[] }).operator_keys
}

function specP256Key(): string {
  const source = canonicalCases.find((c) => c.name === "anchor-ta-without-identity")
  if (source === undefined) {
    throw new Error("the spec vectors lost anchor-ta-without-identity")
  }
  return operatorKeysOf(source.input.raw)[0]
}

const SPEC_P256_KEY = specP256Key()

function realKeyFor(key: string): string {
  return sha256Hex(key) === PLACEHOLDER_KEY_SHA256 ? SPEC_P256_KEY : key
}

function withRealKeys(doc: Doc): Doc {
  if (!Array.isArray(doc.operator_keys)) {
    return doc
  }
  return {
    ...doc,
    operator_keys: doc.operator_keys.map(realKeyFor),
  }
}

function publicKeyPem(namedCurve: string): string {
  const { publicKey } = generateKeyPairSync("ec", {
    namedCurve,
  })
  return publicKey.export({
    type: "spki",
    format: "pem",
  }) as string
}

const KEY = publicKeyPem("P-256")
const KEY_DER = decodeOnePEM(KEY, "PUBLIC KEY")

const TA_ANCHOR: Doc = {
  schema: "c8s-trust-anchor/v1",
  cluster_id: "c8s-test",
  operator_keys: [KEY],
  role: "ta",
  ta: {
    replica_slots: 1,
  },
}

const WORKER_ANCHOR: Doc = {
  schema: "c8s-trust-anchor/v1",
  cluster_id: "c8s-test",
  operator_identity: "https://operator.example/keys",
  operator_keys: [KEY],
  role: "worker",
  worker: {
    pool: "gpu",
    ta_genesis: "ab".repeat(32),
    front_door_mode: "ta",
    nvidia_gpu_models: ["H100"],
  },
}

function anchorBytes(doc: unknown): Uint8Array {
  return canonicalize(parseStrictJson(utf8ToBytes(JSON.stringify(doc))))
}

function accepts(raw: Uint8Array): boolean {
  try {
    parseTrustAnchor(raw)
    return true
  } catch {
    return false
  }
}

function edited(base: Doc, edit: (doc: Doc) => void): Uint8Array {
  const doc = structuredClone(base)
  edit(doc)
  return anchorBytes(doc)
}

function section(doc: Doc): Doc {
  return (doc.ta ?? doc.worker) as Doc
}

function withDerKeys(doc: Doc): Doc {
  return {
    ...doc,
    operator_keys: [KEY_DER],
  }
}

test("trust anchor vectors match the pinned spec copy", () => {
  assert.equal(sha256Hex(bootBytes), SPEC_VECTORS_SHA256)
})

test("the spec's real key is a P-256 operator key", () => {
  assert.equal(parseOperatorKeys([SPEC_P256_KEY]).length, 1)
})

test("every trust anchor vector gets its expected answer", () => {
  assert.equal(anchorCases.length, SPEC_ANCHOR_CASES)
  for (const c of anchorCases) {
    assert.equal(accepts(anchorBytes(withRealKeys(c.input))), c.expected, c.name)
  }
})

test("canonical anchor vectors get their expected answer", () => {
  assert.equal(canonicalCases.length, SPEC_CANONICAL_ANCHOR_CASES)
  for (const c of canonicalCases) {
    const raw = operatorKeysOf(c.input.raw).reduce(
      (r, k) => r.replaceAll(JSON.stringify(k), JSON.stringify(realKeyFor(k))),
      c.input.raw,
    )
    assert.equal(accepts(utf8ToBytes(raw)), c.expected.canonical, c.name)
  }
})

test("the digest is over the exact input bytes", () => {
  const raw = anchorBytes(WORKER_ANCHOR)
  const { anchor, digest } = parseTrustAnchor(raw)
  assert.equal(digest, `sha256:${sha256Hex(raw)}`)
  assert.deepEqual(anchor, withDerKeys(WORKER_ANCHOR))
})

test("a TA anchor keeps its KMS pin", () => {
  const doc = structuredClone(TA_ANCHOR)
  section(doc).kms_tls_spki_sha256 = "sha256:" + "cd".repeat(32)
  assert.deepEqual(parseTrustAnchor(anchorBytes(doc)).anchor, withDerKeys(doc))
})

test("absent and empty GPU model lists stay apart", () => {
  const absent = structuredClone(WORKER_ANCHOR)
  delete section(absent).nvidia_gpu_models
  const empty = structuredClone(WORKER_ANCHOR)
  section(empty).nvidia_gpu_models = []
  assert.deepEqual(parseTrustAnchor(anchorBytes(absent)).anchor, withDerKeys(absent))
  assert.deepEqual(parseTrustAnchor(anchorBytes(empty)).anchor, withDerKeys(empty))
})

test("front door mode none is reported as written", () => {
  const raw = edited(WORKER_ANCHOR, (d) => (section(d).front_door_mode = "none"))
  const { anchor } = parseTrustAnchor(raw)
  assert.ok(anchor.role === "worker")
  assert.equal(anchor.worker.front_door_mode, "none")
})

test("the size cap admits 64 KiB and no more", () => {
  const overhead = anchorBytes(TA_ANCHOR).length - "c8s-test".length
  const anchorOfSize = (n: number) =>
    edited(TA_ANCHOR, (d) => (d.cluster_id = "x".repeat(n - overhead)))
  assert.equal(MAX_TRUST_ANCHOR_BYTES, 65536)
  assert.equal(anchorOfSize(MAX_TRUST_ANCHOR_BYTES).length, MAX_TRUST_ANCHOR_BYTES)
  assert.ok(accepts(anchorOfSize(MAX_TRUST_ANCHOR_BYTES)))
  assert.throws(
    () => parseTrustAnchor(anchorOfSize(MAX_TRUST_ANCHOR_BYTES + 1)),
    /trust anchor is over 64 KiB$/,
  )
})

test("non-canonical input is refused as such", () => {
  const raw = utf8ToBytes(JSON.stringify(TA_ANCHOR, null, 1))
  assert.throws(() => parseTrustAnchor(raw), /trust anchor is not canonical JSON$/)
})

const setIdentity = (url: string) => (d: Doc) => (d.operator_identity = url)

const ACCEPTED: [string, Doc, (doc: Doc) => void][] = [
  [
    "an IPv6 operator_identity with port, query and fragment",
    TA_ANCHOR,
    setIdentity("https://[::1]:8443/x?y#z"),
  ],
  ["a bad escape in the query, which url.Parse skips", TA_ANCHOR, setIdentity("https://h/?%zz")],
  ["three replica slots", TA_ANCHOR, (d) => (section(d).replica_slots = 3)],
  ["front door acme", WORKER_ANCHOR, (d) => (section(d).front_door_mode = "acme")],
  ["front door webpki", WORKER_ANCHOR, (d) => (section(d).front_door_mode = "webpki")],
  ["two operator keys", TA_ANCHOR, (d) => (d.operator_keys = [KEY, publicKeyPem("P-256")])],
]

for (const [name, base, edit] of ACCEPTED) {
  test(`a trust anchor with ${name} is accepted`, () => {
    assert.ok(accepts(edited(base, edit)))
  })
}

const SCHEMA_MISMATCHES: [string, Doc, (doc: Doc) => void][] = [
  ["an operator_identity with no host", TA_ANCHOR, setIdentity("https://")],
  ["an uppercase scheme", TA_ANCHOR, setIdentity("HTTPS://operator.example")],
  ["userinfo", TA_ANCHOR, setIdentity("https://u@operator.example")],
  ["a six-digit port", TA_ANCHOR, setIdentity("https://operator.example:123456")],
  ["a space in the path", TA_ANCHOR, setIdentity("https://operator.example/a b")],
  ["a backslash in the path", TA_ANCHOR, setIdentity("https://operator.example/a\\b")],
  ["a tab in the path", TA_ANCHOR, setIdentity("https://operator.example/\t")],
  ["a line feed in the path", TA_ANCHOR, setIdentity("https://operator.example/\n")],
  ["a control character in the path", TA_ANCHOR, setIdentity("https://operator.example/\x01")],
  ["a non-ASCII path", TA_ANCHOR, setIdentity("https://operator.example/\u00e9")],
  ["a bad escape in the path", TA_ANCHOR, setIdentity("https://operator.example/%zz")],
  ["a bad escape in the fragment", TA_ANCHOR, setIdentity("https://operator.example/#?%4z")],
  ["a bracketed host that is not IPv6", TA_ANCHOR, setIdentity("https://[:::]/m")],
  ["a bracketed IPv4 host", TA_ANCHOR, setIdentity("https://[1.2.3.4]/")],
  ["another schema", TA_ANCHOR, (d) => (d.schema = "c8s-trust-anchor/v2")],
  ["no replica slots", TA_ANCHOR, (d) => (section(d).replica_slots = 0)],
  ["two replica slots", TA_ANCHOR, (d) => (section(d).replica_slots = 2)],
  ["seven replica slots", TA_ANCHOR, (d) => (section(d).replica_slots = 7)],
  [
    "an uppercase KMS pin",
    TA_ANCHOR,
    (d) => (section(d).kms_tls_spki_sha256 = "sha256:" + "A".repeat(64)),
  ],
  ["a 65-character genesis", WORKER_ANCHOR, (d) => (section(d).ta_genesis = "a".repeat(65))],
  ["an empty cluster_id", TA_ANCHOR, (d) => (d.cluster_id = "")],
  ["an empty pool", WORKER_ANCHOR, (d) => (section(d).pool = "")],
  ["a NUL in the pool", WORKER_ANCHOR, (d) => (section(d).pool = "a\0")],
  ["an empty GPU model", WORKER_ANCHOR, (d) => (section(d).nvidia_gpu_models = [""])],
  ["a NUL in a GPU model", WORKER_ANCHOR, (d) => (section(d).nvidia_gpu_models = ["a\0"])],
]

for (const [name, base, edit] of SCHEMA_MISMATCHES) {
  test(`a trust anchor with ${name} is refused`, () => {
    assert.throws(() => parseTrustAnchor(edited(base, edit)), SCHEMA_MISMATCH)
  })
}

test("a trust anchor refuses a key that parseOperatorKeys refuses", () => {
  const p384 = edited(TA_ANCHOR, (d) => (d.operator_keys = [publicKeyPem("P-384")]))
  const repeated = edited(TA_ANCHOR, (d) => (d.operator_keys = [KEY, KEY]))
  assert.throws(() => parseTrustAnchor(p384), NOT_P256)
  assert.throws(() => parseTrustAnchor(repeated), REPEATED)
})

test("refusals do not quote the input", () => {
  const marker = "MARKER".repeat(8)
  const inputs = [
    utf8ToBytes(` {"${marker}":1}`),
    edited(TA_ANCHOR, (d) => (d[marker] = 1)),
    edited(WORKER_ANCHOR, (d) => (section(d)[marker] = 1)),
    edited(
      TA_ANCHOR,
      (d) =>
        (d.operator_keys = [`-----BEGIN PUBLIC KEY-----\n${marker}\n-----END PUBLIC KEY-----\n`]),
    ),
  ]
  for (const raw of inputs) {
    assert.throws(
      () => parseTrustAnchor(raw),
      (e: Error) => !e.message.includes(marker) && e.cause === undefined,
    )
  }
})
