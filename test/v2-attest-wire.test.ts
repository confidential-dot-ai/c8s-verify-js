// Proof schema vectors, copied byte for byte from
// github.com/confidential-dot-ai/attestation-spec test-vectors/proof-schemas.json at commit
// 0c56475593261e5c5c97decb8aa2ac47d0c2f415.
// To bump: copy the file from a newer spec commit, then update that commit and SPEC_VECTORS_SHA256.

import { test } from "node:test"
import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { bytesToBase64, bytesToBase64Url, utf8ToBytes } from "../src/base64.js"
import {
  decodeAttestResponse,
  encodeLbRequest,
  encodePqRequest,
  MAX_ATTEST_RESPONSE_BYTES,
  parseAttestRequest,
  TranscriptMismatchError,
  type LbAttestRequest,
  type PqAttestRequest,
} from "../src/v2/attest-wire.js"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const VECTORS = join(ROOT, "test-vectors", "proof-schemas.json")
const SPEC_VECTORS_SHA256 = "4760ca50286cc5c68af8ebff6216ac6d1948a4e5f929ef93b4e0a2072090d067"

// Accepted by this layer; the TA runtime log profile, checked where the log is replayed, refuses it.
const REFUSED_LATER = new Set(["ta-allowlist-event"])

// A vector bundle, loosely typed so tests can damage it.
type Json = Record<string, any>

interface SchemaCase {
  name: string
  schema: string
  input: Json
  expected: boolean
}

const vectorBytes = await readFile(VECTORS)
const cases = (JSON.parse(vectorBytes.toString("utf8")) as { cases: SchemaCase[] }).cases
const requestCases = cases.filter((c) => c.schema === "attest-request.schema.json")
const responseCases = cases.filter((c) => c.schema === "attest.schema.json")
const byName = new Map(cases.map((c) => [c.name, c]))

function bundle(name: string): Json {
  return structuredClone(byName.get(name)!.input)
}

const lbRequest = (nonce: string): LbAttestRequest => ({
  mode: "lb",
  nonce,
})
const pqRequest = (nonce: string, xwingEk: string, wantRouterKey: boolean): PqAttestRequest => ({
  mode: "pq",
  nonce,
  xwing_ek: xwingEk,
  want_router_key: wantRouterKey,
})
const requestFor = (b: Json) =>
  b.binding.mode === "pq"
    ? pqRequest(b.nonce, b.binding.xwing_ek, b.binding.router_key !== undefined)
    : lbRequest(b.nonce)

const NOT_A_BUNDLE = "attest response is not a c8s/attest/v2 bundle"
const MISMATCH = "ERR_TRANSCRIPT_MISMATCH"

/** The code or message a decode of `b` is refused with, or undefined if it is accepted. */
async function refusal(b: Json, request = requestFor(b)): Promise<string | undefined> {
  try {
    await decodeAttestResponse(new Response(JSON.stringify(b)), request)
    return undefined
  } catch (e) {
    return e instanceof TranscriptMismatchError ? e.code : (e as Error).message
  }
}

const zeros = (n: number) => new Uint8Array(n)
const b64 = (n: number) => bytesToBase64(zeros(n))
const b64url = (n: number) => bytesToBase64Url(zeros(n))
const snp = (b: Json): Json => b.cluster.ta_evidence.attestation.evidence
const pieces = (b: Json): Json[] => b.router.attestation.collateral

test("the vectors are the pinned spec copy", () => {
  assert.equal(createHash("sha256").update(vectorBytes).digest("hex"), SPEC_VECTORS_SHA256)
  assert.equal(requestCases.length, 6)
  assert.equal(responseCases.length, 13)
})

for (const c of requestCases) {
  test(`request vector ${c.name}`, () => {
    if (c.expected) {
      parseAttestRequest(c.input)
    } else {
      assert.throws(() => parseAttestRequest(c.input), /not a c8s\/attest\/v2 request/)
    }
  })
}

for (const c of responseCases) {
  test(`response vector ${c.name}`, async () => {
    if (REFUSED_LATER.has(c.name)) {
      assert.equal(c.expected, false)
      assert.equal(await refusal(c.input), undefined)
      return
    }
    assert.equal(await refusal(c.input), c.expected ? undefined : NOT_A_BUNDLE)
  })
}

test("the encoders build the spec's requests of the fixed sizes only", () => {
  const lb = byName.get("get-query-lb")!.input
  const pq = byName.get("post-body-pq")!.input
  const bytes = (s: string) => Buffer.from(s, "base64url")
  assert.deepEqual(Object.fromEntries(new URLSearchParams(encodeLbRequest(bytes(lb.nonce)))), lb)
  assert.deepEqual(encodePqRequest(bytes(pq.nonce), bytes(pq.xwing_ek), pq.want_router_key), pq)
  assert.equal(encodePqRequest(bytes(pq.nonce), bytes(pq.xwing_ek), true).want_router_key, true)
  assert.throws(() => encodeLbRequest(zeros(33)), /not a c8s\/attest\/v2 request/)
  assert.throws(() => encodePqRequest(zeros(32), zeros(1215), false), /request/)
})

test("a response that does not answer its request is a transcript mismatch", async () => {
  const lb = bundle("lb-tdx-carry-shape")
  const pq = bundle("pq-shape")
  const withKey = bundle("pq-router-key-shape")
  const ek = pq.binding.xwing_ek
  const request = pqRequest(pq.nonce, ek, false)
  const decoded = decodeAttestResponse(new Response(JSON.stringify(pq)), request)
  request.nonce = b64url(32)
  assert.equal((await decoded).nonce, pq.nonce, "the request is read before the response")
  assert.equal(await refusal(pq, pqRequest(b64url(32), ek, false)), MISMATCH, "nonce")
  assert.equal(await refusal(pq, pqRequest(pq.nonce, ek, true)), MISMATCH, "router key missing")
  const unwanted = pqRequest(withKey.nonce, withKey.binding.xwing_ek, false)
  assert.equal(await refusal(withKey, unwanted), MISMATCH, "router key unwanted")
  assert.equal(await refusal(pq, pqRequest(pq.nonce, b64url(1216), false)), MISMATCH, "client key")
  assert.equal(await refusal(pq, lbRequest(pq.nonce)), MISMATCH, "lb request, pq bundle")
  assert.equal(await refusal(lb, pqRequest(lb.nonce, ek, false)), MISMATCH, "pq request, lb bundle")
})

test("sizes, encodings, counts and the schema id are checked", async () => {
  const damaged: [string, string, (b: Json) => void][] = [
    ["lb-tdx-carry-shape", "31-byte nonce", (b) => (b.nonce = b64url(31))],
    ["pq-shape", "1215-byte xwing_ek", (b) => (b.binding.xwing_ek = b64url(1215))],
    ["pq-shape", "1119-byte xwing_ct", (b) => (b.binding.xwing_ct = b64url(1119))],
    ["pq-shape", "15-byte session_id", (b) => (b.binding.session_id = b64url(15))],
    ["lb-snp-ta-shape", "1183-byte report", (b) => (snp(b).attestation_report = b64(1183))],
    ["lb-snp-ta-shape", "48-byte log", (b) => (snp(b).event_log = b64(48))],
    ["lb-tdx-carry-shape", "33-byte nonce", (b) => (b.nonce = b64url(33))],
    ["lb-tdx-carry-shape", "unpadded b64", (b) => (b.router.trust_anchor_b64 = "AAAAAA")],
    ["lb-tdx-carry-shape", "b64 pad bits", (b) => (b.router.trust_anchor_b64 = "AB==")],
    ["pq-shape", "idle TTL 0", (b) => (b.binding.session_idle_ttl_sec = 0)],
    ["pq-shape", "padded b64url", (b) => (b.router.identity_proof.signature = b64url(16) + "==")],
    ["pq-shape", "3 TDX pieces", (b) => pieces(b).pop()],
    ["pq-shape", "repeated URL", (b) => (pieces(b)[1].url = pieces(b)[0].url)],
    ["pq-shape", "schema v1", (b) => (b.schema = "c8s/attest/v1")],
    ["pq-shape", "105-byte signature", (b) => (b.router.identity_proof.signature = b64url(105))],
    ["pq-shape", "bare PEM body", (b) => (b.router.mesh_leaf_pem = b64(64))],
  ]
  for (const [name, what, damage] of damaged) {
    const b = bundle(name)
    const request = requestFor(b)
    damage(b)
    assert.equal(await refusal(b, request), NOT_A_BUNDLE, what)
  }
})

test("unknown fields are refused at every level", async () => {
  const levels: ((b: Json) => Json)[] = [
    (b) => b,
    (b) => b.binding,
    (b) => b.binding.router_key,
    (b) => b.router,
    (b) => b.router.attestation,
    (b) => b.router.attestation.evidence,
    (b) => snp(b),
    (b) => snp(b).cert_chain,
    (b) => b.router.attestation.collateral[0],
    (b) => b.router.rtlog,
    (b) => b.router.rtlog.events[0],
    (b) => b.router.identity_proof,
    (b) => b.cluster,
    (b) => b.cluster.ta_evidence,
    (b) => b.cluster.ta_evidence.head,
    (b) => b.cluster.public_log,
    (b) => b.cluster.public_log.entries[0],
  ]
  for (const [i, level] of levels.entries()) {
    const b = bundle("pq-router-key-shape")
    b.cluster.ta_evidence = bundle("lb-snp-ta-shape").cluster.ta_evidence
    level(b).extra = "x"
    assert.equal(await refusal(b), NOT_A_BUNDLE, `level ${i}`)
  }
})

test("the response is strict JSON of few values, each number a uint", async () => {
  const b = bundle("lb-tdx-carry-shape")
  const text = JSON.stringify(b)
  const refused: [string, RegExp][] = [
    [text.replace(/^\{/, `{"nonce":${JSON.stringify(b.nonce)},`), /not strict JSON/],
    [text.replace('"entries":[', `"entries":[${"[],".repeat(1 << 14)}`), /value limit/],
    ...["$1.0", "-0", "1e3", "9007199254740992"].map((n): [string, RegExp] => [
      text.replace(/"issued_at":(\d+)/, `"issued_at":${n}`),
      /not a c8s\/attest\/v2 bundle/,
    ]),
  ]
  for (const [raw, message] of refused) {
    assert.notEqual(raw, text)
    await assert.rejects(decodeAttestResponse(new Response(raw), requestFor(b)), message)
  }
})

test("the response is capped at 1 MiB before it is parsed", async () => {
  const b = bundle("lb-tdx-carry-shape")
  const padded = new Uint8Array(MAX_ATTEST_RESPONSE_BYTES).fill(0x20)
  padded.set(utf8ToBytes(JSON.stringify(b)))
  assert.equal((await decodeAttestResponse(new Response(padded), requestFor(b))).nonce, b.nonce)
  const over = new Uint8Array(MAX_ATTEST_RESPONSE_BYTES + 1).fill(0x78)
  await assert.rejects(decodeAttestResponse(new Response(over), requestFor(b)), /exceeds 1 MiB/)
})
