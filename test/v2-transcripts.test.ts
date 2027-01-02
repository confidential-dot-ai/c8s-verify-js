// Transcript vectors, copied byte for byte from
// github.com/confidential-dot-ai/attestation-spec test-vectors/transcripts.json at commit
// 0c56475593261e5c5c97decb8aa2ac47d0c2f415.
// To bump: copy the file from a newer spec commit, then update that commit and SPEC_VECTORS_SHA256.

import { test } from "node:test"
import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { sha384 } from "@noble/hashes/sha2.js"
import {
  base64ToBytes,
  bytesToHex,
  hexToBytes,
  strictBase64UrlToBytes as b64url,
} from "../src/base64.js"
import {
  callerData,
  lbPreimage,
  pqPreimage,
  routerKeyProofMessage,
  taEvidenceFresh,
  taPreimage,
  transcriptHash,
  type LbBinding,
  type PqBinding,
  type TaClaims,
} from "../src/v2/transcripts.js"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const VECTORS = join(ROOT, "test-vectors", "transcripts.json")
const SPEC_VECTORS_SHA256 = "9adc6b09a5b82609a1fad53b5d1838eb053f14d571efb258f245c0f7ae50f67a"

const STEP_COUNTS: Record<string, number> = {
  router_transcript: 8,
  router_key_proof: 1,
  ta_transcript: 1,
  ta_freshness: 5,
  binding_claims: 11,
  matched_workload_role: 2,
  router_snapshot: 7,
  router_dispatch: 9,
}

const STEPS_CHECKED_ELSEWHERE: Record<string, string> = {
  binding_claims: "the attest response decoder and the session's front-door check",
  matched_workload_role: "the mesh leaf's matched-workload stamp",
  router_snapshot: "the router",
  router_dispatch: "the router",
}

interface TranscriptCase {
  name: string
  input: any
  expected: any
}

const vectorBytes = await readFile(VECTORS)
const cases = (JSON.parse(vectorBytes.toString("utf8")) as { cases: TranscriptCase[] }).cases

const CHECKS: Record<string, (input: any, expected: any) => void> = {
  router_transcript: (input, expected) => {
    const preimage = sessionPreimage(input)
    assertTranscript(preimage, expected)
    // The mesh leaf's identity proof is ECDSA-SHA384 over the transcript, so it signs this digest.
    assert.equal(bytesToHex(sha384(transcriptHash(preimage))), expected.identity_proof_sha384)
  },
  router_key_proof: (input, expected) => {
    const message = routerKeyProofMessage(
      routerKey(input.router_key),
      hexToBytes(input.mesh_leaf_sha256),
    )
    assert.deepEqual(message, base64ToBytes(expected.preimage_b64))
    assert.equal(bytesToHex(sha384(message)), expected.sha384)
  },
  ta_transcript: (input, expected) => {
    assertTranscript(taPreimage(taClaims(input)), expected)
  },
  ta_freshness: (input, expected) => {
    const issuedAt: number = input.issued_at
    assert.equal(taEvidenceFresh(input.eval_time, { issuedAt }), expected)
  },
}

function sessionPreimage(input: any): Uint8Array {
  if (input.binding.mode === "lb") {
    return lbPreimage(lbBinding(input))
  } else if (input.binding.mode === "pq") {
    return pqPreimage(pqBinding(input))
  } else {
    assert.fail(`session mode ${input.binding.mode} is neither lb nor pq`)
  }
}

function assertTranscript(preimage: Uint8Array, expected: any): void {
  assert.deepEqual(preimage, base64ToBytes(expected.preimage_b64))
  assert.equal(bytesToHex(transcriptHash(preimage)), expected.sha384)
  assert.equal(bytesToHex(callerData(transcriptHash(preimage))), expected.caller_data_hex)
}

function mesh(input: any) {
  return {
    leafSha256: hexToBytes(input.mesh_leaf_sha256),
    caSha256: hexToBytes(input.mesh_ca_sha256),
  }
}

function lbBinding(input: any): LbBinding {
  return {
    frontDoorMode: input.binding.front_door_mode,
    nonce: b64url(input.nonce),
    servingLeafSha256: b64url(input.binding.serving_leaf_sha256),
    mesh: mesh(input),
    headHash: hexToBytes(input.head.hash),
  }
}

function pqBinding(input: any): PqBinding {
  const b = input.binding
  return {
    frontDoorMode: b.front_door_mode,
    nonce: b64url(input.nonce),
    xwingEk: b64url(b.xwing_ek),
    xwingCt: b64url(b.xwing_ct),
    sessionId: b64url(b.session_id),
    mesh: mesh(input),
    headHash: hexToBytes(input.head.hash),
    routerKey: b.router_key === undefined ? undefined : routerKey(b.router_key),
  }
}

function routerKey(key: any) {
  return {
    keyId: key.key_id,
    xwingEk: b64url(key.xwing_ek),
  }
}

function taClaims(input: any): TaClaims {
  return {
    clusterId: input.cluster_id,
    meshCaSpkiSha256: hexToBytes(input.mesh_ca_spki_sha256),
    genesis: hexToBytes(input.genesis),
    head: {
      seq: input.head.seq,
      hash: hexToBytes(input.head.hash),
    },
    issuedAt: input.issued_at,
  }
}

test("transcript vectors match the pinned spec copy", () => {
  assert.equal(createHash("sha256").update(vectorBytes).digest("hex"), SPEC_VECTORS_SHA256)
})

test("transcript vectors pin the number of cases of each step", () => {
  const counts: Record<string, number> = {}
  for (const c of cases) {
    counts[c.input.step] = (counts[c.input.step] ?? 0) + 1
  }
  assert.deepEqual(counts, STEP_COUNTS)
})

for (const c of cases) {
  const checkedBy = STEPS_CHECKED_ELSEWHERE[c.input.step]
  const skip = checkedBy === undefined ? false : `checked by ${checkedBy}`
  test(`transcript vector ${c.name}`, { skip }, () => {
    const check = CHECKS[c.input.step]
    assert.ok(check, `no check for step ${c.input.step}`)
    check(c.input, c.expected)
  })
}

function vectorInput(name: string): any {
  const c = cases.find((v) => v.name === name)
  assert.ok(c, `no transcript vector ${name}`)
  return c.input
}

function withField<T extends object, K extends keyof T>(value: T, key: K, field: T[K]): T {
  const copy = { ...value }
  copy[key] = field
  return copy
}

const short = new Uint8Array(31)
const oneByteLong = (width: number) => new Uint8Array(width + 1)
const widthError = (field: string, width: number) =>
  new RegExp(`transcript: ${field} must be ${width} bytes$`)
const uintError = (field: string) =>
  new RegExp(`transcript: ${field} must be a JSON uint, an integer from 0 to 2\\^53-1$`)

test("each fixed-width field of T_lb is checked", () => {
  const b = lbBinding(vectorInput("lb"))
  const shortMesh = (key: keyof typeof b.mesh) =>
    withField(b, "mesh", withField(b.mesh, key, short))
  assert.throws(() => lbPreimage(withField(b, "nonce", short)), widthError("nonce", 32))
  const servingLeaf = withField(b, "servingLeafSha256", short)
  assert.throws(() => lbPreimage(servingLeaf), widthError("serving leaf SHA-256", 32))
  assert.throws(() => lbPreimage(shortMesh("leafSha256")), widthError("mesh leaf SHA-256", 32))
  assert.throws(() => lbPreimage(shortMesh("caSha256")), widthError("mesh CA SHA-256", 32))
  assert.throws(() => lbPreimage(withField(b, "headHash", short)), widthError("head hash", 32))
})

test("each fixed-width field of T_pq is checked", () => {
  const b = pqBinding(vectorInput("pq-router-key"))
  const routerKey = withField(b.routerKey!, "xwingEk", oneByteLong(1216))
  const field = <K extends keyof PqBinding>(key: K, value: PqBinding[K]) =>
    pqPreimage(withField(b, key, value))
  assert.throws(() => field("nonce", oneByteLong(32)), widthError("nonce", 32))
  const ek = widthError("X-Wing encapsulation key", 1216)
  assert.throws(() => field("xwingEk", oneByteLong(1216)), ek)
  assert.throws(() => field("xwingCt", oneByteLong(1120)), widthError("X-Wing ciphertext", 1120))
  assert.throws(() => field("sessionId", oneByteLong(16)), widthError("session ID", 16))
  const shortMesh = (key: keyof typeof b.mesh) => field("mesh", withField(b.mesh, key, short))
  assert.throws(() => shortMesh("leafSha256"), widthError("mesh leaf SHA-256", 32))
  assert.throws(() => shortMesh("caSha256"), widthError("mesh CA SHA-256", 32))
  assert.throws(() => field("headHash", short), widthError("head hash", 32))
  const routerEk = widthError("router X-Wing encapsulation key", 1216)
  assert.throws(() => field("routerKey", routerKey), routerEk)
})

test("each fixed-width field of T_ta, the router key proof and caller data is checked", () => {
  const c = taClaims(vectorInput("ta"))
  const key = routerKey(vectorInput("router-key-proof").router_key)
  const shortKey = withField(key, "xwingEk", short)
  const headHash = withField(c, "head", withField(c.head, "hash", short))
  assert.throws(() => taPreimage(withField(c, "genesis", short)), widthError("genesis", 32))
  const spki = withField(c, "meshCaSpkiSha256", short)
  assert.throws(() => taPreimage(spki), widthError("mesh CA SPKI SHA-256", 32))
  assert.throws(() => taPreimage(headHash), widthError("head hash", 32))
  assert.throws(() => routerKeyProofMessage(key, short), widthError("mesh leaf SHA-256", 32))
  const routerEk = widthError("router X-Wing encapsulation key", 1216)
  assert.throws(() => routerKeyProofMessage(shortKey, new Uint8Array(32)), routerEk)
  assert.throws(() => callerData(new Uint8Array(32)), widthError("transcript", 48))
})

test("T_ta takes a head seq and an issued_at of 0 and refuses ones outside the JSON uint range", () => {
  const c = taClaims(vectorInput("ta"))
  const seq = (n: number) => withField(c, "head", withField(c.head, "seq", n))
  assert.deepEqual(taPreimage(withField(c, "issuedAt", 0)).slice(-8), new Uint8Array(8))
  assert.doesNotThrow(() => taPreimage(seq(0)))
  assert.throws(() => taPreimage(withField(c, "issuedAt", -1)), uintError("issued at"))
  assert.throws(() => taPreimage(withField(c, "issuedAt", 2 ** 53)), uintError("issued at"))
  assert.throws(() => taPreimage(seq(1.5)), uintError("head seq"))
})

test("TA evidence with a time outside the JSON uint range is not fresh", () => {
  const fresh = (evalTime: number, issuedAt: number) => taEvidenceFresh(evalTime, { issuedAt })
  assert.equal(fresh(Infinity, Infinity), false)
  assert.equal(fresh(1000, 999.5), false)
  assert.equal(fresh(1000.5, 1000), false)
  assert.equal(fresh(-1, 0), false)
  assert.equal(fresh(100, -1), false)
  assert.equal(fresh(2 ** 53, 2 ** 53), false)
})
