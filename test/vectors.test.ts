// Cross-language interoperability vectors, shared verbatim with c8s
// pkg/overenc/testdata (regenerated there with `go test -update`), copied
// byte for byte from c8s commit dc405d2a614725a03bc068934c31df0bcf2104fb
// (branch feat/tunnel-shared-sessions). Everything downstream of the recorded
// X-Wing ciphertext is deterministic, so these tests reproduce the handshake —
// seed-expanded keypair, decapsulation, identity transcript (route digest
// included), session secrets — and the v2 record layer — request key, sealed
// request, response frames — byte for byte against the Go implementation.

import { test } from "node:test"
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import {
  xwingKeyPairFromSeed,
  xwingDecapsulate,
  deriveSessionSecrets,
} from "../src/keyagreement.js"
import { identityTranscriptHash, lbTranscriptHash } from "../src/identity.js"
import { bytesToHex, hexToBytes, concatBytes } from "../src/base64.js"
import { cborEncode } from "../src/cbor.js"
import {
  ByteReader,
  deriveRequestKey,
  deriveResponseKey,
  importRequestSecret,
  openResponse,
  sealRequest,
} from "../src/tunnel.js"
import { TunnelServer } from "../src/tunnel-server.js"
import { createHash } from "node:crypto"

const vectorPath = (name: string) =>
  join(dirname(fileURLToPath(import.meta.url)), "..", "test-vectors", name)

interface HandshakeVectors {
  front_door_mode: string
  xwing_seed_hex: string
  xwing_ek_hex: string
  xwing_ct_hex: string
  shared_secret_hex: string
  leaf_der_hex: string
  ca_der_hex: string
  nonce_hex: string
  session_id_hex: string
  route_digest_hex: string
  transcript_hash_hex: string
  request_secret_hex: string
  exporter_hex: string
}

test("handshake golden vectors match the Go implementation byte for byte", async () => {
  const v = JSON.parse(
    await readFile(vectorPath("attest_pq_handshake_vectors.json"), "utf8"),
  ) as HandshakeVectors

  const kp = await xwingKeyPairFromSeed(hexToBytes(v.xwing_seed_hex))
  assert.equal(bytesToHex(kp.ek), v.xwing_ek_hex, "encapsulation key from seed")

  const ct = hexToBytes(v.xwing_ct_hex)
  const ss = await xwingDecapsulate(kp, ct)
  assert.equal(bytesToHex(ss), v.shared_secret_hex, "shared secret")

  const transcript = await identityTranscriptHash(
    v.front_door_mode,
    kp.ek,
    ct,
    hexToBytes(v.session_id_hex),
    hexToBytes(v.nonce_hex),
    hexToBytes(v.leaf_der_hex),
    hexToBytes(v.ca_der_hex),
    hexToBytes(v.route_digest_hex),
  )
  assert.equal(bytesToHex(transcript), v.transcript_hash_hex, "transcript hash")

  const secrets = await deriveSessionSecrets(ss, transcript)
  assert.equal(bytesToHex(secrets.requestSecret), v.request_secret_hex, "request secret")
  assert.equal(bytesToHex(secrets.exporter), v.exporter_hex, "exporter")
})

interface TunnelVectors {
  shared_secret_hex: string
  transcript_hash_hex: string
  session_id_hex: string
  request_secret_hex: string
  exporter_hex: string
  request_id_hex: string
  timestamp: number
  request_key_hex: string
  request_plaintext_hex: string
  request_body_hex: string
  response_id_hex: string
  response_key_hex: string
  response_frames: { final: boolean; plaintext_hex: string; frame_hex: string }[]
  response_body_hex: string
  response_body_plaintext_hex: string
}

const rawKey = async (key: CryptoKey) =>
  bytesToHex(new Uint8Array(await crypto.subtle.exportKey("raw", key)))

test("record layer v2 golden vectors match the Go implementation byte for byte", async () => {
  const v = JSON.parse(
    await readFile(vectorPath("tunnel_v2_vectors.json"), "utf8"),
  ) as TunnelVectors
  const sessionId = hexToBytes(v.session_id_hex)
  const requestId = hexToBytes(v.request_id_hex)
  const responseId = hexToBytes(v.response_id_hex)

  const secrets = await deriveSessionSecrets(
    hexToBytes(v.shared_secret_hex),
    hexToBytes(v.transcript_hash_hex),
  )
  assert.equal(bytesToHex(secrets.requestSecret), v.request_secret_hex, "request secret")
  assert.equal(bytesToHex(secrets.exporter), v.exporter_hex, "exporter")
  const secret = await importRequestSecret(secrets.requestSecret)
  assert.equal(await rawKey(await deriveRequestKey(secret, requestId, true)), v.request_key_hex)
  assert.equal(
    await rawKey(await deriveResponseKey(secret, requestId, responseId, true)),
    v.response_key_hex,
  )

  // The request envelope encodes as Go's does, and seals to the same body.
  const envelope = cborEncode({
    method: "POST",
    path: "/v1/chat/completions",
    headers: [["Content-Type", "application/json"]],
    body: new TextEncoder().encode('{"stream":true}'),
  })
  assert.equal(bytesToHex(envelope), v.request_plaintext_hex, "request envelope")
  const body = await sealRequest(secret, sessionId, envelope, requestId, BigInt(v.timestamp))
  assert.equal(bytesToHex(body), v.request_body_hex, "request body")

  const server = new TunnelServer(sessionId, secret)
  const opened = await server.openRequest(body)
  assert.equal(bytesToHex(opened.plaintext), v.request_plaintext_hex)
  assert.equal(opened.timestamp, BigInt(v.timestamp))

  // The vector's body is its response ID and its frames.
  const frames = v.response_frames
  assert.equal(
    v.response_body_hex,
    v.response_id_hex + frames.map((frame) => frame.frame_hex).join(""),
  )
  assert.deepEqual(
    frames.map((frame) => frame.final),
    frames.map((frame) => frame.frame_hex.startsWith("01")),
  )
  assert.equal(
    frames[0].plaintext_hex,
    bytesToHex(
      cborEncode({
        status: 200,
        headers: [["Content-Type", "text/event-stream"]],
      }),
    ),
    "response head",
  )

  // Every frame opens to its plaintext.
  const response = await openResponse(
    ByteReader.of(new Response(hexToBytes(v.response_body_hex))),
    {
      sessionId,
      requestId,
      responseKey: (id) => deriveResponseKey(secret, requestId, id),
    },
  )
  assert.equal(bytesToHex(response.head), frames[0].plaintext_hex, "frame 0")
  const reader = response.body.getReader()
  const chunks: string[] = []
  for (let r = await reader.read(); !r.done; r = await reader.read()) {
    chunks.push(bytesToHex(r.value))
  }
  assert.deepEqual(
    chunks,
    frames
      .slice(1)
      .map((frame) => frame.plaintext_hex)
      .filter((hex) => hex !== ""),
    "body frames",
  )
  assert.equal(chunks.join(""), v.response_body_plaintext_hex)

  // The server end seals the same body for the vector's response ID.
  const writer = await server.respond(requestId, responseId)
  const sealed = concatBytes(
    await writer.head(hexToBytes(frames[0].plaintext_hex)),
    await writer.write(hexToBytes(frames[1].plaintext_hex)),
    await writer.finish(),
  )
  assert.equal(bytesToHex(sealed), v.response_body_hex, "sealed response")
})

interface LBTranscriptVector {
  description: string
  front_door_mode: string
  nonce_b64: string
  serving_leaf_der_b64: string
  mesh_leaf_der_b64: string
  mesh_ca_der_b64: string
  route_digest_b64: string
  report_data_b64: string
}

const LB_VECTORS = vectorPath("attest_lb_transcript_vectors.json")

test("attest-lb transcript golden vectors match the Go implementation", async () => {
  const vectors = JSON.parse(await readFile(LB_VECTORS, "utf8")) as LBTranscriptVector[]
  assert.ok(vectors.length > 0)
  const b64 = (s: string) => new Uint8Array(Buffer.from(s, "base64"))
  for (const v of vectors) {
    const servingLeafSha256 = new Uint8Array(
      createHash("sha256").update(b64(v.serving_leaf_der_b64)).digest(),
    )
    const got = await lbTranscriptHash(
      v.front_door_mode,
      b64(v.nonce_b64),
      servingLeafSha256,
      b64(v.mesh_leaf_der_b64),
      b64(v.mesh_ca_der_b64),
      b64(v.route_digest_b64),
    )
    assert.equal(bytesToHex(got), bytesToHex(b64(v.report_data_b64)), v.description)
  }
})
