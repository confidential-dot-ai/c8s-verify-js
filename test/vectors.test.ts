// Cross-language interoperability vectors, shared verbatim with c8s
// pkg/overenc/testdata (regenerated there with `go test -update`), copied
// byte for byte from c8s: tunnel_v2_vectors.json from commit
// 5aec84761899e859af662fc1ad11e08f81aacad5 of branch
// feat/attest-pq-following-sessions, attest_pq_handshake_vectors.json from commit
// dc405d2a614725a03bc068934c31df0bcf2104fb of branch
// feat/tunnel-shared-sessions. Everything downstream of the recorded
// X-Wing ciphertext is deterministic, so these tests reproduce the handshake —
// seed-expanded keypair, decapsulation, identity transcript (route digest
// included), session secrets — and the v2 record layer — request key, sealed
// request, response frames, a following session's — byte for byte against the
// Go implementation.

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
import {
  decodeRequest,
  decodeResponseHead,
  encodeRefusal,
  encodeRequest,
  encodeResponseHead,
  type Refusal,
} from "../src/envelope.js"
import { C8sVerifyError } from "../src/errors.js"
import {
  ByteReader,
  deriveRequestKey,
  deriveResponseKey,
  importRequestSecret,
  openResponse,
  readAll,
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
  response_cases: {
    name: string
    response_id_hex: string
    response_key_hex: string
    head_plaintext_hex: string
    status: number
    refusal?: { error: string; time?: number; route_digest_hex?: string; ta_cert_pem?: string }
    body_plaintext_hex: string
    response_body_hex: string
  }[]
  request_cases: {
    name: string
    request_id_hex: string
    timestamp: number
    request_key_hex: string
    request_plaintext_hex: string
    request_body_hex: string
    expect_route_hex: string[]
    expect_router_hex: string[]
  }[]
  invalid_cases: {
    name: string
    request_body_hex?: string
    response_body_hex?: string
    want: "authentication_failed" | "malformed" | "malformed_envelope"
  }[]
  following_session: {
    request_secret_hex: string
    request_id_hex: string
    timestamp: number
    request_key_hex: string
    request_plaintext_hex: string
    request_body_hex: string
    response_id_hex: string
    response_key_hex: string
    head_plaintext_hex: string
    body_plaintext_hex: string
    response_body_hex: string
  }
}

const tunnelVectors = async () =>
  JSON.parse(await readFile(vectorPath("tunnel_v2_vectors.json"), "utf8")) as TunnelVectors

const rawKey = async (key: CryptoKey) =>
  bytesToHex(new Uint8Array(await crypto.subtle.exportKey("raw", key)))

/** Open `wire` as the response to the vectors' main request: frame 0 decoded, body read. */
async function openVectorResponse(v: TunnelVectors, secret: CryptoKey, wire: string) {
  const requestId = hexToBytes(v.request_id_hex)
  const timestamp = BigInt(v.timestamp)
  const opened = await openResponse(ByteReader.of(new Response(hexToBytes(wire))), {
    sessionId: hexToBytes(v.session_id_hex),
    requestId,
    responseKey: (id) => deriveResponseKey(secret, requestId, timestamp, id),
  })
  let head: ReturnType<typeof decodeResponseHead>
  try {
    head = decodeResponseHead(opened.head, opened.final)
  } catch (e) {
    await opened.body.cancel()
    throw e
  }
  return {
    ...head,
    body: await readAll(opened.body),
  }
}

test("record layer v2 golden vectors match the Go implementation byte for byte", async () => {
  const v = await tunnelVectors()
  const sessionId = hexToBytes(v.session_id_hex)
  const requestId = hexToBytes(v.request_id_hex)
  const responseId = hexToBytes(v.response_id_hex)
  const timestamp = BigInt(v.timestamp)

  const secrets = await deriveSessionSecrets(
    hexToBytes(v.shared_secret_hex),
    hexToBytes(v.transcript_hash_hex),
  )
  assert.equal(bytesToHex(secrets.requestSecret), v.request_secret_hex, "request secret")
  assert.equal(bytesToHex(secrets.exporter), v.exporter_hex, "exporter")
  const secret = await importRequestSecret(secrets.requestSecret)
  assert.equal(
    await rawKey(await deriveRequestKey(secret, requestId, timestamp, true)),
    v.request_key_hex,
  )
  assert.equal(
    await rawKey(await deriveResponseKey(secret, requestId, timestamp, responseId, true)),
    v.response_key_hex,
  )

  // The request envelope encodes as Go's does, and seals to the same body.
  const envelope = encodeRequest({
    method: "POST",
    path: "/v1/chat/completions",
    headers: [["Content-Type", "application/json"]],
    body: new TextEncoder().encode('{"stream":true}'),
  })
  assert.equal(bytesToHex(envelope), v.request_plaintext_hex, "request envelope")
  const body = await sealRequest(secret, sessionId, envelope, requestId, timestamp)
  assert.equal(bytesToHex(body), v.request_body_hex, "request body")

  const server = new TunnelServer(sessionId, secret)
  const opened = await server.openRequest(body)
  assert.equal(bytesToHex(opened.plaintext), v.request_plaintext_hex)
  assert.equal(opened.timestamp, timestamp)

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
      encodeResponseHead({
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
      responseKey: (id) => deriveResponseKey(secret, requestId, timestamp, id),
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
  const writer = await server.respond(opened, responseId)
  const sealed = concatBytes(
    await writer.head(hexToBytes(frames[0].plaintext_hex)),
    await writer.write(hexToBytes(frames[1].plaintext_hex)),
    await writer.finish(),
  )
  assert.equal(bytesToHex(sealed), v.response_body_hex, "sealed response")
})

test("record layer v2 response cases match the Go implementation byte for byte", async () => {
  const v = await tunnelVectors()
  const secret = await importRequestSecret(hexToBytes(v.request_secret_hex))
  const server = new TunnelServer(hexToBytes(v.session_id_hex), secret)
  const opened = await server.openRequest(hexToBytes(v.request_body_hex))
  assert.ok(v.response_cases.length > 0)
  for (const c of v.response_cases) {
    const responseId = hexToBytes(c.response_id_hex)
    assert.equal(
      await rawKey(await deriveResponseKey(secret, opened.id, opened.timestamp, responseId, true)),
      c.response_key_hex,
      c.name,
    )
    const got = await openVectorResponse(v, secret, c.response_body_hex)
    const writer = await server.respond(opened, responseId)
    let sealed: Uint8Array
    if (c.refusal === undefined) {
      assert.ok("head" in got, c.name)
      assert.equal(got.head.status, c.status, c.name)
      assert.equal(bytesToHex(got.body), c.body_plaintext_hex, c.name)
      assert.equal(bytesToHex(encodeResponseHead(got.head)), c.head_plaintext_hex, c.name)
      const body = hexToBytes(c.body_plaintext_hex)
      sealed =
        body.length === 0
          ? await writer.head(encodeResponseHead(got.head), true)
          : concatBytes(
              await writer.head(encodeResponseHead(got.head)),
              await writer.write(body),
              await writer.finish(),
            )
    } else {
      const want: Refusal = {
        status: c.status,
        code: c.refusal.error,
        ...(c.refusal.time !== undefined && {
          time: c.refusal.time,
        }),
        ...(c.refusal.route_digest_hex !== undefined && {
          routeDigest: hexToBytes(c.refusal.route_digest_hex),
        }),
        ...(c.refusal.ta_cert_pem !== undefined && {
          taCertPem: c.refusal.ta_cert_pem,
        }),
      }
      assert.deepEqual(
        got,
        {
          refusal: want,
          body: new Uint8Array(0),
        },
        c.name,
      )
      assert.equal(bytesToHex(encodeRefusal(want)), c.head_plaintext_hex, c.name)
      sealed = await writer.refuse(want)
    }
    assert.equal(bytesToHex(sealed), c.response_body_hex, `${c.name}: sealed response`)
  }
})

test("record layer v2 request cases match the Go implementation byte for byte", async () => {
  const v = await tunnelVectors()
  const sessionId = hexToBytes(v.session_id_hex)
  const secret = await importRequestSecret(hexToBytes(v.request_secret_hex))
  const server = new TunnelServer(sessionId, secret)
  assert.ok(v.request_cases.length > 0)
  for (const c of v.request_cases) {
    const requestId = hexToBytes(c.request_id_hex)
    const timestamp = BigInt(c.timestamp)
    assert.equal(
      await rawKey(await deriveRequestKey(secret, requestId, timestamp, true)),
      c.request_key_hex,
      c.name,
    )
    const opened = await server.openRequest(hexToBytes(c.request_body_hex))
    assert.equal(bytesToHex(opened.plaintext), c.request_plaintext_hex, c.name)
    const req = decodeRequest(opened.plaintext)
    assert.deepEqual(req.expect?.route?.map(bytesToHex) ?? [], c.expect_route_hex, c.name)
    assert.deepEqual(req.expect?.router?.map(bytesToHex) ?? [], c.expect_router_hex, c.name)
    const plaintext = encodeRequest(req)
    assert.equal(bytesToHex(plaintext), c.request_plaintext_hex, `${c.name}: envelope`)
    assert.equal(
      bytesToHex(await sealRequest(secret, sessionId, plaintext, requestId, timestamp)),
      c.request_body_hex,
      `${c.name}: sealed request`,
    )
  }
})

test("record layer v2 invalid cases fail as the Go implementation's", async () => {
  const v = await tunnelVectors()
  const secret = await importRequestSecret(hexToBytes(v.request_secret_hex))
  const server = new TunnelServer(hexToBytes(v.session_id_hex), secret)
  // The Go test's outcomes, told apart by message: each is channel_error.
  const messages = {
    authentication_failed: /failed authentication/,
    malformed: /final response frame|final byte|bytes$/,
    malformed_envelope: /malformed tunnel envelope/,
  }
  assert.ok(v.invalid_cases.length > 0)
  for (const c of v.invalid_cases) {
    const fails = (e: unknown) =>
      e instanceof C8sVerifyError && e.code === "channel_error" && messages[c.want].test(e.message)
    if (c.response_body_hex !== undefined) {
      await assert.rejects(openVectorResponse(v, secret, c.response_body_hex), fails, c.name)
    } else {
      const opened = await server.openRequest(hexToBytes(c.request_body_hex!))
      assert.equal(c.want, "malformed_envelope", c.name)
      assert.throws(() => decodeRequest(opened.plaintext), fails, c.name)
    }
  }
})

test("a following session's golden vectors match the Go implementation byte for byte", async () => {
  const v = await tunnelVectors()
  const f = v.following_session
  const sessionId = hexToBytes(v.session_id_hex)
  const requestId = hexToBytes(f.request_id_hex)
  const responseId = hexToBytes(f.response_id_hex)
  const timestamp = BigInt(f.timestamp)

  const secrets = await deriveSessionSecrets(
    hexToBytes(v.shared_secret_hex),
    hexToBytes(v.transcript_hash_hex),
    true,
  )
  assert.equal(bytesToHex(secrets.requestSecret), f.request_secret_hex, "request secret")
  assert.notEqual(f.request_secret_hex, v.request_secret_hex, "the kinds share a request secret")
  assert.equal(bytesToHex(secrets.exporter), v.exporter_hex, "the exporter depends on the kind")
  const secret = await importRequestSecret(secrets.requestSecret)
  assert.equal(
    await rawKey(await deriveRequestKey(secret, requestId, timestamp, true)),
    f.request_key_hex,
  )
  assert.equal(
    await rawKey(await deriveResponseKey(secret, requestId, timestamp, responseId, true)),
    f.response_key_hex,
  )
  const plaintext = hexToBytes(f.request_plaintext_hex)
  const body = await sealRequest(secret, sessionId, plaintext, requestId, timestamp)
  assert.equal(bytesToHex(body), f.request_body_hex, "request body")

  const server = new TunnelServer(sessionId, secret)
  const opened = await server.openRequest(body)
  assert.equal(bytesToHex(opened.plaintext), f.request_plaintext_hex)

  const response = await openResponse(
    ByteReader.of(new Response(hexToBytes(f.response_body_hex))),
    {
      sessionId,
      requestId,
      responseKey: (id) => deriveResponseKey(secret, requestId, timestamp, id),
    },
  )
  assert.equal(bytesToHex(response.head), f.head_plaintext_hex, "frame 0")
  assert.equal(bytesToHex(await readAll(response.body)), f.body_plaintext_hex, "body")

  const writer = await server.respond(opened, responseId)
  const sealed = concatBytes(
    await writer.head(hexToBytes(f.head_plaintext_hex)),
    await writer.write(hexToBytes(f.body_plaintext_hex)),
    await writer.finish(),
  )
  assert.equal(bytesToHex(sealed), f.response_body_hex, "sealed response")
})

test("a session of one kind authenticates nothing of the other kind's vectors", async () => {
  const v = await tunnelVectors()
  const f = v.following_session
  const sessionId = hexToBytes(v.session_id_hex)
  const strict = await importRequestSecret(hexToBytes(v.request_secret_hex))
  const following = await importRequestSecret(hexToBytes(f.request_secret_hex))
  const failed = (e: unknown) =>
    e instanceof C8sVerifyError &&
    e.code === "channel_error" &&
    e.message.includes("failed authentication")

  await assert.rejects(
    new TunnelServer(sessionId, strict).openRequest(hexToBytes(f.request_body_hex)),
    failed,
    "a strict router opened a following request",
  )
  await assert.rejects(
    new TunnelServer(sessionId, following).openRequest(hexToBytes(v.request_body_hex)),
    failed,
    "a following router opened a strict request",
  )
  const requestId = hexToBytes(f.request_id_hex)
  const timestamp = BigInt(f.timestamp)
  await assert.rejects(
    openResponse(ByteReader.of(new Response(hexToBytes(f.response_body_hex))), {
      sessionId,
      requestId,
      responseKey: (id) => deriveResponseKey(strict, requestId, timestamp, id),
    }),
    failed,
    "a strict holder opened a following response",
  )
  await assert.rejects(
    openVectorResponse(v, following, v.response_body_hex),
    failed,
    "a following holder opened a strict response",
  )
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
