// Router key interoperability vectors, shared with c8s pkg/overenc/testdata:
// router_key_vectors.json from commit a72fe3cfbab05639074322c977277173bd910922
// of branch feat/attest-pq-router-key, plus `router_key_commit` and
// `transcript_without_router_key`, the report data of the handshake vector
// with and without the router key committed. From the key's seed and the
// recorded X-Wing ciphertext on, everything is deterministic: the key, its
// statement, the request's secrets, its sealed body and replay ID, and the
// streamed response.

import { test } from "node:test"
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { bytesToHex, concatBytes, hexToBytes } from "../src/base64.js"
import { decodeRequest } from "../src/envelope.js"
import { identityTranscriptHash } from "../src/identity.js"
import { deriveKeyRequestSecrets, routerKeyStatement } from "../src/router-key.js"
import {
  ByteReader,
  deriveRequestKey,
  deriveResponseKey,
  importRequestSecret,
  openResponse,
  readAll,
  sealRequest,
} from "../src/tunnel.js"
import { RouterKeyServer, keyReplayId } from "../src/tunnel-server.js"
import { xwingDecapsulate, xwingKeyPairFromSeed } from "../src/xwing.js"

interface Vectors {
  seed_hex: string
  key_id_hex: string
  xwing_ek_hex: string
  transcript_hash_hex: string
  key_statement_hex: string
  router_key_commit: string
  transcript_without_router_key: string
  xwing_ct_hex: string
  shared_secret_hex: string
  request_secret_hex: string
  exporter_hex: string
  request_id_hex: string
  timestamp: number
  replay_id_hex: string
  request_key_hex: string
  request_plaintext_hex: string
  request_body_hex: string
  response_id_hex: string
  response_key_hex: string
  head_plaintext_hex: string
  body_plaintext_hex: string
  response_body_hex: string
  invalid_cases: { name: string; request_body_hex: string; want: string }[]
}

const readVector = async (name: string): Promise<unknown> =>
  JSON.parse(
    await readFile(
      join(dirname(fileURLToPath(import.meta.url)), "..", "test-vectors", name),
      "utf8",
    ),
  )

const vectors = async (): Promise<Vectors> =>
  (await readVector("router_key_vectors.json")) as Vectors

test("report data commits the router key only when the handshake asks for it", async () => {
  const v = await vectors()
  const h = (await readVector("attest_pq_handshake_vectors.json")) as Record<string, string>
  const fields = [
    h.front_door_mode,
    hexToBytes(h.xwing_ek_hex),
    hexToBytes(h.xwing_ct_hex),
    hexToBytes(h.session_id_hex),
    hexToBytes(h.nonce_hex),
    hexToBytes(h.leaf_der_hex),
    hexToBytes(h.ca_der_hex),
    hexToBytes(h.route_digest_hex),
  ] as const
  const plain = bytesToHex(await identityTranscriptHash(...fields))
  assert.equal(plain, v.transcript_without_router_key)
  assert.equal(plain, h.transcript_hash_hex, "nine-field transcript unchanged")

  const routerKey = {
    keyId: Uint8Array.from(
      {
        length: 16,
      },
      (_, i) => i,
    ),
    xwingEk: Uint8Array.from(
      {
        length: 1216,
      },
      (_, i) => (i * 7 + 3) % 256,
    ),
  }
  assert.equal(bytesToHex(await identityTranscriptHash(...fields, routerKey)), v.router_key_commit)
  for (const bad of [
    {
      ...routerKey,
      keyId: routerKey.keyId.subarray(1),
    },
    {
      ...routerKey,
      xwingEk: routerKey.xwingEk.subarray(1),
    },
  ]) {
    await assert.rejects(identityTranscriptHash(...fields, bad), /router key/)
  }
})

async function rawKey(key: CryptoKey): Promise<string> {
  return bytesToHex(new Uint8Array(await crypto.subtle.exportKey("raw", key)))
}

test("router key vectors match the Go implementation byte for byte", async () => {
  const v = await vectors()
  const keyId = hexToBytes(v.key_id_hex)
  const ct = hexToBytes(v.xwing_ct_hex)
  const requestId = hexToBytes(v.request_id_hex)
  const responseId = hexToBytes(v.response_id_hex)
  const timestamp = BigInt(v.timestamp)

  const pair = await xwingKeyPairFromSeed(hexToBytes(v.seed_hex))
  assert.equal(bytesToHex(pair.ek), v.xwing_ek_hex, "encapsulation key")
  assert.equal(
    bytesToHex(await routerKeyStatement(keyId, pair.ek, hexToBytes(v.transcript_hash_hex))),
    v.key_statement_hex,
    "key statement",
  )
  assert.equal(bytesToHex(await xwingDecapsulate(pair, ct)), v.shared_secret_hex, "shared secret")

  const secrets = await deriveKeyRequestSecrets(hexToBytes(v.shared_secret_hex), keyId, ct)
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

  // The ciphertext, then the request as a session seals it under the key ID.
  const plaintext = hexToBytes(v.request_plaintext_hex)
  const body = concatBytes(ct, await sealRequest(secret, keyId, plaintext, requestId, timestamp))
  assert.equal(bytesToHex(body), v.request_body_hex, "request body")
  assert.equal(bytesToHex(await keyReplayId(ct, requestId)), v.replay_id_hex, "replay ID")
  const envelope = decodeRequest(plaintext)
  assert.equal(envelope.expect?.route?.length, 1)
  assert.equal(envelope.expect?.router?.length, 1)

  // The router's end opens it and seals the vector's response.
  const server = await RouterKeyServer.fromSeed(keyId, hexToBytes(v.seed_hex), {
    now: () => v.timestamp,
  })
  assert.equal(bytesToHex(server.ek), v.xwing_ek_hex)
  const admission = await server.accept(body, responseId)
  assert.ok("writer" in admission)
  assert.equal(bytesToHex(admission.exporter), v.exporter_hex)
  assert.equal(bytesToHex(admission.opened.plaintext), v.request_plaintext_hex)
  const sealed = concatBytes(
    await admission.writer.head(hexToBytes(v.head_plaintext_hex)),
    await admission.writer.write(hexToBytes(v.body_plaintext_hex)),
    await admission.writer.finish(),
  )
  assert.equal(bytesToHex(sealed), v.response_body_hex, "sealed response")

  // The same bytes again are a replay of the key's window.
  const again = await server.accept(body, responseId)
  assert.ok("refusal" in again)
  assert.equal(again.refusal.code, "request_replayed")

  const response = await openResponse(
    ByteReader.of(new Response(hexToBytes(v.response_body_hex))),
    {
      sessionId: keyId,
      requestId,
      responseKey: (id) => deriveResponseKey(secret, requestId, timestamp, id),
    },
  )
  assert.equal(bytesToHex(response.head), v.head_plaintext_hex, "frame 0")
  assert.equal(bytesToHex(await readAll(response.body)), v.body_plaintext_hex, "body")
})

test("router key invalid cases fail as the Go implementation's", async () => {
  const v = await vectors()
  const keyId = hexToBytes(v.key_id_hex)
  for (const c of v.invalid_cases) {
    const server = await RouterKeyServer.fromSeed(keyId, hexToBytes(v.seed_hex), {
      now: () => v.timestamp,
    })
    const admission = await server.accept(hexToBytes(c.request_body_hex))
    switch (c.want) {
      case "malformed":
      case "authentication_failed":
        assert.deepEqual(
          admission,
          {
            unsealed: {
              status: 400,
              code: "channel_error",
            },
          },
          c.name,
        )
        break
      case "malformed_envelope":
        assert.ok("refusal" in admission, c.name)
        assert.deepEqual(
          admission.refusal,
          {
            status: 400,
            code: "channel_error",
          },
          c.name,
        )
        break
      default:
        assert.fail(`${c.name}: unknown outcome ${c.want}`)
    }
    assert.equal(server.replay.size, 0, `${c.name} records nothing`)
  }
})
