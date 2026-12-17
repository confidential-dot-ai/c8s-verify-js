import { test } from "node:test"
import assert from "node:assert/strict"
import { ml_kem768_x25519 as javaScriptXWing } from "@noble/post-quantum/hybrid.js"
import { ml_kem768_x25519 as webCryptoXWing } from "@noble/post-quantum/webcrypto.js"

import {
  generateXWingKeyPair,
  xwingEncapsulate,
  xwingDecapsulate,
  deriveSession,
  deriveSessionSecrets,
  XWING_EK_BYTES,
  XWING_CT_BYTES,
  XWING_SS_BYTES,
} from "../src/keyagreement.js"
import { sealRequest } from "../src/tunnel.js"
import { TunnelServer } from "../src/tunnel-server.js"
import { utf8ToBytes } from "../src/base64.js"
import { C8sVerifyError } from "../src/errors.js"
import { selectXWing } from "../src/xwing.js"

const transcript = (fill: number): Uint8Array => new Uint8Array(48).fill(fill)
const sessionId = new Uint8Array(16).fill(0x0f)
const channelError = (e: unknown) => e instanceof C8sVerifyError && e.code === "channel_error"

/** Seal a request under the client's secrets and open it under the server's. */
async function crossOpen(
  clientSecret: Uint8Array,
  serverSecret: Uint8Array,
  clientTranscript: Uint8Array,
  serverTranscript: Uint8Array,
) {
  const client = await deriveSession(clientSecret, clientTranscript)
  const server = await deriveSession(serverSecret, serverTranscript)
  const body = await sealRequest(
    client.requestSecret,
    sessionId,
    utf8ToBytes("bound"),
    new Uint8Array(16),
    1n,
  )
  return new TunnelServer(sessionId, server.requestSecret).openRequest(body)
}

test("X-Wing produces an identical secret on both sides", async () => {
  const kp = await generateXWingKeyPair()
  assert.equal(kp.ek.length, XWING_EK_BYTES)
  const { ct, sharedSecret } = await xwingEncapsulate(kp.ek)
  assert.equal(ct.length, XWING_CT_BYTES)
  assert.equal(sharedSecret.length, XWING_SS_BYTES)
  assert.deepEqual(await xwingDecapsulate(kp, ct), sharedSecret)
})

test("both ends derive the same session secrets", async () => {
  const kp = await generateXWingKeyPair()
  const { ct, sharedSecret } = await xwingEncapsulate(kp.ek)
  const clientSecret = await xwingDecapsulate(kp, ct)
  const opened = await crossOpen(clientSecret, sharedSecret, transcript(0x33), transcript(0x33))
  assert.equal(new TextDecoder().decode(opened.plaintext), "bound")
  const client = await deriveSession(clientSecret, transcript(0x33))
  const server = await deriveSessionSecrets(sharedSecret, transcript(0x33))
  assert.deepEqual(client.exporter, server.exporter)
  assert.equal(client.exporter.length, 32)
})

test("the request secret is a non-extractable HKDF key", async () => {
  const { requestSecret } = await deriveSession(new Uint8Array(32), transcript(0x33))
  assert.equal(requestSecret.extractable, false)
  assert.equal(requestSecret.algorithm.name, "HKDF")
  await assert.rejects(() => crypto.subtle.exportKey("raw", requestSecret))
})

test("a tampered ciphertext decapsulates to a different secret, not an error", async () => {
  // Implicit rejection: the divergence must surface as AEAD failure, never as
  // a decapsulation oracle.
  const kp = await generateXWingKeyPair()
  const { ct, sharedSecret } = await xwingEncapsulate(kp.ek)
  const tampered = new Uint8Array(ct)
  tampered[0] ^= 0xff
  const clientSecret = await xwingDecapsulate(kp, tampered)
  assert.notDeepEqual(clientSecret, sharedSecret)
  await assert.rejects(
    () => crossOpen(clientSecret, sharedSecret, transcript(0x33), transcript(0x33)),
    channelError,
  )
})

test("a mismatched transcript derives different session secrets", async () => {
  const secret = new Uint8Array(32).fill(0x07)
  await assert.rejects(
    () => crossOpen(secret, secret, transcript(0x11), transcript(0x22)),
    channelError,
  )
})

test("rejects an encapsulation key of the wrong size", async () => {
  await assert.rejects(
    () => xwingEncapsulate(new Uint8Array(10)),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "key_binding",
  )
})

test("rejects a ciphertext of the wrong size", async () => {
  const kp = await generateXWingKeyPair()
  await assert.rejects(
    () => xwingDecapsulate(kp, new Uint8Array(10)),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "key_binding",
  )
})

test("decapsulation zeroes the secret key whether it succeeds or fails", async () => {
  const kp = await generateXWingKeyPair()
  const { ct } = await xwingEncapsulate(kp.ek)
  await xwingDecapsulate(kp, ct)
  assert.deepEqual(kp.secretKey, new Uint8Array(32))

  const failing = await generateXWingKeyPair()
  await assert.rejects(() => xwingDecapsulate(failing, new Uint8Array(10)))
  assert.deepEqual(failing.secretKey, new Uint8Array(32))
})

test("rejects a low-order X25519 ciphertext", async () => {
  const kp = await generateXWingKeyPair()
  const { ct } = await xwingEncapsulate(kp.ek)
  ct.fill(0, XWING_CT_BYTES - 32)
  await assert.rejects(
    () => xwingDecapsulate(kp, ct),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "key_binding",
  )
})

test("rejects a low-order X25519 encapsulation key", async () => {
  const { ek } = await generateXWingKeyPair()
  ek.fill(0, XWING_EK_BYTES - 32)
  await assert.rejects(
    () => xwingEncapsulate(ek),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "key_binding",
  )
})

test("rejects a non-SHA-384 transcript before key derivation", async () => {
  await assert.rejects(
    () => deriveSession(new Uint8Array(32), new Uint8Array(32)),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "identity_binding",
  )
})

test("rejects a shared secret of the wrong size", async () => {
  await assert.rejects(
    () => deriveSession(new Uint8Array(31), transcript(0x33)),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "key_binding",
  )
})

test("rejects a session id of the wrong size", async () => {
  const { requestSecret } = await deriveSession(new Uint8Array(32), transcript(0x33))
  assert.throws(() => new TunnelServer(new Uint8Array(8), requestSecret), channelError)
})

/** A native X-Wing the runtime supports, computing with the JavaScript one. */
const agreeingNative: typeof webCryptoXWing = {
  ...webCryptoXWing,
  isSupported: () => Promise.resolve(true),
  keygen: (seed) => {
    const { secretKey, publicKey } = javaScriptXWing.keygen(seed)
    return Promise.resolve({
      secretKey: new Uint8Array(secretKey),
      publicKey: new Uint8Array(publicKey),
    })
  },
  decapsulate: (ct, secretKey) =>
    Promise.resolve(new Uint8Array(javaScriptXWing.decapsulate(ct, secretKey))),
}

test("the native X-Wing serves only when supported and agreeing with the JavaScript one", async () => {
  const unsupported: typeof webCryptoXWing = {
    ...agreeingNative,
    isSupported: () => Promise.resolve(false),
  }
  const wrongKey: typeof webCryptoXWing = {
    ...agreeingNative,
    keygen: async (seed) => {
      const kp = await agreeingNative.keygen(seed)
      kp.publicKey[0] ^= 0x01
      return kp
    },
  }
  const wrongSecret: typeof webCryptoXWing = {
    ...agreeingNative,
    decapsulate: () => Promise.resolve(new Uint8Array(XWING_SS_BYTES)),
  }
  const failing: typeof webCryptoXWing = {
    ...agreeingNative,
    decapsulate: () => Promise.reject(new Error("native failure")),
  }
  assert.equal(await selectXWing(agreeingNative), agreeingNative)
  assert.equal(await selectXWing(unsupported), javaScriptXWing)
  assert.equal(await selectXWing(wrongKey), javaScriptXWing)
  assert.equal(await selectXWing(wrongSecret), javaScriptXWing)
  assert.equal(await selectXWing(failing), javaScriptXWing)
})
