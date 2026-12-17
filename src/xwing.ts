// X-Wing (draft-connolly-cfrg-xwing-kem-10): the hybrid post-quantum KEM the
// over-encryption channel keys on, from @noble/post-quantum. The runtime's
// WebCrypto "MLKEM768-X25519" serves it when Noble's support probe passes and
// it agrees with Noble's JavaScript X-Wing on a fixed seed; Noble's JavaScript
// X-Wing serves it otherwise. Both take the same 32-byte
// secret key (the draft's seed) and produce the same wire bytes (draft §5):
//   encapsulation key = ML-KEM-768 ek (1184) || X25519 pk (32)   = 1216 bytes
//   ciphertext        = ML-KEM-768 ct (1088) || X25519 eph pk (32) = 1120 bytes

import { ml_kem768_x25519 as javaScriptXWing } from "@noble/post-quantum/hybrid.js"
import { ml_kem768_x25519 as webCryptoXWing } from "@noble/post-quantum/webcrypto.js"
import { constantTimeEqual } from "./base64.js"
import { C8sVerifyError } from "./errors.js"

export const XWING_EK_BYTES = 1216
export const XWING_CT_BYTES = 1120
export const XWING_SS_BYTES = 32
export const XWING_SEED_BYTES = 32

/** An X-Wing decapsulation keypair. */
export interface XWingKeyPair {
  /** 1216-byte encapsulation key sent in the attestation request. */
  ek: Uint8Array
  /** 32-byte decapsulation key; {@link xwingDecapsulate} zeroes it. */
  secretKey: Uint8Array
}

type NativeXWing = typeof webCryptoXWing
type XWing = typeof javaScriptXWing | NativeXWing

let selected: Promise<XWing> | undefined

// INVARIANT: chosen once per realm; a failed operation never retries on the other.
function xwing(): Promise<XWing> {
  selected ??= selectXWing(webCryptoXWing)
  return selected
}

/** `native` when the runtime supports it and it agrees with the JavaScript X-Wing, else the latter. */
export async function selectXWing(native: NativeXWing): Promise<XWing> {
  // A native backend that disagrees or throws counts as unsupported: falling back costs only speed.
  if ((await native.isSupported()) && (await agreesWithJavaScript(native))) {
    return native
  }
  return javaScriptXWing
}

/** The byte the self-check's seed repeats: the check compares two backends, so any fixed seed serves. */
const SELF_CHECK_SEED_BYTE = 0x5a

/**
 * Whether `native` derives the JavaScript X-Wing's encapsulation key from a
 * fixed seed, and decapsulates the JavaScript X-Wing's ciphertext to the same
 * shared secret.
 */
async function agreesWithJavaScript(native: NativeXWing): Promise<boolean> {
  const seed = new Uint8Array(XWING_SEED_BYTES).fill(SELF_CHECK_SEED_BYTE)
  try {
    const expected = javaScriptXWing.keygen(seed)
    const actual = await native.keygen(seed)
    const { cipherText, sharedSecret } = javaScriptXWing.encapsulate(expected.publicKey)
    const decapsulated = await native.decapsulate(cipherText, actual.secretKey)
    return (
      constantTimeEqual(actual.publicKey, expected.publicKey) &&
      constantTimeEqual(decapsulated, sharedSecret)
    )
  } catch {
    return false
  }
}

function wrongLength(what: string, expected: number, got: number): C8sVerifyError {
  return new C8sVerifyError("key_binding", `X-Wing ${what} must be ${expected} bytes, got ${got}`)
}

async function rejectedAsKeyBinding<T>(operation: string, run: () => Promise<T>): Promise<T> {
  try {
    return await run()
  } catch (cause) {
    throw new C8sVerifyError("key_binding", `X-Wing ${operation} failed`, {
      cause,
    })
  }
}

/** Generate a fresh X-Wing keypair from system randomness. */
export async function generateXWingKeyPair(): Promise<XWingKeyPair> {
  const { secretKey, publicKey } = await (await xwing()).keygen()
  return {
    ek: publicKey,
    secretKey,
  }
}

/** Rebuild an X-Wing keypair from its 32-byte seed. Used by the interoperability vectors. */
export async function xwingKeyPairFromSeed(seed: Uint8Array): Promise<XWingKeyPair> {
  if (seed.length !== XWING_SEED_BYTES) {
    throw wrongLength("seed", XWING_SEED_BYTES, seed.length)
  }
  const { secretKey, publicKey } = await (await xwing()).keygen(seed)
  return {
    ek: publicKey,
    secretKey,
  }
}

/**
 * Decapsulate the server's ciphertext to the 32-byte shared secret, then zero
 * the keypair's secret key. An ML-KEM-invalid ciphertext yields the
 * implicit-rejection secret rather than an error, so a tampered exchange
 * surfaces as an AEAD failure on the first record — never as a decapsulation
 * oracle. A low-order X25519 ciphertext fails as `key_binding`.
 */
export async function xwingDecapsulate(kp: XWingKeyPair, ct: Uint8Array): Promise<Uint8Array> {
  try {
    if (ct.length !== XWING_CT_BYTES) {
      throw wrongLength("ciphertext", XWING_CT_BYTES, ct.length)
    }
    const backend = await xwing()
    return await rejectedAsKeyBinding("decapsulation", async () =>
      backend.decapsulate(ct, kp.secretKey),
    )
  } finally {
    kp.secretKey.fill(0)
  }
}

/**
 * Encapsulate to an X-Wing encapsulation key. The server side of the exchange;
 * in this library it serves the mock LB and tests. A low-order X25519 key
 * fails as `key_binding`.
 */
export async function xwingEncapsulate(
  ek: Uint8Array,
): Promise<{ ct: Uint8Array; sharedSecret: Uint8Array }> {
  if (ek.length !== XWING_EK_BYTES) {
    throw wrongLength("encapsulation key", XWING_EK_BYTES, ek.length)
  }
  const backend = await xwing()
  const { cipherText, sharedSecret } = await rejectedAsKeyBinding("encapsulation", async () =>
    backend.encapsulate(ek),
  )
  return {
    ct: cipherText,
    sharedSecret,
  }
}
