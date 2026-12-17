// The session key schedule: HKDF-SHA256 over the X-Wing shared secret, salted
// with the verified identity transcript hash so both outputs — the request
// secret and the channel-binding exporter — are bound to the attested
// identity. Must match Go pkg/overenc.

import { subtle } from "./crypto-env.js"
import { utf8ToBytes } from "./base64.js"
import { assertTranscriptLength } from "./identity.js"
import { C8sVerifyError } from "./errors.js"
import { REQUEST_SECRET_BYTES, importRequestSecret } from "./tunnel.js"

export {
  XWING_EK_BYTES,
  XWING_CT_BYTES,
  XWING_SS_BYTES,
  generateXWingKeyPair,
  xwingKeyPairFromSeed,
  xwingDecapsulate,
  xwingEncapsulate,
} from "./xwing.js"
export type { XWingKeyPair } from "./xwing.js"

/** Channel-binding exporter length. */
export const EXPORTER_BYTES = 32
const SS_BYTES = 32

const INFO_REQUEST_SECRET = utf8ToBytes("c8s-verify/v2/request")
// A following session's own label: a host that flips the session kind in
// transit leaves no request authenticating.
const INFO_FOLLOWING_REQUEST_SECRET = utf8ToBytes("c8s-verify/v2/request-follow")
const INFO_EXPORTER = utf8ToBytes("c8s-verify/v1/exporter")

/**
 * The raw session secrets; the golden vectors compare these bytes.
 * `followDigests` selects a following session's request secret.
 */
export async function deriveSessionSecrets(
  sharedSecret: Uint8Array,
  identityTranscript: Uint8Array,
  followDigests = false,
): Promise<{ requestSecret: Uint8Array; exporter: Uint8Array }> {
  assertTranscriptLength(identityTranscript)
  if (sharedSecret.length !== SS_BYTES) {
    throw new C8sVerifyError(
      "key_binding",
      `shared secret must be ${SS_BYTES} bytes, got ${sharedSecret.length}`,
    )
  }
  const ikm = await subtle().importKey("raw", sharedSecret, "HKDF", false, ["deriveBits"])
  const expand = async (info: Uint8Array, bytes: number) =>
    new Uint8Array(
      await subtle().deriveBits(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: identityTranscript,
          info,
        },
        ikm,
        bytes * 8,
      ),
    )
  return {
    requestSecret: await expand(
      followDigests ? INFO_FOLLOWING_REQUEST_SECRET : INFO_REQUEST_SECRET,
      REQUEST_SECRET_BYTES,
    ),
    exporter: await expand(INFO_EXPORTER, EXPORTER_BYTES),
  }
}

/**
 * Derive a session's secrets: the request secret as a non-extractable HKDF
 * key, and the exporter. The raw request secret is overwritten unless
 * `shareable`, which returns it as `rawRequestSecret` for the caller to erase.
 * `followDigests` derives a following session's request secret: pass the
 * kind the client asked for, never the one the bundle states.
 *
 * @param sharedSecret 32-byte X-Wing shared secret
 * @param identityTranscript verified 48-byte identity transcript hash (salt)
 */
export async function deriveSession(
  sharedSecret: Uint8Array,
  identityTranscript: Uint8Array,
  shareable = false,
  followDigests = false,
): Promise<{ requestSecret: CryptoKey; exporter: Uint8Array; rawRequestSecret?: Uint8Array }> {
  const { requestSecret, exporter } = await deriveSessionSecrets(
    sharedSecret,
    identityTranscript,
    followDigests,
  )
  try {
    return {
      requestSecret: await importRequestSecret(requestSecret),
      exporter,
      ...(shareable && {
        rawRequestSecret: requestSecret.slice(),
      }),
    }
  } finally {
    requestSecret.fill(0)
  }
}
