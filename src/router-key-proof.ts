// The router key in a verified attest-pq bundle: its shape, and the mesh
// leaf's signature over its key statement for this handshake's transcript.

import { subtle } from "./crypto-env.js"
import { base64UrlToBytes, bytesToBase64Url, constantTimeEqual } from "./base64.js"
import { C8sVerifyError, fail } from "./errors.js"
import { decodePEM } from "./pem.js"
import { KEY_EK_BYTES, KEY_ID_BYTES, routerKeyStatement } from "./router-key.js"
import { OID_MATCHED_WORKLOAD, parseMatchedWorkload } from "./workload.js"
import { parseCertificate, verifyECDSASignature } from "./x509.js"
import type { AttestationBundle } from "./verify.js"

/** A router key a handshake verified. */
export interface RouterKey {
  /** The key ID, base64url: senders put it in `X-C8s-Session`. */
  keyId: string
  /** The X-Wing encapsulation key senders seal to. */
  xwingEk: Uint8Array
}

/**
 * Verify the bundle's `router_key` against the transcript the handshake
 * verified, with the mesh leaf that signed the identity proof. Returns the key
 * and the leaf's router digest (empty for an unstamped leaf). Call it only
 * once every other check of the bundle passed. Fails `key_binding`, saying
 * which check failed.
 */
export async function verifyRouterKey(
  bundle: AttestationBundle,
  transcriptHash: Uint8Array,
): Promise<{ key: RouterKey; routerDigest: Uint8Array }> {
  const member: unknown = (bundle as { router_key?: unknown }).router_key
  if (member === undefined) {
    fail(
      "key_binding",
      "attestation bundle has no router_key: the router does not offer the router key the " +
        "handshake asked for",
    )
  }
  if (member === null || typeof member !== "object" || Array.isArray(member)) {
    fail("key_binding", "attestation bundle router_key must be an object")
  }
  const { key_id, xwing_ek, proof } = member as Record<string, unknown>
  const keyId = field(key_id, "key_id", KEY_ID_BYTES)
  const xwingEk = field(xwing_ek, "xwing_ek", KEY_EK_BYTES)
  const signature = field(proof, "proof")

  // The identity proof verified with this leaf, the first block of ta_cert_pem.
  const [leafDer] = decodePEM(bundle.ta_cert_pem, "CERTIFICATE")
  const leafHash = new Uint8Array(await subtle().digest("SHA-256", leafDer))
  if (!constantTimeEqual(leafHash, base64UrlToBytes(bundle.identity_proof.leaf_sha256))) {
    fail("key_binding", "router key: the bundle's leaf is not the one its identity proof names")
  }
  const leaf = parseCertificate(leafDer)
  const statement = await routerKeyStatement(keyId, xwingEk, transcriptHash)
  let ok: boolean
  try {
    ok = await verifyECDSASignature(leaf, statement, signature, "SHA-384")
  } catch (cause) {
    throw new C8sVerifyError("key_binding", "router key proof is not a mesh leaf signature", {
      cause,
    })
  }
  if (!ok) {
    fail(
      "key_binding",
      "router key proof does not verify with the mesh leaf over this handshake's key statement",
    )
  }
  const stamp = leaf.extensions.get(OID_MATCHED_WORKLOAD)
  return {
    key: {
      keyId: bytesToBase64Url(keyId),
      xwingEk,
    },
    routerDigest:
      stamp === undefined ? new Uint8Array(0) : parseMatchedWorkload(stamp).allowlistDigest,
  }
}

/** Decode a member of `router_key`: canonical unpadded base64url, of `n` bytes when given. */
function field(value: unknown, name: string, n?: number): Uint8Array {
  let bytes: Uint8Array | undefined
  if (typeof value === "string") {
    try {
      bytes = base64UrlToBytes(value)
    } catch {
      bytes = undefined
    }
  }
  if (
    bytes === undefined ||
    bytes.length === 0 ||
    bytesToBase64Url(bytes) !== value ||
    (n !== undefined && bytes.length !== n)
  ) {
    fail(
      "key_binding",
      `attestation bundle router_key.${name} must be ` +
        `${n === undefined ? "" : `${n} bytes of `}unpadded base64url`,
    )
  }
  return bytes
}
