// The router key in a verified attest-pq bundle: its shape, and the mesh
// leaf's signature over its key statement for this handshake's transcript,
// which commits the key.

import { base64UrlToBytes, bytesToBase64Url } from "./base64.js"
import { C8sVerifyError, fail } from "./errors.js"
import { KEY_EK_BYTES, KEY_ID_BYTES, routerKeyStatement } from "./router-key.js"
import { OID_MATCHED_WORKLOAD, parseMatchedWorkload } from "./workload.js"
import { verifyECDSASignature, type Certificate } from "./x509.js"

/** A router key a handshake verified. */
export interface RouterKey {
  /** The key ID, base64url: senders put it in `X-C8s-Session`. */
  keyId: string
  /** The X-Wing encapsulation key senders seal to. */
  xwingEk: Uint8Array
}

/** The decoded `router_key` member of a bundle. */
export interface RouterKeyMember {
  keyId: Uint8Array
  xwingEk: Uint8Array
  proof: Uint8Array
}

/**
 * Decode the bundle's `router_key` member, read once by the caller, checking
 * its shape only. Fails `key_binding` when it is missing or malformed.
 */
export function decodeRouterKey(member: unknown): RouterKeyMember {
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
  return {
    keyId: field(key_id, "key_id", KEY_ID_BYTES),
    xwingEk: field(xwing_ek, "xwing_ek", KEY_EK_BYTES),
    proof: field(proof, "proof"),
  }
}

/**
 * Verify the router key's proof: the chain-verified mesh `leaf` signed the
 * key statement over `transcriptHash`, the transcript that commits the key.
 * Returns the key and the leaf's router digest (empty for an unstamped leaf).
 * Fails `key_binding`.
 */
export async function verifyRouterKey(
  member: RouterKeyMember,
  transcriptHash: Uint8Array,
  leaf: Certificate,
): Promise<{ key: RouterKey; routerDigest: Uint8Array }> {
  const statement = await routerKeyStatement(member.keyId, member.xwingEk, transcriptHash)
  let ok: boolean
  try {
    ok = await verifyECDSASignature(leaf, statement, member.proof, "SHA-384")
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
      keyId: bytesToBase64Url(member.keyId),
      xwingEk: member.xwingEk,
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
