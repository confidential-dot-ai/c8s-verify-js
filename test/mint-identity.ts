// Node-side minting of the mesh identity proof — the server half of the
// protocol (see ../PROTOCOL.md), shared by the tests and the demo mock LB so
// both validate the same wire shape. Uses node:crypto signing, so it must
// never be imported from src/ (browser code only verifies).

import { sign } from "node:crypto"

import { bytesToBase64Url, bytesToHex } from "../src/base64.js"
import {
  certificateHashBase64Url,
  IDENTITY_PROOF_ALGORITHM,
  BINDING_ATTEST_LB,
  BINDING_ATTEST_PQ,
  identityTranscriptHash,
  lbTranscriptHash,
  type MeshIdentityProof,
} from "../src/identity.js"

export interface IdentityBundleFields {
  version: string
  front_door_mode: string
  route_digest: string
  identity_proof: MeshIdentityProof
}

export interface MintedIdentityProof {
  transcript: Uint8Array
  proof: MeshIdentityProof
  bundleFields: IdentityBundleFields
}

/**
 * Compute the transcript for a session and sign it with the mesh leaf key,
 * exactly as a real LB does. `bundleFields` is the ready-to-assign response
 * stamp, so the mock LB and test fixtures cannot drift apart.
 */
export async function mintIdentityProof(
  frontDoorMode: string,
  xwingEk: Uint8Array,
  xwingCt: Uint8Array,
  sessionId: Uint8Array,
  nonce: Uint8Array,
  leafDer: Uint8Array,
  caDer: Uint8Array,
  routeDigest: Uint8Array,
  leafKeyPem: string,
): Promise<MintedIdentityProof> {
  const transcript = await identityTranscriptHash(
    frontDoorMode,
    xwingEk,
    xwingCt,
    sessionId,
    nonce,
    leafDer,
    caDer,
    routeDigest,
  )
  const proof: MeshIdentityProof = {
    algorithm: IDENTITY_PROOF_ALGORITHM,
    leaf_sha256: await certificateHashBase64Url(leafDer),
    mesh_ca_sha256: await certificateHashBase64Url(caDer),
    signature: bytesToBase64Url(
      sign("sha384", transcript, {
        key: leafKeyPem,
        dsaEncoding: "der",
      }),
    ),
  }
  return {
    transcript,
    proof,
    bundleFields: {
      version: BINDING_ATTEST_PQ,
      front_door_mode: frontDoorMode,
      route_digest: bytesToHex(routeDigest),
      identity_proof: proof,
    },
  }
}

/**
 * The attest-lb counterpart of {@link mintIdentityProof}: sign the transcript
 * that binds the serving leaf hash instead of a key exchange.
 */
export async function mintLBIdentityProof(
  frontDoorMode: string,
  nonce: Uint8Array,
  servingLeafSha256: Uint8Array,
  leafDer: Uint8Array,
  caDer: Uint8Array,
  routeDigest: Uint8Array,
  leafKeyPem: string,
): Promise<MintedIdentityProof> {
  const transcript = await lbTranscriptHash(
    frontDoorMode,
    nonce,
    servingLeafSha256,
    leafDer,
    caDer,
    routeDigest,
  )
  const proof: MeshIdentityProof = {
    algorithm: IDENTITY_PROOF_ALGORITHM,
    leaf_sha256: await certificateHashBase64Url(leafDer),
    mesh_ca_sha256: await certificateHashBase64Url(caDer),
    signature: bytesToBase64Url(
      sign("sha384", transcript, {
        key: leafKeyPem,
        dsaEncoding: "der",
      }),
    ),
  }
  return {
    transcript,
    proof,
    bundleFields: {
      version: BINDING_ATTEST_LB,
      front_door_mode: frontDoorMode,
      route_digest: bytesToHex(routeDigest),
      identity_proof: proof,
    },
  }
}
