// Offline Sigstore bundle verification against a pinned trusted root, per
// github.com/confidential-dot-ai/attestation-spec PROTOCOL.md section 4 at commit 1d476b6e.
import { sha256 } from "@noble/hashes/sha2.js"
import { bytesToHex } from "@noble/hashes/utils.js"
import type { Bundle } from "@sigstore/bundle"
import type { ASN1Obj, X509Certificate } from "@sigstore/core"
import type { SignedEntity } from "@sigstore/verify"
import { parseStrictJson } from "./strict-json.js"
import {
  TrustedRoot,
  Verifier,
  bundleFromJSON,
  toSignedEntity,
  toTrustMaterial,
} from "./sigstore/vendor.js"

const FULCIO_OID = {
  issuerV1: "1.3.6.1.4.1.57264.1.1",
  issuerV2: "1.3.6.1.4.1.57264.1.8",
  buildSignerUri: "1.3.6.1.4.1.57264.1.9",
  runnerEnvironment: "1.3.6.1.4.1.57264.1.11",
  sourceRepositoryDigest: "1.3.6.1.4.1.57264.1.13",
}
const BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
const MAX_BUNDLE_VALUES = 256
const ASN1_UNIVERSAL_CLASS = 0
const UTF8_STRING_TAG = 12

export type SigstoreRejection =
  | "ROOT_PIN_MISMATCH"
  | "BUNDLE_NOT_STRICT_JSON"
  | "BUNDLE_NOT_MESSAGE_SIGNATURE_V0_3"
  | "TLOG_ENTRY_COUNT"
  | "TLOG_TIME_UNSIGNED"
  | "LEAF_NOT_CERTIFICATE"
  | "IDENTITY_MISMATCH"
  | "EVAL_TIME_INVALID"
  | "INTEGRATED_TIME_AFTER_EVAL_TIME"

/** A rejection by this module; the Sigstore library throws its own coded errors. */
export class SigstoreBundleError extends Error {
  constructor(readonly code: SigstoreRejection) {
    super(code)
    this.name = "SigstoreBundleError"
  }
}

export interface SigstoreBundleInput {
  bundle: Uint8Array
  artifact: Uint8Array
  trustedRoot: Uint8Array
  trustedRootSha256: string
  identity: string
  issuer: string
  evalTime: Date
}

export interface SigstoreClaims {
  artifactSha256: string
  rekorIntegratedTime: number
  subjectAlternativeName: string
  issuer: string
  buildSignerUri: string | undefined
  sourceRepositoryDigest: string | undefined
  runnerEnvironment: string | undefined
}

/** Verifies a v0.3 message-signature bundle on the pinned root, then its time and signer. */
export function verifySigstoreBundle(input: SigstoreBundleInput): SigstoreClaims {
  requireValidEvalTime(input.evalTime)
  const trustMaterial = pinnedTrustMaterial(input.trustedRoot, input.trustedRootSha256)
  const entity = signedEntity(input.bundle, input.artifact)
  const leaf = certificateLeaf(entity)
  const integratedTime = promisedIntegratedTime(entity)
  new Verifier(trustMaterial, {
    tlogThreshold: 1,
    ctlogThreshold: 1,
    timestampThreshold: 1,
  }).verify(entity)
  requireNotAfter(integratedTime, input.evalTime)
  return {
    artifactSha256: `sha256:${sha256Hex(input.artifact)}`,
    rekorIntegratedTime: integratedTime,
    ...matchingIdentity(leaf, input.identity, input.issuer),
    ...workflowClaims(leaf),
  }
}

function requireValidEvalTime(evalTime: Date): void {
  if (!Number.isFinite(evalTime.getTime())) {
    throw new SigstoreBundleError("EVAL_TIME_INVALID")
  }
}

function sha256Hex(bytes: Uint8Array): string {
  return bytesToHex(sha256(bytes))
}

function pinnedTrustMaterial(rootBytes: Uint8Array, pinnedSha256: string) {
  if (sha256Hex(rootBytes) !== pinnedSha256) {
    throw new SigstoreBundleError("ROOT_PIN_MISMATCH")
  }
  const root = TrustedRoot.fromJSON(JSON.parse(new TextDecoder().decode(rootBytes)))
  return toTrustMaterial(root)
}

function signedEntity(bundleBytes: Uint8Array, artifact: Uint8Array): SignedEntity {
  const bundle = bundleFromJSON(strictJson(bundleBytes))
  requireMessageSignatureV03(bundle)
  // INVARIANT: the library reads the artifact only as bytes.
  return toSignedEntity(bundle, artifact as Buffer)
}

function strictJson(bytes: Uint8Array): unknown {
  try {
    parseStrictJson(bytes, MAX_BUNDLE_VALUES)
  } catch {
    throw new SigstoreBundleError("BUNDLE_NOT_STRICT_JSON")
  }
  return JSON.parse(new TextDecoder().decode(bytes))
}

function requireMessageSignatureV03(bundle: Bundle): void {
  if (bundle.mediaType !== BUNDLE_MEDIA_TYPE || bundle.content.$case !== "messageSignature") {
    throw new SigstoreBundleError("BUNDLE_NOT_MESSAGE_SIGNATURE_V0_3")
  }
}

// INVARIANT: claims come from the leaf certificate object the Verifier checked.
function certificateLeaf(entity: SignedEntity): X509Certificate {
  if (entity.key.$case !== "certificate") {
    throw new SigstoreBundleError("LEAF_NOT_CERTIFICATE")
  }
  return entity.key.certificate
}

// INVARIANT: the Verifier checks the inclusion promise, which signs the integrated time.
function promisedIntegratedTime(entity: SignedEntity): number {
  if (entity.tlogEntries.length !== 1) {
    throw new SigstoreBundleError("TLOG_ENTRY_COUNT")
  }
  const entry = entity.tlogEntries[0]
  const seconds = Number(entry.integratedTime)
  if (entry.inclusionPromise === undefined || !Number.isSafeInteger(seconds) || seconds <= 0) {
    throw new SigstoreBundleError("TLOG_TIME_UNSIGNED")
  }
  return seconds
}

function requireNotAfter(integratedTime: number, evalTime: Date): void {
  if (integratedTime * 1000 > evalTime.getTime()) {
    throw new SigstoreBundleError("INTEGRATED_TIME_AFTER_EVAL_TIME")
  }
}

function matchingIdentity(leaf: X509Certificate, identity: string, issuer: string) {
  const subjectAlternativeName = leaf.subjectAltName
  const leafIssuerName = leafIssuer(leaf)
  if (subjectAlternativeName !== identity || leafIssuerName !== issuer) {
    throw new SigstoreBundleError("IDENTITY_MISMATCH")
  }
  return {
    subjectAlternativeName,
    issuer: leafIssuerName,
  }
}

function leafIssuer(leaf: X509Certificate): string | undefined {
  return utf8Extension(leaf, FULCIO_OID.issuerV2) ?? asciiExtension(leaf, FULCIO_OID.issuerV1)
}

function workflowClaims(leaf: X509Certificate) {
  return {
    buildSignerUri: utf8Extension(leaf, FULCIO_OID.buildSignerUri),
    sourceRepositoryDigest: utf8Extension(leaf, FULCIO_OID.sourceRepositoryDigest),
    runnerEnvironment: utf8Extension(leaf, FULCIO_OID.runnerEnvironment),
  }
}

function isUtf8String(value: ASN1Obj): boolean {
  const tag = value.tag
  return tag.class === ASN1_UNIVERSAL_CLASS && !tag.constructed && tag.number === UTF8_STRING_TAG
}

function utf8Extension(leaf: X509Certificate, oid: string): string | undefined {
  const value = leaf.extension(oid)?.valueObj.subs[0]
  if (!value || !isUtf8String(value)) {
    return undefined
  }
  return new TextDecoder("utf-8", {
    fatal: true,
  }).decode(value.value)
}

function asciiExtension(leaf: X509Certificate, oid: string): string | undefined {
  return leaf.extension(oid)?.value.toString("ascii")
}
