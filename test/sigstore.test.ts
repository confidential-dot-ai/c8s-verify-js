import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { base64ToBytes, bytesToUtf8, utf8ToBytes } from "../src/base64.js"
import { verifySigstoreBundle, type SigstoreBundleInput } from "../src/sigstore.js"

// Assertions compare booleans and codes only, so a failure prints no fixture bytes.
const here = (path: string): URL => new URL(path, import.meta.url)
const vectorCase = (file: string): any =>
  JSON.parse(readFileSync(here(`../test-vectors/${file}`), "utf8")).cases[0]
// workflow-signature.json is copied byte for byte from
// github.com/confidential-dot-ai/attestation-spec at commit 1d476b6e4e7368f4cedc8a2f4cfa79b08b0fab75.
// To bump: copy it from a newer spec commit, then update that commit and WORKFLOW_VECTOR_SHA256.
const WORKFLOW_VECTOR_SHA256 = "e1918c0f9f7720abe41fe2286c336e395dc53ca2cf44c9cd7874bb1da1f4a9db"
const cosign = vectorCase("sigstore.json")
const inference = vectorCase("workflow-signature.json")

function subject(vector: any): SigstoreBundleInput {
  return {
    bundle: base64ToBytes(vector.input.bundle_b64),
    artifact: base64ToBytes(vector.input.artifact_b64),
    trustedRoot: base64ToBytes(cosign.input.trusted_root_b64),
    trustedRootSha256: "6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66",
    identity: vector.input.certificate_identity,
    issuer: vector.input.certificate_oidc_issuer,
    evalTime: new Date(vector.input.eval_time * 1000),
  }
}

const flipLastBit = (b: Uint8Array) => b.map((x, i) => (i === b.length - 1 ? x ^ 1 : x))
const bundleJson = (s: SigstoreBundleInput): any => JSON.parse(bytesToUtf8(s.bundle))
const beforeRekorTime = (v: any): Date => new Date((v.expected.rekor_integrated_time - 1) * 1000)

function withRepeatedMember(s: SigstoreBundleInput): Uint8Array {
  const bundle = bundleJson(s)
  const member = `"mediaType":${JSON.stringify(bundle.mediaType)},`
  return utf8ToBytes(`{${member}${JSON.stringify(bundle).slice(1)}`)
}

function editedBundle(s: SigstoreBundleInput, edit: (bundle: any) => void): Uint8Array {
  const bundle = bundleJson(s)
  edit(bundle)
  return utf8ToBytes(JSON.stringify(bundle))
}

const repeatTimestamp = (b: any) => {
  const stamps = b.verificationMaterial.timestampVerificationData.rfc3161Timestamps
  stamps.push(stamps[0])
}
const asDsseEnvelope = (b: any) => {
  b.dsseEnvelope = {
    payload: b.messageSignature.messageDigest.digest,
    payloadType: "application/vnd.in-toto+json",
    signatures: [
      {
        sig: b.messageSignature.signature,
        keyid: "",
      },
    ],
  }
  delete b.messageSignature
}
const asPublicKeyHint = (b: any) => {
  delete b.verificationMaterial.certificate
  b.verificationMaterial.publicKey = {
    hint: "key",
  }
}
const tlogEntries = (b: any): any[] => b.verificationMaterial.tlogEntries
const asV02 = (b: any) => (b.mediaType = b.mediaType.replace("0.3", "0.2"))
const withoutPromise = (b: any) => delete tlogEntries(b)[0].inclusionPromise
const withOversizedPadding = (b: any) => (b.padding = Array(256).fill(0))

type Negative = [string, (s: SigstoreBundleInput, vector: any) => unknown, string]
const edit = (change: (bundle: any) => void) => (s: SigstoreBundleInput) =>
  (s.bundle = editedBundle(s, change))

const NEGATIVES: Negative[] = [
  ["artifact bit flipped", (s) => (s.artifact = flipLastBit(s.artifact)), "SIGNATURE_ERROR"],
  ["root off pin", (s) => (s.trustedRoot = flipLastBit(s.trustedRoot)), "ROOT_PIN_MISMATCH"],
  ["SAN prefix", (s) => (s.identity = s.identity.slice(0, -1)), "IDENTITY_MISMATCH"],
  ["issuer prefix", (s) => (s.issuer = s.issuer.slice(0, -1)), "IDENTITY_MISMATCH"],
  ["issuer suffix", (s) => (s.issuer = `${s.issuer}/`), "IDENTITY_MISMATCH"],
  ["early eval", (s, v) => (s.evalTime = beforeRekorTime(v)), "INTEGRATED_TIME_AFTER_EVAL_TIME"],
  ["invalid eval time", (s) => (s.evalTime = new Date(Number.NaN)), "EVAL_TIME_INVALID"],
  ["repeated bundle member", (s) => (s.bundle = withRepeatedMember(s)), "BUNDLE_NOT_STRICT_JSON"],
  ["bundle over 256 JSON values", edit(withOversizedPadding), "BUNDLE_NOT_STRICT_JSON"],
  ["repeated RFC 3161 timestamp", edit(repeatTimestamp), "TIMESTAMP_ERROR"],
  ["v0.2 media type", edit(asV02), "BUNDLE_NOT_MESSAGE_SIGNATURE_V0_3"],
  ["DSSE envelope", edit(asDsseEnvelope), "BUNDLE_NOT_MESSAGE_SIGNATURE_V0_3"],
  ["public key hint", edit(asPublicKeyHint), "LEAF_NOT_CERTIFICATE"],
  ["no Rekor entry", edit((b) => tlogEntries(b).pop()), "TLOG_ENTRY_COUNT"],
  ["two Rekor entries", edit((b) => tlogEntries(b).push(tlogEntries(b)[0])), "TLOG_ENTRY_COUNT"],
  ["Rekor time without promise", edit(withoutPromise), "TLOG_TIME_UNSIGNED"],
  ["zero Rekor time", edit((b) => (tlogEntries(b)[0].integratedTime = "0")), "TLOG_TIME_UNSIGNED"],
]

test("the workflow-signature vector is the pinned spec copy", () => {
  const bytes = readFileSync(here("../test-vectors/workflow-signature.json"))
  assert.equal(createHash("sha256").update(bytes).digest("hex"), WORKFLOW_VECTOR_SHA256)
})

function claimsMatchVector(vector: any): boolean {
  const claims = verifySigstoreBundle(subject(vector))
  return (
    claims.artifactSha256 === vector.expected.artifact_sha256 &&
    claims.rekorIntegratedTime === vector.expected.rekor_integrated_time &&
    claims.subjectAlternativeName === vector.input.certificate_identity &&
    claims.issuer === vector.input.certificate_oidc_issuer &&
    claims.buildSignerUri === vector.expected.build_signer_uri &&
    claims.sourceRepositoryDigest === vector.expected.source_repository_digest &&
    claims.runnerEnvironment === vector.expected.runner_environment
  )
}

function rejectionCode(input: SigstoreBundleInput): string {
  try {
    verifySigstoreBundle(input)
    return "accepted"
  } catch (error) {
    return (error as { code: string }).code
  }
}

for (const [name, vector] of Object.entries({ cosign, inference })) {
  test(`${name}: the published bundle verifies to the vector's claims`, () => {
    assert.equal(claimsMatchVector(vector), true)
  })
  for (const [change, mutate, code] of NEGATIVES) {
    test(`${name}: ${change} is rejected with ${code}`, () => {
      const s = subject(vector)
      mutate(s, vector)
      assert.equal(rejectionCode(s), code)
    })
  }
}
