// Release-provenance vectors, copied byte for byte from
// github.com/confidential-dot-ai/attestation-spec test-vectors/provenance.json at commit
// 1d476b6e4e7368f4cedc8a2f4cfa79b08b0fab75.
// To bump: copy the file from a newer spec commit, then update that commit and SPEC_VECTORS_SHA256.

import { test } from "node:test"
import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import {
  postSignatureClaimsPass,
  productAndChannelMatch,
  signerClaimsMatch,
  type ExpectedBuild,
  type ProductAndChannel,
  type SignerClaims,
} from "../src/release-claims.js"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const VECTORS = join(ROOT, "test-vectors", "provenance.json")
const SPEC_VECTORS_SHA256 = "9cc83b1fb35bc3c6b7cd73f1b85e32b5e0c1e7304aba9b00ae6155aec68443a2"

const WORKFLOW = "https://github.com/example/app/.github/workflows/release.yml"
const SIGNER_URI = WORKFLOW + "@refs/tags/v1.2.3"
const COMMIT = "0123456789abcdef0123456789abcdef01234567"

interface VectorCase {
  name: string
  input: { step: string }
}

interface ClaimsCase extends VectorCase {
  expected: boolean
  input: {
    step: "post_signature_claims"
    claims: SignerClaims
    manifest: { version: string; product: string; channel: string; source: { commit: string } }
    policy: { sigstore_workflow: string; product: string; channel: string; semver_range: string }
  }
}

function isClaimsCase(c: VectorCase): c is ClaimsCase {
  return c.input.step === "post_signature_claims"
}

async function claimsCases(): Promise<Map<string, ClaimsCase>> {
  const vectors = JSON.parse(await readFile(VECTORS, "utf8")) as { cases: VectorCase[] }
  const cases = vectors.cases.filter(isClaimsCase)
  return new Map(cases.map((c) => [c.name, c]))
}

async function claimsCase(name: string): Promise<ClaimsCase> {
  const c = (await claimsCases()).get(name)
  assert.ok(c, name)
  return c
}

function signerClaimsPass(c: ClaimsCase): boolean {
  return signerClaimsMatch(c.input.claims, {
    workflow: c.input.policy.sigstore_workflow,
    version: c.input.manifest.version,
    commit: c.input.manifest.source.commit,
  })
}

function productAndChannelPass(c: ClaimsCase): boolean {
  return productAndChannelMatch(c.input.manifest, c.input.policy)
}

function exampleBuild(commit: string): ExpectedBuild {
  return {
    workflow: WORKFLOW,
    version: "v1.2.3",
    commit,
  }
}

function exampleClaims(commit: string): SignerClaims {
  return {
    BuildSignerURI: SIGNER_URI,
    SourceRepositoryDigest: commit,
    RunnerEnvironment: "github-hosted",
  }
}

function productAndChannel(product: string, channel: string): ProductAndChannel {
  return { product, channel }
}

test("the vendored provenance vectors are the spec commit's file", async () => {
  const bytes = await readFile(VECTORS)
  assert.equal(createHash("sha256").update(bytes).digest("hex"), SPEC_VECTORS_SHA256)
})

test("the vectors' post-signature claims cases are exactly the ones tested here", async () => {
  const names = [...(await claimsCases()).keys()].sort()
  assert.deepEqual(names, [
    "channel-match",
    "channel-swap",
    "semver-below-range",
    "semver-inclusive",
    "semver-prerelease",
    "wrong-commit",
    "wrong-product",
    "wrong-runner",
    "wrong-tag",
    "wrong-workflow",
  ])
})

for (const name of ["wrong-workflow", "wrong-tag", "wrong-commit", "wrong-runner"]) {
  test(`${name} is rejected: signer claims fail, product and channel pass`, async () => {
    const c = await claimsCase(name)
    assert.equal(c.expected, false)
    assert.equal(signerClaimsPass(c), false)
    assert.equal(productAndChannelPass(c), true)
  })
}

for (const name of ["channel-swap", "wrong-product"]) {
  test(`${name} is rejected: product and channel fail, signer claims pass`, async () => {
    const c = await claimsCase(name)
    assert.equal(c.expected, false)
    assert.equal(productAndChannelPass(c), false)
    assert.equal(signerClaimsPass(c), true)
  })
}

for (const name of [
  "channel-match",
  "semver-inclusive",
  "semver-prerelease",
  "semver-below-range",
]) {
  test(`${name}: both exact checks pass; semver_range also decides expected`, async () => {
    const c = await claimsCase(name)
    assert.equal(signerClaimsPass(c), true)
    assert.equal(productAndChannelPass(c), true)
  })
}

test("the joined post-signature check gives every case's expected answer", async () => {
  const cases = [...(await claimsCases()).values()]
  assert.equal(cases.length, 10)
  for (const { name, input, expected } of cases) {
    assert.equal(
      postSignatureClaimsPass(input.claims, input.manifest, input.policy),
      expected,
      name,
    )
  }
})

test("claims of the expected tag, commit and runner pass", () => {
  assert.equal(signerClaimsMatch(exampleClaims(COMMIT), exampleBuild(COMMIT)), true)
})

const MALFORMED_COMMITS: [string, string][] = [
  ["in uppercase hex", COMMIT.toUpperCase()],
  ["of 39 hex digits", COMMIT.slice(1)],
  ["of 41 hex digits", COMMIT + "0"],
  ["with a non-hex letter", "g" + COMMIT.slice(1)],
  ["with a trailing newline", COMMIT + "\n"],
]

for (const [shape, commit] of MALFORMED_COMMITS) {
  test(`a commit ${shape} fails even when both sides agree`, () => {
    assert.equal(signerClaimsMatch(exampleClaims(commit), exampleBuild(commit)), false)
  })
}

test("a certificate commit that differs from the manifest commit only in case fails", () => {
  assert.equal(signerClaimsMatch(exampleClaims(COMMIT.toUpperCase()), exampleBuild(COMMIT)), false)
})

const INEXACT_SIGNER_URIS: [string, string][] = [
  ["without the release tag", WORKFLOW],
  ["with a trailing space", SIGNER_URI + " "],
  ["in uppercase", SIGNER_URI.toUpperCase()],
]

for (const [difference, uri] of INEXACT_SIGNER_URIS) {
  test(`a signer URI ${difference} fails`, () => {
    const claims = exampleClaims(COMMIT)
    claims.BuildSignerURI = uri
    assert.equal(signerClaimsMatch(claims, exampleBuild(COMMIT)), false)
  })
}

for (const runner of ["GitHub-Hosted", "github-hosted-large"]) {
  test(`runner environment ${runner} fails`, () => {
    const claims = exampleClaims(COMMIT)
    claims.RunnerEnvironment = runner
    assert.equal(signerClaimsMatch(claims, exampleBuild(COMMIT)), false)
  })
}

const INEXACT_PRODUCTS_AND_CHANNELS: [string, string, string][] = [
  ["a shorter product", "ap", "stable"],
  ["a longer product", "app-x", "stable"],
  ["a product in uppercase", "APP", "stable"],
  ["a shorter channel", "app", "stab"],
  ["a longer channel", "app", "stable-x"],
  ["a channel in uppercase", "app", "STABLE"],
]

for (const [difference, product, channel] of INEXACT_PRODUCTS_AND_CHANNELS) {
  test(`a manifest with ${difference} fails the policy's product and channel`, () => {
    const manifest = productAndChannel(product, channel)
    assert.equal(productAndChannelMatch(manifest, productAndChannel("app", "stable")), false)
  })
}

const UNNAMED_TAGS: [string, keyof ExpectedBuild, unknown][] = [
  ["an empty workflow", "workflow", ""],
  ["an undefined workflow", "workflow", undefined],
  ["a workflow that is not a string", "workflow", [WORKFLOW]],
  ["an empty version", "version", ""],
  ["an undefined version", "version", undefined],
  ["a version that is not a string", "version", ["v1.2.3"]],
]

for (const [shape, field, value] of UNNAMED_TAGS) {
  test(`a policy with ${shape} fails even when the signer URI equals its string form`, () => {
    const build: Record<keyof ExpectedBuild, unknown> = exampleBuild(COMMIT)
    build[field] = value
    const claims = exampleClaims(COMMIT)
    claims.BuildSignerURI = String(build.workflow) + "@refs/tags/" + String(build.version)
    assert.equal(signerClaimsMatch(claims, build as ExpectedBuild), false)
  })
}

const UNNAMED_PRODUCTS_AND_CHANNELS: [string, keyof ProductAndChannel, unknown][] = [
  ["an empty product", "product", ""],
  ["an undefined product", "product", undefined],
  ["a product that is not a string", "product", 1],
  ["an empty channel", "channel", ""],
  ["an undefined channel", "channel", undefined],
  ["a channel that is not a string", "channel", 1],
]

for (const [shape, field, value] of UNNAMED_PRODUCTS_AND_CHANNELS) {
  test(`a manifest and policy that both have ${shape} fail`, () => {
    const manifest: Record<keyof ProductAndChannel, unknown> = productAndChannel("app", "stable")
    manifest[field] = value
    const policy = { ...manifest }
    assert.equal(
      productAndChannelMatch(manifest as ProductAndChannel, policy as ProductAndChannel),
      false,
    )
  })
}
