// Exact release-provenance claim checks: attestation-spec PROTOCOL.md §4 "Release provenance".

/** Fulcio certificate claims of the build that signed a release manifest. */
export interface SignerClaims {
  BuildSignerURI: string
  SourceRepositoryDigest: string
  RunnerEnvironment: string
}

/** The policy's signing workflow, with the manifest's version and source commit. */
export interface ExpectedBuild {
  workflow: string
  version: string
  commit: string
}

export interface ProductAndChannel {
  product: string
  channel: string
}

const LOWERCASE_SHA1_HEX = /^[0-9a-f]{40}$/
const GITHUB_HOSTED_RUNNER = "github-hosted"

export function signerClaimsMatch(claims: SignerClaims, build: ExpectedBuild): boolean {
  const tagIsNamed = isNonEmptyString(build.workflow) && isNonEmptyString(build.version)
  const signerMatches = claims.BuildSignerURI === signerURIOfVersionTag(build)
  const commitIsLowercaseSha1 = LOWERCASE_SHA1_HEX.test(build.commit)
  const commitMatches = claims.SourceRepositoryDigest === build.commit
  const runnerMatches = claims.RunnerEnvironment === GITHUB_HOSTED_RUNNER
  return tagIsNamed && signerMatches && commitIsLowercaseSha1 && commitMatches && runnerMatches
}

export function productAndChannelMatch(
  manifest: ProductAndChannel,
  policy: ProductAndChannel,
): boolean {
  const productMatches = isNonEmptyString(policy.product) && manifest.product === policy.product
  const channelMatches = isNonEmptyString(policy.channel) && manifest.channel === policy.channel
  return productMatches && channelMatches
}

function signerURIOfVersionTag(build: ExpectedBuild): string {
  return build.workflow + "@refs/tags/" + build.version
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value !== ""
}
