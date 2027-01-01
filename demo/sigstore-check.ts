// Verifies the public spec Sigstore bundles in the browser for `npm run browser-check`.
import { base64ToBytes } from "../src/base64.js"
import { verifySigstoreBundle, type SigstoreBundleInput } from "../src/sigstore.js"

const TRUSTED_ROOT_SHA256 = "6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66"

async function vectorCase(file: string): Promise<any> {
  const response = await fetch(`/test-vectors/${file}`)
  return (await response.json()).cases[0]
}

function subject(vector: any, trustedRoot: Uint8Array): SigstoreBundleInput {
  return {
    bundle: base64ToBytes(vector.input.bundle_b64),
    artifact: base64ToBytes(vector.input.artifact_b64),
    trustedRoot,
    trustedRootSha256: TRUSTED_ROOT_SHA256,
    identity: vector.input.certificate_identity,
    issuer: vector.input.certificate_oidc_issuer,
    evalTime: new Date(vector.input.eval_time * 1000),
  }
}

function outcome(input: SigstoreBundleInput): string {
  try {
    verifySigstoreBundle(input)
    return "pass"
  } catch (error) {
    return (error as { code: string }).code
  }
}

const flipLastBit = (b: Uint8Array) => b.map((x, i) => (i === b.length - 1 ? x ^ 1 : x))

async function outcomes(): Promise<Record<string, string>> {
  const cosign = await vectorCase("sigstore.json")
  const inference = await vectorCase("workflow-signature.json")
  const trustedRoot = base64ToBytes(cosign.input.trusted_root_b64)
  const artifactFlipped = subject(cosign, trustedRoot)
  artifactFlipped.artifact = flipLastBit(artifactFlipped.artifact)
  const sanPrefix = subject(cosign, trustedRoot)
  sanPrefix.identity = sanPrefix.identity.slice(0, -1)
  return {
    cosign: outcome(subject(cosign, trustedRoot)),
    inference: outcome(subject(inference, trustedRoot)),
    "artifact bit flipped": outcome(artifactFlipped),
    "SAN prefix": outcome(sanPrefix),
  }
}

document.body.dataset.result = JSON.stringify(await outcomes())
