// Portable loader for the attestation-rs WASM verifier (wasm-bindgen --target web).
// Works in the browser (fetch the .wasm by URL) and in Node (read the file bytes,
// since Node's fetch does not support file:// URLs). Initialised once and cached.

import initWasm, {
  collateral_needed,
  evaluate,
  verify,
  type InitInput,
} from "./wasm/attestation_wasm.js"
import { validateNamedPlatform } from "./platforms.js"

// Resolved only when discovery runs: runtimes without a module URL (Cloudflare
// Workers) import the .wasm themselves and pass it to initVerifier.
const wasmUrl = () => new URL("./wasm/attestation_wasm_bg.wasm", import.meta.url)

let initialised: Promise<void> | null = null

/**
 * Refuse an envelope naming a platform this library does not route, before
 * the WASM verifier, which still carries the Azure and GCP verifiers, sees it.
 * Malformed JSON and a missing platform are left to the verifier to reject.
 */
function refuseUnrouted(envelopeJson: string): void {
  let envelope: unknown
  try {
    envelope = JSON.parse(envelopeJson)
  } catch {
    return
  }
  validateNamedPlatform((envelope as { platform?: unknown } | null)?.platform)
}

const isNode = typeof process !== "undefined" && process.versions?.node != null

/**
 * Initialise the WASM module exactly once. Optionally pass an explicit init input
 * (BufferSource, URL, Response, or WebAssembly.Module) to override discovery.
 */
export function initVerifier(input?: InitInput): Promise<void> {
  if (initialised) {
    return initialised
  }
  initialised = (async () => {
    if (input !== undefined) {
      await initWasm({
        module_or_path: input,
      })
      return
    }
    if (isNode) {
      const { readFile } = await import("node:fs/promises")
      const bytes = await readFile(wasmUrl())
      await initWasm({
        module_or_path: bytes,
      })
    } else {
      await initWasm({
        module_or_path: wasmUrl(),
      })
    }
  })()
  return initialised
}

/**
 * The vendor URLs (a JSON array) the verifier needs fetched to verify
 * `envelopeJson`, a `{ platform, evidence }` envelope. Throws an Error with a
 * `kind` when the evidence is malformed or not genuine.
 */
export async function collateralNeeded(envelopeJson: string): Promise<string> {
  refuseUnrouted(envelopeJson)
  await initVerifier()
  return collateral_needed(envelopeJson)
}

/**
 * Verify `envelopeJson` under `policiesJson` (attestation-rs `Policies`) with
 * the held vendor responses `collateralJson` (`[{ url, body, issuer_chain }]`,
 * bodies base64), and accept it only if every rule held. Returns the verdict
 * JSON, with `passed` true. Throws an Error with a `kind`: `policy_rejected`
 * (with `failures`, the rules broken, and `result`, the verdict) for genuine
 * evidence that broke a rule, else `collateral_unavailable`, `bad_request`,
 * `platform_not_allowed` or `verification_failed`. Vendor certificates and
 * collateral are judged at the current clock.
 */
export async function verifyEnvelope(
  envelopeJson: string,
  policiesJson: string,
  collateralJson: string,
): Promise<string> {
  refuseUnrouted(envelopeJson)
  await initVerifier()
  return verify(envelopeJson, policiesJson, collateralJson)
}

/**
 * As {@link verifyEnvelope}, but a verdict that broke a rule is returned with
 * `passed: false` instead of thrown. For reports only: it is not an
 * acceptance decision.
 */
export async function evaluateEnvelope(
  envelopeJson: string,
  policiesJson: string,
  collateralJson: string,
): Promise<string> {
  refuseUnrouted(envelopeJson)
  await initVerifier()
  return evaluate(envelopeJson, policiesJson, collateralJson)
}
