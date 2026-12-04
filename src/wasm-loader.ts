// Portable loader for the attestation-rs WASM verifier (wasm-bindgen --target web).
// Works in the browser (fetch the .wasm by URL) and in Node (read the file bytes,
// since Node's fetch does not support file:// URLs). Initialised once and cached.

import initWasm, { collateral_needed, evaluate, type InitInput } from "./wasm/attestation_wasm.js";

const WASM_URL = new URL("./wasm/attestation_wasm_bg.wasm", import.meta.url);

let initialised: Promise<void> | null = null;

const isNode = typeof process !== "undefined" && process.versions?.node != null;

/**
 * Initialise the WASM module exactly once. Optionally pass an explicit init input
 * (BufferSource, URL, Response, or WebAssembly.Module) to override discovery.
 */
export function initVerifier(input?: InitInput): Promise<void> {
  if (initialised) return initialised;
  initialised = (async () => {
    if (input !== undefined) {
      await initWasm({ module_or_path: input });
      return;
    }
    if (isNode) {
      const { readFile } = await import("node:fs/promises");
      const bytes = await readFile(WASM_URL);
      await initWasm({ module_or_path: bytes });
    } else {
      await initWasm({ module_or_path: WASM_URL });
    }
  })();
  return initialised;
}

/**
 * The vendor URLs (a JSON array) the verifier needs fetched to verify
 * `envelopeJson`, a `{ platform, evidence }` envelope. Throws an Error with a
 * `kind` when the evidence is malformed or not genuine.
 */
export async function collateralNeeded(envelopeJson: string): Promise<string> {
  await initVerifier();
  return collateral_needed(envelopeJson);
}

/**
 * Verify `envelopeJson` under `policiesJson` (attestation-rs `Policies`) with
 * the held vendor responses `collateralJson` (`[{ url, body, issuer_chain }]`,
 * bodies base64). Returns the verdict JSON, with `passed` true. Throws an
 * Error with a `kind`: `policy_rejected` (with `failures` and `result`) for
 * genuine evidence that broke a rule, else `collateral_unavailable`,
 * `bad_request`, `platform_not_allowed` or `verification_failed`. Vendor
 * certificates and collateral are judged at the current clock.
 */
export async function verifyEnvelope(
  envelopeJson: string,
  policiesJson: string,
  collateralJson: string,
): Promise<string> {
  await initVerifier();
  const out = await evaluate(envelopeJson, policiesJson, collateralJson);
  const result = JSON.parse(out) as Record<string, unknown>;
  if (result.passed === true) return out;
  const failures = failuresOf(result);
  throw Object.assign(new Error(`policy rejected: ${failures.join(", ")}`), {
    kind: "policy_rejected",
    failures,
    result,
  });
}

// This verifier build returns a failed verdict rather than throwing it, so
// name the broken rules here the way the library does.
function failuresOf(r: Record<string, unknown>): string[] {
  const failures = Object.keys(r).filter(
    (key) =>
      r[key] === false &&
      (key.endsWith("_match") || ["crl_ok", "min_tcb_met", "tcb_status_accepted"].includes(key)),
  );
  const rtmrs = Array.isArray(r.rtmr_match) ? (r.rtmr_match as unknown[]) : [];
  rtmrs.forEach((v, i) => v === false && failures.push(`rtmr_match[${i}]`));
  if (r.debug === true && r.allow_debug !== true) failures.push("debug");
  if (r.migrate_ma === true) failures.push("migrate_ma");
  if (typeof r.vmpl === "number" && r.vmpl > (r.max_vmpl as number)) failures.push("vmpl");
  for (const c of (r.collateral ?? []) as Record<string, unknown>[]) {
    const fresh = c.current === true || c.stale === true;
    if (!fresh || (c.version as number) < (c.floor as number)) {
      failures.push(`collateral ${String(c.name)}`);
    }
  }
  return failures.length > 0 ? failures : ["passed"];
}
