// Runtime-measurement binding pins, attestation-go's runtimemeasure
// convention: a guest launched with an anchor commits its seed to RTMR[3]
// (TDX) or its SHA-256 to HOSTDATA (SNP), and a TDX guest then extends
// RTMR[3] once per workload digest it measures.

import {
  canonicalDigest as packageCanonicalDigest,
  hostData as packageHostData,
  launchFileDigest as packageLaunchFileDigest,
  parseJournal as packageParseJournal,
  rtmr3Expected as packageRtmr3Expected,
  type LaunchPin,
  type Platform,
} from "@confidential.ai/attestation-js"
import { match_binding_prefix, match_launch_file_digest_prefix } from "./wasm/attestation_wasm.js"
import { initVerifier } from "./wasm-loader.js"
import { base64ToBytes, bytesToBase64, bytesToHex, hexToBytes, utf8ToBytes } from "./base64.js"
import { fail } from "./errors.js"
import { CANONICAL_SHA256_DIGEST } from "./formats.js"

/** The most digests a pin or a journal may list. */
export const MAX_EXTENDS = 4096

/**
 * What the guest was launched with: `anchor`, the launch file's exact bytes
 * (a string is UTF-8), or `anchorDigest`, its digest in lowercase hex
 * (SHA-384 on TDX, SHA-256 on SNP). Set exactly one.
 */
export interface BindingPin {
  anchor?: string | Uint8Array
  anchorDigest?: string
}

/**
 * An RTMR[3] binding pin: the anchor's seed extended with the workloads the
 * guest measured. Set `extends` for the exact list, or `journal` for the
 * guest's own journal, which may run ahead of the quote: a prefix of it must
 * then be what RTMR[3] holds.
 */
export interface Rtmr3Binding extends BindingPin {
  /** Canonical `sha256:<hex>` workload digests, in measurement order. Default none. */
  extends?: string[]
  /** The guest's journal of canonical digests. Excludes `extends`. */
  journal?: string[]
}

/** A validated pin: the params the verifier takes, and the journal to match after. */
export interface ResolvedBinding {
  params: { anchor?: string; anchor_digest?: string; extends?: string[] }
  journal?: string[]
}

function anchorBytes(anchor: string | Uint8Array): Uint8Array {
  return typeof anchor === "string" ? utf8ToBytes(anchor) : anchor
}

/** A validated copy of `list`, a list of canonical digests. */
function digests(name: string, list: unknown): string[] {
  if (!Array.isArray(list) || list.length > MAX_EXTENDS) {
    fail("invalid_request", `${name} must be an array of at most ${MAX_EXTENDS} digests`)
  }
  const copy = [...(list as unknown[])]
  for (const d of copy) {
    if (typeof d !== "string" || !CANONICAL_SHA256_DIGEST.test(d)) {
      fail(
        "invalid_request",
        `${name} entry ${JSON.stringify(d)} is not a canonical sha256:<64 lowercase hex> digest`,
      )
    }
  }
  return copy as string[]
}

/** A non-empty anchor, copied. */
function anchorCopy(name: string, anchor: unknown): string | Uint8Array {
  if (typeof anchor === "string" && anchor.length > 0) {
    return anchor
  }
  if (anchor instanceof Uint8Array && anchor.length > 0) {
    return new Uint8Array(anchor)
  }
  fail("invalid_request", `${name}.anchor must be a non-empty string or byte array`)
}

/**
 * Validate the anchor half of a pin for a family whose anchor digest has
 * `digestBytes` bytes, before any evidence is read.
 */
export function resolveLaunchPin(name: string, pin: BindingPin, digestBytes: 32 | 48): LaunchPin {
  if (pin === null || typeof pin !== "object") {
    fail("invalid_request", `${name} must be an object`)
  }
  const { anchor, anchorDigest } = pin
  if ((anchor === undefined) === (anchorDigest === undefined)) {
    fail("invalid_request", `${name}: set exactly one of anchor and anchorDigest`)
  }
  if (anchor !== undefined) {
    return {
      anchor: anchorCopy(name, anchor),
    }
  }
  const hex = new RegExp(`^[0-9a-f]{${digestBytes * 2}}$`)
  if (typeof anchorDigest !== "string" || !hex.test(anchorDigest)) {
    fail(
      "invalid_request",
      `${name}.anchorDigest must be ${digestBytes * 2} lowercase hex characters`,
    )
  }
  return { anchorDigest }
}

/**
 * Validate a binding pin for a family whose anchor digest has `digestBytes`
 * bytes, before any evidence is read.
 */
export function resolveBinding(
  name: string,
  pin: Rtmr3Binding,
  digestBytes: 32 | 48,
): ResolvedBinding {
  if (pin === null || typeof pin !== "object") {
    fail("invalid_request", `${name} must be an object`)
  }
  const { anchor, anchorDigest } = pin
  if ((anchor === undefined) === (anchorDigest === undefined)) {
    fail("invalid_request", `${name}: set exactly one of anchor and anchorDigest`)
  }
  const params: ResolvedBinding["params"] = {}
  if (anchor !== undefined) {
    if (!((typeof anchor === "string" || anchor instanceof Uint8Array) && anchor.length > 0)) {
      fail("invalid_request", `${name}.anchor must be a non-empty string or byte array`)
    }
    params.anchor = bytesToBase64(anchorBytes(anchor))
  } else {
    const hex = new RegExp(`^[0-9a-f]{${digestBytes * 2}}$`)
    if (typeof anchorDigest !== "string" || !hex.test(anchorDigest)) {
      fail(
        "invalid_request",
        `${name}.anchorDigest must be ${digestBytes * 2} lowercase hex characters`,
      )
    }
    params.anchor_digest = bytesToBase64(hexToBytes(anchorDigest))
  }
  if (pin.journal !== undefined) {
    if (pin.extends !== undefined) {
      fail("invalid_request", `${name}: set extends or journal, not both`)
    }
    return {
      params,
      journal: digests(`${name}.journal`, pin.journal),
    }
  }
  if (pin.extends !== undefined) {
    params.extends = digests(`${name}.extends`, pin.extends)
  }
  return { params }
}

/** A failure of a binding helper, typed; `details` go on a mismatch. */
function helperFailure(e: unknown, details?: Record<string, unknown>): never {
  const message = String((e as { message?: unknown })?.message ?? e)
  if ((e as { kind?: unknown })?.kind === "binding_mismatch") {
    fail("rtmr3_denied", `RTMR[3] is not the pinned binding: ${message}`, {
      details,
      cause: e,
    })
  }
  fail("invalid_request", message, {
    cause: e,
  })
}

/**
 * How many entries of `pin.journal` the verified verdict `verdictJson` proves
 * were measured after the anchor's seed. Fails with `rtmr3_denied`, carrying
 * `details`, when no prefix does.
 */
export async function matchJournal(
  verdictJson: string,
  pin: ResolvedBinding,
  details: Record<string, unknown>,
): Promise<number> {
  await initVerifier()
  const claimed = JSON.stringify(pin.journal ?? [])
  try {
    return pin.params.anchor !== undefined
      ? match_binding_prefix(verdictJson, pin.params.anchor, claimed)
      : match_launch_file_digest_prefix(
          verdictJson,
          bytesToHex(base64ToBytes(pin.params.anchor_digest!)),
          claimed,
        )
  } catch (e) {
    helperFailure(e, details)
  }
}

/** A binding helper's result, its failures typed `invalid_request`. */
async function helper<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run()
  } catch (e) {
    fail("invalid_request", String((e as { message?: unknown })?.message ?? e), {
      cause: e,
    })
  }
}

/** The `sha256:<hex>` form of an image digest or a `name@sha256:<hex>` reference. */
export function canonicalDigest(reference: string): Promise<string> {
  return helper(() => packageCanonicalDigest(reference))
}

/**
 * The RTMR[3] (hex) of a TDX guest launched with `anchor` that measured
 * `extended` in order.
 */
export function rtmr3Expected(anchor: string | Uint8Array, extended: string[]): Promise<string> {
  return helper(() => packageRtmr3Expected(anchor, extended))
}

/** The SEV-SNP HOSTDATA (hex) a launcher commits for `anchor`. */
export function hostData(anchor: string | Uint8Array): Promise<string> {
  return helper(() => packageHostData(anchor))
}

/**
 * The digest (hex) a binding pin's `anchorDigest` holds for `anchor` on
 * `platform`: SHA-384 on TDX platforms, SHA-256 on SNP ones.
 */
export function launchFileDigest(platform: string, anchor: string | Uint8Array): Promise<string> {
  return helper(() => packageLaunchFileDigest(platform as Platform, anchor))
}

/**
 * Parse a measurer's journal file: the canonical digests in extend order
 * (first occurrence only), and the malformed lines it skipped.
 */
export function parseJournal(journal: string): Promise<{ digests: string[]; skipped: string[] }> {
  return helper(() => packageParseJournal(journal))
}
