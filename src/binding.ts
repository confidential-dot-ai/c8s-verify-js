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
  type Rtmr3Binding as BindingRequirement,
} from "@confidential.ai/attestation-js"
import { C8sVerifyError, fail } from "./errors.js"
import { CANONICAL_SHA256_DIGEST } from "./formats.js"
import { isUint8Array } from "./hardware.js"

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

/** The own `length` of `list` if it is an array of at most MAX_EXTENDS entries. */
function boundedLength(name: string, list: unknown): number {
  const length: unknown = Array.isArray(list)
    ? Object.getOwnPropertyDescriptor(list, "length")?.value
    : undefined
  if (!isListLength(length)) {
    fail("invalid_request", `${name} must be an array of at most ${MAX_EXTENDS} digests`)
  }
  return length
}

function isListLength(length: unknown): length is number {
  return (
    typeof length === "number" && Number.isInteger(length) && length >= 0 && length <= MAX_EXTENDS
  )
}

function isIndexFrom(key: string | symbol, length: number): boolean {
  return typeof key === "string" && /^(?:0|[1-9]\d*)$/.test(key) && Number(key) >= length
}

/** Refuse own indexed entries at or beyond `length`, which a copy would drop. */
function expectEndsAt(name: string, list: object, length: number): void {
  if (Reflect.ownKeys(list).some((key) => isIndexFrom(key, length))) {
    fail("invalid_request", `${name} has an entry beyond its length ${length}`)
  }
}

/** The data value at `index` of `list`, read without running caller code. */
function ownEntry(name: string, list: object, index: number): unknown {
  const entry = Object.getOwnPropertyDescriptor(list, index)
  if (entry === undefined || !Object.hasOwn(entry, "value")) {
    fail("invalid_request", `${name} entry ${index} is missing or an accessor`)
  }
  return entry.value
}

/** A copy of `list`'s indexed entries, bypassing any custom iterator. */
function copyEntries(name: string, list: unknown): unknown[] {
  const length = boundedLength(name, list)
  expectEndsAt(name, list as object, length)
  return Array.from(
    {
      length,
    },
    (_, i) => ownEntry(name, list as object, i),
  )
}

/** `copyEntries`, its unexpected failures typed `invalid_request`. */
function indexedEntries(name: string, list: unknown): unknown[] {
  try {
    return copyEntries(name, list)
  } catch (e) {
    if (e instanceof C8sVerifyError) {
      throw e
    }
    fail("invalid_request", `${name} is unreadable`, {
      cause: e,
    })
  }
}

/** A validated copy of `list`, a list of canonical digests. */
function digests(name: string, list: unknown): string[] {
  const copy = indexedEntries(name, list)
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

// The intrinsic getter reads a typed array's internal slot in any realm.
const TypedArray = Object.getPrototypeOf(Uint8Array.prototype) as object

/** Whether `value` is a Uint8Array from any realm holding at least one byte. */
function isNonEmptyBytes(value: unknown): value is Uint8Array {
  return isUint8Array(value) && (Reflect.get(TypedArray, "byteLength", value) as number) > 0
}

/** A non-empty anchor, copied. */
function anchorCopy(name: string, anchor: unknown): string | Uint8Array {
  if (typeof anchor === "string" && anchor.length > 0) {
    return anchor
  }
  if (isNonEmptyBytes(anchor)) {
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

/** Validate an RTMR[3] binding pin before any evidence is read. */
export function resolveBinding(name: string, pin: Rtmr3Binding): BindingRequirement {
  const launch = resolveLaunchPin(name, pin, 48)
  const { extends: extended, journal } = pin
  if (journal !== undefined) {
    if (extended !== undefined) {
      fail("invalid_request", `${name}: set extends or journal, not both`)
    }
    return {
      ...launch,
      journal: digests(`${name}.journal`, journal),
    }
  }
  if (extended !== undefined) {
    return {
      ...launch,
      extends: digests(`${name}.extends`, extended),
    }
  }
  return launch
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
