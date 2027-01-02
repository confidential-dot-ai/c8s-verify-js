// Cross-layer release reference checks of attestation-spec PROTOCOL.md §6. Each
// function checks one `step` of the spec's provenance.json vectors: the `cluster`
// check runs `bootRefsMatch` and the `policy` check runs the others.
// References compare by exact `url` and tagged `sha256` strings.

import { sha256 } from "@noble/hashes/sha2.js"
import { bytesToHex } from "./base64.js"
import { parseCanonical } from "./jcs.js"
import { parseTimestamp } from "./timestamp.js"

/** A release file reference: HTTPS `url` and tagged SHA-256 of its exact bytes. */
export interface ManifestRef {
  url: string
  sha256: string
}

export type Role = "ta" | "worker"

/** A c8s release manifest's `boot_refs`: one boot manifest per role. */
export type BootRefs = Record<Role, ManifestRef>

/** An admitted c8s release manifest: its own reference and its `boot_refs`. */
export interface AdmittedRelease {
  ref: ManifestRef
  boot_refs: BootRefs
}

/** The references a TA build or worker pool record pins. */
export interface ReleaseRecord {
  boot_ref: ManifestRef
  c8s_ref: ManifestRef
}

/** An allowlist `component_sets` entry. */
export interface ComponentSet {
  sha256: string
  retire_after: string
}

// The PROTOCOL.md §5 size limit of an `allowlist` response.
const MAX_ALLOWLIST_BYTES = 2 * 1024 * 1024

/** The release manifest's `boot_refs` equal the admitted boot manifest of each role. */
export function bootRefsMatch(bootRefs: BootRefs, admittedBoot: BootRefs): boolean {
  return sameRef(bootRefs.ta, admittedBoot.ta) && sameRef(bootRefs.worker, admittedBoot.worker)
}

/**
 * The record's `boot_ref` is an admitted boot manifest and equals `boot_refs[role]`
 * of the admitted release its own `c8s_ref` names.
 */
export function recordBootRefMatches(
  record: ReleaseRecord,
  role: Role,
  admittedBootRefs: readonly ManifestRef[],
  admittedReleases: readonly AdmittedRelease[],
): boolean {
  const bootAdmitted = admittedBootRefs.some((ref) => sameRef(ref, record.boot_ref))
  const releasePinsBoot = admittedReleases.some(
    (release) =>
      sameRef(release.ref, record.c8s_ref) && sameRef(release.boot_refs[role], record.boot_ref),
  )
  return bootAdmitted && releasePinsBoot
}

/** An allowlist manifest's `c8s_ref` names an admitted c8s release. */
export function c8sRefAdmitted(
  c8sRef: ManifestRef,
  admittedC8sRefs: readonly ManifestRef[],
): boolean {
  return admittedC8sRefs.some((ref) => sameRef(ref, c8sRef))
}

/**
 * The manifest's `allowlist_sha256`, the public `allowlist_digest` entry's `sha256`
 * and the digest of `body` agree, and `body` is canonical JSON of at most 2 MiB.
 */
export function allowlistDigestsAgree(
  manifestSha256: string,
  publicSha256: string,
  body: Uint8Array,
): boolean {
  if (body.length > MAX_ALLOWLIST_BYTES) {
    return false
  }
  const bodySha256 = `sha256:${bytesToHex(sha256(body))}`
  return manifestSha256 === bodySha256 && publicSha256 === bodySha256 && isCanonical(body)
}

/**
 * The active allowlist body has at least one set unretired at `evalTime` (Unix
 * seconds), and every unretired set is an admitted release's `component_set`.
 * A digest listed twice or a `retire_after` that does not parse refuses the body.
 */
export function activeComponentSetsAdmitted(
  sets: readonly ComponentSet[],
  admittedSetDigests: readonly string[],
  evalTime: number,
): boolean {
  return falseOnError(() => {
    const unretired = unretiredDigests(sets, evalTime)
    return unretired.length > 0 && unretired.every((digest) => admittedSetDigests.includes(digest))
  })
}

/**
 * Every set of a historical allowlist body unretired at `evalTime` is admitted.
 * A digest listed twice or a `retire_after` that does not parse refuses the body.
 */
export function historicalComponentSetsAdmitted(
  sets: readonly ComponentSet[],
  admittedSetDigests: readonly string[],
  evalTime: number,
): boolean {
  return falseOnError(() =>
    unretiredDigests(sets, evalTime).every((digest) => admittedSetDigests.includes(digest)),
  )
}

function sameRef(a: ManifestRef, b: ManifestRef): boolean {
  return a.url === b.url && a.sha256 === b.sha256
}

function isCanonical(body: Uint8Array): boolean {
  return falseOnError(() => {
    parseCanonical(body, MAX_ALLOWLIST_BYTES)
    return true
  })
}

function falseOnError(check: () => boolean): boolean {
  try {
    return check()
  } catch {
    return false
  }
}

/**
 * Digests of the sets unretired at `evalTime`. Throws for an `evalTime` outside the
 * whole numbers 0 to 2^53-1, a digest listed twice or a `retire_after` that does not parse.
 */
function unretiredDigests(sets: readonly ComponentSet[], evalTime: number): string[] {
  if (!Number.isSafeInteger(evalTime) || evalTime < 0) {
    throw new Error("eval_time is not a whole number from 0 to 2^53-1")
  }
  if (new Set(sets.map((set) => set.sha256)).size !== sets.length) {
    throw new Error("a component set digest is listed twice")
  }
  return sets
    .filter((set) => evalTime < firstRetiredSecond(set.retire_after))
    .map((set) => set.sha256)
}

/** The first whole Unix second at or after `retireAfter`. */
function firstRetiredSecond(retireAfter: string): number {
  const { seconds, nanos } = parseTimestamp(retireAfter)
  return nanos > 0 ? seconds + 1 : seconds
}
