// Release version ranges: attestation-spec PROTOCOL.md §4 "Release provenance".
// RANGE accepts a subset of the npm semver 7 strict range grammar; npm semver does the matching.

import satisfies from "semver/functions/satisfies.js"

// npm semver's version length limit, applied to ranges too.
const MAX_LENGTH = 256
// At most 15 digits: npm semver changes behaviour for numbers above 2^53 - 1.
const NUMBER = "(?:0|[1-9][0-9]{0,14})"
const PRERELEASE_ID = `(?:${NUMBER}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)`
const VERSION = `${NUMBER}\\.${NUMBER}\\.${NUMBER}(?:-${PRERELEASE_ID}(?:\\.${PRERELEASE_ID})*)?`
const COMPARATOR = `(?:\\^|[<>]=?)?${VERSION}`
const BRANCH = `${COMPARATOR}(?: ${COMPARATOR})*`
const RANGE = new RegExp(`^${BRANCH}(?: \\|\\| ${BRANCH})*$`)
const RELEASE_VERSION = new RegExp(`^${VERSION}$`)
// npm semver reads >=0.0.0, also inside ^0.0.0, as "*".
const ANY_VERSION = new Set([">=0.0.0", "^0.0.0"])

export function rangeIsValid(range: string): boolean {
  return (
    typeof range === "string" &&
    range.length <= MAX_LENGTH &&
    RANGE.test(range) &&
    !range.split(" ").some((comparator) => ANY_VERSION.has(comparator))
  )
}

export function versionInRange(version: string, range: string): boolean {
  if (typeof version !== "string" || !rangeIsValid(range)) {
    return false
  }
  const compared = version.startsWith("v") ? version.slice(1) : version
  return (
    compared.length <= MAX_LENGTH && RELEASE_VERSION.test(compared) && satisfies(compared, range)
  )
}
