// Version-range checks against the provenance vectors (pinned by SPEC_VECTORS_SHA256 in
// release-claims.test.ts) and a table of the accepted and refused range forms.

import { test } from "node:test"
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"
import validRange from "semver/ranges/valid.js"

import { rangeIsValid, versionInRange } from "../src/release-range.js"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const VECTORS = join(ROOT, "test-vectors", "provenance.json")

interface RangeCase {
  name: string
  expected: boolean
  input: { step: string; semver_range: string; version: string }
}

// Names long inputs by length only.
function shown(text: string): string {
  return text.length > 40 ? `of ${text.length} characters` : JSON.stringify(text)
}

async function casesOfStep(step: string): Promise<RangeCase[]> {
  const vectors = JSON.parse(await readFile(VECTORS, "utf8")) as { cases: RangeCase[] }
  return vectors.cases.filter((c) => c.input.step === step)
}

test("each semver_range vector gives its expected validity", async () => {
  const cases = await casesOfStep("semver_range")
  assert.equal(cases.length, 4)
  for (const { name, input, expected } of cases) {
    assert.equal(rangeIsValid(input.semver_range), expected, name)
  }
})

test("each semver_match vector gives its expected match", async () => {
  const cases = await casesOfStep("semver_match")
  assert.equal(cases.length, 8)
  for (const { name, input, expected } of cases) {
    assert.equal(versionInRange(input.version, input.semver_range), expected, name)
  }
})

// Each accepted form, also a valid strict npm range, with versions that state its npm meaning:
// [range, version, matches].
const ACCEPTED_FORMS: [string, string, boolean][] = [
  ["1.2.3", "1.2.3", true],
  ["1.2.3", "1.2.4", false],
  [">1.2.3", "1.2.3", false],
  [">1.2.3", "1.2.4", true],
  [">=1.2.3", "1.2.3", true],
  [">=1.2.3", "1.2.2", false],
  ["<1.2.3", "1.2.2", true],
  ["<1.2.3", "1.2.3", false],
  ["<=1.2.3", "1.2.3", true],
  ["<=1.2.3", "1.2.4", false],
  ["^1.2.3", "1.2.2", false],
  ["^1.2.3", "1.99.0", true],
  ["^1.2.3", "2.0.0-rc.1", false],
  ["^0.2.3", "0.2.9", true],
  ["^0.2.3", "0.3.0", false],
  ["^0.0.3", "0.0.3", true],
  ["^0.0.3", "0.0.4", false],
  ["^1.2.3-rc.1", "1.2.3-rc.2", true],
  ["^1.2.3-rc.1", "1.2.3", true],
  ["^1.2.3-rc.1", "1.2.4-rc.1", false],
  [">=1.2.3 <2.0.0", "1.9.9-rc.1", false],
  ["<1.2.3", "1.2.3-rc.1", false],
  [">=1.2.3-rc.2", "1.2.3-rc.10", true],
  [">=1.2.3-rc.2", "1.2.3-rc.1", false],
  [">=1.2.3-beta", "1.2.3-alpha", false],
  [">=1.2.3-alpha", "1.2.3-alpha.1", true],
  [">=1.2.3-0", "1.2.3-x-y.0", true],
  ["1.2.3-0a", "1.2.3-0a", true],
  ["1.2.3-0a", "1.2.3-0b", false],
  [">=1.2.3-0a", "1.2.3-0b", true],
  [">=1.2.3-0a", "1.2.3-1", false],
  ["1.2.3--", "1.2.3--", true],
  ["1.2.3--", "1.2.3-0", false],
  ["1.2.3 || >=2.0.0", "1.2.3", true],
  ["1.2.3 || >=2.0.0", "1.5.0", false],
  ["1.2.3 || >=2.0.0", "2.1.0", true],
  [">=1.0.0 <1.1.0 || >=2.0.0 <2.1.0", "1.0.5", true],
  [">=1.0.0 <1.1.0 || >=2.0.0 <2.1.0", "1.5.0", false],
  [">=1.0.0 || >=2.0.0-rc.1", "2.0.0-rc.2", true],
  [">=1.0.0 || >=2.0.0-rc.1", "1.5.0-rc.1", false],
  ["999999999999999.0.0", "999999999999999.0.0", true],
]

for (const [range, version, matches] of ACCEPTED_FORMS) {
  test(`range "${range}" is a valid strict npm range and ${matches ? "matches" : "refuses"} ${version}`, () => {
    assert.equal(rangeIsValid(range), true)
    assert.notEqual(validRange(range), null)
    assert.equal(versionInRange(version, range), matches)
  })
}

const LONGEST_RANGE = "1.2.3" + " <2.0.0".repeat(34) + " <2.0.0-abcde"

const REFUSED_RANGES: string[] = [
  "",
  " ",
  "*",
  "x",
  "X",
  "1.x",
  "1.2.x",
  "1.2.*",
  "1",
  "1.2",
  "^1.2",
  "~1.2.3",
  "~>1.2.3",
  "1.2.3 - 2.0.0",
  "=1.2.3",
  "v1.2.3",
  ">=v1.2.3",
  ">= 1.2.3",
  ">=1.2.3  <2.0.0",
  ">=1.2.3\t<2.0.0",
  " 1.2.3",
  "1.2.3 ",
  "1.2.3||2.0.0",
  "1.2.3 ||2.0.0",
  "1.2.3 || ",
  "1.2.3 ||  || 2.0.0",
  "||",
  ">=1.2.3, <2.0.0",
  "1.2.3+build",
  "1.2.3-",
  "1.2.3-rc..1",
  "1.2.3-rc.01",
  "01.2.3",
  "1.02.3",
  "1000000000000000.0.0",
  "1.2.3-1000000000000000",
  "latest",
  ">=0.0.0",
  "1.2.3-rc.1 || >=0.0.0",
  "^0.0.0",
  "^0.0.0 0.0.0-rc.1",
  "1.2.3\n",
  LONGEST_RANGE + "0",
]

for (const range of REFUSED_RANGES) {
  test(`range ${shown(range)} is refused and matches nothing`, () => {
    assert.equal(rangeIsValid(range), false)
    assert.equal(versionInRange("1.2.3", range), false)
  })
}

test("a range of 256 characters is accepted", () => {
  assert.equal(LONGEST_RANGE.length, 256)
  assert.equal(rangeIsValid(LONGEST_RANGE), true)
})

// The 256-character cap applies after the one "v" is stripped.
const LONGEST_VERSION = "1.2.3-rc.1" + ".z".repeat(123)

test("the longest version has 256 characters", () => {
  assert.equal(LONGEST_VERSION.length, 256)
})

const VERSIONS: [string, boolean][] = [
  ["1.2.3", true],
  ["v1.2.3", true],
  ["v1.2.3-rc.1", true],
  ["vv1.2.3", false],
  ["V1.2.3", false],
  ["=1.2.3", false],
  [" 1.2.3", false],
  ["1.2.3 ", false],
  ["1.2.3+build", false],
  ["v1.2", false],
  ["01.2.3", false],
  ["1.2.3\n", false],
  ["v", false],
  ["", false],
  [LONGEST_VERSION, true],
  ["v" + LONGEST_VERSION, true],
  [LONGEST_VERSION + "z", false],
]

for (const [version, matches] of VERSIONS) {
  test(`version ${shown(version)} ${matches ? "matches" : "never matches"}`, () => {
    assert.equal(versionInRange(version, ">=1.0.0 || >=1.2.3-rc.1"), matches)
  })
}
