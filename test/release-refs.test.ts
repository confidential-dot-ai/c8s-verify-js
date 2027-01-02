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

import { utf8ToBytes } from "../src/base64.js"
import {
  activeComponentSetsAdmitted,
  allowlistDigestsAgree,
  bootRefsMatch,
  c8sRefAdmitted,
  historicalComponentSetsAdmitted,
  recordBootRefMatches,
  type ComponentSet,
} from "../src/release-refs.js"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const VECTORS = join(ROOT, "test-vectors", "provenance.json")
const SPEC_VECTORS_SHA256 = "9cc83b1fb35bc3c6b7cd73f1b85e32b5e0c1e7304aba9b00ae6155aec68443a2"

interface VectorCase {
  name: string
  input: any
  expected: boolean
}

const admittedSetDigests = (input: any): string[] =>
  input.admitted_c8s.map((release: any) => release.component_set.sha256)

// Each step's predicate applied to a vector input.
const STEPS: Record<string, (input: any) => boolean> = {
  boot_refs: (input) => bootRefsMatch(input.boot_refs, input.admitted_boot),
  record_boot_ref: (input) =>
    recordBootRefMatches(input.record, input.role, input.admitted_boot, input.admitted_c8s),
  c8s_ref: (input) => c8sRefAdmitted(input.c8s_ref, input.admitted_c8s),
  allowlist_digest: (input) =>
    allowlistDigestsAgree(
      input.manifest.allowlist_sha256,
      input.allowlist_digest.sha256,
      utf8ToBytes(input.body_utf8),
    ),
  active_component_sets: (input) =>
    activeComponentSetsAdmitted(input.component_sets, admittedSetDigests(input), input.eval_time),
  historical_component_sets: (input) =>
    historicalComponentSetsAdmitted(
      input.component_sets,
      admittedSetDigests(input),
      input.eval_time,
    ),
}

const STEP_CASE_COUNTS = {
  boot_refs: 3,
  record_boot_ref: 4,
  c8s_ref: 2,
  allowlist_digest: 5,
  active_component_sets: 7,
  historical_component_sets: 4,
}

const vectorBytes = await readFile(VECTORS)
const allCases = (JSON.parse(vectorBytes.toString("utf8")) as { cases: VectorCase[] }).cases
const cases = allCases.filter((c) => c.input.step in STEPS)

function vectorInput(name: string): any {
  const found = cases.find((c) => c.name === name)
  assert.ok(found, name)
  return structuredClone(found.input)
}

const digest = (hex: string) => "sha256:" + hex.repeat(64)
const A = digest("a")
const B = digest("b")

function activeAt(retireAfter: string, evalTime: number): boolean {
  return activeComponentSetsAdmitted(
    [
      {
        sha256: A,
        retire_after: retireAfter,
      },
    ],
    [A],
    evalTime,
  )
}

test("provenance vectors match the pinned spec copy", () => {
  assert.equal(createHash("sha256").update(vectorBytes).digest("hex"), SPEC_VECTORS_SHA256)
})

test("every step has its expected number of provenance vectors", () => {
  const counts = Object.fromEntries(
    Object.keys(STEPS).map((step) => [step, cases.filter((c) => c.input.step === step).length]),
  )
  assert.deepEqual(counts, STEP_CASE_COUNTS)
})

for (const c of cases) {
  test(`provenance vector ${c.name}`, () => {
    assert.equal(STEPS[c.input.step](c.input), c.expected, c.name)
  })
}

test("a reference with the admitted digest but another URL does not match", () => {
  const boot = vectorInput("boot-both-roles")
  boot.boot_refs.worker.url += "/other"
  assert.equal(STEPS.boot_refs(boot), false)

  const release = vectorInput("admitted-release")
  release.c8s_ref.url += "/other"
  assert.equal(STEPS.c8s_ref(release), false)

  const record = vectorInput("worker-record-match")
  record.record.c8s_ref.url += "/other"
  assert.equal(STEPS.record_boot_ref(record), false)
})

test("references compare URL strings exactly", () => {
  for (const respell of [(url: string) => url.toUpperCase(), (url: string) => url + "/"]) {
    const release = vectorInput("admitted-release")
    release.c8s_ref.url = respell(release.c8s_ref.url)
    assert.equal(STEPS.c8s_ref(release), false)
  }
})

test("an allowlist digest spelled in uppercase or without its tag is refused", () => {
  const respellings = [
    (d: string) => "sha256:" + d.slice(7).toUpperCase(),
    (d: string) => d.slice(7),
  ]
  for (const respell of respellings) {
    const input = vectorInput("allowlist-digest-match")
    input.manifest.allowlist_sha256 = respell(input.manifest.allowlist_sha256)
    assert.equal(STEPS.allowlist_digest(input), false)
    const other = vectorInput("allowlist-digest-match")
    other.allowlist_digest.sha256 = respell(other.allowlist_digest.sha256)
    assert.equal(STEPS.allowlist_digest(other), false)
  }
})

test("a record does not match its release's boot reference for the other role", () => {
  const record = vectorInput("worker-record-match")
  record.role = "ta"
  assert.equal(STEPS.record_boot_ref(record), false)
})

test("a record boot reference must itself be an admitted boot manifest", () => {
  const record = vectorInput("ta-record-match")
  record.admitted_boot = []
  assert.equal(STEPS.record_boot_ref(record), false)
})

test("a fractional retirement time retires the set at the next whole second", () => {
  const instant = Date.UTC(2026, 0, 1) / 1000
  assert.equal(activeAt("2026-01-01T00:00:00.000000001Z", instant), true)
  assert.equal(activeAt("2026-01-01T00:00:00.000000001Z", instant + 1), false)
})

test("one retirement time that does not parse refuses the component sets", () => {
  for (const badTime of [
    "2026-02-30T00:00:00Z",
    "2026-09-01T12:34:60Z",
    "2026-01-01T00:00:00.0000000001Z",
  ]) {
    const sets: ComponentSet[] = [
      {
        sha256: A,
        retire_after: "2026-01-01T00:00:00Z",
      },
      {
        sha256: B,
        retire_after: badTime,
      },
    ]
    assert.equal(activeComponentSetsAdmitted(sets, [A, B], 0), false, badTime)
    assert.equal(historicalComponentSetsAdmitted(sets, [A, B], 0), false, badTime)
  }
})

test("an evaluation time that is not a JSON uint refuses the component sets", () => {
  const retired: ComponentSet[] = [
    {
      sha256: A,
      retire_after: "2026-01-01T00:00:00Z",
    },
  ]
  for (const evalTime of [-1, 0.5, NaN, Infinity, 2 ** 53]) {
    assert.equal(activeAt("2026-01-01T00:00:00Z", evalTime), false, String(evalTime))
    assert.equal(historicalComponentSetsAdmitted(retired, [], evalTime), false, String(evalTime))
  }
})

test("a historical body may have every set retired but none unadmitted", () => {
  const sets: ComponentSet[] = [
    {
      sha256: A,
      retire_after: "2026-01-01T00:00:00Z",
    },
    {
      sha256: B,
      retire_after: "2026-01-01T00:00:00Z",
    },
  ]
  const earlier = Date.UTC(2025, 0, 1) / 1000
  const later = Date.UTC(2027, 0, 1) / 1000
  assert.equal(historicalComponentSetsAdmitted(sets, [], later), true)
  assert.equal(historicalComponentSetsAdmitted(sets, [A], earlier), false)
  assert.equal(historicalComponentSetsAdmitted(sets, [A, B], earlier), true)
})

test("an allowlist body is accepted up to 2 MiB and refused above", () => {
  for (const [size, expected] of [
    [2 << 20, true],
    [(2 << 20) + 1, false],
  ] as const) {
    const body = utf8ToBytes(`{"pad":"${"x".repeat(size - 10)}"}`)
    const bodySha256 = "sha256:" + createHash("sha256").update(body).digest("hex")
    assert.equal(body.length, size)
    assert.equal(allowlistDigestsAgree(bodySha256, bodySha256, body), expected, String(size))
  }
})
