import { test } from "node:test"
import assert from "node:assert/strict"

import { parseTimestamp, type Timestamp } from "../src/timestamp.js"

const NEW_YEAR_2026 = Date.UTC(2026, 0, 1) / 1000
const NEW_YEAR_2017 = Date.UTC(2017, 0, 1) / 1000
const JULY_2015 = Date.UTC(2015, 6, 1) / 1000

function instant(seconds: number, nanos = 0): Timestamp {
  return { seconds, nanos }
}

function assertRefused(text: string): void {
  assert.throws(
    () => parseTimestamp(text),
    (err: unknown) => err instanceof Error && !err.message.includes(text),
    JSON.stringify(text),
  )
}

test("every spelling of one instant parses to the same seconds", () => {
  for (const spelling of [
    "2026-01-01T00:00:00Z",
    "2026-01-01t00:00:00z",
    "2026-01-01T00:00:00.000Z",
    "2026-01-01T00:00:00+00:00",
    "2026-01-01T00:00:00-00:00",
    "2026-01-01T01:30:00+01:30",
    "2025-12-31T19:00:00-05:00",
  ]) {
    assert.deepEqual(parseTimestamp(spelling), instant(NEW_YEAR_2026), spelling)
  }
})

test("a fraction of up to 9 digits parses to nanoseconds", () => {
  assert.deepEqual(parseTimestamp("2026-01-01T00:00:00.5Z"), instant(NEW_YEAR_2026, 500_000_000))
  assert.deepEqual(parseTimestamp("2026-01-01T00:00:00.000000001Z"), instant(NEW_YEAR_2026, 1))
  assert.deepEqual(
    parseTimestamp("2026-01-01T00:00:00.123456789Z"),
    instant(NEW_YEAR_2026, 123_456_789),
  )
})

test("a fraction of more than 9 digits is refused", () => {
  assertRefused("2026-01-01T00:00:00.0000000001Z")
  assertRefused("2026-01-01T00:00:00.1234567890Z")
})

test("a leap second at 23:59 UTC on 30 June or 31 December reads as the next second", () => {
  for (const [spelling, expected] of [
    ["2016-12-31T23:59:60Z", instant(NEW_YEAR_2017)],
    ["2016-12-31T18:59:60-05:00", instant(NEW_YEAR_2017)],
    ["2017-01-01T00:59:60+01:00", instant(NEW_YEAR_2017)],
    ["2015-06-30T23:59:60Z", instant(JULY_2015)],
    ["2016-12-31T23:59:60.5Z", instant(NEW_YEAR_2017, 500_000_000)],
  ] as const) {
    assert.deepEqual(parseTimestamp(spelling), expected, spelling)
  }
})

test("second 60 outside a leap-second slot is refused", () => {
  for (const text of [
    "2026-09-01T12:34:60Z",
    "2016-12-31T23:59:60+01:00",
    "2016-12-30T23:59:60Z",
    "2016-06-30T23:58:60Z",
    "2016-01-31T23:59:60Z",
  ]) {
    assertRefused(text)
  }
})

test("a day its month lacks is refused", () => {
  assertRefused("2026-02-29T00:00:00Z")
  assertRefused("2026-04-31T00:00:00Z")
  assert.deepEqual(parseTimestamp("2028-02-29T00:00:00Z"), instant(Date.UTC(2028, 1, 29) / 1000))
})

test("a time outside the schema pattern is refused", () => {
  for (const text of [
    "2026-01-01 00:00:00Z",
    "2026-01-01T00:00Z",
    "2026-01-01T00:00:00",
    "2026-01-01T00:00:00+0100",
    "2026-01-01T00:00:00+24:00",
    "2026-01-01T24:00:00Z",
    "2026-01-01T00:00:00,5Z",
    "2026-01-01T00:00:00.Z",
    "+02026-01-01T00:00:00Z",
    "2026-01-01T00:00:00Z\n",
  ]) {
    assertRefused(text)
  }
})

test("a year below 100 parses as written", () => {
  assert.deepEqual(parseTimestamp("0099-12-31T23:59:59Z"), instant(-59011459201))
})
