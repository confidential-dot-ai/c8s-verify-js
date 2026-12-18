import { test } from "node:test"
import assert from "node:assert/strict"

import { upstreamKey, validateCachedVerdict } from "../examples/cloudflare-worker/verdict.js"

const NOW = 1_800_000_000_000
const LEAF = "ab".repeat(32)
const UPSTREAM = "https://api.example.com"

function entry(field?: string, value?: unknown): string {
  const cached: Record<string, unknown> = {
    verdict: "verified",
    trust_class: "specific-cluster",
    serving_leaf_sha256: LEAF,
    upstream: UPSTREAM,
    at: NOW,
  }
  if (field !== undefined) {
    cached[field] = value
  }
  return JSON.stringify(cached)
}

test("fresh verified specific-cluster entry passes", () => {
  assert.equal(validateCachedVerdict(entry(), NOW, "300", UPSTREAM), undefined)
  assert.equal(upstreamKey(new URL("https://api.example.com/")), UPSTREAM)
})

test("age equal to the TTL passes and one millisecond more is stale", () => {
  assert.equal(validateCachedVerdict(entry("at", NOW - 300_000), NOW, "300", UPSTREAM), undefined)
  assert.equal(
    validateCachedVerdict(entry("at", NOW - 300_001), NOW, "300", UPSTREAM),
    "verdict_stale",
  )
  assert.equal(validateCachedVerdict(entry("at", NOW - 1001), NOW, "1.001", UPSTREAM), undefined)
  assert.equal(
    validateCachedVerdict(entry("at", NOW - 1002), NOW, "1.001", UPSTREAM),
    "verdict_stale",
  )
})

test("small future clock skew up to 5s is accepted and >5s is rejected as stale", () => {
  assert.equal(validateCachedVerdict(entry("at", NOW + 2000), NOW, "300", UPSTREAM), undefined)
  assert.equal(validateCachedVerdict(entry("at", NOW + 5000), NOW, "300", UPSTREAM), undefined)
  assert.equal(
    validateCachedVerdict(entry("at", NOW + 5001), NOW, "300", UPSTREAM),
    "verdict_stale",
  )
})

test("a verdict bound to a different or missing upstream is invalid", () => {
  assert.equal(
    validateCachedVerdict(entry("upstream", "https://other.example.com"), NOW, "300", UPSTREAM),
    "verdict_invalid",
  )
  assert.equal(
    validateCachedVerdict(entry("upstream", undefined), NOW, "300", UPSTREAM),
    "verdict_invalid",
  )
  assert.equal(
    validateCachedVerdict(entry("upstream", ""), NOW, "300", UPSTREAM),
    "verdict_invalid",
  )
})

test("absent KV value is missing", () => {
  assert.equal(validateCachedVerdict(null, NOW, "300", UPSTREAM), "verdict_missing")
})

test("unparseable or wrongly shaped values are invalid", () => {
  const raws = ["", "not-json", "null", "[]", "42", '"verified"', "{}"]
  for (const raw of raws) {
    assert.equal(validateCachedVerdict(raw, NOW, "300", UPSTREAM), "verdict_invalid", raw)
  }
})

test("a timestamp that is not a finite number is invalid", () => {
  for (const raw of [
    entry("at", "1800000000000"),
    entry("at", null),
    entry().replace(String(NOW), "1e400"),
  ]) {
    assert.equal(validateCachedVerdict(raw, NOW, "300", UPSTREAM), "verdict_invalid", raw)
  }
})

test("an unverified verdict is invalid", () => {
  assert.equal(
    validateCachedVerdict(entry("verdict", "unverified"), NOW, "300", UPSTREAM),
    "verdict_invalid",
  )
})

test("a trust class other than specific-cluster is invalid", () => {
  for (const trust_class of ["deployment-class", undefined]) {
    assert.equal(
      validateCachedVerdict(entry("trust_class", trust_class), NOW, "300", UPSTREAM),
      "verdict_invalid",
    )
  }
})

test("a serving leaf that is not 64 lowercase hex characters is invalid", () => {
  const leaves = [
    "",
    "ab".repeat(31),
    "ab".repeat(33),
    "AB".repeat(32),
    "zz".repeat(32),
    "sha256:" + LEAF,
    undefined,
  ]
  for (const serving_leaf_sha256 of leaves) {
    assert.equal(
      validateCachedVerdict(
        entry("serving_leaf_sha256", serving_leaf_sha256),
        NOW,
        "300",
        UPSTREAM,
      ),
      "verdict_invalid",
      String(serving_leaf_sha256),
    )
  }
})

test("an absent TTL binding defaults to 300 seconds and max 3600 seconds passes", () => {
  assert.equal(
    validateCachedVerdict(entry("at", NOW - 300_000), NOW, undefined, UPSTREAM),
    undefined,
  )
  assert.equal(
    validateCachedVerdict(entry("at", NOW - 300_001), NOW, undefined, UPSTREAM),
    "verdict_stale",
  )
  assert.equal(
    validateCachedVerdict(entry("at", NOW - 3_600_000), NOW, "3600", UPSTREAM),
    undefined,
  )
})

test("a TTL that is blank, non-numeric, non-positive, above 3600 or not finite in milliseconds is a config error", () => {
  for (const ttl of ["", " ", "abc", "0", "-1", "3601", "86400", "NaN", "Infinity", "1e306"]) {
    assert.equal(validateCachedVerdict(entry(), NOW, ttl, UPSTREAM), "config_invalid", ttl)
  }
})
