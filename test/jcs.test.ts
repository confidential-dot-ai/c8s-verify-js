// Canonical JSON vectors, copied byte for byte from
// github.com/confidential-dot-ai/attestation-spec test-vectors/canonical.json at commit
// 0c56475593261e5c5c97decb8aa2ac47d0c2f415.
// To bump: copy the file from a newer spec commit, then update that commit and SPEC_VECTORS_SHA256.

import { test } from "node:test"
import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { utf8ToBytes } from "../src/base64.js"
import { canonicalize, parseCanonical } from "../src/jcs.js"
import { parseStrictJson } from "../src/strict-json.js"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const VECTORS = join(ROOT, "test-vectors", "canonical.json")
const SPEC_VECTORS_SHA256 = "1424002114ecb5959695befbe1748391deb8c32756ec59fa65cff395037d1a2f"
const CAP = 1 << 16

// The parser message for each vector error code.
const VECTOR_ERRORS: Record<string, RegExp> = {
  duplicate_key: /duplicate/,
}

interface CanonicalCase {
  name: string
  input: { raw: string }
  expected: { canonical: boolean; jcs: string } | { error: string }
}

const vectorBytes = await readFile(VECTORS)
const cases = (JSON.parse(vectorBytes.toString("utf8")) as { cases: CanonicalCase[] }).cases

function isCanonical(raw: string): boolean {
  try {
    parseCanonical(utf8ToBytes(raw), CAP)
    return true
  } catch {
    return false
  }
}

function canonicalOf(raw: string): Uint8Array {
  return canonicalize(parseStrictJson(utf8ToBytes(raw)))
}

const deep = (n: number) => "[".repeat(n) + "]".repeat(n)

test("canonical JSON vectors match the pinned spec copy", () => {
  assert.equal(createHash("sha256").update(vectorBytes).digest("hex"), SPEC_VECTORS_SHA256)
})

for (const c of cases) {
  test(`canonical JSON vector ${c.name}`, () => {
    if ("error" in c.expected) {
      const message = VECTOR_ERRORS[c.expected.error]
      assert.ok(message, c.expected.error)
      assert.throws(() => parseCanonical(utf8ToBytes(c.input.raw), CAP), message, c.name)
    } else {
      assert.deepEqual(canonicalOf(c.input.raw), utf8ToBytes(c.expected.jcs), c.name)
      assert.equal(isCanonical(c.input.raw), c.expected.canonical, c.name)
      assert.ok(isCanonical(c.expected.jcs), c.name)
    }
  })
}

test("canonical JSON drops whitespace, keeps array order and literals, and sorts nested keys", () => {
  const canonical = '[true,false,null,{"a":1,"b":2}]'
  assert.deepEqual(canonicalOf('[true, false, null, {"b":2,"a":1}]'), utf8ToBytes(canonical))
  assert.ok(isCanonical(canonical))
  assert.equal(isCanonical('[true,false,null,{"b":2,"a":1}]'), false)
})

test("canonical JSON sorts keys by UTF-16 code units, not by locale", () => {
  const canonical = '{"A":4,"B":3,"_":5,"a":2,"b":1}'
  assert.deepEqual(canonicalOf('{"b":1,"a":2,"B":3,"A":4,"_":5}'), utf8ToBytes(canonical))
  assert.ok(isCanonical(canonical))
})

test("canonical JSON escapes strings as RFC 8785 does", () => {
  const canonical = '["\\u0000\\b\\f\\n\\r\\t\\u001f\\"\\\\/\u007f\u00e9\u2028"]'
  const escaped = '["\\u0000\\b\\f\\u000a\\r\\t\\u001F\\"\\\\\\/\\u007f\\u00e9\\u2028"]'
  assert.deepEqual(canonicalOf(escaped), utf8ToBytes(canonical))
  assert.ok(isCanonical(canonical))
  for (const raw of [
    '["\\u001F"]',
    '["\\u000a"]',
    '["\\/"]',
    '["\\u00e9"]',
    '["\\ud83d\\ude00"]',
  ]) {
    assert.throws(() => parseCanonical(utf8ToBytes(raw), CAP), /not in canonical form/, raw)
  }
})

test("parseCanonical returns the parsed value", () => {
  const raw = utf8ToBytes('{"a":[1,true,null,"x"],"b":{}}')
  assert.deepEqual(parseCanonical(raw, CAP), parseStrictJson(raw))
})

test("canonical JSON keeps the largest JSON uint", () => {
  assert.ok(isCanonical('{"n":9007199254740991}'))
})

const NOT_UINT = /integer from 0 to 2\^53-1/

for (const [what, raw, message] of [
  ["a fraction", '{"n":1.5}', NOT_UINT],
  ["an integral fraction", '{"n":1.0}', NOT_UINT],
  ["an exponent", '{"n":1e3}', NOT_UINT],
  ["negative zero", '{"n":-0}', NOT_UINT],
  ["a negative integer", '{"n":-1}', NOT_UINT],
  ["2^53", '{"n":9007199254740992}', NOT_UINT],
  ["2^53+1", '{"n":9007199254740993}', NOT_UINT],
  ["a lone surrogate", '{"s":"\\ud800"}', /unpaired/],
  ["a byte order mark", '\ufeff{"n":1}', /invalid JSON/],
  ["a duplicate key", '{"a":1,"a":1}', /duplicate/],
  ["an escaped duplicate key", '{"a":1,"\\u0061":1}', /duplicate/],
  ["nesting deeper than 64", deep(65), /nesting depth 64/],
] as const) {
  test(`canonical JSON refuses ${what}`, () => {
    assert.throws(() => parseCanonical(utf8ToBytes(raw), CAP), message)
  })
}

test("canonical JSON accepts nesting 64 deep", () => {
  assert.ok(isCanonical(deep(64)))
})

test("canonical JSON refuses invalid UTF-8", () => {
  const raw = Uint8Array.of(...utf8ToBytes('{"s":"'), 0xff, ...utf8ToBytes('"}'))
  assert.throws(() => parseCanonical(raw, CAP), /UTF-8/)
})

test("canonical JSON refuses a trailing newline", () => {
  const anchor = cases.find((c) => c.name === "anchor-extra-lf")
  assert.ok(anchor)
  assert.throws(() => parseCanonical(utf8ToBytes(anchor.input.raw), CAP), /not in canonical form/)
})

test("canonical JSON checks the size cap first", () => {
  const raw = utf8ToBytes('{"n":1}')
  assert.deepEqual(parseCanonical(raw, raw.length), parseStrictJson(raw))
  assert.throws(() => parseCanonical(raw, raw.length - 1), /exceeds/)
  assert.throws(() => parseCanonical(utf8ToBytes("{"), 0), /exceeds/)
})

test("canonicalize refuses a hand-built string holding a lone surrogate", () => {
  for (const s of ["\ud800", "\udc00"]) {
    const value = {
      kind: "string",
      value: s,
    } as const
    assert.throws(() => canonicalize(value), /unpaired/)
  }
})
