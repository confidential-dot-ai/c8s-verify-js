import { test } from "node:test"
import assert from "node:assert/strict"

import {
  CALLER_REGISTER_HEX,
  CANONICAL_REGISTER_HEX,
  CANONICAL_SHA256_DIGEST,
} from "../src/formats.js"

const HEX64 = "ab".repeat(32)
const HEX96 = "ab".repeat(48)

function assertFormat(format: RegExp, accepted: string[], rejected: string[]): void {
  for (const value of accepted) {
    assert.ok(format.test(value), `${format} accepts ${JSON.stringify(value)}`)
  }
  for (const value of rejected) {
    assert.ok(!format.test(value), `${format} rejects ${JSON.stringify(value)}`)
  }
}

test("CANONICAL_SHA256_DIGEST accepts only sha256: and 64 lowercase hex characters", () => {
  assertFormat(
    CANONICAL_SHA256_DIGEST,
    [`sha256:${HEX64}`],
    [
      `SHA256:${HEX64}`,
      `sha256:${HEX64.toUpperCase()}`,
      `sha256:A${HEX64.slice(1)}`,
      `sha256:${HEX64.slice(1)}`,
      `sha256:${HEX64}a`,
      HEX64,
      `sha512:${HEX64}`,
      `sha256:g${HEX64.slice(1)}`,
      `sha256:${HEX64}\n`,
    ],
  )
})

test("CANONICAL_REGISTER_HEX accepts only 96 lowercase hex characters", () => {
  assertFormat(
    CANONICAL_REGISTER_HEX,
    [HEX96],
    [
      HEX96.toUpperCase(),
      `A${HEX96.slice(1)}`,
      HEX96.slice(1),
      `${HEX96}a`,
      `g${HEX96.slice(1)}`,
      `${HEX96}\n`,
    ],
  )
})

test("CALLER_REGISTER_HEX accepts 96 hex characters in either case", () => {
  assertFormat(
    CALLER_REGISTER_HEX,
    [HEX96, HEX96.toUpperCase(), "aB".repeat(48)],
    [HEX96.slice(1), `${HEX96}a`, `g${HEX96.slice(1)}`, `${HEX96}\n`, `0x${HEX96}`],
  )
})
