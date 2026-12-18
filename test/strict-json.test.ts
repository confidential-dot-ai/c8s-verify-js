import assert from "node:assert/strict"
import { test } from "node:test"

import { readCapped } from "../src/body.js"
import { utf8ToBytes } from "../src/base64.js"
import { parseShallowJson, parseStrictJson } from "../src/strict-json.js"
import { ecdsaDerToRaw } from "../src/x509.js"

const str = (json: string): string => {
  const v = parseStrictJson(utf8ToBytes(json))
  assert.equal(v.kind, "string")
  return (v as { value: string }).value
}

test("strict JSON strings decode as JSON.parse does", () => {
  for (const s of [
    "",
    "plain",
    'q"b\\s/f\b\f\n\r\t',
    "\u00e9\u4e2d\ud83d\ude00",
    "x".repeat(5000) + "\n" + "\ud83d\ude00".repeat(3000),
  ]) {
    const json = JSON.stringify(s)
    assert.equal(str(json), JSON.parse(json))
  }
  assert.equal(str('"\\u00e9\\ud83d\\ude00\\/"'), "\u00e9\ud83d\ude00/")
})

test("strict JSON strings refuse what c8s refuses", () => {
  for (const [json, message] of [
    ['"a\nb"', /invalid JSON/],
    ['"a\\nb', /truncated/],
    ['"a\\xb"', /invalid JSON/],
    ['"\\udc00"', /unpaired/],
    ['"\\ud83d x"', /unpaired/],
    ['"\\ud83d\\u0041"', /unpaired/],
  ] as const) {
    assert.throws(() => parseStrictJson(utf8ToBytes(json)), message, json)
  }
})

test("readCapped assembles small chunks and stops at the cap", async () => {
  const chunks = (n: number) => {
    let sent = 0
    return new Response(
      new ReadableStream<Uint8Array>({
        pull(c) {
          if (sent === n) {
            c.close()
          } else {
            c.enqueue(new Uint8Array([sent++ & 0xff]))
          }
        },
      }),
    )
  }
  const body = await readCapped(chunks(200_000), 200_000)
  assert.equal(body?.length, 200_000)
  assert.ok(body?.every((b, k) => b === (k & 0xff)))
  assert.equal(await readCapped(chunks(200_001), 200_000), undefined)
})

test("readCapped refuses an oversized body whatever its cancel does", async () => {
  const over = (cancel: () => Promise<void>) =>
    new Response(
      new ReadableStream<Uint8Array>({
        pull(c) {
          c.enqueue(new Uint8Array(1024))
        },
        cancel,
      }),
    )
  // Never settles, and rejects.
  assert.equal(
    await readCapped(
      over(() => new Promise(() => undefined)),
      4096,
    ),
    undefined,
  )
  assert.equal(
    await readCapped(
      over(() => Promise.reject(new Error("refused"))),
      4096,
    ),
    undefined,
  )
  // A clone's cancel settles only once the other branch is cancelled too.
  const res = over(() => Promise.resolve())
  res.clone()
  assert.equal(await readCapped(res, 4096), undefined)
})

test("an ECDSA signature longer than two integers is refused before it is parsed", () => {
  const der = new Uint8Array(6 + 3 * 1000)
  der.set([0x30, 0x84, 0, 0, 0x0b, 0xb8])
  for (let k = 6; k < der.length; k += 3) {
    der.set([0x02, 0x01, 0x01], k)
  }
  assert.throws(() => ecdsaDerToRaw(der, 32), /malformed ECDSA signature/)
})

test("untrusted JSON nested past 64 levels never reaches JSON.parse", () => {
  const deep = (n: number) => "[".repeat(n) + "]".repeat(n)
  assert.deepEqual(parseShallowJson(deep(64)), JSON.parse(deep(64)))
  assert.throws(() => parseShallowJson(deep(65)), /nesting depth 64/)
  assert.throws(() => parseShallowJson("[".repeat(100_000)), /nesting depth 64/)
  assert.throws(() => parseShallowJson("]" + "[".repeat(100)), /closes more than it opens/)
  // Brackets inside strings, escaped quotes included, do not count.
  assert.deepEqual(
    parseShallowJson(
      JSON.stringify({
        s: '\\"' + "[".repeat(100),
      }),
    ),
    {
      s: '\\"' + "[".repeat(100),
    },
  )
})
