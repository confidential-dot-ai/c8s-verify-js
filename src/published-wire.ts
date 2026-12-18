// Readers of the JSON documents a router publishes.

import { C8sVerifyError, fail, quoteWire } from "./errors.js"
import type { JsonValue } from "./strict-json.js"

const HASH = /^[0-9a-f]{64}$/

/** An error inside a document; the caller adds the error code and context. */
export class Invalid extends Error {}

export function denied(message: string): never {
  fail("published_denied", message)
}

/** Run `f`, reporting a malformed document as published_denied under `at`. */
export function decoding<T>(at: string, f: () => T): T {
  try {
    return f()
  } catch (e) {
    if (e instanceof C8sVerifyError) {
      throw e
    }
    throw new C8sVerifyError("published_denied", `${at}: ${(e as Error).message}`, {
      cause: e,
    })
  }
}

export function members(
  value: JsonValue | undefined,
  at: string,
  required: string[],
  optional: string[],
): Map<string, JsonValue> {
  if (value?.kind !== "object") {
    throw new Invalid(`${at}: must be an object`)
  }
  for (const name of required) {
    if (!value.members.has(name)) {
      throw new Invalid(`${at}: missing member ${quoteWire(name)}`)
    }
  }
  for (const name of [...value.members.keys()].sort()) {
    if (!required.includes(name) && !optional.includes(name)) {
      throw new Invalid(`${at}: unknown member ${quoteWire(name)}`)
    }
  }
  return value.members
}

export function stringValue(value: JsonValue | undefined, at: string): string {
  if (value?.kind !== "string") {
    throw new Invalid(`${at}: must be a string`)
  }
  return value.value
}

export function object(
  value: JsonValue | undefined,
  at: string,
  names: string[],
): (name: string) => JsonValue | undefined {
  const m = members(value, at, names, [])
  return (name: string) => m.get(name)
}

export function strings(value: JsonValue | undefined, at: string): string[] {
  if (value?.kind === "literal" && value.value === null) {
    return []
  } // a Go nil slice
  if (value?.kind !== "array") {
    throw new Error(`${at}: must be an array`)
  }
  return value.items.map((v, i) => stringValue(v, `${at}[${i}]`))
}

export function int(value: JsonValue | undefined, at: string): number {
  if (value?.kind !== "number" || !/^-?(0|[1-9][0-9]{0,14})$/.test(value.text)) {
    throw new Error(`${at}: must be an integer`)
  }
  return Number(value.text)
}

export function hash(value: JsonValue | undefined, at: string): string {
  const s = stringValue(value, at)
  if (!HASH.test(s)) {
    throw new Error(`${at}: must be 64 lowercase hex characters`)
  }
  return s
}

export function base64(value: JsonValue | undefined, at: string): Uint8Array {
  const bytes = goBase64(stringValue(value, at), STD_ALPHABET, true)
  if (bytes === undefined) {
    throw new Error(`${at}: must be standard base64`)
  }
  return bytes
}

// ---------------------------------------------------------------------------
// Base64 (Go encoding/base64, lenient decoding)
// ---------------------------------------------------------------------------

export const STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
export const URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

/**
 * Decode as Go's non-strict DecodeString does: CR and LF are skipped and
 * unused trailing bits are ignored. `padded` selects StdEncoding or
 * URLEncoding over their Raw forms.
 */
export function goBase64(src: string, alphabet: string, padded: boolean): Uint8Array | undefined {
  // Sized once: a byte per array element would cost several times the input.
  const out = new Uint8Array(Math.ceil(src.length / 4) * 3)
  let o = 0
  const isNewline = (c: string) => c === "\n" || c === "\r"
  let si = 0
  for (;;) {
    const quantum = [0, 0, 0, 0]
    let n = 4
    let last = false
    for (let j = 0; j < 4; j++) {
      if (si === src.length) {
        if (j === 0) {
          return out.subarray(0, o)
        }
        if (j === 1 || padded) {
          return undefined
        }
        n = j
        last = true
        break
      }
      const c = src[si++]
      const v = alphabet.indexOf(c)
      if (v >= 0) {
        quantum[j] = v
        continue
      }
      if (isNewline(c)) {
        j--
        continue
      }
      if (!padded || c !== "=" || j < 2) {
        return undefined
      }
      if (j === 2) {
        while (si < src.length && isNewline(src[si])) {
          si++
        }
        if (si === src.length || src[si] !== "=") {
          return undefined
        }
        si++
      }
      while (si < src.length && isNewline(src[si])) {
        si++
      }
      if (si < src.length) {
        return undefined
      }
      n = j
      last = true
      break
    }
    const bits = (quantum[0] << 18) | (quantum[1] << 12) | (quantum[2] << 6) | quantum[3]
    if (n >= 2) {
      out[o++] = (bits >> 16) & 0xff
    }
    if (n >= 3) {
      out[o++] = (bits >> 8) & 0xff
    }
    if (n >= 4) {
      out[o++] = bits & 0xff
    }
    if (last) {
      return out.subarray(0, o)
    }
  }
}
