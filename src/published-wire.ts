// Readers of the JSON documents a router publishes.

import { C8sVerifyError, fail } from "./errors.js"
import { goBase64, members, STD_ALPHABET, stringValue as str } from "./routes.js"
import type { JsonValue } from "./strict-json.js"

const HASH = /^[0-9a-f]{64}$/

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
  return value.items.map((v, i) => str(v, `${at}[${i}]`))
}

export function int(value: JsonValue | undefined, at: string): number {
  if (value?.kind !== "number" || !/^-?(0|[1-9][0-9]{0,14})$/.test(value.text)) {
    throw new Error(`${at}: must be an integer`)
  }
  return Number(value.text)
}

export function hash(value: JsonValue | undefined, at: string): string {
  const s = str(value, at)
  if (!HASH.test(s)) {
    throw new Error(`${at}: must be 64 lowercase hex characters`)
  }
  return s
}

export function base64(value: JsonValue | undefined, at: string): Uint8Array {
  const bytes = goBase64(str(value, at), STD_ALPHABET, true)
  if (bytes === undefined) {
    throw new Error(`${at}: must be standard base64`)
  }
  return bytes
}
