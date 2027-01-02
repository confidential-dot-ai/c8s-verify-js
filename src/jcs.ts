// RFC 8785 canonical JSON (JCS) for documents whose numbers are all integers
// from 0 to 2^53-1, the JSON `uint` of attestation-spec PROTOCOL.md "Wire conventions".

import { utf8ToBytes } from "./base64.js"
import { parseStrictJson, type JsonValue } from "./strict-json.js"

const UINT_TEXT = /^(0|[1-9][0-9]*)$/
const LONE_SURROGATE = /\p{Cs}/u

/**
 * The RFC 8785 UTF-8 bytes of `value`. Throws on a number that is not a JSON
 * `uint` and on a lone surrogate.
 */
export function canonicalize(value: JsonValue): Uint8Array {
  return utf8ToBytes(canonicalText(value))
}

/**
 * Parse `raw` with {@link parseStrictJson} and return its value only when
 * `raw` is byte for byte its own canonical form. Throws an Error that never
 * quotes document content. A parse costs many times `raw.length`: pass only
 * bytes that a digest or a signature has already bound, or a small `maxBytes`.
 */
export function parseCanonical(raw: Uint8Array, maxBytes: number): JsonValue {
  if (raw.length > maxBytes) {
    throw new Error(`JSON exceeds ${maxBytes} bytes`)
  }
  const value = parseStrictJson(raw)
  const canonical = canonicalize(value)
  if (canonical.length !== raw.length || canonical.some((b, i) => b !== raw[i])) {
    throw new Error("JSON is not in canonical form")
  }
  return value
}

function canonicalText(value: JsonValue): string {
  switch (value.kind) {
    case "object":
      return canonicalObject(value.members)
    case "array":
      return "[" + value.items.map(canonicalText).join(",") + "]"
    case "string":
      return canonicalString(value.value)
    case "number":
      return canonicalUint(value.text)
    case "literal":
      return String(value.value)
  }
}

function canonicalObject(members: Map<string, JsonValue>): string {
  // RFC 8785 sorts keys by UTF-16 code units, which is how `<` compares strings.
  const sorted = [...members].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  const entries = sorted.map(([key, value]) => canonicalString(key) + ":" + canonicalText(value))
  return "{" + entries.join(",") + "}"
}

function canonicalString(s: string): string {
  if (LONE_SURROGATE.test(s)) {
    throw new Error("unpaired Unicode surrogate")
  }
  // RFC 8785 serializes a well-formed string as JSON.stringify does.
  return JSON.stringify(s)
}

function canonicalUint(text: string): string {
  if (!UINT_TEXT.test(text) || !Number.isSafeInteger(Number(text))) {
    throw new Error("JSON number must be an integer from 0 to 2^53-1")
  }
  return text
}
