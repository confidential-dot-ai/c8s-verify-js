// Strict JSON for signed route and chain documents, matching c8s: exactly one
// UTF-8 value, no duplicate member names, no unpaired surrogate escapes and
// nothing after the value but whitespace.

/** A parsed JSON value. Numbers keep their source text, objects theirs. */
export type JsonValue =
  | { kind: "object"; members: Map<string, JsonValue>; text: string }
  | { kind: "array"; items: JsonValue[] }
  | { kind: "string"; value: string }
  | { kind: "number"; text: string }
  | { kind: "literal"; value: boolean | null }

// c8s allows 10000 levels; every document parsed here fails its schema well
// before 64, so the lower bound changes no verdict and keeps recursion shallow.
const MAX_DEPTH = 64

const ESCAPES: Record<string, string> = {
  '"': '"',
  "\\": "\\",
  "/": "/",
  b: "\b",
  f: "\f",
  n: "\n",
  r: "\r",
  t: "\t",
}

/** The string of UTF-16 code units, built a few thousand at a time. */
function fromUnits(units: Uint16Array): string {
  const parts: string[] = []
  for (let k = 0; k < units.length; k += 4096) {
    parts.push(String.fromCharCode(...units.subarray(k, k + 4096)))
  }
  return parts.join("")
}

/**
 * JSON.parse after a linear scan refuses nesting past MAX_DEPTH. Node 26
 * before 26.15.1 mishandles some deeply nested malformed input in JSON.parse
 * (CVE-2026-143945), so untrusted text reaches it only through here.
 */
export function parseShallowJson(
  text: string,
  reviver?: (this: unknown, key: string, value: unknown) => unknown,
): unknown {
  let depth = 0
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i)
    if (c === 0x22) {
      for (i++; i < text.length && text.charCodeAt(i) !== 0x22; i++) {
        if (text.charCodeAt(i) === 0x5c) {
          i++
        }
      }
    } else if (c === 0x5b || c === 0x7b) {
      if (++depth > MAX_DEPTH) {
        throw new SyntaxError(`JSON exceeds nesting depth ${MAX_DEPTH}`)
      }
    } else if ((c === 0x5d || c === 0x7d) && --depth < 0) {
      throw new SyntaxError("JSON closes more than it opens")
    }
  }
  return JSON.parse(text, reviver) as unknown
}

const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y

/**
 * Parse `bytes` strictly. Throws an Error that never quotes document content.
 *
 * A parsed value costs tens to hundreds of bytes, so a dense document costs
 * many times its size: pass `maxValues` for one read before any signature
 * over it is checked.
 */
export function parseStrictJson(bytes: Uint8Array, maxValues = Infinity): JsonValue {
  let text: string
  try {
    // ignoreBOM keeps a leading BOM in the text, where it is a syntax error.
    text = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    }).decode(bytes)
  } catch {
    throw new Error("JSON must be UTF-8")
  }
  let i = 0
  let values = 0

  const syntax = (): never => {
    throw new Error(
      i >= text.length ? "JSON document is empty or truncated" : `invalid JSON at offset ${i}`,
    )
  }
  const skipSpace = () => {
    while (i < text.length && " \t\n\r".includes(text[i])) {
      i++
    }
  }
  const hex4 = (): number => {
    const h = text.slice(i, i + 4)
    if (!/^[0-9a-fA-F]{4}$/.test(h)) {
      syntax()
    }
    i += 4
    return parseInt(h, 16)
  }

  const string = (): string => {
    const begin = ++i // past the opening quote
    // Find the closing quote first. A string without escapes is one slice;
    // one with escapes decodes into a buffer no longer than its source, so
    // nothing is kept per character or per escape.
    let close = begin
    let escapes = false
    while (close < text.length && text.charCodeAt(close) !== 0x22) {
      if (text.charCodeAt(close) === 0x5c) {
        escapes = true
        close++
      }
      close++
    }
    if (!escapes) {
      for (; i < close; i++) {
        if (text.charCodeAt(i) < 0x20) {
          syntax()
        }
      }
      if (i >= text.length) {
        syntax()
      }
      i++
      return text.slice(begin, close)
    }
    const units = new Uint16Array(close - begin)
    let n = 0
    for (;;) {
      if (i >= text.length) {
        syntax()
      }
      const c = text.charCodeAt(i)
      if (c === 0x22) {
        i++
        return fromUnits(units.subarray(0, n))
      }
      if (c < 0x20) {
        syntax()
      }
      if (c !== 0x5c) {
        units[n++] = c
        i++
        continue
      }
      const e = text[i + 1]
      i += 2
      if (e !== undefined && e in ESCAPES) {
        units[n++] = ESCAPES[e].charCodeAt(0)
        continue
      }
      if (e !== "u") {
        syntax()
      }
      const unit = hex4()
      if (unit >= 0xdc00 && unit <= 0xdfff) {
        throw new Error("unpaired Unicode surrogate")
      }
      if (unit >= 0xd800 && unit <= 0xdbff) {
        if (text[i] !== "\\" || text[i + 1] !== "u") {
          throw new Error("unpaired Unicode surrogate")
        }
        i += 2
        const low = hex4()
        if (low < 0xdc00 || low > 0xdfff) {
          throw new Error("unpaired Unicode surrogate")
        }
        units[n++] = unit
        units[n++] = low
        continue
      }
      units[n++] = unit
    }
  }

  const value = (depth: number): JsonValue => {
    if (++values > maxValues) {
      throw new Error(`JSON holds more than ${maxValues} values`)
    }
    skipSpace()
    const c = text[i]
    if (c === "{" || c === "[") {
      const start = i
      if (depth >= MAX_DEPTH) {
        throw new Error(`JSON exceeds nesting depth ${MAX_DEPTH}`)
      }
      i++
      skipSpace()
      const close = c === "{" ? "}" : "]"
      const members = new Map<string, JsonValue>()
      const items: JsonValue[] = []
      if (text[i] === close) {
        i++
      } else {
        for (;;) {
          if (c === "{") {
            skipSpace()
            if (text[i] !== '"') {
              syntax()
            }
            const key = string()
            if (members.has(key)) {
              throw new Error("duplicate JSON object key")
            }
            skipSpace()
            if (text[i++] !== ":") {
              syntax()
            }
            members.set(key, value(depth + 1))
          } else {
            items.push(value(depth + 1))
          }
          skipSpace()
          const sep = text[i++]
          if (sep === close) {
            break
          }
          if (sep !== ",") {
            syntax()
          }
        }
      }
      return c === "{"
        ? {
            kind: "object",
            members,
            text: text.slice(start, i),
          }
        : {
            kind: "array",
            items,
          }
    }
    if (c === '"') {
      return {
        kind: "string",
        value: string(),
      }
    }
    for (const [word, v] of [
      ["true", true],
      ["false", false],
      ["null", null],
    ] as const) {
      if (text.startsWith(word, i)) {
        i += word.length
        return {
          kind: "literal",
          value: v,
        }
      }
    }
    NUMBER.lastIndex = i
    const m = NUMBER.exec(text)
    if (m === null) {
      return syntax()
    }
    i += m[0].length
    return {
      kind: "number",
      text: m[0],
    }
  }

  const doc = value(0)
  skipSpace()
  if (i !== text.length) {
    throw new Error("expected exactly one JSON document")
  }
  return doc
}
