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

/** An object, whose source text is decoded from the document when read. */
class ObjectValue {
  readonly kind = "object"
  constructor(
    readonly members: Map<string, JsonValue>,
    private readonly source: Uint8Array,
    private readonly start: number,
    private readonly stop: number,
  ) {}

  get text(): string {
    return utf8(this.source.subarray(this.start, this.stop))
  }
}

// The byte each two-character escape stands for, by the byte after the
// backslash; 0 for none.
const ESCAPES = new Uint8Array(128)
for (const [e, b] of [
  ['"', 0x22],
  ["\\", 0x5c],
  ["/", 0x2f],
  ["b", 0x08],
  ["f", 0x0c],
  ["n", 0x0a],
  ["r", 0x0d],
  ["t", 0x09],
] as const) {
  ESCAPES[e.charCodeAt(0)] = b
}

// ignoreBOM keeps a string's leading U+FEFF.
const UTF8 = new TextDecoder("utf-8", {
  fatal: true,
  ignoreBOM: true,
})

function utf8(bytes: Uint8Array): string {
  try {
    return UTF8.decode(bytes)
  } catch {
    throw new Error("JSON must be UTF-8")
  }
}

const isDigit = (b: number | undefined) => b !== undefined && b >= 0x30 && b <= 0x39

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

/**
 * Parse `bytes` strictly. Throws an Error that never quotes document content.
 *
 * The bytes are parsed as they are: only strings and the source text of
 * objects are decoded, each from its own bytes, so a document costs its
 * values and never a second copy of itself. An object's text is decoded from
 * `bytes` when read, so leave them unchanged while the value is in use. A
 * parsed value costs tens to hundreds of bytes, so a dense document costs
 * many times its size: pass `maxValues` for one read before any signature
 * over it is checked.
 */
export function parseStrictJson(bytes: Uint8Array, maxValues = Infinity): JsonValue {
  const end = bytes.length
  let i = 0
  let values = 0

  const syntax = (): never => {
    throw new Error(
      i >= end ? "JSON document is empty or truncated" : `invalid JSON at offset ${i}`,
    )
  }
  const skipSpace = () => {
    while (
      i < end &&
      (bytes[i] === 0x20 || bytes[i] === 0x09 || bytes[i] === 0x0a || bytes[i] === 0x0d)
    ) {
      i++
    }
  }
  const hex4 = (): number => {
    let unit = 0
    for (const stop = i + 4; i < stop; i++) {
      const b = bytes[i]
      const lower = b | 0x20
      const d = isDigit(b) ? b - 0x30 : lower >= 0x61 && lower <= 0x66 ? lower - 0x57 : -1
      if (d < 0) {
        syntax()
      }
      unit = unit * 16 + d
    }
    return unit
  }

  const string = (): string => {
    const begin = ++i // past the opening quote
    // Find the closing quote first: a quote or backslash byte is never part
    // of a multibyte UTF-8 character.
    let close = begin
    let escapes = false
    while (close < end && bytes[close] !== 0x22) {
      if (bytes[close] === 0x5c) {
        escapes = true
        close++
      }
      close++
    }
    if (!escapes) {
      for (; i < close; i++) {
        if (bytes[i] < 0x20) {
          syntax()
        }
      }
      if (i >= end) {
        syntax()
      }
      i++
      return utf8(bytes.subarray(begin, close))
    }
    // An escape's UTF-8 is never longer than the escape, so the string's
    // UTF-8 fits in its source's length. It is decoded once, at the end: an
    // escape yields whole characters, so bytes that are not UTF-8 stay so.
    const out = new Uint8Array(close - begin)
    let n = 0
    for (;;) {
      if (i >= end) {
        syntax()
      }
      const c = bytes[i]
      if (c === 0x22) {
        i++
        return utf8(out.subarray(0, n))
      }
      if (c < 0x20) {
        syntax()
      }
      if (c !== 0x5c) {
        out[n++] = c
        i++
        continue
      }
      const e = bytes[++i]
      if (e !== undefined && e < 0x80 && ESCAPES[e] !== 0) {
        out[n++] = ESCAPES[e]
        i++
        continue
      }
      if (e !== 0x75) {
        syntax()
      }
      i++
      let cp = hex4()
      if (cp >= 0xdc00 && cp <= 0xdfff) {
        throw new Error("unpaired Unicode surrogate")
      }
      if (cp >= 0xd800 && cp <= 0xdbff) {
        if (bytes[i] !== 0x5c || bytes[i + 1] !== 0x75) {
          throw new Error("unpaired Unicode surrogate")
        }
        i += 2
        const low = hex4()
        if (low < 0xdc00 || low > 0xdfff) {
          throw new Error("unpaired Unicode surrogate")
        }
        cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00)
      }
      if (cp < 0x80) {
        out[n++] = cp
      } else if (cp < 0x800) {
        out[n++] = 0xc0 | (cp >> 6)
        out[n++] = 0x80 | (cp & 0x3f)
      } else if (cp < 0x10000) {
        out[n++] = 0xe0 | (cp >> 12)
        out[n++] = 0x80 | ((cp >> 6) & 0x3f)
        out[n++] = 0x80 | (cp & 0x3f)
      } else {
        out[n++] = 0xf0 | (cp >> 18)
        out[n++] = 0x80 | ((cp >> 12) & 0x3f)
        out[n++] = 0x80 | ((cp >> 6) & 0x3f)
        out[n++] = 0x80 | (cp & 0x3f)
      }
    }
  }

  const literal = (word: string): boolean => {
    for (let k = 0; k < word.length; k++) {
      if (bytes[i + k] !== word.charCodeAt(k)) {
        return false
      }
    }
    i += word.length
    return true
  }

  const digits = () => {
    if (!isDigit(bytes[i])) {
      syntax()
    }
    while (isDigit(bytes[i])) {
      i++
    }
  }
  const number = (): string => {
    const start = i
    if (bytes[i] === 0x2d) {
      i++
    }
    if (bytes[i] === 0x30) {
      i++
    } else {
      digits()
    }
    if (bytes[i] === 0x2e) {
      i++
      digits()
    }
    if (bytes[i] === 0x65 || bytes[i] === 0x45) {
      i++
      if (bytes[i] === 0x2b || bytes[i] === 0x2d) {
        i++
      }
      digits()
    }
    return utf8(bytes.subarray(start, i))
  }

  const value = (depth: number): JsonValue => {
    if (++values > maxValues) {
      throw new Error(`JSON holds more than ${maxValues} values`)
    }
    skipSpace()
    const c = bytes[i]
    if (c === 0x7b || c === 0x5b) {
      const start = i
      if (depth >= MAX_DEPTH) {
        throw new Error(`JSON exceeds nesting depth ${MAX_DEPTH}`)
      }
      i++
      skipSpace()
      const close = c + 2 // } or ]
      const members = new Map<string, JsonValue>()
      const items: JsonValue[] = []
      if (bytes[i] === close) {
        i++
      } else {
        for (;;) {
          if (c === 0x7b) {
            skipSpace()
            if (bytes[i] !== 0x22) {
              syntax()
            }
            const key = string()
            if (members.has(key)) {
              throw new Error("duplicate JSON object key")
            }
            skipSpace()
            if (bytes[i] !== 0x3a) {
              syntax()
            }
            i++
            members.set(key, value(depth + 1))
          } else {
            items.push(value(depth + 1))
          }
          skipSpace()
          const sep = bytes[i]
          if (sep !== close && sep !== 0x2c) {
            syntax()
          }
          i++
          if (sep === close) {
            break
          }
        }
      }
      if (c === 0x5b) {
        return {
          kind: "array",
          items,
        }
      }
      // Decoded on use: a nested object's text is part of its parent's.
      return new ObjectValue(members, bytes, start, i)
    }
    if (c === 0x22) {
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
      if (literal(word)) {
        return {
          kind: "literal",
          value: v,
        }
      }
    }
    return {
      kind: "number",
      text: number(),
    }
  }

  const doc = value(0)
  skipSpace()
  if (i !== end) {
    throw new Error("expected exactly one JSON document")
  }
  return doc
}
