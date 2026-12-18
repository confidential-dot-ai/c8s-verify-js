// Base64 (standard and URL-safe) <-> bytes, plus hex, plus byte helpers.
// Pure JS so it works identically in the browser and Node without Buffer.

const STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
const URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

function decodeTable(alphabet: string): Int16Array {
  const t = new Int16Array(128).fill(-1)
  for (let i = 0; i < alphabet.length; i++) {
    t[alphabet.charCodeAt(i)] = i
  }
  return t
}
const STD_DEC = decodeTable(STD_ALPHABET)
const URL_DEC = decodeTable(URL_ALPHABET)

const ASCII = new TextDecoder()
const STD_CODES = new TextEncoder().encode(STD_ALPHABET)
const URL_CODES = new TextEncoder().encode(URL_ALPHABET)

function encode(bytes: Uint8Array, codes: Uint8Array, pad: boolean): string {
  // Written as ASCII into one buffer and decoded once: a string grown four
  // characters at a time is a tree costing many times its length.
  const rem = bytes.length % 3
  const out = new Uint8Array(
    pad ? Math.ceil(bytes.length / 3) * 4 : Math.ceil((bytes.length * 4) / 3),
  )
  let o = 0
  let i = 0
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2]
    out[o++] = codes[(n >> 18) & 63]
    out[o++] = codes[(n >> 12) & 63]
    out[o++] = codes[(n >> 6) & 63]
    out[o++] = codes[n & 63]
  }
  if (rem !== 0) {
    const n = (bytes[i] << 16) | (rem === 2 ? bytes[i + 1] << 8 : 0)
    out[o++] = codes[(n >> 18) & 63]
    out[o++] = codes[(n >> 12) & 63]
    if (rem === 2) {
      out[o++] = codes[(n >> 6) & 63]
    }
    while (pad && o < out.length) {
      out[o++] = 0x3d
    }
  }
  return ASCII.decode(out)
}

function decode(str: string, table: Int16Array): Uint8Array {
  // One pass into one buffer: the input may be an untrusted response field,
  // so nothing is built from it a character at a time.
  const out = new Uint8Array(Math.floor((str.length * 6) / 8))
  let buf = 0
  let bits = 0
  let o = 0
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i)
    // Tolerate padding, spaces and line breaks anywhere.
    if (code === 0x3d || code === 0x0a || code === 0x0d || code === 0x20) {
      continue
    }
    const v = code < 128 ? table[code] : -1
    if (v < 0) {
      throw new Error(`base64: invalid character ${JSON.stringify(str[i])}`)
    }
    buf = (buf << 6) | v
    bits += 6
    if (bits >= 8) {
      bits -= 8
      out[o++] = (buf >> bits) & 0xff
    }
  }
  return out.subarray(0, o)
}

export const bytesToBase64 = (b: Uint8Array): string => encode(b, STD_CODES, true)
export const bytesToBase64Url = (b: Uint8Array): string => encode(b, URL_CODES, false)
export const base64ToBytes = (s: string): Uint8Array => decode(s, STD_DEC)
export const base64UrlToBytes = (s: string): Uint8Array => decode(s, URL_DEC)

/**
 * Decode strict unpadded base64url (RFC 4648 §5): URL alphabet only, no
 * padding or whitespace, valid length, and zero unused trailing bits.
 */
export function strictBase64UrlToBytes(str: string): Uint8Array {
  if (str.length % 4 === 1) {
    throw new Error("base64url: invalid length")
  }
  const out = new Uint8Array(Math.floor((str.length * 6) / 8))
  let buf = 0
  let bits = 0
  let o = 0
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i)
    const v = code < 128 ? URL_DEC[code] : -1
    if (v < 0) {
      throw new Error(`base64url: invalid character ${JSON.stringify(str[i])}`)
    }
    buf = (buf << 6) | v
    bits += 6
    if (bits >= 8) {
      bits -= 8
      out[o++] = (buf >> bits) & 0xff
    }
  }
  if (bits !== 0 && (buf & ((1 << bits) - 1)) !== 0) {
    throw new Error("base64url: non-zero trailing bits")
  }
  return out
}

export function bytesToHex(b: Uint8Array): string {
  let s = ""
  for (const byte of b) {
    s += byte.toString(16).padStart(2, "0")
  }
  return s
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex
  if (clean.length % 2 !== 0) {
    throw new Error("hex: odd length")
  }
  if (!/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("hex: invalid characters")
  }
  const out = new Uint8Array(clean.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

export function utf8ToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s)
}

export function bytesToUtf8(b: Uint8Array): string {
  return new TextDecoder().decode(b)
}

/**
 * Concatenate byte arrays.
 */
export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0
  for (const p of parts) {
    total += p.length
  }
  const out = new Uint8Array(total)
  let off = 0
  for (const p of parts) {
    out.set(p, off)
    off += p.length
  }
  return out
}

/**
 * Constant-time equality for two byte arrays.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false
  }
  let diff = 0
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i]
  }
  return diff === 0
}
