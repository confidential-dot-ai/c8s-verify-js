// Minimal ASN.1 DER reader — only what X.509 certificate parsing needs.
// Not a general-purpose ASN.1 library; it intentionally supports just the tags
// and length forms that appear in DER-encoded certificates.

import { C8sVerifyError } from "./errors.js"

export const TAG = {
  BOOLEAN: 0x01,
  INTEGER: 0x02,
  BIT_STRING: 0x03,
  OCTET_STRING: 0x04,
  NULL: 0x05,
  OID: 0x06,
  UTF8_STRING: 0x0c,
  SEQUENCE: 0x30,
  SET: 0x31,
  PRINTABLE_STRING: 0x13,
  IA5_STRING: 0x16,
  UTC_TIME: 0x17,
  GENERALIZED_TIME: 0x18,
} as const

export interface DERNode {
  tag: number
  constructed: boolean
  start: number // offset of the tag byte
  headerLen: number // tag + length bytes
  contentStart: number
  contentEnd: number // exclusive
  end: number // exclusive (== contentEnd)
  bytes: Uint8Array // full element incl. header
  content: Uint8Array // content only
}

/**
 * Read one TLV element starting at `offset`.
 */
export function readTLV(buf: Uint8Array, offset: number): DERNode {
  if (offset >= buf.length) {
    throw new C8sVerifyError("invalid_cert", "ASN.1: unexpected end of input")
  }
  const tag = buf[offset]
  // High-tag-number form is not used in certificates; reject it.
  if ((tag & 0x1f) === 0x1f) {
    throw new C8sVerifyError("invalid_cert", "ASN.1: high-tag-number form unsupported")
  }
  let pos = offset + 1
  if (pos >= buf.length) {
    throw new C8sVerifyError("invalid_cert", "ASN.1: truncated length")
  }
  let len = buf[pos++]
  if (len & 0x80) {
    const numBytes = len & 0x7f
    if (numBytes === 0 || numBytes > 4) {
      throw new C8sVerifyError("invalid_cert", "ASN.1: unsupported length encoding")
    }
    // `<<` coerces to int32, so a FOUR-byte length whose top bit is set (e.g.
    // 0xFFFFFFFA) wraps to a NEGATIVE number. That length then passes the
    // "exceeds buffer" check below — contentEnd lands *before* contentStart —
    // and yields a node whose `end` is at or behind its own `start`, which sends
    // readChildren into a loop that never advances and allocates until the heap
    // dies. Reject it here rather than relying on `>>> 0`: a 2GiB-plus element
    // cannot appear in any certificate this library parses, so there is nothing
    // legitimate to preserve. Only the 4-byte case can overflow — with three or
    // fewer bytes the value tops out at 0x00FFFFFF — so a leading high bit in a
    // shorter length (0x81 0x80 is a perfectly ordinary 128) stays valid.
    if (numBytes === 4 && pos < buf.length && buf[pos] & 0x80) {
      throw new C8sVerifyError("invalid_cert", "ASN.1: length exceeds the supported range")
    }
    len = 0
    for (let i = 0; i < numBytes; i++) {
      if (pos >= buf.length) {
        throw new C8sVerifyError("invalid_cert", "ASN.1: truncated long length")
      }
      len = (len << 8) | buf[pos++]
    }
  }
  const contentStart = pos
  const contentEnd = contentStart + len
  // Belt and braces: the high-bit rejection above makes a negative length
  // unreachable, but this is the invariant every caller depends on, so assert it
  // here rather than trusting the arithmetic to stay correct forever.
  if (len < 0) {
    throw new C8sVerifyError("invalid_cert", "ASN.1: negative length")
  }
  if (contentEnd > buf.length) {
    throw new C8sVerifyError("invalid_cert", "ASN.1: content exceeds buffer")
  }
  return {
    tag,
    constructed: (tag & 0x20) !== 0,
    start: offset,
    headerLen: contentStart - offset,
    contentStart,
    contentEnd,
    end: contentEnd,
    bytes: buf.subarray(offset, contentEnd),
    content: buf.subarray(contentStart, contentEnd),
  }
}

/**
 * Read all child TLVs of a constructed node.
 */
export function readChildren(buf: Uint8Array, node: DERNode): DERNode[] {
  if (!node.constructed) {
    throw new C8sVerifyError("invalid_cert", "ASN.1: expected constructed node")
  }
  const children: DERNode[] = []
  let off = node.contentStart
  while (off < node.contentEnd) {
    const child = readTLV(buf, off)
    // Every TLV has at least a tag and a length byte, so a child must end
    // strictly past where it started. Asserting it here means no malformed
    // length can ever turn this loop into a non-terminating one, independently
    // of how readTLV computes its bounds — a loop that does not advance is the
    // difference between a rejected certificate and a dead browser tab.
    if (child.end <= off) {
      throw new C8sVerifyError("invalid_cert", "ASN.1: element does not advance")
    }
    children.push(child)
    off = child.end
  }
  // A child that overruns its parent means the lengths disagree; DER says the
  // parent's length is authoritative, so a mismatch is malformed, not a
  // trailing element to be tolerated.
  if (off !== node.contentEnd) {
    throw new C8sVerifyError("invalid_cert", "ASN.1: child element overruns its parent")
  }
  return children
}

/**
 * Decode an OID node's content into dotted-decimal string.
 */
export function decodeOID(content: Uint8Array): string {
  if (content.length === 0) {
    throw new C8sVerifyError("invalid_cert", "ASN.1: empty OID")
  }
  // Each arc is base-128, high bit set on all but its last byte. DER gives an
  // arc one encoding: a leading 0x80 byte, a truncated arc or an arc too large
  // to hold exactly would let two byte strings read as the same OID.
  const arcs: number[] = []
  let value = 0
  for (let i = 0; i < content.length; i++) {
    if (value === 0 && content[i] === 0x80) {
      throw new C8sVerifyError("invalid_cert", "ASN.1: OID arc is not minimally encoded")
    }
    value = value * 128 + (content[i] & 0x7f)
    if (value > Number.MAX_SAFE_INTEGER) {
      throw new C8sVerifyError("invalid_cert", "ASN.1: OID arc is too large")
    }
    if ((content[i] & 0x80) === 0) {
      arcs.push(value)
      value = 0
    } else if (i === content.length - 1) {
      throw new C8sVerifyError("invalid_cert", "ASN.1: OID ends inside an arc")
    }
  }
  const first = arcs[0]
  const head = first < 80 ? [Math.floor(first / 40), first % 40] : [2, first - 80]
  return [...head, ...arcs.slice(1)].join(".")
}

/** Number of bytes needed to represent a non-negative integer. */
function byteWidth(n: number): number {
  let w = 1
  while (n > 0xff) {
    n = Math.floor(n / 256)
    w++
  }
  return w
}

/**
 * Assert that a node's length is written the one way DER permits.
 *
 * DER's whole promise is that a value has exactly one encoding, but readTLV is
 * permissive about *how* a length is written — 0x81 0xAD and 0x82 0x00 0xAD
 * both decode to 173. For most parsing that laxity is harmless. It is not for
 * attested extensions: the trust chain vouches for the exact extension bytes,
 * so "these bytes mean this value" has to be a bijection. Go buys the same
 * property with a byte-exact re-encode round-trip and calls the strictness
 * load-bearing; this states the rule directly instead.
 */
export function requireMinimalLength(node: DERNode, what: string): void {
  const len = node.contentEnd - node.contentStart
  const lengthBytes = node.headerLen - 1
  const minimal = len < 0x80 ? 1 : 1 + byteWidth(len)
  if (lengthBytes !== minimal) {
    throw new C8sVerifyError(
      "invalid_cert",
      `${what} uses a non-minimal DER length (${lengthBytes} length octets for ${len} bytes, ` +
        `minimal is ${minimal}): two encodings of one value would let two distinct byte strings ` +
        "yield the same parsed value",
    )
  }
}

/**
 * Parse a DER time (UTCTime or GeneralizedTime) into a Date. The time must be
 * UTC (`Z`) and name a real instant; seconds may be absent from a UTCTime and
 * a GeneralizedTime's fraction is dropped. Anything else fails `invalid_cert`,
 * so no validity check ever compares against an invalid date.
 */
export function decodeTime(node: DERNode): Date {
  const s = new TextDecoder().decode(node.content)
  let m: RegExpExecArray | null
  let year: number
  if (node.tag === TAG.UTC_TIME) {
    m = /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/.exec(s)
    // Pivot at 50 per RFC 5280.
    year = m === null ? NaN : Number(m[1]) >= 50 ? 1900 + Number(m[1]) : 2000 + Number(m[1])
  } else if (node.tag === TAG.GENERALIZED_TIME) {
    m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.\d+)?Z$/.exec(s)
    year = m === null ? NaN : Number(m[1])
  } else {
    throw new C8sVerifyError("invalid_cert", `ASN.1: not a time tag (0x${node.tag.toString(16)})`)
  }
  if (m === null) {
    throw new C8sVerifyError("invalid_cert", "ASN.1: malformed certificate time")
  }
  const [mo, da, ho, mi, se] = m.slice(2, 7).map((v) => Number(v ?? 0))
  const date = new Date(Date.UTC(2000, mo - 1, da, ho, mi, se))
  // setUTCFullYear keeps years 0 to 99, which Date.UTC would read as 19xx.
  date.setUTCFullYear(year, mo - 1, da)
  // Date.UTC rolls month 13 or day 32 over; a time that does not round-trip is not a real one.
  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== mo - 1 ||
    date.getUTCDate() !== da ||
    date.getUTCHours() !== ho ||
    date.getUTCMinutes() !== mi ||
    date.getUTCSeconds() !== se
  ) {
    throw new C8sVerifyError("invalid_cert", "ASN.1: certificate time out of range")
  }
  return date
}
