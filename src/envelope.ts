// The tunnel envelopes: the CBOR maps a request and a response's frame 0
// carry. Decoding is strict, as the router's: one definite-length map with
// text keys, none repeated, whose known members have their listed CBOR types;
// unknown members are ignored. Must match Go pkg/overenc envelope.go.
//
// Imports only CBOR and errors, like the holder end.

import { cborEncode } from "./cbor.js"
import { C8sVerifyError } from "./errors.js"

/** Most digests one `expect_route` or `expect_router` list may name. */
export const MAX_EXPECTED_DIGESTS = 8
/** Length of a route digest. */
export const ROUTE_DIGEST_BYTES = 32

const UINT = 0
const BYTES = 2
const TEXT = 3
const ARRAY = 4
const MAP = 5
const TAG = 6
// The CBOR library the router uses refuses deeper nesting by default.
const MAX_NESTING = 32
const MAJOR_NAMES = ["unsigned integer", "negative integer", "byte string", "text string"]

/** A decoded CBOR item that keeps its major type. */
type Item =
  | { major: typeof UINT; value: bigint }
  | { major: typeof BYTES; value: Uint8Array }
  | { major: typeof TEXT; value: string }
  | { major: typeof ARRAY; value: Item[] }
  | { major: typeof MAP; value: Map<string, Item> }
  | { major: 1 | 6 | 7 }

/** The value each typed major decodes to. */
interface Typed {
  [UINT]: bigint
  [BYTES]: Uint8Array
  [TEXT]: string
  [ARRAY]: Item[]
  [MAP]: Map<string, Item>
}

/** An authenticated plaintext that is not a well-formed envelope. */
export class MalformedEnvelope extends C8sVerifyError {
  constructor(message: string) {
    super("channel_error", `malformed tunnel envelope: ${message}`)
  }
}

// ignoreBOM: a leading U+FEFF is part of the string, as for the router.
const utf8 = new TextDecoder("utf-8", {
  fatal: true,
  ignoreBOM: true,
})

class Decoder {
  private pos = 0
  private readonly view: DataView

  constructor(private readonly bytes: Uint8Array) {
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  }

  get done(): boolean {
    return this.pos === this.bytes.length
  }

  private take(n: number): Uint8Array {
    if (n > this.bytes.length - this.pos) {
      throw new MalformedEnvelope("truncated CBOR")
    }
    const out = this.bytes.subarray(this.pos, this.pos + n)
    this.pos += n
    return out
  }

  private argument(info: number): bigint {
    if (info < 24) {
      return BigInt(info)
    }
    if (info > 27) {
      throw new MalformedEnvelope("indefinite length or reserved CBOR argument")
    }
    const size = 1 << (info - 24)
    const at = this.pos
    this.take(size)
    switch (size) {
      case 1:
        return BigInt(this.view.getUint8(at))
      case 2:
        return BigInt(this.view.getUint16(at))
      case 4:
        return BigInt(this.view.getUint32(at))
      default:
        return this.view.getBigUint64(at)
    }
  }

  private length(info: number): number {
    const n = this.argument(info)
    if (n > BigInt(this.bytes.length - this.pos)) {
      throw new MalformedEnvelope("truncated CBOR")
    }
    return Number(n)
  }

  /** Decode one item; `depth` counts the arrays, maps and tags around it. */
  item(depth = 0): Item {
    const [initial] = this.take(1)
    const major = initial >> 5
    const info = initial & 0x1f
    if (major >= ARRAY && major <= TAG && depth >= MAX_NESTING) {
      throw new MalformedEnvelope(`CBOR nested deeper than ${MAX_NESTING} levels`)
    }
    switch (major) {
      case UINT:
        return {
          major,
          value: this.argument(info),
        }
      case 1:
        this.argument(info)
        return { major }
      case BYTES:
        return {
          major,
          value: this.take(this.length(info)).slice(),
        }
      case TEXT:
        try {
          return {
            major,
            value: utf8.decode(this.take(this.length(info))),
          }
        } catch (e) {
          if (e instanceof MalformedEnvelope) {
            throw e
          }
          throw new MalformedEnvelope("text string is not UTF-8")
        }
      case ARRAY: {
        const n = this.length(info)
        const value: Item[] = []
        for (let i = 0; i < n; i++) {
          value.push(this.item(depth + 1))
        }
        return { major, value }
      }
      case MAP: {
        const n = this.length(info)
        const value = new Map<string, Item>()
        for (let i = 0; i < n; i++) {
          const key = this.item(depth + 1)
          if (key.major !== TEXT) {
            throw new MalformedEnvelope(`map key has CBOR major type ${key.major}, want ${TEXT}`)
          }
          if (value.has(key.value)) {
            throw new MalformedEnvelope(`map key ${JSON.stringify(key.value)} repeats`)
          }
          value.set(key.value, this.item(depth + 1))
        }
        return { major, value }
      }
      case TAG:
        this.argument(info)
        this.item(depth + 1)
        return { major }
      default:
        if (info === 31) {
          throw new MalformedEnvelope("indefinite length or reserved CBOR argument")
        }
        if (info >= 24) {
          this.argument(info)
        }
        return {
          major: 7,
        }
    }
  }
}

/** The members of one envelope map. */
class Members {
  constructor(private readonly map: Map<string, Item>) {}

  static decode(plaintext: Uint8Array): Members {
    const decoder = new Decoder(plaintext)
    const top = decoder.item()
    if (top.major !== MAP) {
      throw new MalformedEnvelope("not a CBOR map")
    }
    if (!decoder.done) {
      throw new MalformedEnvelope("bytes after the CBOR map")
    }
    return new Members(top.value)
  }

  has(name: string): boolean {
    return this.map.has(name)
  }

  optional<M extends keyof Typed>(name: string, major: M): Typed[M] | undefined {
    const item = this.map.get(name)
    return item === undefined ? undefined : typed(name, item, major)
  }

  required<M extends keyof Typed>(name: string, major: M): Typed[M] {
    const value = this.optional(name, major)
    if (value === undefined) {
      throw new MalformedEnvelope(`${name} missing`)
    }
    return value
  }

  headers(): [string, string][] {
    return (this.optional("headers", ARRAY) ?? []).map((raw, i) => {
      const what = `headers[${i}]`
      const pair = typed(what, raw, ARRAY)
      if (pair.length !== 2) {
        throw new MalformedEnvelope(`${what} has ${pair.length} items, want 2`)
      }
      return [typed(what, pair[0], TEXT), typed(what, pair[1], TEXT)]
    })
  }

  /** Absent, or 1 to 8 byte strings of `size` bytes each (any size when undefined). */
  digests(name: string, size?: number): Uint8Array[] | undefined {
    const items = this.optional(name, ARRAY)
    if (items === undefined) {
      return undefined
    }
    if (items.length < 1 || items.length > MAX_EXPECTED_DIGESTS) {
      throw new MalformedEnvelope(
        `${name} has ${items.length} digests, want 1 to ${MAX_EXPECTED_DIGESTS}`,
      )
    }
    return items.map((raw, i) => {
      const digest = typed(`${name}[${i}]`, raw, BYTES)
      if (size !== undefined && digest.length !== size) {
        throw new MalformedEnvelope(`${name}[${i}] is ${digest.length} bytes, want ${size}`)
      }
      return digest
    })
  }
}

function typed<M extends keyof Typed>(what: string, item: Item, major: M): Typed[M] {
  if (item.major !== major) {
    throw new MalformedEnvelope(
      `${what} is a ${MAJOR_NAMES[item.major] ?? `CBOR major type ${item.major}`}, want a ${MAJOR_NAMES[major] ?? `CBOR major type ${major}`}`,
    )
  }
  return (item as unknown as { value: Typed[M] }).value
}

/** The digests a request may be routed under, in place of those its session bound. */
export interface Expect {
  /** Route digests, 32 bytes each. */
  route?: Uint8Array[]
  /** Router (allowlist) digests; an empty one names the empty digest. */
  router?: Uint8Array[]
}

/** A tunnel request envelope. */
export interface TunnelRequestEnvelope {
  method: string
  path: string
  headers: [string, string][]
  body: Uint8Array
  expect?: Expect
}

/** Validate and copy an {@link Expect}, refusing what the router would refuse. */
export function checkExpect(expect: Expect | undefined): Expect | undefined {
  if (expect === undefined) {
    return undefined
  }
  if (expect === null || typeof expect !== "object") {
    throw new C8sVerifyError("invalid_request", "expect must be an object")
  }
  const list = (name: "route" | "router", size?: number): Uint8Array[] | undefined => {
    const digests: unknown = expect[name]
    if (digests === undefined) {
      return undefined
    }
    if (!Array.isArray(digests) || digests.length < 1 || digests.length > MAX_EXPECTED_DIGESTS) {
      throw new C8sVerifyError(
        "invalid_request",
        `expect.${name} must be an array of 1 to ${MAX_EXPECTED_DIGESTS} digests`,
      )
    }
    return digests.map((digest: unknown, i) => {
      if (!(digest instanceof Uint8Array) || (size !== undefined && digest.length !== size)) {
        throw new C8sVerifyError(
          "invalid_request",
          `expect.${name}[${i}] must be a Uint8Array${size === undefined ? "" : ` of ${size} bytes`}`,
        )
      }
      return digest.slice()
    })
  }
  const route = list("route", ROUTE_DIGEST_BYTES)
  const router = list("router")
  return {
    ...(route !== undefined && { route }),
    ...(router !== undefined && { router }),
  }
}

/** Encode a request envelope as the router's encoder does: empty members omitted. */
export function encodeRequest(req: TunnelRequestEnvelope): Uint8Array {
  return cborEncode({
    method: req.method,
    path: req.path,
    headers: req.headers.length > 0 ? req.headers : undefined,
    body: req.body.length > 0 ? req.body : undefined,
    expect_route: req.expect?.route,
    expect_router: req.expect?.router,
  })
}

/** Decode the plaintext of an opened request, failing with {@link MalformedEnvelope}. */
export function decodeRequest(plaintext: Uint8Array): TunnelRequestEnvelope {
  const m = Members.decode(plaintext)
  const req: TunnelRequestEnvelope = {
    method: m.required("method", TEXT),
    path: m.required("path", TEXT),
    headers: m.headers(),
    body: m.optional("body", BYTES) ?? new Uint8Array(0),
  }
  const route = m.digests("expect_route", ROUTE_DIGEST_BYTES)
  const router = m.digests("expect_router")
  if (route !== undefined || router !== undefined) {
    req.expect = {
      ...(route !== undefined && { route }),
      ...(router !== undefined && { router }),
    }
  }
  return req
}

/** A response head: frame 0 of a response the service did not refuse. */
export interface ResponseHead {
  status: number
  headers: [string, string][]
}

/** A sealed refusal: the service authenticated the request and refused it. */
export interface Refusal {
  status: number
  code: string
  /** The service clock in Unix seconds, with `clock_skew`. */
  time?: number
  /** The applied route digest, with `route_digest_changed`. */
  routeDigest?: Uint8Array
  /** The router's mesh leaf and mesh CA, with `router_digest_changed`. */
  taCertPem?: string
}

const MAX_STATUS = 2n ** 31n - 1n

/**
 * Decode frame 0 of a response. A final frame 0 with an `error` member is a
 * refusal; any other frame 0 with one is malformed.
 */
export function decodeResponseHead(
  plaintext: Uint8Array,
  final: boolean,
): { head: ResponseHead } | { refusal: Refusal } {
  const m = Members.decode(plaintext)
  const status = m.required("status", UINT)
  if (status > MAX_STATUS) {
    throw new MalformedEnvelope(`status ${status}`)
  }
  if (!m.has("error")) {
    return {
      head: {
        status: Number(status),
        headers: m.headers(),
      },
    }
  }
  if (!final) {
    throw new MalformedEnvelope("error member in a response that is not a refusal")
  }
  if (m.has("headers")) {
    throw new MalformedEnvelope("refusal with headers")
  }
  const refusal: Refusal = {
    status: Number(status),
    code: m.required("error", TEXT),
  }
  const time = m.optional("time", UINT)
  const routeDigest = m.optional("route_digest", BYTES)
  const taCertPem = m.optional("ta_cert_pem", TEXT)
  if (time !== undefined) {
    refusal.time = Number(time)
  }
  if (routeDigest !== undefined) {
    refusal.routeDigest = routeDigest
  }
  if (taCertPem !== undefined) {
    refusal.taCertPem = taCertPem
  }
  if (refusal.code === "") {
    throw new MalformedEnvelope("refusal with an empty error")
  }
  if (refusal.code === "clock_skew" && time === undefined) {
    throw new MalformedEnvelope("clock_skew refusal without time")
  }
  if (refusal.code === "route_digest_changed" && routeDigest?.length !== ROUTE_DIGEST_BYTES) {
    throw new MalformedEnvelope(
      `route_digest_changed refusal without a ${ROUTE_DIGEST_BYTES}-byte route_digest`,
    )
  }
  if (refusal.code === "router_digest_changed" && !taCertPem) {
    throw new MalformedEnvelope("router_digest_changed refusal without ta_cert_pem")
  }
  return { refusal }
}

/** Encode a response head as the router's encoder does: empty headers omitted. */
export function encodeResponseHead(head: ResponseHead): Uint8Array {
  return cborEncode({
    status: head.status,
    headers: head.headers.length > 0 ? head.headers : undefined,
  })
}

/**
 * Encode a refusal in the router's member order, empty members omitted, and
 * check that the holder decodes it as one.
 */
export function encodeRefusal(refusal: Refusal): Uint8Array {
  const plaintext = cborEncode({
    status: refusal.status,
    error: refusal.code,
    time: refusal.time === 0 ? undefined : refusal.time,
    route_digest: refusal.routeDigest?.length ? refusal.routeDigest : undefined,
    ta_cert_pem: refusal.taCertPem === "" ? undefined : refusal.taCertPem,
  })
  if (refusal.code === "" || !("refusal" in decodeResponseHead(plaintext, true))) {
    throw new Error("refusal without an error code")
  }
  return plaintext
}
