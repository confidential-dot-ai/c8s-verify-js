// The holder end of the attest-pq tunnel, record layer v2: each request is
// sealed under its own key, and its response streams back as frames under a
// key the router's fresh response ID selects. A holder is anyone with the
// session ID and the request secret; it can read and forge all of the
// session's traffic. Must match Go pkg/overenc tunnel.go.
//
// This module imports only WebCrypto access, byte helpers, the envelopes (CBOR)
// and errors, so it runs wherever fetch, WebCrypto and streams do.

import { randomBytes, subtle } from "./crypto-env.js"
import { bytesToBase64Url, bytesToUtf8, concatBytes, utf8ToBytes } from "./base64.js"
import { C8sVerifyError, fail, quoteWire } from "./errors.js"
import {
  checkExpect,
  decodeResponseHead,
  encodeRequest,
  type Expect,
  type Refusal,
} from "./envelope.js"
import { parseShallowJson } from "./strict-json.js"

/** Session identifier length; the transcript and every AAD frame it. */
export const SESSION_ID_BYTES = 16
/** Request secret length. */
export const REQUEST_SECRET_BYTES = 32
/** The tunnel endpoint's default path prefix. */
export const DEFAULT_PREFIX = "/.well-known/c8s"
/** The router's default session maximum age, in seconds. */
export const SESSION_MAX_AGE_SECONDS = 5 * 60 * 60
/** Largest request body the router accepts: request ID, timestamp and ciphertext. */
export const MAX_REQUEST_BYTES = 8 << 20

export const REQUEST_ID_BYTES = 16
export const RESPONSE_ID_BYTES = 16
export const TIMESTAMP_BYTES = 8
export const TAG_BYTES = 16
export const FRAME_HEADER_BYTES = 5
export const MAX_FRAME_CIPHERTEXT = 64 << 10
export const FRAME_MORE = 0x00
export const FRAME_FINAL = 0x01

// Enough for the router's JSON error envelope; the rest is never read.
const ERROR_BODY_BYTES = 4096
const ERROR_CODE = /^[a-z0-9_]{1,64}$/

const INFO_REQUEST_KEY = utf8ToBytes("c8s-verify/v2/c2s")
const INFO_RESPONSE_KEY = utf8ToBytes("c8s-verify/v2/s2c")
const REQUEST_AAD_TAG = utf8ToBytes("c8s-verify/v2/tunnel-request")
const RESPONSE_AAD_TAG = utf8ToBytes("c8s-verify/v2/tunnel-response")

/** Whether an answer with `status` and `code` means the router retired the session. */
const endsSession = (status: number, code: string) => status === 401 && code === "channel_error"

/** Whether a sealed refusal with `code` reports a digest change: it ends a strict session. */
const digestChanged = (code: string) =>
  code === "route_digest_changed" || code === "router_digest_changed"

/** Import a raw request secret as a non-extractable HKDF key. */
export async function importRequestSecret(raw: Uint8Array): Promise<CryptoKey> {
  if (raw.length !== REQUEST_SECRET_BYTES) {
    fail("channel_error", `request secret must be ${REQUEST_SECRET_BYTES} bytes, got ${raw.length}`)
  }
  return subtle().importKey("raw", raw, "HKDF", false, ["deriveKey"])
}

async function aesKey(
  secret: CryptoKey,
  salt: Uint8Array,
  info: Uint8Array,
  extractable: boolean,
): Promise<CryptoKey> {
  return subtle().deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info,
    },
    secret,
    {
      name: "AES-GCM",
      length: 256,
    },
    extractable,
    ["encrypt", "decrypt"],
  )
}

/** The AES-256-GCM key of one request. `extractable` is for the golden vectors. */
export function deriveRequestKey(
  secret: CryptoKey,
  requestId: Uint8Array,
  timestamp: bigint,
  extractable = false,
): Promise<CryptoKey> {
  return aesKey(secret, concatBytes(requestId, be64(timestamp)), INFO_REQUEST_KEY, extractable)
}

/** The AES-256-GCM key of one response. `extractable` is for the golden vectors. */
export function deriveResponseKey(
  secret: CryptoKey,
  requestId: Uint8Array,
  timestamp: bigint,
  responseId: Uint8Array,
  extractable = false,
): Promise<CryptoKey> {
  return aesKey(
    secret,
    concatBytes(requestId, be64(timestamp), responseId),
    INFO_RESPONSE_KEY,
    extractable,
  )
}

/** The nonce of frame `n`; unique because every request and response has its own key. */
export function frameNonce(n: number): Uint8Array {
  const out = new Uint8Array(12)
  new DataView(out.buffer).setBigUint64(4, BigInt(n), false)
  return out
}

export function be64(x: bigint): Uint8Array {
  const out = new Uint8Array(8)
  new DataView(out.buffer).setBigUint64(0, x, false)
  return out
}

export function requestAad(
  sessionId: Uint8Array,
  requestId: Uint8Array,
  timestamp: bigint,
): Uint8Array {
  return concatBytes(
    REQUEST_AAD_TAG,
    sessionId,
    requestId,
    be64(timestamp),
    Uint8Array.of(FRAME_FINAL),
  )
}

/** The response AAD without its trailing final byte. */
export function responseAadPrefix(
  sessionId: Uint8Array,
  requestId: Uint8Array,
  responseId: Uint8Array,
): Uint8Array {
  return concatBytes(RESPONSE_AAD_TAG, sessionId, requestId, responseId)
}

/** Seal a request as its POST body: request_id || be64(timestamp) || ciphertext. */
export async function sealRequest(
  secret: CryptoKey,
  sessionId: Uint8Array,
  plaintext: Uint8Array,
  requestId: Uint8Array,
  timestamp: bigint,
): Promise<Uint8Array> {
  const key = await deriveRequestKey(secret, requestId, timestamp)
  const ct = await subtle().encrypt(
    {
      name: "AES-GCM",
      iv: frameNonce(0),
      additionalData: requestAad(sessionId, requestId, timestamp),
    },
    key,
    plaintext,
  )
  return concatBytes(requestId, be64(timestamp), new Uint8Array(ct))
}

/** Reads exact byte counts from a stream of chunks. */
export class ByteReader {
  private chunk = new Uint8Array(0)

  constructor(
    private readonly nextChunk: () => Promise<Uint8Array | undefined>,
    private readonly release: (reason?: unknown) => Promise<void>,
  ) {}

  /** Read the body of `res` chunk by chunk, or whole when the runtime gives no stream. */
  static of(res: Response): ByteReader {
    const body = res.body
    // Runtimes without body streams leave `body` undefined, not null.
    if (body == null) {
      let read = false
      return new ByteReader(
        async () => {
          if (read) {
            return undefined
          }
          read = true
          return new Uint8Array(await res.arrayBuffer())
        },
        () => Promise.resolve(),
      )
    }
    const reader = body.getReader()
    return new ByteReader(
      async () => {
        const { done, value } = await reader.read()
        return done ? undefined : value
      },
      (reason) => reader.cancel(reason),
    )
  }

  /** Read exactly `n` bytes; a body that ends first is truncated. */
  async read(n: number): Promise<Uint8Array> {
    const out = new Uint8Array(n)
    let filled = 0
    while (filled < n) {
      if (this.chunk.length === 0) {
        const next = await this.nextChunk()
        if (next === undefined) {
          fail("channel_error", "tunnel response truncated")
        }
        this.chunk = next
        continue
      }
      const take = Math.min(n - filled, this.chunk.length)
      out.set(this.chunk.subarray(0, take), filled)
      filled += take
      this.chunk = this.chunk.subarray(take)
    }
    return out
  }

  /** Whether the body has ended. */
  async atEnd(): Promise<boolean> {
    while (this.chunk.length === 0) {
      const next = await this.nextChunk()
      if (next === undefined) {
        return true
      }
      this.chunk = next
    }
    return false
  }

  /** Stop reading and release the body. Never throws. */
  async cancel(reason?: unknown): Promise<void> {
    this.chunk = new Uint8Array(0)
    try {
      await this.release(reason)
    } catch {
      // The body is abandoned either way.
    }
  }
}

/** Opens a response's frames in order. */
class FrameReader {
  private next = 0
  private key?: CryptoKey

  constructor(
    private readonly src: ByteReader,
    key: CryptoKey,
    private readonly aadPrefix: Uint8Array,
  ) {
    this.key = key
  }

  /** Open the next frame; after the final one, require the end of the body. */
  async open(): Promise<{ plaintext: Uint8Array; final: boolean }> {
    const key = this.key
    if (key === undefined) {
      fail("channel_error", "tunnel response already ended")
    }
    const header = await this.src.read(FRAME_HEADER_BYTES)
    const final = header[0]
    if (final !== FRAME_MORE && final !== FRAME_FINAL) {
      fail("channel_error", `response frame ${this.next} has final byte ${final}`)
    }
    const size = new DataView(header.buffer).getUint32(1, false)
    if (size < TAG_BYTES || size > MAX_FRAME_CIPHERTEXT) {
      fail("channel_error", `response frame ${this.next} is ${size} bytes`)
    }
    const ct = await this.src.read(size)
    let plaintext: Uint8Array
    try {
      plaintext = new Uint8Array(
        await subtle().decrypt(
          {
            name: "AES-GCM",
            iv: frameNonce(this.next),
            additionalData: concatBytes(this.aadPrefix, Uint8Array.of(final)),
          },
          key,
          ct,
        ),
      )
    } catch (e) {
      throw new C8sVerifyError(
        "channel_error",
        `response frame ${this.next} failed authentication (AES-GCM)`,
        {
          cause: e,
        },
      )
    }
    this.next++
    if (final === FRAME_MORE) {
      return {
        plaintext,
        final: false,
      }
    }
    this.drop()
    if (!(await this.src.atEnd())) {
      fail("channel_error", "bytes after the final response frame")
    }
    return {
      plaintext,
      final: true,
    }
  }

  drop(): void {
    this.key = undefined
  }
}

/** What {@link openResponse} needs to open one request's response. */
export interface ResponseContext {
  sessionId: Uint8Array
  requestId: Uint8Array
  /** Derive the response key for the router's response ID. */
  responseKey: (responseId: Uint8Array) => Promise<CryptoKey>
  /** The request's signal: an abort it raises surfaces as itself. */
  signal?: AbortSignal
}

/**
 * Open a framed response: read the response ID and frame 0, the head, and
 * return the body as a stream that opens each later frame when the consumer
 * pulls. Bytes reach the stream only once their frame authenticated; a body
 * that ends before its final frame errors the stream, even after earlier
 * bytes were delivered.
 */
export async function openResponse(
  src: ByteReader,
  ctx: ResponseContext,
): Promise<{ head: Uint8Array; final: boolean; body: ReadableStream<Uint8Array> }> {
  let frames: FrameReader | undefined
  try {
    const responseId = await src.read(RESPONSE_ID_BYTES)
    frames = new FrameReader(
      src,
      await ctx.responseKey(responseId),
      responseAadPrefix(ctx.sessionId, ctx.requestId, responseId),
    )
    const head = await frames.open()
    ctx.signal?.throwIfAborted()
    return {
      head: head.plaintext,
      final: head.final,
      body: head.final ? emptyStream() : frameStream(src, frames, ctx.signal),
    }
  } catch (e) {
    frames?.drop()
    const err = readFailure(e, ctx.signal)
    await src.cancel(err)
    throw err
  }
}

function emptyStream(): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.close()
    },
  })
}

function frameStream(
  src: ByteReader,
  frames: FrameReader,
  signal?: AbortSignal,
): ReadableStream<Uint8Array> {
  let settled = false
  let body: ReadableStreamDefaultController<Uint8Array> | undefined
  const settle = () => {
    settled = true
    frames.drop()
    signal?.removeEventListener("abort", onAbort)
  }
  // An abort between reads errors the body at once, not at the next pull.
  const onAbort = () => {
    if (settled) {
      return
    }
    settle()
    body?.error(signal?.reason)
    void src.cancel(signal?.reason)
  }
  return new ReadableStream<Uint8Array>(
    {
      start(controller) {
        body = controller
        signal?.addEventListener("abort", onAbort)
      },
      async pull(controller) {
        try {
          // The outer body may already be buffered: an abort still stops it.
          signal?.throwIfAborted()
          for (;;) {
            const { plaintext, final } = await frames.open()
            signal?.throwIfAborted()
            if (plaintext.length > 0) {
              controller.enqueue(plaintext)
            }
            if (final) {
              settle()
              controller.close()
              return
            }
            if (plaintext.length > 0) {
              return
            }
          }
        } catch (e) {
          if (settled) {
            return
          }
          settle()
          const err = readFailure(e, signal)
          controller.error(err)
          await src.cancel(err)
        }
      },
      async cancel(reason) {
        settle()
        await src.cancel(reason)
      },
    },
    // Pull only on demand: never read ahead of the consumer.
    {
      highWaterMark: 0,
    },
  )
}

/** The error a failed response read surfaces as. */
function readFailure(e: unknown, signal?: AbortSignal): unknown {
  if (e instanceof C8sVerifyError || signal?.aborted) {
    return e
  }
  return new C8sVerifyError("channel_error", "reading the tunnel response failed", {
    cause: e,
  })
}

/** Read a stream to its end. */
export async function readAll(body: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = body.getReader()
  const chunks: Uint8Array[] = []
  let length = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) {
      break
    }
    chunks.push(value)
    length += value.length
  }
  // Copied one by one: a body of many small frames would overflow a spread.
  const out = new Uint8Array(length)
  let offset = 0
  for (const chunk of chunks) {
    out.set(chunk, offset)
    offset += chunk.length
  }
  return out
}

export interface RequestInit {
  method?: string
  /**
   * Request headers: a plain record, or ordered [name, value] pairs when a
   * field repeats (Cookie). Duplicate pairs reach the backend intact. Without
   * a `Host` field, `Host` is the base URL's host; more than one is refused.
   * Names and values must be strings; a `Headers` instance is refused.
   */
  headers?: Record<string, string> | [string, string][]
  body?: string | Uint8Array
  /** Aborts the outer request and its response body. */
  signal?: AbortSignal
  /**
   * The digests the request may be routed under, in place of those the
   * session bound; replaces the session's `expect` for this request. Only a
   * following session takes it: a strict one refuses it (`invalid_request`).
   */
  expect?: Expect
  /**
   * Whether running the request twice is harmless: after a `clock_skew`
   * refusal the request is then sealed again once, under the corrected clock.
   */
  repeatable?: boolean
}

export interface TunnelResponse {
  status: number
  /** First value of each field. Use headersList for repeated fields. */
  headers: Record<string, string>
  /** Every header field in response order as [name, value] pairs. */
  headersList: [string, string][]
  /**
   * The decrypted body, opened frame by frame as you read it. It errors with
   * `channel_error` when the response is cut short, even after earlier bytes;
   * cancelling it cancels the outer response.
   */
  body: ReadableStream<Uint8Array>
  /** Read the body to its end; rejects on truncation. */
  bytes: () => Promise<Uint8Array>
  /** Read the body to its end as UTF-8; rejects on truncation. */
  text: () => Promise<string>
}

/** A sealed request: every send posts the same bytes, so the router runs it at most once. */
export interface PreparedRequest {
  /** The request ID, base64url. */
  readonly requestId: string
  /** The timestamp sealed into the request, in Unix seconds. */
  readonly timestamp: number
  /** Send the sealed bytes; `signal` defaults to the one the request was prepared with. */
  send(options?: { signal?: AbortSignal }): Promise<TunnelResponse>
}

/** A sealed request body and the request secret its response opens under. */
export interface SealedRequest {
  body: Uint8Array
  /** The request secret; throws once the caller may no longer send the request. */
  secret: () => CryptoKey
}

export interface TunnelOptions {
  /** Base URL without a trailing slash. */
  baseUrl: string
  prefix: string
  fetch: typeof fetch
  /** The session ID, or a router key's ID. */
  sessionId: Uint8Array
  /** The request secret, as {@link importRequestSecret} returns it; or `seal`. */
  requestSecret?: CryptoKey
  /** Seal each request under a secret of its own, in place of `requestSecret`. */
  seal?: (plaintext: Uint8Array, requestId: Uint8Array, timestamp: bigint) => Promise<SealedRequest>
  /** Bytes `seal` puts before the session layout of a request body. */
  sealedPrefixBytes?: number
  /** The `redirect` mode of every tunnel POST; default `"manual"`. */
  redirect?: RequestRedirect
  /** Unix seconds from which the session is erased. */
  expiresAt: number
  /**
   * Whether the session is following: its requests may name digests, and a
   * digest refusal leaves it live. Default false, a strict session.
   */
  followDigests?: boolean
  /** The clock, in Unix seconds. */
  now?: () => number
  /** Refuse a request, by throwing, before it is sealed. */
  admit?: (host: string, path: string) => void
  /** Called once when the session ends, to erase what the caller keeps of it. */
  onEnd?: () => void
}

/**
 * One holder's use of a session: it seals requests, sends them to the tunnel
 * endpoint and opens their responses. Any number of requests may be
 * outstanding. It erases its request secret once closed, once the router
 * retires the session (401 `channel_error`, sealed or not, or a sealed digest
 * refusal on a strict session), and from `expiresAt`.
 */
export class Tunnel {
  readonly sessionId: string
  readonly followDigests: boolean
  private readonly sessionIdBytes: Uint8Array
  private readonly url: string
  private readonly host: string
  private readonly _fetch: typeof fetch
  private readonly expiresAt: number
  private readonly now: () => number
  private readonly admit?: (host: string, path: string) => void
  private readonly onEnd?: () => void
  private readonly seal?: TunnelOptions["seal"]
  private readonly sealedPrefixBytes: number
  private readonly redirect: RequestRedirect
  private secret?: CryptoKey
  private endedBy?: string
  private _expect?: Expect
  /** Seconds the router's clock leads this holder's, learned from `clock_skew`. */
  private clockOffset = 0

  constructor(o: TunnelOptions) {
    if (o.sessionId.length !== SESSION_ID_BYTES) {
      fail(
        "channel_error",
        `session id must be ${SESSION_ID_BYTES} bytes, got ${o.sessionId.length}`,
      )
    }
    this.sessionIdBytes = o.sessionId.slice()
    this.sessionId = bytesToBase64Url(o.sessionId)
    this.url = `${o.baseUrl}${o.prefix}/tunnel`
    this.host = originHost(o.baseUrl)
    this._fetch = o.fetch
    if ((o.requestSecret === undefined) === (o.seal === undefined)) {
      fail("channel_error", "a tunnel takes a request secret or a sealer")
    }
    this.secret = o.requestSecret
    this.seal = o.seal
    this.sealedPrefixBytes = o.sealedPrefixBytes ?? 0
    this.redirect = o.redirect ?? "manual"
    this.expiresAt = o.expiresAt
    this.followDigests = o.followDigests === true
    this.now = o.now ?? (() => Date.now() / 1000)
    this.admit = o.admit
    this.onEnd = o.onEnd
  }

  /** Why the session ended, or undefined while it is live. */
  get ended(): string | undefined {
    this.endIfExpired()
    return this.endedBy
  }

  /** End the session, erasing its request secret, once `expiresAt` has passed. */
  endIfExpired(): void {
    if (this.endedBy === undefined && this.now() >= this.expiresAt) {
      this.end("expired")
    }
  }

  /** The digests later requests carry unless they name their own. */
  get expect(): Expect | undefined {
    return this._expect
  }

  set expect(expect: Expect | undefined) {
    this._expect = this.checkExpect(expect)
  }

  /** Validate expected digests; a strict session takes none, because the router refuses them. */
  private checkExpect(expect: Expect | undefined): Expect | undefined {
    if (expect !== undefined && !this.followDigests) {
      fail(
        "invalid_request",
        "a strict session cannot name expected digests: the router routes it by the digests " +
          "its handshake bound; connect with { followDigests: true }",
      )
    }
    return checkExpect(expect)
  }

  /** Erase the request secret; later requests fail without being sent. */
  close(): void {
    this.end("closed")
  }

  private end(reason: string): void {
    this.secret = undefined
    if (this.endedBy === undefined) {
      this.endedBy = reason
      this.onEnd?.()
    }
  }

  private live(): void {
    const ended = this.ended
    if (ended !== undefined) {
      fail("channel_error", `the session ended (${ended}): connect again`, {
        details: {
          ended,
        },
      })
    }
  }

  /** Seal under the session's request secret; the caller checked that the session is live. */
  private async sealWithSecret(
    plaintext: Uint8Array,
    requestId: Uint8Array,
    timestamp: bigint,
  ): Promise<SealedRequest> {
    return {
      body: await sealRequest(this.secret!, this.sessionIdBytes, plaintext, requestId, timestamp),
      // Read at answer time, so a kept prepared request does not keep the secret past the end.
      secret: () => this.secret ?? fail("channel_error", "the session ended"),
    }
  }

  /** The request secret, for the response to a request the router may have run. */
  private liveAfterSend(secret: () => CryptoKey): CryptoKey {
    const ended = this.ended
    if (ended !== undefined) {
      fail(
        "channel_error",
        `the session ended (${ended}) after the request was sent: its outcome is unknown`,
        {
          details: {
            ended,
            sent: true,
          },
        },
      )
    }
    return secret()
  }

  /** Seal and send one request; see `Session.fetch`. */
  async fetch(path: string, init: RequestInit = {}): Promise<TunnelResponse> {
    try {
      return await (await this.prepare(path, init)).send()
    } catch (e) {
      if (init.repeatable !== true || !isRefusal(e, "clock_skew")) {
        throw e
      }
    }
    return (await this.prepare(path, init)).send()
  }

  /** Seal one request without sending it; see `Session.prepare`. */
  async prepare(path: string, init: RequestInit = {}): Promise<PreparedRequest> {
    if (typeof path !== "string" || !path.startsWith("/")) {
      fail("invalid_request", `request path must start with "/", got ${quoteWire(path)}`)
    }
    const method = (init.method ?? "GET").toUpperCase()
    const body =
      init.body === undefined
        ? new Uint8Array(0)
        : typeof init.body === "string"
          ? utf8ToBytes(init.body)
          : init.body
    const headers = withHost(
      Array.isArray(init.headers) ? init.headers : recordEntries(init.headers ?? {}),
      this.host,
    )
    const expect = init.expect === undefined ? this._expect : this.checkExpect(init.expect)
    const host = headers.find(([name]) => name.toLowerCase() === "host")?.[1] ?? ""
    this.admit?.(host, path)
    const plaintext = encodeRequest({ method, path, headers, body, expect })
    const size =
      this.sealedPrefixBytes + REQUEST_ID_BYTES + TIMESTAMP_BYTES + plaintext.length + TAG_BYTES
    if (size > MAX_REQUEST_BYTES) {
      fail(
        "invalid_request",
        `the sealed request is ${size} bytes; the router accepts at most ${MAX_REQUEST_BYTES}`,
      )
    }

    const requestId = randomBytes(REQUEST_ID_BYTES)
    const offset = this.clockOffset
    const timestamp = Math.max(0, Math.floor(this.now()) + offset)
    this.live()
    const sealed = await (this.seal ?? this.sealWithSecret.bind(this))(
      plaintext,
      requestId,
      BigInt(timestamp),
    )
    return {
      requestId: bytesToBase64Url(requestId),
      timestamp,
      send: (options = {}) =>
        this.send(sealed, requestId, BigInt(timestamp), offset, options.signal ?? init.signal),
    }
  }

  private async send(
    sealed: SealedRequest,
    requestId: Uint8Array,
    timestamp: bigint,
    offset: number,
    signal?: AbortSignal,
  ): Promise<TunnelResponse> {
    this.live()
    const res = await this._fetch(this.url, {
      method: "POST",
      headers: {
        "content-type": "application/octet-stream",
        "x-c8s-session": this.sessionId,
      },
      body: sealed.body,
      signal,
      redirect: this.redirect,
      credentials: "omit",
      referrerPolicy: "no-referrer",
    })
    if (res.status !== 200) {
      const err = await this.outerError(res)
      // readPrefix swallows the abort: it surfaces as itself, as on a 200.
      signal?.throwIfAborted()
      throw err
    }
    const opened = await openResponse(ByteReader.of(res), {
      sessionId: this.sessionIdBytes,
      requestId,
      responseKey: (responseId) =>
        deriveResponseKey(this.liveAfterSend(sealed.secret), requestId, timestamp, responseId),
      signal,
    })
    let head: ReturnType<typeof decodeResponseHead>
    try {
      head = decodeResponseHead(opened.head, opened.final)
      if ("head" in head && (head.head.status < 100 || head.head.status > 999)) {
        fail("channel_error", `response head carries status ${head.head.status}`)
      }
    } catch (e) {
      await opened.body.cancel(e)
      throw e
    }
    if ("refusal" in head) {
      throw this.refused(head.refusal, offset)
    }
    const stream = opened.body
    return {
      status: head.head.status,
      headers: firstValues(head.head.headers),
      headersList: head.head.headers,
      body: stream,
      bytes: () => readAll(stream),
      text: async () => bytesToUtf8(await readAll(stream)),
    }
  }

  /**
   * The error a sealed refusal surfaces as, learning the router's clock from
   * `clock_skew`. A digest refusal ends a strict session, as the router does.
   */
  private refused(refusal: Refusal, offset: number): C8sVerifyError {
    const ends =
      endsSession(refusal.status, refusal.code) ||
      (!this.followDigests && digestChanged(refusal.code))
    if (ends) {
      this.end(refusal.code)
    }
    if (refusal.code === "clock_skew" && refusal.time !== undefined) {
      this.clockOffset = refusal.time - Math.floor(this.now())
    }
    // The offset outlived a correction of the local clock: relearn it.
    if (refusal.code === "request_expired" && offset !== 0 && offset === this.clockOffset) {
      this.clockOffset = 0
    }
    return new C8sVerifyError(
      "channel_error",
      `tunnel request refused: ${refusal.status} ${refusal.code}` +
        (ends ? "; the session ended: connect again" : ""),
      {
        details: {
          sealed: true,
          status: refusal.status,
          code: refusal.code,
          ...(refusal.time !== undefined && {
            time: refusal.time,
          }),
          ...(refusal.routeDigest !== undefined && {
            routeDigest: refusal.routeDigest,
          }),
          ...(refusal.taCertPem !== undefined && {
            taCertPem: refusal.taCertPem,
          }),
        },
      },
    )
  }

  /**
   * The error a non-200 outer response surfaces as. It is unauthenticated:
   * only the status and the envelope's code are read, from a bounded prefix.
   */
  private async outerError(res: Response): Promise<C8sVerifyError> {
    const code = errorCode(await readPrefix(res, ERROR_BODY_BYTES))
    if (code !== undefined && endsSession(res.status, code)) {
      this.end(code)
    }
    return new C8sVerifyError(
      "channel_error",
      `tunnel request returned HTTP ${res.status}${code === undefined ? "" : ` ${code}`}`,
      {
        details: {
          sealed: false,
          status: res.status,
          ...(code !== undefined && { code }),
        },
      },
    )
  }
}

/** Whether `e` is a sealed refusal with `code`. */
function isRefusal(e: unknown, code: string): boolean {
  return e instanceof C8sVerifyError && e.details.sealed === true && e.details.code === code
}

/** Read at most `max` bytes of a body and release the rest. Never throws. */
async function readPrefix(res: Response, max: number): Promise<Uint8Array> {
  try {
    if (res.body == null) {
      return new Uint8Array(await res.arrayBuffer()).slice(0, max)
    }
    const reader = res.body.getReader()
    const chunks: Uint8Array[] = []
    let length = 0
    while (length < max) {
      const { done, value } = await reader.read()
      if (done) {
        break
      }
      chunks.push(value)
      length += value.length
    }
    await reader.cancel()
    return concatBytes(...chunks).subarray(0, max)
  } catch {
    // An unreadable error body is reported by its status alone.
    return new Uint8Array(0)
  }
}

/** The `error` field of the router's JSON error envelope, if it is one. */
function errorCode(body: Uint8Array): string | undefined {
  try {
    const envelope: unknown = parseShallowJson(bytesToUtf8(body))
    if (envelope !== null && typeof envelope === "object" && "error" in envelope) {
      const code = envelope.error
      return typeof code === "string" && ERROR_CODE.test(code) ? code : undefined
    }
  } catch {
    // Not the envelope: the status speaks alone.
  }
  return undefined
}

/** First value of each field, for the collapsed record view. */
function firstValues(pairs: [string, string][]): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [name, value] of pairs) {
    if (!(name in out)) {
      out[name] = value
    }
  }
  return out
}

/**
 * The Host a sealed request defaults to: the base URL's host, with its port
 * when non-default. A relative base URL resolves against the page.
 */
export function originHost(baseUrl: string): string {
  let url: URL | undefined
  try {
    url = new URL(baseUrl)
  } catch {
    try {
      const page: unknown = globalThis.location?.href
      if (typeof page === "string") {
        url = new URL(baseUrl, page)
      }
    } catch {
      // Reported below with the expected form; a runtime may throw on `location`.
    }
  }
  if (url === undefined || !["http:", "https:"].includes(url.protocol) || url.host === "") {
    fail(
      "invalid_request",
      `baseUrl ${JSON.stringify(baseUrl)} must be https://HOST[:PORT] (or http), or a path ` +
        "resolved against the page",
    )
  }
  return url.host
}

/** A header record's fields; refuses anything else, such as a `Headers`, whose fields it would not see. */
function recordEntries(headers: Record<string, string>): [string, string][] {
  if (typeof headers !== "object" || Symbol.iterator in headers) {
    fail("invalid_request", "request headers must be a plain record or [name, value] pairs")
  }
  return Object.entries(headers)
}

/** Return the request headers with exactly one Host field: the caller's, or `host` appended. */
function withHost(pairs: [string, string][], host: string): [string, string][] {
  let hosts = 0
  for (const pair of pairs) {
    if (!Array.isArray(pair) || typeof pair[0] !== "string" || typeof pair[1] !== "string") {
      fail("invalid_request", "request headers must be [name, value] string pairs")
    }
    const name = pair[0].toLowerCase()
    if (name === "upgrade") {
      fail("invalid_request", "the tunnel does not carry protocol upgrades")
    }
    if (name === "host") {
      if (pair[1].trim() === "") {
        fail("invalid_request", "request Host header is empty")
      }
      hosts++
    }
  }
  if (hosts > 1) {
    fail("invalid_request", `request carries ${hosts} Host headers; the router accepts one`)
  }
  if (hosts === 1) {
    return pairs
  }
  return [...pairs, ["Host", host]]
}
