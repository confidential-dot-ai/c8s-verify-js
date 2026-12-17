// The holder entry point, `@confidential.ai/c8s-verify/holder`: send requests
// on a session another party verified and shared. It imports only the tunnel
// and its byte helpers, so it runs where only fetch, WebCrypto and streams do
// (Cloudflare Workers): no WASM verifier, no X-Wing, no schema libraries.
//
//   const holder = await openHolder(shared, { baseUrl: "https://api.example" })
//   const res = await holder.fetch("/v1/chat", { method: "POST", body: "..." })

import { base64UrlToBytes, bytesToBase64Url } from "./base64.js"
import { C8sVerifyError, fail } from "./errors.js"
import {
  DEFAULT_PREFIX,
  REQUEST_SECRET_BYTES,
  SESSION_ID_BYTES,
  SESSION_MAX_AGE_SECONDS,
  Tunnel,
  importRequestSecret,
  type PreparedRequest,
  type RequestInit,
  type TunnelResponse,
} from "./tunnel.js"
import type { Expect } from "./envelope.js"

export { C8sVerifyError } from "./errors.js"
export type { C8sErrorCode } from "./errors.js"
export type { PreparedRequest, RequestInit, TunnelResponse } from "./tunnel.js"
export type { Expect } from "./envelope.js"

/** The only {@link SharedSession} format this version reads and writes. */
export const SHARED_SESSION_VERSION = 1

/** How far ahead of the holder's clock a handshake time may be: the router's replay window. */
const CLOCK_SKEW_SECONDS = 120

/**
 * A session handed from the client that verified the router to other holders,
 * as `Session.share()` returns it. It is plain JSON. `requestSecret` reads and
 * forges all of the session's traffic: store and send it as a secret.
 */
export interface SharedSession {
  version: typeof SHARED_SESSION_VERSION
  /** The session ID, base64url. */
  sessionId: string
  /** The request secret, base64url. */
  requestSecret: string
  /** The handshake time, in whole Unix seconds; the maximum age runs from it. */
  establishedAt: number
  /** The bundle's `session_max_age` as the sharing session applied it, in seconds. */
  maxAgeSeconds?: number
  /** The bundle's `session_idle_ttl`, in seconds. */
  idleTtlSeconds?: number
  /** True for a following session; absent (or false) for a strict one. */
  followDigests?: boolean
}

export interface HolderOptions {
  /** The router's base URL, as the sharing client used it. */
  baseUrl: string
  /** The tunnel endpoint's path prefix; default `/.well-known/c8s`. */
  prefix?: string
  fetch?: typeof fetch
  /**
   * The session's maximum age in seconds: the smallest of this, the shared
   * object's and 5 hours (the router's default and the client's cap) applies.
   */
  maxAgeSeconds?: number
  /** The clock, in Unix seconds: request timestamps and the erasure deadline. */
  now?: () => number
}

/**
 * Open a holder on a shared session. The object is validated strictly, and a
 * session past its deadline (`establishedAt` plus the maximum age) is
 * refused with `channel_error`.
 *
 * A holder runs no attestation and has no exporter: it relies on the verdict
 * of the party that shared the session. Every holder can read and forge the
 * session's traffic, including other holders'.
 */
export async function openHolder(shared: unknown, options: HolderOptions): Promise<Holder> {
  const parsed = parseShared(shared)
  const { sessionId, requestSecret, establishedAt } = parsed
  if (options === null || typeof options !== "object") {
    requestSecret.fill(0)
    fail("invalid_request", "holder options must be an object")
  }
  const option = options.maxAgeSeconds
  if (
    option !== undefined &&
    (typeof option !== "number" || !(option > 0) || !Number.isFinite(option))
  ) {
    requestSecret.fill(0)
    fail("invalid_request", "maxAgeSeconds must be a positive number")
  }
  const maxAge = Math.min(
    parsed.maxAgeSeconds ?? Infinity,
    option ?? Infinity,
    SESSION_MAX_AGE_SECONDS,
  )
  const now = options.now ?? (() => Date.now() / 1000)
  const at = now()
  if (establishedAt > at + CLOCK_SKEW_SECONDS) {
    requestSecret.fill(0)
    fail(
      "invalid_request",
      `the shared session was established ${establishedAt - at} s ahead of this clock; ` +
        `holders' clocks must agree within ${CLOCK_SKEW_SECONDS} s`,
    )
  }
  // From the handshake, and never later than the maximum age after receipt.
  const expiresAt = Math.min(establishedAt, at) + maxAge
  if (at >= expiresAt) {
    requestSecret.fill(0)
    fail("channel_error", "the shared session is past its deadline: share a fresh one", {
      details: {
        ended: "expired",
      },
    })
  }
  let key: CryptoKey
  try {
    key = await importRequestSecret(requestSecret)
  } finally {
    requestSecret.fill(0)
  }
  const f = options.fetch ?? globalThis.fetch?.bind(globalThis)
  if (!f) {
    fail("invalid_request", "no fetch implementation available")
  }
  let baseUrl = options.baseUrl
  while (typeof baseUrl === "string" && baseUrl.endsWith("/")) {
    baseUrl = baseUrl.slice(0, -1)
  }
  return new Holder(
    maxAge,
    parsed.idleTtlSeconds,
    new Tunnel({
      followDigests: parsed.followDigests,
      baseUrl,
      prefix: options.prefix ?? DEFAULT_PREFIX,
      fetch: f,
      sessionId,
      requestSecret: key,
      expiresAt,
      now,
    }),
  )
}

/**
 * One holder of a shared session. It erases its request secret once closed,
 * once the router ends the session (401 `channel_error`, sealed or not, or,
 * on a strict session, a sealed `route_digest_changed` or
 * `router_digest_changed`), and on its first use at or past the deadline;
 * later requests fail with `channel_error` without being sent.
 */
export class Holder {
  readonly sessionId: string
  /**
   * Whether the shared session is following: its requests may name digests,
   * and a digest refusal leaves it live. A strict one refuses `expect` and
   * ends with its first digest refusal.
   */
  readonly followDigests: boolean

  /** @internal Use {@link openHolder}. */
  constructor(
    /** Seconds after the handshake at which this holder erases the session, at most 5 hours. */
    readonly maxAgeSeconds: number,
    /** The bundle's `session_idle_ttl`, when the shared object carries it; only the router enforces it. */
    readonly idleTtlSeconds: number | undefined,
    private readonly tunnel: Tunnel,
  ) {
    this.sessionId = tunnel.sessionId
    this.followDigests = tunnel.followDigests
  }

  /** Seal and send one request; the same contract as `Session.fetch`, without route admission. */
  fetch(path: string, init: RequestInit = {}): Promise<TunnelResponse> {
    return this.tunnel.fetch(path, init)
  }

  /** Seal a request without sending it; the same contract as `Session.prepare`. */
  prepare(path: string, init: RequestInit = {}): Promise<PreparedRequest> {
    return this.tunnel.prepare(path, init)
  }

  /**
   * The digests later requests may be routed under, as `Session.expect`.
   * Verifying a digest a refusal names needs the main entry point
   * (`routerDigest`, the published routes): this one has no verifier. Never
   * name a digest nobody verified. A strict session refuses any value but
   * undefined (`invalid_request`).
   */
  get expect(): Expect | undefined {
    return this.tunnel.expect
  }

  set expect(expect: Expect | undefined) {
    this.tunnel.expect = expect
  }

  /** Why the session ended (`closed`, `expired` or the router's code), or undefined while live. */
  get ended(): string | undefined {
    return this.tunnel.ended
  }

  /** Erase the request secret; later requests fail without being sent. */
  close(): void {
    this.tunnel.close()
  }
}

const FIELDS = ["version", "sessionId", "requestSecret", "establishedAt"]
const OPTIONAL_SECONDS = ["maxAgeSeconds", "idleTtlSeconds"]
const OPTIONAL_FIELDS = [...OPTIONAL_SECONDS, "followDigests"]

/** Validate a shared object: its fields and no other, each of its type and length. */
function parseShared(shared: unknown): {
  sessionId: Uint8Array
  requestSecret: Uint8Array
  establishedAt: number
  maxAgeSeconds?: number
  idleTtlSeconds?: number
  followDigests: boolean
} {
  if (shared === null || typeof shared !== "object" || Array.isArray(shared)) {
    fail("invalid_request", "a shared session must be an object")
  }
  const keys = Object.keys(shared)
  const unknown = keys.filter((k) => !FIELDS.includes(k) && !OPTIONAL_FIELDS.includes(k))
  const missing = FIELDS.filter((k) => !keys.includes(k))
  if (unknown.length > 0 || missing.length > 0) {
    fail(
      "invalid_request",
      `a shared session has the fields ${FIELDS.join(", ")}, optionally ` +
        OPTIONAL_FIELDS.join(", ") +
        (missing.length > 0 ? `; missing ${missing.join(", ")}` : "") +
        (unknown.length > 0 ? `; unknown ${unknown.join(", ")}` : ""),
    )
  }
  const s = shared as Record<string, unknown>
  if (s.version !== SHARED_SESSION_VERSION) {
    fail(
      "invalid_request",
      `shared session version ${JSON.stringify(s.version)} is not ${SHARED_SESSION_VERSION}`,
    )
  }
  const at = s.establishedAt
  if (typeof at !== "number" || !Number.isSafeInteger(at) || at < 0) {
    fail("invalid_request", "shared session establishedAt must be whole Unix seconds")
  }
  for (const field of OPTIONAL_SECONDS) {
    const seconds = s[field]
    if (seconds !== undefined && (!Number.isSafeInteger(seconds) || (seconds as number) <= 0)) {
      fail("invalid_request", `shared session ${field} must be a positive whole number of seconds`)
    }
  }
  if (s.followDigests !== undefined && typeof s.followDigests !== "boolean") {
    fail("invalid_request", "shared session followDigests must be a boolean")
  }
  return {
    sessionId: strictBase64Url(s.sessionId, SESSION_ID_BYTES, "sessionId"),
    requestSecret: strictBase64Url(s.requestSecret, REQUEST_SECRET_BYTES, "requestSecret"),
    establishedAt: at,
    maxAgeSeconds: s.maxAgeSeconds as number | undefined,
    idleTtlSeconds: s.idleTtlSeconds as number | undefined,
    followDigests: s.followDigests === true,
  }
}

/** Decode unpadded, canonical base64url of exactly `n` bytes. */
function strictBase64Url(value: unknown, n: number, field: string): Uint8Array {
  const length = Math.ceil((n * 4) / 3)
  if (typeof value !== "string" || value.length !== length || !/^[A-Za-z0-9_-]*$/.test(value)) {
    fail("invalid_request", `shared session ${field} must be ${n} bytes of unpadded base64url`)
  }
  let bytes: Uint8Array
  try {
    bytes = base64UrlToBytes(value)
  } catch (e) {
    throw new C8sVerifyError("invalid_request", `shared session ${field} is not base64url`, {
      cause: e,
    })
  }
  if (bytes.length !== n || bytesToBase64Url(bytes) !== value) {
    bytes.fill(0)
    fail("invalid_request", `shared session ${field} must be ${n} bytes of canonical base64url`)
  }
  return bytes
}
