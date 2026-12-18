// The sender entry point, `@confidential.ai/c8s-verify/sender`: send requests
// sealed to a router key that another party verified, from a key record that
// holds only public values. It imports the tunnel, its byte helpers and
// X-Wing (Noble), so it runs where only fetch, WebCrypto and streams do
// (Cloudflare Workers): no WASM verifier, no Node built-ins.
//
//   const sender = openSender(record, { baseUrl: "https://api.example" })
//   const res = await sender.fetch("/v1/chat", { method: "POST", body: "..." })

import { bytesToBase64Url, concatBytes } from "./base64.js"
import { C8sVerifyError, fail } from "./errors.js"
import {
  KEY_CT_BYTES,
  checkKeyRecord,
  deriveKeyRequestSecrets,
  parseKeyRecord,
  verifyRecordSignature,
  type ParsedKeyRecord,
} from "./router-key.js"
import {
  DEFAULT_PREFIX,
  Tunnel,
  importRequestSecret,
  sealRequest,
  type PreparedRequest,
  type RequestInit,
  type TunnelResponse,
} from "./tunnel.js"
import { xwingEncapsulate } from "./xwing.js"

export { C8sVerifyError } from "./errors.js"
export type { C8sErrorCode } from "./errors.js"
export type { PreparedRequest, TunnelResponse } from "./tunnel.js"
export type { KeyRecord, VerifyKeyRecordOptions } from "./router-key.js"
export { KEY_RECORD_VERSION, signKeyRecord, verifyKeyRecord } from "./router-key.js"

/** How long after its timestamp the router still accepts a key request: its replay window. */
const RESEND_SECONDS = 120

/** A request of a sender: as a session's, without `expect`, since the record names the digests. */
export type SenderRequestInit = Omit<RequestInit, "expect">

export interface SenderOptions {
  /** The router's base URL, as the verifying client used it. */
  baseUrl: string
  /** The tunnel endpoint's path prefix; default `/.well-known/c8s`. */
  prefix?: string
  fetch?: typeof fetch
  /** The clock, in Unix seconds: request timestamps and the record's expiry. */
  now?: () => number
  /**
   * Accept `""` in `routerDigests`, which names an unstamped router leaf.
   * Default false: unstamped leaves are refused unless explicitly opted in.
   */
  allowUnstampedRouter?: boolean
  /**
   * The Ed25519 public key the record must be signed with ({@link signKeyRecord}):
   * 32 raw bytes, or their unpadded base64url. Without it, whoever can write
   * the record is trusted.
   */
  recordKey?: Uint8Array | string
}

/**
 * Open a sender on a key record, as `Session.keyRecord()` returns it. The
 * record is validated strictly, one past its `expiresAt` is refused with
 * `channel_error`, and one that expires more than an hour (plus a clock
 * allowance) from now, or on a clock that is not finite, with
 * `key_record_denied`. With `recordKey`, an unsigned record is refused here,
 * and one whose signature does not verify fails every request with
 * `key_record_denied` before sealing it.
 *
 * A sender runs no attestation: it relies on whoever wrote the record. The
 * record holds no secret, but without `recordKey` anyone who can change it
 * can point senders at a key they hold.
 */
export function openSender(record: unknown, options: SenderOptions): Sender {
  if (options === null || typeof options !== "object") {
    fail("invalid_request", "sender options must be an object")
  }
  const parsed = parseKeyRecord(record, {
    allowUnstampedRouter: options.allowUnstampedRouter === true,
  })
  const now = options.now ?? (() => Date.now() / 1000)
  checkKeyRecord(parsed, {
    now,
    recordKey: options.recordKey,
  })
  const f = options.fetch ?? globalThis.fetch?.bind(globalThis)
  if (!f) {
    fail("invalid_request", "no fetch implementation available")
  }
  let baseUrl = options.baseUrl
  while (typeof baseUrl === "string" && baseUrl.endsWith("/")) {
    baseUrl = baseUrl.slice(0, -1)
  }
  return new Sender(parsed, baseUrl, options.prefix ?? DEFAULT_PREFIX, f, now, options.recordKey)
}

/** A prepared request's secret, held while its caller may still send it or a send awaits its answer. */
interface Slot {
  key?: CryptoKey
  /** Unix seconds, on the sender's own clock, from which the router refuses the request. */
  staleAt: number
  /** Sends awaiting their answer: each still needs the key. */
  sending: number
  /** No send may start: the request was answered or went stale. */
  done: boolean
}

/**
 * Sends key requests: each request encapsulates anew to the router key and
 * names every digest of the record. A sender holds no long-lived secret; a
 * request's secret is dropped once it and its response have ended, and a
 * stale prepared request's at the next request or `close()`. The sender
 * ends when closed, at the record's expiry, and when the router answers 401
 * `channel_error`, sealed or not; later requests fail with `channel_error`
 * without being sent. A digest refusal leaves it live: the router refuses
 * every request under the record's digests until a record that holds the new
 * digest is opened.
 */
export class Sender {
  /** The router key's ID, base64url. */
  readonly keyId: string
  /** Unix seconds from which the sender sends nothing. */
  readonly expiresAt: number
  private readonly tunnel: Tunnel
  private readonly slots = new Map<string, Slot>()
  /** Settles once the record's signature verified; a rejection refuses every request. */
  private signatureChecked?: Promise<void>

  /** @internal Use {@link openSender}. */
  constructor(
    private readonly record: ParsedKeyRecord,
    baseUrl: string,
    prefix: string,
    f: typeof fetch,
    private readonly now: () => number,
    private readonly recordKey?: Uint8Array | string,
  ) {
    const { keyId, xwingEk } = record
    this.expiresAt = record.expiresAt
    this.tunnel = new Tunnel({
      baseUrl,
      prefix,
      fetch: f,
      sessionId: keyId,
      expiresAt: record.expiresAt,
      // A digest refusal ends nothing: there is no session.
      followDigests: true,
      now,
      // Not "error": Workers refuse it without a compatibility flag. A 3xx is
      // an outer error like any answer but 200.
      redirect: "manual",
      sealedPrefixBytes: KEY_CT_BYTES,
      seal: async (plaintext, requestId, timestamp) => {
        const { ct, sharedSecret } = await xwingEncapsulate(xwingEk)
        let requestSecret: Uint8Array
        let exporter: Uint8Array | undefined
        try {
          ;({ requestSecret, exporter } = await deriveKeyRequestSecrets(sharedSecret, keyId, ct))
        } finally {
          sharedSecret.fill(0)
          exporter?.fill(0)
        }
        let key: CryptoKey
        try {
          key = await importRequestSecret(requestSecret)
        } finally {
          requestSecret.fill(0)
        }
        // The sender may have ended while this request encapsulated: its end already dropped every slot.
        const ended = this.tunnel.ended
        if (ended !== undefined) {
          fail("channel_error", `the sender ended (${ended}): open a record again`, {
            details: {
              ended,
            },
          })
        }
        // The window runs from now: timestamp may carry a clock_skew offset.
        const slot: Slot = {
          key,
          staleAt: this.now() + RESEND_SECONDS,
          sending: 0,
          done: false,
        }
        this.slots.set(bytesToBase64Url(requestId), slot)
        return {
          body: concatBytes(ct, await sealRequest(key, keyId, plaintext, requestId, timestamp)),
          secret: () => slot.key ?? fail("channel_error", "the request's secret was dropped"),
        }
      },
      onEnd: () => {
        for (const slot of this.slots.values()) {
          slot.key = undefined
        }
        this.slots.clear()
      },
    })
    this.keyId = this.tunnel.sessionId
    this.tunnel.expect = {
      route: record.routeDigests,
      router: record.routerDigests,
    }
  }

  /**
   * Seal and send one request; the same contract as `Session.fetch`, without
   * route admission or `expect`. Its secret is dropped once it is answered.
   */
  async fetch(path: string, init: SenderRequestInit = {}): Promise<TunnelResponse> {
    try {
      return await this.sendOnce(path, init)
    } catch (e) {
      if (init.repeatable !== true || !isRefusal(e, "clock_skew")) {
        throw e
      }
    }
    return this.sendOnce(path, init)
  }

  private async sendOnce(path: string, init: SenderRequestInit): Promise<TunnelResponse> {
    const prepared = await this.prepare(path, init)
    try {
      return await prepared.send()
    } finally {
      this.drop(prepared.requestId)
    }
  }

  /**
   * Seal a request without sending it; the same contract as
   * `Session.prepare`. Every `send()` posts the same bytes. The request may
   * be sent until a send gets an answer a resend cannot change (a response,
   * or a sealed refusal other than `clock_skew` and `tunnel_busy`) or the
   * router's replay window has passed it; a later `send()` fails with
   * `channel_error` without sending. A stale request's secret is dropped at
   * the sender's next `prepare` or `send`, or by `close()`.
   */
  async prepare(path: string, init: SenderRequestInit = {}): Promise<PreparedRequest> {
    if ((init as RequestInit | null)?.expect !== undefined) {
      fail(
        "invalid_request",
        "a sender names the digests of its key record: open a record that holds the digest",
      )
    }
    this.checkClock()
    if (this.recordKey !== undefined) {
      this.signatureChecked ??= verifyRecordSignature(this.record, this.recordKey)
      await this.signatureChecked
    }
    this.dropStale()
    const prepared = await this.tunnel.prepare(path, init)
    const id = prepared.requestId
    return {
      requestId: id,
      timestamp: prepared.timestamp,
      send: async (options) => {
        this.checkClock()
        this.dropStale()
        const slot = this.slots.get(id)
        if ((slot === undefined || slot.done) && this.tunnel.ended === undefined) {
          fail(
            "channel_error",
            "the prepared request was answered or is past the router's replay window: prepare it again",
          )
        }
        if (slot !== undefined) {
          slot.sending++
        }
        try {
          const res = await prepared.send(options)
          this.drop(id)
          return res
        } catch (e) {
          if (isFinal(e)) {
            this.drop(id)
          }
          throw e
        } finally {
          if (slot !== undefined) {
            slot.sending--
            this.release(id, slot)
          }
        }
      },
    }
  }

  /** Fail closed on a clock no expiry or replay window can be judged by. */
  private checkClock(): void {
    if (!Number.isFinite(this.now())) {
      fail("key_record_denied", "the clock is not a finite number of seconds", {
        details: {
          reason: "clock",
        },
      })
    }
  }

  /** Drop the secrets of prepared requests the router would refuse as expired. */
  private dropStale(): void {
    const now = this.now()
    for (const [id, slot] of this.slots) {
      if (now >= slot.staleAt) {
        this.drop(id)
      }
    }
  }

  /** Let no send of the request start; its key goes once no send awaits an answer. */
  private drop(requestId: string): void {
    const slot = this.slots.get(requestId)
    if (slot !== undefined) {
      slot.done = true
      this.release(requestId, slot)
    }
  }

  private release(requestId: string, slot: Slot): void {
    if (slot.done && slot.sending === 0) {
      slot.key = undefined
      if (this.slots.get(requestId) === slot) {
        this.slots.delete(requestId)
      }
    }
  }

  /** Why the sender ended (`closed`, `expired` or `channel_error`), or undefined while live. */
  get ended(): string | undefined {
    return this.tunnel.ended
  }

  /** Drop every request's secret; later requests fail without being sent. */
  close(): void {
    this.tunnel.close()
  }
}

/** Whether `e` is a sealed refusal with `code`. */
function isRefusal(e: unknown, code: string): boolean {
  return e instanceof C8sVerifyError && e.details.sealed === true && e.details.code === code
}

/** Whether a resend of the request that failed with `e` would get the same answer, or none. */
function isFinal(e: unknown): boolean {
  return (
    e instanceof C8sVerifyError &&
    e.details.sealed === true &&
    e.details.code !== "clock_skew" &&
    e.details.code !== "tunnel_busy"
  )
}
