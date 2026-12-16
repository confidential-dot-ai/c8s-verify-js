// The router's end of the attest-pq tunnel, record layer v2: open a sealed
// request, refuse a replay, and seal the framed response. The mock router and
// the tests use it; the package does not export it. Must match Go pkg/overenc
// tunnel.go and replay.go.

import { randomBytes, subtle } from "./crypto-env.js"
import { bytesToHex, concatBytes } from "./base64.js"
import { C8sVerifyError, fail } from "./errors.js"
import {
  FRAME_FINAL,
  FRAME_HEADER_BYTES,
  FRAME_MORE,
  MAX_FRAME_CIPHERTEXT,
  REQUEST_ID_BYTES,
  RESPONSE_ID_BYTES,
  SESSION_ID_BYTES,
  TAG_BYTES,
  TIMESTAMP_BYTES,
  deriveRequestKey,
  deriveResponseKey,
  frameNonce,
  requestAad,
  responseAadPrefix,
} from "./tunnel.js"

const MAX_FRAME_PLAINTEXT = MAX_FRAME_CIPHERTEXT - TAG_BYTES

/** An authenticated tunnel request, not yet checked against replay. */
export interface OpenedRequest {
  id: Uint8Array
  timestamp: bigint
  plaintext: Uint8Array
}

/** The server end of one session. */
export class TunnelServer {
  private readonly sessionId: Uint8Array

  /** @param requestSecret the request secret as an HKDF key */
  constructor(
    sessionId: Uint8Array,
    private readonly requestSecret: CryptoKey,
  ) {
    if (sessionId.length !== SESSION_ID_BYTES) {
      fail("channel_error", `session id must be ${SESSION_ID_BYTES} bytes, got ${sessionId.length}`)
    }
    this.sessionId = sessionId.slice()
  }

  /** Authenticate and decrypt a request body. */
  async openRequest(body: Uint8Array): Promise<OpenedRequest> {
    const prefix = REQUEST_ID_BYTES + TIMESTAMP_BYTES
    if (body.length < prefix + TAG_BYTES) {
      fail("channel_error", `request is ${body.length} bytes`)
    }
    const id = body.slice(0, REQUEST_ID_BYTES)
    const timestamp = new DataView(body.buffer, body.byteOffset).getBigUint64(REQUEST_ID_BYTES)
    const key = await deriveRequestKey(this.requestSecret, id)
    try {
      const plaintext = await subtle().decrypt(
        {
          name: "AES-GCM",
          iv: frameNonce(0),
          additionalData: requestAad(this.sessionId, id, timestamp),
        },
        key,
        body.subarray(prefix),
      )
      return {
        id,
        timestamp,
        plaintext: new Uint8Array(plaintext),
      }
    } catch (e) {
      throw new C8sVerifyError("channel_error", "request failed authentication (AES-GCM)", {
        cause: e,
      })
    }
  }

  /** Start the response to request `id` under `responseId`, fresh unless a vector pins it. */
  async respond(
    id: Uint8Array,
    responseId = randomBytes(RESPONSE_ID_BYTES),
  ): Promise<ResponseWriter> {
    return new ResponseWriter(
      await deriveResponseKey(this.requestSecret, id, responseId),
      responseAadPrefix(this.sessionId, id, responseId),
      responseId,
    )
  }
}

/**
 * Seals one response as frames and returns the bytes to write: the head,
 * then body frames, then the final frame. Not safe for concurrent use.
 */
export class ResponseWriter {
  private next = 0
  private key?: CryptoKey

  constructor(
    key: CryptoKey,
    private readonly aadPrefix: Uint8Array,
    private readonly responseId: Uint8Array,
  ) {
    this.key = key
  }

  /** Frame 0, after the response ID; `final` when the body is empty. */
  async head(head: Uint8Array, final = false): Promise<Uint8Array> {
    if (this.next !== 0) {
      fail("channel_error", "response head written twice")
    }
    if (head.length > MAX_FRAME_PLAINTEXT) {
      fail("channel_error", `response head of ${head.length} bytes exceeds one frame`)
    }
    return concatBytes(this.responseId, await this.frame(head, final))
  }

  /** Body bytes, as as many frames as they need. */
  async write(body: Uint8Array): Promise<Uint8Array> {
    if (this.next === 0) {
      fail("channel_error", "response body written before its head")
    }
    const frames: Uint8Array[] = []
    for (let i = 0; i < body.length; i += MAX_FRAME_PLAINTEXT) {
      frames.push(await this.frame(body.subarray(i, i + MAX_FRAME_PLAINTEXT), false))
    }
    return concatBytes(...frames)
  }

  /** The final frame, empty, unless the head was final. */
  async finish(): Promise<Uint8Array> {
    if (this.next === 0) {
      fail("channel_error", "response finished before its head")
    }
    return this.key === undefined ? new Uint8Array(0) : this.frame(new Uint8Array(0), true)
  }

  /** Seal the next frame: final || be32(len) || ciphertext. */
  async frame(plaintext: Uint8Array, final: boolean): Promise<Uint8Array> {
    const key = this.key
    if (key === undefined) {
      fail("channel_error", "response frame after the final one")
    }
    const flag = final ? FRAME_FINAL : FRAME_MORE
    const ct = new Uint8Array(
      await subtle().encrypt(
        {
          name: "AES-GCM",
          iv: frameNonce(this.next),
          additionalData: concatBytes(this.aadPrefix, Uint8Array.of(flag)),
        },
        key,
        plaintext,
      ),
    )
    this.next++
    if (final) {
      this.key = undefined
    }
    const header = new Uint8Array(FRAME_HEADER_BYTES)
    header[0] = flag
    new DataView(header.buffer).setUint32(1, ct.length, false)
    return concatBytes(header, ct)
  }
}

/** How far, in holder seconds, a request's timestamp may trail the newest accepted one. */
export const REPLAY_WINDOW_SECONDS = 120n

/** Why {@link ReplayWindow.accept} refuses a request. */
export type ReplayRefusal = "request_replayed" | "replay_window_full"

/**
 * One session's replay state over the holders' timestamps, never the
 * server's clock. It keeps the newest accepted timestamp, high, and the IDs
 * of accepted requests stamped after high - REPLAY_WINDOW_SECONDS:
 *
 *   accepted before and timestamp <= high - window   refuse, request_replayed
 *   ID remembered                                    refuse, request_replayed
 *   IDs left after raising high are at the bound     refuse, replay_window_full
 *   otherwise                                        accept, raise high, forget expired IDs
 *
 * A refusal changes nothing.
 */
export class ReplayWindow {
  private started = false
  private high = 0n
  private readonly ids = new Set<string>()
  private readonly bySecond = new Map<bigint, string[]>()

  /** @param maxIds the most request IDs remembered, at least 1 */
  constructor(private readonly maxIds: number) {
    if (!Number.isInteger(maxIds) || maxIds < 1) {
      throw new RangeError(`replay window bound ${maxIds}, want at least 1`)
    }
  }

  /** The request_replayed refusal accept would give, recording nothing. */
  check(id: Uint8Array, timestamp: bigint): ReplayRefusal | undefined {
    if (this.started && expired(timestamp, this.high)) {
      return "request_replayed"
    }
    return this.ids.has(bytesToHex(id)) ? "request_replayed" : undefined
  }

  /** Record request `id` stamped at `timestamp`, or say why not. */
  accept(id: Uint8Array, timestamp: bigint): ReplayRefusal | undefined {
    const refusal = this.check(id, timestamp)
    if (refusal !== undefined) {
      return refusal
    }
    const high = this.raisedHigh(timestamp)
    if (this.ids.size - this.expiring(high) >= this.maxIds) {
      return "replay_window_full"
    }
    for (const [second, ids] of this.bySecond) {
      if (expired(second, high)) {
        for (const old of ids) {
          this.ids.delete(old)
        }
        this.bySecond.delete(second)
      }
    }
    this.started = true
    this.high = high
    const key = bytesToHex(id)
    this.ids.add(key)
    this.bySecond.set(timestamp, [...(this.bySecond.get(timestamp) ?? []), key])
    return undefined
  }

  /** How many request IDs the window remembers. */
  get size(): number {
    return this.ids.size
  }

  /** How many more IDs accepting a request stamped at `timestamp` would leave. */
  growth(timestamp: bigint): number {
    return 1 - this.expiring(this.raisedHigh(timestamp))
  }

  private raisedHigh(timestamp: bigint): bigint {
    return !this.started || timestamp > this.high ? timestamp : this.high
  }

  private expiring(high: bigint): number {
    let n = 0
    for (const [second, ids] of this.bySecond) {
      if (expired(second, high)) {
        n += ids.length
      }
    }
    return n
  }
}

function expired(timestamp: bigint, high: bigint): boolean {
  return high >= REPLAY_WINDOW_SECONDS && timestamp <= high - REPLAY_WINDOW_SECONDS
}
