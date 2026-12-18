// The router's end of the attest-pq tunnel, record layer v2: open a sealed
// request, refuse it under the replay and clock rules, and seal the framed
// response or refusal. The mock router and the tests use it; the package does
// not export it. Must match Go pkg/overenc tunnel.go, envelope.go and
// replay.go.

import { randomBytes, subtle } from "./crypto-env.js"
import { bytesToHex, concatBytes } from "./base64.js"
import { C8sVerifyError, fail } from "./errors.js"
import {
  decodeRequest,
  encodeRefusal,
  type Refusal,
  type TunnelRequestEnvelope,
} from "./envelope.js"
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
  importRequestSecret,
  responseAadPrefix,
} from "./tunnel.js"
import { KEY_CT_BYTES, KEY_ID_BYTES, deriveKeyRequestSecrets } from "./router-key.js"
import { xwingDecapsulate, xwingKeyPairFromSeed } from "./xwing.js"

const MAX_FRAME_PLAINTEXT = MAX_FRAME_CIPHERTEXT - TAG_BYTES

/** An authenticated tunnel request, not yet checked against replay. */
export interface OpenedRequest {
  id: Uint8Array
  timestamp: bigint
  plaintext: Uint8Array
}

/** What {@link TunnelServer.accept} makes of a request body. */
export type Admission =
  /** Not authenticated: answer `status` with the JSON error envelope of `code`. */
  | { unsealed: { status: number; code: string } }
  /** Authenticated and refused: answer 200 with `refused`, a whole sealed response. */
  | { refused: Uint8Array; refusal: Refusal }
  /** Accepted: answer through `writer`. */
  | { request: TunnelRequestEnvelope; opened: OpenedRequest; writer: ResponseWriter }

export interface TunnelServerOptions {
  /** The service clock, in Unix seconds. */
  now?: () => number
  /** The most request IDs the replay window remembers. */
  maxIds?: number
  /** A replay window shared with other servers, in place of one of its own. */
  replay?: ReplayWindow
  /** What the replay window keeps for a request; default its request ID. */
  replayId?: (opened: OpenedRequest) => Uint8Array
  /** Refuse a request that names no route digest or no router digest, as a key request. */
  requireExpect?: boolean
}

/** The server end of one session. Not safe for concurrent use across an await of accept. */
export class TunnelServer {
  private readonly sessionId: Uint8Array
  private readonly now: () => number
  private readonly replayId: (opened: OpenedRequest) => Uint8Array
  private readonly requireExpect: boolean
  readonly replay: ReplayWindow

  /** @param requestSecret the request secret as an HKDF key */
  constructor(
    sessionId: Uint8Array,
    private readonly requestSecret: CryptoKey,
    opts: TunnelServerOptions = {},
  ) {
    if (sessionId.length !== SESSION_ID_BYTES) {
      fail("channel_error", `session id must be ${SESSION_ID_BYTES} bytes, got ${sessionId.length}`)
    }
    this.sessionId = sessionId.slice()
    this.now = opts.now ?? (() => Date.now() / 1000)
    this.replay = opts.replay ?? new ReplayWindow(opts.maxIds ?? 4096)
    this.replayId = opts.replayId ?? ((opened) => opened.id)
    this.requireExpect = opts.requireExpect === true
  }

  /**
   * Apply the router's rules to a request body in order: authenticate it,
   * decode its envelope, then the replay window and the clock rule.
   */
  async accept(body: Uint8Array, responseId?: Uint8Array): Promise<Admission> {
    let opened: OpenedRequest
    try {
      opened = await this.openRequest(body)
    } catch {
      return {
        unsealed: {
          status: 400,
          code: "channel_error",
        },
      }
    }
    const refuse = async (refusal: Refusal): Promise<Admission> => ({
      refused: await (await this.respond(opened, responseId)).refuse(refusal),
      refusal,
    })
    let request: TunnelRequestEnvelope
    try {
      request = decodeRequest(opened.plaintext)
    } catch {
      return refuse({
        status: 400,
        code: "channel_error",
      })
    }
    if (
      this.requireExpect &&
      (request.expect?.route === undefined || request.expect.router === undefined)
    ) {
      return refuse({
        status: 400,
        code: "channel_error",
      })
    }
    const now = BigInt(Math.max(0, Math.floor(this.now())))
    switch (this.replay.accept(this.replayId(opened), opened.timestamp, now)) {
      case undefined:
        return {
          request,
          opened,
          writer: await this.respond(opened, responseId),
        }
      case "request_replayed":
        return refuse({
          status: 400,
          code: "request_replayed",
        })
      case "request_expired":
        return refuse({
          status: 400,
          code: "request_expired",
        })
      case "clock_skew":
        return refuse({
          status: 400,
          code: "clock_skew",
          time: Number(now),
        })
      case "replay_window_full":
        return refuse({
          status: 503,
          code: "tunnel_busy",
        })
    }
  }

  /** Authenticate and decrypt a request body. */
  async openRequest(body: Uint8Array): Promise<OpenedRequest> {
    const prefix = REQUEST_ID_BYTES + TIMESTAMP_BYTES
    if (body.length < prefix + TAG_BYTES) {
      fail("channel_error", `request is ${body.length} bytes`)
    }
    const id = body.slice(0, REQUEST_ID_BYTES)
    const timestamp = new DataView(body.buffer, body.byteOffset).getBigUint64(REQUEST_ID_BYTES)
    const key = await deriveRequestKey(this.requestSecret, id, timestamp)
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

  /** Start the response to `req` under `responseId`, fresh unless a vector pins it. */
  async respond(
    req: OpenedRequest,
    responseId = randomBytes(RESPONSE_ID_BYTES),
  ): Promise<ResponseWriter> {
    return new ResponseWriter(
      await deriveResponseKey(this.requestSecret, req.id, req.timestamp, responseId),
      responseAadPrefix(this.sessionId, req.id, responseId),
      responseId,
    )
  }
}

/** What {@link RouterKeyServer.accept} makes of a key request body. */
export type KeyAdmission =
  | { unsealed: { status: number; code: string } }
  | (Exclude<Admission, { unsealed: unknown }> & { exporter: Uint8Array })

/**
 * The router's end of a router key: it opens key requests and keeps the one
 * replay window all senders share. Not safe for concurrent use across an
 * await of accept.
 */
export class RouterKeyServer {
  readonly keyId: Uint8Array
  readonly replay: ReplayWindow
  private readonly now: () => number

  private constructor(
    keyId: Uint8Array,
    readonly ek: Uint8Array,
    private readonly seed: Uint8Array,
    opts: Pick<TunnelServerOptions, "now" | "maxIds">,
  ) {
    this.keyId = new Uint8Array(keyId)
    this.now = opts.now ?? (() => Date.now() / 1000)
    this.replay = new ReplayWindow(opts.maxIds ?? 4096, true)
  }

  /** A router key named `keyId` from its 32-byte X-Wing seed. */
  static async fromSeed(
    keyId: Uint8Array,
    seed: Uint8Array,
    opts: Pick<TunnelServerOptions, "now" | "maxIds"> = {},
  ): Promise<RouterKeyServer> {
    if (keyId.length !== KEY_ID_BYTES) {
      fail("channel_error", `key id must be ${KEY_ID_BYTES} bytes, got ${keyId.length}`)
    }
    const { ek } = await xwingKeyPairFromSeed(seed)
    // new Uint8Array copies: a Buffer's slice() shares its memory.
    return new RouterKeyServer(keyId, ek, new Uint8Array(seed), opts)
  }

  /**
   * Apply the router's rules to a key request body in order: decapsulate and
   * authenticate it, decode its envelope, which must name both kinds of
   * digest, then the key's replay window and the clock rules.
   */
  async accept(body: Uint8Array, responseId?: Uint8Array): Promise<KeyAdmission> {
    const unsealed = {
      unsealed: {
        status: 400,
        code: "channel_error",
      },
    }
    if (body.length < KEY_CT_BYTES + REQUEST_ID_BYTES + TIMESTAMP_BYTES + TAG_BYTES) {
      return unsealed
    }
    const ct = body.slice(0, KEY_CT_BYTES)
    let secrets: Awaited<ReturnType<typeof deriveKeyRequestSecrets>>
    try {
      const sharedSecret = await xwingDecapsulate(
        {
          ek: this.ek,
          secretKey: new Uint8Array(this.seed),
        },
        ct,
      )
      secrets = await deriveKeyRequestSecrets(sharedSecret, this.keyId, ct)
      sharedSecret.fill(0)
    } catch {
      return unsealed
    }
    const replayId = await keyReplayId(
      ct,
      body.subarray(KEY_CT_BYTES, KEY_CT_BYTES + REQUEST_ID_BYTES),
    )
    const server = new TunnelServer(this.keyId, await importRequestSecret(secrets.requestSecret), {
      now: this.now,
      replay: this.replay,
      replayId: () => replayId,
      requireExpect: true,
    })
    secrets.requestSecret.fill(0)
    const admission = await server.accept(body.subarray(KEY_CT_BYTES), responseId)
    if ("unsealed" in admission) {
      return admission
    }
    return {
      ...admission,
      exporter: secrets.exporter,
    }
  }
}

/**
 * What a router key's replay window keeps for a request: the first 16 bytes
 * of SHA-256 over the ciphertext then the request ID, so a party that copies
 * another sender's request ID cannot get that sender's request refused.
 */
export async function keyReplayId(ct: Uint8Array, requestId: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle().digest("SHA-256", concatBytes(ct, requestId))).slice(
    0,
    REQUEST_ID_BYTES,
  )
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

  /** The whole response as a refusal: a final frame 0. */
  refuse(refusal: Refusal): Promise<Uint8Array> {
    return this.head(encodeRefusal(refusal), true)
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
/** How far a request's timestamp may lead the service clock. */
export const MAX_CLOCK_AHEAD_SECONDS = 60n

/** Why {@link ReplayWindow.accept} refuses a request. */
export type ReplayRefusal =
  | "request_replayed"
  | "request_expired"
  | "clock_skew"
  | "replay_window_full"

/**
 * One session's replay state. It keeps the newest accepted timestamp, high,
 * and the IDs of accepted requests stamped after high - REPLAY_WINDOW_SECONDS.
 * The first rule that applies decides:
 *
 *   ID remembered                                   refuse, request_replayed
 *   accepted before and timestamp <= high - window  refuse, request_expired
 *   clock floor and timestamp <= now - window       refuse, request_expired
 *   timestamp > now + MAX_CLOCK_AHEAD_SECONDS       refuse, clock_skew
 *   IDs left after raising high are at the bound    refuse, replay_window_full
 *   otherwise                                       accept, raise high, forget expired IDs
 *
 * The service clock, now, is used for the third and fourth rules only; the
 * third applies to a router key's window alone, since no session lifetime
 * bounds how late a key request arrives. A refusal changes nothing.
 */
export class ReplayWindow {
  private started = false
  private high = 0n
  private readonly ids = new Set<string>()
  private readonly bySecond = new Map<bigint, string[]>()

  /**
   * @param maxIds the most request IDs remembered, at least 1
   * @param clockFloor refuse timestamps the whole window behind the service clock
   */
  constructor(
    private readonly maxIds: number,
    private readonly clockFloor = false,
  ) {
    if (!Number.isInteger(maxIds) || maxIds < 1) {
      throw new RangeError(`replay window bound ${maxIds}, want at least 1`)
    }
  }

  /** Record request `id` stamped at `timestamp`, or say why not. `now` is the service clock. */
  accept(id: Uint8Array, timestamp: bigint, now: bigint): ReplayRefusal | undefined {
    const key = bytesToHex(id)
    if (this.ids.has(key)) {
      return "request_replayed"
    }
    if (this.started && expired(timestamp, this.high)) {
      return "request_expired"
    }
    if (this.clockFloor && expired(timestamp, now)) {
      return "request_expired"
    }
    if (timestamp > now + MAX_CLOCK_AHEAD_SECONDS) {
      return "clock_skew"
    }
    const high = !this.started || timestamp > this.high ? timestamp : this.high
    let remaining = this.ids.size
    for (const [second, ids] of this.bySecond) {
      if (expired(second, high)) {
        remaining -= ids.length
      }
    }
    if (remaining >= this.maxIds) {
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
    this.ids.add(key)
    this.bySecond.set(timestamp, [...(this.bySecond.get(timestamp) ?? []), key])
    return undefined
  }

  /** How many request IDs the window remembers. */
  get size(): number {
    return this.ids.size
  }
}

function expired(timestamp: bigint, high: bigint): boolean {
  return high >= REPLAY_WINDOW_SECONDS && timestamp <= high - REPLAY_WINDOW_SECONDS
}
