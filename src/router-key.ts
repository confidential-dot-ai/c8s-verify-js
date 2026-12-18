// The router key: an X-Wing key a router replica keeps for its lifetime, so
// senders seal requests to it and hold only public values. Its key statement,
// the secrets of one key request, and the key record a verifier hands to
// senders. Must match Go pkg/overenc router_key.go.
//
// This module imports only WebCrypto access, byte helpers and errors, so the
// sender entry point can use it.

import { subtle } from "./crypto-env.js"
import {
  base64UrlToBytes,
  bytesToBase64Url,
  concatBytes,
  strictBase64UrlToBytes,
  utf8ToBytes,
} from "./base64.js"
import { C8sVerifyError, fail } from "./errors.js"

/** A router key ID: the shape of a session ID. */
export const KEY_ID_BYTES = 16
export const KEY_EK_BYTES = 1216
export const KEY_CT_BYTES = 1120
/** The only {@link KeyRecord} format this version reads and writes. */
export const KEY_RECORD_VERSION = 1
/** How long a key record lasts after the handshake unless the caller says otherwise, and at most. */
export const KEY_RECORD_LIFETIME_SECONDS = 60 * 60
/** How far the writer's clock may run ahead of a reader's: a reader refuses a record expiring later than this plus the lifetime from now. */
export const KEY_RECORD_CLOCK_ALLOWANCE_SECONDS = 120
const SIGNATURE_BYTES = 64
const ED25519_KEY_BYTES = 32
/** The most digests of each kind a request names. */
const MAX_DIGESTS = 8
const ROUTE_DIGEST_BYTES = 32
const TRANSCRIPT_BYTES = 48

const STATEMENT_DOMAIN = utf8ToBytes("c8s/router-key/v1")
const INFO_KEY_REQUEST_SECRET = utf8ToBytes("c8s-verify/v2/request-key")
const INFO_EXPORTER = utf8ToBytes("c8s-verify/v1/exporter")
const RECORD_SIGNATURE_DOMAIN = utf8ToBytes("c8s/key-record/v1")

function lengthPrefixed(field: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + field.length)
  new DataView(out.buffer).setUint32(0, field.length, false)
  out.set(field, 4)
  return out
}

/**
 * What the mesh leaf signs to vouch for a router key in the handshake whose
 * transcript hash is `transcriptHash`: SHA-384 over the domain tag, the key
 * ID, the encapsulation key and the transcript hash, each length-prefixed.
 */
export async function routerKeyStatement(
  keyId: Uint8Array,
  ek: Uint8Array,
  transcriptHash: Uint8Array,
): Promise<Uint8Array> {
  if (
    keyId.length !== KEY_ID_BYTES ||
    ek.length !== KEY_EK_BYTES ||
    transcriptHash.length !== TRANSCRIPT_BYTES
  ) {
    fail(
      "key_binding",
      `router key statement takes a ${KEY_ID_BYTES}-byte key ID, a ${KEY_EK_BYTES}-byte key and ` +
        `a ${TRANSCRIPT_BYTES}-byte transcript hash`,
    )
  }
  const encoded = concatBytes(...[STATEMENT_DOMAIN, keyId, ek, transcriptHash].map(lengthPrefixed))
  return new Uint8Array(await subtle().digest("SHA-384", encoded))
}

/**
 * The request secret and exporter of one key request: HKDF-SHA256 over the
 * X-Wing shared secret, salted with the key ID then the ciphertext. The caller
 * erases `sharedSecret` and both outputs.
 */
export async function deriveKeyRequestSecrets(
  sharedSecret: Uint8Array,
  keyId: Uint8Array,
  ct: Uint8Array,
): Promise<{ requestSecret: Uint8Array; exporter: Uint8Array }> {
  if (sharedSecret.length !== 32 || keyId.length !== KEY_ID_BYTES || ct.length !== KEY_CT_BYTES) {
    fail("channel_error", "key request secrets take a 32-byte secret, a key ID and a ciphertext")
  }
  const ikm = await subtle().importKey("raw", sharedSecret, "HKDF", false, ["deriveBits"])
  const salt = concatBytes(keyId, ct)
  const expand = async (info: Uint8Array) =>
    new Uint8Array(
      await subtle().deriveBits(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt,
          info,
        },
        ikm,
        256,
      ),
    )
  return {
    requestSecret: await expand(INFO_KEY_REQUEST_SECRET),
    exporter: await expand(INFO_EXPORTER),
  }
}

/**
 * A router key and the digests a verifier holds it to, as plain JSON for
 * `openSender` of `@confidential.ai/c8s-verify/sender`. It holds no secret,
 * but whoever can change it can point senders at another key: store it where
 * only the verifier writes.
 */
export interface KeyRecord {
  version: typeof KEY_RECORD_VERSION
  /** The key ID, base64url. */
  keyId: string
  /** The X-Wing encapsulation key, base64url. */
  xwingEk: string
  /** Route digests the verifier verified, lowercase hex; every request names them all. */
  routeDigests: string[]
  /** Router digests the verifier verified, lowercase hex (64 hex chars, or `""` for an unstamped leaf when opted in). */
  routerDigests: string[]
  /** Whole Unix seconds from which senders refuse the record. */
  expiresAt: number
  /** Ed25519 signature over the record, base64url; see {@link signKeyRecord}. */
  signature?: string
}

/** Options for {@link parseKeyRecord}. */
export interface ParseKeyRecordOptions {
  /**
   * Accept `""` in `routerDigests`, which names an unstamped router leaf.
   * Default false: unstamped leaves are refused unless explicitly opted in.
   */
  allowUnstampedRouter?: boolean
}

/** A parsed key record. */
export interface ParsedKeyRecord {
  keyId: Uint8Array
  xwingEk: Uint8Array
  routeDigests: Uint8Array[]
  routerDigests: Uint8Array[]
  expiresAt: number
  signature?: Uint8Array
}

const RECORD_FIELDS = ["version", "keyId", "xwingEk", "routeDigests", "routerDigests", "expiresAt"]

/**
 * Validate a key record: its fields, an optional `signature` and no other,
 * each of its type and length. It checks neither expiry nor signature; see
 * {@link verifyKeyRecord}.
 */
export function parseKeyRecord(
  record: unknown,
  options: ParseKeyRecordOptions = {},
): ParsedKeyRecord {
  if (record === null || typeof record !== "object" || Array.isArray(record)) {
    fail("invalid_request", "a key record must be an object")
  }
  const keys = Object.keys(record)
  const unknown = keys.filter((k) => !RECORD_FIELDS.includes(k) && k !== "signature")
  const missing = RECORD_FIELDS.filter((k) => !keys.includes(k))
  if (unknown.length > 0 || missing.length > 0) {
    fail(
      "invalid_request",
      `a key record has the fields ${RECORD_FIELDS.join(", ")}` +
        (missing.length > 0 ? `; missing ${missing.join(", ")}` : "") +
        (unknown.length > 0 ? `; unknown ${unknown.join(", ")}` : ""),
    )
  }
  const r = record as Record<string, unknown>
  if (r.version !== KEY_RECORD_VERSION) {
    fail(
      "invalid_request",
      `key record version ${JSON.stringify(r.version)} is not ${KEY_RECORD_VERSION}`,
    )
  }
  if (typeof r.expiresAt !== "number" || !Number.isSafeInteger(r.expiresAt) || r.expiresAt < 0) {
    fail("invalid_request", "key record expiresAt must be whole Unix seconds")
  }
  const allowUnstamped = options?.allowUnstampedRouter === true
  return {
    keyId: strictBase64Url(r.keyId, KEY_ID_BYTES, "keyId"),
    xwingEk: strictBase64Url(r.xwingEk, KEY_EK_BYTES, "xwingEk"),
    routeDigests: digests(r.routeDigests, "routeDigests", (n) => n === ROUTE_DIGEST_BYTES),
    // An allowlist digest, or the empty digest of an unstamped leaf when opted in.
    routerDigests: digests(
      r.routerDigests,
      "routerDigests",
      allowUnstamped ? (n) => n === 0 || n === 32 : (n) => n === 32,
      !allowUnstamped,
    ),
    expiresAt: r.expiresAt,
    ...(r.signature !== undefined && {
      signature: strictBase64Url(r.signature, SIGNATURE_BYTES, "signature"),
    }),
  }
}

/** Options for {@link verifyKeyRecord}. */
export interface VerifyKeyRecordOptions extends ParseKeyRecordOptions {
  /** The clock, in Unix seconds; default the system clock. */
  now?: () => number
  /**
   * The Ed25519 public key the record must be signed with: 32 raw bytes, or
   * their unpadded base64url. Without it the record is used unsigned, and
   * whoever can write it is trusted.
   */
  recordKey?: Uint8Array | string
}

/**
 * Check what {@link verifyKeyRecord} checks except the signature, which only
 * needs to be present when `recordKey` is set. Returns the clock reading.
 */
export function checkKeyRecord(parsed: ParsedKeyRecord, options: VerifyKeyRecordOptions): number {
  const now = (options.now ?? (() => Date.now() / 1000))()
  if (!Number.isFinite(now)) {
    fail("key_record_denied", "the clock is not a finite number of seconds", {
      details: {
        reason: "clock",
      },
    })
  }
  if (!(now < parsed.expiresAt)) {
    fail("channel_error", "the key record expired: verify the router again", {
      details: {
        ended: "expired",
      },
    })
  }
  if (parsed.expiresAt > now + KEY_RECORD_LIFETIME_SECONDS + KEY_RECORD_CLOCK_ALLOWANCE_SECONDS) {
    fail(
      "key_record_denied",
      `the key record expires more than ${KEY_RECORD_LIFETIME_SECONDS} seconds from now`,
      {
        details: {
          reason: "lifetime",
        },
      },
    )
  }
  if (options.recordKey !== undefined && parsed.signature === undefined) {
    fail("key_record_denied", "the key record is not signed", {
      details: {
        reason: "unsigned",
      },
    })
  }
  return now
}

/**
 * Validate a key record for use, as `openSender` does: its format, that it
 * has not expired and expires at most {@link KEY_RECORD_LIFETIME_SECONDS}
 * (plus {@link KEY_RECORD_CLOCK_ALLOWANCE_SECONDS}) from now, and, with
 * `recordKey`, its signature. Fails with `invalid_request` on the format,
 * `channel_error` on expiry, and `key_record_denied` otherwise.
 */
export async function verifyKeyRecord(
  record: unknown,
  options: VerifyKeyRecordOptions = {},
): Promise<ParsedKeyRecord> {
  const parsed = parseKeyRecord(record, options)
  checkKeyRecord(parsed, options)
  if (options.recordKey !== undefined) {
    await verifyRecordSignature(parsed, options.recordKey)
  }
  return parsed
}

/** Fail with `key_record_denied` unless `parsed` carries a signature by `recordKey`. */
export async function verifyRecordSignature(
  parsed: ParsedKeyRecord,
  recordKey: Uint8Array | string,
): Promise<void> {
  const key = await importRecordKey(recordKey)
  const ok =
    parsed.signature !== undefined &&
    (await subtle().verify(
      {
        name: "Ed25519",
      },
      key,
      parsed.signature,
      recordSignedBytes(parsed),
    ))
  if (!ok) {
    fail("key_record_denied", "the key record's signature does not verify", {
      details: {
        reason: parsed.signature === undefined ? "unsigned" : "signature",
      },
    })
  }
}

async function importRecordKey(recordKey: Uint8Array | string): Promise<CryptoKey> {
  const wrong = (cause?: unknown) =>
    new C8sVerifyError(
      "invalid_request",
      `recordKey must be a ${ED25519_KEY_BYTES}-byte Ed25519 public key, raw or unpadded base64url`,
      { cause },
    )
  let raw: Uint8Array
  try {
    raw = typeof recordKey === "string" ? strictBase64UrlToBytes(recordKey) : recordKey
  } catch (e) {
    throw wrong(e)
  }
  if (!(raw instanceof Uint8Array) || raw.length !== ED25519_KEY_BYTES) {
    throw wrong()
  }
  try {
    return await subtle().importKey(
      "raw",
      raw,
      {
        name: "Ed25519",
      },
      false,
      ["verify"],
    )
  } catch (e) {
    throw wrong(e)
  }
}

/**
 * Sign a key record with an Ed25519 private key (a WebCrypto `CryptoKey`
 * that allows `sign`), for senders opened with `recordKey`. Returns the
 * record with `signature` set; an existing signature is replaced.
 */
export async function signKeyRecord(record: KeyRecord, privateKey: CryptoKey): Promise<KeyRecord> {
  const unsigned = { ...record }
  delete unsigned.signature
  const parsed = parseKeyRecord(unsigned, {
    allowUnstampedRouter: true,
  })
  const signature = await subtle().sign(
    {
      name: "Ed25519",
    },
    privateKey,
    recordSignedBytes(parsed),
  )
  return {
    ...unsigned,
    signature: bytesToBase64Url(new Uint8Array(signature)),
  }
}

/**
 * The bytes a record signature covers: the domain label, then every field
 * in order, each length-prefixed. A digest list is a 4-byte count, then
 * each digest length-prefixed.
 */
export function recordSignedBytes(parsed: ParsedKeyRecord): Uint8Array {
  const version = new Uint8Array(4)
  new DataView(version.buffer).setUint32(0, KEY_RECORD_VERSION, false)
  const expiresAt = new Uint8Array(8)
  new DataView(expiresAt.buffer).setBigUint64(0, BigInt(parsed.expiresAt), false)
  return concatBytes(
    ...[
      RECORD_SIGNATURE_DOMAIN,
      version,
      parsed.keyId,
      parsed.xwingEk,
      digestList(parsed.routeDigests),
      digestList(parsed.routerDigests),
      expiresAt,
    ].map(lengthPrefixed),
  )
}

function digestList(list: Uint8Array[]): Uint8Array {
  const count = new Uint8Array(4)
  new DataView(count.buffer).setUint32(0, list.length, false)
  return concatBytes(count, ...list.map(lengthPrefixed))
}

/** A list of 1 to 8 distinct lowercase hex digests whose byte lengths `size` accepts. */
function digests(
  value: unknown,
  field: string,
  size: (n: number) => boolean,
  refuseEmpty = false,
): Uint8Array[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > MAX_DIGESTS) {
    fail("invalid_request", `key record ${field} must list 1 to ${MAX_DIGESTS} digests`)
  }
  if (new Set(value).size !== value.length) {
    fail("invalid_request", `key record ${field} lists a digest twice`)
  }
  return value.map((hex: unknown, i) => {
    if (refuseEmpty && hex === "") {
      fail(
        "invalid_request",
        `key record ${field}[${i}] is empty (unstamped router leaf): pass { allowUnstampedRouter: true } to accept one`,
      )
    }
    if (typeof hex !== "string" || !/^(?:[0-9a-f]{2})*$/.test(hex) || !size(hex.length / 2)) {
      fail("invalid_request", `key record ${field}[${i}] is not a digest in lowercase hex`)
    }
    return Uint8Array.from(hex.match(/../g) ?? [], (b) => parseInt(b, 16))
  })
}

/** Decode unpadded, canonical base64url of exactly `n` bytes. */
function strictBase64Url(value: unknown, n: number, field: string): Uint8Array {
  if (typeof value !== "string" || value.length !== Math.ceil((n * 4) / 3)) {
    fail("invalid_request", `key record ${field} must be ${n} bytes of unpadded base64url`)
  }
  let bytes: Uint8Array
  try {
    bytes = base64UrlToBytes(value)
  } catch (e) {
    throw new C8sVerifyError("invalid_request", `key record ${field} is not base64url`, {
      cause: e,
    })
  }
  if (bytes.length !== n || bytesToBase64Url(bytes) !== value) {
    fail("invalid_request", `key record ${field} must be ${n} bytes of canonical base64url`)
  }
  return bytes
}
