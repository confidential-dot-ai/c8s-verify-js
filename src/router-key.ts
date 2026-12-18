// The router key: an X-Wing key a router replica keeps for its lifetime, so
// senders seal requests to it and hold only public values. Its key statement,
// the secrets of one key request, and the key record a verifier hands to
// senders. Must match Go pkg/overenc router_key.go.
//
// This module imports only WebCrypto access, byte helpers and errors, so the
// sender entry point can use it.

import { subtle } from "./crypto-env.js"
import { base64UrlToBytes, bytesToBase64Url, concatBytes, utf8ToBytes } from "./base64.js"
import { C8sVerifyError, fail } from "./errors.js"

/** A router key ID: the shape of a session ID. */
export const KEY_ID_BYTES = 16
export const KEY_EK_BYTES = 1216
export const KEY_CT_BYTES = 1120
/** The only {@link KeyRecord} format this version reads and writes. */
export const KEY_RECORD_VERSION = 1
/** How long a key record lasts after the handshake unless the caller says otherwise. */
export const KEY_RECORD_LIFETIME_SECONDS = 60 * 60
/** The most digests of each kind a request names. */
const MAX_DIGESTS = 8
const ROUTE_DIGEST_BYTES = 32
const TRANSCRIPT_BYTES = 48

const STATEMENT_DOMAIN = utf8ToBytes("c8s/router-key/v1")
const INFO_KEY_REQUEST_SECRET = utf8ToBytes("c8s-verify/v2/request-key")
const INFO_EXPORTER = utf8ToBytes("c8s-verify/v1/exporter")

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
}

const RECORD_FIELDS = ["version", "keyId", "xwingEk", "routeDigests", "routerDigests", "expiresAt"]

/** Validate a key record: its fields and no other, each of its type and length. */
export function parseKeyRecord(
  record: unknown,
  options: ParseKeyRecordOptions = {},
): ParsedKeyRecord {
  if (record === null || typeof record !== "object" || Array.isArray(record)) {
    fail("invalid_request", "a key record must be an object")
  }
  const keys = Object.keys(record)
  const unknown = keys.filter((k) => !RECORD_FIELDS.includes(k))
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
  }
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
