// Public chain entries of attestation-spec PROTOCOL.md §3: the stored envelope, its
// signature and its entry hash.

import { p256 } from "@noble/curves/nist.js"
import { sha256 } from "@noble/hashes/sha2.js"
import * as z from "zod/mini"

import { base64ToBytes, bytesToBase64, bytesToHex, concatBytes, utf8ToBytes } from "../base64.js"
import { parseCanonical } from "../jcs.js"
import { parseStrictJson, type JsonValue } from "../strict-json.js"
import { p256PublicPoint } from "./operator-keys.js"

/** The largest stored entry accepted: 2 MiB, the entry cap of the c8s chain service. */
export const MAX_ENTRY_BYTES = 2 << 20

// The most JSON values parseStrictJson builds for an envelope: the object and its two strings.
const ENVELOPE_VALUES = 3
const SIGN_DOMAIN = utf8ToBytes("c8s-public-chain-sign/v2\0")
const ENTRY_DOMAIN = utf8ToBytes("c8s-public-chain-entry/v2\0")

/** A stored entry: the exact body bytes and the DER signature over them. */
export interface Envelope {
  readonly body: Uint8Array
  readonly signature: Uint8Array
}

declare const verified: unique symbol

/** An entry body whose signature verified. Only {@link verifyEntry} makes one. */
export interface VerifiedBody {
  readonly [verified]: true
}

// INVARIANT: only verifiedBody adds entries, each a fresh body with the bytes it verified.
const signedBodies = new WeakMap<VerifiedBody, Uint8Array>()

/** A verified entry and its identity, the lowercase hex entry hash. */
export interface VerifiedEntry {
  body: VerifiedBody
  entryHash: string
}

const b64 = z.string().check(z.refine(isCanonicalBase64))

const EnvelopeSchema = z.strictObject({
  body_b64: b64,
  sig_b64: b64,
})

/**
 * Read the stored form of an entry: canonical JSON with exactly `body_b64` and
 * `sig_b64`, both canonical padded base64. Only {@link verifyEntry} parses the body.
 */
export function readEnvelope(stored: Uint8Array): Envelope {
  const wire = EnvelopeSchema.safeParse(plain(envelopeDocument(stored)))
  if (!wire.success) {
    throw new Error("entry envelope does not match its schema")
  }
  return {
    body: base64ToBytes(wire.data.body_b64),
    signature: base64ToBytes(wire.data.sig_b64),
  }
}

/**
 * Verify that one of `keys` (P-256 SPKI DER) signed the entry, then that its
 * body is canonical JSON with `v: 2`. Error text never quotes the input.
 */
export function verifyEntry(envelope: Envelope, keys: Uint8Array[]): VerifiedEntry {
  const points = keys.map(p256PublicPoint)
  // A copy, so a later change to the caller's buffer cannot change the verified bytes.
  const body = new Uint8Array(envelope.body)
  const digest = sha256(concatBytes(SIGN_DOMAIN, body))
  if (!points.some((point) => signedBy(point, digest, envelope.signature))) {
    throw new Error("entry signature does not verify under any key")
  }
  // INVARIANT: this is the first parse of the body, and it follows the signature check.
  requireVersion2(body)
  return {
    body: verifiedBody(body),
    entryHash: bytesToHex(sha256(concatBytes(ENTRY_DOMAIN, body))),
  }
}

function verifiedBody(bytes: Uint8Array): VerifiedBody {
  const body = Object.freeze({}) as VerifiedBody
  signedBodies.set(body, bytes)
  return body
}

// `digest` is already the SHA-256, hence no prehash. Strict DER, and a high S accepted,
// as Go's ecdsa.VerifyASN1 does.
function signedBy(point: Uint8Array, digest: Uint8Array, signature: Uint8Array): boolean {
  try {
    return p256.verify(signature, digest, point, {
      prehash: false,
      lowS: false,
      format: "der",
    })
  } catch {
    return false
  }
}

function requireVersion2(body: Uint8Array): void {
  const document = canonicalBody(body)
  const v = document.kind === "object" ? document.members.get("v") : undefined
  if (v?.kind !== "number" || v.text !== "2") {
    throw new Error("entry body is not format version 2")
  }
}

// INVARIANT: at most 3 JSON values are built before the signature verifies.
function envelopeDocument(stored: Uint8Array): JsonValue {
  if (stored.length > MAX_ENTRY_BYTES) {
    throw new Error("entry envelope exceeds 2 MiB")
  }
  try {
    parseStrictJson(stored, ENVELOPE_VALUES)
    return parseCanonical(stored, MAX_ENTRY_BYTES)
  } catch {
    throw new Error("entry envelope is not canonical JSON of two strings")
  }
}

function canonicalBody(body: Uint8Array): JsonValue {
  try {
    return parseCanonical(body, MAX_ENTRY_BYTES)
  } catch {
    throw new Error("entry body is not canonical JSON of at most 2 MiB")
  }
}

// At least 4 characters, so an empty body or signature is refused.
function isCanonicalBase64(text: string): boolean {
  try {
    return text.length >= 4 && bytesToBase64(base64ToBytes(text)) === text
  } catch {
    return false
  }
}

// parseCanonical admits only integers from 0 to 2^53 - 1, so Number is exact.
function plain(value: JsonValue): unknown {
  switch (value.kind) {
    case "object":
      return Object.fromEntries([...value.members].map(([k, v]) => [k, plain(v)]))
    case "array":
      return value.items.map(plain)
    case "number":
      return Number(value.text)
    case "string":
    case "literal":
      return value.value
  }
}
