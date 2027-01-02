// Public chain entries of attestation-spec PROTOCOL.md §3: the stored envelope, its
// signature and entry hash, and the typed bodies of schemas/public-entry.schema.json.

import { p256 } from "@noble/curves/nist.js"
import { sha256 } from "@noble/hashes/sha2.js"
import * as z from "zod/mini"

import { base64ToBytes, bytesToBase64, bytesToHex, concatBytes, utf8ToBytes } from "../base64.js"
import { CANONICAL_SHA256_DIGEST } from "../formats.js"
import { parseCanonical } from "../jcs.js"
import { parseStrictJson, type JsonValue } from "../strict-json.js"
import { isHttpsUrl } from "./https-url.js"
import { p256PublicPoint, parseCaKey, parseOperatorKeys } from "./operator-keys.js"

/** The largest stored entry accepted: 2 MiB, the entry cap of the c8s chain service. */
export const MAX_ENTRY_BYTES = 2 << 20

// The most JSON values parseStrictJson builds for an envelope: the object and its two strings.
const ENVELOPE_VALUES = 3
const SIGN_DOMAIN = utf8ToBytes("c8s-public-chain-sign/v2\0")
const ENTRY_DOMAIN = utf8ToBytes("c8s-public-chain-entry/v2\0")
const ZERO_PREV = "0".repeat(64)

const HEX256 = /^[0-9a-f]{64}$/
const HEX384 = /^[0-9a-f]{96}$/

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
const sha256Digest = z.string().check(z.regex(CANONICAL_SHA256_DIGEST))
const hex384 = z.string().check(z.regex(HEX384))
const nonEmpty = z.string().check(z.minLength(1))
// Decoded and checked by parseOperatorKeys or parseCaKey once the schema matches.
const operatorKeys = z.array(z.string()).check(z.minLength(1))

const EnvelopeSchema = z.strictObject({
  body_b64: b64,
  sig_b64: b64,
})

const manifestRef = z.strictObject({
  url: z.string().check(z.refine(isHttpsUrl)),
  sha256: sha256Digest,
})

const tdxBoot = z.strictObject({
  tdx: z.strictObject({
    mrtd: hex384,
    rtmr1: hex384,
    rtmr2: hex384,
  }),
})

const snpBoot = z.strictObject({
  snp: z.strictObject({
    measurement: hex384,
  }),
})

const releaseRefs = {
  c8s_rootfs: sha256Digest,
  boot_ref: manifestRef,
  c8s_ref: manifestRef,
}

// A TA build pins its trust anchor by digest; a node pool carries the anchor itself.
const taBuilds = z
  .array(
    perPlatform({
      ...releaseRefs,
      trust_anchor_sha256: sha256Digest,
    }),
  )
  .check(z.minLength(1), z.refine(areDistinct))

// The spec allows an empty pool list.
const pools = z
  .array(
    perPlatform({
      ...releaseRefs,
      pool: nonEmpty,
      trust_anchor_b64: b64,
    }),
  )
  .check(z.refine(areDistinct))

const nonGenesisFields = {
  v: z.literal(2),
  cluster: nonEmpty,
  seq: z.int().check(z.minimum(1)),
  prev: z.string().check(z.regex(HEX256)),
}

const PublicEntrySchema = z.discriminatedUnion("type", [
  z.strictObject({
    v: z.literal(2),
    cluster: nonEmpty,
    seq: z.literal(0),
    prev: z.literal(ZERO_PREV),
    type: z.literal("genesis"),
    payload: z.strictObject({
      operator_keys: operatorKeys,
      ca_pubkey_pem: z.string(),
      accepted_ta: taBuilds,
      replica_slots: z.union([z.literal(1), z.literal(3), z.literal(5)]),
    }),
  }),
  z.strictObject({
    ...nonGenesisFields,
    type: z.literal("operator_keys"),
    payload: z.strictObject({
      keys: operatorKeys,
    }),
  }),
  z.strictObject({
    ...nonGenesisFields,
    type: z.literal("accepted_ta"),
    payload: z.strictObject({
      builds: taBuilds,
    }),
  }),
  z.strictObject({
    ...nonGenesisFields,
    type: z.literal("nodes"),
    payload: z.strictObject({
      pools,
    }),
  }),
  z.strictObject({
    ...nonGenesisFields,
    type: z.literal("allowlist_digest"),
    payload: z.strictObject({
      sha256: sha256Digest,
      manifest_ref: manifestRef,
    }),
  }),
  z.strictObject({
    ...nonGenesisFields,
    type: z.literal("routes"),
    payload: z.custom<Record<string, unknown>>(isJsonObject),
  }),
])

type EntryDocument = z.infer<typeof PublicEntrySchema>
type DocumentOf<T extends EntryDocument["type"]> = Extract<EntryDocument, { type: T }>

/** A signed public key: its SPKI DER, to compare, and its exact PEM text from the entry. */
export interface PublicKey {
  der: Uint8Array
  pem: string
}

export type GenesisEntry = Omit<DocumentOf<"genesis">, "payload"> & {
  payload: Omit<DocumentOf<"genesis">["payload"], "operator_keys" | "ca_pubkey_pem"> & {
    /** P-256 keys, in signed order. */
    operator_keys: PublicKey[]
    /** A P-256, P-384 or P-521 key. */
    ca_pubkey_pem: PublicKey
  }
}

export type OperatorKeysEntry = Omit<DocumentOf<"operator_keys">, "payload"> & {
  payload: {
    /** P-256 keys, in signed order. */
    keys: PublicKey[]
  }
}

export type RoutesEntry = Omit<DocumentOf<"routes">, "payload"> & {
  /** The canonical bytes of the c8s.routes/v2 document, for parseRoutes. */
  payload: Uint8Array
}

/** A public entry body of one of the six §3 types. */
export type PublicEntry =
  | GenesisEntry
  | OperatorKeysEntry
  | RoutesEntry
  | DocumentOf<"accepted_ta" | "nodes" | "allowlist_digest">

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

/**
 * The typed body of a verified entry. Refuses unknown fields and types, and operator
 * keys that parseOperatorKeys refuses. Error text never quotes the input.
 */
export function parsePublicEntry(body: VerifiedBody): PublicEntry {
  const document = canonicalBody(signedBytes(body))
  const entry = matchSchema(document)
  switch (entry.type) {
    case "genesis":
      return genesisWithKeys(entry)
    case "operator_keys":
      return rotationWithKeys(entry)
    case "routes":
      return routesWithBytes(entry, document)
    default:
      return entry
  }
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

function signedBytes(body: VerifiedBody): Uint8Array {
  const bytes = signedBodies.get(body)
  if (bytes === undefined) {
    throw new Error("entry body did not come from verifyEntry")
  }
  return bytes
}

function matchSchema(document: JsonValue): EntryDocument {
  const entry = plain(document)
  if (!matchesSchema(entry)) {
    throw new Error("entry body does not match the public entry schema")
  }
  return entry
}

// zod can throw RangeError while it collects the issues of a wide document.
function matchesSchema(entry: unknown): entry is EntryDocument {
  try {
    return z.validate(PublicEntrySchema, entry)
  } catch {
    return false
  }
}

function genesisWithKeys(entry: DocumentOf<"genesis">): GenesisEntry {
  const ca = entry.payload.ca_pubkey_pem
  return {
    ...entry,
    payload: {
      ...entry.payload,
      operator_keys: operatorKeysWithText(entry.payload.operator_keys),
      ca_pubkey_pem: {
        der: parseCaKey(ca),
        pem: ca,
      },
    },
  }
}

function rotationWithKeys(entry: DocumentOf<"operator_keys">): OperatorKeysEntry {
  return {
    ...entry,
    payload: {
      keys: operatorKeysWithText(entry.payload.keys),
    },
  }
}

function operatorKeysWithText(pems: string[]): PublicKey[] {
  const ders = parseOperatorKeys(pems)
  return pems.map((pem, i) => ({
    der: ders[i],
    pem,
  }))
}

type JsonObject = Extract<JsonValue, { kind: "object" }>

// INVARIANT: `document` matched the schema, so it and its payload are objects.
// A member of a canonical document is its own canonical text: these are signed bytes.
function routesWithBytes(entry: DocumentOf<"routes">, document: JsonValue): RoutesEntry {
  const payload = (document as JsonObject).members.get("payload") as JsonObject
  return {
    ...entry,
    payload: utf8ToBytes(payload.text),
  }
}

// public-entry.schema.json's platformBoot rule: the boot tuple is the named platform's.
function perPlatform<Fields extends z.core.$ZodLooseShape>(fields: Fields) {
  return z.discriminatedUnion("platform", [
    z.strictObject({
      ...fields,
      platform: z.literal("tdx"),
      boot: tdxBoot,
    }),
    z.strictObject({
      ...fields,
      platform: z.literal("snp"),
      boot: snpBoot,
    }),
  ])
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

// Items come from canonical JSON, whose members are sorted, so equal items print equal text.
function areDistinct(items: unknown[]): boolean {
  return new Set(items.map((item) => JSON.stringify(item))).size === items.length
}

function isJsonObject(value: unknown): boolean {
  return typeof value === "object" && value !== null && !Array.isArray(value)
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
