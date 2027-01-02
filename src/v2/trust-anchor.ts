// Trust anchors: the c8s-trust-anchor/v1 document a node boots with, per attestation-spec
// schemas/trust-anchor.schema.json. The node records the anchor's SHA-256 in its runtime
// log as event `trust-anchor`, so the digest here is that event's value.

import { sha256 } from "@noble/hashes/sha2.js"
import * as z from "zod/mini"

import { bytesToHex } from "../base64.js"
import { CANONICAL_SHA256_DIGEST } from "../formats.js"
import { parseCanonical } from "../jcs.js"
import type { JsonValue } from "../strict-json.js"
import { isHttpsUrl } from "./https-url.js"
import { parseOperatorKeys } from "./operator-keys.js"

/** The largest anchor accepted: the spec's size limit for `trust-anchor.json`. */
export const MAX_TRUST_ANCHOR_BYTES = 64 * 1024

const HEX256 = /^[0-9a-f]{64}$/

const nonEmptyNulFreeText = z.string().check(
  z.minLength(1),
  z.refine((s) => !s.includes("\0")),
)

const anchorFields = {
  schema: z.literal("c8s-trust-anchor/v1"),
  cluster_id: nonEmptyNulFreeText,
  operator_identity: z.optional(z.string().check(z.refine(isHttpsUrl))),
  operator_keys: z.array(z.string()).check(z.minLength(1)),
}

const TaAnchor = z.strictObject({
  ...anchorFields,
  role: z.literal("ta"),
  ta: z.strictObject({
    replica_slots: z.union([z.literal(1), z.literal(3), z.literal(5)]),
    kms_tls_spki_sha256: z.optional(z.string().check(z.regex(CANONICAL_SHA256_DIGEST))),
  }),
})

const WorkerAnchor = z.strictObject({
  ...anchorFields,
  role: z.literal("worker"),
  worker: z.strictObject({
    pool: nonEmptyNulFreeText,
    ta_genesis: z.string().check(z.regex(HEX256)),
    front_door_mode: z.enum(["ta", "acme", "webpki", "none"]),
    nvidia_gpu_models: z.optional(
      z.array(nonEmptyNulFreeText).check(z.refine((m) => new Set(m).size === m.length)),
    ),
  }),
})

const AnchorDocument = z.discriminatedUnion("role", [TaAnchor, WorkerAnchor])
type AnchorDocument = z.infer<typeof AnchorDocument>

type WithDerOperatorKeys<T> = Omit<T, "operator_keys"> & {
  /** P-256 SPKI DER, in document order. */
  operator_keys: Uint8Array[]
}

/** The anchor of a TA node. */
export type TaTrustAnchor = WithDerOperatorKeys<z.infer<typeof TaAnchor>>

/** The anchor of a worker node. */
export type WorkerTrustAnchor = WithDerOperatorKeys<z.infer<typeof WorkerAnchor>>

export type TrustAnchor = TaTrustAnchor | WorkerTrustAnchor

export interface ParsedTrustAnchor {
  anchor: TrustAnchor
  /** `sha256:` and the lowercase hex SHA-256 of the exact input bytes. */
  digest: string
}

/**
 * Parse the anchor bytes a node booted with. Refuses input over
 * {@link MAX_TRUST_ANCHOR_BYTES}, input that is not its own RFC 8785 form, a schema
 * mismatch, and operator keys that `parseOperatorKeys` refuses. Error text never
 * quotes the input.
 */
export function parseTrustAnchor(raw: Uint8Array): ParsedTrustAnchor {
  const document = matchSchema(canonicalDocument(raw))
  return {
    anchor: withDerOperatorKeys(document),
    digest: `sha256:${bytesToHex(sha256(raw))}`,
  }
}

function canonicalDocument(raw: Uint8Array): JsonValue {
  if (raw.length > MAX_TRUST_ANCHOR_BYTES) {
    throw new Error("trust anchor is over 64 KiB")
  }
  try {
    return parseCanonical(raw, MAX_TRUST_ANCHOR_BYTES)
  } catch {
    throw new Error("trust anchor is not canonical JSON")
  }
}

function matchSchema(document: JsonValue): AnchorDocument {
  const parsed = AnchorDocument.safeParse(plain(document))
  if (!parsed.success) {
    throw new Error("trust anchor does not match its schema")
  }
  return parsed.data
}

function withDerOperatorKeys(document: AnchorDocument): TrustAnchor {
  return {
    ...document,
    operator_keys: parseOperatorKeys(document.operator_keys),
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
