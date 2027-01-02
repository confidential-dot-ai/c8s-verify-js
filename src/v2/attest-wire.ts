// Request forms and response decoding for the c8s/attest/v2 endpoint, per the
// attestation-spec schemas attest-request.schema.json and attest.schema.json.
// Patterns, enums, limits and $defs names are the schemas'; sizes are in decoded bytes.

import * as z from "zod/mini"

import { bytesToBase64Url } from "../base64.js"
import { readCapped } from "../body.js"
import { parseStrictJson, type JsonValue } from "../strict-json.js"

/** The largest response body read, after content decoding. */
export const MAX_ATTEST_RESPONSE_BYTES = 1 << 20

/** JSON values at any depth; a 1 MiB bundle of signed log entries holds a few thousand. */
const MAX_ATTEST_RESPONSE_VALUES = 1 << 14

/** A response that does not answer its request. */
export class TranscriptMismatchError extends Error {
  readonly code = "ERR_TRANSCRIPT_MISMATCH"
}

// Canonical: the unused low bits of the last character before the padding are zero.
const B64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/][AQgw]==|[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=)?$/
const B64URL = /^(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-][AQgw]|[A-Za-z0-9_-]{2}[AEIMQUYcgkosw048])?$/
const HEX256 = /^[0-9a-f]{64}$/
const HTTPS = /^https:\/\/(?:\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::[0-9]{1,5})?(?:[/?#][^\s\\]*)?$/
const PEM_BLOCK = String.raw`-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/]+\r?\n)*[A-Za-z0-9+/]+={0,2}\r?\n-----END CERTIFICATE-----`
const CERTIFICATE = new RegExp(String.raw`^${PEM_BLOCK}(?:\r?\n)?$`)
const ISSUER_CHAIN = new RegExp(String.raw`^(?:${PEM_BLOCK}(?:\r?\n|$))+$`)

const b64 = z.string().check(z.minLength(4), z.regex(B64))
// Decoded bytes of canonical b64, where "=" only pads.
const b64Bytes = (s: string) => (s.length / 4) * 3 - (s.length - s.replace(/=/g, "").length)
const b64urlChars = (bytes: number) => Math.ceil((bytes * 4) / 3)
const b64url = (min: number, max = min) =>
  z.string().check(z.minLength(b64urlChars(min)), z.maxLength(b64urlChars(max)), z.regex(B64URL))
const token32 = b64url(32)
const xwingKey = b64url(1216)
const signature = b64url(8, 104) // ASN.1 DER ECDSA-SHA384
const hex256 = z.string().check(z.regex(HEX256))
const uint = z.int().check(z.minimum(0))
const positive = uint.check(z.minimum(1))
const certificate = z.string().check(z.regex(CERTIFICATE))
const nonEmpty = z.string().check(z.minLength(1))

const Collateral = z.strictObject({
  url: z.string().check(z.regex(HTTPS)),
  body: b64,
  issuer_chain: z.optional(z.string().check(z.regex(ISSUER_CHAIN))),
})

const urlsUnique = (set: { url: string }[]) => new Set(set.map((c) => c.url)).size === set.length
const collateralSet = (min: number) =>
  z.array(Collateral).check(z.minLength(min), z.maxLength(64), z.refine(urlsUnique))

const TdxAttestation = z.strictObject({
  platform: z.literal("tdx"),
  evidence: z.strictObject({
    quote: b64,
  }),
  collateral: collateralSet(4), // tcb_info, qe_identity, pck_crl and root_ca_crl
})

const SnpAttestation = z.strictObject({
  platform: z.literal("snp"),
  evidence: z.strictObject({
    attestation_report: b64.check(z.refine((s) => b64Bytes(s) === 1184)),
    cert_chain: z.strictObject({
      vcek: b64,
    }),
    event_log: b64.check(z.refine((s) => b64Bytes(s) % 49 === 0)),
  }),
  collateral: collateralSet(1),
})

const Attestation = z.discriminatedUnion("platform", [TdxAttestation, SnpAttestation])

// NUL separates the fields of an event's digest.
const rtlogText = z.string().check(z.refine((s) => !s.includes("\0")))

const RuntimeLog = z.strictObject({
  schema: z.literal("confos-rtlog/v1"),
  events: z.array(
    z.strictObject({
      kind: rtlogText,
      value: rtlogText,
    }),
  ),
})

const Router = z.strictObject({
  attestation: Attestation,
  rtlog: RuntimeLog,
  trust_anchor_b64: b64,
  mesh_leaf_pem: certificate,
  identity_proof: z.strictObject({
    alg: z.literal("ecdsa-sha384"),
    signature,
  }),
})

const TaEvidence = z.strictObject({
  attestation: Attestation,
  rtlog: RuntimeLog,
  trust_anchor_b64: b64,
  mesh_ca_pem: certificate,
  cluster_id: nonEmpty,
  genesis: hex256,
  head: z.strictObject({
    seq: uint,
    hash: hex256,
  }),
  issued_at: uint,
})

const Envelope = z.strictObject({
  body_b64: b64,
  sig_b64: b64,
})

const Cluster = z.strictObject({
  ta_evidence: TaEvidence,
  public_log: z.strictObject({
    entries: z.array(Envelope).check(z.minLength(1)),
  }),
})

const LbBinding = z.strictObject({
  mode: z.literal("lb"),
  front_door_mode: z.enum(["acme", "ta"]),
  serving_leaf_sha256: token32,
})

const PqBinding = z.strictObject({
  mode: z.literal("pq"),
  front_door_mode: z.enum(["acme", "ta", "webpki"]),
  xwing_ek: xwingKey,
  xwing_ct: b64url(1120),
  session_id: b64url(16),
  session_idle_ttl_sec: positive,
  session_max_age_sec: positive,
  router_key: z.optional(
    z.strictObject({
      key_id: nonEmpty,
      xwing_ek: xwingKey,
      proof: signature,
    }),
  ),
})

const AttestBundleSchema = z.strictObject({
  schema: z.literal("c8s/attest/v2"),
  nonce: token32,
  binding: z.discriminatedUnion("mode", [LbBinding, PqBinding]),
  router: Router,
  cluster: Cluster,
})

const LbRequest = z.strictObject({
  mode: z.literal("lb"),
  nonce: token32,
})

const PqRequest = z.strictObject({
  mode: z.literal("pq"),
  nonce: token32,
  xwing_ek: xwingKey,
  want_router_key: z.boolean(),
})

const AttestRequestSchema = z.discriminatedUnion("mode", [LbRequest, PqRequest])

/** A structurally valid bundle: encoded fields stay canonical text; no runtime log role profile is checked. */
export type AttestBundle = z.infer<typeof AttestBundleSchema>

/** The lb query parameters. */
export type LbAttestRequest = z.infer<typeof LbRequest>
/** The pq JSON body. */
export type PqAttestRequest = z.infer<typeof PqRequest>
/** An lb or pq request. */
export type AttestRequest = z.infer<typeof AttestRequestSchema>

export function parseAttestRequest(value: unknown): AttestRequest {
  const parsed = AttestRequestSchema.safeParse(value)
  if (!parsed.success) {
    throw new Error("not a c8s/attest/v2 request")
  }
  return parsed.data
}

/** The lb request for `nonce`: 32 random bytes, drawn fresh for each request. */
export function encodeLbRequest(nonce: Uint8Array): LbAttestRequest {
  return parseAttestRequest({
    mode: "lb",
    nonce: bytesToBase64Url(nonce),
  }) as LbAttestRequest
}

/** The pq request for a fresh 32-byte random nonce and the client's 1216-byte X-Wing key. */
export function encodePqRequest(
  nonce: Uint8Array,
  xwingEk: Uint8Array,
  wantRouterKey: boolean,
): PqAttestRequest {
  return parseAttestRequest({
    mode: "pq",
    nonce: bytesToBase64Url(nonce),
    xwing_ek: bytesToBase64Url(xwingEk),
    want_router_key: wantRouterKey,
  }) as PqAttestRequest
}

/** Read the response to `request` as a bundle that answers it; the caller checks the status. */
export async function decodeAttestResponse(
  res: Response,
  request: AttestRequest,
): Promise<AttestBundle> {
  const expected = parseAttestRequest(request)
  const body = await readCapped(res, MAX_ATTEST_RESPONSE_BYTES)
  if (body === undefined) {
    throw new Error("attest response exceeds 1 MiB")
  }
  const bundle = parseBundle(body)
  matchRequest(bundle, expected)
  return bundle
}

function parseBundle(body: Uint8Array): AttestBundle {
  const parsed = AttestBundleSchema.safeParse(strictJson(body))
  if (!parsed.success) {
    throw new Error("attest response is not a c8s/attest/v2 bundle")
  }
  return parsed.data
}

function strictJson(body: Uint8Array): unknown {
  try {
    return plain(parseStrictJson(body, MAX_ATTEST_RESPONSE_VALUES))
  } catch {
    throw new Error("attest response is not strict JSON within the value limit")
  }
}

function plain(value: JsonValue): unknown {
  switch (value.kind) {
    case "object":
      return Object.fromEntries([...value.members].map(([k, v]) => [k, plain(v)]))
    case "array":
      return value.items.map(plain)
    case "number":
      // Every schema number is a uint; other number text becomes NaN, which no field accepts.
      return /^(?:0|[1-9][0-9]*)$/.test(value.text) ? Number(value.text) : NaN
    default:
      return value.value
  }
}

// Canonical encodings make string equality byte equality.
function matchRequest(bundle: AttestBundle, request: AttestRequest): void {
  if (bundle.nonce !== request.nonce) {
    throw new TranscriptMismatchError("attest response nonce differs from the request")
  }
  if (bundle.binding.mode === "pq" && request.mode === "pq") {
    matchPqBinding(bundle.binding, request)
  } else if (bundle.binding.mode !== request.mode) {
    throw new TranscriptMismatchError("attest response mode differs from the request")
  }
}

function matchPqBinding(binding: z.infer<typeof PqBinding>, request: PqAttestRequest): void {
  if (binding.xwing_ek !== request.xwing_ek) {
    throw new TranscriptMismatchError("attest response client key differs from the request")
  }
  if ((binding.router_key !== undefined) !== request.want_router_key) {
    throw new TranscriptMismatchError("attest response router_key does not follow want_router_key")
  }
}
