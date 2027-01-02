// Route documents of attestation-spec PROTOCOL.md §3 (schemas/routes.schema.json,
// c8s.routes/v2): parsing, the signed time window and route selection.

import * as z from "zod/mini"

import { parseCanonical } from "../jcs.js"
import { canonicalHost, normalizePath, prefixMatches } from "../routes.js"
import type { JsonValue } from "../strict-json.js"
import { parseTimestamp, type Timestamp } from "../timestamp.js"

const MAX_ROUTES_BYTES = 1 << 20

/** The reserved paths of PROTOCOL.md §3: a request at or under one selects no route. */
export const RESERVED_PATHS: readonly string[] = [
  "/allowlist",
  "/.well-known/c8s/",
  "/.well-known/acme-challenge/",
  "/v1/discovery",
  "/.well-known/ta-cert.pem",
  "/.well-known/mesh-ca.pem",
  "/readyz",
  "/healthz",
]

// The patterns of schemas/routes.schema.json, and allowlist.schema.json for WORKLOAD_NAME.
const PUBLIC_HOST =
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/
const INTERNAL_NAME = /[.](?:svc|local(?:host)?|internal)(?:[.]|$)/i
// Any dotted quad of digits. PUBLIC_HOST never matches one: its last label starts with a letter.
const IPV4_LIKE = /^[0-9]+(?:[.][0-9]+){3}[.]?$/
const WORKLOAD_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/

const publicHost = z.string().check(
  z.maxLength(253),
  z.regex(PUBLIC_HOST),
  z.refine((host) => !INTERNAL_NAME.test(host)),
)

const workload = z.string().check(
  z.regex(WORKLOAD_NAME),
  z.refine((name) => !INTERNAL_NAME.test(name) && !IPV4_LIKE.test(name)),
)

const RouteSchema = z.strictObject({
  host: publicHost,
  match: z.enum(["exact", "prefix"]),
  path: z.string().check(z.refine((path) => normalizePath(path) === path)),
  backend: z.strictObject({
    workload,
    port: z.int().check(z.minimum(1), z.maximum(65535)),
  }),
})

const RoutesSchema = z.strictObject({
  schema: z.literal("c8s.routes/v2"),
  revision: z.int().check(z.minimum(1)),
  not_before: z.string(),
  max_age_seconds: z.int().check(z.minimum(1), z.maximum(2 ** 31 - 1)),
  front_door: z.strictObject({
    hostnames: z.array(publicHost).check(z.refine(areDistinct)),
  }),
  routes: z.array(RouteSchema).check(z.refine(haveDistinctTriples)),
  // PROTOCOL.md §3 allows `patterns` only as an empty list.
  patterns: z.optional(z.array(z.unknown()).check(z.maxLength(0))),
})

/** One route: requests to `host`, lower case without a port, whose path matches `path` go to `backend`. */
export type Route = z.infer<typeof RouteSchema>

/**
 * A parsed routes document. `notBefore` and `notAfter` are the first and last
 * whole Unix seconds of its signed window: a fraction in `not_before` moves
 * `notBefore` up to the next second, and `notAfter` is the whole seconds of
 * `not_before` plus `max_age_seconds`.
 */
export interface Routes {
  revision: number
  notBefore: number
  notAfter: number
  hostnames: string[]
  routes: Route[]
}

/**
 * Parse `raw`, the canonical bytes of a routes entry payload, as a c8s.routes/v2
 * document: canonical JSON of at most 1 MiB that matches the schema, with route
 * paths in normalized form and no two routes of one host, match and path.
 * Error text never quotes the input.
 */
export function parseRoutes(raw: Uint8Array): Routes {
  const doc = plain(canonicalDocument(raw))
  if (!matchesSchema(doc)) {
    throw new Error("routes document does not match the c8s.routes/v2 schema")
  }
  const start = notBeforeOf(doc.not_before)
  return {
    revision: doc.revision,
    notBefore: start.nanos > 0 ? start.seconds + 1 : start.seconds,
    notAfter: start.seconds + doc.max_age_seconds,
    hostnames: doc.front_door.hostnames,
    routes: doc.routes,
  }
}

/** Whether `not_before <= evalTime <= not_before + max_age_seconds`. Throws unless `evalTime` is whole Unix seconds. */
export function routesAreCurrent(routes: Routes, evalTime: number): boolean {
  if (!Number.isSafeInteger(evalTime)) {
    throw new Error("evaluation time must be whole Unix seconds")
  }
  return routes.notBefore <= evalTime && evalTime <= routes.notAfter
}

/** Whether `host`, which may carry a port, is one of the document's front-door hostnames. */
export function hostIsServed(routes: Routes, host: string): boolean {
  return routes.hostnames.includes(canonicalHost(host))
}

/**
 * The route for a request to `host`, which may carry a port, at `path`, the
 * raw request path without its query. Undefined when the path does not
 * normalize, lies at or under a `reserved` path, or no route matches. The
 * spec vectors pass their own `reserved` list.
 */
export function selectRoute(
  routes: Routes,
  host: string,
  path: string,
  reserved: readonly string[] = RESERVED_PATHS,
): Route | undefined {
  const normalized = normalizePath(path)
  if (normalized === undefined || reserved.some((r) => prefixMatches(r, normalized))) {
    return undefined
  }
  const requestHost = canonicalHost(host)
  const onHost = routes.routes.filter((r) => r.host === requestHost)
  const exact = onHost.find((r) => r.match === "exact" && r.path === normalized)
  return exact ?? longestPrefixRoute(onHost, normalized)
}

// INVARIANT: prefix paths of one host are distinct, so at most one matching route is longest.
function longestPrefixRoute(routes: Route[], path: string): Route | undefined {
  let longest: Route | undefined
  for (const r of routes) {
    if (r.match !== "prefix" || !prefixMatches(r.path, path)) {
      continue
    }
    if (longest === undefined || r.path.length > longest.path.length) {
      longest = r
    }
  }
  return longest
}

function canonicalDocument(raw: Uint8Array): JsonValue {
  try {
    return parseCanonical(raw, MAX_ROUTES_BYTES)
  } catch {
    throw new Error("routes document is not canonical JSON of at most 1 MiB")
  }
}

function matchesSchema(doc: unknown): doc is z.infer<typeof RoutesSchema> {
  try {
    return z.validate(RoutesSchema, doc)
  } catch {
    return false
  }
}

function notBeforeOf(text: string): Timestamp {
  try {
    return parseTimestamp(text)
  } catch {
    throw new Error("routes not_before is not a valid timestamp")
  }
}

function haveDistinctTriples(routes: Route[]): boolean {
  return areDistinct(routes.map((r) => [r.host, r.match, r.path]))
}

function areDistinct(items: unknown[]): boolean {
  return new Set(items.map((item) => JSON.stringify(item))).size === items.length
}

// parseCanonical admits only integers from 0 to 2^53-1, so Number is exact.
function plain(value: JsonValue): unknown {
  switch (value.kind) {
    case "object":
      return Object.fromEntries([...value.members].map(([k, v]) => [k, plain(v)]))
    case "array":
      return value.items.map(plain)
    case "number":
      return Number(value.text)
    default:
      return value.value
  }
}
