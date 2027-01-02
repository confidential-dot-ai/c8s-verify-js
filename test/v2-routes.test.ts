// Routes document vectors, copied byte for byte from
// github.com/confidential-dot-ai/attestation-spec test-vectors/routes.json and
// test-vectors/chains-schemas.json at commit 0c56475593261e5c5c97decb8aa2ac47d0c2f415.
// To bump: copy both files from a newer spec commit, then update that commit and SPEC_VECTORS_SHA256.

import { test } from "node:test"
import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { utf8ToBytes } from "../src/base64.js"
import { canonicalize } from "../src/jcs.js"
import { parseStrictJson } from "../src/strict-json.js"
import {
  hostIsServed,
  parseRoutes,
  routesAreCurrent,
  selectRoute,
  type Routes,
} from "../src/v2/routes.js"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const SPEC_VECTORS_SHA256: Record<string, string> = {
  "routes.json": "c3c9e8d8f5a81d22e733067a4cfcbcd4f5c66f7650de2d8ca9a2fdf5169b5551",
  "chains-schemas.json": "82a3f4c253c2d042ad9fc0fc6b2662b559c5a5a05ed4e4aceb6ac40118d75229",
}

interface VectorCase<I, E> {
  name: string
  schema?: string
  input: I
  expected: E
}

interface Request {
  host: string
  path: string
}

interface RoutesInput {
  payload: unknown
  requests: Request[]
  reserved: string[]
}

interface RoutesExpected {
  valid: boolean
  selected: (string | null)[]
}

const sha256Hex = (data: Uint8Array) => createHash("sha256").update(data).digest("hex")

async function readVectors<I, E>(file: string): Promise<VectorCase<I, E>[]> {
  const bytes = await readFile(join(ROOT, "test-vectors", file))
  assert.ok(sha256Hex(bytes) === SPEC_VECTORS_SHA256[file], `${file} is the pinned spec copy`)
  return (JSON.parse(bytes.toString("utf8")) as { cases: VectorCase<I, E>[] }).cases
}

const routeCases = await readVectors<RoutesInput, RoutesExpected>("routes.json")
const schemaCases = (await readVectors<unknown, boolean>("chains-schemas.json")).filter(
  (c) => c.schema === "routes.schema.json",
)

// DOC.not_before in Unix seconds.
const NOT_BEFORE = 1_800_000_000

const DOC = {
  schema: "c8s.routes/v2",
  revision: 1,
  not_before: "2027-01-15T08:00:00Z",
  max_age_seconds: 3600,
  front_door: {
    hostnames: ["api.example.com"],
  },
  routes: [
    route("prefix", "/", "web"),
    route("prefix", "/api", "api"),
    route("exact", "/api/health", "health"),
  ],
}

function route(match: string, path: string, workload: string, host = "api.example.com") {
  return {
    host,
    match,
    path,
    backend: {
      workload,
      port: 8080,
    },
  }
}

function jcs(doc: unknown): Uint8Array {
  return canonicalize(parseStrictJson(utf8ToBytes(JSON.stringify(doc))))
}

function accepts(doc: unknown): boolean {
  try {
    parseRoutes(jcs(doc))
    return true
  } catch {
    return false
  }
}

function changed(field: string, value: unknown): unknown {
  return {
    ...DOC,
    [field]: value,
  }
}

const parsed = (doc: unknown) => parseRoutes(jcs(doc))
const withNotBefore = (notBefore: string) => parsed(changed("not_before", notBefore))
const selected = (routes: Routes, host: string, path: string, reserved?: string[]) =>
  selectRoute(routes, host, path, reserved)?.backend.workload ?? null

test("the routes schema vectors accept exactly the valid documents", () => {
  assert.equal(schemaCases.length, 8)
  for (const c of schemaCases) {
    assert.ok(accepts(c.input) === c.expected, c.name)
  }
})

test("the routes vectors parse and select as the spec expects", () => {
  assert.equal(routeCases.length, 4)
  for (const c of routeCases) {
    assert.ok(accepts(c.input.payload) === c.expected.valid, `${c.name}: valid`)
    if (!c.expected.valid) {
      continue
    }
    const routes = parsed(c.input.payload)
    const got = c.input.requests.map((r) => selected(routes, r.host, r.path, c.input.reserved))
    assert.equal(got.length, c.expected.selected.length)
    got.forEach((workload, i) => assert.ok(workload === c.expected.selected[i], `${c.name}: ${i}`))
  }
})

test("a document is refused unless it is canonical and has only schema fields", () => {
  assert.ok(accepts(DOC))
  assert.throws(() => parseRoutes(utf8ToBytes(JSON.stringify(DOC, null, 1))), /not canonical/)
  assert.ok(!accepts(changed("extra", 1)))
  assert.ok(!accepts(changed("__proto__", {})), "an own __proto__ member")
  const weighted = {
    ...route("exact", "/", "web"),
    weight: 1,
  }
  assert.ok(!accepts(changed("routes", [weighted])))
  assert.ok(!accepts(changed("patterns", [{}])))
  assert.ok(accepts(changed("patterns", [])))
})

test("a document with many invalid values gets the schema error", () => {
  const wide = {
    hostnames: new Array(250_000).fill("A"),
  }
  for (const doc of [changed("routes", new Array(100_000).fill({})), changed("front_door", wide)]) {
    assert.throws(() => parsed(doc), /does not match the c8s.routes\/v2 schema/)
  }
})

test("a document of at most 1 MiB is read", () => {
  const padded = (size: number) => {
    const doc = (path: string) => jcs(changed("routes", [route("prefix", path, "web")]))
    return doc("/" + "x".repeat(size - doc("/").length))
  }
  assert.ok(parseRoutes(padded(2 ** 20)))
  assert.throws(() => parseRoutes(padded(2 ** 20 + 1)), /at most 1 MiB/)
})

test("each field keeps its schema bounds", () => {
  const hosts = (...hostnames: string[]) => changed("front_door", { hostnames })
  const backend = (workload: string) => changed("routes", [route("prefix", "/", workload)])
  const label = (n: number, c: string) => c.repeat(n)
  const longLabel = `${label(64, "a")}.example.com`
  const frontDoorExtra = {
    hostnames: [],
    extra: 1,
  }
  const rows: [string, unknown, boolean][] = [
    ["schema v1", changed("schema", "c8s.routes/v1"), false],
    ["revision 0", changed("revision", 0), false],
    ["revision max", changed("revision", 2 ** 53 - 1), true],
    ["max age 0", changed("max_age_seconds", 0), false],
    ["max age max", changed("max_age_seconds", 2 ** 31 - 1), true],
    ["max age over", changed("max_age_seconds", 2 ** 31), false],
    ["patterns null", changed("patterns", null), false],
    ["front door field", changed("front_door", frontDoorExtra), false],
    ["no hostnames", hosts(), true],
    ["duplicate hostname", hosts("api.example.com", "api.example.com"), false],
    ["upper-case hostname", hosts("API.example.com"), false],
    ["one label", hosts("example"), false],
    ["internal label", hosts("a.svc.example.com"), false],
    ["64-character label", hosts(longLabel), false],
    ["route host label", changed("routes", [route("prefix", "/", "web", longLabel)]), false],
    ["253 characters", hosts([63, 63, 63, 61].map((n) => label(n, "a")).join(".")), true],
    ["254 characters", hosts([63, 63, 63, 62].map((n) => label(n, "a")).join(".")), false],
    ["match", changed("routes", [route("regex", "/", "web")]), false],
    ["workload 63", backend(label(63, "w")), true],
    ["workload 64", backend(label(64, "w")), false],
    ["ip with dot", backend("10.0.0.1."), false],
    ["upper-case internal backend", backend("gateway.SVC"), false],
  ]
  for (const [name, doc, valid] of rows) {
    assert.equal(accepts(doc), valid, name)
  }
})

test("a route path must be its own normalized form", () => {
  assert.ok(accepts(changed("routes", [route("prefix", "/api/v1/", "web")])))
  const paths = ["api", "/a/../b", "/a//b", "/%61", "/a%2Fb", "/a%zz", "/a?b", "/a b", "/a/."]
  for (const path of paths) {
    assert.ok(!accepts(changed("routes", [route("prefix", path, "web")])), path)
  }
})

test("a backend is a workload name and a port, never an address", () => {
  const backend = (workload: string) => changed("routes", [route("prefix", "/", workload)])
  assert.ok(accepts(backend("gateway.v2")))
  assert.ok(!accepts(backend("10.0.0.1")))
  assert.ok(!accepts(backend("gateway.default.svc")))
  assert.ok(!accepts(backend("gateway.local")))
})

test("two routes with one host, match and path are refused", () => {
  const routes = [route("prefix", "/api", "a"), route("exact", "/api", "b")]
  assert.ok(accepts(changed("routes", routes)))
  assert.ok(!accepts(changed("routes", [...routes, route("exact", "/api", "c")])))
  assert.ok(accepts(changed("routes", [...routes, route("exact", "/api", "c", "www.example.com")])))
})

test("the window includes both bounds", () => {
  const routes = parsed(DOC)
  assert.ok(!routesAreCurrent(routes, NOT_BEFORE - 1))
  assert.ok(routesAreCurrent(routes, NOT_BEFORE))
  assert.ok(routesAreCurrent(routes, NOT_BEFORE + 3600))
  assert.ok(!routesAreCurrent(routes, NOT_BEFORE + 3601))
  assert.throws(() => routesAreCurrent(routes, NOT_BEFORE + 0.5), /whole Unix seconds/)
})

test("not_before keeps its offset", () => {
  assert.equal(withNotBefore("2027-01-15T09:30:00+01:30").notBefore, NOT_BEFORE)
})

test("a fraction in not_before starts the window at the next second", () => {
  assert.ok(routesAreCurrent(withNotBefore("2027-01-15T08:00:00.000Z"), NOT_BEFORE))
  const routes = withNotBefore("2027-01-15T08:00:00.000000001Z")
  assert.ok(!routesAreCurrent(routes, NOT_BEFORE))
  assert.ok(routesAreCurrent(routes, NOT_BEFORE + 1))
  assert.ok(routesAreCurrent(routes, NOT_BEFORE + 3600))
  assert.ok(!routesAreCurrent(routes, NOT_BEFORE + 3601))
  assert.ok(!accepts(changed("not_before", "2027-01-15T08:00:00.0000000001Z")))
})

test("not_before must be a calendar date and second 60 a leap second", () => {
  assert.ok(!accepts(changed("not_before", "2027-02-29T00:00:00Z")))
  assert.ok(accepts(changed("not_before", "2028-02-29T00:00:00Z")))
  const leap = withNotBefore("2016-12-31T23:59:60Z")
  assert.equal(leap.notBefore, withNotBefore("2017-01-01T00:00:00Z").notBefore)
  assert.ok(accepts(changed("not_before", "2017-01-01T00:59:60+01:00")))
  assert.ok(accepts(changed("not_before", "2015-06-30T23:59:60Z")))
  assert.ok(!accepts(changed("not_before", "2016-12-30T23:59:60Z")))
  assert.ok(!accepts(changed("not_before", "2016-12-31T23:58:60Z")))
})

test("only a front-door hostname is served", () => {
  const routes = parsed(DOC)
  assert.ok(hostIsServed(routes, "api.example.com"))
  assert.ok(hostIsServed(routes, "API.example.com:443"))
  assert.ok(!hostIsServed(routes, "www.example.com"))
})

test("exact routes win, then the longest whole-segment prefix", () => {
  const routes = parsed(DOC)
  assert.equal(selected(routes, "api.example.com", "/api/health"), "health")
  assert.equal(selected(routes, "api.example.com", "/api/health/x"), "api")
  assert.equal(selected(routes, "api.example.com", "/api"), "api")
  assert.equal(selected(routes, "api.example.com", "/apis"), "web")
  assert.equal(selected(routes, "API.example.com:443", "/api/x"), "api")
  assert.equal(selected(routes, "www.example.com", "/api"), null)
})

test("reserved paths and paths that do not normalize select no route", () => {
  const routes = parsed(DOC)
  assert.equal(selected(routes, "api.example.com", "/.well-known/c8s/attest"), null)
  assert.equal(selected(routes, "api.example.com", "/.well-known/%63%38s/attest"), null)
  assert.equal(selected(routes, "api.example.com", "/healthz"), null)
  assert.equal(selected(routes, "api.example.com", "/x/../.well-known/c8s/"), null)
  assert.equal(selected(routes, "api.example.com", "/api//x"), null)
  assert.equal(selected(routes, "api.example.com", "/api/%2Fx"), null)
  assert.equal(selected(routes, "api.example.com", "/api/x/../y"), "api")
})
