// The Worker example's refresher decisions (examples/cloudflare-worker/refresh.ts)
// against in-memory KV and a stub router.

import { test } from "node:test"
import assert from "node:assert/strict"

import { MAX_PUBLICATION_BYTES, refresh } from "../examples/cloudflare-worker/refresh.js"
import {
  KEY_KEY,
  RETIRED_KEY,
  SIGNAL_KEY,
  type KeyRecord,
} from "../examples/cloudflare-worker/key-store.js"

const NOW = 1_800_000_000
const DIGEST = "ab".repeat(32)
const OLD = "01".repeat(32)

const record = (): KeyRecord => ({
  version: 1,
  keyId: "k1",
  xwingEk: "ek",
  routeDigests: [OLD],
  routerDigests: [""],
  expiresAt: NOW + 3600,
})

/** The record a handshake verifies. */
const fresh = (): KeyRecord => ({
  ...record(),
  keyId: "k2",
  expiresAt: NOW + 7200,
})

/** A refresher over KV holding `values`, whose router publishes `publication`. */
function refresher(values: Record<string, unknown>, publication?: () => Response) {
  const kv = new Map(
    Object.entries(values).map(([k, v]) => [k, typeof v === "string" ? v : JSON.stringify(v)]),
  )
  const calls = {
    handshakes: 0,
    fetched: [] as string[],
    inits: [] as (RequestInit | undefined)[],
  }
  const r = {
    upstream: "https://lb.test/",
    fetch: ((input: string, init?: RequestInit) => {
      calls.fetched.push(input)
      calls.inits.push(init)
      return Promise.resolve(
        publication?.() ??
          new Response(null, {
            status: 404,
          }),
      )
    }) as typeof fetch,
    get: (key: string) => Promise.resolve(kv.get(key)),
    delete: (key: string) => {
      kv.delete(key)
      return Promise.resolve()
    },
    store: (rec: KeyRecord) => {
      kv.set(KEY_KEY, JSON.stringify(rec))
      return Promise.resolve()
    },
    handshake: () => {
      calls.handshakes++
      return Promise.resolve(fresh())
    },
    verifyRoutes: (publication: Uint8Array) =>
      Promise.resolve({
        routeDigest: new TextDecoder().decode(publication),
      }),
    now: () => NOW + 60,
  }
  const stored = () => JSON.parse(kv.get(KEY_KEY) ?? "null") as KeyRecord | null
  return { r, kv, calls, stored }
}

const signal = (code: string, extra: Record<string, unknown> = {}) => ({
  keyId: "k1",
  expiresAt: NOW + 3600,
  code,
  ...extra,
})
const routeSignal = () =>
  signal("route_digest_changed", {
    routeDigest: DIGEST,
  })

test("refresh adds a verified route digest to the record without a handshake", async () => {
  const { r, kv, calls, stored } = refresher(
    {
      [KEY_KEY]: record(),
      [SIGNAL_KEY]: routeSignal(),
    },
    () => new Response(DIGEST),
  )
  assert.equal(await refresh(r), "updated")
  assert.deepEqual(stored(), {
    ...record(),
    routeDigests: [OLD, DIGEST],
  })
  assert.equal(calls.handshakes, 0)
  assert.deepEqual(calls.fetched, ["https://lb.test/.well-known/c8s/routes"])
  assert.equal(calls.inits[0]?.redirect, "manual")
  assert.ok(calls.inits[0]?.signal instanceof AbortSignal)
  assert.equal(kv.has(SIGNAL_KEY), false)
})

test("refresh keeps the newest route digests a record can hold", async () => {
  const full = Array.from(
    {
      length: 8,
    },
    (_, i) => i.toString(16).padStart(64, "0"),
  )
  const { r, stored } = refresher(
    {
      [KEY_KEY]: {
        ...record(),
        routeDigests: full,
      },
      [SIGNAL_KEY]: routeSignal(),
    },
    () => new Response(DIGEST),
  )
  assert.equal(await refresh(r), "updated")
  assert.deepEqual(stored()?.routeDigests, [...full.slice(1), DIGEST])
})

test("refresh runs a handshake for a route digest the publication does not carry", async () => {
  const { r, calls, stored } = refresher(
    {
      [KEY_KEY]: record(),
      [SIGNAL_KEY]: routeSignal(),
    },
    () => new Response("cd".repeat(32)),
  )
  assert.equal(await refresh(r), "handshake")
  assert.equal(calls.handshakes, 1)
  assert.deepEqual(stored(), fresh())
})

test("refresh stops reading a publication over the limit", async () => {
  let pulled = 0
  const chunk = new Uint8Array(1 << 20)
  const { r, stored } = refresher(
    {
      [KEY_KEY]: record(),
      [SIGNAL_KEY]: routeSignal(),
    },
    () =>
      new Response(
        new ReadableStream<Uint8Array>({
          pull: (c) => {
            pulled++
            c.enqueue(chunk)
          },
        }),
      ),
  )
  assert.equal(await refresh(r), "handshake")
  assert.ok(pulled <= MAX_PUBLICATION_BYTES / chunk.length + 2, `${pulled} chunks read`)
  assert.deepEqual(stored(), fresh())
})

test("refresh runs a handshake on a router digest change", async () => {
  const { r, calls } = refresher({
    [KEY_KEY]: record(),
    [SIGNAL_KEY]: signal("router_digest_changed", {
      taCertPem: "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
    }),
  })
  assert.equal(await refresh(r), "handshake")
  assert.deepEqual(calls.fetched, [])
})

test("refresh replaces an unreadable record with a handshake", async () => {
  for (const value of [
    "{not json",
    // A shared session record, as an earlier refresher stored it.
    {
      session: {
        sessionId: "s1",
        establishedAt: NOW,
      },
    },
    {
      ...record(),
      routeDigests: "ab",
    },
    {
      ...record(),
      expiresAt: "soon",
    },
  ]) {
    const { r, calls, stored } = refresher({
      [KEY_KEY]: value,
    })
    assert.equal(await refresh(r), "handshake", JSON.stringify(value))
    assert.equal(calls.handshakes, 1)
    assert.deepEqual(stored(), fresh())
  }
})

test("refresh drops a stale or unreadable signal and keeps a live record", async () => {
  for (const stale of [
    {
      ...routeSignal(),
      keyId: "k0",
    },
    // Same key, an earlier record of it.
    {
      ...routeSignal(),
      expiresAt: NOW,
    },
    "{not json",
    {
      code: "sender_ended",
    },
  ]) {
    for (const key of [SIGNAL_KEY, RETIRED_KEY]) {
      const { r, kv, calls, stored } = refresher({
        [KEY_KEY]: record(),
        [key]: stale,
      })
      assert.equal(await refresh(r), "kept", JSON.stringify(stale))
      assert.equal(calls.handshakes, 0)
      assert.equal(kv.has(key), false)
      assert.deepEqual(stored(), record())
    }
  }
})

test("refresh runs a handshake once the record is retired or due for rotation", async () => {
  for (const code of ["sender_ended", "record_invalid"]) {
    const retired = refresher({
      [KEY_KEY]: record(),
      [RETIRED_KEY]: signal(code),
    })
    assert.equal(await refresh(retired.r), "handshake")
    assert.deepEqual(retired.stored(), fresh())
    assert.equal(retired.kv.has(RETIRED_KEY), false)
  }
  const due = refresher({
    [KEY_KEY]: record(),
  })
  due.r.now = () => NOW + 3600 - 12 * 60
  assert.equal(await refresh(due.r), "handshake")
  const early = refresher({
    [KEY_KEY]: record(),
  })
  early.r.now = () => NOW + 3600 - 12 * 60 - 1
  assert.equal(await refresh(early.r), "kept")
})

test("a retired record stays, with its signal, when the new handshake fails", async () => {
  const { r, kv, stored } = refresher({
    [KEY_KEY]: record(),
    [RETIRED_KEY]: signal("sender_ended"),
  })
  r.handshake = () => Promise.reject(new Error("router down"))
  await assert.rejects(refresh(r), /router down/)
  assert.deepEqual(stored(), record())
  assert.equal(kv.has(RETIRED_KEY), true)
})

test("a retired record gets a handshake even with a route digest signal pending", async () => {
  const { r, kv, calls, stored } = refresher(
    {
      [KEY_KEY]: record(),
      [RETIRED_KEY]: signal("sender_ended"),
      [SIGNAL_KEY]: routeSignal(),
    },
    () => new Response(DIGEST),
  )
  assert.equal(await refresh(r), "handshake")
  assert.deepEqual(calls.fetched, [])
  assert.deepEqual(stored(), fresh())
  assert.equal(kv.has(RETIRED_KEY), false)
  assert.equal(kv.has(SIGNAL_KEY), false)
})
