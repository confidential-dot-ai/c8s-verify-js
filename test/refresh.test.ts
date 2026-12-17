// The Worker example's refresher decisions (examples/cloudflare-worker/refresh.ts)
// against in-memory KV and a stub router.

import { test } from "node:test"
import assert from "node:assert/strict"

import { MAX_PUBLICATION_BYTES, refresh } from "../examples/cloudflare-worker/refresh.js"
import {
  RETIRED_KEY,
  SESSION_KEY,
  SIGNAL_KEY,
  type SessionRecord,
} from "../examples/cloudflare-worker/session-record.js"

const NOW = 1_800_000_000
const DIGEST = "ab".repeat(32)

const record = (): SessionRecord => ({
  session: {
    sessionId: "s1",
    establishedAt: NOW,
    followDigests: true,
  },
})

/** A refresher over KV holding `values`, whose router publishes `publication`. */
function refresher(values: Record<string, unknown>, publication?: () => Response) {
  const kv = new Map(
    Object.entries(values).map(([k, v]) => [k, typeof v === "string" ? v : JSON.stringify(v)]),
  )
  const calls = {
    handshakes: 0,
    stored: [] as SessionRecord[],
    fetched: [] as string[],
  }
  const r = {
    upstream: "https://lb.test/",
    fetch: ((input: string) => {
      calls.fetched.push(input)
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
    store: (rec: SessionRecord) => {
      calls.stored.push(rec)
      return Promise.resolve()
    },
    handshake: () => {
      calls.handshakes++
      return Promise.resolve()
    },
    verifyRoutes: (publication: Uint8Array) =>
      Promise.resolve({
        routeDigest: new TextDecoder().decode(publication),
      }),
    now: () => NOW + 60,
  }
  return { r, kv, calls }
}

const routeSignal = (sessionId = "s1") => ({
  sessionId,
  code: "route_digest_changed",
  routeDigest: DIGEST,
})

test("refresh publishes a verified route digest and keeps the session", async () => {
  const { r, kv, calls } = refresher(
    {
      [SESSION_KEY]: record(),
      [SIGNAL_KEY]: routeSignal(),
    },
    () => new Response(DIGEST),
  )
  assert.equal(await refresh(r), "updated")
  assert.deepEqual(calls.stored, [
    {
      ...record(),
      expect: {
        route: [DIGEST],
      },
    },
  ])
  assert.equal(calls.handshakes, 0)
  assert.deepEqual(calls.fetched, ["https://lb.test/.well-known/c8s/routes"])
  assert.equal(kv.has(SIGNAL_KEY), false)
})

test("refresh runs a handshake for a strict session's route digest change, unverified", async () => {
  const strict = record()
  delete strict.session.followDigests
  const { r, calls } = refresher(
    {
      [SESSION_KEY]: strict,
      [SIGNAL_KEY]: routeSignal(),
    },
    () => new Response(DIGEST),
  )
  assert.equal(await refresh(r), "handshake")
  assert.deepEqual(calls.stored, [])
  assert.deepEqual(calls.fetched, [])
})

test("refresh replaces a record whose followDigests is not a boolean", async () => {
  const { r, calls } = refresher({
    [SESSION_KEY]: {
      session: {
        ...record().session,
        followDigests: "true",
      },
    },
    [SIGNAL_KEY]: routeSignal(),
  })
  assert.equal(await refresh(r), "handshake")
  assert.deepEqual(calls.fetched, [])
})

test("refresh runs a handshake for a route digest the publication does not carry", async () => {
  const { r, calls } = refresher(
    {
      [SESSION_KEY]: record(),
      [SIGNAL_KEY]: routeSignal(),
    },
    () => new Response("cd".repeat(32)),
  )
  assert.equal(await refresh(r), "handshake")
  assert.deepEqual(calls.stored, [])
})

test("refresh stops reading a publication over the limit", async () => {
  let pulled = 0
  const chunk = new Uint8Array(1 << 20)
  const { r, calls } = refresher(
    {
      [SESSION_KEY]: record(),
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
  assert.deepEqual(calls.stored, [])
})

test("refresh runs a handshake on a router digest change", async () => {
  const { r, calls } = refresher({
    [SESSION_KEY]: record(),
    [SIGNAL_KEY]: {
      sessionId: "s1",
      code: "router_digest_changed",
      taCertPem: "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
    },
  })
  assert.equal(await refresh(r), "handshake")
  assert.deepEqual(calls.stored, [])
  assert.deepEqual(calls.fetched, [])
})

test("refresh replaces an unreadable record with a handshake", async () => {
  for (const value of [
    "{not json",
    // A bare shared session, as an earlier refresher stored it.
    {
      version: 1,
      sessionId: "s1",
      requestSecret: "x",
      establishedAt: NOW,
    },
    {
      session: {
        sessionId: 1,
        establishedAt: NOW,
      },
    },
  ]) {
    const { r, calls } = refresher({
      [SESSION_KEY]: value,
    })
    assert.equal(await refresh(r), "handshake", JSON.stringify(value))
    assert.equal(calls.handshakes, 1)
  }
})

test("refresh drops a stale or unreadable signal and keeps a live session", async () => {
  for (const signal of [
    routeSignal("s0"),
    "{not json",
    {
      code: "session_ended",
    },
  ]) {
    const { r, kv, calls } = refresher({
      [SESSION_KEY]: record(),
      [SIGNAL_KEY]: signal,
    })
    assert.equal(await refresh(r), "kept", JSON.stringify(signal))
    assert.equal(calls.handshakes, 0)
    assert.equal(kv.has(SIGNAL_KEY), false)
  }
})

test("refresh runs a handshake once the session is retired or due for rotation", async () => {
  const retired = refresher({
    [SESSION_KEY]: record(),
    [RETIRED_KEY]: {
      sessionId: "s1",
      code: "session_ended",
    },
  })
  assert.equal(await refresh(retired.r), "handshake")
  const due = refresher({
    [SESSION_KEY]: record(),
  })
  due.r.now = () => NOW + 0.8 * 5 * 60 * 60
  assert.equal(await refresh(due.r), "handshake")
})

test("refresh erases a retired session even when the new handshake fails", async () => {
  const { r, kv } = refresher({
    [SESSION_KEY]: record(),
    [RETIRED_KEY]: {
      sessionId: "s1",
      code: "session_ended",
    },
  })
  r.handshake = () => Promise.reject(new Error("router down"))
  await assert.rejects(refresh(r), /router down/)
  assert.equal(kv.has(SESSION_KEY), false)
})

test("a retired session gets a handshake even with a route digest signal pending", async () => {
  const { r, kv, calls } = refresher(
    {
      [SESSION_KEY]: record(),
      [RETIRED_KEY]: {
        sessionId: "s1",
        code: "session_ended",
      },
      [SIGNAL_KEY]: routeSignal(),
    },
    () => new Response(DIGEST),
  )
  assert.equal(await refresh(r), "handshake")
  assert.deepEqual(calls.stored, [])
  assert.equal(kv.has(RETIRED_KEY), false)
  assert.equal(kv.has(SIGNAL_KEY), false)
})

test("refresh replaces a session the Worker cannot open", async () => {
  const { r, kv, calls } = refresher({
    [SESSION_KEY]: record(),
    [RETIRED_KEY]: {
      sessionId: "s1",
      code: "session_invalid",
    },
  })
  assert.equal(await refresh(r), "handshake")
  assert.equal(calls.handshakes, 1)
  assert.equal(kv.has(SESSION_KEY), false)
  assert.equal(kv.has(RETIRED_KEY), false)
})
