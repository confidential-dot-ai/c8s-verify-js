// Shared sessions: Session.share() and the holder entry point against a stub
// router built on the server end of the tunnel.

import { test, type TestContext } from "node:test"
import assert from "node:assert/strict"

import { Session } from "../src/index.js"
import { Holder, openHolder, type HolderOptions, type SharedSession } from "../src/holder.js"
import { base64UrlToBytes, bytesToBase64Url, utf8ToBytes } from "../src/base64.js"
import { cborEncode } from "../src/cbor.js"
import { C8sVerifyError } from "../src/errors.js"
import { deriveSession } from "../src/keyagreement.js"
import type { Refusal } from "../src/envelope.js"
import { TunnelServer } from "../src/tunnel-server.js"
import type { AttestationResult } from "../src/verify.js"

const NOW = 1_800_000_000
const MAX_AGE = 5 * 60 * 60

/** An outer error the stub router answers instead of a tunnel response. */
interface Outer {
  status: number
  code: string
}

interface Router {
  /** Paths of the requests the router opened, in order. */
  paths: string[]
  /** Set to answer every later request with this outer error. */
  fail?: Outer
  /** Set to refuse every later request it accepts with this sealed refusal. */
  refuse?: Refusal
  /** The expected digests of the requests the router opened, in order. */
  expects: unknown[]
  fetch: typeof fetch
}

/** A stub router for one session that echoes each request's path. */
function router(sessionId: Uint8Array, requestSecret: CryptoKey, clock: { now: number }): Router {
  const server = new TunnelServer(sessionId, requestSecret, {
    now: () => clock.now,
  })
  const r: Router = {
    paths: [],
    expects: [],
    fetch: async (_input, init) => {
      const admission = await server.accept(init?.body as Uint8Array)
      if ("unsealed" in admission) {
        return Response.json(
          {
            error: admission.unsealed.code,
          },
          {
            status: admission.unsealed.status,
          },
        )
      }
      if ("refused" in admission) {
        return new Response(admission.refused)
      }
      const { path, expect } = admission.request
      r.paths.push(path)
      r.expects.push(expect)
      if (r.fail !== undefined) {
        return Response.json(
          {
            error: r.fail.code,
            message: "stub",
          },
          {
            status: r.fail.status,
          },
        )
      }
      const writer = admission.writer
      if (r.refuse !== undefined) {
        return new Response(await writer.refuse(r.refuse))
      }
      return new Response(
        new Blob([
          await writer.head(
            cborEncode({
              status: 200,
              headers: [],
            }),
          ),
          await writer.write(utf8ToBytes(path)),
          await writer.finish(),
        ]).stream(),
      )
    },
  }
  return r
}

interface Setup {
  session: Session
  router: Router
  clock: { now: number }
  /** The raw request secret the session keeps for share(). */
  raw?: Uint8Array
}

async function setup(
  shareable = true,
  lifetimes: { maxAgeSeconds?: number; idleTtlSeconds?: number; followDigests?: boolean } = {},
): Promise<Setup> {
  const sessionId = crypto.getRandomValues(new Uint8Array(16))
  const { requestSecret, exporter, rawRequestSecret } = await deriveSession(
    crypto.getRandomValues(new Uint8Array(32)),
    new Uint8Array(48).fill(0x33),
    shareable,
    lifetimes.followDigests,
  )
  const clock = {
    now: NOW,
  }
  const r = router(sessionId, requestSecret, clock)
  const session = new Session({
    baseUrl: "https://lb.test",
    prefix: "/.well-known/c8s",
    fetch: r.fetch,
    sessionId,
    requestSecret,
    exporter,
    attestation: {} as AttestationResult,
    establishedAt: NOW,
    now: () => clock.now,
    shareableSecret: rawRequestSecret,
    ...lifetimes,
  })
  return {
    session,
    router: r,
    clock,
    raw: rawRequestSecret,
  }
}

function holderOptions(s: Setup, extra: Partial<HolderOptions> = {}): HolderOptions {
  return {
    baseUrl: "https://lb.test/",
    fetch: s.router.fetch,
    now: () => s.clock.now,
    ...extra,
  }
}

const isError = (code: string) => (e: unknown) => e instanceof C8sVerifyError && e.code === code

test("a shared session reopens as a holder that reaches the same router", async () => {
  const s = await setup()
  const shared = s.session.share()
  assert.deepEqual(Object.keys(shared).sort(), [
    "establishedAt",
    "maxAgeSeconds",
    "requestSecret",
    "sessionId",
    "version",
  ])
  assert.equal(shared.maxAgeSeconds, MAX_AGE)
  assert.equal(shared.version, 1)
  assert.equal(shared.sessionId, s.session.sessionId)
  assert.equal(shared.establishedAt, NOW)
  assert.equal(base64UrlToBytes(shared.requestSecret).length, 32)
  assert.ok(!JSON.stringify(shared).includes(bytesToBase64Url(s.session.exporter)))

  const holder = await openHolder(JSON.parse(JSON.stringify(shared)), holderOptions(s))
  assert.ok(holder instanceof Holder)
  assert.equal(holder.sessionId, s.session.sessionId)
  assert.equal(await (await holder.fetch("/from-holder")).text(), "/from-holder")
  assert.equal(await (await s.session.fetch("/from-client")).text(), "/from-client")
  assert.deepEqual(s.router.paths, ["/from-holder", "/from-client"])
})

test("share() and openHolder carry the session kind", async () => {
  for (const followDigests of [false, true]) {
    const s = await setup(true, {
      followDigests,
    })
    assert.equal(s.session.followDigests, followDigests)
    const shared = s.session.share()
    assert.equal(shared.followDigests, followDigests ? true : undefined)
    assert.equal("followDigests" in shared, followDigests)
    const holder = await openHolder(JSON.parse(JSON.stringify(shared)), holderOptions(s))
    assert.equal(holder.followDigests, followDigests)
    assert.equal(await (await holder.fetch("/held")).text(), "/held")
    if (followDigests) {
      holder.expect = {
        route: [new Uint8Array(32)],
      }
      await (await holder.fetch("/named")).text()
      assert.deepEqual(s.router.expects.at(-1), {
        route: [new Uint8Array(32)],
      })
    }
    const strict = await openHolder(
      {
        ...shared,
        followDigests: false,
      },
      holderOptions(s),
    )
    assert.equal(strict.followDigests, false)
  }
})

for (const refusal of [
  {
    status: 503,
    code: "route_digest_changed",
    routeDigest: new Uint8Array(32).fill(0xab),
  },
  {
    status: 503,
    code: "router_digest_changed",
    taCertPem: "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
  },
] satisfies Refusal[]) {
  test(`a strict holder ends on a sealed ${refusal.code} and refuses expect`, async () => {
    const s = await setup()
    const holder = await openHolder(s.session.share(), holderOptions(s))
    assert.equal(holder.followDigests, false)
    const expect = {
      route: [new Uint8Array(32)],
    }
    assert.throws(() => (holder.expect = expect), isError("invalid_request"))
    await assert.rejects(holder.fetch("/named", { expect }), isError("invalid_request"))
    await assert.rejects(holder.prepare("/named", { expect }), isError("invalid_request"))
    assert.deepEqual(s.router.paths, [])

    s.router.refuse = refusal
    await assert.rejects(
      holder.fetch("/refused"),
      (e: unknown) =>
        isError("channel_error")(e) &&
        (e as C8sVerifyError).details.sealed === true &&
        (e as C8sVerifyError).details.code === refusal.code &&
        (e as C8sVerifyError).message.includes("the session ended"),
    )
    assert.equal(holder.ended, refusal.code)
    s.router.refuse = undefined
    await assert.rejects(holder.fetch("/after"), isError("channel_error"))
    assert.deepEqual(s.router.paths, ["/refused"])
    // Other holders of the session learn it from the router, not from this one.
    assert.equal(s.session.ended, undefined)
  })
}

test("two holders send concurrently on one session", async () => {
  const s = await setup()
  const shared = s.session.share()
  const [a, b] = await Promise.all([
    openHolder(shared, holderOptions(s)),
    openHolder(shared, holderOptions(s)),
  ])
  const paths = Array.from(
    {
      length: 8,
    },
    (_, i) => `/${i % 2 === 0 ? "a" : "b"}/${i}`,
  )
  const bodies = await Promise.all(
    paths.map(async (path, i) => (await (i % 2 === 0 ? a : b).fetch(path)).text()),
  )
  assert.deepEqual(bodies, paths)
  assert.equal(s.router.paths.length, paths.length)
})

test("share() carries the bundle's lifetimes and the holder applies them", async () => {
  const s = await setup(true, {
    maxAgeSeconds: 600,
    idleTtlSeconds: 300,
  })
  const shared = s.session.share()
  assert.equal(shared.maxAgeSeconds, 600)
  assert.equal(shared.idleTtlSeconds, 300)
  const holder = await openHolder(shared, holderOptions(s))
  assert.equal(holder.maxAgeSeconds, 600)
  assert.equal(holder.idleTtlSeconds, 300)
  s.clock.now = NOW + 599
  assert.equal(await (await holder.fetch("/late")).text(), "/late")
  s.clock.now = NOW + 600
  await assert.rejects(holder.fetch("/expired"), isError("channel_error"))
  assert.equal(holder.ended, "expired")
})

test("a bundle maximum age above 5 hours gives the session, its share and its holder a 5-hour deadline", async () => {
  const s = await setup(true, {
    maxAgeSeconds: 10 * 60 * 60,
  })
  assert.equal(s.session.maxAgeSeconds, MAX_AGE)
  const shared = s.session.share()
  assert.equal(shared.maxAgeSeconds, MAX_AGE)
  const holder = await openHolder(shared, holderOptions(s))
  assert.equal(holder.maxAgeSeconds, MAX_AGE)
  s.clock.now = NOW + MAX_AGE
  assert.equal(s.session.ended, "expired")
  assert.equal(holder.ended, "expired")
})

test("a holder caps the shared maximum age at 5 hours and lets the option shorten it", async () => {
  const s = await setup()
  const shared = {
    ...s.session.share(),
    maxAgeSeconds: 7 * 24 * 60 * 60,
  }
  assert.equal((await openHolder(shared, holderOptions(s))).maxAgeSeconds, MAX_AGE)
  assert.equal(
    (
      await openHolder(
        shared,
        holderOptions(s, {
          maxAgeSeconds: 60,
        }),
      )
    ).maxAgeSeconds,
    60,
  )
  assert.equal(
    (
      await openHolder(
        {
          ...shared,
          maxAgeSeconds: 600,
        },
        holderOptions(s, {
          maxAgeSeconds: 6000,
        }),
      )
    ).maxAgeSeconds,
    600,
  )
})

test("a holder accepts a shared object without lifetimes", async () => {
  const s = await setup()
  const shared: Partial<SharedSession> = s.session.share()
  delete shared.maxAgeSeconds
  const holder = await openHolder(shared, holderOptions(s))
  assert.equal(holder.maxAgeSeconds, MAX_AGE)
  assert.equal(holder.idleTtlSeconds, undefined)
  const capped = await openHolder(
    shared,
    holderOptions(s, {
      maxAgeSeconds: 2 * MAX_AGE,
    }),
  )
  assert.equal(capped.maxAgeSeconds, MAX_AGE)
})

test("a holder ends the session 5 hours after the handshake whatever the object and the option state", async () => {
  const s = await setup()
  const holder = await openHolder(
    {
      ...s.session.share(),
      maxAgeSeconds: 24 * 60 * 60,
    },
    holderOptions(s, {
      maxAgeSeconds: 24 * 60 * 60,
    }),
  )
  s.clock.now = NOW + MAX_AGE
  await assert.rejects(holder.fetch("/late"), isError("channel_error"))
  assert.equal(holder.ended, "expired")
})

test("a following holder surfaces sealed refusals with their details and names expected digests", async () => {
  const s = await setup(true, {
    followDigests: true,
  })
  const holder = await openHolder(s.session.share(), holderOptions(s))
  const applied = new Uint8Array(32).fill(0xab)
  s.router.refuse = {
    status: 503,
    code: "route_digest_changed",
    routeDigest: applied,
  }
  await assert.rejects(
    holder.fetch("/refused"),
    (e: unknown) =>
      isError("channel_error")(e) &&
      (e as C8sVerifyError).details.sealed === true &&
      (e as C8sVerifyError).details.status === 503 &&
      (e as C8sVerifyError).details.code === "route_digest_changed" &&
      Buffer.from((e as C8sVerifyError).details.routeDigest as Uint8Array).equals(applied),
  )
  assert.equal(holder.ended, undefined)

  s.router.refuse = undefined
  holder.expect = {
    route: [applied],
    router: [new Uint8Array(0)],
  }
  assert.deepEqual(holder.expect, {
    route: [applied],
    router: [new Uint8Array(0)],
  })
  await (await holder.fetch("/named")).text()
  assert.deepEqual(s.router.expects.at(-1), {
    route: [applied],
    router: [new Uint8Array(0)],
  })
  assert.throws(() => {
    holder.expect = {
      route: [new Uint8Array(31)],
    }
  }, isError("invalid_request"))
})

test("a holder's prepared request sends the same bytes and runs once", async () => {
  const s = await setup()
  const holder = await openHolder(s.session.share(), holderOptions(s))
  const prepared = await holder.prepare("/once", {
    method: "POST",
    body: "x",
  })
  assert.equal(prepared.timestamp, NOW)
  assert.equal(await (await prepared.send()).text(), "/once")
  await assert.rejects(
    prepared.send(),
    (e: unknown) =>
      isError("channel_error")(e) &&
      (e as C8sVerifyError).details.sealed === true &&
      (e as C8sVerifyError).details.code === "request_replayed",
  )
  assert.deepEqual(s.router.paths, ["/once"])
  assert.equal(holder.ended, undefined)
})

test("a session connected without shareable refuses share()", async () => {
  const s = await setup(false)
  assert.throws(() => s.session.share(), isError("invalid_request"))
})

test("an ended session refuses share()", async () => {
  const s = await setup()
  s.session.close()
  assert.throws(() => s.session.share(), isError("channel_error"))

  const expired = await setup()
  expired.clock.now = NOW + MAX_AGE
  assert.throws(() => expired.session.share(), isError("channel_error"))
  assert.equal(expired.session.ended, "expired")
})

test("a shared object is validated strictly", async () => {
  const s = await setup()
  const good = s.session.share()
  const cases: Record<string, unknown> = {
    null: null,
    string: JSON.stringify(good),
    array: [good],
    "version 2": {
      ...good,
      version: 2,
    },
    "version as string": {
      ...good,
      version: "1",
    },
    "missing field": Object.fromEntries(
      Object.entries(good).filter(([name]) => name !== "establishedAt"),
    ),
    "unknown field": {
      ...good,
      exporter: "AAAA",
    },
    "session id too short": {
      ...good,
      sessionId: good.sessionId.slice(1),
    },
    "session id too long": {
      ...good,
      sessionId: `${good.sessionId}A`,
    },
    "session id padded": {
      ...good,
      sessionId: `${good.sessionId.slice(0, 20)}==`,
    },
    "session id standard alphabet": {
      ...good,
      sessionId: `${good.sessionId.slice(0, 21)}+`,
    },
    "session id not canonical": {
      ...good,
      sessionId: `${good.sessionId.slice(0, 21)}${good.sessionId.endsWith("B") ? "C" : "B"}`,
    },
    "secret too short": {
      ...good,
      requestSecret: good.requestSecret.slice(1),
    },
    "secret as bytes": {
      ...good,
      requestSecret: base64UrlToBytes(good.requestSecret),
    },
    "fractional time": {
      ...good,
      establishedAt: NOW + 0.5,
    },
    "negative time": {
      ...good,
      establishedAt: -1,
    },
    "time as string": {
      ...good,
      establishedAt: String(NOW),
    },
    "time beyond safe integers": {
      ...good,
      establishedAt: 2 ** 53,
    },
    "zero max age": {
      ...good,
      maxAgeSeconds: 0,
    },
    "fractional max age": {
      ...good,
      maxAgeSeconds: 60.5,
    },
    "max age as string": {
      ...good,
      maxAgeSeconds: "60",
    },
    "null max age": {
      ...good,
      maxAgeSeconds: null,
    },
    "negative idle TTL": {
      ...good,
      idleTtlSeconds: -1,
    },
    "followDigests as string": {
      ...good,
      followDigests: "true",
    },
    "followDigests as number": {
      ...good,
      followDigests: 1,
    },
    "null followDigests": {
      ...good,
      followDigests: null,
    },
  }
  for (const [name, shared] of Object.entries(cases)) {
    await assert.rejects(openHolder(shared, holderOptions(s)), isError("invalid_request"), name)
  }
  assert.equal(s.router.paths.length, 0)
})

test("a holder refuses a session past its deadline and erases it on use past it", async () => {
  const s = await setup()
  const shared: SharedSession = s.session.share()

  s.clock.now = NOW + MAX_AGE
  await assert.rejects(
    openHolder(shared, holderOptions(s)),
    (e: unknown) =>
      isError("channel_error")(e) && (e as C8sVerifyError).details.ended === "expired",
  )
  s.clock.now = NOW + 60
  await assert.rejects(
    openHolder(
      shared,
      holderOptions(s, {
        maxAgeSeconds: 60,
      }),
    ),
    isError("channel_error"),
  )

  const holder = await openHolder(
    shared,
    holderOptions(s, {
      maxAgeSeconds: 61,
    }),
  )
  await (await holder.fetch("/")).text()
  s.clock.now = NOW + 61
  await assert.rejects(holder.fetch("/late"), isError("channel_error"))
  assert.equal(holder.ended, "expired")
  assert.deepEqual(s.router.paths, ["/"])
})

test("a handshake time ahead of the holder's clock by more than 120 s is refused", async () => {
  const s = await setup()
  const shared = s.session.share()
  s.clock.now = NOW - 120
  const holder = await openHolder(shared, holderOptions(s))
  s.clock.now = NOW - 121
  await assert.rejects(openHolder(shared, holderOptions(s)), isError("invalid_request"))
  // Never later than the maximum age after the holder received it.
  s.clock.now = NOW - 120 + MAX_AGE
  await assert.rejects(holder.fetch("/"), isError("channel_error"))
})

test("a holder's maximum age must be positive", async () => {
  const s = await setup()
  for (const maxAgeSeconds of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
    await assert.rejects(
      openHolder(s.session.share(), holderOptions(s, { maxAgeSeconds })),
      isError("invalid_request"),
      String(maxAgeSeconds),
    )
  }
})

test("a holder stops using the session on 401 channel_error", async () => {
  const s = await setup()
  const holder = await openHolder(s.session.share(), holderOptions(s))
  s.router.fail = {
    status: 401,
    code: "channel_error",
  }
  await assert.rejects(
    holder.fetch("/ends"),
    (e: unknown) =>
      isError("channel_error")(e) &&
      (e as C8sVerifyError).details.sealed === false &&
      (e as C8sVerifyError).details.status === 401,
  )
  assert.equal(holder.ended, "channel_error")
  await assert.rejects(holder.fetch("/after"), isError("channel_error"))
  assert.deepEqual(s.router.paths, ["/ends"])
})

for (const code of ["route_digest_changed", "router_digest_changed"]) {
  test(`a holder keeps the session on an unsealed 503 ${code}`, async () => {
    const s = await setup()
    const holder = await openHolder(s.session.share(), holderOptions(s))
    s.router.fail = {
      status: 503,
      code,
    }
    await assert.rejects(
      holder.fetch("/refused"),
      (e: unknown) => isError("channel_error")(e) && (e as C8sVerifyError).details.code === code,
    )
    assert.equal(holder.ended, undefined)
    s.router.fail = undefined
    assert.equal(await (await holder.fetch("/after")).text(), "/after")
  })
}

const erased = (bytes: Uint8Array | undefined) => bytes?.every((b) => b === 0) === true

test("a strict session's digest refusal erases its raw request secret; a following one's does not", async () => {
  for (const followDigests of [false, true]) {
    const s = await setup(true, {
      followDigests,
    })
    s.router.refuse = {
      status: 503,
      code: "route_digest_changed",
      routeDigest: new Uint8Array(32),
    }
    await assert.rejects(s.session.fetch("/"), isError("channel_error"))
    assert.equal(s.session.ended, followDigests ? undefined : "route_digest_changed")
    assert.equal(erased(s.raw), !followDigests)
    if (!followDigests) {
      assert.throws(() => s.session.share(), isError("channel_error"))
    }
  }
})

test("a shareable session overwrites its raw request secret when it ends", async () => {
  const closed = await setup()
  assert.ok(!erased(closed.raw))
  closed.session.close()
  assert.ok(erased(closed.raw), "closed")

  const expired = await setup()
  expired.clock.now = NOW + MAX_AGE
  await assert.rejects(expired.session.fetch("/"), isError("channel_error"))
  assert.ok(erased(expired.raw), "expired")

  const ended = await setup()
  ended.router.fail = {
    status: 401,
    code: "channel_error",
  }
  await assert.rejects(ended.session.fetch("/"), isError("channel_error"))
  assert.ok(erased(ended.raw), "ended by the router")
})

test("an untouched shareable session overwrites its raw request secret at the deadline", async (t) => {
  t.mock.timers.enable({
    apis: ["setTimeout"],
  })
  const s = await setup()
  s.clock.now = NOW + MAX_AGE
  t.mock.timers.tick(MAX_AGE * 1000)
  assert.ok(erased(s.raw))
})

/** Count the timers the mocked setTimeout arms, and the calls to their unref. */
function countTimers(t: TestContext): { armed: number; unrefed: number } {
  const counts = {
    armed: 0,
    unrefed: 0,
  }
  const arm = globalThis.setTimeout
  t.mock.method(globalThis, "setTimeout", (callback: () => void, ms?: number) => {
    counts.armed++
    const timer = arm(callback, ms)
    const unref = timer.unref.bind(timer)
    timer.unref = () => {
      counts.unrefed++
      return unref()
    }
    return timer
  })
  return counts
}

test("a shareable session whose deadline timer fires early waits for the time left", async (t) => {
  t.mock.timers.enable({
    apis: ["setTimeout"],
  })
  const timers = countTimers(t)
  const s = await setup()
  s.clock.now = NOW + MAX_AGE - 0.001
  t.mock.timers.tick(MAX_AGE * 1000)
  assert.equal(s.session.ended, undefined)
  assert.equal(timers.armed, 2, "armed again once")
  s.clock.now = NOW + MAX_AGE
  t.mock.timers.tick(1000)
  assert.ok(erased(s.raw))
  assert.equal(timers.armed, 2, "not armed after the session ended")
  assert.equal(timers.unrefed, 2)
})

test("a shareable session clears its deadline timer when it is closed or the router ends it", async (t) => {
  const schedule = t.mock.method(globalThis, "setTimeout")
  const clear = t.mock.method(globalThis, "clearTimeout")
  const cleared = (timer: unknown) => clear.mock.calls.some((c) => c.arguments[0] === timer)

  const closed = await setup()
  assert.equal(schedule.mock.callCount(), 1)
  const closedTimer = schedule.mock.calls[0].result
  closed.session.close()
  assert.ok(cleared(closedTimer), "closed")

  const ended = await setup()
  assert.equal(schedule.mock.callCount(), 2)
  const endedTimer = schedule.mock.calls[1].result
  ended.router.fail = {
    status: 401,
    code: "channel_error",
  }
  await assert.rejects(ended.session.fetch("/"), isError("channel_error"))
  assert.ok(cleared(endedTimer), "ended by the router")
})

test("openHolder overwrites the request secret it decoded", async (t) => {
  const s = await setup()
  const shared = s.session.share()
  const subtle = globalThis.crypto.subtle
  const importKey = subtle.importKey.bind(subtle) as (...args: unknown[]) => Promise<CryptoKey>
  const imported: Uint8Array[] = []
  t.mock.method(subtle, "importKey", (...args: unknown[]) => {
    if (args[0] === "raw" && args[2] === "HKDF") {
      imported.push(args[1] as Uint8Array)
    }
    return importKey(...args)
  })
  await openHolder(shared, holderOptions(s))
  assert.equal(imported.length, 1)
  assert.ok(erased(imported[0]))
})

test("a session that ends at the router can no longer be shared", async () => {
  const s = await setup()
  s.router.fail = {
    status: 401,
    code: "channel_error",
  }
  await assert.rejects(s.session.fetch("/"), isError("channel_error"))
  assert.throws(() => s.session.share(), isError("channel_error"))
})

test("close makes a holder's later requests fail without sending", async () => {
  const s = await setup()
  const holder = await openHolder(s.session.share(), holderOptions(s))
  holder.close()
  assert.equal(holder.ended, "closed")
  await assert.rejects(holder.fetch("/"), isError("channel_error"))
  assert.equal(s.router.paths.length, 0)
  // Other holders keep the session.
  assert.equal(await (await s.session.fetch("/still")).text(), "/still")
})
