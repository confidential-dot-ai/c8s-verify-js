// The sender entry point against the router's end of a router key.

import { test } from "node:test"
import assert from "node:assert/strict"

import {
  bytesToBase64Url,
  bytesToHex,
  concatBytes,
  hexToBytes,
  utf8ToBytes,
} from "../src/base64.js"
import { cborEncode } from "../src/cbor.js"
import { encodeRequest, type Refusal, type TunnelRequestEnvelope } from "../src/envelope.js"
import { C8sVerifyError } from "../src/errors.js"
import {
  KEY_CT_BYTES,
  KEY_RECORD_CLOCK_ALLOWANCE_SECONDS,
  KEY_RECORD_LIFETIME_SECONDS,
  deriveKeyRequestSecrets,
  parseKeyRecord,
  recordSignedBytes,
  signKeyRecord,
  verifyKeyRecord,
  type KeyRecord,
} from "../src/router-key.js"
import { RouterKeyServer } from "../src/tunnel-server.js"
import { MAX_REQUEST_BYTES, importRequestSecret, sealRequest } from "../src/tunnel.js"
import { xwingEncapsulate } from "../src/xwing.js"
import { openSender } from "../src/sender.js"

const NOW = 1_800_000_000
const ROUTE = "ab".repeat(32)
const ROUTER = "cd".repeat(32)

interface Router {
  server: RouterKeyServer
  /** Envelopes the router accepted, in order. */
  routed: TunnelRequestEnvelope[]
  /** Request bodies posted, in order. */
  bodies: Uint8Array[]
  /** The init of every POST. */
  inits: RequestInit[]
  /** Answer the next POST with this instead. */
  next?: Response
  /** Refuse accepted requests with this instead of answering them. */
  refuse?: Refusal
  /** Route the next accepted request, then lose its answer. */
  lose?: boolean
  fetch: typeof fetch
}

/** A router holding a key; it routes what names its digests and echoes the path. */
async function router(
  clock = {
    now: NOW,
  },
  maxIds?: number,
  seed: Uint8Array = crypto.getRandomValues(new Uint8Array(32)),
): Promise<Router> {
  const server = await RouterKeyServer.fromSeed(crypto.getRandomValues(new Uint8Array(16)), seed, {
    now: () => clock.now,
    maxIds,
  })
  const r: Router = {
    server,
    routed: [],
    bodies: [],
    inits: [],
    fetch: async (_input, init) => {
      r.inits.push(init!)
      const body = init!.body as Uint8Array
      r.bodies.push(body)
      const next = r.next
      if (next !== undefined) {
        r.next = undefined
        return next
      }
      if (
        (init!.headers as Record<string, string>)["x-c8s-session"] !==
        bytesToBase64Url(server.keyId)
      ) {
        return Response.json(
          {
            error: "channel_error",
          },
          {
            status: 401,
          },
        )
      }
      const admission = await server.accept(body)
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
      if (r.refuse !== undefined) {
        return new Response(await admission.writer.refuse(r.refuse))
      }
      r.routed.push(admission.request)
      if (r.lose) {
        r.lose = false
        return Response.json(
          {
            error: "internal",
          },
          {
            status: 502,
          },
        )
      }
      const reply = utf8ToBytes(`routed ${admission.request.path}`)
      return new Response(
        new Blob([
          await admission.writer.head(
            cborEncode({
              status: 200,
              headers: [],
            }),
          ),
          await admission.writer.write(reply),
          await admission.writer.finish(),
        ]),
      )
    },
  }
  return r
}

function record(r: Router, overrides: Partial<KeyRecord> = {}): KeyRecord {
  return {
    version: 1,
    keyId: bytesToBase64Url(r.server.keyId),
    xwingEk: bytesToBase64Url(r.server.ek),
    routeDigests: [ROUTE],
    routerDigests: [ROUTER],
    expiresAt: NOW + 3600,
    ...overrides,
  }
}

function sender(
  r: Router,
  clock = {
    now: NOW,
  },
  rec = record(r),
) {
  return openSender(JSON.parse(JSON.stringify(rec)), {
    baseUrl: "https://lb.test/",
    fetch: r.fetch,
    now: () => clock.now,
  })
}

const sealedCode = (code: string) => (e: unknown) =>
  e instanceof C8sVerifyError && e.details.sealed === true && e.details.code === code

test("a sender seals each request to the key anew and names every digest of its record", async () => {
  const r = await router()
  const s = sender(r)
  assert.equal(s.keyId, bytesToBase64Url(r.server.keyId))
  for (const path of ["/a", "/b"]) {
    const res = await s.fetch(path, {
      method: "POST",
      body: "x",
    })
    assert.equal(res.status, 200)
    assert.equal(await res.text(), `routed ${path}`)
  }
  assert.equal(r.routed.length, 2)
  for (const env of r.routed) {
    assert.deepEqual(env.expect?.route?.map(bytesToHex), [ROUTE])
    assert.deepEqual(env.expect?.router?.map(bytesToHex), [ROUTER])
  }
  const [a, b] = r.bodies.map((body) => bytesToHex(body.subarray(0, KEY_CT_BYTES)))
  assert.notEqual(a, b, "each request encapsulates anew")
  for (const init of r.inits) {
    assert.equal(init.redirect, "manual")
    assert.equal(init.credentials, "omit")
    assert.equal(init.referrerPolicy, "no-referrer")
  }
  assert.equal(s.ended, undefined)
})

test("an empty router digest in the record is refused by default and accepted with allowUnstampedRouter", async () => {
  const r = await router()
  const unstamped = record(r, {
    routerDigests: [""],
  })
  assert.throws(
    () =>
      openSender(unstamped, {
        baseUrl: "https://lb.test/",
        fetch: r.fetch,
        now: () => NOW,
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
  await openSender(unstamped, {
    baseUrl: "https://lb.test/",
    fetch: r.fetch,
    now: () => NOW,
    allowUnstampedRouter: true,
  }).fetch("/")
  assert.deepEqual(r.routed[0].expect?.router, [new Uint8Array(0)])
})

test("a sender zeroes both requestSecret and unused exporter bytes on every sealed request", async (t) => {
  const r = await router()
  const s = sender(r)
  const derived: ArrayBuffer[] = []
  const origDeriveBits = crypto.subtle.deriveBits.bind(crypto.subtle)
  crypto.subtle.deriveBits = async (algorithm, baseKey, length) => {
    const out = await origDeriveBits(algorithm, baseKey, length)
    derived.push(out)
    return out
  }
  t.after(() => {
    crypto.subtle.deriveBits = origDeriveBits
  })
  assert.equal((await s.fetch("/zero-check")).status, 200)
  // deriveKeyRequestSecrets derives two 256-bit buffers on the sender side
  // (requestSecret and exporter); the stub server also calls deriveBits when
  // opening, so check the first two (the sender's).
  assert.ok(derived.length >= 2)
  for (const buf of derived.slice(0, 2)) {
    assert.ok(
      new Uint8Array(buf).every((b) => b === 0),
      "derived secret buffer should be zeroed after sealing",
    )
  }
})

test("a sender passes the request's signal to fetch", async () => {
  const r = await router()
  const signal = new AbortController().signal
  await sender(r).fetch("/", { signal })
  assert.equal(r.inits[0].signal, signal)
})

test("a sender follows no redirect: a 3xx fails unsealed", async () => {
  const r = await router()
  r.next = new Response(null, {
    status: 307,
    headers: {
      location: "https://elsewhere.test/",
    },
  })
  await assert.rejects(
    sender(r).fetch("/"),
    (e: unknown) =>
      e instanceof C8sVerifyError && e.details.sealed === false && e.details.status === 307,
  )
  assert.equal(r.bodies.length, 1)
})

test("a sender never names a digest its record does not hold", async () => {
  const r = await router()
  const s = sender(r)
  await assert.rejects(
    s.fetch("/", {
      expect: {
        route: [new Uint8Array(32)],
      },
    } as never),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
  await assert.rejects(
    s.prepare("/", {
      expect: {
        router: [new Uint8Array(0)],
      },
    } as never),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
  assert.equal(r.bodies.length, 0)
})

test("a record with another key authenticates nothing at the router, and nothing is routed", async () => {
  const r = await router()
  const other = await router()
  const flipped = record(r, {
    xwingEk: bytesToBase64Url(other.server.ek),
  })
  await assert.rejects(
    sender(
      r,
      {
        now: NOW,
      },
      flipped,
    ).fetch("/"),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.details.sealed === false &&
      e.details.status === 400 &&
      e.details.code === "channel_error",
  )
  assert.equal(r.routed.length, 0)
  assert.equal(r.server.replay.size, 0)
})

test("a sender refuses a record past its expiry, and sends nothing from it", async () => {
  const r = await router()
  assert.throws(
    () =>
      sender(r, {
        now: NOW + 3600,
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "channel_error",
  )
  const clock = {
    now: NOW,
  }
  const s = sender(r, clock)
  const prepared = await s.prepare("/")
  clock.now = NOW + 3600
  await assert.rejects(s.fetch("/"), /ended \(expired\)/)
  await assert.rejects(prepared.send(), /ended \(expired\)/)
  assert.equal(s.ended, "expired")
  assert.equal(r.bodies.length, 0)
})

test("a sender ends on 401 channel_error, sealed or not", async () => {
  for (const sealed of [false, true]) {
    const r = await router()
    const s = sender(r)
    if (sealed) {
      r.refuse = {
        status: 401,
        code: "channel_error",
      }
    } else {
      r.next = Response.json(
        {
          error: "channel_error",
        },
        {
          status: 401,
        },
      )
    }
    await assert.rejects(s.fetch("/"))
    assert.equal(s.ended, "channel_error")
    await assert.rejects(s.fetch("/"), /ended \(channel_error\)/)
    assert.equal(r.bodies.length, 1)
  }
})

test("a digest refusal leaves the sender live and carries the refusal's details", async () => {
  const r = await router()
  const s = sender(r)
  const applied = new Uint8Array(32).fill(7)
  r.refuse = {
    status: 503,
    code: "route_digest_changed",
    routeDigest: applied,
  }
  await assert.rejects(
    s.fetch("/", {
      repeatable: true,
    }),
    (e: unknown) =>
      sealedCode("route_digest_changed")(e) &&
      bytesToHex((e as C8sVerifyError).details.routeDigest as Uint8Array) === bytesToHex(applied),
  )
  assert.equal(r.bodies.length, 1, "not sealed again")
  r.refuse = {
    status: 503,
    code: "router_digest_changed",
    taCertPem: "PEM",
  }
  await assert.rejects(
    s.fetch("/"),
    (e: unknown) =>
      sealedCode("router_digest_changed")(e) && (e as C8sVerifyError).details.taCertPem === "PEM",
  )
  assert.equal(s.ended, undefined)
  r.refuse = undefined
  assert.equal((await s.fetch("/")).status, 200)
})

test("the same sealed bytes resent are a replay, and the prepared request then sends nothing", async () => {
  const r = await router()
  const s = sender(r)
  const prepared = await s.prepare("/once", {
    method: "POST",
  })
  // The router runs the first copy; its answer is lost on the way back.
  r.lose = true
  await assert.rejects(
    prepared.send(),
    (e: unknown) => e instanceof C8sVerifyError && e.details.status === 502,
  )
  await assert.rejects(prepared.send(), sealedCode("request_replayed"))
  await assert.rejects(prepared.send(), /answered or is past the router's replay window/)
  assert.equal(r.bodies.length, 2)
  assert.equal(r.routed.length, 1)
  assert.equal(bytesToHex(r.bodies[0]), bytesToHex(r.bodies[1]))

  const answered = await s.prepare("/")
  assert.equal((await answered.send()).status, 200)
  await assert.rejects(answered.send(), /answered/)
  assert.equal(r.bodies.length, 3)
})

test("a prepared request keeps its secret over a busy refusal and drops it past the replay window", async () => {
  const clock = {
    now: NOW,
  }
  const r = await router(clock, 1)
  const s = sender(r, clock)
  const prepared = await s.prepare("/")
  assert.equal((await s.fetch("/fills-the-window")).status, 200)
  await assert.rejects(prepared.send(), sealedCode("tunnel_busy"))
  await assert.rejects(prepared.send(), sealedCode("tunnel_busy"))
  assert.equal(r.bodies.length, 3)
  clock.now = NOW + 120
  await assert.rejects(prepared.send(), /past the router's replay window/)
  assert.equal(r.bodies.length, 3)
})

test("a sender closed while a request is sealed keeps no secret of it", async () => {
  const r = await router()
  const s = sender(r)
  const pending = s.prepare("/")
  s.close()
  await assert.rejects(
    pending,
    (e: unknown) => e instanceof C8sVerifyError && e.details.ended === "closed",
  )
  assert.equal((s as unknown as { slots: Map<string, unknown> }).slots.size, 0)
  assert.equal(r.bodies.length, 0)
})

test("a send awaiting its answer keeps its secret after the request is dropped", async () => {
  const clock = {
    now: NOW,
  }
  const r = await router(clock)
  let hold: Promise<void> | undefined
  const s = openSender(record(r), {
    baseUrl: "https://lb.test",
    fetch: async (input, init) => {
      const held = hold
      hold = undefined
      const res = await r.fetch(input, init)
      await held
      return res
    },
    now: () => clock.now,
  })
  let release!: () => void
  const gate = () =>
    (hold = new Promise((resolve) => {
      release = resolve
    }))

  // The answer arrives after the replay window passed and another request dropped stale ones.
  gate()
  const slow = s.fetch("/slow")
  while (r.routed.length < 1) {
    await new Promise((resolve) => setTimeout(resolve, 1))
  }
  clock.now = NOW + 200
  assert.equal((await s.fetch("/other")).status, 200)
  release()
  assert.equal(await (await slow).text(), "routed /slow")

  // A resend answered first drops the request, not the copy still awaiting its answer.
  const prepared = await s.prepare("/once")
  gate()
  const first = prepared.send()
  while (r.routed.length < 3) {
    await new Promise((resolve) => setTimeout(resolve, 1))
  }
  await assert.rejects(prepared.send(), sealedCode("request_replayed"))
  release()
  assert.equal(await (await first).text(), "routed /once")
})

test("a sender's resend window runs on its own clock after a clock_skew correction", async () => {
  const r = await router()
  const s = sender(r, {
    now: NOW + 500,
  })
  assert.equal(
    (
      await s.fetch("/", {
        repeatable: true,
      })
    ).status,
    200,
  )
  assert.equal((await s.fetch("/again")).status, 200)
  assert.equal((await (await s.prepare("/prepared")).send()).status, 200)
})

test("a router key from a Buffer seed keeps its seed across decapsulations", async () => {
  const seed = Buffer.from(crypto.getRandomValues(new Uint8Array(32)))
  const copy = new Uint8Array(seed)
  const r = await router(undefined, undefined, seed)
  assert.ok("unsealed" in (await r.server.accept(new Uint8Array(KEY_CT_BYTES + 64))))
  const s = sender(r)
  assert.equal((await s.fetch("/a")).status, 200)
  assert.equal((await s.fetch("/b")).status, 200)
  assert.deepEqual(new Uint8Array(seed), copy)
})

test("a key request stamped the replay window behind the router's clock is expired", async () => {
  const clock = {
    now: NOW,
  }
  const r = await router(clock)
  const s = sender(r, {
    now: NOW - 120,
  })
  await assert.rejects(s.fetch("/"), sealedCode("request_expired"))
  assert.equal(r.server.replay.size, 0)
  assert.equal(
    (
      await sender(r, {
        now: NOW - 119,
      }).fetch("/")
    ).status,
    200,
  )
})

test("two senders from one record share the router's replay window", async () => {
  const r = await router()
  const rec = record(r)
  const [a, b] = [
    sender(
      r,
      {
        now: NOW,
      },
      rec,
    ),
    sender(
      r,
      {
        now: NOW,
      },
      rec,
    ),
  ]
  assert.equal((await a.fetch("/a")).status, 200)
  assert.equal((await b.fetch("/b")).status, 200)
  assert.equal(r.server.replay.size, 2)
  a.close()
  assert.equal(a.ended, "closed")
  assert.equal((await b.fetch("/b")).status, 200)
})

test("a party that copies a sender's request ID under its own encapsulation gets no replay of it", async () => {
  const r = await router()
  await sender(r).fetch("/first")
  const first = r.bodies[0]
  const requestId = first.slice(KEY_CT_BYTES, KEY_CT_BYTES + 16)
  const { ct, sharedSecret } = await xwingEncapsulate(r.server.ek)
  const { requestSecret } = await deriveKeyRequestSecrets(sharedSecret, r.server.keyId, ct)
  const plaintext = encodeRequest({
    method: "GET",
    path: "/second",
    headers: [["Host", "lb.test"]],
    body: new Uint8Array(0),
    expect: {
      route: [hexToBytes(ROUTE)],
      router: [hexToBytes(ROUTER)],
    },
  })
  const body = concatBytes(
    ct,
    await sealRequest(
      await importRequestSecret(requestSecret),
      r.server.keyId,
      plaintext,
      requestId,
      BigInt(NOW),
    ),
  )
  const admission = await r.server.accept(body)
  assert.ok("writer" in admission)
  assert.equal(r.server.replay.size, 2)
  // The first sender's own bytes again are a replay.
  const again = await r.server.accept(first)
  assert.ok("refusal" in again && again.refusal.code === "request_replayed")
})

test("a sender refuses a request too large for the router, ciphertext included", async () => {
  const r = await router()
  const s = sender(r)
  await assert.rejects(
    s.fetch("/", {
      method: "POST",
      body: new Uint8Array(MAX_REQUEST_BYTES - KEY_CT_BYTES),
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
  assert.equal(r.bodies.length, 0)
})

test("the key record parser is as strict as the shared session's", () => {
  const base: KeyRecord = {
    version: 1,
    keyId: bytesToBase64Url(new Uint8Array(16).fill(1)),
    xwingEk: bytesToBase64Url(new Uint8Array(1216).fill(2)),
    routeDigests: [ROUTE],
    routerDigests: [ROUTER],
    expiresAt: NOW,
  }
  assert.equal(parseKeyRecord(base).expiresAt, NOW)
  assert.equal(
    parseKeyRecord(
      {
        ...base,
        routerDigests: [""],
      },
      {
        allowUnstampedRouter: true,
      },
    ).expiresAt,
    NOW,
  )
  const bad: [string, unknown][] = [
    ["not an object", "record"],
    ["an array", []],
    [
      "an empty router digest without allowUnstampedRouter",
      {
        ...base,
        routerDigests: [""],
      },
    ],
    [
      "a short signature",
      {
        ...base,
        signature: bytesToBase64Url(new Uint8Array(63)),
      },
    ],
    [
      "an unknown field",
      {
        ...base,
        secret: "x",
      },
    ],
    [
      "a missing field",
      {
        ...base,
        expiresAt: undefined,
      },
    ],
    [
      "another version",
      {
        ...base,
        version: 2,
      },
    ],
    [
      "a short key ID",
      {
        ...base,
        keyId: bytesToBase64Url(new Uint8Array(15)),
      },
    ],
    [
      "a padded key ID",
      {
        ...base,
        keyId: base.keyId + "==",
      },
    ],
    [
      "a short key",
      {
        ...base,
        xwingEk: bytesToBase64Url(new Uint8Array(1215)),
      },
    ],
    [
      "a key in standard base64",
      {
        ...base,
        xwingEk: base.xwingEk.replace(/-/g, "+") + "+",
      },
    ],
    [
      "no route digest",
      {
        ...base,
        routeDigests: [],
      },
    ],
    [
      "a route digest of 31 bytes",
      {
        ...base,
        routeDigests: ["ab".repeat(31)],
      },
    ],
    [
      "an empty route digest",
      {
        ...base,
        routeDigests: [""],
      },
    ],
    [
      "an uppercase digest",
      {
        ...base,
        routeDigests: ["AB".repeat(32)],
      },
    ],
    [
      "a digest twice",
      {
        ...base,
        routeDigests: [ROUTE, ROUTE],
      },
    ],
    [
      "nine digests",
      {
        ...base,
        routeDigests: Array.from(
          {
            length: 9,
          },
          (_, i) => i.toString(16).padStart(64, "0"),
        ),
      },
    ],
    [
      "no router digest",
      {
        ...base,
        routerDigests: [],
      },
    ],
    [
      "a router digest of 20 bytes",
      {
        ...base,
        routerDigests: ["ab".repeat(20)],
      },
    ],
    [
      "a digest that is not a string",
      {
        ...base,
        routerDigests: [0],
      },
    ],
    [
      "a fractional expiry",
      {
        ...base,
        expiresAt: NOW + 0.5,
      },
    ],
    [
      "an expiry as a string",
      {
        ...base,
        expiresAt: String(NOW),
      },
    ],
  ]
  for (const [name, value] of bad) {
    assert.throws(
      () => parseKeyRecord(JSON.parse(JSON.stringify(value)) ?? value),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      name,
    )
  }
})

const denied = (reason: string) => (e: unknown) =>
  e instanceof C8sVerifyError && e.code === "key_record_denied" && e.details.reason === reason

async function recordKeys(): Promise<{ privateKey: CryptoKey; publicKey: Uint8Array }> {
  const pair = (await crypto.subtle.generateKey(
    {
      name: "Ed25519",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair
  return {
    privateKey: pair.privateKey,
    publicKey: new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)),
  }
}

function signedSender(r: Router, rec: KeyRecord, recordKey?: Uint8Array | string) {
  return openSender(JSON.parse(JSON.stringify(rec)), {
    baseUrl: "https://lb.test/",
    fetch: r.fetch,
    now: () => NOW,
    recordKey,
  })
}

test("a sender refuses a record that expires further ahead than a record lasts", async () => {
  const r = await router()
  const longest = NOW + KEY_RECORD_LIFETIME_SECONDS + KEY_RECORD_CLOCK_ALLOWANCE_SECONDS
  assert.equal(
    sender(
      r,
      undefined,
      record(r, {
        expiresAt: longest,
      }),
    ).ended,
    undefined,
  )
  for (const expiresAt of [longest + 1, NOW + 365 * 86400, Number.MAX_SAFE_INTEGER]) {
    assert.throws(() => sender(r, undefined, record(r, { expiresAt })), denied("lifetime"))
    await assert.rejects(
      verifyKeyRecord(record(r, { expiresAt }), {
        now: () => NOW,
      }),
      denied("lifetime"),
    )
  }
  assert.equal(r.bodies.length, 0)
})

test("a sender fails closed on a clock that is not a finite number", async () => {
  const r = await router()
  for (const now of [NaN, Infinity, -Infinity]) {
    assert.throws(() => sender(r, { now }), denied("clock"))
    await assert.rejects(
      verifyKeyRecord(record(r), {
        now: () => now,
      }),
      denied("clock"),
    )
  }
  const clock = {
    now: NOW,
  }
  const s = sender(r, clock)
  const prepared = await s.prepare("/")
  clock.now = NaN
  await assert.rejects(s.fetch("/"), denied("clock"))
  await assert.rejects(prepared.send(), denied("clock"))
  assert.equal(r.bodies.length, 0)
})

test("a signed record opens a sender that requires its key, raw or base64url", async () => {
  const r = await router()
  const { privateKey, publicKey } = await recordKeys()
  const signed = await signKeyRecord(record(r), privateKey)
  for (const key of [publicKey, bytesToBase64Url(publicKey)]) {
    const res = await signedSender(r, signed, key).fetch("/signed")
    assert.equal(await res.text(), "routed /signed")
    assert.equal(
      (
        await verifyKeyRecord(signed, {
          now: () => NOW,
          recordKey: key,
        })
      ).expiresAt,
      NOW + 3600,
    )
  }
  // A signature binds nothing without recordKey, and is still accepted.
  assert.equal((await signedSender(r, signed).fetch("/")).status, 200)
})

test("a sender with recordKey refuses an unsigned record when opened", async () => {
  const r = await router()
  const { publicKey } = await recordKeys()
  assert.throws(() => signedSender(r, record(r), publicKey), denied("unsigned"))
  await assert.rejects(
    verifyKeyRecord(record(r), {
      now: () => NOW,
      recordKey: publicKey,
    }),
    denied("unsigned"),
  )
  // Without recordKey, as before.
  assert.equal((await signedSender(r, record(r)).fetch("/")).status, 200)
  assert.equal(r.bodies.length, 1)
})

test("a sender with recordKey refuses every field altered after signing before sealing anything", async () => {
  const r = await router()
  const other = await router()
  const { privateKey, publicKey } = await recordKeys()
  const signed = await signKeyRecord(
    record(r, {
      routeDigests: [ROUTE, "02".repeat(32)],
      routerDigests: [ROUTER, ""],
    }),
    privateKey,
  )
  const altered: [string, Partial<KeyRecord>][] = [
    [
      "keyId",
      {
        keyId: bytesToBase64Url(other.server.keyId),
      },
    ],
    [
      "xwingEk",
      {
        xwingEk: bytesToBase64Url(other.server.ek),
      },
    ],
    [
      "routeDigests",
      {
        routeDigests: [ROUTE],
      },
    ],
    [
      "routeDigests order",
      {
        routeDigests: ["02".repeat(32), ROUTE],
      },
    ],
    [
      "routerDigests",
      {
        routerDigests: [ROUTER],
      },
    ],
    [
      "a digest moved across lists",
      {
        routeDigests: [ROUTE, "02".repeat(32), ROUTER],
        routerDigests: [""],
      },
    ],
    [
      "expiresAt",
      {
        expiresAt: NOW + 3601,
      },
    ],
    [
      "signature",
      {
        signature: bytesToBase64Url(new Uint8Array(64)),
      },
    ],
  ]
  for (const [name, change] of altered) {
    const rec = { ...signed, ...change }
    const s = openSender(JSON.parse(JSON.stringify(rec)), {
      baseUrl: "https://lb.test/",
      fetch: r.fetch,
      now: () => NOW,
      recordKey: publicKey,
      allowUnstampedRouter: true,
    })
    await assert.rejects(s.fetch("/"), denied("signature"), name)
    await assert.rejects(s.prepare("/"), denied("signature"), `${name}, again`)
    await assert.rejects(
      verifyKeyRecord(rec, {
        now: () => NOW,
        recordKey: publicKey,
        allowUnstampedRouter: true,
      }),
      denied("signature"),
      name,
    )
  }
  // Another key's signature over the same record.
  const { publicKey: wrong } = await recordKeys()
  await assert.rejects(
    signedSender(
      r,
      {
        ...signed,
        routerDigests: [ROUTER],
      },
      wrong,
    ).fetch("/"),
    denied("signature"),
  )
  // version is outside what parses, so a change fails the format first.
  assert.throws(
    () =>
      signedSender(
        r,
        {
          ...signed,
          version: 2 as 1,
        },
        publicKey,
      ),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
  assert.equal(r.bodies.length + other.bodies.length, 0)
})

test("a record signature covers the documented bytes", () => {
  const parsed = parseKeyRecord(
    {
      version: 1,
      keyId: bytesToBase64Url(new Uint8Array(16).fill(1)),
      xwingEk: bytesToBase64Url(new Uint8Array(1216).fill(2)),
      routeDigests: [ROUTE],
      routerDigests: [""],
      expiresAt: 0x0102030405,
    },
    {
      allowUnstampedRouter: true,
    },
  )
  const lp = (b: Uint8Array) =>
    concatBytes(hexToBytes((b.length >>> 0).toString(16).padStart(8, "0")), b)
  const expected = concatBytes(
    lp(utf8ToBytes("c8s/key-record/v1")),
    lp(hexToBytes("00000001")),
    lp(new Uint8Array(16).fill(1)),
    lp(new Uint8Array(1216).fill(2)),
    lp(concatBytes(hexToBytes("00000001"), lp(hexToBytes(ROUTE)))),
    lp(concatBytes(hexToBytes("00000001"), lp(new Uint8Array(0)))),
    lp(hexToBytes("0000000102030405")),
  )
  assert.equal(bytesToHex(recordSignedBytes(parsed)), bytesToHex(expected))
})

test("a malformed recordKey fails with invalid_request", async () => {
  const r = await router()
  const { privateKey } = await recordKeys()
  const signed = await signKeyRecord(record(r), privateKey)
  for (const key of [new Uint8Array(31), "not base64url!", bytesToBase64Url(new Uint8Array(33))]) {
    await assert.rejects(
      signedSender(r, signed, key).fetch("/"),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
    )
  }
  assert.equal(r.bodies.length, 0)
})
