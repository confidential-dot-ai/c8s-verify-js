// The shared-session Worker's request path (examples/cloudflare-worker/forward.ts)
// against a holder of a stub router.

import { test } from "node:test"
import assert from "node:assert/strict"

import {
  MAX_UPLOAD_BYTES,
  forward,
  type DigestRefusal,
} from "../examples/cloudflare-worker/forward.js"
import { expectOf, fromHex, rotateAt, toHex } from "../examples/cloudflare-worker/session-record.js"
import type { Refusal } from "../src/envelope.js"
import { openHolder } from "../src/holder.js"
import { bytesToBase64Url } from "../src/base64.js"
import { cborDecode, cborEncode } from "../src/cbor.js"
import { deriveSession } from "../src/keyagreement.js"
import { TunnelServer } from "../src/tunnel-server.js"

const NOW = 1_800_000_000

interface Backend {
  /** Refuse every request with this sealed refusal instead. */
  refuse?: Refusal
  /** Answer every request with this outer status, unsealed, without opening it. */
  outer?: number
  /** Called once the router opened a request, before it answers. */
  onOpen?: () => void
  status: number
  headers?: [string, string][]
  body?: Uint8Array
}

interface Stub {
  /** Bodies of the requests the router opened, in order. */
  bodies: Uint8Array[]
  /** Headers of the requests the router opened, in order. */
  headers: [string, string][][]
  /** Set once the Worker cancelled the outer response. */
  cancelled: boolean
}

/** A holder on `clock` whose router answers every request with `backend`. */
async function holder(
  backend: Backend,
  clock = {
    now: NOW,
  },
  followDigests?: boolean,
) {
  const sessionId = crypto.getRandomValues(new Uint8Array(16))
  const { requestSecret, rawRequestSecret } = await deriveSession(
    crypto.getRandomValues(new Uint8Array(32)),
    new Uint8Array(48).fill(0x33),
    true,
  )
  const server = new TunnelServer(sessionId, requestSecret)
  const stub: Stub = {
    bodies: [],
    headers: [],
    cancelled: false,
  }
  const h = await openHolder(
    {
      version: 1,
      sessionId: bytesToBase64Url(sessionId),
      requestSecret: bytesToBase64Url(rawRequestSecret!),
      establishedAt: NOW,
      followDigests,
    },
    {
      baseUrl: "https://lb.test",
      now: () => clock.now,
      fetch: async (_input, init) => {
        if (backend.outer !== undefined) {
          return new Response(null, {
            status: backend.outer,
          })
        }
        const opened = await server.openRequest(init?.body as Uint8Array)
        const sealed = cborDecode(opened.plaintext) as {
          headers?: [string, string][]
          body: Uint8Array
        }
        stub.bodies.push(sealed.body)
        stub.headers.push(sealed.headers ?? [])
        backend.onOpen?.()
        const writer = await server.respond(opened)
        if (backend.refuse !== undefined) {
          return new Response(await writer.refuse(backend.refuse))
        }
        const frames = [
          await writer.head(
            cborEncode({
              status: backend.status,
              headers: backend.headers ?? [],
            }),
          ),
          await writer.write(backend.body ?? new Uint8Array(0)),
          await writer.finish(),
        ]
        return new Response(
          new ReadableStream<Uint8Array>({
            pull: (c) => {
              const frame = frames.shift()
              if (frame === undefined) {
                c.close()
              } else {
                c.enqueue(frame)
              }
            },
            cancel: () => {
              stub.cancelled = true
            },
          }),
        )
      },
    },
  )
  return { h, stub }
}

async function errorOf(res: Response): Promise<[number, string]> {
  return [res.status, ((await res.json()) as { error: string }).error]
}

test("forward streams the backend's response", async () => {
  const { h } = await holder({
    status: 201,
    headers: [["x-a", "1"]],
    body: new Uint8Array([1, 2]),
  })
  const res = await forward(new Request("https://worker.test/p?q=1"), h)
  assert.equal(res.status, 201)
  assert.equal(res.headers.get("x-a"), "1")
  assert.deepEqual(new Uint8Array(await res.arrayBuffer()), new Uint8Array([1, 2]))
})

test("forward sends an encoded body as is", async (t) => {
  const gzip = new Uint8Array([0x1f, 0x8b, 0x08, 0x00])
  const { h } = await holder({
    status: 200,
    headers: [["content-encoding", "gzip"]],
    body: gzip,
  })
  const inits: ResponseInit[] = []
  const Native = globalThis.Response
  // t.mock.property needs Node 22.
  globalThis.Response = class extends Native {
    constructor(body?: BodyInit | null, init?: ResponseInit) {
      super(body, init)
      inits.push(init ?? {})
    }
  }
  t.after(() => {
    globalThis.Response = Native
  })
  const res = await forward(new Request("https://worker.test/"), h)
  assert.equal((inits.at(-1) as { encodeBody?: string }).encodeBody, "manual")
  assert.deepEqual(new Uint8Array(await res.arrayBuffer()), gzip)
})

for (const status of [101, 103, 600, 999]) {
  test(`forward answers 502 for a backend status ${status} and cancels the tunnel`, async () => {
    const { h, stub } = await holder({
      status,
      body: new Uint8Array([1]),
    })
    const res = await forward(new Request("https://worker.test/"), h)
    assert.deepEqual(await errorOf(res), [502, "tunnel_failed"])
    assert.ok(stub.cancelled)
  })
}

test("forward seals an upload at the limit with large headers", async () => {
  const { h, stub } = await holder({
    status: 204,
  })
  const upload = new Uint8Array(MAX_UPLOAD_BYTES).fill(7)
  const request = new Request("https://worker.test/", {
    method: "POST",
    headers: {
      "x-large": "h".repeat(128 << 10),
    },
    body: upload,
  })
  const res = await forward(request, h)
  assert.equal(res.status, 204)
  assert.equal(stub.bodies[0].length, MAX_UPLOAD_BYTES)
})

test("forward drops the client's forwarding headers and what Cloudflare adds about the client", async () => {
  const { h, stub } = await holder({
    status: 204,
  })
  const request = new Request("https://worker.test/", {
    headers: [
      ["forwarded", "for=192.0.2.1"],
      ["x-forwarded-for", "192.0.2.1"],
      ["x-forwarded-proto", "http"],
      ["x-real-ip", "192.0.2.1"],
      ["cf-connecting-ip", "192.0.2.1"],
      ["cf-ipcountry", "CA"],
      ["cf-ray", "a6be86ad9ad9980f"],
      ["true-client-ip", "192.0.2.1"],
      ["cdn-loop", "cloudflare"],
      ["x-a", "1"],
    ],
  })
  assert.equal((await forward(request, h)).status, 204)
  assert.deepEqual(stub.headers[0], [
    ["x-a", "1"],
    ["Host", "lb.test"],
  ])
})

test("forward answers 413 for an upload over the limit without sending it", async () => {
  const { h, stub } = await holder({
    status: 204,
  })
  const request = new Request("https://worker.test/", {
    method: "POST",
    body: new Uint8Array(MAX_UPLOAD_BYTES + 1),
  })
  assert.deepEqual(await errorOf(await forward(request, h)), [413, "upload_too_large"])
  assert.equal(stub.bodies.length, 0)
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
    taCertPem: "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
  },
]) {
  test(`forward answers 503 on ${refusal.code} and keeps a following session`, async () => {
    const backend: Backend = {
      status: 200,
      refuse: refusal,
    }
    const { h } = await holder(
      backend,
      {
        now: NOW,
      },
      true,
    )
    const reported: DigestRefusal[] = []
    const res = await forward(new Request("https://worker.test/"), h, (r) => reported.push(r))
    assert.deepEqual(await errorOf(res), [503, refusal.code])
    assert.equal(h.ended, undefined)
    assert.deepEqual(reported, [
      {
        code: refusal.code,
        ...(refusal.routeDigest !== undefined && {
          routeDigest: refusal.routeDigest,
        }),
        ...(refusal.taCertPem !== undefined && {
          taCertPem: refusal.taCertPem,
        }),
      },
    ])
    backend.refuse = undefined
    assert.equal((await forward(new Request("https://worker.test/"), h)).status, 200)
  })
}

for (const refusal of [
  {
    status: 503,
    code: "route_digest_changed",
    routeDigest: new Uint8Array(32).fill(0xab),
  },
  {
    status: 503,
    code: "router_digest_changed",
    taCertPem: "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
  },
]) {
  test(`forward answers 503 on ${refusal.code} and a strict session ends`, async () => {
    const backend: Backend = {
      status: 200,
      refuse: refusal,
    }
    const { h, stub } = await holder(backend)
    const reported: DigestRefusal[] = []
    const res = await forward(new Request("https://worker.test/"), h, (r) => reported.push(r))
    assert.deepEqual(await errorOf(res), [503, refusal.code])
    assert.equal(h.ended, refusal.code)
    assert.deepEqual(
      reported.map((r) => r.code),
      [refusal.code],
    )
    backend.refuse = undefined
    assert.deepEqual(await errorOf(await forward(new Request("https://worker.test/"), h)), [
      503,
      "session_ended",
    ])
    assert.equal(stub.bodies.length, 1)
  })
}

test("forward answers 502 on other sealed refusals and reports nothing", async () => {
  const { h } = await holder({
    status: 200,
    refuse: {
      status: 503,
      code: "tunnel_busy",
    },
  })
  const reported: DigestRefusal[] = []
  const res = await forward(new Request("https://worker.test/"), h, (r) => reported.push(r))
  assert.equal(res.status, 502)
  assert.deepEqual(await res.json(), {
    error: "tunnel_failed",
    refused: {
      status: 503,
      code: "tunnel_busy",
      sealed: true,
    },
  })
  assert.deepEqual(reported, [])
})

test("forward answers 502 naming an unsealed refusal, and the session stays live", async () => {
  const backend: Backend = {
    status: 204,
    outer: 429,
  }
  const { h } = await holder(backend)
  const res = await forward(new Request("https://worker.test/"), h)
  assert.equal(res.status, 502)
  assert.deepEqual(await res.json(), {
    error: "tunnel_failed",
    refused: {
      status: 429,
      sealed: false,
    },
  })
  assert.equal(h.ended, undefined)
  backend.outer = undefined
  assert.equal((await forward(new Request("https://worker.test/"), h)).status, 204)
})

test("forward answers 502 for a request in flight when the session ends, and 503 after", async () => {
  const clock = {
    now: NOW,
  }
  const { h } = await holder(
    {
      status: 204,
      onOpen: () => {
        clock.now = NOW + 5 * 60 * 60
      },
    },
    clock,
  )
  assert.deepEqual(await errorOf(await forward(new Request("https://worker.test/"), h)), [
    502,
    "tunnel_failed",
  ])
  assert.equal(h.ended, "expired")
  assert.deepEqual(await errorOf(await forward(new Request("https://worker.test/"), h)), [
    503,
    "session_ended",
  ])
})

test("forward answers 502 for a transport failure after sending, even once the session has ended", async () => {
  const clock = {
    now: NOW,
  }
  const { h } = await holder(
    {
      status: 204,
      onOpen: () => {
        clock.now = NOW + 5 * 60 * 60
        throw new TypeError("connection reset")
      },
    },
    clock,
  )
  assert.deepEqual(await errorOf(await forward(new Request("https://worker.test/"), h)), [
    502,
    "tunnel_failed",
  ])
  assert.equal(h.ended, "expired")
})

test("the session record's digests become the holder's expect", () => {
  const digest = new Uint8Array(32).fill(0x0f)
  assert.equal(toHex(digest), "0f".repeat(32))
  assert.deepEqual(fromHex(toHex(digest)), digest)
  assert.throws(() => fromHex("0F"))
  const base = {
    session: {
      sessionId: "s",
      establishedAt: NOW,
    },
  }
  assert.equal(expectOf(base), undefined)
  assert.deepEqual(
    expectOf({
      ...base,
      expect: {
        route: [toHex(digest)],
        router: [""],
      },
    }),
    {
      route: [digest],
      router: [new Uint8Array(0)],
    },
  )
  assert.equal(rotateAt(base.session), NOW + 0.8 * 5 * 60 * 60)
  assert.equal(
    rotateAt({
      ...base.session,
      maxAgeSeconds: 1000,
    }),
    NOW + 800,
  )
})
