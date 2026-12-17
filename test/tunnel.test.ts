// The holder end of the v2 record layer against the server end, with the
// outer response shaped by each test: the holder rules, streaming, the outer
// errors, erasure, and the replay window.

import { test } from "node:test"
import assert from "node:assert/strict"

import { concatBytes, utf8ToBytes } from "../src/base64.js"
import { cborDecode, cborEncode } from "../src/cbor.js"
import { C8sVerifyError } from "../src/errors.js"
import { deriveSession } from "../src/keyagreement.js"
import type { Expect, Refusal } from "../src/envelope.js"
import { MAX_REQUEST_BYTES, Tunnel, sealRequest, type TunnelOptions } from "../src/tunnel.js"
import {
  ReplayWindow,
  TunnelServer,
  type OpenedRequest,
  type ReplayRefusal,
  type ResponseWriter,
} from "../src/tunnel-server.js"

const SESSION_ID = new Uint8Array(16).fill(0x0f)
const NOW = 1_800_000_000

/** Builds the outer response to one opened request. */
type Respond = (writer: ResponseWriter, opened: OpenedRequest) => Promise<Response>

interface Harness {
  tunnel: Tunnel
  server: TunnelServer
  /** The outer requests sent, in order. */
  sent: { url: string; init: RequestInit; opened: OpenedRequest }[]
}

async function harness(respond: Respond, opts: Partial<TunnelOptions> = {}): Promise<Harness> {
  const { requestSecret } = await deriveSession(
    new Uint8Array(32).fill(0x07),
    new Uint8Array(48).fill(0x33),
  )
  const server = new TunnelServer(SESSION_ID, requestSecret)
  const sent: Harness["sent"] = []
  const tunnel = new Tunnel({
    baseUrl: "https://lb.test",
    prefix: "/.well-known/c8s",
    fetch: async (input, init) => {
      const opened = await server.openRequest(init?.body as Uint8Array)
      sent.push({
        url: input instanceof Request ? input.url : String(input),
        init: init!,
        opened,
      })
      return respond(await server.respond(opened), opened)
    },
    sessionId: SESSION_ID,
    requestSecret,
    expiresAt: NOW + 60,
    now: () => NOW,
    ...opts,
  })
  return { tunnel, server, sent }
}

const head = (status = 200, headers: [string, string][] = []) =>
  cborEncode({
    status,
    headers,
  })

/** A 200 whose body is `parts`, one chunk each. */
function chunked(parts: Uint8Array[]): Response {
  return new Response(
    new ReadableStream<Uint8Array>({
      start(controller) {
        for (const part of parts) {
          controller.enqueue(part)
        }
        controller.close()
      },
    }),
  )
}

/** A whole response: head, `body` as one frame, final frame. */
const whole =
  (body: string): Respond =>
  async (writer) =>
    chunked([
      await writer.head(head(200, [["content-type", "text/plain"]])),
      await writer.write(utf8ToBytes(body)),
      await writer.finish(),
    ])

const channelError = (e: unknown) => e instanceof C8sVerifyError && e.code === "channel_error"

test("a request reaches the tunnel as request_id || be64(timestamp) || ciphertext", async () => {
  const h = await harness(whole("pong"))
  const res = await h.tunnel.fetch("/v1/ping", {
    method: "post",
    body: "ping",
  })
  assert.equal(res.status, 200)
  assert.deepEqual(res.headersList, [["content-type", "text/plain"]])
  assert.equal(await res.text(), "pong")

  const [{ url, init, opened }] = h.sent
  assert.equal(url, "https://lb.test/.well-known/c8s/tunnel")
  assert.equal(init.method, "POST")
  assert.deepEqual(init.headers, {
    "content-type": "application/octet-stream",
    "x-c8s-session": h.tunnel.sessionId,
  })
  const body = init.body as Uint8Array
  assert.deepEqual(body.subarray(0, 16), opened.id)
  assert.equal(new DataView(body.buffer, body.byteOffset).getBigUint64(16), BigInt(NOW))
  assert.deepEqual(cborDecode(opened.plaintext), {
    method: "POST",
    path: "/v1/ping",
    headers: [["Host", "lb.test"]],
    body: utf8ToBytes("ping"),
  })
})

test("every request has its own request ID", async () => {
  const h = await harness(whole(""))
  await Promise.all([h.tunnel.fetch("/a"), h.tunnel.fetch("/b")])
  assert.notDeepEqual(h.sent[0].opened.id, h.sent[1].opened.id)
})

test("a head-only response and an empty final frame both end an empty body", async () => {
  const cases: Record<string, Respond> = {
    "final head": async (writer) => chunked([await writer.head(head(204), true)]),
    "empty final frame": async (writer) =>
      chunked([await writer.head(head(204)), await writer.finish()]),
    "empty non-final frame": async (writer) =>
      chunked([
        await writer.head(head(204)),
        await writer.frame(new Uint8Array(0), false),
        await writer.finish(),
      ]),
  }
  for (const [name, respond] of Object.entries(cases)) {
    const res = await (await harness(respond)).tunnel.fetch("/")
    assert.equal(res.status, 204, name)
    assert.equal((await res.bytes()).length, 0, name)
  }
})

test("a final frame may carry the last body bytes", async () => {
  const h = await harness(async (writer) =>
    chunked([
      await writer.head(head()),
      await writer.write(utf8ToBytes("a")),
      await writer.frame(utf8ToBytes("b"), true),
    ]),
  )
  assert.equal(await (await h.tunnel.fetch("/")).text(), "ab")
})

test("a body larger than one frame is split and reassembled", async () => {
  const big = new Uint8Array(200_000).map((_, i) => i % 251)
  const h = await harness(async (writer) =>
    chunked([await writer.head(head()), await writer.write(big), await writer.finish()]),
  )
  assert.deepEqual(await (await h.tunnel.fetch("/")).bytes(), big)
})

/** A response whose wire bytes `mangle` rewrites after sealing head, "body", final. */
const mangled =
  (mangle: (parts: Uint8Array[]) => Uint8Array): Respond =>
  async (writer) => {
    const parts = [
      await writer.head(head()),
      await writer.write(utf8ToBytes("body")),
      await writer.finish(),
    ]
    return new Response(mangle(parts))
  }

/** Set the final byte of the frame starting at `offset`. */
const withFinal = (frame: Uint8Array, offset: number, final: number) => {
  const out = frame.slice()
  out[offset] = final
  return out
}

/** A frame header announcing `size` bytes of ciphertext. */
const frameHeader = (final: number, size: number) => {
  const out = new Uint8Array(5)
  out[0] = final
  new DataView(out.buffer).setUint32(1, size)
  return out
}

// The holder rules: each must fail with channel_error, at fetch for frame 0
// and on the body stream after it.
const holderRules: Record<string, { respond: Respond; at: "fetch" | "body" }> = {
  "final byte other than 0x00 or 0x01 on frame 0": {
    respond: mangled(([h, b, f]) => concatBytes(withFinal(h, 16, 0x02), b, f)),
    at: "fetch",
  },
  "final byte other than 0x00 or 0x01 on a body frame": {
    respond: mangled(([h, b, f]) => concatBytes(h, withFinal(b, 0, 0xff), f)),
    at: "body",
  },
  "ciphertext under 16 bytes": {
    respond: mangled(([h]) => concatBytes(h, frameHeader(0, 15), new Uint8Array(15))),
    at: "body",
  },
  "ciphertext over 65536 bytes": {
    respond: mangled(([h]) => concatBytes(h, frameHeader(0, 65537), new Uint8Array(65537))),
    at: "body",
  },
  "frame that fails authentication": {
    respond: mangled(([h, b, f]) => {
      const tampered = b.slice()
      tampered[tampered.length - 1] ^= 1
      return concatBytes(h, tampered, f)
    }),
    at: "body",
  },
  "final flag flipped on a body frame": {
    respond: mangled(([h, b]) => concatBytes(h, withFinal(b, 0, 1))),
    at: "body",
  },
  "byte after the final frame": {
    respond: mangled((parts) => concatBytes(...parts, Uint8Array.of(0))),
    at: "body",
  },
  "byte after a final frame 0": {
    respond: async (writer) =>
      new Response(concatBytes(await writer.head(head(), true), Uint8Array.of(0))),
    at: "fetch",
  },
  "body ends inside the response ID": {
    respond: mangled(([h]) => h.subarray(0, 10)),
    at: "fetch",
  },
  "body ends inside a frame header": {
    respond: mangled(([h, b]) => concatBytes(h, b.subarray(0, 3))),
    at: "body",
  },
  "body ends inside a frame": {
    respond: mangled(([h, b]) => concatBytes(h, b.subarray(0, b.length - 1))),
    at: "body",
  },
  "body ends before a final frame": {
    respond: mangled(([h, b]) => concatBytes(h, b)),
    at: "body",
  },
  "empty body": {
    respond: () => Promise.resolve(new Response(new Uint8Array(0))),
    at: "fetch",
  },
  "frame replayed at another position": {
    respond: async (writer) => {
      const h = await writer.head(head())
      const one = await writer.write(utf8ToBytes("one"))
      await writer.write(utf8ToBytes("two"))
      return new Response(concatBytes(h, one, one, await writer.finish()))
    },
    at: "body",
  },
}

for (const [name, { respond, at }] of Object.entries(holderRules)) {
  test(`holder rule: ${name}`, async () => {
    const h = await harness(respond)
    if (at === "fetch") {
      await assert.rejects(h.tunnel.fetch("/"), channelError)
      return
    }
    const res = await h.tunnel.fetch("/")
    await assert.rejects(res.bytes(), channelError)
  })
}

test("a response exchanged with another request's response fails authentication", async () => {
  // A terminator holding both responses answers each request with the other's.
  const responses: Uint8Array[] = []
  let release: () => void
  const both = new Promise<void>((resolve) => (release = resolve))
  const h = await harness(async (writer) => {
    responses.push(concatBytes(await writer.head(head()), await writer.finish()))
    const mine = responses.length - 1
    if (responses.length === 2) {
      release()
    }
    await both
    return new Response(responses[1 - mine])
  })
  const results = await Promise.allSettled([h.tunnel.fetch("/a"), h.tunnel.fetch("/b")])
  for (const r of results) {
    assert.equal(r.status, "rejected")
    assert.ok(channelError(r.reason))
  }
})

test("truncation after delivered bytes errors the stream", async () => {
  const h = await harness(async (writer) =>
    chunked([await writer.head(head()), await writer.write(utf8ToBytes("first"))]),
  )
  const res = await h.tunnel.fetch("/")
  const reader = res.body.getReader()
  const first = await reader.read()
  assert.equal(new TextDecoder().decode(first.value), "first")
  await assert.rejects(reader.read(), channelError)
})

test("bytes of a frame are never delivered before it authenticates", async () => {
  const h = await harness(async (writer) => {
    const head0 = await writer.head(head())
    const frame = await writer.write(utf8ToBytes("secret"))
    frame[frame.length - 1] ^= 1
    return chunked([head0, frame.subarray(0, 10), frame.subarray(10)])
  })
  const reader = (await h.tunnel.fetch("/")).body.getReader()
  await assert.rejects(reader.read(), channelError)
})

/** An outer body served frame by frame on demand, counting the pieces pulled. */
function onDemand(parts: Uint8Array[]): { response: Response; pulled: () => number } {
  let next = 0
  let cancelled: unknown
  const response = new Response(
    new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          if (next < parts.length) {
            controller.enqueue(parts[next++])
          } else {
            controller.close()
          }
        },
        cancel(reason) {
          cancelled = reason ?? "cancelled"
        },
      },
      {
        highWaterMark: 0,
      },
    ),
  )
  return {
    response,
    pulled: () => (cancelled === undefined ? next : -1),
  }
}

test("the body is read on demand, at most one frame ahead of the consumer", async () => {
  let pulled = () => 0
  const h = await harness(async (writer) => {
    const parts = [await writer.head(head())]
    for (let i = 0; i < 5; i++) {
      parts.push(await writer.write(utf8ToBytes(`chunk ${i}`)))
    }
    parts.push(await writer.finish())
    const served = onDemand(parts)
    pulled = served.pulled
    return served.response
  })
  const res = await h.tunnel.fetch("/")
  assert.ok(pulled() <= 2, `pulled ${pulled()} pieces before the body was read`)
  const reader = res.body.getReader()
  for (let i = 0; i < 3; i++) {
    const { value } = await reader.read()
    assert.equal(new TextDecoder().decode(value), `chunk ${i}`)
    assert.ok(pulled() <= i + 3, `pulled ${pulled()} pieces after ${i + 1} chunks`)
  }
})

test("cancelling the body cancels the outer response", async () => {
  let pulled = () => 0
  const h = await harness(async (writer) => {
    const served = onDemand([
      await writer.head(head()),
      await writer.write(utf8ToBytes("one")),
      await writer.write(utf8ToBytes("two")),
      await writer.finish(),
    ])
    pulled = served.pulled
    return served.response
  })
  const res = await h.tunnel.fetch("/")
  const reader = res.body.getReader()
  await reader.read()
  await reader.cancel()
  assert.equal(pulled(), -1)
})

test("the request's signal reaches the outer fetch", async () => {
  const controller = new AbortController()
  const h = await harness(whole("x"))
  await h.tunnel.fetch("/", {
    signal: controller.signal,
  })
  assert.equal(h.sent[0].init.signal, controller.signal)
})

test("an abort while streaming surfaces as the abort", async () => {
  const controller = new AbortController()
  const h = await harness(async (writer) => {
    const head0 = await writer.head(head())
    const frame = await writer.write(utf8ToBytes("one"))
    return new Response(
      new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(head0)
          c.enqueue(frame)
          controller.signal.addEventListener("abort", () => c.error(controller.signal.reason))
        },
      }),
    )
  })
  const reader = (
    await h.tunnel.fetch("/", {
      signal: controller.signal,
    })
  ).body.getReader()
  await reader.read()
  controller.abort()
  await assert.rejects(reader.read(), (e: unknown) => e === controller.signal.reason)
})

/** A Response as a runtime without body streams gives it: `body` null or absent. */
function bodyless(bytes: Uint8Array, body: "null" | "absent", status = 200): Response {
  return {
    status,
    ...(body === "null" && {
      body: null,
    }),
    arrayBuffer: () => Promise.resolve(bytes.slice().buffer),
  } as unknown as Response
}

for (const body of ["null", "absent"] as const) {
  test(`a runtime without Response.body (${body}) reads the whole body under the same rules`, async () => {
    const good = await harness(async (writer) =>
      bodyless(
        concatBytes(
          await writer.head(head()),
          await writer.write(utf8ToBytes("whole")),
          await writer.finish(),
        ),
        body,
      ),
    )
    assert.equal(await (await good.tunnel.fetch("/")).text(), "whole")
    const cut = await harness(async (writer) =>
      bodyless(
        concatBytes(await writer.head(head()), await writer.write(utf8ToBytes("cut"))),
        body,
      ),
    )
    await assert.rejects((await cut.tunnel.fetch("/")).text(), channelError)
  })

  test(`a runtime without Response.body (${body}) ends the session on 401 channel_error`, async () => {
    const h = await harness(() =>
      Promise.resolve(bodyless(utf8ToBytes(envelope("channel_error")), body, 401)),
    )
    await assert.rejects(
      h.tunnel.fetch("/"),
      (e: unknown) => channelError(e) && (e as C8sVerifyError).details.code === "channel_error",
    )
    assert.equal(h.tunnel.ended, "channel_error")
  })
}

test("concurrent requests each get their own response", async () => {
  const h = await harness(async (writer, opened) => {
    const { path } = cborDecode(opened.plaintext) as { path: string }
    // Answer in reverse order of arrival.
    await new Promise((resolve) => setTimeout(resolve, path === "/0" ? 30 : 0))
    return whole(`reply to ${path}`)(writer, opened)
  })
  const paths = Array.from(
    {
      length: 8,
    },
    (_, i) => `/${i}`,
  )
  const texts = await Promise.all(paths.map(async (path) => (await h.tunnel.fetch(path)).text()))
  assert.deepEqual(
    texts,
    paths.map((path) => `reply to ${path}`),
  )
})

test("a malformed response head is refused", async () => {
  for (const bad of [
    cborEncode([1, 2]),
    cborEncode({
      status: "200",
    }),
    Uint8Array.of(0xff),
  ]) {
    const h = await harness(async (writer) => chunked([await writer.head(bad, true)]))
    await assert.rejects(h.tunnel.fetch("/"), channelError)
  }
})

const outer =
  (status: number, body: string): Respond =>
  () =>
    Promise.resolve(
      new Response(body, {
        status,
      }),
    )

const envelope = (code: string) =>
  JSON.stringify({
    error: code,
    message: "m",
  })

test("a non-200 outer response carries its status and the envelope's code", async () => {
  const cases = [
    {
      status: 400,
      body: envelope("request_replayed"),
      code: "request_replayed",
    },
    {
      status: 503,
      body: envelope("tunnel_busy"),
      code: "tunnel_busy",
    },
    {
      status: 413,
      body: "<html>413</html>",
      code: undefined,
    },
    {
      status: 429,
      body: "slow down",
      code: undefined,
    },
    {
      status: 400,
      body: envelope("Not A Code!"),
      code: undefined,
    },
  ]
  for (const c of cases) {
    const h = await harness(outer(c.status, c.body))
    await assert.rejects(
      h.tunnel.fetch("/"),
      (e: unknown) =>
        channelError(e) &&
        (e as C8sVerifyError).details.sealed === false &&
        (e as C8sVerifyError).details.status === c.status &&
        (e as C8sVerifyError).details.code === c.code,
      c.body,
    )
    assert.equal(h.tunnel.ended, undefined, `${c.status} ${c.body} ended the session`)
  }
})

test("an outer error body is read only up to a bounded prefix", async () => {
  let pulled = 0
  const h = await harness(() =>
    Promise.resolve(
      new Response(
        new ReadableStream<Uint8Array>(
          {
            pull(controller) {
              pulled++
              controller.enqueue(new Uint8Array(1024).fill(0x20))
            },
          },
          {
            highWaterMark: 0,
          },
        ),
        {
          status: 502,
        },
      ),
    ),
  )
  await assert.rejects(h.tunnel.fetch("/"), channelError)
  assert.ok(pulled <= 5, `read ${pulled} KiB of an endless error body`)
})

test("only 401 channel_error, sealed or not, ends a following session", async () => {
  const cases: [string, Respond, string | undefined][] = [
    ["unsealed 401 channel_error", outer(401, envelope("channel_error")), "channel_error"],
    [
      "sealed 401 channel_error",
      async (writer) =>
        new Response(
          await writer.refuse({
            status: 401,
            code: "channel_error",
          }),
        ),
      "channel_error",
    ],
    ["unsealed 503 route_digest_changed", outer(503, envelope("route_digest_changed")), undefined],
    [
      "unsealed 503 router_digest_changed",
      outer(503, envelope("router_digest_changed")),
      undefined,
    ],
    [
      "sealed 503 route_digest_changed",
      async (writer) =>
        new Response(
          await writer.refuse({
            status: 503,
            code: "route_digest_changed",
            routeDigest: new Uint8Array(32),
          }),
        ),
      undefined,
    ],
    [
      "sealed 400 channel_error",
      async (writer) =>
        new Response(
          await writer.refuse({
            status: 400,
            code: "channel_error",
          }),
        ),
      undefined,
    ],
  ]
  for (const [name, respond, ended] of cases) {
    const h = await harness(respond, {
      followDigests: true,
    })
    await assert.rejects(h.tunnel.fetch("/"), channelError, name)
    assert.equal(h.tunnel.ended, ended, name)
    if (ended === undefined) {
      continue
    }
    await assert.rejects(
      h.tunnel.fetch("/"),
      (e: unknown) => channelError(e) && (e as C8sVerifyError).details.ended === ended,
    )
    assert.equal(h.sent.length, 1, `${name}: a later request was sent`)
  }
})

for (const refusal of [
  {
    status: 503,
    code: "route_digest_changed",
    routeDigest: new Uint8Array(32).fill(0xa0),
  },
  {
    status: 503,
    code: "router_digest_changed",
    taCertPem: "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
  },
] satisfies Refusal[]) {
  test(`a sealed ${refusal.code} ends a strict session`, async () => {
    const h = await harness(async (writer) => new Response(await writer.refuse(refusal)))
    assert.equal(h.tunnel.followDigests, false)
    const prepared = await h.tunnel.prepare("/")
    await assert.rejects(
      prepared.send(),
      (e: unknown) =>
        channelError(e) &&
        (e as C8sVerifyError).details.sealed === true &&
        (e as C8sVerifyError).details.code === refusal.code &&
        (e as C8sVerifyError).message.includes("the session ended"),
    )
    assert.equal(h.tunnel.ended, refusal.code)
    // Not repeatable on this session: neither the same sealed bytes nor a new request go out.
    for (const again of [
      () => prepared.send(),
      () =>
        h.tunnel.fetch("/", {
          repeatable: true,
        }),
    ]) {
      await assert.rejects(
        again(),
        (e: unknown) => channelError(e) && (e as C8sVerifyError).details.ended === refusal.code,
      )
    }
    assert.equal(h.sent.length, 1)
  })

  test(`an unsealed ${refusal.code} leaves a strict session live`, async () => {
    const h = await harness(outer(503, envelope(refusal.code)))
    await assert.rejects(h.tunnel.fetch("/"), channelError)
    assert.equal(h.tunnel.ended, undefined)
  })
}

test("a strict session refuses expected digests before sealing", async () => {
  const r = await routed({})
  const expect = {
    route: [new Uint8Array(32)],
  }
  const usage = (e: unknown) =>
    e instanceof C8sVerifyError &&
    e.code === "invalid_request" &&
    e.message.includes("strict session")
  await assert.rejects(r.tunnel.fetch("/", { expect }), usage)
  await assert.rejects(r.tunnel.prepare("/", { expect }), usage)
  assert.throws(() => (r.tunnel.expect = expect), usage)
  r.tunnel.expect = undefined
  assert.equal(r.sent.length, 0)
  assert.equal(await (await r.tunnel.fetch("/")).text(), "null")
  assert.equal(r.tunnel.ended, undefined)
})

test("close erases the secret: later requests fail without being sent", async () => {
  const h = await harness(whole("x"))
  await (await h.tunnel.fetch("/")).text()
  h.tunnel.close()
  assert.equal(h.tunnel.ended, "closed")
  await assert.rejects(h.tunnel.fetch("/"), channelError)
  assert.equal(h.sent.length, 1)
})

test("past the deadline a request fails without being sent", async () => {
  let now = NOW
  const h = await harness(whole("x"), {
    expiresAt: NOW + 10,
    now: () => now,
  })
  await (await h.tunnel.fetch("/")).text()
  now = NOW + 10
  await assert.rejects(h.tunnel.fetch("/"), channelError)
  assert.equal(h.tunnel.ended, "expired")
  assert.equal(h.sent.length, 1)
})

test("a response whose key is derived completes after the session ends", async () => {
  const ref: { tunnel?: Tunnel } = {}
  const h = await harness(async (writer) => {
    const parts = [
      await writer.head(head()),
      await writer.write(utf8ToBytes("late")),
      await writer.finish(),
    ]
    return new Response(
      new ReadableStream<Uint8Array>(
        {
          start(controller) {
            controller.enqueue(parts[0])
          },
          pull(controller) {
            ref.tunnel!.close()
            controller.enqueue(concatBytes(parts[1], parts[2]))
            controller.close()
          },
        },
        {
          highWaterMark: 0,
        },
      ),
    )
  })
  ref.tunnel = h.tunnel
  const res = await h.tunnel.fetch("/")
  assert.equal(await res.text(), "late")
  assert.equal(h.tunnel.ended, "closed")
})

test("a response that arrives after the session ended is not opened", async () => {
  const ref: { tunnel?: Tunnel } = {}
  const h = await harness(async (writer) => {
    ref.tunnel!.close()
    return whole("x")(writer, {} as OpenedRequest)
  })
  ref.tunnel = h.tunnel
  await assert.rejects(h.tunnel.fetch("/"), channelError)
})

test("a request in flight when the session ends fails as sent, unlike one never sent", async () => {
  let now = NOW
  const h = await harness(
    async (writer) => {
      now = NOW + 10
      return whole("x")(writer, {} as OpenedRequest)
    },
    {
      expiresAt: NOW + 10,
      now: () => now,
    },
  )
  const inFlight = await h.tunnel.fetch("/").catch((e: unknown) => e)
  const neverSent = await h.tunnel.fetch("/").catch((e: unknown) => e)
  assert.ok(inFlight instanceof C8sVerifyError && neverSent instanceof C8sVerifyError)
  assert.equal(inFlight.code, "channel_error")
  assert.equal(neverSent.code, "channel_error")
  assert.deepEqual(inFlight.details, {
    ended: "expired",
    sent: true,
  })
  assert.deepEqual(neverSent.details, {
    ended: "expired",
  })
  assert.notEqual(inFlight.message, neverSent.message)
  assert.equal(h.sent.length, 1)
})

test("a response that arrives past the deadline is not opened", async () => {
  let now = NOW
  const h = await harness(
    async (writer) => {
      now = NOW + 10
      return whole("x")(writer, {} as OpenedRequest)
    },
    {
      expiresAt: NOW + 10,
      now: () => now,
    },
  )
  await assert.rejects(h.tunnel.fetch("/"), channelError)
  assert.equal(h.tunnel.ended, "expired")
})

test("an abort between reads errors the body and cancels the outer response", async () => {
  const controller = new AbortController()
  let cancelled: unknown
  const h = await harness(async (writer) => {
    const head0 = await writer.head(head())
    return new Response(
      new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(head0)
        },
        cancel(reason) {
          cancelled = reason
        },
      }),
    )
  })
  const reader = (
    await h.tunnel.fetch("/", {
      signal: controller.signal,
    })
  ).body.getReader()
  controller.abort()
  await assert.rejects(reader.closed, (e: unknown) => e === controller.signal.reason)
  assert.equal(cancelled, controller.signal.reason)
})

test("an abort while an outer error body is read surfaces as the abort", async () => {
  const controller = new AbortController()
  const h = await harness(() =>
    Promise.resolve(
      new Response(
        new ReadableStream<Uint8Array>({
          // The body stalls until the caller gives up while reading it.
          pull(c) {
            controller.abort()
            c.error(controller.signal.reason)
          },
        }),
        {
          status: 502,
        },
      ),
    ),
  )
  await assert.rejects(
    h.tunnel.fetch("/", {
      signal: controller.signal,
    }),
    (e: unknown) => e === controller.signal.reason,
  )
})

test("an abort stops a body already received in full", async () => {
  const controller = new AbortController()
  const h = await harness(
    async (writer) =>
      new Response(
        concatBytes(
          await writer.head(head()),
          await writer.write(utf8ToBytes("one")),
          await writer.write(utf8ToBytes("two")),
          await writer.finish(),
        ),
      ),
  )
  const reader = (
    await h.tunnel.fetch("/", {
      signal: controller.signal,
    })
  ).body.getReader()
  await reader.read()
  controller.abort()
  await assert.rejects(reader.read(), (e: unknown) => e === controller.signal.reason)
})

test("a request over 8 MiB sealed is refused before sending", async () => {
  const h = await harness(whole("x"))
  await assert.rejects(
    h.tunnel.fetch("/", {
      method: "POST",
      body: new Uint8Array(MAX_REQUEST_BYTES),
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
  assert.equal(h.sent.length, 0)
})

/** A tunnel against a TunnelServer that applies the router's rules with its own clock. */
async function routed(clocks: {
  holder?: () => number
  server?: () => number
  maxIds?: number
  followDigests?: boolean
}) {
  const { requestSecret } = await deriveSession(
    new Uint8Array(32).fill(0x07),
    new Uint8Array(48).fill(0x33),
  )
  const server = new TunnelServer(SESSION_ID, requestSecret, {
    now: clocks.server ?? (() => NOW),
    maxIds: clocks.maxIds,
  })
  const sent: Uint8Array[] = []
  const tunnel = new Tunnel({
    baseUrl: "https://lb.test",
    prefix: "/.well-known/c8s",
    fetch: async (_input, init) => {
      const body = init?.body as Uint8Array
      sent.push(body)
      const admission = await server.accept(body)
      if ("unsealed" in admission) {
        return new Response(envelope(admission.unsealed.code), {
          status: admission.unsealed.status,
        })
      }
      if ("refused" in admission) {
        return new Response(admission.refused)
      }
      return whole(
        JSON.stringify(admission.request.expect ?? null, (_, v: unknown) =>
          v instanceof Uint8Array ? Array.from(v) : v,
        ),
      )(admission.writer, admission.opened)
    },
    sessionId: SESSION_ID,
    requestSecret,
    expiresAt: NOW + 3600,
    now: clocks.holder ?? (() => NOW),
    followDigests: clocks.followDigests,
  })
  return { tunnel, server, sent }
}

const refused =
  (code: string, more: Record<string, unknown> = {}) =>
  (e: unknown) =>
    channelError(e) &&
    (e as C8sVerifyError).details.sealed === true &&
    (e as C8sVerifyError).details.code === code &&
    Object.entries(more).every(
      ([k, v]) => assert.deepEqual((e as C8sVerifyError).details[k], v) === undefined,
    )

test("a sealed refusal surfaces with its status, code and members on a following session", async () => {
  const routeDigest = new Uint8Array(32).fill(0xa0)
  const pem = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n"
  const cases: [Refusal, Record<string, unknown>][] = [
    [
      {
        status: 400,
        code: "request_replayed",
      },
      {},
    ],
    [
      {
        status: 400,
        code: "request_expired",
      },
      {},
    ],
    [
      {
        status: 400,
        code: "clock_skew",
        time: NOW - 100,
      },
      {
        time: NOW - 100,
      },
    ],
    [
      {
        status: 503,
        code: "tunnel_busy",
      },
      {},
    ],
    [
      {
        status: 503,
        code: "route_digest_changed",
        routeDigest,
      },
      { routeDigest },
    ],
    [
      {
        status: 503,
        code: "router_digest_changed",
        taCertPem: pem,
      },
      {
        taCertPem: pem,
      },
    ],
  ]
  for (const [refusal, members] of cases) {
    const h = await harness(async (writer) => new Response(await writer.refuse(refusal)), {
      followDigests: true,
    })
    await assert.rejects(
      h.tunnel.fetch("/"),
      refused(refusal.code, {
        status: refusal.status,
        ...members,
      }),
      refusal.code,
    )
    assert.equal(h.tunnel.ended, undefined, refusal.code)
  }
})

test("a refusal with headers or more than one frame is malformed", async () => {
  const refusal = cborEncode({
    status: 400,
    error: "request_replayed",
  })
  const cases: Record<string, Respond> = {
    "refusal with headers": async (writer) =>
      new Response(
        await writer.head(
          cborEncode({
            status: 400,
            error: "request_replayed",
            headers: [],
          }),
          true,
        ),
      ),
    "refusal followed by a frame": async (writer) =>
      new Response(concatBytes(await writer.head(refusal), await writer.finish())),
    "refusal with an empty error": async (writer) =>
      new Response(
        await writer.head(
          cborEncode({
            status: 400,
            error: "",
          }),
          true,
        ),
      ),
    "clock_skew without time": async (writer) =>
      new Response(
        await writer.head(
          cborEncode({
            status: 400,
            error: "clock_skew",
          }),
          true,
        ),
      ),
    "route_digest_changed with a short digest": async (writer) =>
      new Response(
        await writer.head(
          cborEncode({
            status: 503,
            error: "route_digest_changed",
            route_digest: new Uint8Array(31),
          }),
          true,
        ),
      ),
  }
  for (const [name, respond] of Object.entries(cases)) {
    const h = await harness(respond)
    await assert.rejects(
      h.tunnel.fetch("/"),
      (e: unknown) => channelError(e) && (e as C8sVerifyError).details.sealed === undefined,
      name,
    )
  }
})

test("a response head that repeats a key or mistypes a member is malformed", async () => {
  const rawMap = (...pairs: unknown[]) =>
    concatBytes(Uint8Array.of(0xa0 | (pairs.length / 2)), ...pairs.map((p) => cborEncode(p)))
  for (const bad of [
    rawMap("status", 200, "status", 204),
    rawMap("status", 200, "headers", [["a", 1]]),
    rawMap("status", 200, "headers", null),
    concatBytes(
      cborEncode({
        status: 200,
      }),
      Uint8Array.of(0),
    ),
    Uint8Array.of(0xbf, 0x66, ...utf8ToBytes("status"), 0x18, 0xc8, 0xff),
  ]) {
    const h = await harness(async (writer) => chunked([await writer.head(bad, true)]))
    await assert.rejects(h.tunnel.fetch("/"), channelError)
  }
  // Unknown members are ignored.
  const h = await harness(async (writer) =>
    chunked([
      await writer.head(
        cborEncode({
          status: 204,
          extra: null,
        }),
        true,
      ),
    ]),
  )
  assert.equal((await h.tunnel.fetch("/")).status, 204)
})

test("a byte order mark is part of a response head's text strings", async () => {
  const h = await harness(async (writer) =>
    chunked([
      await writer.head(
        cborEncode({
          status: 200,
          headers: [["x-bom", "\ufeffabc"]],
          "\ufefferror": "not_a_refusal",
        }),
        true,
      ),
    ]),
  )
  const res = await h.tunnel.fetch("/")
  assert.equal(res.status, 200)
  assert.deepEqual(res.headersList, [["x-bom", "\ufeffabc"]])
})

test("a prepared request sends the same bytes each time, and the router runs it once", async () => {
  const r = await routed({})
  const prepared = await r.tunnel.prepare("/once", {
    method: "POST",
    body: "x",
  })
  assert.equal(await (await prepared.send()).text(), "null")
  await assert.rejects(
    prepared.send(),
    refused("request_replayed", {
      status: 400,
    }),
  )
  assert.equal(r.sent.length, 2)
  assert.deepEqual(r.sent[0], r.sent[1])
  assert.equal(prepared.timestamp, NOW)
})

test("a prepared request is not sent once the session ended", async () => {
  const r = await routed({})
  const prepared = await r.tunnel.prepare("/")
  r.tunnel.close()
  await assert.rejects(prepared.send(), channelError)
  assert.equal(r.sent.length, 0)
})

test("a request behind the replay window is refused as expired", async () => {
  let now = NOW
  const r = await routed({
    holder: () => now,
    server: () => NOW + 1000,
  })
  const old = await r.tunnel.prepare("/")
  now = NOW + 120
  await (await r.tunnel.fetch("/")).text()
  await assert.rejects(old.send(), refused("request_expired"))
})

test("a full replay window refuses with a sealed tunnel_busy", async () => {
  const r = await routed({
    maxIds: 1,
  })
  await (await r.tunnel.fetch("/")).text()
  await assert.rejects(
    r.tunnel.fetch("/"),
    refused("tunnel_busy", {
      status: 503,
    }),
  )
})

test("a request that fails authentication is refused unsealed", async () => {
  const [holder, other] = await Promise.all(
    [0x07, 0x08].map((fill) =>
      deriveSession(new Uint8Array(32).fill(fill), new Uint8Array(48).fill(0x33)),
    ),
  )
  const body = await sealRequest(
    holder.requestSecret,
    SESSION_ID,
    cborEncode({
      method: "GET",
      path: "/",
    }),
    new Uint8Array(16),
    BigInt(NOW),
  )
  assert.deepEqual(await new TunnelServer(SESSION_ID, other.requestSecret).accept(body), {
    unsealed: {
      status: 400,
      code: "channel_error",
    },
  })
})

test("an authenticated request with a malformed envelope is refused sealed", async () => {
  const { requestSecret } = await deriveSession(
    new Uint8Array(32).fill(0x07),
    new Uint8Array(48).fill(0x33),
  )
  const server = new TunnelServer(SESSION_ID, requestSecret, {
    now: () => NOW,
  })
  const body = await sealRequest(
    requestSecret,
    SESSION_ID,
    cborEncode({
      method: "GET",
      path: "/",
      body: "text",
    }),
    new Uint8Array(16),
    BigInt(NOW),
  )
  const admission = await server.accept(body)
  assert.ok("refused" in admission)
  assert.deepEqual(admission.refusal, {
    status: 400,
    code: "channel_error",
  })
  assert.equal(server.replay.size, 0)
})

test("after clock_skew the tunnel stamps requests with the router's clock", async () => {
  const r = await routed({
    holder: () => NOW + 500.7,
    server: () => NOW,
  })
  await assert.rejects(
    r.tunnel.fetch("/"),
    refused("clock_skew", {
      time: NOW,
    }),
  )
  const prepared = await r.tunnel.prepare("/")
  assert.equal(prepared.timestamp, NOW)
  assert.equal(await (await prepared.send()).text(), "null")
})

test("a request_expired refusal drops a clock offset the local clock outgrew", async () => {
  let holder = NOW + 500
  const r = await routed({
    holder: () => holder,
    server: () => NOW,
  })
  await assert.rejects(r.tunnel.fetch("/"), refused("clock_skew"))
  assert.equal(await (await r.tunnel.fetch("/")).text(), "null")
  // The local clock is corrected: the learned offset now stamps 500 s behind.
  holder = NOW
  await assert.rejects(r.tunnel.fetch("/"), refused("request_expired"))
  const next = await r.tunnel.prepare("/")
  assert.equal(next.timestamp, NOW)
  assert.equal(await (await next.send()).text(), "null")
})

test("a repeatable request is sealed again once after clock_skew", async () => {
  const r = await routed({
    holder: () => NOW + 500,
    server: () => NOW,
  })
  const res = await r.tunnel.fetch("/", {
    repeatable: true,
  })
  assert.equal(res.status, 200)
  assert.equal(r.sent.length, 2)
  assert.notDeepEqual(r.sent[0].subarray(0, 16), r.sent[1].subarray(0, 16))

  // A router whose clock keeps moving away refuses the second copy too.
  let serverNow = NOW
  const again = await routed({
    holder: () => NOW + 500,
    server: () => (serverNow -= 1000),
  })
  await assert.rejects(
    again.tunnel.fetch("/", {
      repeatable: true,
    }),
    refused("clock_skew"),
  )
  assert.equal(again.sent.length, 2)
})

test("expected digests ride in the envelope: the session's, or the request's own", async () => {
  const route = new Uint8Array(32).fill(0xb0)
  const router = [new Uint8Array(32).fill(0xd0), new Uint8Array(0)]
  const r = await routed({
    followDigests: true,
  })
  assert.equal(await (await r.tunnel.fetch("/")).text(), "null")
  r.tunnel.expect = {
    route: [route],
    router,
  }
  const both = JSON.stringify({
    route: [Array.from(route)],
    router: router.map((d) => Array.from(d)),
  })
  assert.equal(await (await r.tunnel.fetch("/")).text(), both)
  const own = await r.tunnel.fetch("/", {
    expect: {
      route: [route, route],
    },
  })
  assert.equal(
    await own.text(),
    JSON.stringify({
      route: [Array.from(route), Array.from(route)],
    }),
  )
  r.tunnel.expect = undefined
  assert.equal(await (await r.tunnel.fetch("/")).text(), "null")
})

test("expected digests are validated before sealing", async () => {
  const r = await routed({
    followDigests: true,
  })
  const digest = new Uint8Array(32)
  for (const expect of [
    {
      route: [],
    },
    {
      router: [],
    },
    {
      route: Array.from(
        {
          length: 9,
        },
        () => digest,
      ),
    },
    {
      route: [new Uint8Array(31)],
    },
    {
      router: ["00"],
    },
    {
      route: digest,
    },
  ] as unknown as Expect[]) {
    await assert.rejects(
      r.tunnel.fetch("/", { expect }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      JSON.stringify(expect),
    )
    assert.throws(
      () => (r.tunnel.expect = expect),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
    )
  }
  assert.equal(r.sent.length, 0)
})

// The rule table of Go pkg/overenc TestReplayWindowAccept.
test("replay window accepts and refuses as the Go rule table", () => {
  const MAX = 2n ** 64n - 1n
  // A service clock no timestamp leads.
  const LATE = MAX
  type Step = [number, bigint, bigint, ReplayRefusal | undefined]
  const cases: { name: string; maxIds: number; steps: Step[]; remembered: number }[] = [
    {
      name: "first request",
      maxIds: 8,
      steps: [[1, 100n, LATE, undefined]],
      remembered: 1,
    },
    {
      name: "equal timestamp",
      maxIds: 8,
      steps: [
        [1, 100n, LATE, undefined],
        [2, 100n, LATE, undefined],
      ],
      remembered: 2,
    },
    {
      name: "older within window",
      maxIds: 8,
      steps: [
        [1, 200n, LATE, undefined],
        [2, 81n, LATE, undefined],
      ],
      remembered: 2,
    },
    {
      name: "exactly at window edge",
      maxIds: 8,
      steps: [
        [1, 200n, LATE, undefined],
        [2, 80n, LATE, "request_expired"],
      ],
      remembered: 1,
    },
    {
      name: "replayed id",
      maxIds: 8,
      steps: [
        [1, 100n, LATE, undefined],
        [1, 100n, LATE, "request_replayed"],
      ],
      remembered: 1,
    },
    {
      name: "replay after eviction",
      maxIds: 8,
      steps: [
        [1, 100n, LATE, undefined],
        [2, 220n, LATE, undefined],
        [1, 100n, LATE, "request_expired"],
      ],
      remembered: 1,
    },
    {
      name: "high raise evicts",
      maxIds: 8,
      steps: [
        [1, 100n, LATE, undefined],
        [2, 150n, LATE, undefined],
        [3, 250n, LATE, undefined],
      ],
      remembered: 2,
    },
    {
      name: "set at the bound with the same timestamp",
      maxIds: 2,
      steps: [
        [1, 100n, LATE, undefined],
        [2, 100n, LATE, undefined],
        [3, 100n, LATE, "replay_window_full"],
      ],
      remembered: 2,
    },
    {
      name: "set at the bound short of one window later",
      maxIds: 2,
      steps: [
        [1, 100n, LATE, undefined],
        [2, 100n, LATE, undefined],
        [3, 219n, LATE, "replay_window_full"],
      ],
      remembered: 2,
    },
    {
      name: "set at the bound cleared one window later",
      maxIds: 2,
      steps: [
        [1, 100n, LATE, undefined],
        [2, 100n, LATE, undefined],
        [3, 220n, LATE, undefined],
      ],
      remembered: 1,
    },
    {
      name: "full refusal keeps high",
      maxIds: 2,
      steps: [
        [1, 100n, LATE, undefined],
        [2, 100n, LATE, undefined],
        [3, 219n, LATE, "replay_window_full"],
        [4, 99n, LATE, "replay_window_full"],
      ],
      remembered: 2,
    },
    {
      name: "replay refusal keeps high",
      maxIds: 8,
      steps: [
        [1, 100n, LATE, undefined],
        [1, 500n, LATE, "request_replayed"],
        [2, 100n, LATE, undefined],
      ],
      remembered: 2,
    },
    {
      name: "full refusal remembers nothing",
      maxIds: 1,
      steps: [
        [1, 100n, LATE, undefined],
        [2, 100n, LATE, "replay_window_full"],
        [2, 100n, LATE, "replay_window_full"],
      ],
      remembered: 1,
    },
    {
      name: "high below one window expires nothing",
      maxIds: 8,
      steps: [
        [1, 119n, LATE, undefined],
        [2, 0n, LATE, undefined],
      ],
      remembered: 2,
    },
    {
      name: "high at one window expires timestamp zero",
      maxIds: 8,
      steps: [
        [1, 120n, LATE, undefined],
        [2, 0n, LATE, "request_expired"],
      ],
      remembered: 1,
    },
    {
      name: "uint64 maximum",
      maxIds: 8,
      steps: [
        [1, MAX, LATE, undefined],
        [2, MAX - 119n, LATE, undefined],
        [3, MAX - 120n, LATE, "request_expired"],
      ],
      remembered: 2,
    },
    {
      name: "kept id wins over expiry",
      maxIds: 8,
      steps: [
        [1, 200n, LATE, undefined],
        [1, 50n, LATE, "request_replayed"],
      ],
      remembered: 1,
    },
    {
      name: "kept id wins over clock skew",
      maxIds: 8,
      steps: [
        [1, 100n, 100n, undefined],
        [1, 1000n, 100n, "request_replayed"],
      ],
      remembered: 1,
    },
    {
      name: "at most the clock lead",
      maxIds: 8,
      steps: [[1, 160n, 100n, undefined]],
      remembered: 1,
    },
    {
      name: "beyond the clock lead",
      maxIds: 8,
      steps: [[1, 161n, 100n, "clock_skew"]],
      remembered: 0,
    },
    {
      name: "expiry wins over clock skew after the clock went back",
      maxIds: 8,
      steps: [
        [1, 300n, 300n, undefined],
        [2, 180n, 0n, "request_expired"],
      ],
      remembered: 1,
    },
    {
      name: "clock skew wins over a full set",
      maxIds: 1,
      steps: [
        [1, 100n, 100n, undefined],
        [2, 200n, 100n, "clock_skew"],
      ],
      remembered: 1,
    },
    {
      name: "clock skew refusal keeps high",
      maxIds: 8,
      steps: [
        [1, 200n, 200n, undefined],
        [2, 1000n, 200n, "clock_skew"],
        [3, 81n, 200n, undefined],
      ],
      remembered: 2,
    },
    {
      name: "service clock at zero",
      maxIds: 8,
      steps: [
        [1, 60n, 0n, undefined],
        [2, 61n, 0n, "clock_skew"],
      ],
      remembered: 1,
    },
    {
      name: "service clock at the uint64 maximum",
      maxIds: 8,
      steps: [[1, MAX, MAX, undefined]],
      remembered: 1,
    },
  ]
  const id = (n: number) => {
    const out = new Uint8Array(16)
    out[0] = n
    return out
  }
  for (const c of cases) {
    const w = new ReplayWindow(c.maxIds)
    c.steps.forEach(([n, timestamp, now, want], i) => {
      assert.equal(
        w.accept(id(n), timestamp, now),
        want,
        `${c.name} step ${i}: accept(id ${n}, ${timestamp}, now ${now})`,
      )
    })
    assert.equal(w.size, c.remembered, `${c.name}: remembered IDs`)
  }
})

test("a replay window bound below 1 is refused", () => {
  for (const maxIds of [0, -1]) {
    assert.throws(() => new ReplayWindow(maxIds), RangeError)
  }
})

test("a response head nested deeper than the router's CBOR limit is malformed", async () => {
  const nested = (levels: number) =>
    concatBytes(
      cborEncode({
        status: 200,
        extra: null,
      }).subarray(0, -1),
      new Uint8Array(levels - 1).fill(0x81),
      Uint8Array.of(0xf6),
    )
  const ok = await harness(async (writer) => chunked([await writer.head(nested(32), true)]))
  assert.equal((await ok.tunnel.fetch("/")).status, 200)
  const deep = await harness(async (writer) => chunked([await writer.head(nested(33), true)]))
  await assert.rejects(deep.tunnel.fetch("/"), channelError)
})
