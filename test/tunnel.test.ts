// The holder end of the v2 record layer against the server end, with the
// outer response shaped by each test: the holder rules, streaming, the outer
// errors, erasure, and the replay window.

import { test } from "node:test"
import assert from "node:assert/strict"

import { concatBytes, utf8ToBytes } from "../src/base64.js"
import { cborDecode, cborEncode } from "../src/cbor.js"
import { C8sVerifyError } from "../src/errors.js"
import { deriveSession } from "../src/keyagreement.js"
import { MAX_REQUEST_BYTES, Tunnel, type TunnelOptions } from "../src/tunnel.js"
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
      return respond(await server.respond(opened.id), opened)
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

test("the session ends on the outer errors that end it at the router", async () => {
  for (const [status, code] of [
    [401, "channel_error"],
    [503, "route_digest_changed"],
    [503, "router_digest_changed"],
  ] as const) {
    const h = await harness(outer(status, envelope(code)))
    await assert.rejects(h.tunnel.fetch("/"), channelError)
    assert.equal(h.tunnel.ended, code)
    await assert.rejects(
      h.tunnel.fetch("/"),
      (e: unknown) => channelError(e) && (e as C8sVerifyError).details.ended === code,
    )
    assert.equal(h.sent.length, 1, `${status} ${code}: a later request was sent`)
  }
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

// The rule table of Go pkg/overenc TestReplayWindowAccept.
test("replay window accepts and refuses as the Go rule table", () => {
  const MAX = 2n ** 64n - 1n
  type Step = [number, bigint, ReplayRefusal | undefined]
  const cases: { name: string; maxIds: number; steps: Step[]; remembered: number }[] = [
    {
      name: "first request",
      maxIds: 8,
      steps: [[1, 100n, undefined]],
      remembered: 1,
    },
    {
      name: "equal timestamp",
      maxIds: 8,
      steps: [
        [1, 100n, undefined],
        [2, 100n, undefined],
      ],
      remembered: 2,
    },
    {
      name: "older within window",
      maxIds: 8,
      steps: [
        [1, 200n, undefined],
        [2, 81n, undefined],
      ],
      remembered: 2,
    },
    {
      name: "exactly at window edge",
      maxIds: 8,
      steps: [
        [1, 200n, undefined],
        [2, 80n, "request_replayed"],
      ],
      remembered: 1,
    },
    {
      name: "replayed id",
      maxIds: 8,
      steps: [
        [1, 100n, undefined],
        [1, 100n, "request_replayed"],
      ],
      remembered: 1,
    },
    {
      name: "replay after eviction",
      maxIds: 8,
      steps: [
        [1, 100n, undefined],
        [2, 220n, undefined],
        [1, 100n, "request_replayed"],
      ],
      remembered: 1,
    },
    {
      name: "high raise evicts",
      maxIds: 8,
      steps: [
        [1, 100n, undefined],
        [2, 150n, undefined],
        [3, 250n, undefined],
      ],
      remembered: 2,
    },
    {
      name: "set at the bound with the same timestamp",
      maxIds: 2,
      steps: [
        [1, 100n, undefined],
        [2, 100n, undefined],
        [3, 100n, "replay_window_full"],
      ],
      remembered: 2,
    },
    {
      name: "set at the bound short of one window later",
      maxIds: 2,
      steps: [
        [1, 100n, undefined],
        [2, 100n, undefined],
        [3, 219n, "replay_window_full"],
      ],
      remembered: 2,
    },
    {
      name: "set at the bound cleared one window later",
      maxIds: 2,
      steps: [
        [1, 100n, undefined],
        [2, 100n, undefined],
        [3, 220n, undefined],
      ],
      remembered: 1,
    },
    {
      name: "full refusal keeps high",
      maxIds: 2,
      steps: [
        [1, 100n, undefined],
        [2, 100n, undefined],
        [3, 219n, "replay_window_full"],
        [4, 99n, "replay_window_full"],
      ],
      remembered: 2,
    },
    {
      name: "replay refusal keeps high",
      maxIds: 8,
      steps: [
        [1, 100n, undefined],
        [1, 500n, "request_replayed"],
        [2, 100n, undefined],
      ],
      remembered: 2,
    },
    {
      name: "full refusal remembers nothing",
      maxIds: 1,
      steps: [
        [1, 100n, undefined],
        [2, 100n, "replay_window_full"],
        [2, 100n, "replay_window_full"],
      ],
      remembered: 1,
    },
    {
      name: "high below one window expires nothing",
      maxIds: 8,
      steps: [
        [1, 119n, undefined],
        [2, 0n, undefined],
      ],
      remembered: 2,
    },
    {
      name: "uint64 maximum",
      maxIds: 8,
      steps: [
        [1, MAX, undefined],
        [2, MAX - 119n, undefined],
        [3, MAX - 120n, "request_replayed"],
      ],
      remembered: 2,
    },
  ]
  const id = (n: number) => {
    const out = new Uint8Array(16)
    out[0] = n
    return out
  }
  for (const c of cases) {
    const w = new ReplayWindow(c.maxIds)
    c.steps.forEach(([n, timestamp, want], i) => {
      const checked = w.check(id(n), timestamp)
      assert.equal(
        checked === "request_replayed",
        want === "request_replayed",
        `${c.name} step ${i}: check(id ${n}, ${timestamp}) = ${checked}`,
      )
      assert.equal(w.accept(id(n), timestamp), want, `${c.name} step ${i}: accept(id ${n})`)
    })
    assert.equal(w.size, c.remembered, `${c.name}: remembered IDs`)
  }
})

// Go pkg/overenc TestReplayWindowGrowth.
test("replay window growth predicts the change in remembered IDs", () => {
  const cases = [
    {
      name: "empty window",
      accepted: [],
      timestamp: 100n,
      want: 1,
    },
    {
      name: "same second",
      accepted: [100n],
      timestamp: 100n,
      want: 1,
    },
    {
      name: "older within the window",
      accepted: [200n],
      timestamp: 81n,
      want: 1,
    },
    {
      name: "one window later forgets two",
      accepted: [100n, 100n],
      timestamp: 220n,
      want: -1,
    },
  ]
  for (const c of cases) {
    const w = new ReplayWindow(8)
    c.accepted.forEach((timestamp, i) => {
      assert.equal(w.accept(Uint8Array.of(i + 1), timestamp), undefined)
    })
    const before = w.size
    assert.equal(w.growth(c.timestamp), c.want, c.name)
    assert.equal(w.accept(Uint8Array.of(0xff), c.timestamp), undefined)
    assert.equal(w.size - before, c.want, c.name)
  }
})

test("a replay window bound below 1 is refused", () => {
  for (const maxIds of [0, -1]) {
    assert.throws(() => new ReplayWindow(maxIds), RangeError)
  }
})
