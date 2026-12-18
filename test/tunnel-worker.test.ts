// The Worker example's request path (examples/cloudflare-worker/forward.ts)
// against a sender of a stub router's key, and its handler (tunnel-worker.ts)
// against a stub KV.

import { test } from "node:test"
import assert from "node:assert/strict"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { build } from "esbuild"

import {
  DEFAULT_MAX_UPLOAD_BYTES,
  MAX_UPLOAD_BYTES,
  forward,
  type DigestRefusal,
} from "../examples/cloudflare-worker/forward.js"
import { KEY_KEY, RETIRED_KEY, rotateAt, toHex } from "../examples/cloudflare-worker/key-store.js"
import type { Refusal } from "../src/envelope.js"
import { openSender } from "../src/sender.js"
import { bytesToBase64Url } from "../src/base64.js"
import { cborEncode } from "../src/cbor.js"
import { RouterKeyServer } from "../src/tunnel-server.js"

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
  /** The signal of every POST. */
  signals: (AbortSignal | null | undefined)[]
  /** Set once the Worker cancelled the outer response. */
  cancelled: boolean
}

/** A sender on `clock` whose router answers every request with `backend`. */
async function sender(
  backend: Backend,
  clock = {
    now: NOW,
  },
) {
  const server = await RouterKeyServer.fromSeed(
    crypto.getRandomValues(new Uint8Array(16)),
    crypto.getRandomValues(new Uint8Array(32)),
    {
      now: () => clock.now,
    },
  )
  const stub: Stub = {
    bodies: [],
    headers: [],
    signals: [],
    cancelled: false,
  }
  const h = openSender(
    {
      version: 1,
      keyId: bytesToBase64Url(server.keyId),
      xwingEk: bytesToBase64Url(server.ek),
      routeDigests: ["ab".repeat(32)],
      routerDigests: [""],
      expiresAt: NOW + 3600,
    },
    {
      baseUrl: "https://lb.test",
      now: () => clock.now,
      fetch: async (_input, init) => {
        stub.signals.push(init?.signal)
        if (backend.outer !== undefined) {
          return new Response(null, {
            status: backend.outer,
          })
        }
        const admission = await server.accept(init?.body as Uint8Array)
        if (!("writer" in admission)) {
          throw new Error("the stub router refused the request")
        }
        stub.bodies.push(admission.request.body)
        stub.headers.push(admission.request.headers)
        backend.onOpen?.()
        const writer = admission.writer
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
  const { h } = await sender({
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
  const { h } = await sender({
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
    const { h, stub } = await sender({
      status,
      body: new Uint8Array([1]),
    })
    const res = await forward(new Request("https://worker.test/"), h)
    assert.deepEqual(await errorOf(res), [502, "tunnel_failed"])
    assert.ok(stub.cancelled)
  })
}

test("forward seals an upload at the default limit", async () => {
  const { h, stub } = await sender({
    status: 204,
  })
  const request = new Request("https://worker.test/", {
    method: "POST",
    body: new Uint8Array(DEFAULT_MAX_UPLOAD_BYTES).fill(7),
  })
  assert.equal((await forward(request, h)).status, 204)
  assert.equal(stub.bodies[0].length, DEFAULT_MAX_UPLOAD_BYTES)
})

test("forward seals an upload at the largest limit with large headers", async () => {
  const { h, stub } = await sender({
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
  const res = await forward(request, h, undefined, MAX_UPLOAD_BYTES)
  assert.equal(res.status, 204)
  assert.equal(stub.bodies[0].length, MAX_UPLOAD_BYTES)
})

test("forward reads an upload without a length into one growing buffer", async () => {
  const { h, stub } = await sender({
    status: 204,
  })
  const chunks = [new Uint8Array(100 << 10).fill(1), new Uint8Array(3).fill(2)]
  const request = new Request("https://worker.test/", {
    method: "POST",
    body: new ReadableStream<Uint8Array>({
      pull: (c) => {
        const chunk = chunks.shift()
        if (chunk === undefined) {
          c.close()
        } else {
          c.enqueue(chunk)
        }
      },
    }),
    duplex: "half",
  } as RequestInit)
  assert.equal(request.headers.get("content-length"), null)
  assert.equal((await forward(request, h)).status, 204)
  assert.equal(stub.bodies[0].length, (100 << 10) + 3)
  assert.deepEqual(stub.bodies[0].subarray(-4), new Uint8Array([1, 2, 2, 2]))
})

test("forward drops the client's forwarding headers and what Cloudflare adds about the client", async () => {
  const { h, stub } = await sender({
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
  const { h, stub } = await sender({
    status: 204,
  })
  const request = new Request("https://worker.test/", {
    method: "POST",
    body: new Uint8Array(DEFAULT_MAX_UPLOAD_BYTES + 1),
  })
  assert.deepEqual(await errorOf(await forward(request, h)), [413, "upload_too_large"])
  assert.equal(stub.bodies.length, 0)
})

test("forward refuses a declared length over the limit before reading the upload", async () => {
  const { h, stub } = await sender({
    status: 204,
  })
  let pulled = false
  const request = new Request("https://worker.test/", {
    method: "POST",
    headers: {
      "content-length": String(DEFAULT_MAX_UPLOAD_BYTES + 1),
    },
    body: new ReadableStream<Uint8Array>(
      {
        pull: () => {
          pulled = true
        },
      },
      // Pulled only when read.
      {
        highWaterMark: 0,
      },
    ),
    duplex: "half",
  } as RequestInit)
  assert.deepEqual(await errorOf(await forward(request, h)), [413, "upload_too_large"])
  assert.equal(pulled, false)
  assert.equal(stub.bodies.length, 0)
})

test("forward passes the client's signal to the sender", async () => {
  const { h, stub } = await sender({
    status: 204,
  })
  const request = new Request("https://worker.test/")
  assert.equal((await forward(request, h)).status, 204)
  assert.equal(stub.signals[0], request.signal)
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
  test(`forward answers 503 on ${refusal.code} and the sender stays live`, async () => {
    const backend: Backend = {
      status: 200,
      refuse: refusal,
    }
    const { h } = await sender(backend)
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

test("forward answers 502 on other sealed refusals and reports nothing", async () => {
  const { h } = await sender({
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

test("forward answers 502 naming an unsealed refusal, and the sender stays live", async () => {
  const backend: Backend = {
    status: 204,
    outer: 429,
  }
  const { h } = await sender(backend)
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

test("forward answers 502 for a request in flight when the record expires, and 503 after", async () => {
  const clock = {
    now: NOW,
  }
  const { h } = await sender(
    {
      status: 204,
      onOpen: () => {
        clock.now = NOW + 3600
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
    "sender_ended",
  ])
})

test("forward answers 502 for a transport failure after sending, even once the sender has ended", async () => {
  const clock = {
    now: NOW,
  }
  const { h } = await sender(
    {
      status: 204,
      onOpen: () => {
        clock.now = NOW + 3600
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

test("the refresher replaces a record before it expires", () => {
  assert.equal(toHex(new Uint8Array(32).fill(0x0f)), "0f".repeat(32))
  assert.equal(
    rotateAt({
      version: 1,
      keyId: "k",
      xwingEk: "",
      routeDigests: [],
      routerDigests: [],
      expiresAt: NOW + 3600,
    }),
    NOW + 3600 - 12 * 60,
  )
})

/** The Worker's fetch handler, bundled with the sender entry point from the source tree. */
async function workerFetch(): Promise<
  (
    request: Request,
    env: unknown,
    ctx: { waitUntil(p: Promise<unknown>): void },
  ) => Promise<Response>
> {
  const root = join(dirname(fileURLToPath(import.meta.url)), "..")
  const bundle = await build({
    entryPoints: [join(root, "examples", "cloudflare-worker", "tunnel-worker.ts")],
    bundle: true,
    format: "esm",
    platform: "neutral",
    alias: {
      "@confidential.ai/c8s-verify/sender": join(root, "src", "sender.ts"),
    },
    write: false,
  })
  const source = Buffer.from(bundle.outputFiles[0].text).toString("base64")
  return (await import(`data:text/javascript;base64,${source}`)).default.fetch
}

test("the Worker reports a record it cannot open again once a KV write failed", async () => {
  const fetchHandler = await workerFetch()
  const kv = new Map<string, string>()
  kv.set(
    KEY_KEY,
    JSON.stringify({
      version: 1,
      keyId: "k",
      routeDigests: ["ab".repeat(32)],
      routerDigests: [""],
      expiresAt: NOW + 3600,
    }),
  )
  let failPuts = 1
  const env = {
    UPSTREAM_BASE_URL: "https://lb.test",
    KEYS: {
      get: (key: string) => Promise.resolve(kv.get(key) ?? null),
      put: (key: string, value: string) => {
        if (failPuts-- > 0) {
          return Promise.reject(new Error("KV unavailable"))
        }
        kv.set(key, value)
        return Promise.resolve()
      },
    },
  }
  const request = async () => {
    const pending: Promise<unknown>[] = []
    const res = await fetchHandler(new Request("https://worker.test/"), env, {
      waitUntil: (p) => void pending.push(p),
    })
    await Promise.allSettled(pending)
    return errorOf(res)
  }
  assert.deepEqual(await request(), [503, "record_invalid"])
  assert.equal(kv.has(RETIRED_KEY), false)
  assert.deepEqual(await request(), [503, "record_invalid"])
  assert.deepEqual(JSON.parse(kv.get(RETIRED_KEY)!), {
    keyId: "k",
    expiresAt: NOW + 3600,
    code: "record_invalid",
  })
})
