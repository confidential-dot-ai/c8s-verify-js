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
import { fetchIntelTdxCollateral } from "../examples/cloudflare-worker/collateral.js"
import {
  CHAIN_FLOOR_KEY,
  KEY_KEY,
  RETIRED_KEY,
  rotateAt,
  toHex,
} from "../examples/cloudflare-worker/key-store.js"
import { signKeyRecord, type KeyRecord } from "../src/router-key.js"
import { C8sVerifyError } from "../src/errors.js"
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
      routerDigests: ["cd".repeat(32)],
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

test("forward streams the backend's response and adds cache-control: no-store when omitted", async () => {
  const { h } = await sender({
    status: 201,
    headers: [["x-a", "1"]],
    body: new Uint8Array([1, 2]),
  })
  const res = await forward(new Request("https://worker.test/p?q=1"), h)
  assert.equal(res.status, 201)
  assert.equal(res.headers.get("x-a"), "1")
  assert.equal(res.headers.get("cache-control"), "no-store")
  assert.deepEqual(new Uint8Array(await res.arrayBuffer()), new Uint8Array([1, 2]))

  const cached = await sender({
    status: 200,
    headers: [["Cache-Control", "private, max-age=10"]],
    body: new Uint8Array([3]),
  })
  const res2 = await forward(new Request("https://worker.test/"), cached.h)
  assert.equal(res2.headers.get("cache-control"), "private, max-age=10")
})

test("forward fails a bodyless response that carries body bytes after one frame", async () => {
  const { h, stub } = await sender({
    status: 204,
    body: new Uint8Array([1, 2, 3]),
  })
  const res = await forward(new Request("https://worker.test/"), h)
  assert.deepEqual(await errorOf(res), [502, "tunnel_failed"])
  assert.ok(stub.cancelled)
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

test("forward drops cookies, caller authorization by default, forwarding headers and Cloudflare client headers", async () => {
  const { h, stub } = await sender({
    status: 204,
  })
  const request = new Request("https://worker.test/", {
    headers: [
      ["cookie", "sid=secret"],
      ["authorization", "Bearer end-user-token"],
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
  const res = await forward(request, h)
  assert.equal(res.status, 204)
  assert.equal(res.headers.get("cache-control"), "no-store")
  assert.deepEqual(stub.headers[0], [
    ["x-a", "1"],
    ["Host", "lb.test"],
  ])

  // Explicit providerAuthorization replaces caller authorization while still dropping cookies.
  await forward(request.clone(), h, undefined, {
    providerAuthorization: "Bearer provider-key",
  })
  assert.deepEqual(stub.headers[1], [
    ["x-a", "1"],
    ["authorization", "Bearer provider-key"],
    ["Host", "lb.test"],
  ])

  // Opt-in forwardAuthorization passes caller authorization while still dropping cookies.
  await forward(request.clone(), h, undefined, {
    forwardAuthorization: true,
  })
  assert.deepEqual(stub.headers[2], [
    ["authorization", "Bearer end-user-token"],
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
      routerDigests: ["cd".repeat(32)],
      expiresAt: NOW + 3600,
    }),
  )
  let failPuts = 1
  const env = {
    UPSTREAM_BASE_URL: "https://lb.test",
    RECORD_PUBLIC_KEY: bytesToBase64Url(new Uint8Array(32)),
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

test("tunnel-worker refuses a non-https UPSTREAM_BASE_URL with 500 config_invalid without retiring KV", async () => {
  const fetchHandler = await workerFetch()
  const kv = new Map<string, string>()
  const env = {
    UPSTREAM_BASE_URL: "http://lb.test",
    RECORD_PUBLIC_KEY: bytesToBase64Url(new Uint8Array(32)),
    KEYS: {
      get: (key: string) => Promise.resolve(kv.get(key) ?? null),
      put: (key: string, value: string) => {
        kv.set(key, value)
        return Promise.resolve()
      },
    },
  }
  const pending: Promise<unknown>[] = []
  const res = await fetchHandler(new Request("https://worker.test/"), env, {
    waitUntil: (p) => void pending.push(p),
  })
  await Promise.allSettled(pending)
  assert.deepEqual(await errorOf(res), [500, "config_invalid"])
  assert.equal(kv.size, 0)
})

test("tunnel-worker fails closed without a well-formed RECORD_PUBLIC_KEY, before reading KV", async () => {
  const fetchHandler = await workerFetch()
  for (const recordKey of [
    undefined,
    "",
    "  ",
    "not a key",
    bytesToBase64Url(new Uint8Array(31)),
    "A".repeat(42) + "B",
  ]) {
    let reads = 0
    const env = {
      UPSTREAM_BASE_URL: "https://lb.test",
      ...(recordKey !== undefined && {
        RECORD_PUBLIC_KEY: recordKey,
      }),
      KEYS: {
        get: () => {
          reads++
          return Promise.resolve(null)
        },
        put: () => Promise.reject(new Error("no write expected")),
      },
    }
    const res = await fetchHandler(new Request("https://worker.test/"), env, {
      waitUntil: () => undefined,
    })
    assert.deepEqual(await errorOf(res), [500, "config_invalid"], String(recordKey))
    assert.equal(reads, 0)
  }
})

test("tunnel-worker uses only a record signed with RECORD_PUBLIC_KEY, and retires any other", async () => {
  const fetchHandler = await workerFetch()
  const pair = (await crypto.subtle.generateKey(
    {
      name: "Ed25519",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair
  const server = await RouterKeyServer.fromSeed(
    crypto.getRandomValues(new Uint8Array(16)),
    crypto.getRandomValues(new Uint8Array(32)),
  )
  const unsigned: KeyRecord = {
    version: 1,
    keyId: bytesToBase64Url(server.keyId),
    xwingEk: bytesToBase64Url(server.ek),
    routeDigests: ["ab".repeat(32)],
    routerDigests: ["cd".repeat(32)],
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
  }
  const signed = await signKeyRecord(unsigned, pair.privateKey)
  for (const [name, rec] of [
    ["unsigned", unsigned],
    [
      "altered",
      {
        ...signed,
        routeDigests: ["01".repeat(32)],
      },
    ],
  ] as const) {
    const kv = new Map([[KEY_KEY, JSON.stringify(rec)]])
    const env = {
      UPSTREAM_BASE_URL: "https://lb.test",
      RECORD_PUBLIC_KEY: bytesToBase64Url(
        new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)),
      ),
      KEYS: {
        get: (key: string) => Promise.resolve(kv.get(key) ?? null),
        put: (key: string, value: string) => {
          kv.set(key, value)
          return Promise.resolve()
        },
      },
    }
    const pending: Promise<unknown>[] = []
    const res = await fetchHandler(new Request("https://worker.test/"), env, {
      waitUntil: (p) => void pending.push(p),
    })
    await Promise.allSettled(pending)
    assert.deepEqual(await errorOf(res), [503, "record_invalid"], name)
    assert.equal(JSON.parse(kv.get(RETIRED_KEY)!).code, "record_invalid", name)
  }
})

test("collateral validates fmspc and PCK_CA before issuing fetches", async () => {
  for (const badFmspc of ["", "70a06d07000", "70a06d0700000", "70a06d07000z", "70a06d070000&x=1"]) {
    await assert.rejects(
      fetchIntelTdxCollateral(badFmspc, "platform"),
      /config_invalid: FMSPC/,
      badFmspc,
    )
  }
  for (const badCa of ["", "other", "platform&x=1", "PROCESSOR"]) {
    await assert.rejects(
      fetchIntelTdxCollateral("70a06d070000", badCa),
      /config_invalid: PCK_CA/,
      badCa,
    )
  }
})

/** Bundle worker.ts with stubbed pins, wasm, and verifier module for unit testing. */
async function livenessWorker(stubModule: string): Promise<{
  fetch: (request: Request, env: unknown) => Promise<Response>
  scheduled: (
    controller: unknown,
    env: unknown,
    ctx: { waitUntil(p: Promise<unknown>): void },
  ) => Promise<void>
}> {
  const root = join(dirname(fileURLToPath(import.meta.url)), "..")
  const bundle = await build({
    entryPoints: [join(root, "examples", "cloudflare-worker", "worker.ts")],
    bundle: true,
    format: "esm",
    platform: "neutral",
    plugins: [
      {
        name: "worker-stubs",
        setup(b) {
          b.onResolve(
            {
              filter: /^@confidential\.ai\/c8s-verify\/wasm\//,
            },
            () => ({
              path: "stub-wasm",
              namespace: "stub",
            }),
          )
          b.onResolve(
            {
              filter: /^@confidential\.ai\/c8s-verify$/,
            },
            () => ({
              path: "stub-verify",
              namespace: "stub",
            }),
          )
          b.onResolve(
            {
              filter: /^\.\/pins$/,
            },
            () => ({
              path: "stub-pins",
              namespace: "stub",
            }),
          )
          b.onResolve(
            {
              filter: /^\.\/collateral$/,
            },
            () => ({
              path: "stub-collateral",
              namespace: "stub",
            }),
          )
          b.onLoad(
            {
              filter: /^stub-wasm$/,
              namespace: "stub",
            },
            () => ({
              contents: "export default new Uint8Array(0);",
            }),
          )
          b.onLoad(
            {
              filter: /^stub-pins$/,
              namespace: "stub",
            },
            () => ({
              contents:
                'export const TA_IMAGES_JSON = "{}"; export const OPERATOR_KEYS_PEM = "pem";',
            }),
          )
          b.onLoad(
            {
              filter: /^stub-collateral$/,
              namespace: "stub",
            },
            () => ({
              contents: `export async function fetchIntelTdxCollateral() {
              globalThis.__workerTestState.collateralFetches++;
              return {
                tcbInfo: "tcb",
                tcbInfoIssuerChain: "chain",
                qeIdentity: "qe",
                qeIdentityIssuerChain: "qechain",
                pckCrl: new Uint8Array([1]),
                pckCrlIssuerChain: "crlchain",
                rootCaCrl: new Uint8Array([2]),
              };
            }`,
            }),
          )
          b.onLoad(
            {
              filter: /^stub-verify$/,
              namespace: "stub",
            },
            () => ({
              contents: stubModule,
            }),
          )
        },
      },
    ],
    write: false,
  })
  const source = Buffer.from(bundle.outputFiles[0].text).toString("base64")
  return (await import(`data:text/javascript;base64,${source}`)).default
}

test("worker.ts enforces https upstream, strips privacy/credential headers, adds cache-control: no-store, and manages verdict + chainFloor", async (t) => {
  const leaf = "ab".repeat(32)
  const genesis = "11".repeat(32)
  const hash1 = "22".repeat(32)
  const stubState = {
    failVerify: false,
    clientsCreated: 0,
    collateralFetches: 0,
    lastOpts: undefined as Record<string, unknown> | undefined,
    chainFloor: {
      genesis,
      seq: 1,
      hash: hash1,
    },
  }
  ;(globalThis as Record<string, unknown>).__workerTestState = stubState
  t.after(() => {
    delete (globalThis as Record<string, unknown>).__workerTestState
  })

  const w = await livenessWorker(`
    export class C8sVerifyError extends Error {
      constructor(code, message) {
        super(message);
        this.code = code;
      }
    }
    export async function initVerifier() {}
    export function createPublishedClient(opts) {
      const s = globalThis.__workerTestState;
      s.clientsCreated++;
      s.lastOpts = opts;
      return {
        get chainFloor() {
          return s.chainFloor;
        },
        async attestLB() {
          if (s.failVerify) {
            throw new C8sVerifyError("published_denied", "truncated chain");
          }
          return {
            verdict: "verified",
            trustClass: "specific-cluster",
            servingLeafSha256: ${JSON.stringify(leaf)},
          };
        },
      };
    }
  `)

  const kv = new Map<string, string>()
  const putOpts = new Map<string, unknown>()
  const env = {
    UPSTREAM_BASE_URL: "https://api.example.com",
    VERDICT_TTL_SECONDS: "120",
    ROUTER_WORKLOAD_NAME: "c8s-router",
    VERDICTS: {
      get: (k: string) => Promise.resolve(kv.get(k) ?? null),
      put: (k: string, v: string, opts?: unknown) => {
        kv.set(k, v)
        putOpts.set(k, opts)
        return Promise.resolve()
      },
      delete: (k: string) => {
        kv.delete(k)
        return Promise.resolve()
      },
    },
  }

  // Non-https UPSTREAM_BASE_URL gives 500 config_invalid.
  const badRes = await w.fetch(new Request("https://worker.test/"), {
    ...env,
    UPSTREAM_BASE_URL: "http://api.example.com",
  })
  assert.deepEqual(await errorOf(badRes), [500, "config_invalid"])

  // Scheduled run writes verdict (with upstream + expirationTtl) and chainFloor, and passes workloadName.
  const runCron = async (cronEnv: object = env) => {
    const pending: Promise<unknown>[] = []
    await w.scheduled({}, cronEnv, {
      waitUntil: (p) => void pending.push(p),
    })
    await Promise.all(pending)
  }

  // Without the workload pin, the cron fails before any request.
  const logged = t.mock.method(console, "error", () => undefined)
  for (const ROUTER_WORKLOAD_NAME of [undefined, " "]) {
    await runCron({
      ...env,
      ROUTER_WORKLOAD_NAME,
    })
  }
  assert.equal(logged.mock.callCount(), 2)
  for (const call of logged.mock.calls) {
    assert.match(String(call.arguments[1]), /config_invalid: ROUTER_WORKLOAD_NAME/)
  }
  logged.mock.restore()
  assert.equal(stubState.collateralFetches, 0)
  assert.equal(stubState.clientsCreated, 0)
  assert.equal(kv.size, 0)

  await runCron()
  assert.equal(stubState.clientsCreated, 1)
  assert.equal(stubState.lastOpts?.workloadName, "c8s-router")
  assert.deepEqual(JSON.parse(kv.get(CHAIN_FLOOR_KEY)!), {
    genesis,
    seq: 1,
    hash: hash1,
  })
  const storedVerdict = JSON.parse(kv.get("c8s:verdict")!)
  assert.equal(storedVerdict.upstream, "https://api.example.com")
  assert.deepEqual(putOpts.get("c8s:verdict"), {
    expirationTtl: 120,
  })

  // Second cron run reuses the hoisted client in the same isolate.
  await runCron()
  assert.equal(stubState.clientsCreated, 1)

  // Fetch strips cookies, authorization, CF-* and forwarding headers, and appends cache-control: no-store.
  const captured: { headers: Headers; url: string }[] = []
  const origFetch = globalThis.fetch
  globalThis.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
    captured.push({
      url: typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url,
      headers: new Headers(init?.headers),
    })
    return Promise.resolve(
      new Response("ok", {
        status: 200,
        headers: {
          "x-backend": "1",
        },
      }),
    )
  }
  t.after(() => {
    globalThis.fetch = origFetch
  })

  const proxied = await w.fetch(
    new Request("https://worker.test/v1/chat", {
      headers: [
        ["cookie", "sid=1"],
        ["authorization", "Bearer user"],
        ["cf-connecting-ip", "192.0.2.1"],
        ["true-client-ip", "192.0.2.1"],
        ["x-forwarded-for", "192.0.2.1"],
        ["x-real-ip", "192.0.2.1"],
        ["forwarded", "for=192.0.2.1"],
        ["cdn-loop", "cloudflare"],
        ["x-keep", "yes"],
      ],
    }),
    env,
  )
  assert.equal(proxied.status, 200)
  assert.equal(proxied.headers.get("cache-control"), "no-store")
  assert.equal(captured.length, 1)
  for (const stripped of [
    "cookie",
    "authorization",
    "cf-connecting-ip",
    "true-client-ip",
    "x-forwarded-for",
    "x-real-ip",
    "forwarded",
    "cdn-loop",
    "host",
  ]) {
    assert.equal(captured[0].headers.get(stripped), null, stripped)
  }
  assert.equal(captured[0].headers.get("x-keep"), "yes")

  // Verdict bound to another upstream is refused.
  const wrongUpstream = await w.fetch(new Request("https://worker.test/"), {
    ...env,
    UPSTREAM_BASE_URL: "https://other.example.com",
  })
  assert.deepEqual(await errorOf(wrongUpstream), [503, "verdict_invalid"])

  // On C8sVerifyError, cron deletes the cached verdict immediately.
  stubState.failVerify = true
  await runCron()
  assert.equal(kv.has("c8s:verdict"), false)
  // C8sVerifyError was handled inside scheduled(), keeping the chain floor intact.
  assert.equal(kv.has(CHAIN_FLOOR_KEY), true)
  const afterRevoke = await w.fetch(new Request("https://worker.test/"), env)
  assert.deepEqual(await errorOf(afterRevoke), [503, "verdict_missing"])
  assert.ok(C8sVerifyError)
})
