// The Worker example's refresher decisions (examples/cloudflare-worker/refresh.ts)
// against in-memory KV.

import { test } from "node:test"
import assert from "node:assert/strict"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { build } from "esbuild"

import { recordSigner, refresh } from "../examples/cloudflare-worker/refresh.js"
import { bytesToBase64Url } from "../src/base64.js"
import { signKeyRecord, verifyKeyRecord } from "../src/router-key.js"
import {
  KEY_KEY,
  RETIRED_KEY,
  SIGNAL_KEY,
  parseChainFloor,
  parseHttpsBaseUrl,
  type KeyRecord,
} from "../examples/cloudflare-worker/key-store.js"

const NOW = 1_800_000_000
const DIGEST = "ab".repeat(32)
const OLD = "01".repeat(32)
const ROUTER = "cd".repeat(32)

const record = (): KeyRecord => ({
  version: 1,
  keyId: "k1",
  xwingEk: "ek",
  routeDigests: [OLD],
  routerDigests: [ROUTER],
  expiresAt: NOW + 3600,
})

/** The record a handshake verifies: carries only the single active route digest. */
const fresh = (): KeyRecord => ({
  ...record(),
  keyId: "k2",
  routeDigests: [DIGEST],
  expiresAt: NOW + 7200,
})

/** A refresher over KV holding `values`; `valid` checks a stored record, every one by default. */
function refresher(
  values: Record<string, unknown>,
  valid: (raw: string) => Promise<boolean> = () => Promise.resolve(true),
) {
  const kv = new Map(
    Object.entries(values).map(([k, v]) => [k, typeof v === "string" ? v : JSON.stringify(v)]),
  )
  const calls = {
    handshakes: 0,
  }
  const r = {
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
    valid,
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

test("refresh runs a full handshake on route_digest_changed and replaces the route digest cleanly", async () => {
  const { r, kv, calls, stored } = refresher({
    [KEY_KEY]: record(),
    [SIGNAL_KEY]: routeSignal(),
  })
  assert.equal(await refresh(r), "handshake")
  assert.equal(calls.handshakes, 1)
  assert.deepEqual(stored(), fresh())
  assert.deepEqual(stored()?.routeDigests, [DIGEST])
  assert.equal(kv.has(SIGNAL_KEY), false)
})

test("refresh runs a handshake on a router digest change", async () => {
  const { r, kv, calls, stored } = refresher({
    [KEY_KEY]: record(),
    [SIGNAL_KEY]: signal("router_digest_changed", {
      taCertPem: "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
    }),
  })
  assert.equal(await refresh(r), "handshake")
  assert.equal(calls.handshakes, 1)
  assert.deepEqual(stored(), fresh())
  assert.equal(kv.has(SIGNAL_KEY), false)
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
  const { r, kv, stored } = refresher({
    [KEY_KEY]: record(),
    [RETIRED_KEY]: signal("sender_ended"),
    [SIGNAL_KEY]: routeSignal(),
  })
  assert.equal(await refresh(r), "handshake")
  assert.deepEqual(stored(), fresh())
  assert.equal(kv.has(RETIRED_KEY), false)
  assert.equal(kv.has(SIGNAL_KEY), false)
})

test("two overlapping refresh runs keep the newer record and do not delete a newer signal", async () => {
  const { r, kv, stored } = refresher({
    [KEY_KEY]: record(),
    [SIGNAL_KEY]: routeSignal(),
  })
  const newer: KeyRecord = {
    ...fresh(),
    keyId: "k-newer",
    expiresAt: NOW + 9000,
  }
  const newerSignal = JSON.stringify({
    keyId: "k-newer",
    expiresAt: NOW + 9000,
    code: "route_digest_changed",
  })
  r.handshake = () => {
    // Simulate another run finishing and a new signal arriving before this run commits.
    kv.set(KEY_KEY, JSON.stringify(newer))
    kv.set(SIGNAL_KEY, newerSignal)
    return Promise.resolve(fresh())
  }
  assert.equal(await refresh(r), "handshake")
  assert.deepEqual(stored(), newer)
  assert.equal(kv.get(SIGNAL_KEY), newerSignal)
})

test("key-store helpers validate https URLs and persisted chain floors", () => {
  assert.equal(parseHttpsBaseUrl("https://api.example.com")?.origin, "https://api.example.com")
  for (const bad of [
    undefined,
    "",
    "http://api.example.com",
    "ftp://api.example.com",
    "not-a-url",
  ]) {
    assert.equal(parseHttpsBaseUrl(bad), undefined, String(bad))
  }
  assert.equal(parseChainFloor(undefined), undefined)
  assert.equal(parseChainFloor(null), undefined)
  const valid = {
    genesis: "01".repeat(32),
    seq: 3,
    hash: "02".repeat(32),
  }
  assert.deepEqual(parseChainFloor(JSON.stringify(valid)), valid)
  for (const bad of [
    "{not json",
    "null",
    "[]",
    JSON.stringify({
      ...valid,
      seq: -1,
    }),
    JSON.stringify({
      ...valid,
      genesis: "bad",
    }),
    JSON.stringify({
      genesis: "01".repeat(32),
      seq: 0,
      hash: "02".repeat(32),
    }),
  ]) {
    assert.throws(() => parseChainFloor(bad), /invalid chain floor/, bad)
  }
})

/**
 * Run refresh-key.ts with its verifier, pins and collateral stubbed: what it
 * threw, and how many fetches and clients it made.
 */
async function runRefreshKey(
  env: Record<string, string | undefined>,
  run: number,
): Promise<{ error: unknown; fetches: number; clients: number }> {
  const root = join(dirname(fileURLToPath(import.meta.url)), "..")
  const stubs: Record<string, string> = {
    "@confidential.ai/c8s-verify":
      "export function createPublishedClient() { globalThis.__refreshKeyClients++; throw new Error('no client in this test'); }\n" +
      'export { decodeOnePEM } from "./src/pem.ts"; export { signKeyRecord, verifyKeyRecord } from "./src/router-key.ts";',
    "./pins": 'export const TA_IMAGES_JSON = "{}"; export const OPERATOR_KEYS_PEM = "pem";',
    "./collateral": "export async function fetchIntelTdxCollateral() { return {}; }",
  }
  const bundle = await build({
    entryPoints: [join(root, "examples", "cloudflare-worker", "refresh-key.ts")],
    bundle: true,
    format: "esm",
    platform: "node",
    plugins: [
      {
        name: "refresh-key-stubs",
        setup(b) {
          b.onResolve(
            {
              filter: /^(@confidential\.ai\/c8s-verify|\.\/pins|\.\/collateral)$/,
            },
            (args) => ({
              path: args.path,
              namespace: "stub",
            }),
          )
          b.onLoad(
            {
              filter: /.*/,
              namespace: "stub",
            },
            (args) => ({
              contents: stubs[args.path],
              resolveDir: root,
            }),
          )
        },
      },
    ],
    write: false,
  })
  // A distinct URL per run: the module cache would replay the first run.
  const source = Buffer.from(`${bundle.outputFiles[0].text}\n// run ${run}`).toString("base64")
  const saved = Object.fromEntries(Object.keys(env).map((name) => [name, process.env[name]]))
  const savedFetch = globalThis.fetch
  const counts = {
    error: undefined as unknown,
    fetches: 0,
    clients: 0,
  }
  const g = globalThis as Record<string, unknown>
  g.__refreshKeyClients = 0
  globalThis.fetch = () => {
    counts.fetches++
    return Promise.reject(new Error("no network in this test"))
  }
  const apply = (values: Record<string, string | undefined>) => {
    for (const [name, value] of Object.entries(values)) {
      if (value === undefined) {
        delete process.env[name]
      } else {
        process.env[name] = value
      }
    }
  }
  apply(env)
  try {
    await import(`data:text/javascript;base64,${source}`)
  } catch (e) {
    counts.error = e
  } finally {
    apply(saved)
    globalThis.fetch = savedFetch
    counts.clients = g.__refreshKeyClients as number
    delete g.__refreshKeyClients
  }
  return counts
}

async function recordSigningPem(): Promise<string> {
  const { privateKey } = (await crypto.subtle.generateKey(
    {
      name: "Ed25519",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair
  const der = Buffer.from(await crypto.subtle.exportKey("pkcs8", privateKey)).toString("base64")
  return `-----BEGIN PRIVATE KEY-----\n${der}\n-----END PRIVATE KEY-----\n`
}

test("refresh-key.ts requires ROUTER_WORKLOAD_NAME before any request", async () => {
  const env = {
    UPSTREAM_BASE_URL: "https://api.example.com",
    FMSPC: "70a06d070000",
    CF_ACCOUNT_ID: "account",
    KV_NAMESPACE_ID: "namespace",
    CF_API_TOKEN: "token",
    RECORD_SIGNING_KEY: await recordSigningPem(),
  }
  let run = 0
  for (const workloadName of [undefined, "", "  "]) {
    const { error, fetches, clients } = await runRefreshKey(
      {
        ...env,
        ROUTER_WORKLOAD_NAME: workloadName,
      },
      run++,
    )
    assert.match(String(error), /ROUTER_WORKLOAD_NAME/, JSON.stringify(workloadName))
    assert.equal(fetches, 0)
    assert.equal(clients, 0)
  }
  // With the pin set, the run gets as far as KV.
  const pinned = await runRefreshKey(
    {
      ...env,
      ROUTER_WORKLOAD_NAME: "c8s-router",
    },
    run++,
  )
  assert.doesNotMatch(String(pinned.error), /ROUTER_WORKLOAD_NAME/)
  assert.ok(pinned.fetches > 0)
})

test("refresh replaces a stored record the record check refuses, and keeps one it accepts", async () => {
  const pair = (await crypto.subtle.generateKey(
    {
      name: "Ed25519",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair
  const signer = await recordSigner(
    new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey)),
    verifyKeyRecord,
    () => NOW + 60,
  )
  assert.equal(
    signer.publicKey,
    bytesToBase64Url(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey))),
  )
  const { valid } = signer
  const real = (expiresAt: number) => ({
    ...record(),
    version: 1 as const,
    keyId: bytesToBase64Url(new Uint8Array(16).fill(7)),
    xwingEk: bytesToBase64Url(new Uint8Array(1216).fill(9)),
    expiresAt,
  })
  const kept = await signKeyRecord(real(NOW + 3600), signer.signingKey)
  const { r, calls } = refresher(
    {
      [KEY_KEY]: kept,
    },
    valid,
  )
  assert.equal(await refresh(r), "kept")
  assert.equal(calls.handshakes, 0)

  const { privateKey: otherKey } = (await crypto.subtle.generateKey(
    {
      name: "Ed25519",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair
  for (const [name, value] of [
    ["an over-long record", await signKeyRecord(real(NOW + 10 * 365 * 86400), pair.privateKey)],
    ["an unsigned record", real(NOW + 3600)],
    ["a value that is not JSON", "{"],
    ["a record signed by another key", await signKeyRecord(real(NOW + 3600), otherKey)],
    [
      "an altered record",
      {
        ...kept,
        expiresAt: NOW + 3000,
      },
    ],
  ] as const) {
    const { r, calls, stored } = refresher(
      {
        [KEY_KEY]: value,
      },
      valid,
    )
    assert.equal(await refresh(r), "handshake", name)
    assert.equal(calls.handshakes, 1, name)
    assert.deepEqual(stored(), fresh(), name)
  }
})
