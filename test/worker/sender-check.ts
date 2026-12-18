// Run the Worker example's sealed path (examples/cloudflare-worker/tunnel-worker.ts,
// with the sender entry point) inside workerd, the Cloudflare Workers runtime,
// against the router's end of a router key (run via `npm run worker-check`).
// It checks that an unsigned record is not used, that requests reach the
// router sealed and come back opened, that a 401 ends the sender without
// touching the stored record, and reports the time one request takes in the
// Worker against a request that seals nothing.

import assert from "node:assert/strict"
import type { IncomingMessage, ServerResponse } from "node:http"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { build } from "esbuild"
import { convertV4MiniflareOptions, Miniflare } from "miniflare"

import { bytesToBase64Url } from "../../src/base64.js"
import { cborEncode } from "../../src/cbor.js"
import { signKeyRecord } from "../../src/router-key.js"
import { RouterKeyServer } from "../../src/tunnel-server.js"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..")
const EXAMPLE = join(ROOT, "examples", "cloudflare-worker")
const KEY = "c8s:key"
const RETIRED = "c8s:retired"
const ROUTE = "ab".repeat(32)
const ROUNDS = 50

async function readBody(req: IncomingMessage): Promise<Uint8Array> {
  const chunks: Buffer[] = []
  for await (const chunk of req) {
    chunks.push(chunk as Buffer)
  }
  return new Uint8Array(Buffer.concat(chunks))
}

async function main() {
  const worker = await build({
    entryPoints: [join(EXAMPLE, "tunnel-worker.ts")],
    bundle: true,
    format: "esm",
    platform: "neutral",
    target: "es2022",
    mainFields: ["module", "main"],
    conditions: ["worker", "browser", "import"],
    alias: {
      "@confidential.ai/c8s-verify/sender": join(ROOT, "src", "sender.ts"),
    },
    write: false,
  })
  const router = await RouterKeyServer.fromSeed(
    crypto.getRandomValues(new Uint8Array(16)),
    crypto.getRandomValues(new Uint8Array(32)),
  )
  const pair = (await crypto.subtle.generateKey(
    {
      name: "Ed25519",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair
  const recordKey = bytesToBase64Url(
    new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)),
  )
  const unsigned = {
    version: 1 as const,
    keyId: bytesToBase64Url(router.keyId),
    xwingEk: bytesToBase64Url(router.ek),
    routeDigests: [ROUTE],
    routerDigests: ["cd".repeat(32)],
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
  }
  const record = await signKeyRecord(unsigned, pair.privateKey)
  let forge401 = false
  const routed: string[] = []
  /** Milliseconds the router spent on each request it opened and answered. */
  const routerMs: number[] = []
  const mf = new Miniflare(
    convertV4MiniflareOptions({
      modules: [
        {
          type: "ESModule",
          path: "worker.mjs",
          contents: worker.outputFiles[0].text,
        },
      ],
      compatibilityDate: "2025-12-01",
      compatibilityFlags: ["enable_request_signal"],
      kvNamespaces: ["KEYS"],
      bindings: {
        UPSTREAM_BASE_URL: "https://router.test",
        RECORD_PUBLIC_KEY: recordKey,
      },
      outboundService: {
        node: async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
          const body = await readBody(req)
          const started = performance.now()
          if (forge401 || req.headers["x-c8s-session"] !== record.keyId) {
            res.writeHead(401, {
              "content-type": "application/json",
            })
            res.end(
              JSON.stringify({
                error: "channel_error",
              }),
            )
            return
          }
          const admission = await router.accept(body)
          if ("unsealed" in admission) {
            res.writeHead(admission.unsealed.status)
            res.end(
              JSON.stringify({
                error: admission.unsealed.code,
              }),
            )
            return
          }
          res.writeHead(200, {
            "content-type": "application/octet-stream",
          })
          if ("refused" in admission) {
            res.end(admission.refused)
            return
          }
          routed.push(admission.request.path)
          res.write(
            await admission.writer.head(
              cborEncode({
                status: 200,
                headers: [["x-routed", "1"]],
              }),
            ),
          )
          res.write(await admission.writer.write(admission.request.body))
          res.end(await admission.writer.finish())
          routerMs.push(performance.now() - started)
        },
      },
    }),
  )
  try {
    const kv = await mf.getKVNamespace("KEYS")
    const send = (path: string, body?: string) =>
      mf.dispatchFetch(`https://worker.test${path}`, {
        method: body === undefined ? "GET" : "POST",
        body,
      })

    // A record the refresher did not sign is not used.
    await kv.put(KEY, JSON.stringify(unsigned))
    const refused = await send("/")
    assert.equal(((await refused.json()) as { error: string }).error, "record_invalid")
    await waitFor(async () => (await kv.get(RETIRED)) !== null)
    await kv.delete(KEY)
    await kv.delete(RETIRED)

    // Before the refresher stored a record: answered without sealing anything.
    const missing = await send("/")
    assert.equal(missing.status, 503)
    assert.equal(((await missing.json()) as { error: string }).error, "record_missing")
    const baseline = await timed(() => send("/").then((r) => r.arrayBuffer()))

    await kv.put(KEY, JSON.stringify(record))
    const res = await send("/v1/echo", "sealed in workerd")
    assert.equal(res.status, 200, await res.clone().text())
    assert.equal(res.headers.get("x-routed"), "1")
    assert.equal(await res.text(), "sealed in workerd")
    const sealed = await timed(() => send("/v1/echo", "x").then((r) => r.arrayBuffer()))
    assert.equal(routed.length, 1 + ROUNDS)
    const router = routerMs.slice(1).reduce((a, b) => a + b, 0) / ROUNDS

    // A forged 401 ends this isolate's sender; the record stays in KV.
    forge401 = true
    assert.equal((await send("/")).status, 502)
    forge401 = false
    const ended = await send("/")
    assert.equal(((await ended.json()) as { error: string }).error, "sender_ended")
    assert.equal(await kv.get(KEY), JSON.stringify(record))
    await waitFor(async () => (await kv.get(RETIRED)) !== null)
    // A newer record opens a new sender.
    await kv.put(
      KEY,
      JSON.stringify(
        await signKeyRecord(
          {
            ...unsigned,
            expiresAt: unsigned.expiresAt + 1,
          },
          pair.privateKey,
        ),
      ),
    )
    assert.equal((await send("/v1/echo", "again")).status, 200)

    console.log(
      `ok   the sealed Worker example in workerd: about ${(sealed - baseline - router).toFixed(1)} ms ` +
        `per request in the Worker (${sealed.toFixed(1)} ms a request, less ${baseline.toFixed(1)} ms ` +
        `for one that seals nothing and ${router.toFixed(1)} ms in the router; mean of ${ROUNDS})`,
    )
  } finally {
    await mf.dispose()
  }
}

/** Mean milliseconds of ROUNDS sequential runs of `run`, from the host. */
async function timed(run: () => Promise<unknown>): Promise<number> {
  await run()
  const started = performance.now()
  for (let i = 0; i < ROUNDS - 1; i++) {
    await run()
  }
  return (performance.now() - started) / (ROUNDS - 1)
}

async function waitFor(done: () => Promise<boolean>): Promise<void> {
  for (let i = 0; i < 100; i++) {
    if (await done()) {
      return
    }
    await new Promise((resolve) => setTimeout(resolve, 20))
  }
  assert.fail("timed out")
}

await main()
