// Run attestLB() inside workerd, the Cloudflare Workers runtime, against a
// hostile router (run via `npm run worker-check`). Each answer must fail fast
// with the right error, and an endless one must be cancelled at its cap. Local workerd
// does not enforce the Workers 128 MB heap limit; the caps and the order of
// checks are what keep a run under it.

import assert from "node:assert/strict"
import { generateKeyPairSync, sign } from "node:crypto"
import { readFile } from "node:fs/promises"
import type { ServerResponse } from "node:http"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { build } from "esbuild"
import { convertV4MiniflareOptions, Miniflare } from "miniflare"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..")
const FIX = join(ROOT, "test", "fixtures", "published")
const read = (name: string) => readFile(join(FIX, name), "utf8")
const PREFIX = "/.well-known/c8s"
const CHUNK = new Uint8Array(64 << 10).fill(0x61)

/**
 * Write CHUNK until the client hangs up; resolve with the bytes written. It
 * resolves only once the Worker cancels the body: an uncapped read never ends.
 */
function endless(res: ServerResponse): Promise<number> {
  res.writeHead(200, {
    "content-type": "application/json",
  })
  let written = 0
  return new Promise((resolve) => {
    res.on("close", () => resolve(written))
    const pump = () => {
      while (!res.destroyed) {
        written += CHUNK.length
        if (!res.write(CHUNK)) {
          res.once("drain", pump)
          return
        }
      }
    }
    pump()
  })
}

/** A genesis listing `count` copies of a key in operator_keys, signed by a key no one pins. */
async function hostileGenesisPage(count: number): Promise<string> {
  const real = JSON.parse(await read("log-from-0.json"))
  const genesis = JSON.parse(Buffer.from(real.entries[0].body, "base64").toString())
  const key = generateKeyPairSync("ec", {
    namedCurve: "P-256",
  })
  const pem = key.publicKey
    .export({
      type: "spki",
      format: "pem",
    })
    .toString()
  const body = Buffer.from(
    JSON.stringify({
      ...genesis,
      payload: {
        ...genesis.payload,
        operator_keys: pem.repeat(count),
      },
    }),
  )
  const sig = sign(
    "sha256",
    Buffer.concat([Buffer.from("c8s-cds-chain-sign-v1\0"), body]),
    key.privateKey,
  )
  return JSON.stringify({
    entries: [
      {
        body: body.toString("base64"),
        sig: sig.toString("base64"),
      },
    ],
    head: real.head,
  })
}

interface Case {
  name: string
  trust: "published" | "pinned"
  /** Answer a request for `path`; return the bytes written when streaming. */
  serve: (path: string, res: ServerResponse) => Promise<number | void>
  code: string
  message: RegExp
}

async function main() {
  const worker = await build({
    entryPoints: [join(ROOT, "test", "worker", "attest.worker.ts")],
    bundle: true,
    format: "esm",
    platform: "neutral",
    target: "es2022",
    mainFields: ["module", "main"],
    conditions: ["worker", "browser", "import"],
    external: ["node:*", "*.wasm"],
    write: false,
  })
  const genesisPage = await hostileGenesisPage(11_000)
  const recorded: Record<string, string> = {
    "/log?from=0": await read("log-from-0.json"),
    "/log?from=4": await read("log-from-4.json"),
  }
  const plain = (res: ServerResponse, body: string | undefined) => {
    res.writeHead(body === undefined ? 404 : 200)
    res.end(body ?? "")
  }
  const cases: Case[] = [
    {
      name: `a ${(genesisPage.length / 2 ** 20).toFixed(1)} MiB genesis of 11000 keys no pinned key signed`,
      trust: "published",
      serve: (path, res) =>
        Promise.resolve(plain(res, path === "/log?from=0" ? genesisPage : undefined)),
      code: "published_denied",
      message: /genesis is signed by none of the operator keys you trust/,
    },
    {
      name: "a log page that redirects",
      trust: "published",
      serve: (path, res) =>
        Promise.resolve(
          void res
            .writeHead(302, {
              location: `https://elsewhere.test${PREFIX}${path}`,
            })
            .end(),
        ),
      code: "published_denied",
      message: /log\?from=0 returned HTTP 302/,
    },
    {
      name: "a log page that never ends",
      trust: "published",
      serve: async (path, res) => (path === "/log?from=0" ? endless(res) : plain(res, undefined)),
      code: "published_denied",
      message: /more than 4259840 bytes/,
    },
    {
      name: "CA evidence that never ends",
      trust: "published",
      serve: async (path, res) =>
        path === "/ca-evidence" ? endless(res) : plain(res, recorded[path]),
      code: "published_denied",
      message: /more than 1048576 bytes/,
    },
    {
      name: "an attest-lb answer that never ends",
      trust: "pinned",
      serve: async (path, res) =>
        path.startsWith("/attest-lb?") ? endless(res) : plain(res, undefined),
      code: "verification_failed",
      message: /more than 1048576 bytes/,
    },
  ]
  let current: Case = cases[0]
  let streamed: Promise<number | void> = Promise.resolve()
  const mf = new Miniflare(
    convertV4MiniflareOptions({
      modules: [
        {
          type: "ESModule",
          path: "worker.mjs",
          contents: worker.outputFiles[0].text,
        },
        {
          type: "CompiledWasm",
          path: "attestation_wasm_bg.wasm",
          contents: await readFile(join(ROOT, "src", "wasm", "attestation_wasm_bg.wasm")),
        },
      ],
      compatibilityDate: "2025-12-01",
      compatibilityFlags: ["nodejs_compat"],
      bindings: {
        TA_IMAGES: await read("ta-images.json"),
        OPERATOR_KEYS: await read("operator-keys.pem"),
      },
      outboundService: {
        node: (req, res) => {
          const path = (req.url ?? "").replace(/^https?:\/\/[^/]+/, "").slice(PREFIX.length)
          streamed = current.serve(path, res)
          return streamed.then(() => undefined)
        },
      },
    }),
  )
  let failed = false
  try {
    for (const c of cases) {
      current = c
      // An uncapped read of an endless answer would never return.
      const res = await Promise.race([
        mf.dispatchFetch(`http://worker.test/?trust=${c.trust}`),
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error(`${c.name}: no answer in 60 s`)), 60_000).unref(),
        ),
      ])
      const got = (await res.json()) as { code?: string; message?: string; ms?: number }
      const read = await streamed
      const line = `${c.name}: ${got.code} in ${got.ms} ms${typeof read === "number" ? `, ${(read / 2 ** 20).toFixed(1)} MiB sent` : ""}`
      try {
        assert.equal(got.code, c.code, got.message)
        assert.match(got.message ?? "", c.message)
        console.log(`ok   ${line}`)
      } catch (e) {
        failed = true
        console.log(`FAIL ${line}\n     ${(e as Error).message}`)
      }
    }
  } finally {
    await mf.dispose()
  }
  if (failed) {
    process.exit(1)
  }
}

await main()
