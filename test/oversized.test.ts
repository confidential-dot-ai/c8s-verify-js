// A hostile or spoofed router answer costs bounded memory and CPU before any
// signature over it is checked: bodies are read up to a cap, the genesis is
// held to the pinned operator keys before it is decoded, and decoders are
// linear in their input.

import { test } from "node:test"
import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import { generateKeyPairSync, sign } from "node:crypto"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { C8sClient } from "../src/index.js"
import { C8sVerifyError, type C8sErrorCode } from "../src/errors.js"
import { decodePEM } from "../src/pem.js"
import { generateNonce } from "../src/nonce.js"
import { parseImages, publishedPolicy } from "../src/published.js"
import { verifiersOf } from "../src/verify.js"
import { parseCertificate } from "../src/x509.js"
import { DEC_2026, pinClock } from "./collateral.js"

pinClock(DEC_2026)

const HERE = dirname(fileURLToPath(import.meta.url))
const FIX = join(HERE, "fixtures", "published")
const read = (name: string) => readFile(join(FIX, name), "utf8")
const PREFIX = "https://router.test/.well-known/c8s"
const CHUNK = 64 << 10

const code = (want: C8sErrorCode, message: RegExp) => (e: unknown) =>
  e instanceof C8sVerifyError && e.code === want && message.test(e.message)

/** A 200 answer that never ends; `pulled` counts the bytes handed out. */
function endless(pulled: { bytes: number }): Response {
  const chunk = new Uint8Array(CHUNK).fill(0x61)
  return new Response(
    new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled.bytes += chunk.length
        controller.enqueue(chunk)
      },
    }),
    {
      status: 200,
    },
  )
}

/** The recorded router, with `answer` replacing what it serves at a path. */
async function router(answer: (path: string) => Response | undefined): Promise<typeof fetch> {
  const bodies: Record<string, string> = {
    "/log?from=0": await read("log-from-0.json"),
    "/log?from=4": await read("log-from-4.json"),
    "/ca-evidence": await read("ca-evidence.json"),
  }
  return ((url: string) => {
    const path = url.slice(PREFIX.length)
    const body = bodies[path]
    return Promise.resolve(
      answer(path) ??
        new Response(body ?? "", {
          status: body === undefined ? 404 : 200,
        }),
    )
  }) as unknown as typeof fetch
}

async function derive(f: typeof fetch) {
  const { at } = JSON.parse(await read("attest-pq.json"))
  return publishedPolicy(
    verifiersOf({}),
    f,
    PREFIX,
    parseImages(await read("ta-images.json"), "taImages"),
    await read("operator-keys.pem"),
    {},
    {},
    new Date(at),
  )
}

test("a genesis no pinned operator key signs is refused before its keys are decoded", async () => {
  const real = JSON.parse(await read("log-from-0.json"))
  const genesis = JSON.parse(Buffer.from(real.entries[0].body, "base64").toString())
  // A bundle that does not even parse: decoding it first would fail on it.
  const block = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
  const body = Buffer.from(
    JSON.stringify({
      ...genesis,
      payload: {
        ...genesis.payload,
        operator_keys: block.repeat(10_000),
      },
    }),
  )
  const { privateKey } = generateKeyPairSync("ec", {
    namedCurve: "P-256",
  })
  const sig = sign(
    "sha256",
    Buffer.concat([Buffer.from("c8s-cds-chain-sign-v1\0"), body]),
    privateKey,
  )
  const page = JSON.stringify({
    entries: [
      {
        body: body.toString("base64"),
        sig: sig.toString("base64"),
      },
    ],
    head: real.head,
  })
  const f = await router((path) => (path === "/log?from=0" ? new Response(page) : undefined))
  await assert.rejects(
    derive(f),
    code("published_denied", /genesis is signed by none of the operator keys you trust/),
  )
})

test("an entry after the genesis is decoded only once its signature verifies", async () => {
  const real = JSON.parse(await read("log-from-0.json"))
  // Its own signature, over a body that is not even JSON.
  real.entries[1].body = Buffer.from("[".repeat(100_000)).toString("base64")
  const f = await router((path) =>
    path === "/log?from=0" ? new Response(JSON.stringify(real)) : undefined,
  )
  await assert.rejects(derive(f), code("published_denied", /^entry 1: signature does not verify/))
})

test("hostile router answers within their caps stay inside a 128 MB heap", () => {
  // Each answer fits its byte cap yet costs many times its size to hold if
  // decoded naively: dense values, a signature of millions of DER elements,
  // millions of escapes, a body delivered one byte per read, a dense
  // attestation answer and a dense chain entry envelope.
  const child = spawnSync(
    process.execPath,
    ["--max-old-space-size=128", "--import", "tsx", join(HERE, "hostile-heap-child.ts")],
    {
      encoding: "utf8",
      timeout: 120_000,
    },
  )
  assert.equal(child.status, 0, child.stderr)
  assert.deepEqual(child.stdout.trim().split("\n"), [
    "page: published_denied a log page: JSON holds more than 1024 values",
    "evidence: published_denied the Trust Authority's evidence: JSON holds more than 256 values",
    "signature: published_denied the chain's genesis is signed by none of the operator keys you trust",
    "escapes: published_denied the chain's genesis is signed by none of the operator keys you trust",
    "trickle: published_denied the Trust Authority's evidence: JSON document is empty or truncated",
    "bundle: invalid_request attest-lb bundle is missing nonce or serving_leaf_sha256 fields",
    "envelope: entry envelope is not canonical JSON of two strings",
  ])
})

test(
  "a hostile log page costs a few times its size in heap and buffers together",
  {
    skip: process.platform !== "linux" && "measures resident memory through /proc",
  },
  () => {
    // A 16 MiB page, the cap then, held 150 to 190 MiB here when every escaped string was
    // decoded through a buffer of its source's length and the page through a
    // second copy of itself. The heap limit above counts no buffers; this
    // counts everything the process holds, as a Worker's 128 MB limit does.
    for (const [name, want] of [
      ["multilingual", "published_denied a log page: body: must be standard base64"],
      ["long", "published_denied a log page: body: longer than 2796204 characters"],
      [
        "escapes",
        "published_denied the chain's genesis is signed by none of the operator keys you trust",
      ],
    ]) {
      const child = spawnSync(
        process.execPath,
        ["--expose-gc", "--import", "tsx", join(HERE, "peak-memory-child.ts"), name],
        {
          encoding: "utf8",
          timeout: 120_000,
        },
      )
      assert.equal(child.status, 0, child.stderr)
      const [outcome, peak] = child.stdout.trim().split("\n")
      assert.match(outcome, new RegExp(`^${name} \\([0-9.]+ MiB\\): ${want}$`))
      const mib = Number(/^peak (-?\d+) MiB$/.exec(peak)?.[1])
      assert.ok(mib <= 96, `${name}: peak ${mib} MiB`)
    }
  },
)

test("a log page past the router's 4 MiB is refused without reading the rest", async () => {
  const pulled = {
    bytes: 0,
  }
  const f = await router((path) => (path === "/log?from=0" ? endless(pulled) : undefined))
  await assert.rejects(derive(f), code("published_denied", /returned more than 4259840 bytes/))
  assert.ok(pulled.bytes <= (4 << 20) + 3 * CHUNK, `read ${pulled.bytes} bytes`)
})

test("an entry body longer than a 2 MiB entry is refused before it is decoded", async () => {
  const real = JSON.parse(await read("log-from-0.json"))
  real.entries[0].body = "A".repeat(4 * Math.ceil((2 << 20) / 3) + 4)
  const f = await router((path) =>
    path === "/log?from=0" ? new Response(JSON.stringify(real)) : undefined,
  )
  await assert.rejects(derive(f), code("published_denied", /body: longer than 2796204 characters/))
})

test("CA evidence past 1 MiB is refused without reading the rest", async () => {
  const pulled = {
    bytes: 0,
  }
  const f = await router((path) => (path === "/ca-evidence" ? endless(pulled) : undefined))
  await assert.rejects(derive(f), code("published_denied", /returned more than 1048576 bytes/))
  assert.ok(pulled.bytes <= (1 << 20) + 2 * CHUNK, `read ${pulled.bytes} bytes`)
})

test("an attest-lb or attest-pq answer past 1 MiB is refused without reading the rest", async () => {
  for (const attest of [
    (c: C8sClient) => c.fetchAttestLB(generateNonce()),
    (c: C8sClient) =>
      c.fetchAttestation(generateNonce(), {
        ek: new Uint8Array(1216),
      }),
  ]) {
    const pulled = {
      bytes: 0,
    }
    const client = new C8sClient({
      baseUrl: "http://lb.test",
      measurements: ["measurement"],
      meshCaPem: "pinned CA",
      fetch: () => Promise.resolve(endless(pulled)),
    })
    await assert.rejects(
      attest(client),
      code("verification_failed", /returned more than 1048576 bytes/),
    )
    assert.ok(pulled.bytes <= (1 << 20) + 2 * CHUNK, `read ${pulled.bytes} bytes`)
  }
})

test("PEM decoding is linear in BEGIN lines that never end and refuses truncation", () => {
  // The lazy regex this replaced rescanned the rest of the input from every
  // BEGIN line: minutes for this input, which now takes milliseconds.
  const input = "-----BEGIN PUBLIC KEY-----\n".repeat(50_000)
  const started = performance.now()
  assert.throws(() => decodePEM(input, "PUBLIC KEY"), code("invalid_cert", /truncated PEM/))
  assert.ok(performance.now() - started < 1000)
  // An unterminated BEGIN after a complete block is also refused.
  const both =
    "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n-----BEGIN PUBLIC KEY-----\n"
  assert.throws(() => decodePEM(both, "PUBLIC KEY"), code("invalid_cert", /truncated PEM/))
})

test("a certificate over 64 KiB from unauthenticated bytes is refused before it is parsed", () => {
  // A SEQUENCE of empty SEQUENCEs: a parse would make a node per two bytes.
  const content = new Uint8Array(64 << 10).fill(0x30)
  for (let i = 1; i < content.length; i += 2) {
    content[i] = 0
  }
  const der = new Uint8Array([0x30, 0x83, 0x01, 0x00, 0x00, ...content])
  assert.throws(() => parseCertificate(der), code("invalid_cert", /more than the 65536 accepted/))
  // A pinned or signed certificate is not held to the cap.
  assert.throws(
    () => parseCertificate(der, Infinity),
    (e: unknown) => !(e as Error).message.includes("accepted"),
  )
})
