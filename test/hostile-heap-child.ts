// Run by oversized.test.ts under --max-old-space-size=128: publishedPolicy
// against a router whose answers each fit their cap yet would cost many times
// their size to hold. Prints each refusal; running out of heap kills the process.

import { readFile } from "node:fs/promises"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

import { C8sVerifyError } from "../src/errors.js"
import { createPinnedClient } from "../src/index.js"
import { parseImages, publishedPolicy } from "../src/published.js"
import { readEnvelope } from "../src/v2/chain-entry.js"
import { verifiersOf } from "../src/verify.js"

const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "published")
const read = (name: string) => readFile(join(FIX, name), "utf8")
const PREFIX = "https://router.test/.well-known/c8s"
const MiB = 1 << 20

/** `{"<name>":[{},{},...]}` of about `bytes`. */
const dense = (name: string, bytes: number) =>
  `{"${name}":[${"{},".repeat(Math.floor(bytes / 3) - 10)}{}]}`

const real = JSON.parse(await read("log-from-0.json")) as {
  entries: { body: string; sig: string }[]
  head: unknown
}
/** A log page of one entry: the real genesis body unless `body` is given. */
const page = (sig: string, body = real.entries[0].body) =>
  JSON.stringify({
    entries: [{ body, sig }],
    head: real.head,
  })

/** A DER SEQUENCE of `count` one-byte INTEGERs, in base64. */
function sequenceOfIntegers(count: number): string {
  const der = new Uint8Array(6 + 3 * count)
  der.set([0x30, 0x84, 0, 0, 0, 0])
  new DataView(der.buffer).setUint32(2, 3 * count)
  for (let k = 6; k < der.length; k += 3) {
    der.set([0x02, 0x01, 0x01], k)
  }
  return Buffer.from(der).toString("base64")
}

/** `bytes` of `fill`, one byte per chunk. */
const trickle = (bytes: number, fill: number) => {
  let sent = 0
  return new ReadableStream<Uint8Array>({
    pull(c) {
      if (sent++ === bytes) {
        c.close()
      } else {
        c.enqueue(new Uint8Array([fill]))
      }
    },
  })
}

const recorded = {
  "/log?from=0": await read("log-from-0.json"),
  "/log?from=4": await read("log-from-4.json"),
}
const cases: [string, Record<string, () => BodyInit>][] = [
  [
    "page",
    {
      "/log?from=0": () => dense("entries", 4 * MiB),
    },
  ],
  [
    "evidence",
    {
      ...withText(recorded),
      "/ca-evidence": () => dense("cluster", MiB),
    },
  ],
  // About a million DER elements in one signature: 4 MiB of base64.
  [
    "signature",
    {
      "/log?from=0": () => page(sequenceOfIntegers(1_000_000)),
    },
  ],
  // A body of 2 million escapes, each a separate string to a naive decoder.
  [
    "escapes",
    {
      "/log?from=0": () => page("", "\n".repeat(2_000_000)),
    },
  ],
  // Just under the 1 MiB evidence cap, one byte per read.
  [
    "trickle",
    {
      ...withText(recorded),
      "/ca-evidence": () => trickle(MiB - 1, 0x20),
    },
  ],
]

function withText(bodies: Record<string, string>): Record<string, () => BodyInit> {
  return Object.fromEntries(Object.entries(bodies).map(([k, v]) => [k, () => v]))
}

for (const [name, bodies] of cases) {
  const f = ((url: string) => {
    const body = bodies[url.slice(PREFIX.length)]
    return Promise.resolve(
      new Response(body === undefined ? "" : body(), {
        status: body === undefined ? 404 : 200,
      }),
    )
  }) as unknown as typeof fetch
  try {
    await publishedPolicy(
      verifiersOf({}),
      f,
      PREFIX,
      parseImages(await read("ta-images.json"), "taImages"),
      await read("operator-keys.pem"),
    )
    console.log(`${name}: accepted`)
  } catch (e) {
    console.log(
      `${name}: ${e instanceof C8sVerifyError ? e.code : "error"} ${(e as Error).message}`,
    )
  }
}

// An attest-lb answer of dense JSON as large as its 1 MiB cap.
try {
  await createPinnedClient({
    baseUrl: "https://router.test",
    platform: "tdx",
    measurements: ["0".repeat(96)],
    meshCaPem: "pinned CA",
    fetch: (() =>
      Promise.resolve(new Response(dense("bundle", MiB - 64)))) as unknown as typeof fetch,
  }).attestLB()
  console.log("bundle: accepted")
} catch (e) {
  console.log(`bundle: ${e instanceof C8sVerifyError ? e.code : "error"} ${(e as Error).message}`)
}

// An unsigned chain entry envelope of dense JSON as large as its 2 MiB cap.
try {
  readEnvelope(new TextEncoder().encode(dense("body_b64", 2 * MiB - 64)))
  console.log("envelope: accepted")
} catch (e) {
  console.log(`envelope: ${(e as Error).message}`)
}
