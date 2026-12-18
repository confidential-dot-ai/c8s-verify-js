// Run by oversized.test.ts with --expose-gc on Linux: one hostile log page
// through publishedPolicy, printing the refusal and how far the process's
// resident memory (heap and buffers alike) rose above where it stood before.

import { readFileSync, writeFileSync } from "node:fs"
import { readFile } from "node:fs/promises"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

import { C8sVerifyError } from "../src/errors.js"
import { parseImages, publishedPolicy } from "../src/published.js"
import { verifiersOf } from "../src/verify.js"

const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "published")
const read = (name: string) => readFile(join(FIX, name), "utf8")
const PREFIX = "https://router.test/.well-known/c8s"
const MiB = 1 << 20

const real = JSON.parse(await read("log-from-0.json")) as {
  entries: { body: string; sig: string }[]
  head: unknown
}
/** A log page of one entry whose body is `text`, repeated to about `bytes`. */
const page = (text: string, bytes: number) =>
  new TextEncoder().encode(
    JSON.stringify({
      entries: [
        {
          body: text.repeat(Math.floor(bytes / (Buffer.byteLength(JSON.stringify(text)) - 2))),
          sig: "",
        },
      ],
      head: real.head,
    }),
  )

const pages: Record<string, () => Uint8Array> = {
  // Escapes and characters from several scripts, so no copy fits one byte per character.
  multilingual: () => page(`${"x".repeat(2000)} Grüße 中文 русский 😀\n\t"`, 2.6 * MiB),
  long: () => page(`${"x".repeat(2000)} Grüße 中文 русский 😀\n\t"`, 4 * MiB),
  escapes: () => page("\n", 4 * MiB - 4096),
}

const kib = (field: string) =>
  Number(
    /^\w+:\s+(\d+) kB$/m.exec(
      readFileSync("/proc/self/status", "utf8")
        .split("\n")
        .find((l) => l.startsWith(`${field}:`)) ?? "",
    )?.[1],
  )

const name = process.argv[2]
const body = pages[name]()
// Made before the baseline, so the measure is what the library holds.
const answer = new Response(body)
const f = ((url: string) =>
  Promise.resolve(
    url === `${PREFIX}/log?from=0`
      ? answer
      : new Response("", {
          status: 404,
        }),
  )) as unknown as typeof fetch
const images = parseImages(await read("ta-images.json"), "taImages")
const keys = await read("operator-keys.pem")
;(globalThis as { gc?: () => void }).gc?.()
// Writing 5 resets the peak to the current resident size.
writeFileSync("/proc/self/clear_refs", "5")
const before = kib("VmRSS")
let outcome: string
try {
  await publishedPolicy(verifiersOf({}), f, PREFIX, images, keys)
  outcome = "accepted"
} catch (e) {
  outcome = `${e instanceof C8sVerifyError ? e.code : "error"} ${(e as Error).message}`
}
console.log(`${name} (${(body.length / MiB).toFixed(1)} MiB): ${outcome}`)
console.log(`peak ${Math.round((kib("VmHWM") - before) / 1024)} MiB`)
