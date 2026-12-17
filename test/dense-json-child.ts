// Run by oversized.test.ts under --max-old-space-size=128: publishedPolicy
// against a router whose log page, then CA evidence, is dense JSON as large as
// its cap. Prints each refusal; running out of heap kills the process.

import { readFile } from "node:fs/promises"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

import { C8sVerifyError } from "../src/errors.js"
import { parseImages, publishedPolicy } from "../src/published.js"
import { verifiersOf } from "../src/verify.js"

const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "published")
const read = (name: string) => readFile(join(FIX, name), "utf8")
const PREFIX = "https://router.test/.well-known/c8s"

/** `{"<name>":[{},{},...]}` of about `bytes`. */
const dense = (name: string, bytes: number) =>
  `{"${name}":[${"{},".repeat(Math.floor(bytes / 3) - 10)}{}]}`

const cases: [string, Record<string, string>][] = [
  [
    "page",
    {
      "/log?from=0": dense("entries", 16 << 20),
    },
  ],
  [
    "evidence",
    {
      "/log?from=0": await read("log-from-0.json"),
      "/log?from=4": await read("log-from-4.json"),
      "/ca-evidence": dense("cluster", 1 << 20),
    },
  ],
]
for (const [name, bodies] of cases) {
  const f = ((url: string) => {
    const body = bodies[url.slice(PREFIX.length)]
    return Promise.resolve(
      new Response(body ?? "", {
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
