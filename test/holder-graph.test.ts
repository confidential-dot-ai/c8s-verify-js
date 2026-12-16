// The holder entry point must run on Cloudflare Workers with only fetch,
// WebCrypto and streams: its emitted module graph imports no package and no
// Node built-in, and stays within the tunnel and its byte helpers.

import { test } from "node:test"
import assert from "node:assert/strict"
import { existsSync } from "node:fs"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join, relative, resolve } from "node:path"
import ts from "typescript"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const SRC = join(ROOT, "src")

/** Every module the emitted JavaScript of `entry` reaches, and every specifier it imports. */
async function emittedGraph(entry: string): Promise<{ modules: string[]; bare: string[] }> {
  const config = ts.getParsedCommandLineOfConfigFile(
    join(ROOT, "tsconfig.build.json"),
    {},
    {
      ...ts.sys,
      onUnRecoverableConfigFileDiagnostic: (d) =>
        assert.fail(ts.flattenDiagnosticMessageText(d.messageText, "\n")),
    },
  )
  assert.ok(config)
  const seen = new Set<string>()
  const bare = new Set<string>()
  const queue = [entry]
  while (queue.length > 0) {
    const file = queue.pop()!
    if (seen.has(file)) {
      continue
    }
    seen.add(file)
    const { outputText } = ts.transpileModule(await readFile(file, "utf8"), {
      compilerOptions: config.options,
      fileName: file,
    })
    // Static imports, re-exports, dynamic import() and require() alike.
    for (const { fileName } of ts.preProcessFile(outputText, true, true).importedFiles) {
      if (fileName.startsWith(".")) {
        const target = resolve(dirname(file), fileName)
        const source = target.replace(/\.js$/, ".ts")
        // Generated JavaScript (the WASM glue) has no TypeScript source.
        queue.push(existsSync(source) ? source : target)
      } else {
        bare.add(fileName)
      }
    }
  }
  return {
    modules: [...seen].map((f) => relative(SRC, f)).sort(),
    bare: [...bare].sort(),
  }
}

test("the holder entry point imports no package, no Node built-in and no WASM", async () => {
  const { modules, bare } = await emittedGraph(join(SRC, "holder.ts"))
  assert.deepEqual(bare, [], "packages or built-ins in the holder graph")
  assert.deepEqual(modules, [
    "base64.ts",
    "cbor.ts",
    "crypto-env.ts",
    "errors.ts",
    "holder.ts",
    "tunnel.ts",
  ])
})

test("the package exports the holder entry point and stays side-effect free", async () => {
  const pkg = JSON.parse(await readFile(join(ROOT, "package.json"), "utf8")) as {
    sideEffects: unknown
    exports: Record<string, unknown>
  }
  assert.equal(pkg.sideEffects, false)
  assert.deepEqual(pkg.exports["./holder"], {
    types: "./dist/holder.d.ts",
    default: "./dist/holder.js",
  })
})

test("the graph walk finds what the full client imports", async () => {
  const { modules, bare } = await emittedGraph(join(SRC, "index.ts"))
  const packages = bare.map((name) => name.split("/")[0])
  for (const dependency of ["mlkem-wasm", "yaml", "zod", "node:fs"]) {
    assert.ok(packages.includes(dependency), `${dependency} not found in ${bare.join(", ")}`)
  }
  assert.ok(modules.includes("wasm-loader.ts"))
})
