// The holder and sender entry points must run on Cloudflare Workers with only
// fetch, WebCrypto and streams: their emitted module graphs import no Node
// built-in and no WASM. The holder's imports no package and stays within the
// tunnel, its envelopes and its byte helpers; the sender adds the router key
// and X-Wing, from Noble.

import { test } from "node:test"
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join, relative, resolve } from "node:path"
import ts from "typescript"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const DIST = join(ROOT, "dist")

/** The JavaScript `npm run build` emits, by output path. */
const emitted = (() => {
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
  const out = new Map<string, string>()
  ts.createProgram(config.fileNames, config.options).emit(undefined, (file, text) => {
    if (file.endsWith(".js")) {
      out.set(resolve(file), text)
    }
  })
  return out
})()

/** Every module the emitted JavaScript of `entry` reaches, and every specifier it imports. */
function emittedGraph(entry: string): { modules: string[]; bare: string[] } {
  const seen = new Set<string>()
  const bare = new Set<string>()
  const queue = [entry]
  while (queue.length > 0) {
    const file = queue.pop()!
    if (seen.has(file)) {
      continue
    }
    seen.add(file)
    // Generated JavaScript (the WASM glue) is copied, not emitted: a leaf here.
    const text = emitted.get(file)
    if (text === undefined) {
      continue
    }
    // Static imports, re-exports, dynamic import() and require() alike.
    for (const { fileName } of ts.preProcessFile(text, true, true).importedFiles) {
      if (fileName.startsWith(".")) {
        queue.push(resolve(dirname(file), fileName))
      } else {
        bare.add(fileName)
      }
    }
  }
  return {
    modules: [...seen].map((f) => relative(DIST, f)).sort(),
    bare: [...bare].sort(),
  }
}

/** The built file the package exports as `subpath`. */
async function exported(subpath: string): Promise<string> {
  const pkg = JSON.parse(await readFile(join(ROOT, "package.json"), "utf8")) as {
    exports: Record<string, { default: string }>
  }
  return resolve(ROOT, pkg.exports[subpath].default)
}

test("the holder entry point imports no package, no Node built-in and no WASM", async () => {
  const { modules, bare } = emittedGraph(await exported("./holder"))
  assert.deepEqual(bare, [], "packages or built-ins in the holder graph")
  assert.deepEqual(modules, [
    "base64.js",
    "cbor.js",
    "crypto-env.js",
    "envelope.js",
    "errors.js",
    "holder.js",
    "strict-json.js",
    "tunnel.js",
  ])
})

test("the sender entry point imports only Noble, no Node built-in and no WASM", async () => {
  const { modules, bare } = emittedGraph(await exported("./sender"))
  assert.deepEqual(bare.map(packageOf), ["@noble/post-quantum", "@noble/post-quantum"])
  assert.deepEqual(modules, [
    "base64.js",
    "cbor.js",
    "crypto-env.js",
    "envelope.js",
    "errors.js",
    "router-key.js",
    "sender.js",
    "strict-json.js",
    "tunnel.js",
    "xwing.js",
  ])
})

test("the package exports the holder and sender entry points and stays side-effect free", async () => {
  const pkg = JSON.parse(await readFile(join(ROOT, "package.json"), "utf8")) as {
    sideEffects: unknown
    exports: Record<string, unknown>
  }
  assert.equal(pkg.sideEffects, false)
  assert.deepEqual(pkg.exports["./holder"], {
    types: "./dist/holder.d.ts",
    default: "./dist/holder.js",
  })
  assert.deepEqual(pkg.exports["./sender"], {
    types: "./dist/sender.d.ts",
    default: "./dist/sender.js",
  })
})

/** The package a bare specifier names: `@scope/name` or `name`. */
function packageOf(specifier: string): string {
  const segments = specifier.startsWith("@") ? 2 : 1
  return specifier.split("/").slice(0, segments).join("/")
}

test("the graph walk finds what the full client imports", async () => {
  const { modules, bare } = emittedGraph(await exported("."))
  const packages = bare.map(packageOf)
  for (const dependency of ["@noble/post-quantum", "yaml", "zod", "node:fs"]) {
    assert.ok(packages.includes(dependency), `${dependency} not found in ${bare.join(", ")}`)
  }
  assert.ok(modules.includes("wasm-loader.js"))
})
