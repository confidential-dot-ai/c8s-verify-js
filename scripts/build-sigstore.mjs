// Bundle the pinned Sigstore verify stack with its browser shims into src/sigstore/vendor.js.
import { readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { build } from "esbuild"

const root = join(dirname(fileURLToPath(import.meta.url)), "..")
const packages = ["verify", "core", "bundle", "protobuf-specs"].map((name) => {
  const manifest = join(root, "node_modules", "@sigstore", name, "package.json")
  return `@sigstore/${name} ${JSON.parse(readFileSync(manifest, "utf8")).version}`
})

await build({
  absWorkingDir: root,
  entryPoints: ["./src/sigstore/vendor-entry.js"],
  outfile: "./src/sigstore/vendor.js",
  bundle: true,
  format: "esm",
  platform: "browser",
  target: "es2022",
  alias: {
    crypto: "./src/sigstore/shim/crypto.js",
    util: "./src/sigstore/shim/util.js",
  },
  inject: ["./src/sigstore/shim/buffer.js"],
  define: {
    "globalThis.Buffer": "Buffer",
  },
  external: ["@noble/*"],
  logLevel: "warning",
  banner: {
    js: `// ${packages.join(", ")}: Copyright The Sigstore Authors, Apache-2.0.`,
  },
})
