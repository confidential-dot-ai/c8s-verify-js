// Build the files for using the library without npm: one ES module with every
// dependency inlined, the WASM verifier next to it, and their SHA-256 sums.
//
//   standalone/c8s-verify-<version>.mjs
//   standalone/attestation_wasm_bg.wasm
//   standalone/SHA256SUMS
//
// It bundles the published build (dist/), so run `npm run build` first. The
// release attaches these files to the GitHub release (see
// examples/cloudflare-worker/NO-NPM-INSTALL.md).

import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const { version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const out = join(root, "standalone");
const bundleName = `c8s-verify-${version}.mjs`;

rmSync(out, { recursive: true, force: true });
mkdirSync(out);

await build({
  entryPoints: [join(root, "dist", "index.js")],
  outfile: join(out, bundleName),
  bundle: true,
  format: "esm",
  platform: "neutral",
  target: "es2022",
  mainFields: ["module", "main"],
  conditions: ["worker", "browser", "import"],
  // Reached only on Node when initVerifier gets no module; every other runtime
  // passes the .wasm in.
  external: ["node:*"],
  legalComments: "eof",
  banner: { js: `// @confidential.ai/c8s-verify ${version}, bundled with its dependencies.` },
});
copyFileSync(join(root, "dist", "wasm", "attestation_wasm_bg.wasm"), join(out, "attestation_wasm_bg.wasm"));

const sums = [bundleName, "attestation_wasm_bg.wasm"]
  .map((f) => `${createHash("sha256").update(readFileSync(join(out, f))).digest("hex")}  ${f}`)
  .join("\n");
writeFileSync(join(out, "SHA256SUMS"), `${sums}\n`);
console.log(sums);
