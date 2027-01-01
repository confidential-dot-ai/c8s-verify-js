// Copy the generated WASM verifier and Sigstore bundle next to the compiled library.
//
// `tsc` only emits the .ts it compiles; the WASM verifier is a generated binary
// (see scripts/build-wasm.sh) that the compiled `wasm-loader.js` loads via the
// relative path `./wasm/…`. So the `wasm/` runtime files must sit as a sibling
// of the compiled `wasm-loader.js`. tsc cannot do this (it never copies the
// .wasm binary), so mirror them here.
//
// Usage: node scripts/copy-assets.mjs [DEST_DIR]
//   DEST_DIR is the directory that will hold `wasm/` and `sigstore/` (i.e. where
//   wasm-loader.js lands). Defaults to `dist` for the flat library build (rootDir src → dist).
//   The browser-demo build (rootDir . → dist-demo) passes `dist-demo/src`.

import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const destRoot = join(root, process.argv[2] ?? "dist");
const src = join(root, "src", "wasm");
const dest = join(destRoot, "wasm");
const sigstoreSrc = join(root, "src", "sigstore");
const sigstoreDest = join(destRoot, "sigstore");

if (!existsSync(join(src, "attestation_wasm.js"))) {
  console.error(
    "error: src/wasm/ not built — run 'npm run build:wasm' first (see src/wasm/README.md)",
  );
  process.exit(1);
}
if (!existsSync(join(sigstoreSrc, "vendor.js"))) {
  console.error("error: src/sigstore/vendor.js not built — run 'npm run prepare' first");
  process.exit(1);
}

mkdirSync(dest, { recursive: true });

// Runtime artifacts the library imports (required).
for (const f of ["attestation_wasm.js", "attestation_wasm_bg.wasm"]) {
  copyFileSync(join(src, f), join(dest, f));
}
// Type declarations (optional — only present after a fresh build:wasm).
for (const f of ["attestation_wasm.d.ts", "attestation_wasm_bg.wasm.d.ts"]) {
  if (existsSync(join(src, f))) copyFileSync(join(src, f), join(dest, f));
}

mkdirSync(sigstoreDest, { recursive: true });
copyFileSync(join(sigstoreSrc, "vendor.js"), join(sigstoreDest, "vendor.js"));

console.log(`ok: copied src/wasm/ and src/sigstore/ runtime assets into ${destRoot}/`);
