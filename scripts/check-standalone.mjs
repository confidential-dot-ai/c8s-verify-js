// Check the files build-standalone.mjs wrote: the bundle imports nothing but
// Node built-ins, loads in a fresh process, and initialises the verifier from
// the .wasm next to it, as a runtime without npm would.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const { version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const out = join(root, "standalone");
const bundle = join(out, `c8s-verify-${version}.mjs`);

const specifiers = [...readFileSync(bundle, "utf8").matchAll(/\bimport\s*(?:\(\s*|[^"'()]*?from\s*)["']([^"']+)["']/g)].map((m) => m[1]);
const foreign = specifiers.filter((s) => !s.startsWith("node:"));
if (foreign.length > 0) throw new Error(`the bundle imports ${foreign.join(", ")}`);

const lib = await import(pathToFileURL(bundle).href);
for (const name of ["createPublishedClient", "createPinnedClient", "C8sClient", "initVerifier", "verifyAttestLB", "verifyAttestation", "openSender", "signKeyRecord", "verifyKeyRecord"]) {
  if (typeof lib[name] !== "function") throw new Error(`the bundle does not export ${name}`);
}
await lib.initVerifier(readFileSync(join(out, "attestation_wasm_bg.wasm")));
console.log(`ok: ${bundle} loads and initialises the verifier`);
