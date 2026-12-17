# Running the Worker without npm

For deployments that can't take an npm dependency, each c8s-verify release
attaches the library as files you copy into your repository:

- `c8s-verify-<version>.mjs`: the published build as one ES module, with every
  dependency inlined. It imports nothing at runtime on Workers.
- `attestation_wasm_bg.wasm`: the WASM verifier the release's tests ran
  against.
- `SHA256SUMS`: the SHA-256 of both.

The release workflow builds both files from the tagged commit, in the same job
that publishes the npm package, and attests them with GitHub build provenance.

## Get and check the files

```sh
v=X.Y.Z   # the release you vendor
gh release download "v$v" --repo confidential-dot-ai/c8s-verify-js \
  -p "c8s-verify-$v.mjs" -p attestation_wasm_bg.wasm -p SHA256SUMS
sha256sum -c SHA256SUMS
gh attestation verify "c8s-verify-$v.mjs" --repo confidential-dot-ai/c8s-verify-js
gh attestation verify attestation_wasm_bg.wasm --repo confidential-dot-ai/c8s-verify-js
```

Both `gh attestation verify` checks must pass: they show the files came from
this repository's release workflow at that tag.

## Use them in the Worker

Put the two files under `vendor/` next to `worker.ts` and replace the two
`@confidential.ai/c8s-verify` imports in `worker.ts`:

```js
import wasm from "./vendor/attestation_wasm_bg.wasm";
import { createPublishedClient, initVerifier } from "./vendor/c8s-verify-X.Y.Z.mjs";
```

On Workers a `.wasm` import is a compiled `WebAssembly.Module`, which
`initVerifier(wasm)` takes as is. Nothing else in the example changes: the
module has the same exports as the npm package, and the setup in
[README.md](./README.md) applies (pins, KV, the cron, Workers Paid).

`npm run build:standalone` in the repository root builds the same files from a
checkout.
