# Installing without npm

For projects that can't take an npm dependency, each c8s-verify release
attaches the library as two files you copy into your repository:

- `c8s-verify-<version>.mjs`: the published build as one ES module, with every
  dependency inlined. It imports nothing at runtime on Workers.
- `attestation_wasm_bg.wasm`: the WASM verifier the release's tests ran
  against.

The release workflow builds both from the tagged commit, in the same job that
publishes the npm package, and attests them with GitHub build provenance.
`SHA256SUMS` on the release lists their hashes.

## Download and check

```sh
v=X.Y.Z   # the release you vendor
gh release download "v$v" --repo confidential-dot-ai/c8s-verify-js \
  -p "c8s-verify-$v.mjs" -p attestation_wasm_bg.wasm -p SHA256SUMS
sha256sum -c SHA256SUMS
gh attestation verify "c8s-verify-$v.mjs" --repo confidential-dot-ai/c8s-verify-js
gh attestation verify attestation_wasm_bg.wasm --repo confidential-dot-ai/c8s-verify-js
```

All three checks must pass. The two `gh attestation verify` checks show that
the files came from this repository's release workflow at that tag.

Put the files under `vendor/` in your Worker's project and import them as
shown in [README.md](./README.md), step 1. The module has the exports of the
npm package's main entry point, `openSender` included, so the rest of the
README applies unchanged. The sealed Worker needs only the module; the WASM
file serves the liveness gate.

`npm run build:standalone` in the repository root builds the same files from a
checkout.
