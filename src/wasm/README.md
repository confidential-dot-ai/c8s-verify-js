# `src/wasm/` — the attestation-rs verifier (generated, not committed)

This directory holds the WebAssembly build of the attestation-rs SNP / TDX
verifier that `src/wasm-loader.ts` imports. **The `.wasm`/`.js` artifacts are
generated, not committed** — they are `.gitignore`d. A fresh checkout has no
verifier until you build it from the in-tree source submodule:

```sh
git submodule update --init vendor/attestation-rs   # once, after clone
npm run build:wasm                                  # or: bash scripts/build-wasm.sh
```

The library cannot load (`src/wasm-loader.ts` imports `./attestation_wasm.js`
and `./attestation_wasm_bg.wasm`) and the test suite will fail until this runs.

## Provenance

The verifier is built from the [`attestation-rs`][attestation-rs] crate
`crates/attestation-wasm` with `wasm-pack build --target web`, pinned to a
specific commit so the verifier is reproducible and auditable from Rust source
rather than shipped as an opaque binary in git history:

| | |
|---|---|
| Source | `vendor/attestation-rs` submodule (`confidential-dot-ai/attestation-rs`), `crates/attestation-wasm` |
| Pinned commit | `b35421a11d800162bd74ec1ea0bc30378e506fa2` (`main`) |
| Build | `wasm-pack build --target web` |
| Entry points | `collateral_needed`, `evaluate` |

The pin is the `vendor/attestation-rs` submodule gitlink — there is no separate
pin variable. To move to a newer `attestation-rs`:

```sh
git -C vendor/attestation-rs fetch origin
git -C vendor/attestation-rs checkout <new-commit>
git add vendor/attestation-rs        # records the new gitlink
npm run build:wasm && npm test    # rebuild + verify
```

Update the table above in the same change.

> **Contract note.** `evaluate` returns a verdict with `passed`; it does not
> throw on a broken rule. `src/wasm-loader.ts` turns `passed: false` into a
> `policy_rejected` Error carrying `failures` and `result`, and the policy
> layer (`src/verify.ts`) maps the failures to its error codes. The verifier
> judges vendor certificates and collateral at the JS clock (`Date`).

## Build inputs

`scripts/build-wasm.sh` builds directly from the `vendor/attestation-rs`
submodule at its checked-out (pinned) commit — no sibling lookup or network
clone. The script initialises the submodule if a fresh checkout skipped it.
Requires `wasm-pack` (`cargo install wasm-pack`).

[attestation-rs]: https://github.com/confidential-dot-ai/attestation-rs
