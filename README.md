# @confidential.ai/c8s-verify

Verify that a C8s router runs the expected code inside a trusted execution environment (TEE) and belongs to your cluster, then send traffic over a post-quantum over-encrypted tunnel (`attest-pq`) or verify its serving TLS leaf (`attest-lb`). This library verifies the router/LB's TEE, not backend pods behind it: the router forwards plaintext to the backends the route manifest names, including external TLS backends.

Runs in browsers (HTTPS or localhost) and Node `>= 20.19.0`, excluding Node 26 before 26.15.1 (CVE-2026-143945 in `JSON.parse`). The `@confidential.ai/c8s-verify/sender` entry point sends to a verified router key, and `@confidential.ai/c8s-verify/holder` on a verified session, with no WASM or Node built-ins (safe for Cloudflare Workers).

```sh
npm install @confidential.ai/c8s-verify
```

The unscoped npm name `c8s-verify` is not ours. Install `@confidential.ai/c8s-verify` only.

For projects without npm, each release attaches standalone files with GitHub build provenance — see [NO-NPM-INSTALL.md](examples/cloudflare-worker/NO-NPM-INSTALL.md) (in this repository).

## How it works

Browsers cannot inspect custom X.509 extensions for RA-TLS. Instead, `client.connect()` runs one challenge-response round trip to `POST /.well-known/c8s/attest-pq`:

1. The client sends a 32-byte random nonce and a fresh X-Wing encapsulation key.
2. The router's TEE encapsulates and returns hardware evidence committing the key exchange, session ID, nonce, mesh leaf, issuing CA, and route digest, plus an ECDSA proof of possession for its Trust Authority (TA)-issued mesh leaf.
3. The client verifies the evidence (via `attestation-rs` in WebAssembly), certificate chain, pins, and proof of possession, then derives AES-256-GCM tunnel keys (record layer v2).

An outer TLS terminator can relay traffic, but cannot read or forge it. Identity authentication is classical (ECDSA); recorded-traffic confidentiality is post-quantum (X-Wing: X25519 + ML-KEM-768 via `@noble/post-quantum`).

- **Supported platforms:** `"snp"` (bare-metal AMD SEV-SNP) and `"tdx"` (bare-metal Intel TDX). Azure confidential VMs (`"az-snp"`, `"az-tdx"`) are not supported in this release and are refused.
- **Revocation collateral is required on every verification:** WASM does no I/O and AMD KDS / Intel PCS omit CORS headers, so callers fetch collateral server-side or through a cache (`snpCrl`/`snpVlekCrl` on SNP, `tdxCollateral` on TDX). Transport needs no trust — the verifier checks vendor roots — and there is **zero grace past `nextUpdate`**, except in the raw `verifyEnvelope`/`evaluateEnvelope`, which keep `attestation-rs`'s 7-day grace (see [Raw WASM entry points](docs/attest-lb-and-evidence.md#raw-wasm-entry-points)).

## Library

Choose the entry point for your flow (existing `new C8sClient(options)` calls also work):

| Need | Entry point | Default platform | Reference |
|---|---|---|---|
| Verify from what the router publishes (TA log + CA evidence) | `createPublishedClient` | `"tdx"` (TDX-only) | [docs/verification.md](docs/verification.md#published-trust) |
| Verify with out-of-band pins (mesh CA and/or allowlist) | `createPinnedClient` | `"snp"` | [docs/verification.md](docs/verification.md#pinned-trust) |
| Send to a verified router key, holding no secret (no WASM; Cloudflare Workers) | `openSender` (`@confidential.ai/c8s-verify/sender`); `signKeyRecord` and the `recordKey` option to sign the key record and require its signature | — | [docs/sessions.md](docs/sessions.md#sending-to-the-router-key) |
| Send on a shared session (no WASM; Cloudflare Workers) | `openHolder` (`@confidential.ai/c8s-verify/holder`) | — | [docs/sessions.md](docs/sessions.md#sharing-a-session-with-holders) |
| Verify a serving TLS leaf (raw TLS transports only) | `client.attestLB()` | client's | [docs/attest-lb-and-evidence.md](docs/attest-lb-and-evidence.md#attesting-a-tls-connection-attest-lb) |
| Verify bare hardware evidence or raw WASM envelopes | `verifySnpEvidence`, `verifyTdxEvidence`, `verifyEvidence` | explicit (`verifyEvidence`: `"snp"`) | [docs/attest-lb-and-evidence.md](docs/attest-lb-and-evidence.md#verifying-bare-evidence) |

### Quick start

**Published trust (Intel TDX):** pin your accepted Trust Authority images and operator public keys; the client verifies the router's published TA log and derives the mesh CA, node image, allowlist, policy history, and route pins.

```js
import { createPublishedClient } from "@confidential.ai/c8s-verify";

const client = createPublishedClient({
  baseUrl: "https://lb.example.com",
  taImages: taImagesJson,
  operatorKeys: operatorKeysPem,
  tdxCollateral,
});

const session = await client.connect();
const res = await session.fetch("/v1/chat", { method: "POST", body: JSON.stringify({ prompt: "hi" }) });
console.log(res.status, await res.text());
```

**Pinned trust (AMD SEV-SNP):** obtain pins over a channel you already trust, never from the server you are verifying.

```js
import { createPinnedClient } from "@confidential.ai/c8s-verify";

const client = createPinnedClient({
  baseUrl: "https://lb.example.com",
  measurements: ["<expected hex SHA-384 launch digest>"],
  meshCaPem: pinnedMeshCaPem,
  snpCrl, // DER AMD KDS CRL: https://kdsintf.amd.com/vcek/v1/<product>/crl
  // minTcb: { ... }, // recommended: SEV-SNP enforces no TCB floor by default
});

const session = await client.connect();
const res = await session.fetch("/health");
console.log(session.attestation.trustClass, res.status, await res.text());
```

On Intel TDX with `createPinnedClient`, set `platform: "tdx"`, pass `tdxImage: parseImageManifest(manifestBytes)` instead of `measurements`, and pass `tdxCollateral` instead of `snpCrl`.

**Runtime notes:**
- **Browsers:** require a secure context (HTTPS or localhost) and must serve `@confidential.ai/c8s-verify/wasm` at `./wasm/attestation_wasm_bg.wasm` relative to the JS bundle (or pass an explicit URL/module to `initVerifier`).
- **Cloudflare Workers:** pass the imported WASM module to `initVerifier(wasm)` once, or use `@confidential.ai/c8s-verify/sender` or `/holder` with no WASM.
- **Router compatibility:** `session.fetch()` requires tunnel record layer v2 (C8s v0.141.0 or later); older routers answer every tunnel request with HTTP 400.

## Trust boundary and defaults

- **Router boundary:** this library verifies the router/LB's TEE, not backend pods behind it. A verdict identifies a member of the attested cluster, not the router itself. To require the router, pin `workloadName`. The router forwards per its route manifest (over the in-cluster RA-TLS mesh or TLS to a named CA). An address backend is not attested: the router sends the decrypted request and `X-C8s-Exporter` to any host the operator names, under ordinary TLS. A client that needs TEE-only routing pins `routeDigests` of a manifest it has read and that holds workload backends only.
- **Published trust:** in published trust, the holder of an `operatorKeys` key chooses the node image, the allowlist, and the routes. To set your own pins, use pinned trust (`createPinnedClient`) instead.
- **GPUs:** no GPU evidence reaches this library, by design, so that verifying a cluster does not grow with its number of GPUs. A worker booted from the C8s measured node image attests its NVIDIA GPUs at boot and powers off if one fails. This library does not attest workers (see the router boundary): the check reaches you through the Trust Authority, which certifies only the node images in its current operator-set node set. With published trust, the chain you verify names those node images (more than one while a fleet rolls to a new image), and comparing them with a release is up to you; with `meshCaPem` or `allowlist` alone, you rely on the operator for it. See [GPU attestation](https://github.com/confidential-dot-ai/confidential-kubernetes/blob/main/docs/gpu-attestation.md) in C8s.
- **Measurements alone do not prove cluster identity:** node images are open source and reproducible, so anyone can boot the same digest on real silicon. Identify *your* cluster with `operatorKeys` (published trust) or `meshCaPem` (`"specific-cluster"`, rotates on single-TA restart or reinstall; prefer a single PEM block); on TDX, add `operatorPublicKeyPem`/`expectedRtmr3` (survives reinstalls and rebuilds; requires `meshCaPem` or `allowlist`). `allowlist` alone (`"deployment-class"`, exact canonical bytes) proves an instance of the measured deployment, not your cluster vs a genuine clone.
- **TDX image pins:** `measurements` covers only TDVF firmware (`MRTD`), not kernel or rootfs (`RTMR[1]`/`RTMR[2]`). Pin `tdxImage` (`parseImageManifest`): MRTD-only fails with `measurement_incomplete` unless `allowIncompleteTdxImage: true` is set (which adds a warning).
- **Opt-in checks off by default:** SEV-SNP enforces no TCB floor unless you set `minTcb` (omitting it adds a warning; TDX defaults to `["UpToDate"]`). Route manifests are reported as `routePolicy: "unverified"` (with a warning) unless you set `routeDigests`, `routeOperatorKeys`, or use `createPublishedClient`.
- **Fail-closed:** any failed verification check throws `C8sVerifyError` before a channel exists; `/log`, `/ca-evidence`, and `/routes` transport errors are wrapped in `C8sVerifyError`, while `attest-pq`/`attest-lb` network and JSON errors propagate unwrapped from `fetch`.
- **`attestLB()` requires peer-cert pinning:** never rely on `attestLB()` over certificate-blind `fetch()` (browser or Workers); use `connect()` for an attested channel.

## Documentation

Files under `docs/`, `PROTOCOL.md`, and `THREAT-MODEL.md` ship in the npm package; `TEST.md` and `examples/` live in this repository.

| Document | Read when… |
|---|---|
| [THREAT-MODEL.md](THREAT-MODEL.md) | Reviewing trust modes, attackers in/out of scope, router-key vs shared-session trade-offs, GPU-in-node design, and accepted limits |
| [docs/verification.md](docs/verification.md) | Configuring published or pinned trust, SNP/TDX pins, revocation collateral, TCB floors, routes, policy history, workload stamps, or verification errors |
| [docs/sessions.md](docs/sessions.md) | Streaming responses, handling lifetimes, sealed refusals, idempotent retries (`prepare`), mid-session digest updates (`expect`), exporter binding, sharing sessions via `/holder`, or sending to the router key via `/sender` |
| [docs/attest-lb-and-evidence.md](docs/attest-lb-and-evidence.md) | Using `attestLB()`, Cloudflare Workers `initVerifier()`, bare hardware evidence verifiers, or raw WASM entry points |
| [PROTOCOL.md](PROTOCOL.md) | Implementing or auditing the wire protocol, transcripts, HKDF schedule, tunnel v2 framing, or error codes |
| [TEST.md](TEST.md) *(repo)* | Testing against the local mock or a deployed C8s router, or troubleshooting error codes |
| [examples/cloudflare-worker/](examples/cloudflare-worker/) *(repo)* | Running a Cloudflare Worker: sealed requests to a verified router key, or an `attestLB` liveness gate (relies on Web PKI, not leaf-pinned) |

## Demo

Run the local mock LB from a repository checkout (requires Rust, `wasm-pack`, and network access to fetch AMD KDS's live Genoa CRL; the recorded offline CRL expired on 2026-11-16):

```sh
npm install
npm run build:wasm     # compile vendor/attestation-rs to src/wasm/ (once)
npm run build:demo     # bundle the browser demo
npm run demo           # serve mock LB + demo at http://localhost:8799
```

Open `http://localhost:8799` and click **Run verification** (toggle *Tamper with evidence* to see fail-closed rejection). The mock replays recorded SNP hardware evidence that cannot bind a fresh challenge, so expect a freshness warning (`identityBound: false`).

## Development and tests

```sh
npm run build:wasm     # once, before tests or checks
npm test               # unit, crypto, X.509, and end-to-end tests via tsx
npm run check          # typecheck, eslint, and formatting checks
npm run build          # compile TypeScript to dist/
npm run browser-check  # headless-Chromium demo test (needs `npx playwright install chromium`)
npm run worker-check   # attestLB() in workerd against a hostile router
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
