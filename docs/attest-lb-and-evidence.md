# Attesting TLS (`attest-lb`), bare evidence, and raw WASM

Reference for non-tunnel verification modes: `client.attestLB()`, Cloudflare Workers WASM initialization, bare hardware evidence verifiers, and the raw `attestation-rs` WASM entry points.
See [docs/verification.md](verification.md) for pins, collateral, and policies, and [PROTOCOL.md](../PROTOCOL.md) for wire formats.

## Attesting a TLS connection (`attest-lb`)

Clients whose transport exposes the peer TLS certificate (Node `tls`, raw-socket TLS) can attest the router's serving TLS leaf and send traffic over ordinary TLS pinned to that leaf:

```js
import { createPublishedClient } from "@confidential.ai/c8s-verify";

const client = createPublishedClient({
  baseUrl: "https://lb.example.com",
  taImages: taImagesJson,
  operatorKeys: operatorKeysPem,
  tdxCollateral,
});
const verdict = await client.attestLB(observedLeafSha256); // optional 32-byte Uint8Array
// Pin verdict.servingLeafSha256 (hex) on every TLS connection carrying application traffic.
```

- **Mandatory leaf pinning:** the verdict attests a leaf hash, so it can be cached and shared across processes. Every application TLS connection **must** compare its peer certificate against `verdict.servingLeafSha256` and fail closed on mismatch.
- **Not safe over certificate-blind `fetch()`:** browser and Cloudflare Workers `fetch()` cannot inspect peer certificates. Running `attestLB()` without peer-cert pinning verifies only the returned evidence and does not protect application traffic against a TLS-terminating MITM. Certificate-blind clients needing an attested channel should use `connect()` (`attest-pq`) when they can run the handshake, or a [router key](sessions.md#sending-to-the-router-key) when they cannot: senders seal to it with `openSender` and its record holds public values only. A shared-session holder suits a party that already holds a verified session (see [Session or router key](sessions.md#session-or-router-key)).
- **Front-door modes:** only `ta` and `acme` are accepted. `webpki` is rejected because the host sees the serving key and could terminate TLS outside the TEE with the same leaf.

### Cloudflare Workers WASM initialization

Cloudflare Workers disallow runtime WASM compilation and module-relative URLs. Import the bundled WASM module and pass it to `initVerifier()` once:

```js
import wasm from "@confidential.ai/c8s-verify/wasm/attestation_wasm_bg.wasm";
import { createPublishedClient, initVerifier } from "@confidential.ai/c8s-verify";

await initVerifier(wasm);
const verdict = await createPublishedClient({
  baseUrl: "https://lb.example.com",
  taImages: taImagesJson,
  operatorKeys: operatorKeysPem,
  tdxCollateral,
}).attestLB(); // pass observedLeafSha256 when your transport exposes the peer cert
```

See [examples/cloudflare-worker/](../examples/cloudflare-worker/) *(repo)* for both the `attestLB` + KV cron pattern (relies on Web PKI because Workers `fetch()` cannot pin peer certs) and the [sealed Worker](../examples/cloudflare-worker/#sealed-worker) *(repo)* that seals traffic to a verified router key.

## Verifying bare evidence

If you obtain TEE evidence over your own transport, call the verifier for the **platform you expect** — never take the platform from untrusted evidence:

| Expected platform | Function | Collateral | Notes |
|---|---|---|---|
| AMD SEV-SNP | `verifySnpEvidence` | `snpCrl` / `snpVlekCrl` | Rejects Azure HCL reports |
| Intel TDX | `verifyTdxEvidence` | `tdxCollateral` | Compares `expectedReportData` to hardware `report_data` |
| Azure SEV-SNP (vTPM) | `verifyAzureSnpEvidence` | `snpCrl` / `snpVlekCrl` | Verifies vTPM quote; compares `expectedReportData` to `extraData` |
| Azure TDX (vTPM) | `verifyAzureTdxEvidence` | `tdxCollateral` | Verifies vTPM quote; compares `expectedReportData` to `extraData` |

```js
import { verifySnpEvidence } from "@confidential.ai/c8s-verify";

const r = await verifySnpEvidence(evidence, {
  snpCrl,
  measurements: ["<expected hex SHA-384 launch digest>"],
  expectedReportData, // optional Uint8Array (wrap WebCrypto digest with new Uint8Array(digest))
});
console.log(r.measurement, r.reportDataMatch, r.claims);
```

- **Strict option validation:** pass `options` as a plain object of enumerable data properties; platform-specific functions reject `platform` and unsupported options. Pass `expectedReportData` as a `Uint8Array`.
- **Runtime-selected trusted platform:** use `verifyEvidence(evidence, { platform, ... })` (`"snp" | "tdx" | "az-snp" | "az-tdx"`). Caution: `platform` defaults to `"snp"`, which can unwrap an Azure SNP report without checking the vTPM.
- **Hardware check only:** these functions do not verify cluster identity. They warn (rather than fail) if `measurements`/`tdxImage` or `expectedReportData` is omitted — check `verdict` and `warnings` before trusting the result. With `pinPolicies`, bare evidence carries no leaf, so pass `nonceBound: true` when `expectedReportData` commits a fresh nonce or `verdict` stays `"partial"`.

## Raw WASM entry points

- `collateralNeeded(envelopeJson)`: returns JSON array of vendor URLs required for `{ platform, evidence }`.
- `verifyEnvelope(envelopeJson, policiesJson, collateralJson)`: verifies under `attestation-rs` `Policies` and throws on failure.
- `evaluateEnvelope(envelopeJson, policiesJson, collateralJson)`: returns the full verdict JSON (including `passed: false` on policy failures instead of throwing `policy_rejected`; malformed inputs still throw).

**Grace-period caveat:** both `verifyEnvelope` and `evaluateEnvelope` apply `attestation-rs` rules directly, including its **7-day grace past `nextUpdate`**. Check `collateral[].current` yourself (the higher-level APIs enforce 0-day grace).
