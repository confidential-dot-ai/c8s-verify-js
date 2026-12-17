# Cloudflare Worker example (`attest-lb` + KV + streaming `fetch`)

Reference Cloudflare Worker that verifies a C8s cluster in the background on a
1-minute Cron Trigger using `createPublishedClient(...).attestLB()`, caches the
verdict in Cloudflare KV, and gates normal `fetch()` requests (with native SSE
streaming) on the cached verdict's TTL.

## Setup

1. In this directory, install the library and the Cloudflare CLI
   (`npm install @confidential.ai/c8s-verify cf`; `cloudflare.config.ts`
   imports `cf/config`, so a global `cf` alone is not enough). Create a KV
   namespace and put its ID in `cloudflare.config.ts`. To run without npm,
   vendor the release's standalone files instead (root README, "Without npm")
   and point the two `@confidential.ai/c8s-verify` imports in `worker.ts` at
   them.
2. Create `pins.ts` alongside `worker.ts` exporting your cluster's two public
   static pins (neither is secret):
   ```ts
   export const TA_IMAGES_JSON = `...`;    // contents of ta-images.json
   export const OPERATOR_KEYS_PEM = `...`; // contents of operator-public-key.pem
   ```
3. Set `UPSTREAM_BASE_URL`, `FMSPC`, and `PCK_CA` (`"platform"` or
   `"processor"`, matching your TDX host's PCK issuing CA) in
   `cloudflare.config.ts`.
4. Deploy on a **Cloudflare Workers Paid** plan with `cf deploy`. The Workers
   Free plan caps CPU at 10 ms per invocation, whereas a single `attestLB()`
   cron run uses ~1–2 s of CPU.

*(Note: `examples/` is excluded from the root repo's `tsc`/`eslint` and is
compiled by the Worker's own toolchain during `cf deploy`.)*

## Collateral notes

`createPublishedClient` defaults to TDX and reuses `tdxCollateral` for both the
router and the Trust Authority. If your Trust Authority runs on a different
FMSPC than your router, pass `taCollateral: { tdxCollateral: taTdxCollateral }`
alongside `tdxCollateral`; supplying collateral for the wrong FMSPC fails with
`collateral_required`.

## Verifying the deployment

- Before the first cron tick, requests return `503 {"error":"verdict_missing"}`.
- After the cron succeeds, KV key `c8s:verdict` holds
  `{verdict: "verified", trust_class: "specific-cluster", serving_leaf_sha256, at}`
  and requests stream through with `200`.
- A failed cron leaves the previous KV verdict intact until
  `VERDICT_TTL_SECONDS` expires, so `VERDICT_TTL_SECONDS` bounds maximum
  staleness across cron failures.

`VERDICT_TTL_SECONDS` is a text binding holding the maximum verdict age in
seconds; fractions such as `"0.5"` are allowed. Without the binding, the Worker
uses 300 seconds. A verified verdict is fresh through the exact TTL. Older
verdicts and future timestamps return `503 {"error":"verdict_stale"}`.

If the KV read fails, the Worker returns `503 {"error":"verdict_unavailable"}`.
Otherwise, a blank, nonnumeric, zero or negative TTL, or one that overflows
when converted to milliseconds, returns `503 {"error":"config_invalid"}`.

## Security scope

The cached verdict proves the endpoint's TDX evidence at proof time and
`VERDICT_TTL_SECONDS` bounds staleness, but Workers `fetch()` cannot inspect
the peer TLS certificate to pin `verdict.serving_leaf_sha256`. Forwarded
application traffic therefore relies on Web PKI for the HTTPS leg and is not
fail-closed against a TLS-terminating MITM. Callers that need a
cryptographically bound channel over `fetch()` should use `attest-pq`
(`connect()`).
