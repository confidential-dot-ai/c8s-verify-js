# Cloudflare Worker example (`attest-lb` + KV + streaming `fetch`)

Reference Cloudflare Worker that verifies a C8s cluster in the background on a
1-minute Cron Trigger using `C8sClient.attestLB()`, caches the verdict in
Cloudflare KV, and gates normal `fetch()` requests (with native SSE streaming)
on the cached verdict's TTL.

## Setup

1. Create a Cloudflare KV namespace and put its ID in `cloudflare.config.ts`.
2. Export your cluster's two public static pins into `pins.ts` (neither file is
   secret):
   - `TA_IMAGES_JSON`: your C8s Trust Authority TDX measurements JSON
   - `OPERATOR_KEYS_PEM`: your C8s operator public key PEM
3. Update `UPSTREAM_BASE_URL` and `FMSPC` in `cloudflare.config.ts`.
4. Deploy on a **Cloudflare Workers Paid** plan (`cf deploy` or `wrangler deploy`).
   The Workers Free plan caps CPU at 10 ms per invocation, whereas a single
   `attestLB()` cron run uses ~1–2 s of CPU.

## Security scope

Workers `fetch()` does not expose the peer TLS certificate, so this pattern
verifies the endpoint continuously via `attestLB()` and relies on Web PKI for
the HTTPS leg rather than pinning `verdict.servingLeafSha256` on each
connection. Callers that need a cryptographically bound channel over `fetch()`
should use `attest-pq` (`connect()`).
