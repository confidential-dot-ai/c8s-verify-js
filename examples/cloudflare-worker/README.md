# Cloudflare Worker integration (`attest-lb` + KV + streaming `fetch`)

This example verifies a C8s cluster from a Cloudflare Worker and only sends
traffic to it while the verification is fresh:

- A Cron Trigger runs `createPublishedClient(...).attestLB()` every minute and,
  only when the cluster verifies, writes the verdict to Workers KV.
- On each request, the Worker checks that KV holds a verified verdict younger
  than `VERDICT_TTL_SECONDS`, and refuses with `503` otherwise.
- Requests then go to the cluster with plain `fetch()`. Streaming (SSE)
  responses pass through unchanged.

You can deploy `worker.ts` as is, as a proxy in front of the cluster, or add
the two pieces to a Worker you already have (step 4).

## 1. Install

With npm, in your Worker's project:

```sh
npm install @confidential.ai/c8s-verify
```

```ts
import wasm from "@confidential.ai/c8s-verify/wasm/attestation_wasm_bg.wasm";
import { createPublishedClient, initVerifier, type TdxCollateral } from "@confidential.ai/c8s-verify";
```

Without npm, download and check the release's two files as described in
[NO-NPM-INSTALL.md](./NO-NPM-INSTALL.md), put them under `vendor/`, and import
them instead:

```ts
import wasm from "./vendor/attestation_wasm_bg.wasm";
import { createPublishedClient, initVerifier, type TdxCollateral } from "./vendor/c8s-verify-X.Y.Z.mjs";
```

Everything below is the same either way. Deploy with Wrangler
(`npm install -D wrangler`) or the `cf` CLI (`npm install -D cf`;
`cloudflare.config.ts` imports `cf/config`, so a global `cf` is not enough).

## 2. Pins

The Worker trusts the cluster through two public values (neither is secret).
Put them in `pins.ts` next to `worker.ts`:

```ts
export const TA_IMAGES_JSON = `...`;    // ta-images.json: the Trust Authority images you accept
export const OPERATOR_KEYS_PEM = `...`; // the cluster's operator public key (PEM)
```

`ta-images.json` comes from the cluster's signed release. Get the operator key
from the cluster's operator over a channel you already trust: it is what
proves the cluster is theirs and not another deployment of the same software.

## 3. Configure

| Binding | Kind | Value |
|---|---|---|
| `VERDICTS` | KV namespace | where the cron stores the verdict (key `c8s:verdict`) |
| `UPSTREAM_BASE_URL` | text | the cluster's public URL, e.g. `https://api.example.com` |
| `VERDICT_TTL_SECONDS` | text, optional | how old a verdict may be before requests are refused; default `300` |

Plus a Cron Trigger `* * * * *`, `compatibility_flags = ["nodejs_compat"]`,
and a **Workers Paid** plan: one `attestLB()` run uses about 1-2 s of CPU,
above the Free plan's 10 ms.

`cloudflare.config.ts` has all of this for `cf`. With Wrangler, the same in
`wrangler.jsonc`:

```jsonc
{
  "name": "my-worker",
  "main": "worker.ts",
  "compatibility_date": "2025-12-01",
  "compatibility_flags": ["nodejs_compat"],
  "triggers": { "crons": ["* * * * *"] },
  "vars": {
    "UPSTREAM_BASE_URL": "https://api.example.com",
    "VERDICT_TTL_SECONDS": "300"
  },
  "kv_namespaces": [{ "binding": "VERDICTS", "id": "<your-kv-namespace-id>" }]
}
```

There is no per-cluster Intel setting: the cron fetches the Intel collateral
the verifier asks for, whose URLs come from the quotes themselves.

## 4. Add it to your Worker

`worker.ts` has two pieces. To add them to an existing Worker:

1. **The cron.** Copy `ensureWasm`, `fetchIntelCollateral`,
   `missingCollateral`, `attest` and the `scheduled` handler from `worker.ts`
   into your Worker. It
   writes KV only on a verified verdict, so a failed run leaves the last good
   verdict in place until it expires.
2. **The gate.** Copy `verdict.ts`, and in your `fetch` handler, before you
   forward a request to this cluster:

   ```ts
   import { validateCachedVerdict } from "./verdict";

   const error = validateCachedVerdict(
     await env.VERDICTS.get("c8s:verdict"),
     Date.now(),
     env.VERDICT_TTL_SECONDS,
   );
   if (error !== undefined) {
     return Response.json({ error }, { status: 503 });
   }
   // Forward with fetch() as you already do. Streaming responses pass through.
   ```

   Only requests to this cluster need the gate; other upstreams are untouched.

## 5. Deploy and check

Deploy with `npx wrangler deploy` or `npx cf deploy`. A new Cron Trigger can
take a few minutes to fire for the first time. To run the cron once right
away, use `npx wrangler dev --remote --test-scheduled` and open
`/__scheduled` on the local URL it prints.

Then check:

- `npx wrangler kv key get c8s:verdict --namespace-id <id> --remote` shows
  `{"verdict":"verified","trust_class":"specific-cluster","serving_leaf_sha256":"...","at":...}`.
- Requests through the Worker return `200` and stream.

The gate's refusals, all `503` with a JSON `error`:

| `error` | Meaning |
|---|---|
| `verdict_missing` | the cron has not written a verdict yet |
| `verdict_stale` | the last verdict is older than `VERDICT_TTL_SECONDS` (or dated in the future): the cron has been failing |
| `verdict_invalid` | KV holds something that is not a verified, specific-cluster verdict |
| `verdict_unavailable` | the KV read failed |
| `config_invalid` | `VERDICT_TTL_SECONDS` is blank, not a number, zero or negative |

`VERDICT_TTL_SECONDS` therefore bounds how long traffic keeps flowing after
the cluster stops verifying. Fractions such as `"0.5"` are allowed.

## Collateral notes

The first run in an isolate calls `attestLB()` without collateral. The verifier
refuses with `collateral_required` and lists the Intel PCS URLs it needs (TCB
info for the quote's FMSPC, the QE identity, the PCK CRL of the quote's CA and
the root CA CRL). `attest` fetches them and tries again, and the isolate keeps
the list, so later runs fetch the collateral up front.

`createPublishedClient` uses the same `tdxCollateral` for the router and the
Trust Authority, which holds when both run on the same platform. If the Trust
Authority runs on a platform with another FMSPC, pass its collateral as
`taCollateral: { tdxCollateral: taTdxCollateral }`.

## Security scope

The cached verdict proves the endpoint's TDX evidence at proof time and
`VERDICT_TTL_SECONDS` bounds staleness, but Workers `fetch()` cannot inspect
the peer TLS certificate to pin `verdict.serving_leaf_sha256`. Forwarded
application traffic therefore relies on Web PKI for the HTTPS leg and is not
fail-closed against a TLS-terminating MITM. Callers that need a
cryptographically bound channel over `fetch()` should use `attest-pq`
(`connect()`).

*(`examples/` is excluded from the root repo's `tsc`/`eslint` and is compiled
by the Worker's own toolchain on deploy.)*
