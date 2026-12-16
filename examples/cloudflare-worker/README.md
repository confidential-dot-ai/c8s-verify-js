# Cloudflare Worker examples (`attest-lb` or a shared `attest-pq` session)

Two reference Cloudflare Workers verify a C8s cluster in the background on a
1-minute Cron Trigger and keep the result in Cloudflare KV:

- `worker.ts` (`cloudflare.config.ts`) runs `attestLB()`, caches the verdict,
  and gates plain `fetch()` requests on its TTL. Forwarded traffic relies on
  Web PKI.
- `tunnel-worker.ts` (`tunnel.config.ts`) runs `connect({ shareable: true })`,
  stores the shared session, and sends every request through it with the
  holder entry point. Forwarded traffic is sealed to the router's TEE. See
  [Shared session Worker](#shared-session-worker).

`worker.ts` sends traffic to the cluster only while the verification is fresh:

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
| `FMSPC` | text, optional | the cluster's Intel TDX FMSPC; default `70a06d070000`, the platform of `api.confidential.ai` |
| `PCK_CA` | text, optional | `platform` or `processor`, the CA of the hosts' PCK certificates; default `platform` |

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

For `api.confidential.ai`, leave `FMSPC` and `PCK_CA` unset.

## 4. Add it to your Worker

`worker.ts` has two pieces. To add them to an existing Worker:

1. **The cron.** Copy `collateral.ts`, and `ensureWasm` and the `scheduled`
   handler from `worker.ts`, into your Worker. It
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

The cron fetches Intel's collateral for `FMSPC` and `PCK_CA` on every run. If
they don't match the cluster's quotes, verification fails and the cron logs
the error; KV is not updated.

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

## Shared session Worker

`tunnel-worker.ts` closes the gap above: Workers `fetch()` hides the peer
certificate, so instead of pinning the TLS leaf it seals each request into an
attest-pq session that the cron verified.

1. Create a second KV namespace and put its ID in `tunnel.config.ts`.
2. Set `UPSTREAM_BASE_URL`, `FMSPC` and `PCK_CA` there, as above, next to the
   same `pins.ts`.
3. Deploy it as its own Worker from `tunnel.config.ts`, on a Workers Paid plan.

The scheduled handler verifies the router with
`createPublishedClient(...).connect({ shareable: true })` and writes
`session.share()` to KV key `c8s:session`. The fetch handler reads that key,
opens it with `openHolder` from `@confidential.ai/c8s-verify/holder`, and
streams the decrypted response back. It answers 503 with:

- `session_missing` before the first cron run;
- `session_invalid` when the KV value is not a live shared session;
- `session_ended` once the router ended the session (HTTP 401
  `channel_error`, 503 `route_digest_changed` or `router_digest_changed`) or
  the session passed its 5-hour maximum age. The Worker fails closed on that
  session until the next cron run stores a new one.

A failure inside the tunnel otherwise returns `502 {"error":"tunnel_failed"}`.

### Limits

- **Where the handshake runs.** `connect()` needs ML-KEM and the WASM
  verifier, so the scheduled handler loads both and needs the Paid plan's CPU
  limit. The fetch handler uses only the holder entry point, which
  needs nothing but `fetch`, WebCrypto and streams. You can run the handshake
  anywhere else that writes to the same KV key, such as a Node service, and
  deploy a fetch-only Worker.
- **The KV namespace holds a secret.** The shared session's request secret
  decrypts and forges all of the session's traffic, until the session ends.
  Bind the namespace to this Worker only and keep it out of logs. The Worker
  trusts the verdict of whoever wrote the key: anyone who can write it can
  point the Worker at a session they hold.
- **Clocks.** Every holder stamps requests with its own clock, and the router
  refuses a request 120 seconds or more behind the newest it accepted on the
  session. Holders' clocks, including the cron's, must agree within 120
  seconds.
- **Idle sessions.** The router retires a session unused for 5 minutes (its
  default). The 1-minute cron keeps a fresh one in KV, so an idle Worker fails
  closed for at most about one cron interval plus KV propagation.

*(`examples/` is excluded from the root repo's `tsc`/`eslint` and is compiled
by the Worker's own toolchain on deploy.)*
