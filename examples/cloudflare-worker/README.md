# Cloudflare Worker examples (`attest-lb` or a shared `attest-pq` session)

Two reference Cloudflare Workers verify a C8s cluster in the background, once
a minute, and keep the result in Cloudflare KV:

- `worker.ts` (`cloudflare.config.ts`) runs `attestLB()` on a Cron Trigger,
  caches the verdict, and gates plain `fetch()` requests on its TTL.
  Forwarded traffic relies on Web PKI.
- `tunnel-worker.ts` (`tunnel.config.ts`) sends every request through a shared
  attest-pq session with the holder entry point; `refresh-session.ts` runs
  `connect({ shareable: true, followDigests: true })` outside Workers and
  stores the session in KV.
  Forwarded traffic is sealed to the router's TEE. See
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
| `UPSTREAM_BASE_URL` | text | the cluster's public URL, e.g. `https://api.example.com`; its front door must serve a certificate of a public CA (`acme`), since Workers `fetch()` answers 526 for one the Trust Authority issues (`ta`) |
| `VERDICT_TTL_SECONDS` | text, optional | how old a verdict may be before requests are refused; default `300` |
| `FMSPC` | text, optional | the cluster's Intel TDX FMSPC; default `70a06d070000`, the platform of `api.confidential.ai` |
| `PCK_CA` | text, optional | `platform` or `processor`, the CA of the hosts' PCK certificates; default `platform` |

Plus a Cron Trigger `* * * * *`, `compatibility_flags = ["nodejs_compat"]`,
and a **Workers Paid** plan: one `attestLB()` run uses about 0.2 s of CPU,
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
attest-pq session that `refresh-session.ts` verified.

1. Create a second KV namespace and put its ID in `tunnel.config.ts`, with
   `UPSTREAM_BASE_URL`.
2. Deploy the Worker from `tunnel.config.ts`. It loads no WASM.
3. Next to the same `pins.ts`, run `refresh-session.ts` once a minute from a
   scheduler of yours (cron, a systemd timer) on Node 20.19 or later, with
   `UPSTREAM_BASE_URL`, `FMSPC`, `PCK_CA`, `CF_ACCOUNT_ID`, `KV_NAMESPACE_ID`
   and `CF_API_TOKEN` (a token allowed to read and write that namespace) set.

KV key `c8s:session` holds one record: `session.share()` and the digests
the refresher verified since the handshake (hex). The Worker reads it, opens the session with
`openHolder` from `@confidential.ai/c8s-verify/holder`, names the record's
digests in `holder.expect`, and streams the decrypted response back. The
session is a following one (`followDigests: true`), so its requests may name
those digests; the Worker names none it has not verified. A strict session in
the record names none, and the refresher replaces it after its first digest
refusal.

Each run of `refresh-session.ts` acts on what KV holds (the decisions are in
`refresh.ts`):

- No readable session, or one at 0.8 of its maximum age (the bundle's
  `session_max_age`, 5 hours by default): it verifies the router with
  `createPublishedClient(...).connect({ shareable: true, followDigests: true })` and stores a new
  record that expires with the session. Rotating early leaves the Worker a
  live session while the next handshake runs. When a handshake fails, the
  Worker's signals stay as they were and the next run tries again; the
  Worker keeps a session not yet retired until it reaches its maximum age.
- A route digest change the Worker reported on a following session: it
  verifies the new digest and adds it to the record, so the session carries
  on without a handshake. The
  digest must be that of the manifest the router publishes at
  `/.well-known/c8s/routes` (at most 4 MiB) under your operator's keys. A
  digest it cannot verify triggers a new handshake, which applies the full
  policy. The digest comes from the session's own router, which refuses a
  manifest older than the one it applies; a router restart ends the session
  and forces a handshake.
- A router digest change the Worker reported, or any digest change on a
  strict session: a new handshake. The new stamp
  must name the allowlist of the Trust Authority's chain, which your operator
  signs (see [Published trust](../../docs/verification.md#published-trust)).
  Only the full policy checks that; `routerDigest` alone proves only that the
  leaf comes from the mesh CA.
- A session the router retired, or one the Worker cannot open: it deletes
  the record, then runs a new handshake. Until a handshake succeeds, the
  Worker answers `session_missing`: while the refresher fails, the Worker
  serves nothing.

The Worker reports a digest refusal through KV key `c8s:signal`, and a
session that ended or that it cannot open through `c8s:retired`, writing each
only when its content changes. It answers 503 with:

- `session_unavailable` when the Worker could not read KV;
- `session_missing` while KV holds no session: before the first refresh, and
  after the refresher deleted a retired one until a handshake succeeds;
- `session_invalid` when the record is not a live shared session, including
  one already past its maximum age when the Worker opens it. When the record
  parses, the Worker reports it through `c8s:retired`. A record that does not
  parse is not reported: the refresher replaces it because it cannot read it;
- `route_digest_changed` or `router_digest_changed` when the router refused
  the request under a digest not yet verified. A following session stays
  live: once the refresher publishes the new digest, the Worker sends under
  it. A strict session has ended, and the Worker reports it as retired;
- `session_ended` for a request not sent because the session had ended: the
  router retired it (HTTP 401 `channel_error`), a digest refusal ended a
  strict session, or it passed its maximum age after the Worker opened it.
  The Worker fails closed on that session until the refresher stores a new
  one.

The Worker passes the client's headers on, except `Host` and those about the
client's address: `Forwarded`, `X-Forwarded-*`, `X-Real-IP`,
`True-Client-IP`, `CDN-Loop` and Cloudflare's `CF-*` (`CF-Connecting-IP`,
`CF-IPCountry`, ...).

An upload over 7.75 MiB returns `413 {"error":"upload_too_large"}` unsent: the
router's 8 MiB limit also covers the headers and the envelope. Any other
failure inside the tunnel, including a status or header the Workers runtime
cannot send, returns `502 {"error":"tunnel_failed"}`. A 502 does not say
whether the router ran the request: it covers a sealed `tunnel_busy`
refusal, which records nothing, the 401 `channel_error` that retires the
session, a request in flight when the session ended, and failures after the
request was sent. Retry a 502 only when the request may run twice. When the
router refused the request, the 502 names the refusal, such as
`{"error":"tunnel_failed","refused":{"status":429,"sealed":false}}` for a
rate limit: back off. `sealed: false` means the refusal is not
authenticated: anything on the path to the router could have sent it.

### Limits

- **Where the handshake runs.** The handshake runs in Node. The Worker uses
  only the holder entry point, which needs nothing but `fetch`, WebCrypto and
  streams. `connect()` also runs in a Worker, with the WASM verifier loaded
  as in `worker.ts`: a Cron Trigger can call `refresh()` with the Worker's KV
  binding instead. A handshake uses about 0.3 s of CPU.
- **CPU.** The Worker unseals every response frame: a streamed chat
  completion of 150 events uses about 25 ms of CPU, above the Free plan's
  10 ms, so this Worker needs the Workers Paid plan too.
- **One rate limit for all isolates.** Every isolate sends on the same
  session, so the router's per-session limit (200 requests a second, burst
  400, by default) bounds the Worker's total throughput; requests past it
  answer 502 with `refused.status` 429. Cloudflare sends the Worker's
  requests from several addresses, so the router's per-address limits bind
  later.
- **The KV namespace holds a secret.** The shared session's request secret
  decrypts and forges all of the session's traffic until the session ends.
  Bind the namespace to this Worker only, scope the API token to it, and keep
  both out of logs. The Worker trusts the verdict of whoever wrote the key:
  anyone who can write it can point the Worker at a session they hold.
- **Clocks.** Every holder stamps requests with its own clock, and the router
  refuses a request 120 seconds or more behind the newest it accepted on the
  session. Holders' clocks must agree within 120 seconds. The refresher's
  clock must agree with Workers' too: a Worker cannot open a session
  established more than 120 seconds ahead of its own clock.
- **Idle sessions.** The router retires a session unused for its idle TTL
  (`session_idle_ttl`, 5 minutes by default), and only the router enforces
  it. The first request after that gets 502 and reports it, and later ones
  get `session_ended`, so an idle Worker fails closed for about one refresh
  interval plus KV propagation.
- **Digest changes.** Requests refused under a new digest fail with 503
  until the refresher publishes it: about one refresh interval plus KV
  propagation.
- **KV propagation.** A Worker may read a KV value up to 60 seconds old. With
  a refresher run each minute, expect one to two minutes of 503s after a
  digest change, an idle expiry or a router restart, and up to 60 seconds of
  `session_missing` after the first refresh. Each isolate that still holds
  an ended session answers one 502 before it answers `session_ended`.
- **Upgrade order.** The refresher asks for a following session. A router
  without following sessions ignores the request's `follow_digests` and opens
  a strict session, so the refresher's `connect` fails with `key_binding` on
  a bundle that carries no `follow_digests`. The refresher's shared object
  carries `followDigests`, which an older Worker refuses as an unknown field.
  Upgrade the router first, then the Worker, then the refresher.

*(`examples/` is excluded from the root repo's `tsc`/`eslint` and is compiled
by the Worker's own toolchain on deploy.)*
