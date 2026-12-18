# Cloudflare Worker examples (`attest-pq` router key or `attest-lb` gate)

Both Workers see prompts, credentials, and completions in plaintext, and so
does Cloudflare. The tunnel protects only the hop from the Worker to the
router. The example forwards any caller: authenticate callers before calling
`forward()`.

Two reference Cloudflare Workers sit in front of a C8s cluster:

- `tunnel-worker.ts` (`tunnel.config.ts`), the default: it seals every
  request to the router key that `refresh-key.ts` verified, so the TLS leg to
  the router carries only ciphertext, even through a TLS-terminating proxy.
  See [Sealed Worker](#sealed-worker).
- `worker.ts` (`cloudflare.config.ts`): a liveness gate only. It forwards
  plain `fetch()` traffic while a recent `attestLB()` verdict is cached, and
  that traffic relies on Web PKI. See
  [Liveness gate only](#liveness-gate-only).

## 1. Install

With npm, in your Worker's project:

```sh
npm install @confidential.ai/c8s-verify
```

The sealed Worker imports the sender entry point, which loads no WASM:

```ts
import { openSender } from "@confidential.ai/c8s-verify/sender";
```

Without npm, download and check the release's files as described in
[NO-NPM-INSTALL.md](./NO-NPM-INSTALL.md), put them under `vendor/`, and import
`openSender` from the release's module instead; it is also exported there:

```ts
import { openSender } from "./vendor/c8s-verify-X.Y.Z.mjs";
```

Deploy with Wrangler (`npm install -D wrangler`) or the `cf` CLI
(`npm install -D cf`; the `*.config.ts` files import `cf/config`, so a global
`cf` is not enough).

## 2. Pins

The refresher, and the gate's cron, trust the cluster through two public
values (neither is secret). Put them in `pins.ts`:

```ts
export const TA_IMAGES_JSON = `...`;    // ta-images.json: the Trust Authority images you accept
export const OPERATOR_KEYS_PEM = `...`; // the cluster's operator public key (PEM)
```

`ta-images.json` comes from the cluster's signed release. Get the operator key
from the cluster's operator over a channel you already trust: it is what
proves the cluster is theirs and not another deployment of the same software.

## Sealed Worker

Workers `fetch()` hides the peer certificate, so instead of pinning the TLS
leaf, the Worker seals each request to the router's X-Wing key. A Node
refresher runs the attest-pq handshake, verifies the key, and stores a key
record in KV. The record holds only public values: the key, the route and
router digests the handshake verified, and an expiry. The refresher signs
each record with an Ed25519 key, and the Worker uses only a record that
verifies under its public half.

1. Generate the record key pair. The private key stays with the refresher;
   the command prints the public key, unpadded base64url:

   ```sh
   openssl genpkey -algorithm ed25519 -out record-signing.pem
   openssl pkey -in record-signing.pem -pubout -outform DER | tail -c 32 | openssl base64 -A | tr '+/' '-_' | tr -d '='
   ```

2. Create a KV namespace and put its ID in `tunnel.config.ts`, with
   `UPSTREAM_BASE_URL` and the public key as `RECORD_PUBLIC_KEY`.
3. Deploy the Worker from `tunnel.config.ts`. It loads no WASM.
4. Next to `pins.ts`, run `refresh-key.ts` once a minute from a scheduler of
   yours (cron, a systemd timer) on Node 20.19 or later, with
   `UPSTREAM_BASE_URL` (must be `https:`), `FMSPC` (12 hex characters),
   `PCK_CA` (`platform` or `processor`), `CF_ACCOUNT_ID`, `KV_NAMESPACE_ID`,
   `CF_API_TOKEN` (a token allowed to read and write that namespace),
   `RECORD_SIGNING_KEY` (the contents of `record-signing.pem`) and
   `ROUTER_WORKLOAD_NAME` set. Keep the PEM in the scheduler's secret store
   (such as a systemd credential), readable only by the refresher.
   `ROUTER_WORKLOAD_NAME` pins the router's matched-workload name on its mesh
   leaf, so only the router's key is published; the refresher fails before any
   request without it. Run one scheduler instance so overlapping runs do not
   race.
5. Check that `npx wrangler kv key get c8s:key --namespace-id <id> --remote`
   shows `{"version":1,"keyId":"...",...,"signature":"..."}`, and that requests through the
   Worker return `200` and stream.

| Binding | Kind | Value |
|---|---|---|
| `KEYS` | KV namespace | where the refresher stores the key record (key `c8s:key`) |
| `RECORD_PUBLIC_KEY` | text | the refresher's Ed25519 record key, 32 bytes of unpadded base64url; without a well-formed one the Worker answers `500 {"error":"config_invalid"}` |
| `UPSTREAM_BASE_URL` | text | the cluster's public URL, e.g. `https://api.example.com`; its front door must serve a certificate of a public CA (`acme`), since Workers `fetch()` answers 526 for one the Trust Authority issues (`ta`) |
| `MAX_UPLOAD_BYTES` | text, optional | the largest request body the Worker seals; default 1 MiB, at most 7.75 MiB |

Plus `compatibility_flags = ["enable_request_signal"]`, so a client that
disconnects aborts its sealed request; `tunnel.config.ts` sets it.

Each request costs one X-Wing encapsulation: 4 to 7 ms of Worker CPU in
local workerd runs, close to the Free plan's 10 ms limit. Unsealing the
response adds to it: a live run of a session Worker, which unseals the same
frames, used about 25 ms for a streamed chat completion of 150 events. Plan
on **Workers Paid**.

The Worker reads the record, opens it with `openSender`, and streams the
decrypted response back. Every request names the record's digests. The
Worker holds no secret beyond each request's own, which it drops once the
request ends.

The Worker drops `Host`, `Cookie`, `Authorization` (by default), and headers
about the client's address or proxies (`Forwarded`, `X-Forwarded-*`,
`X-Real-IP`, `True-Client-IP`, `CDN-Loop` and Cloudflare's `CF-*`). To send a
backend credential, pass `providerAuthorization` to `forward()` (or opt in to
forwarding the caller's `Authorization` with `forwardAuthorization: true`).
When the backend response omits `Cache-Control`, the Worker appends
`Cache-Control: no-store`. Mount the Worker on a dedicated hostname: backend
response headers, including `Set-Cookie` and `Location`, pass through to the
caller.

### How the refresher keeps the record

Each run of `refresh-key.ts` acts on what KV holds (the decisions are in
`refresh.ts`, the KV layout in `key-store.ts`):

- No record that `verifyKeyRecord` accepts (one that parses, has not expired,
  expires within an hour plus 120 seconds, and is signed with
  `RECORD_SIGNING_KEY`), one within 12 minutes of its expiry (one hour after
  its handshake), a record the Worker reported as ended or unopenable, or any
  `route_digest_changed` or `router_digest_changed` signal the Worker reported:
  it loads the persisted Trust Authority chain checkpoint from KV
  (`c8s:chain-floor`), verifies the router with
  `createPublishedClient({ ..., chainFloor, workloadName }).connect({ routerKey: true })`,
  persists the advanced `client.chainFloor` back to KV, and stores
  `session.keyRecord()`, signed with `signKeyRecord`, expiring with the record. The published record carries
  only the single active route digest and router digest verified under the Trust
  Authority chain's current operator keys. It closes the session: it sends
  nothing itself.

The refresher replaces a record only with one a full attested handshake
verified, re-checks KV before writing or deleting signals so an overlapping run
does not clobber a newer record or signal, and never deletes a record. When a
handshake fails, the record and the Worker's signals stay for the next run. The
Worker reports a digest refusal through KV key `c8s:signal`, and an ended or
unopenable record through `c8s:retired`, each naming the record's key ID and
expiry, so a signal about an older record is ignored.

### Errors

The Worker answers 503 with a JSON `error`:

| `error` | Meaning |
|---|---|
| `record_unavailable` | the KV read failed |
| `record_missing` | KV holds no record: the refresher has not stored one yet |
| `record_invalid` | the record is not a valid, unexpired key record signed with `RECORD_PUBLIC_KEY`'s private key, or expires more than an hour (plus 120 seconds) ahead; the Worker reports it through `c8s:retired` when it names a key. A `RECORD_PUBLIC_KEY` that is not the public half of `RECORD_SIGNING_KEY` gives this on every request, and the refresher then runs a handshake on every run |
| `route_digest_changed`, `router_digest_changed` | the router refused the request under a digest the record does not hold. The sender stays live: once the refresher stores a record with the new digest, the Worker sends under it |
| `sender_ended` | the request was not sent: the router answered 401 (the key's replica restarted, or someone on the path forged the 401), or the record expired. The Worker fails closed until the refresher stores a new record |

An upload over the limit returns `413 {"error":"upload_too_large"}` unsent;
the Worker refuses a declared `Content-Length` over it before reading. A
non-`https:` `UPSTREAM_BASE_URL` or invalid `MAX_UPLOAD_BYTES` returns
`500 {"error":"config_invalid"}`. Any other
failure inside the tunnel, including a status or header the Workers runtime
cannot send, returns `502 {"error":"tunnel_failed"}`. A 502 does not say
whether the router ran the request: it covers a sealed `tunnel_busy`
refusal, the 401 that ends the sender, and failures after the request was
sent. Retry a 502 only when the request may run twice. When the router
refused the request, the 502 names the refusal, such as
`{"error":"tunnel_failed","refused":{"status":429,"sealed":false}}` for a
rate limit: back off. `sealed: false` means the refusal is not
authenticated: anything on the path to the router could have sent it.

### Limits

- **Where the handshake runs.** The handshake runs in Node. The Worker uses
  only the sender entry point, which needs nothing but `fetch`, WebCrypto and
  streams. `connect()` also runs in a Worker, with the WASM verifier loaded
  as in `worker.ts`: a Cron Trigger can call `refresh()` with the Worker's KV
  binding instead.
- **Rate limits.** The router limits requests per client address and answers
  those past the limit with an unsealed 429, which the Worker returns as 502
  with `refused.status` 429. Cloudflare sends the Worker's requests from
  several addresses.

- **KV integrity (and shared-session trade-off).** With the router key, KV
  holds no secret, and the Worker trusts whoever holds `RECORD_SIGNING_KEY`,
  not whoever writes `c8s:key`, who can still delete the record or put back
  an older signed one until it expires. Without a record key, as `openSender` without
  `recordKey`, everyone who can write the record store is trusted: they can
  substitute their own key, then read and answer every request. If you instead use a shared session (`@confidential.ai/c8s-verify/holder`),
  one session secret serves every tenant of the shared session with no forward
  secrecy within the session, and storing it in plain form in Workers KV lets
  anyone who can read that KV namespace and has recorded the traffic decrypt
  every tenant's requests. Bind the namespace to this Worker and the refresher
  only, and restrict it to a dedicated, scoped API token.
- **Forward secrecy.** The router key lasts until its replica restarts. A
  party that obtains it reads every request and response sealed to it since
  then. A client that runs the handshake itself, such as a browser, keeps a
  session instead (see [docs/sessions.md](../../docs/sessions.md#session-or-router-key)).
- **Sender identity.** The router does not authenticate senders. Anyone can
  send requests sealed to the key, so your backend authenticates its callers,
  for example with a credential the Worker forwards inside the sealed request.
- **Unauthenticated 401.** Anyone on the path can make the Worker stop with a
  forged 401. The Worker then fails closed until the next handshake succeeds;
  it never makes the refresher delete the record.
- **Clocks.** The router refuses a request stamped 120 seconds or more behind
  its clock, so Workers' clocks must agree with the router's.
- **Redirects and timeouts.** Every fetch in these examples follows no
  redirect and takes a signal: the Worker passes the client's, and the
  refresher and the cron give up after 15 seconds.
- **Digest changes.** Requests refused under a new digest fail with 503 until
  the refresher stores it: about one refresh interval plus KV propagation.
- **KV propagation.** A Worker may read a KV value up to 60 seconds old. With
  a refresher run each minute, expect one to two minutes of 503s after a
  digest change or a router restart, and up to 60 seconds of `record_missing`
  after the first refresh. Each isolate that still holds an ended sender
  answers one 502 before it answers `sender_ended`.
- **Upgrade order.** On first setup, upgrade the router first: a router
  without router keys leaves `router_key` out of the bundle, and the
  refresher's `connect` fails with `key_binding`. Then deploy the Worker, then
  the refresher. The Worker answers `record_missing` until the refresher
  stores the first record.
- **Migrating live senders.** The report data commits the router key, so a
  refresher and a router fail every handshake when only one of them follows
  that rule. A Worker that requires signed records refuses an unsigned one,
  and an older Worker refuses a signed one, both with `record_invalid`. Stop
  traffic, then upgrade the router, deploy the Worker with
  `RECORD_PUBLIC_KEY`, and upgrade the refresher with the matching
  `RECORD_SIGNING_KEY`. Run the refresher once, wait out KV propagation, and
  check that a sealed request returns `200` before you send traffic again.

## Liveness gate only

`worker.ts` does **not** protect traffic. It caches an `attestLB()` verdict,
which proves the endpoint's TDX evidence at proof time, but Workers `fetch()`
cannot inspect the peer TLS certificate to pin `verdict.serving_leaf_sha256`
(`attestLB()` returns `leafObserved: false` with an unpinned warning).
Forwarded traffic therefore relies on Web PKI for the HTTPS leg and is not
fail-closed against a TLS-terminating proxy or MITM. Use it only to stop
sending when the cluster stops verifying; for traffic that must reach the
TEE sealed, use the [Sealed Worker](#sealed-worker).

It works this way:

- A Cron Trigger keeps a hoisted `createPublishedClient` per isolate, loads and
  persists the Trust Authority chain checkpoint (`c8s:chain-floor`), runs
  `attestLB()` every minute, writes a verdict bound to `upstream` with
  `expirationTtl` only when the cluster verifies, and deletes `c8s:verdict` on
  `C8sVerifyError`.
- On each request, the Worker requires an `https:` `UPSTREAM_BASE_URL` (`500`
  otherwise), checks that KV holds a verified verdict for that upstream within
  `VERDICT_TTL_SECONDS` (default `300`, max `3600`, 5 s clock-skew tolerance),
  and refuses with `503` otherwise.
- Requests then go to the cluster with plain `fetch()`, following no redirect
  and stripping the same privacy/credential headers as `forward.ts` (`Host`,
  `Cookie`, `Authorization`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP`,
  `True-Client-IP`, `CDN-Loop`, `CF-*`). When the backend omits
  `Cache-Control`, the Worker appends `Cache-Control: no-store`. Streaming
  (SSE) responses pass through unchanged.

### Configure the gate

It imports the verifier and its WASM:

```ts
import wasm from "@confidential.ai/c8s-verify/wasm/attestation_wasm_bg.wasm";
import { createPublishedClient, initVerifier, type TdxCollateral } from "@confidential.ai/c8s-verify";
```

Without npm, import `./vendor/attestation_wasm_bg.wasm` and
`./vendor/c8s-verify-X.Y.Z.mjs` instead.

| Binding | Kind | Value |
|---|---|---|
| `VERDICTS` | KV namespace | where the cron stores the verdict (`c8s:verdict`) and chain floor (`c8s:chain-floor`) |
| `UPSTREAM_BASE_URL` | text | the cluster's public `https:` URL, e.g. `https://api.example.com`; its front door must serve a certificate of a public CA (`acme`), since Workers `fetch()` answers 526 for one the Trust Authority issues (`ta`) |
| `VERDICT_TTL_SECONDS` | text, optional | how old a verdict may be before requests are refused; default `300`, max `3600` |
| `FMSPC` | text, optional | the cluster's Intel TDX FMSPC (12 hex characters); default `70a06d070000`, the platform of `api.confidential.ai` |
| `PCK_CA` | text, optional | `platform` or `processor`, the CA of the hosts' PCK certificates; default `platform` |
| `ROUTER_WORKLOAD_NAME` | text | pins the router's matched-workload name on its mesh leaf; the cron fails without it |

Plus a Cron Trigger `* * * * *`,
`compatibility_flags = ["nodejs_compat", "enable_request_signal"]`,
and a **Workers Paid** plan: one `attestLB()` run uses about 0.2 s of CPU,
above the Free plan's 10 ms.

`cloudflare.config.ts` has all of this for `cf`. With Wrangler, the same in
`wrangler.jsonc`:

```jsonc
{
  "name": "my-worker",
  "main": "worker.ts",
  "compatibility_date": "2025-12-01",
  "compatibility_flags": ["nodejs_compat", "enable_request_signal"],
  "triggers": { "crons": ["* * * * *"] },
  "vars": {
    "UPSTREAM_BASE_URL": "https://api.example.com",
    "VERDICT_TTL_SECONDS": "300",
    "ROUTER_WORKLOAD_NAME": "<router-workload-name>"
  },
  "kv_namespaces": [{ "binding": "VERDICTS", "id": "<your-kv-namespace-id>" }]
}
```

For `api.confidential.ai`, leave `FMSPC` and `PCK_CA` unset.

### Add the gate to your Worker

`worker.ts` has two pieces. To add them to an existing Worker:

1. **The cron.** Copy `collateral.ts`, and `ensureWasm` and the `scheduled`
   handler from `worker.ts`, into your Worker. It writes KV only on a
   verified verdict, so a failed run leaves the last good verdict in place
   until it expires.
2. **The gate.** Copy `verdict.ts`, and in your `fetch` handler, before you
   forward a request to this cluster:

   ```ts
   import { upstreamKey, validateCachedVerdict } from "./verdict";

   const base = new URL(env.UPSTREAM_BASE_URL);
   const error = validateCachedVerdict(
     await env.VERDICTS.get("c8s:verdict"),
     Date.now(),
     env.VERDICT_TTL_SECONDS,
     upstreamKey(base),
   );
   if (error !== undefined) {
     return Response.json({ error }, { status: 503 });
   }
   // Forward with fetch() as you already do. Streaming responses pass through.
   ```

   Only requests to this cluster need the gate; other upstreams are untouched.

### Deploy and check the gate

Deploy with `npx wrangler deploy` or `npx cf deploy`. A new Cron Trigger can
take a few minutes to fire for the first time. To run the cron once right
away, use `npx wrangler dev --remote --test-scheduled` and open
`/__scheduled` on the local URL it prints.

Then check that
`npx wrangler kv key get c8s:verdict --namespace-id <id> --remote` shows
`{"verdict":"verified","trust_class":"specific-cluster","serving_leaf_sha256":"...","at":...}`.

The gate's refusals, all `503` with a JSON `error`:

| `error` | Meaning |
|---|---|
| `verdict_missing` | the cron has not written a verdict yet |
| `verdict_stale` | the last verdict is older than `VERDICT_TTL_SECONDS` (or dated more than 5 s in the future): the cron has been failing |
| `verdict_invalid` | KV holds something that is not a verified, specific-cluster verdict for this `UPSTREAM_BASE_URL` |
| `verdict_unavailable` | the KV read failed |
| `config_invalid` | `VERDICT_TTL_SECONDS` is blank, not a number, zero, negative, or above `3600` (a non-`https:` `UPSTREAM_BASE_URL` returns `500`) |

`VERDICT_TTL_SECONDS` therefore bounds how long traffic keeps flowing after
the cluster stops verifying. Fractions such as `"0.5"` are allowed.

## Collateral notes

The refresher and the gate's cron fetch Intel's collateral for `FMSPC` and
`PCK_CA` on every handshake or run. If they don't match the cluster's quotes,
verification fails and nothing in KV changes.

`createPublishedClient` uses the same `tdxCollateral` for the router and the
Trust Authority, which holds when both run on the same platform. If the Trust
Authority runs on a platform with another FMSPC, pass its collateral as
`taCollateral: { tdxCollateral: taTdxCollateral }`.

*(`examples/` is excluded from the root repo's `tsc`/`eslint` and is compiled
by the Worker's own toolchain on deploy.)*
