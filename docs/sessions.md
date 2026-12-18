# Tunnel sessions and session sharing

Reference for `Session` (tunnel record layer v2 streaming, lifetimes, sealed refusals, idempotent retries, mid-session digest updates, channel-binding exporter) and `@confidential.ai/c8s-verify/holder` (`openHolder`, paired with `routerDigest` from `@confidential.ai/c8s-verify`).
See [PROTOCOL.md](../PROTOCOL.md#over-encrypted-application-tunnel) for framing and key derivation, and [docs/verification.md](verification.md) for establishing a session.

## Requests and streaming

Attestation and key exchange run once per `Session`. Every `session.fetch()` seals its request under a per-request key derived from the session's request secret; any number of requests may be in flight concurrently.

```js
const res = await session.fetch("/v1/chat", { method: "POST", body: streamingPrompt });
const reader = res.body.getReader();
for (let r = await reader.read(); !r.done; r = await reader.read()) {
  render(r.value); // Uint8Array; each frame authenticates before delivery
}
```

- **Reading bodies:** `session.fetch()` resolves once status and headers authenticate. Read via `res.body` (`ReadableStream<Uint8Array>`), `await res.bytes()`, or `await res.text()`. Truncated responses error the stream with `channel_error` even after earlier bytes were delivered.
- **Cancellation:** pass `{ signal }` to abort the request or an in-progress body read (rejects with `signal.reason`). Cancelling `res.body` cancels the outer response.
- **Routing and limits:** `path` must start with `/`. Pass `headers` as a plain record or `[name, value][]` (`Headers` instances throw `invalid_request`). If headers omit `Host`, `session.fetch()` adds the base URL's host (with non-default port); pass `Host` to target another virtual host on the same router. Multiple/empty `Host`, an `Upgrade` header, a path not starting with `/`, or a sealed request over 8 MiB throws `invalid_request` before sending.
- **Channel binding:** `session.exporter` exposes the 32-byte exporter (also forwarded to backends as `X-C8s-Exporter`) for binding application tokens to the exact attested channel.
- **Router version:** requires tunnel record layer v2 (C8s v0.141.0 or later); older routers answer every tunnel request with HTTP 400 (`channel_error`, `details.sealed: false`).

## Lifetimes and ending

- `session.idleTtlSeconds`: bundle's `session_idle_ttl` (undefined if absent/non-positive). Enforced only by the router — send a request or reconnect before it lapses.
- `session.maxAgeSeconds`: minimum of the bundle's `session_max_age` and 5 hours. `Session` erases its request secret on `session.close()`, on first use at/past `maxAgeSeconds`, on 401 `channel_error` (sealed or not), and, on a strict session, on a sealed digest refusal. A `shareable: true` session also erases at that deadline even if unused.
- `session.ended`: `undefined` while live, or `"closed"`, `"expired"`, `"channel_error"`, or, on a strict session, the code of the digest refusal that ended it. After ending, later requests fail without sending; an in-flight response arriving after end fails with `details.sent: true` (the router may have run it).
- `now`: client/holder clock option (Unix seconds, default system clock) used for request timestamps and erasure deadlines.

## Refusals, retries, and digest changes

Tunnel refusals throw `C8sVerifyError` with code `channel_error`. Check `err.details.sealed`:
- **`sealed: true`:** authenticated by the router; `details.status`, `details.code`, and code-specific fields (`details.time`, `details.routeDigest`, `details.taCertPem`) are trustworthy.
- **`sealed: false`:** non-200 outer HTTP response (may carry `details.status` and `details.code`). Spoofable on the network; says nothing about whether the request ran.

The router runs each request ID at most once. To retry a non-idempotent request safely, seal it once with `session.prepare()` and resend the identical sealed bytes:

```ts
const req = await session.prepare("/v1/payments", { method: "POST", body });
let res;
try {
  res = await req.send();
} catch (e) {
  if (e instanceof C8sVerifyError && e.details.sealed === true) {
    throw e; // router answered this copy
  }
  res = await req.send(); // identical sealed bytes; optional { signal } overrides prepare's signal
}
```

| `details.code` | Meaning and recovery |
|---|---|
| `request_replayed` | An earlier copy of this request ID was accepted (not guaranteed to have completed); its response is lost. |
| `request_expired` | Timestamp trails the session's newest accepted request by `>= 120s`; says nothing about an earlier copy. |
| `clock_skew` | Timestamp leads router clock by `> 60s`. Session adopts the router's clock for later requests. Records nothing, so an in-flight copy can run once clocks catch up — re-seal only if repeatable (or pass `{ repeatable: true }` to `session.fetch()` to auto-reseal once), else retry the same prepared request after backoff. |
| `tunnel_busy` (503) | Replay window or router budget full. Records nothing (held copy may still run); back off and retry the same prepared request unless repeatable. |
| `route_digest_changed` / `router_digest_changed` | A strict session has ended: call `client.connect()`, which applies your full policy to the new digests. A following session stays live: verify the new digest (or leaf), then set `session.expect = { route: [digest] }` (or `router`) or pass `{ expect }` per request; re-sealing the refused request is then safe. |
| 401 `channel_error` | Session ended (`session.ended === "channel_error"`); call `client.connect()`. |

### Strict and following sessions

A session is strict or following, fixed at the handshake. A **strict** session, the default, holds to the route and router digests its handshake bound: it ends on its first sealed digest refusal, and it refuses `expect` with `invalid_request`, because the router would refuse a request that names digests. To continue across a digest change, ask for a **following** session:

```ts
const session = await client.connect({ followDigests: true });
```

- `session.followDigests` says which kind you hold. The bundle must state the kind you asked for, or `connect` fails with `key_binding`; a router without following sessions fails that check.
- Never name a digest you have not verified: any holder of a following session's request secret can name digests until the session retires.

## Sharing a session with holders

A sender that cannot run the handshake (such as a Cloudflare Worker) can send through a session verified elsewhere:

```js
// Verifier (e.g. Node):
const session = await client.connect({ shareable: true });
const shared = session.share(); // plain JSON secret; never contains session.exporter; carries followDigests: true for a following session
```

Without `shareable: true`, the request secret is a non-extractable WebCrypto key and `share()` throws `invalid_request`; an ended session throws `channel_error`.

The holder imports `@confidential.ai/c8s-verify/holder` (requires only `fetch`, WebCrypto, and streams — no WASM, ML-KEM, or Node built-ins):

```js
import { openHolder } from "@confidential.ai/c8s-verify/holder";

const holder = await openHolder(shared, { baseUrl: "https://lb.example.com" });
const res = await holder.fetch("/v1/chat", { method: "POST", body: prompt });
```

- **API and options:** `holder.fetch`, `holder.prepare`, `holder.expect`, `holder.close()`, `holder.ended`, `holder.maxAgeSeconds`, `holder.idleTtlSeconds`, and `holder.followDigests` match `Session`, except a holder performs no route-manifest admission. A strict holder refuses `expect` and ends with its first sealed digest refusal. `openHolder` options: `baseUrl`, `prefix`, `fetch`, `maxAgeSeconds` (capped at `min(shared.maxAgeSeconds, option, 5h)`), `now`.
- **Verifying `router_digest_changed`:** holders carry no verifier, and only a holder of a following session names digests, once somebody verified them. In the full client, verify the refusal's `taCertPem` with `routerDigest(err.details.taCertPem, meshCaPem)`, which checks mesh-CA chaining only and returns the stamped allowlist digest (empty if unstamped). Compare it against your accepted allowlist digests before updating `holder.expect`, or reconnect:

```js
import { routerDigest } from "@confidential.ai/c8s-verify";

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const digest = await routerDigest(err.details.taCertPem, meshCaPem);
if (!acceptedAllowlistDigests.has(hex(digest))) {
  throw err; // reconnect to apply full policy
}
holder.expect = { ...holder.expect, router: [digest] };
```

- **Security properties:**
  - **Trust:** a holder runs no attestation and has no exporter; it trusts the sharer's verdict.
  - **Secrecy:** treat `shared` as a key — any holder can read and forge all traffic on the session, including other holders'.
  - **Stopping:** each holder stops independently on 401 `channel_error`, a strict session's sealed digest refusal, `holder.close()`, or its deadline (`min(establishedAt, openedAt) + maxAge`). Closing one holder leaves others live.
  - **Clocks:** holders share no counter; clocks must agree within 120 seconds or the laggard gets 400 `request_expired`. `openHolder` rejects `establishedAt > now + 120s` (`invalid_request`) and expired sessions (`channel_error`).

See [examples/cloudflare-worker/#shared-session-worker](../examples/cloudflare-worker/#shared-session-worker) *(repo)* for a complete Node refresher + KV + Worker holder setup.
