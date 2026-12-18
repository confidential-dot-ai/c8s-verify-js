# Tunnel sessions and session sharing

Reference for `Session` (tunnel record layer v2 streaming, lifetimes, sealed refusals, idempotent retries, mid-session digest updates, channel-binding exporter), `@confidential.ai/c8s-verify/holder` (`openHolder`, paired with `routerDigest` from `@confidential.ai/c8s-verify`) and `@confidential.ai/c8s-verify/sender` (`openSender`, for the router key).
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

- **Reading bodies:** `session.fetch()` resolves once status and headers authenticate. Read via `res.body` (`ReadableStream<Uint8Array>`), `await res.bytes()`, or `await res.text()`. Truncated responses error the stream with `channel_error` even after earlier bytes were delivered. Act on a streamed body only after it ends without error.
- **Traffic shape:** The tunnel hides content, not shape. Request lengths, response frame lengths (one per backend write, so roughly one per streamed token), timing, and the session or key ID are visible to the TLS terminator and the network. Padding is planned.
- **Cancellation:** pass `{ signal }` to abort the request or an in-progress body read (rejects with `signal.reason`). Cancelling `res.body` cancels the outer response.
- **Routing and limits:** `path` must start with `/`. Pass `headers` as a plain record or `[name, value][]` (`Headers` instances throw `invalid_request`). If headers omit `Host`, `session.fetch()` adds the base URL's host (with non-default port); pass `Host` to target another virtual host on the same router. Multiple/empty `Host`, an `Upgrade` header, a path not starting with `/`, or a sealed request over 8 MiB throws `invalid_request` before sending.
- **Channel binding:** `session.exporter` exposes the 32-byte exporter (also forwarded to backends as `X-C8s-Exporter`) for binding application tokens to the exact attested channel.
- **Router version:** requires tunnel record layer v2 (C8s v0.141.0 or later); older routers answer every tunnel request with HTTP 400 (`channel_error`, `details.sealed: false`).

## Lifetimes and ending

- `session.idleTtlSeconds`: bundle's `session_idle_ttl` (undefined if absent/non-positive). Enforced only by the router — send a request or reconnect before it lapses.
- `session.maxAgeSeconds`: minimum of the bundle's `session_max_age` and 5 hours. `Session` drops its reference to the non-extractable request key and overwrites the byte arrays it owns (`exporter` and any shareable secret) on `session.close()`, on first use at/past `maxAgeSeconds`, on 401 `channel_error` (sealed or not), and, on a strict session, on a sealed digest refusal. A `shareable: true` session also ends at that deadline even if unused. A session lives up to 5 hours, even if the mesh certificate's `notAfter` or the collateral's `nextUpdate` comes sooner. To tie the session to them, reconnect earlier.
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
// Verifier (e.g. Node), with a client that pins the router's workloadName:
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

- **API and options:** `holder.fetch`, `holder.prepare`, `holder.expect`, `holder.close()`, `holder.ended`, `holder.maxAgeSeconds`, `holder.idleTtlSeconds`, and `holder.followDigests` match `Session`, except a holder performs no route-manifest admission, so a holder sends any Host and path the caller gives it; restrict them in your handler. A strict holder refuses `expect` and ends with its first sealed digest refusal. `openHolder` options: `baseUrl`, `prefix`, `fetch`, `maxAgeSeconds` (capped at `min(shared.maxAgeSeconds, option, 5h)`), `now`.
- **Verifying `router_digest_changed`:** holders carry no verifier, and only a holder of a following session names digests, once somebody verified them. In the full client, verify the refusal's `taCertPem` with `routerDigest(err.details.taCertPem, meshCaPem)`, which checks mesh-CA chaining only and returns the stamped allowlist digest (an empty digest names an unstamped leaf; refuse it unless you run one). Compare it against your accepted allowlist digests before updating `holder.expect`, or reconnect:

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
  - **Secrecy:** One session secret serves every tenant of a shared session. The secret gives no forward secrecy within the session, and storing it in plain form (for example in Workers KV) lets anyone who can read that store and has recorded the traffic decrypt every tenant's requests. Treat `shared` as a key — any holder can read and forge all traffic on the session, including other holders' — and restrict any KV namespace holding it to a dedicated, scoped API token (or prefer the router key below).
  - **Stopping:** each holder stops independently on 401 `channel_error`, a strict session's sealed digest refusal, `holder.close()`, or its deadline (`min(establishedAt, openedAt) + maxAge`). Closing one holder leaves others live.
  - **Clocks:** holders share no counter; clocks must agree within 120 seconds or the laggard gets 400 `request_expired`. `openHolder` rejects `establishedAt > now + 120s` (`invalid_request`) and expired sessions (`channel_error`).

## Sending to the router key

Stateless senders that cannot run the handshake, such as Workers, can send without holding any secret. The verifier asks for the router key, the X-Wing key of the replica it attested, and publishes a key record of public values; each sender seals every request to that key with a fresh encapsulation.

```js
// Verifier (e.g. Node), with a client that pins the router's workloadName:
const session = await client.connect({ routerKey: true });
const record = session.keyRecord(); // plain JSON, no secret; expires one hour after the handshake
session.close();
```

```js
import { openSender } from "@confidential.ai/c8s-verify/sender";

const sender = openSender(record, { baseUrl: "https://lb.example.com" });
const res = await sender.fetch("/v1/chat", { method: "POST", body: prompt });
```

- **Verifying:** `connect({ routerKey: true })` commits the key in the transcript, so the report data must match it (`report_data_mismatch`), and verifies the key's proof with the mesh leaf (`key_binding`). `session.routerKey` holds the key. `session.keyRecord({ lifetimeSeconds })` names the route and router digests the handshake verified; it throws `invalid_request` on a session connected without `routerKey`, or without a `workloadName` pin unless `{ allowUnpinnedWorkload: true }`, which publishes the key of whichever mesh member answered.
- **Sender API:** `sender.fetch`, `sender.prepare`, `sender.close()` and `sender.ended` behave as on a holder, without route admission or `expect` (`invalid_request`): every request names the record's digests. `openSender` validates the record strictly and refuses an expired one with `channel_error`. Options: `baseUrl`, `prefix`, `fetch`, `now`, `recordKey`.
- **Record lifetime:** a record lasts at most one hour. `openSender` and `verifyKeyRecord` refuse one that expires more than one hour plus 120 seconds from now, and any record on a clock that is not a finite number, with `key_record_denied` (`details.reason` `lifetime` or `clock`).
- **Signed records:** `signKeyRecord(record, privateKey)` adds an Ed25519 `signature` (WebCrypto `CryptoKey`) at the verifier. With `recordKey` (the 32-byte public key, raw or unpadded base64url), `openSender` refuses an unsigned record, and fails every request of a record whose signature does not verify, before sealing it, with `key_record_denied` (`unsigned` or `signature`). `verifyKeyRecord(record, { recordKey })` runs every check at once, for a store that validates what it holds. [PROTOCOL.md](../PROTOCOL.md#router-key) defines the signed bytes. `openSender` is also exported from the main entry point. The sender entry point needs `fetch`, WebCrypto, streams and the X-Wing code, but no WASM or Node built-ins.
- **Stopping:** a sender ends on 401 `channel_error` (sealed or not: the replica stopped, or someone on the path forged it), `sender.close()`, or the record's `expiresAt`. A digest refusal leaves it live; the router refuses every request until a record with the new digest is published. Publish a new record after a new handshake; never delete one on an unsealed 401.
- **Retries:** a prepared request may be sent until a send gets a response or a final sealed refusal, or until 120 seconds after it was sealed, when the router's replay window has passed it; a later `send()` fails locally. `clock_skew` and `tunnel_busy` keep it. A send awaiting its answer keeps the secret it needs. The sender drops the secrets of stale prepared requests at its next `prepare` or `send`; call `sender.close()` to drop those of requests you abandon.
- **Clocks:** the key's replay window refuses a timestamp 120 seconds or more behind the router's clock, so senders' clocks must agree with the router's.

### Session or router key

Prefer the router key when senders cannot run the handshake: the store then holds no secret and senders share none. A shared session gives every reader of its store all of its traffic.

Keep a session when the client runs the handshake itself, such as a browser: its secret never leaves it and retires within `session_max_age`, whereas the router key lasts until its replica restarts. Whoever obtains the key's decapsulation key reads every request and response sealed to it since the replica started.

- **Record integrity:** the record needs integrity, not secrecy. Without `recordKey`, everyone who can write the record store is trusted: anyone who can change the record can substitute their own key, then read and answer the senders' requests. With `recordKey`, a writer without the signing key can still delete the record or put back an older signed one until it expires.
- **Sender identity:** the router does not authenticate senders. Anyone can send key requests, so a backend authenticates its callers itself, for example with a credential inside the sealed request. Anyone can also fill the key's replay window, which costs liveness (`tunnel_busy`), never a replay.
- **Upgrade order:** a router without router keys ignores `router_key` and `connect` fails with `key_binding`. A router that does not commit the key in its report data, or a client that does not expect it to, fails the handshake. Upgrade the router before the verifier. A sender with `recordKey` refuses an unsigned record and a sender older than signed records refuses a signed one, so switch senders and the signing verifier together.

See [examples/cloudflare-worker/](../examples/cloudflare-worker/) *(repo)* for a complete Node refresher + KV + Worker sender setup, and [PROTOCOL.md](../PROTOCOL.md#router-key) for the wire format.
