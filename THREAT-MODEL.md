# Threat Model

This document states the security boundary, trust modes, design trade-offs, and accepted limits of `@confidential.ai/c8s-verify`.

## Scope

`@confidential.ai/c8s-verify` verifies a C8s cluster's router (`attest-pq` and `attest-lb`), seals application requests to the router over a post-quantum hybrid tunnel (`Session`), shares a verified session with holders (`@confidential.ai/c8s-verify/holder`), and sends sealed requests to a verified router key (`@confidential.ai/c8s-verify/sender`).

- **Supported platforms:** bare-metal AMD SEV-SNP (`"snp"`) and bare-metal Intel TDX (`"tdx"`). Azure and GCP platform tags (`"az-snp"`, `"az-tdx"`, `"gcp-tdx"`) were removed and fail closed with `invalid_request`.
- **Reference deployment:** a Cloudflare Worker (or other edge/API proxy) that forwards end-user prompts to a C8s cluster through the over-encrypted tunnel.

## Attackers in scope

1. **Network-path attacker:** any party on the network path between the client and the router's TEE, including TLS-terminating proxies, CDNs, load balancers, and the router VM's host network. This attacker can read, drop, delay, replay, reorder, or modify any unsealed byte and forge any unsealed HTTP response.
2. **Cluster operator without TEE access:** an operator who controls the Kubernetes control plane, non-TEE hosts, and published endpoints, within the boundaries of the trust mode the caller selected (see below).
3. **Holder of a shared session:** a party that holds a `SharedSession` object can deny service to that session and can read and forge all traffic on that session, including other holders' traffic.

## Out of scope (trusted)

- **The Worker operator and Cloudflare:** in a Worker-fronted deployment, the Worker and Cloudflare see prompts, credentials, and completions in plaintext. The tunnel protects only the hop from the Worker to the router's TEE.
- **The integrator's own application code:** in-process tampering, mutating option objects or closures concurrently across calls, or passing unverified digests into `Session.expect` or `KeyRecord`.
- **Hardware vendors and TEE microarchitecture:** Intel, AMD, and NVIDIA root keys and silicon, and microarchitectural or physical side channels inside a TEE.

## What a passing verification proves, by trust mode

### Pinned trust (`createPinnedClient` with `meshCaPem`)

When the caller pins `meshCaPem` together with `measurements` (SNP) or `tdxImage` (TDX) and fresh revocation collateral:

- The answering TEE runs a pinned guest image on genuine silicon with current vendor revocation collateral, holds the private key of a leaf certificate issued by the pinned mesh CA, and bound this handshake's transcript (nonce, key exchange or serving leaf, mesh chain, and route digest) in hardware `REPORTDATA`.
- Sealed tunnel traffic is readable only inside that TEE.
- **Limits of pinned trust:**
  - A mesh CA pin names the cluster; it does not prove that the CA private key is held inside an attested Trust Authority (published trust proves that).
  - A verdict identifies a member of the attested cluster's mesh, not specifically the router workload. To require the router itself, pin `workloadName`.
  - On TDX, `measurements` covers only TDVF firmware (`MRTD`), leaving kernel and rootfs (`RTMR[1]`/`RTMR[2]`) unmeasured. MRTD-only policies fail closed with `measurement_incomplete`, even with `meshCaPem`, unless the caller explicitly opts in with `allowIncompleteTdxImage: true`.

### Deployment-class trust (`createPinnedClient` with `allowlist`, no `meshCaPem`)

When the caller omits `meshCaPem` and pins exact canonical `allowlist` bytes alongside `measurements` (SNP) or `tdxImage` (TDX):

- The answering TEE runs an accepted image and presents a leaf stamped with the pinned allowlist under a mesh CA committed in hardware `REPORTDATA`.
- The verdict is `"deployment-class"`: it proves *some* genuine cluster running the measured image and policy, not *your* cluster. A genuine clone booted from the same reproducible image and serving byte-identical allowlist bytes passes by design.
- Without `meshCaPem`, hardware `REPORTDATA` (not `verifyCertChain`) authenticates the derived CA.

### Published trust (`createPublishedClient` with `operatorKeys` and `taImages`)

When the caller pins `operatorKeys` and `taImages` (TDX only):

- An attested Trust Authority running one of `taImages` serves an operator-signed chain whose genesis is signed by one of `operatorKeys` and fresh (`<= 30 min`) hardware evidence binding the genesis mesh CA key.
- **Operator authority:** in published trust, the holder of an `operatorKeys` key chooses the node image, the allowlist, and the routes. To set your own pins independently of the operator key, use pinned trust (`createPinnedClient`) instead.
- **One key per cluster:** published trust identifies a cluster by its operator key alone. Use one operator key per cluster: a key that signed two genesis entries makes those clusters interchangeable to a client.
- **Chain freshness:** a cold client walks the chain from genesis. Keep one client instance per process or isolate where possible so the verified chain head is retained across checks and forks are detected.

### Low-level APIs (`verifyAttestation`, `verifyEvidence`, raw WASM)

Low-level functions are building blocks for offline verification or custom transports, not complete live-traffic channels:

- Live `C8sClient` connections always enforce freshness (`requireFreshness: false` is refused at construction) and judge certificate validity at the current clock (`at` is refused by `connect()`). Offline `verifyAttestation` retains `requireFreshness: false` (only with `meshCaPem`) and `at` for recorded bundles.
- `verifyAttestation` allows omitting `expectedXwingEk` for offline re-verification of saved bundles, which proves nothing about key binding for the caller.
- A caller that asks the router for its key passes `{ routerKey: true }` to `verifyAttestation`: the transcript then commits the bundle's `router_key`, and the result carries the key only once report data matched.
- `verifyEvidence`, `verifySnpEvidence`, and `verifyTdxEvidence` check bare hardware evidence without cluster identity and require both a measurement pin (`measurements` or `tdxImage`) and a non-empty `Uint8Array` `expectedReportData` unless `allowUnpinned: true` is set.
- Raw WASM entry points (`verifyEnvelope`, `evaluateEnvelope`) keep `attestation-rs`'s 7-day grace window past `nextUpdate`; higher-level APIs enforce 0-day grace.

## Router key vs shared session vs direct session

| Mode | Secret held by sender | Forward secrecy | Store requirement | Caller identity |
|---|---|---|---|---|
| Direct session (`client.connect()`) | Non-extractable WebCrypto key; never leaves client | Retires within `session_max_age` (<= 5 h) | None | Session-scoped (`X-C8s-Exporter`) |
| Shared session (`openHolder`) | Shared `requestSecret` across all holders and tenants | None within session (up to `session_max_age`, <= 5 h) | Confidentiality **and** integrity | All holders share one secret |
| Router key (`openSender`) | Per-request ephemeral encapsulation only; dropped after answer | Router decapsulation key lives until replica restart | Integrity only (public values) | Router does not authenticate senders |

- **Shared session trade-off:** one session secret serves every tenant of a shared session. The secret gives no forward secrecy within the session, and storing it in plain form (for example in Workers KV) allows anyone who can read that store and has recorded the traffic to decrypt every tenant's requests. This is accepted when the Worker operator already sees plaintext; restrict the KV namespace to a dedicated, scoped API token, or prefer the router key.
- **Router-key trade-off:** the key record holds only public values, so readers of the store cannot decrypt traffic. However, unless senders require a record signed with the verifier's Ed25519 key (`recordKey`), anyone who can *modify* the record can substitute their own key and intercept traffic; a sender refuses a record that expires more than one hour (plus 120 seconds) ahead either way, and whoever obtains a router replica's decapsulation key can decrypt every request and response sealed to it since that replica started. Because the router does not authenticate key-request senders, backends must authenticate callers inside the sealed request.

## Not proved in any mode

- **Backends behind the router:** the library attests the router's TEE, not backend pods behind it. What an attested workload backend does with decrypted traffic is governed by its allowlist entry and cluster egress rules, reviewed separately.
- **Address backends:** an address backend is not attested: the router sends the decrypted request and `X-C8s-Exporter` to any host the operator names, under ordinary TLS. A client requiring TEE-only routing must pin `routeDigests` of a manifest it has inspected and verified to contain workload backends only.
- **Unverified routes:** without `routeDigests`, `routeOperatorKeys`, or `createPublishedClient`, the verdict reports `routePolicy: "unverified"` with a warning and does not restrict which route manifest the router applied.

## GPU attestation design

GPU evidence stays inside the worker node by design so that verifying a cluster does not scale with its GPU count. Each worker booted from the measured C8s node image attests its NVIDIA GPUs at boot and powers off on failure; the node image measurement covers that gate. Clients that require raw per-GPU NVIDIA attestation evidence are outside this library's model.

## Accepted limits

The following properties are deliberate or currently accepted limits of the protocol and library:

- **Shared-session secrecy:** one shared session secret serves all tenants of that session with no forward secrecy inside the session; see [Router key vs shared session vs direct session](#router-key-vs-shared-session-vs-direct-session).
- **Traffic shape visibility:** the tunnel hides content, not shape. Request lengths, response frame lengths (one frame per backend write, roughly one per streamed token), timing, and the session or key ID are visible to the TLS terminator and the network. Padding is planned.
- **Session vs certificate and collateral lifetimes:** a session lives up to 5 hours (`session_max_age`), even if the mesh leaf's `notAfter` or revocation collateral's `nextUpdate` arrives sooner. Reconnect earlier to bind session lifetime to those windows.
- **Delayed delivery of withheld requests:** an on-path attacker can withhold a sealed request and deliver it later within the replay window (or idle TTL). The router still executes a request ID at most once, and `close()` does not notify the router.
- **Deployment-class default and CA authentication:** without `meshCaPem`, the default verdict is deployment-class, the bundle's untrusted `platform` field is ignored in favor of the policy's platform (except to reject unsupported platform names), and hardware `REPORTDATA` authenticates the derived CA.
- **Trust Authority member entries:** any Trust Authority member key in the chain may sign a `member` entry for any slot. Member keys live inside attested TA instances, and the reader follows the same `cdschain` rule that TA replicas enforce.
- **Replayable sealed refusals:** a sealed `tunnel_busy` or `clock_skew` refusal proves that some copy of the request was refused, not that a specific resend was; an on-path attacker can replay a recorded refusal onto a resend of the same prepared request.
- **One platform collateral set per client:** each client instance holds one Intel FMSPC and PCK CA collateral set (plus optional `taCollateral` in published mode); construct one client per platform.
- **Availability limits:** an on-path attacker can always stall, drop, or fail a single verification or request, including by forging an unsealed `401`. Availability issues are in scope when an attacker's effect outlives the attacker, crosses tenants, or bypasses caller timeouts.

## Non-findings

The following are intentional or outside the threat model and should not be reported as vulnerabilities:

- Non-constant-time comparisons of public values (digests, hex measurements, report data, signatures).
- Wildcard CORS (`*`) on public attestation and publication endpoints.
- DER ECDSA signature malleability on values already bound by hash.
- Using SHA-256 with P-384 or P-521 operator keys in chain entry signatures (matching C8s `operatorauth`).
- Parsing differences between Go and JavaScript on signed or sealed inputs that fail closed.
- Bounded constant-factor parse amplification within documented payload caps.
- Mock-router implementation details in `demo/` and `src/tunnel-server.ts` intended only for local testing.
- `Session.expect` trusting caller-supplied digests, multi-block `meshCaPem` independently trusting each block (documented with a warning), and holders or senders skipping local route-manifest admission.
- The router boundary itself (the router decrypts tunnelled traffic inside its TEE and forwards per the applied route manifest).
