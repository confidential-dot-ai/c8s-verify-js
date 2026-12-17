# C8s Verification in Javascript

This library lets a browser verify that an API is running in an expected C8s
trusted execution environment and establish an encrypted channel to it.

## Background

RA-TLS (Remote Attestation TLS) is designed primarily for machine-to-machine
communication. A native client can inspect a custom X.509 extension, verify its
attestation report, and then complete the TLS handshake.

Browsers simply do not expose APIs to do this.

This library instead establishes an over-encrypted channel whose session keys
are bound to hardware attestation.

## Our design

Instead of putting attestation in the public TLS certificate, the LB exposes a
challenge-response endpoint:

- The client generates a 32-byte random nonce and a fresh X-Wing keypair, and
  POSTs the nonce and its encapsulation key to the LB.
- The LB's TEE encapsulates and returns fresh evidence committing the complete
  key exchange — the client's key, its own ciphertext, the session id, and the
  nonce — plus its mesh leaf issued by the Trust Authority (TA) and proof
  that it holds the leaf's private key.
- After verifying the evidence, measurement, pinned CA, and identity proof, the
  client decapsulates and derives the session's request secret. The session is
  live from that one round trip; there is no separate handshake.

Application traffic then travels inside both ordinary TLS and the attested
AES-256-GCM channel. A malicious outer TLS terminator can relay the exchange but
cannot read or forge the inner traffic.

## Transitive trust

The browser verifies the LB rather than every backend pod. The attested LB
implementation forwards through C8s's in-cluster RA-TLS mesh, so its attested
measurement and cluster identity are the browser's trust boundary. The C8s threat
model documents the separate assumptions and limitations of that internal hop.

## How the protocol binds cluster identity

The client pins the **LB measurement** allowlist out of band, plus one of two
anchors: the **mesh CA certificate** (`meshCaPem`), or the **canonical allowlist
document bytes** (`allowlist`) enforced against the mesh leaf's matched-workload
stamp. It is reasonable to ask why measurement pins alone are not enough.

The reason is identity. The TA and LB images are open source and reproducible—
that is what makes them auditable, but it also means a valid measurement only proves
*"a genuine instance of the audited code, on real silicon"*, not *"my cluster"*. An
attacker can stand up their own genuine LB enclave (same image, valid measurement, real
VCEK chain, a `report_data` that correctly binds their enclave's session key to your
nonce) and proxy you to it. Every measurement and freshness check passes — you would just
end up with a confidential channel to a genuine-but-attacker-operated LB, forwarding to
*their* backend pods.

The two anchors answer that differently, and the result reports which one you got
(`attestation.trustClass`):

- **`meshCaPem` → `"specific-cluster"`.** The mesh CA key is generated inside
  the TA's TEE and unique per cluster. Pinning its certificate identifies *your*
  cluster. Update the pin if a reinstall or a single-TA restart generates a new CA.
- **`allowlist` → `"deployment-class"`.** No CA file is distributed: the mesh CA
  is derived from the identity transcript's hardware-bound commitment, and the
  chain-verified leaf's matched-workload stamp must commit SHA-256 of exactly
  the pinned canonical allowlist bytes, with the stamped name resolving in that
  document. This proves "a genuine instance of this measured deployment running
  an admitted workload" — it cannot distinguish your cluster from a genuine
  clone booted from the same measured images and policy, which is why the
  verdict is named what it is. Pinning both anchors is strictly stronger.
  The derived CA is only as good as the freshness binding, so this anchor
  alone refuses `requireFreshness: false`.

On Intel TDX there is a second, better one: **RTMR[3]**, pinned via
`expectedRtmr3`. It is a runtime measurement register, extended after launch —
on a c8s node, with the operator public key bound at boot, and with any
per-workload measurements chained on top. That makes it cluster-unique for the
same reason the mesh CA key is, but with two advantages:

| | mesh CA pin | RTMR[3] pin |
|---|---|---|
| cluster-unique | yes | yes |
| survives a reinstall | **no** — regenerated inside the TA's TEE | **yes** |
| survives an image rebuild | no | yes |
| publishable in advance | awkward: it must first be observed | yes — derived offline from a public key |

So the mesh CA has to be re-pinned every time the cluster is reinstalled,
whereas the operator key is chosen by the operator and can be published ahead of
time (the expected register value is
`SHA-384(0x00*48 ‖ SHA-384(operator public-key PEM bytes))`).
A node that also measures its allowlist policies extends RTMR[3] once per
policy after that seed and reports the digests as the bundle's
`measured_policies`. Keep pinning the bare seed (or pass the operator key as
`operatorPublicKeyPem` and let the verifier derive it): the verifier accepts
the quoted register when a prefix of that list replays from the pin and
exposes the prefix as `measuredPolicies`, the node's policy history. A list
that does not replay, is malformed, or holds more than 256 entries fails with
`rtmr3_denied`. See [Judging the node's policy history](#judging-the-nodes-policy-history).

Pinning both is strictly stronger than either alone; `expectedRtmr3` is optional
only for backwards compatibility, and SNP has no equivalent register, so it is
rejected on the SNP platforms rather than silently ignored. "TDX" here is the
platform family — `"tdx"`, `"az-tdx"`, `"gcp-tdx"` — as c8s's
`ratls.NormalizePlatform` defines it: Azure TDX carries the same registers, so
it takes the same pins.

TDX also changes what a complete *image* pin looks like. `measurements` pins the
launch digest, which on TDX is MRTD — a measurement of the TDVF firmware only:
the guest kernel lands in RTMR[1] and the guest rootfs in RTMR[2], so two
different guest images built against the same firmware share an MRTD. A
platform-complete image pin is therefore the tuple **mrtd + rtmr1 + rtmr2**,
published in the image build's manifest — pass it as `tdxImage` (or feed the
manifest file to `parseImageManifest`, which reads the fields under `tdx` or at
the top level; each field is exactly 96 lowercase hex chars, all three required). The tuple replaces `measurements`, and passing
both is rejected: its MRTD is the only accepted launch digest, and
`rtmr1`/`rtmr2` are compared exactly against the verified claims
(`rtmr_denied` on divergence, failing closed if the claims cannot be compared).
A deployment-class verdict — where the measurement policy is the entire anchor —
rejects an MRTD-only TDX policy with `measurement_incomplete`; with a pinned
mesh CA the gap is a prominent warning instead. On SEV-SNP the launch
measurement already covers the whole image, and the platform has no
runtime-register equivalent by design, so `tdxImage` is TDX-family-only (see
above) and rejected on the SNP platforms.

On SEV-SNP the response also declares its own processor `generation`. The
verifier picks the VCEK/ASK/ARK chain from the report itself, and the
declared value must name that chain: a wrong or missing one fails with
`verification_failed`. Pin `generation: "milan" | "genoa" | "turin"` to
require that chain, and the declared value, to be the one you expect. `platform: "snp"` only — az-snp and
TDX have no declared generation, so a pin elsewhere is rejected rather than
dropped.

The protocol closes the copied-public-chain gap in two ways:

- Hardware evidence commits to both key-exchange messages, the session id,
  the client nonce, the exact mesh leaf, the issuing CA, and the route digest
  in one domain-separated transcript.
- The mesh leaf signs that transcript, proving possession of the corresponding
  private key. Copying the public certificate chain is no longer sufficient.

The identity signature is ECDSA, so authentication is currently classical. The
channel key agreement is the X-Wing hybrid KEM (X25519 + ML-KEM-768 under the
draft's SHA3-256 combiner); its recorded-traffic confidentiality is
post-quantum as long as ML-KEM-768 remains secure.

## Library

`@confidential.ai/c8s-verify` is a zero-build ES-module library (browser +
Node ≥ 20.19.0). Verification of the LB's hardware evidence runs in your browser via the
[`attestation-rs`](https://github.com/confidential-dot-ai/attestation-rs) TEE
verifier compiled to WebAssembly — AMD SEV-SNP and Intel TDX, bare metal or
Azure vTPM-wrapped (bundled AMD/Intel trust roots, no network; you supply the
vendor revocation collateral, see below). The runtime
dependencies are [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum)
for X-Wing, which uses the runtime's WebCrypto X-Wing where it has one,
[`@noble/hashes`](https://github.com/paulmillr/noble-hashes) for SHA-2,
[`yaml`](https://eemeli.org/yaml/) to parse the Trust Authority's launch file,
and [`zod`](https://zod.dev) (`zod/mini`) to check `routeFloor`, `minTcb`
and selected attestation response fields. The exact wire formats are
specified in [`PROTOCOL.md`](./PROTOCOL.md).

```sh
npm install @confidential.ai/c8s-verify
```

Choose how to establish trust:

- `createPinnedClient` takes a mesh CA, an allowlist, or both. The default platform is SNP.
- [`createPublishedClient`](#verifying-from-what-the-router-publishes) takes TDX Trust Authority images and operator keys. The default platform is TDX.
- [`createPublishedSnpClient`](#on-sev-snp) takes SEV-SNP Trust Authority images, operator keys, `snpCrl` or `snpVlekCrl`, and `minTcb`. The platform is SNP.

All return a `C8sClient` with `connect()` and `attestLB()`. Existing calls to `new C8sClient(options)` still work.

```js
import { createPinnedClient, parseImageManifest } from "@confidential.ai/c8s-verify";

const client = createPinnedClient({
  baseUrl: "https://lb.example.com", // a relative path needs a page to resolve against
  meshCaPem: pinnedMeshCaPem,                              // specific-cluster anchor
  //   ^ or/and pass `allowlist` (the exact canonical allowlist bytes) for a
  //     deployment-class anchor enforced against the mesh leaf's
  //     matched-workload stamp. At least one of the two is required.
  workloadName: "sglang-kimi-k3",                          // optional workload pin
  // Intel TDX only. Pins the deployment, not just the build: RTMR[3] carries the
  // operator key bound at launch, so a genuine-but-someone-else's cluster running
  // the same audited image is rejected. The value is
  // SHA-384(0x00*48 ‖ SHA-384(operator public-key PEM bytes)).
  platform: "tdx",
  expectedRtmr3: "<expected hex SHA-384 RTMR[3]>",
  // Intel TDX only. The complete image pin: MRTD covers just the TDVF firmware,
  // so the guest kernel (rtmr1) and rootfs (rtmr2) are pinned with it as one
  // tuple, taken from the image build's manifest. Required for a
  // deployment-class verdict (no meshCaPem). On SEV-SNP, pin the launch
  // digest instead: measurements: ["<expected hex SHA-384 launch digest>"].
  tdxImage: parseImageManifest(imageManifestBytes),
  // Required: Intel PCS collateral for the node's platform (snpCrl on SEV-SNP).
  tdxCollateral,
  // Optional. Accepted route digests (`c8s routes digest` output); any one
  // must match. Pass the old and the new digest while a manifest rolls over.
  routeDigests: ["<64 lowercase hex route digest>"],
  // Or, instead of routeDigests: the operator public keys (PEM) the
  // published route manifest must be signed under.
  // routeOperatorKeys: operatorKeysPem,
});

// Posts a fresh nonce + X-Wing encapsulation key, verifies the TEE evidence,
// measurement, identity-bound report_data, pinned mesh certificate chain, and
// leaf proof of possession, then decapsulates to derive the session secrets —
// attestation and key exchange are one round trip.
const session = await client.connect();
console.log(session.attestation.measurement, session.attestation.cert.sha256);
console.log(session.attestation.routeDigest); // the route manifest the router applied

// All traffic on `session.fetch` is end-to-end encrypted to the LB's enclave,
// underneath whatever TLS terminator sits in front of it. The path must start
// with "/"; Host defaults to the base URL's host.
const res = await session.fetch("/v1/chat", { method: "POST", body: prompt });
console.log(res.status, await res.text());

// The response streams: each frame authenticates before its bytes reach you.
const events = await session.fetch("/v1/chat", { method: "POST", body: streamingPrompt });
const reader = events.body.getReader();
for (let r = await reader.read(); !r.done; r = await reader.read()) {
  render(r.value); // a Uint8Array
}
```

Attestation and key exchange are **one request, run once per session** — not
per application request: the `Session` holds the session id and a request
secret, and every `session.fetch` seals its request under a key of its own
derived from that secret. Any number of requests may be outstanding.

`session.fetch` resolves once the response's status and headers
authenticate. Read the body from `res.body`, a `ReadableStream<Uint8Array>`
opened frame by frame as you read it, or with `await res.bytes()` or
`await res.text()`. A response cut short errors the stream with
`channel_error`, even after earlier bytes were delivered. Pass `signal` to
abort the request: the request, or a body still being read, rejects with the
signal's reason. Cancelling `res.body` cancels the outer response.

The bundle states the session's idle TTL and maximum age;
`session.idleTtlSeconds` and `session.maxAgeSeconds` expose them
(`idleTtlSeconds` is undefined when the bundle states no positive
integer). Only the
router enforces the idle TTL: schedule a request or a new handshake before
it lapses. The `Session` erases its secret on `session.close()`, and on its
first use (a request or `session.ended`) `maxAgeSeconds` or more after the
handshake: the bundle's `session_max_age` when shorter than 5 hours, else 5
hours (also when the value is not a positive integer). A session connected
with `shareable: true` also erases it at that deadline, unused.
Both the deadline and request timestamps read the client's `now` option (Unix
seconds), which defaults to the system clock.

A refusal fails with `channel_error`. `details.sealed` says whether the
router authenticated it:

- Sealed: the router opened the request and refused it. `details.status` and
  `details.code` are authentic, with `details.time` (`clock_skew`),
  `details.routeDigest` (`route_digest_changed`) or `details.taCertPem`
  (`router_digest_changed`).
- Unsealed: a non-200 outer response, with `details.status` and, when the
  body is the router's JSON error envelope, `details.code`. Anyone on the
  path can forge it: it says nothing about whether the request ran.

Only 401 `channel_error`, sealed or not, ends the session: the `Session`
erases its request secret, `session.ended` names the code, and later requests
fail without being sent, so the embedding app re-runs `client.connect()`.
`session.ended` is `channel_error` then, `closed` after `session.close()`,
`expired` past the maximum age, and undefined while the session is live.
A request whose response arrives after the session ended fails with
`details.sent: true`: the router may have run it.

The router runs one request ID at most once. To retry a request that must
not run twice, prepare it once and send the same bytes again:

```ts
const request = await session.prepare("/v1/payments", { method: "POST", body });
let res;
try {
  res = await request.send();
} catch (e) {
  if (e instanceof C8sVerifyError && e.details.sealed === true) {
    throw e; // the router answered this copy
  }
  res = await request.send(); // the same sealed bytes
}
```

`request.send({ signal })` aborts that send with its own signal; without
one, it uses the signal passed to `prepare`.

A `request_replayed` refusal of the repeat means an earlier copy was
accepted, not that it ran, and its response is lost; `request_expired` says
nothing about an earlier copy. After `clock_skew` the session stamps later
requests with the router's clock. A `clock_skew` or 503 `tunnel_busy`
refusal records nothing, so a copy held on the path can still run later,
until the session accepts a request stamped 120 seconds or more after it or
ends; after `clock_skew` it runs once the router's clock catches up. Seal
such a request again only when it may run twice, and otherwise send the
same prepared request again after backing off. Pass `repeatable: true` to
`session.fetch` to have it seal the request again once after `clock_skew`.

After `route_digest_changed` or `router_digest_changed` the session stays
live. Verify the new digest, then name it for later requests with
`session.expect = { route: [digest] }` (or `router`), or per request with
`fetch(path, { expect })`; sealing the refused request again is then safe.
`session.exporter` exposes the
32-byte channel-binding exporter (also forwarded to the backend as the
`X-C8s-Exporter` header), so an application can bind bearer tokens to this
exact attested channel.

The router routes each tunnelled request by the `Host` header sealed inside it.
When your headers carry no `Host`, `session.fetch` adds the base URL's host
(with the port when non-default); to reach another virtual host on the same
router, pass `Host` yourself. More than one or an empty `Host`, an `Upgrade`
header, a path not starting with `/`, or a request over 8 MiB once sealed
throws `invalid_request` before anything is sent.

**Route digest.** The evidence binds the route digest (hardware-bound only
when `identityBound` is true): the SHA-256 of the route manifest the router
had applied when it admitted the session.
`session.attestation.routeDigest` reports it as 64 lowercase hex characters.
Pin `routeDigests` to accept only the manifests you know; a different digest
fails with `route_denied`, naming the expected and received digests. To roll a
manifest over without failing, pin the old and the new digest together, then
drop the old one once every router replica has applied the new one. The
digest identifies the manifest at admission only: a manifest the router
applies later routes the session's later requests without new evidence, so
call `client.connect()` again when you need a fresh bound.

**Operator-signed routes.** To accept any manifest an operator signed instead
of pinning digests, pass `routeOperatorKeys` (with `taImages`, the chain's
routes entry does this instead; see
[Verifying from what the router publishes](#verifying-from-what-the-router-publishes)): a PEM bundle of the operator
public keys (ECDSA P-256, P-384 or P-521; a key WebCrypto refuses fails every
`connect`, before the handshake). It excludes `routeDigests`. The router must
publish its manifest (Helm `router.routePublication.enabled`), and a browser
client also needs CORS on `/.well-known/c8s/routes`: the c8s chart allows any
origin on `/.well-known/c8s/` by default (`router.cors.protocolEndpoints`), or
only `router.cors.allowOrigins` when `router.cors.enabled` is set. Without it
the fetch fails as `route_manifest_unavailable`.

`connect` requests `/.well-known/c8s/routes` before the handshake, verifies
the write token under the keys as c8s does, and requires the manifest's
digest to be the one the evidence binds. If the digests differ, it fetches
once more and requires the second manifest to match. The session then reports
`routePolicy: "operator-signed"` and `routeRevision`, and `session.fetch`
refuses (`route_unmatched`) a request the attested manifest routes to no
backend. The client keeps the newest accepted revision and digest as a
rollback floor, in memory. A revision below it is retried once, in case a
replica lags, then refused; the same revision with another digest is refused
at once (`route_manifest_denied`). To keep the floor across restarts, store
`client.routeFloor` after each `connect` and pass it back as `routeFloor`. A
publication that is off or unreachable fails with
`route_manifest_unavailable`, a malformed one with `route_manifest_invalid`.
PROTOCOL.md lists every check and its error code.
`verifyPublishedRoutes(body, operatorKeysPem)` checks the signature and schema
of a body you fetched yourself; comparing its `routeDigest` with the evidence
and keeping a floor are then yours. Without either option, `routePolicy` is
`"unverified"`: the digest is reported, not checked.

What is verified, and in what order: nonce + `xwing_ek` echo → response version
is exactly `c8s/attest-pq/v1` → served leaf chains to the pinned or
transcript-derived mesh CA → in WASM, every hardware rule at once: signature,
certificate chain and revocation collateral (SEV-SNP VCEK or TDX DCAP, per the
policy `platform`), launch measurement ∈ a non-empty allowlist, register and
binding pins, TCB policy, and `report_data` committing the key exchange,
session id, nonce, leaf, CA, and route digest → leaf proof-of-possession
signature → route digest in `routeDigests` (only when pinned) →
matched-workload stamp (only when `workloadName`/`allowlist` is pinned, and
only after the checks before it passed) → route digest equal to the
operator-signed published manifest's (only with `routeOperatorKeys`).
The same transcript is the HKDF context. Any failure throws a typed
`C8sVerifyError` and no channel is established.

**Fail-closed verification.** The WASM verifier accepts evidence only when
every rule held; genuine evidence that broke one is rejected, not reported.
The error's code names the most significant rule (`report_data_mismatch`,
`measurement_denied`, `rtmr_denied`, `rtmr3_denied`, `init_data_denied`,
`tcb_denied`, `collateral_denied`), `details.failures` lists every rule the
verifier names (`report_data_match`, `tcb_status_accepted`,
`collateral amd-crl genoa`, ...), and `details.result` is its whole verdict.
`connect` fails the same way, before any channel exists. For a report rather
than a decision, `evaluateEnvelope` returns the verdict with `passed: false`.

**Revocation collateral.** WASM does no network I/O, so the caller fetches the
collateral and passes the bytes. Intel PCS sends no CORS headers, so a browser
fetches its collateral through a server or a cache. Every verdict needs
collateral: without it, verification fails with `collateral_required`, naming
the vendor URLs in `details.missing`. The bytes need no transport trust; the
verifier checks each piece against its bundled vendor roots.

- `snpCrl` (SEV-SNP): the DER AMD KDS CRL for the deployment's generation,
  `https://kdsintf.amd.com/vcek/v1/<product>/crl`.
- `snpVlekCrl` (SEV-SNP, VLEK-signed reports): the DER AMD KDS VLEK CRL,
  `https://kdsintf.amd.com/vlek/v1/<product>/crl`. The VCEK CRL never answers
  for it.
- `snpVceks` (bare SEV-SNP, evidence without `cert_chain`): VCEK certificates
  in DER, keyed by the AMD KDS URL each answers. Fetch the VCEK URL a
  `collateral_required` refusal names in `details.missing` and store the body
  under that exact URL. The URL is built from the report before the report
  is verified, so limit how many such URLs you fetch. A certificate the
  verifier refuses (another chip or TCB, a bad signature) fails with
  `verification_failed`. The map is
  collateral, not a host allowlist: evidence that carries its own chain is
  judged on that chain alone.
- `tdxCollateral` (TDX, `tdx` and `az-tdx`): the Intel PCS v4 collateral for
  the quote's platform: the TCB Info for its FMSPC, the TD QE Identity, the
  PCK CRL of the CA that issued its PCK certificate (bodies verbatim, issuer
  chain headers URL-decoded to PEM), and the Intel SGX Root CA CRL.

A revoked certificate in the endorsement chain (on SEV-SNP, the AMD CRL
lists the VEK's issuing ASK or ASVK; on TDX, Intel's CRLs list the PCK
certificate or its CA), or collateral past its nextUpdate or below the
verifier's version floor, fails with `collateral_denied`. attestation-rs
passes collateral up to 7 days past its nextUpdate; this library allows no
such grace, so fetch fresh collateral before nextUpdate;
collateral that is not the vendor's fails with `verification_failed`. The
verifier judges collateral and vendor certificates at the current clock: `at`
applies to the mesh certificate chain only.

**TCB policy.** On SEV-SNP, `minTcb` pins a minimum TCB (SPLs from AMD
security bulletins): the reported, committed and launch TCB must each meet
it (`tcb_denied` otherwise). Without it, a genuine, correctly-measured guest
on unpatched platform firmware verifies. On TDX, the verifier grades the
quote against Intel's TCB Info and accepts only an `UpToDate` TCB by default;
`tdxTcbStatuses` lists the statuses to accept (`Revoked` and
`NoMatchingLevel`, a TCB below every level Intel lists, never are). The
evaluated status is on the result as `tdxTcb: { status, fmspc, advisoryIds }`.

**Runtime-measurement binding pins.** `rtmr3Binding` pins RTMR[3] as
attestation-go's `runtimemeasure` binds it: the seed of a launch file
(`anchor`, its exact bytes, or `anchorDigest`, its SHA-384 in hex), extended
with each workload digest the guest measured. Pass `extends`, the exact list,
or `journal`, the guest's own journal, which may run ahead of the quote: a
prefix of it must then be what RTMR[3] holds. The result lists the proven
workloads as `rtmr3Extends`; a mismatch fails with `rtmr3_denied`. It is
TDX-only, excludes the other RTMR[3] pins, and requires `tdxImage`: RTMR[3]
is guest-extendable, so it proves what ran only in a pinned image. `hostDataBinding` pins bare SEV-SNP HOSTDATA
to SHA-256 of a launch file (`anchor` or `anchorDigest`); a mismatch fails
with `init_data_denied`. The helpers `parseJournal`, `rtmr3Expected`,
`hostData`, `launchFileDigest` and `canonicalDigest` compute the same values
offline.

### Lower-level: verifying bare evidence

If you obtain TEE evidence through your own transport, choose the verifier for
**the platform you expect**. Do not take that choice from the evidence.

| Expected platform | Function | Collateral |
| --- | --- | --- |
| AMD SEV-SNP | `verifySnpEvidence` | AMD CRL; the VCEK for evidence without a chain |
| Intel TDX | `verifyTdxEvidence` | Intel PCS |
| Azure SEV-SNP with vTPM | `verifyAzureSnpEvidence` | AMD CRL |
| Azure TDX with vTPM | `verifyAzureTdxEvidence` | Intel PCS |

Pass `(evidence, options)` with a plain object of enumerable data
properties. These functions reject `platform` and unsupported options.
Pass `expectedReportData` as a `Uint8Array` (wrap a Web Crypto digest with
`new Uint8Array(digest)` first). For Azure, the verifier checks the vTPM
quote and compares `expectedReportData` with its `extraData`. On bare hardware
it compares `expectedReportData` with the hardware report's `report_data`.
`verifySnpEvidence` rejects Azure HCL reports.

If your trusted configuration selects the platform at runtime, keep using
`verifyEvidence` with `platform` set to `"snp"`, `"tdx"`, `"az-snp"` or `"az-tdx"`.
It defaults to `"snp"`, which can unwrap an Azure SNP report without checking the vTPM.

These functions check hardware evidence, not cluster identity. They warn rather
than fail if you omit the image pin (`measurements` or `tdxImage`) or
`expectedReportData`. Check the verdict and warnings before relying on the result.

The raw WASM entry points are exported too: `collateralNeeded`
lists the vendor URLs an envelope needs, `verifyEnvelope` accepts it under
attestation-rs `Policies` or throws, and `evaluateEnvelope` returns the
verdict for reports. They apply attestation-rs's rules as they are, 7-day
collateral grace included; check `collateral[].current` yourself.

```js
import { verifySnpEvidence } from "@confidential.ai/c8s-verify";

const r = await verifySnpEvidence(evidence, {
  snpCrl,                              // DER AMD KDS CRL for the generation
  measurements: ["<expected hex SHA-384 launch digest>"],
  expectedReportData,                  // optional Uint8Array; e.g. SHA-384(cert_spki ‖ challenge)
});
console.log(r.measurement, r.reportDataMatch, r.claims);
```

## Sharing a session with other senders

A sender that cannot run the handshake, such as a Cloudflare Worker serving
requests, can send through a session that another party verified. Connect
with `shareable: true` and hand `session.share()` to it:

```js
const session = await client.connect({ shareable: true });
const shared = session.share(); // plain JSON: store or send it as a secret
```

`shared` holds a format version, the session ID, the request secret (both
base64url), the handshake time in Unix seconds, `maxAgeSeconds` and, when the
bundle states it, `idleTtlSeconds`. It never holds the exporter. A session connected without `shareable` keeps its request secret
only as a non-extractable WebCrypto key, and `share()` throws
`invalid_request`; an ended session throws `channel_error`.

The holder imports `@confidential.ai/c8s-verify/holder`, whose module graph
needs only `fetch`, WebCrypto and streams: no WASM, no ML-KEM, no Node
built-in.

```js
import { openHolder } from "@confidential.ai/c8s-verify/holder";

const holder = await openHolder(shared, { baseUrl: "https://lb.example.com" });
const res = await holder.fetch("/v1/chat", { method: "POST", body: prompt });
```

`holder.fetch`, `holder.prepare` and `holder.expect` behave as on a
`Session`, refusal details included, except that the holder checks no route
manifest. `holder.maxAgeSeconds` and `holder.idleTtlSeconds` expose the
lifetimes. Options: `prefix`, `fetch`, `maxAgeSeconds` and `now`. The maximum
age is the smallest of the shared object's `maxAgeSeconds`, the option and 5
hours (the router's default and the client's cap). `openHolder` validates the object strictly and refuses,
with `channel_error`, a session past its deadline: the maximum age after the
handshake, and never later than the maximum age after the holder opened it.

A holder cannot verify a new digest: the holder entry point carries no
verifier. On `router_digest_changed`, the full client verifies the refusal's
leaf with `routerDigest`, which checks it against the mesh CA you trust and
returns the allowlist digest it is stamped with (empty when unstamped). It
does not check that digest against your policy: name it only when it is the
digest of an allowlist you accept, as the handshake requires, and connect
again otherwise:

```js
import { routerDigest } from "@confidential.ai/c8s-verify";

const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

const digest = await routerDigest(err.details.taCertPem, meshCaPem);
if (!acceptedAllowlistDigests.has(hex(digest))) {
  throw err; // connect again: the handshake applies the full policy
}
holder.expect = {
  ...holder.expect,
  router: [digest],
};
```

Know what you hand out:

- **Trust.** A holder runs no attestation and has no exporter. It relies on
  the verdict of the party that shared the session.
- **Secrecy.** Every holder can read and forge all of the session's traffic,
  including other holders'. Keep the shared object as you would a key.
- **Stopping.** Each holder stops using the session on its own on 401
  `channel_error`, sealed or not, on `holder.close()`, and from its deadline: it erases its request secret
  and fails later requests without sending them. Closing one holder leaves
  the others live; when the router ends the session, each holder learns it
  from its own next request.
- **Clocks.** Holders share no counter: the router orders requests by each
  holder's timestamp. Their clocks must agree within 120 seconds, or the
  router refuses the laggard's requests with 400 `request_expired`.
  `openHolder` refuses a handshake time more than 120 seconds ahead of its
  clock.

[`examples/cloudflare-worker/`](examples/cloudflare-worker/#shared-session-worker)
runs the handshake in Node, keeps the shared session and its verified digests
in KV and sends through a holder in a Worker.

## Verifying from what the router publishes

A C8s router (from confidential-kubernetes #2081) publishes its Trust Authority's chain at
`/.well-known/c8s/log` and the Trust Authority's evidence over the mesh CA
key at `/.well-known/c8s/ca-evidence`. With `taImages`, the Trust Authority
images you accept, and `operatorKeys`, your operator's public keys, the
client derives every other pin from them, as `c8s verify --ta-images
--operator-keys` does:

```js
import { createPublishedClient } from "@confidential.ai/c8s-verify";

const client = createPublishedClient({
  baseUrl: "https://lb.example.com",
  taImages: taImagesJson, // a TDX measurements document naming the Trust Authority images
  operatorKeys: operatorKeysPem, // required: the keys your operator signs the chain with
  tdxCollateral, // required: see Revocation collateral
});
const session = await client.connect();
```

The operator key is what makes it your cluster. The Trust Authority image is
public, so anyone can run a genuine one under a genesis of their own. The
chain's genesis must be signed by one of `operatorKeys`, and a genesis that
only lists your key, signed by another, is refused.

Each `connect` reads the chain from its genesis and checks its signatures and
links. It requires the evidence to name the chain's cluster and genesis and a
head the chain holds, to carry exactly one CA certificate, of the genesis mesh
CA key, to be at most 30 minutes old, and to verify against an
accepted Trust Authority build whose MRTD, RTMR[1] and RTMR[2] match an
image of `taImages` (and its launch file, where `taImages` pins one), with
RTMR[3] its launch file. It then runs the router
check with that one CA certificate as `meshCaPem`, the chain's node image as `tdxImage`
and its launch binding as the RTMR[3] seed, the chain's allowlist and route
digest, and the Trust Authority's seed allowlist plus every allowlist of the
chain as `pinPolicies`. The chain's routes entry is operator-signed, so it
authenticates the route manifest: `routeOperatorKeys` is not needed and, like
every option `taImages` derives, is refused beside it. Any failure in the chain
or the evidence throws `published_denied`.

The Trust Authority's quote is checked with the router's `tdxCollateral` and
`tdxTcbStatuses`. When it runs on another platform, such as one with another
FMSPC, pass its own in `taCollateral: { tdxCollateral, tdxTcbStatuses }`; a
field left unset is the router's.

The client keeps the verified chain and evidence. Each `connect` reads only
the entries after the kept head, and fails, keeping the old chain, on a page
that does not extend it. It verifies the evidence again once it is 20
minutes old, and never uses it past 30 minutes, judged on the local clock.
When the router binds a route digest other than the chain's, `connect` reads
the new entries once and checks the same evidence again.

Limits: on TDX the chain must pin exactly one node image; allowlist digests
are taken over the bytes as published, which match c8s's canonical digests
when the bytes are canonical, as `c8s ta` writes them. A browser needs the router's TLS
certificate to be publicly trusted and CORS on `/.well-known/c8s/`.

### On SEV-SNP

`createPublishedSnpClient` takes a SEV-SNP measurements document as
`taImages`, as `c8s measurements derive --tee sev-snp` writes it, with one
launch measurement per vCPU count:

```js
import { createPublishedSnpClient } from "@confidential.ai/c8s-verify";

const client = createPublishedSnpClient({
  baseUrl: "https://lb.example.com",
  taImages: taImagesJson, // a sev-snp measurements document naming the Trust Authority images
  operatorKeys: operatorKeysPem,
  snpCrl, // snpCrl or snpVlekCrl required: see Revocation collateral
  minTcb, // required: the TCB floor for the Trust Authority and the router
  snpVceks, // VCEKs for evidence without a chain, the Trust Authority's chip included
  allowPartial: true, // required: see below
});
const session = await client.connect();
```

The chain's accepted builds and nodes entry must be SEV-SNP too; a document of
the other family is refused with `unsupported`, and each factory refuses the
other's `taImages`, naming the factory that takes it. The client refuses
`platform` other than `snp`, `taCollateral` and every TDX option.

The Trust Authority's evidence must be bare `snp` and verify with the launch
measurement of an accepted build that `taImages` names (and its launch file,
where `taImages` pins one) and HOST_DATA the SHA-256 of that launch file,
under the client's `snpCrl`, `snpVlekCrl`, `snpVceks`, `minTcb` and
`generation`. When its evidence carries no certificate chain and `snpVceks`
lacks its VCEK, `connect` fails with `collateral_required`, and
`details.missing` names the VCEK URL to fetch.

`minTcb` is the floor both the Trust Authority and the router must meet. Set
it to the TCB your hosts report: an all-zero floor accepts any firmware level.

The nodes entry may hold several entries, one per image and vCPU count. The
router check pins their launch measurements, so another image fails with
`measurement_denied`, and then requires the router's launch measurement and
HOST_DATA to equal one entry together (`init_data_denied`). An entry's
HOST_DATA is its `launch_file_digest`, or the SHA-256 of its `launch_file` or
`approver_key`.

SEV-SNP does not measure the node's runtime policy history, so only the leaf's
current allowlist stamp is checked against the chain's allowlist. The verdict
is `partial`, with that in `notProven`: `connect` and `attestLB` fail with
`policy_history_unproven` unless you pass `allowPartial: true`. `pinPolicies`
does not apply on SEV-SNP.

## Attesting a TLS connection (attest-lb)

A client that sees the server certificate on its own TLS connection can use
attest-lb instead of the over-encrypted channel: the router's evidence binds
its serving TLS leaf, and the client rides ordinary TLS to that leaf. This
needs a transport that exposes the peer certificate (Node `tls`, a raw-socket
TLS client); browser and Workers `fetch()` do not expose it.

```js
import { createPublishedClient } from "@confidential.ai/c8s-verify";

const client = createPublishedClient({
  baseUrl: "https://lb.example.com",
  taImages: taImagesJson,
  operatorKeys: operatorKeysPem,
  tdxCollateral,
});
const verdict = await client.attestLB(observedLeafSha256); // optional: the leaf you saw
// Pin verdict.servingLeafSha256 (hex) on every TLS connection you send requests on.
```

The verdict is a statement about a leaf hash, not about one connection or
session, so it can be cached and shared between processes. For an attested TLS
channel, every connection carrying application traffic MUST compare the peer
certificate it observes against `verdict.servingLeafSha256` and refuse any
other leaf.

Running `attestLB()` without inspecting the peer certificate (for example over
Workers `fetch()`) verifies only the returned evidence and the leaf it names —
it does not authenticate the HTTPS connection or make application requests fail
closed against a TLS-terminating MITM, because an attacker who can terminate
HTTPS for the origin can relay the attestation challenge and still read or
modify application traffic. Certificate-blind clients that need an attested
channel should use `attest-pq` (`connect()`).

On Cloudflare Workers, import the WASM verifier as a module from the exported
`"@confidential.ai/c8s-verify/wasm/attestation_wasm_bg.wasm"` subpath and pass it to
`initVerifier` once; runtime compilation and module-relative URLs are not
available there. `fetch` needs no injection, and the Worker fetches the Intel
PCS collateral itself:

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

When `observedLeafSha256` is omitted, the verdict still commits the leaf the
evidence names, so the caller MUST compare every subsequent connection's peer
certificate against `verdict.servingLeafSha256` (and refuse any other leaf) to
bind application traffic to the attested router. Only front-door modes `ta` and `acme` are accepted: a WebPKI serving key is
visible to the host, which could terminate TLS outside the TEE with the same
leaf.

See [`examples/cloudflare-worker/`](examples/cloudflare-worker/) for a
Cloudflare Worker example demonstrating the background-cron + KV caching
pattern over `fetch()` (note: because Workers `fetch()` cannot inspect the peer
certificate, that example relies on Web PKI for the HTTPS leg and does not
satisfy the leaf-pinning requirement above). Its
[shared session Worker](examples/cloudflare-worker/#shared-session-worker)
seals traffic into an attest-pq session instead.

## Judging the node's policy history

The replayed history says which allowlist documents the node enforced since
boot, not that you accept them. Pass `pinPolicies` with the ones you do, as
`sha256:<hex>` digests or as the documents themselves (the exact bytes
`GET /allowlist` served, hashed as is):

```js
import { createPinnedClient, parseImageManifest } from "@confidential.ai/c8s-verify";

const client = createPinnedClient({
  baseUrl: "https://lb.example.com",
  meshCaPem: pinnedMeshCaPem,
  platform: "tdx",
  tdxImage: parseImageManifest(imageManifestBytes),
  operatorPublicKeyPem, // or expectedRtmr3: the bare seed
  pinPolicies: [allowlistBytes, "sha256:<64 lowercase hex>"],
  tdxCollateral, // required: see Revocation collateral
});
const session = await client.connect();
```

`pinPolicies` requires `tdxImage` and an RTMR[3] pin.

Every result carries `verdict`, the policy-history judgement: `"verified"`,
or `"partial"` with the gaps in `notProven`. It covers nothing else, so
`warnings` still apply. `connect` fails on `"partial"` with
`policy_history_unproven` unless you pass `allowPartial: true`; then gate on
`session.attestation.verdict` yourself. What each case means:

| Node and options | Result |
|---|---|
| Does not measure, no `pinPolicies` | `verified`, as before |
| Replays a non-empty history, no `pinPolicies` | `partial`, with a warning |
| History and the leaf's stamped policy all pinned, `meshCaPem` set, live check | `verified`: the node enforced only pinned documents since boot |
| An entry, or the leaf's stamped policy, not pinned | fails, `policy_history_not_pinned` |
| `pinPolicies` but nothing replays | fails, `policy_history_absent` |
| Pinned, but an unstamped leaf, no `meshCaPem`, or no nonce binding the quote | `partial` |

`verifyEvidence` takes the same option. Bare evidence carries no leaf, and
only you know whether `expectedReportData` commits a fresh nonce: set
`nonceBound: true` when it does, or a pinned history stays `partial`.

Checking the documents' operator signatures (`c8s verify --trust-operator`)
is not supported yet: pin the documents you reviewed.

## Other pins from `c8s verify`

| Option | `c8s verify` flag | Checks |
|---|---|---|
| `operatorPublicKeyPem` | `--operator-pkey` | RTMR[3] seed derived from the PEM; requires `tdxImage`, excludes `expectedRtmr3` |
| `rtmr3Binding` | — | RTMR[3] as `runtimemeasure` binds it, above; requires `tdxImage`, excludes the other RTMR[3] pins |
| `hostDataBinding` | — | SEV-SNP HOSTDATA as `runtimemeasure` binds it; excludes `initDataHash` |
| `rtmrs: { 1, 2, 3 }` | `--rtmr` | Registers by hand; 1 and 2 exclude `tdxImage`, 3 requires it (1 and 2 do not stand in for it, as in `c8s verify`) |
| `pinPolicies` | `--pin-policy` | The node's policy history, above; requires `tdxImage` and one of `expectedRtmr3`, `operatorPublicKeyPem` or `rtmrs[3]` |
| `initDataHash` | `--init-data` | SHA-256 of the init-data document: HOST_DATA, MRCONFIGID or vTPM PCR[8] |
| `sandboxId` | `--sandbox-id` | The mesh leaf's pod sandbox ID; requires `meshCaPem` |

## Verifying the workload (matched-workload stamp)

The TA stamps a mesh leaf with the single allowlist entry whose (digest, argv)
policy the pod's attested container inventory uniquely matched at issuance
(X.509 extension `1.3.6.1.4.1.66378.1.5`). The stamp carries the matched name,
the allowlist store version, and SHA-256 of the canonical allowlist document
the match was decided under.

```js
import { createPinnedClient } from "@confidential.ai/c8s-verify";

// The exact canonical allowlist bytes, obtained out of band (or from
// `GET /allowlist`, which serves canonical bytes). Hash-exact: never
// re-serialize the JSON before pinning it.
const allowlist = new Uint8Array(await (await fetch(allowlistUrl)).arrayBuffer());

const client = createPinnedClient({
  baseUrl: "https://lb.example.com",
  measurements: ["<expected hex launch digest>"],
  allowlist,                       // deployment-class anchor + policy pin
  workloadName: "sglang-kimi-k3",  // optional: exactly this entry
  snpCrl,                          // required: see Revocation collateral
});
const session = await client.connect();
console.log(session.attestation.trustClass);     // "deployment-class"
console.log(session.attestation.workload?.name); // "sglang-kimi-k3"
```

The checks run only after every identity check has passed, in this order: the
stamp parses (absent → `workload_not_attested`, malformed →
`workload_invalid`), its allowlist digest equals SHA-256 of the pinned bytes
(`allowlist_denied` otherwise), the stamped name equals `workloadName` when
pinned (`workload_denied`), and the stamped name resolves as a key in the
pinned document's `workloads` map (`workload_unresolved`).

An unstamped leaf is a normal lifecycle state — the TA issues membership-only
leaves until a pod's first post-completion renewal resolves the match — so
`workload_not_attested` is distinct from `workload_invalid`: a verifier must
not read damage as absence, and a pinned client fails closed on both.

The lower-level pieces (`parseMatchedWorkload`, `parseAllowlist`,
`resolveWorkload`, `allowlistDigestHex`, `OID_MATCHED_WORKLOAD`) are exported
for callers that obtain certificates through their own transport; the stamp is
CA-vouched, so parse it only off a chain-verified leaf.

## Demo

A self-contained mock LB lets you run the whole flow offline:

```sh
npm install
npm run build:wasm     # generate the WASM verifier from vendor/attestation-rs (once)
npm run build:demo     # compile the browser demo
npm run demo           # serve the mock LB and demo on http://localhost:8799
```

Open the URL and click **Run verification**. The page walks each step (green/red),
and the *Tamper with evidence* toggle flips a byte of the signed report to show
verification failing closed. The recorded evidence is real hardware-signed SNP
evidence, so the signature, measurement, certificate chain and post-quantum channel
are all genuine; only the live `report_data` key-binding is necessarily simulated
(it requires a real TEE LB to mint a fresh report — see PROTOCOL.md). The mock
serves AMD KDS's current Genoa CRL for the VEK check, or offline the one
recorded in `vendor/attestation-rs`, which is current until 2026-11-16: past
that, an offline demo fails with `collateral_denied`. `npm run browser-check`
serves the recorded CRL and pins the page clock.

## Tests

```sh
npm run build:wasm             # once, if you haven't already (see Demo above)
npm test                       # runs the TypeScript sources via tsx under node:test — crypto, X.509, verification, end-to-end
npm run browser-check          # headless-Chromium run of the demo (needs `npx playwright install chromium`)
```

The library is written in TypeScript (`src/*.ts`) and compiled with `tsc` to a
flat `dist/` (the published `@confidential.ai/c8s-verify` package points at
`dist/index.js` with bundled `.d.ts` types). `npm run build` runs the compiler. `npm test` and `npm
run demo` run the sources directly via `tsx` (no build step); `npm run
browser-check` compiles a browser bundle first (`npm run build:demo`).

## Status

- **Implemented (client):** the TypeScript library (`src/`), the WASM verifier wiring, the
  PQ over-encryption channel, the mock LB, the browser demo, and the test suite.
- **Implemented (server):** the Go router's `c8s ta-attest` sidecar serves
  `/.well-known/c8s/attest-pq` and the encrypted tunnel behind nginx. Each
  attestation response carries the router's mesh leaf and issuing CA in
  `ta_cert_pem`. This client requires the tunnel record layer v2 (see
  [PROTOCOL.md](PROTOCOL.md#over-encrypted-application-tunnel)); a router on
  the earlier record layer answers every tunnel request with HTTP 400.
  See [TEST.md](TEST.md) to exercise the JavaScript demo or a deployed router.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
