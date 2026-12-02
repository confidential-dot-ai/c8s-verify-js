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
  client decapsulates and derives the channel keys. The session is live from
  that one round trip; there is no separate handshake.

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

On SEV-SNP the response also declares its own processor `generation`. That is
the one responder-supplied field reaching a verification decision, and it is
authenticated rather than believed: it selects the VCEK/ASK/ARK chain the
report is verified against, so a wrong value fails that chain instead of
weakening anything. Pin it with `generation: "milan" | "genoa" | "turin"` when
you want a disagreement reported as a policy decision rather than inferred from
a chain failure. `platform: "snp"` only — az-snp detects it from the report
CPUID and TDX has no generation, so a pin elsewhere is rejected rather than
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

`c8s-verify` is a zero-build ES-module library (browser + Node ≥ 20). Verification
of the LB's hardware evidence runs in your browser via the
[`attestation-rs`](https://github.com/confidential-dot-ai/attestation-rs) TEE
verifier compiled to WebAssembly — AMD SEV-SNP and Intel TDX, bare metal or
Azure vTPM-wrapped (bundled AMD/Intel trust roots, no network). The runtime
dependencies are [`mlkem-wasm`](https://github.com/dchest/mlkem-wasm) for
ML-KEM-768 and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes)
for the SHA-3 primitives the X-Wing combiner needs. The exact wire formats are
specified in [`PROTOCOL.md`](./PROTOCOL.md).

```sh
npm install c8s-verify
```

```js
import { C8sClient, parseImageManifest } from "c8s-verify";

const client = new C8sClient({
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
  // Optional. Accepted route digests (`c8s routes digest` output); any one
  // must match. Pass the old and the new digest while a manifest rolls over.
  routeDigests: ["<64 lowercase hex route digest>"],
  // Or, instead of routeDigests: the operator public keys (PEM) the
  // published route manifest must be signed under.
  // routeOperatorKeys: operatorKeysPem,
});

// Posts a fresh nonce + X-Wing encapsulation key, verifies the TEE evidence,
// measurement, identity-bound report_data, pinned mesh certificate chain, and
// leaf proof of possession, then decapsulates to derive the channel keys —
// attestation and key exchange are one round trip.
const session = await client.connect();
console.log(session.attestation.measurement, session.attestation.cert.sha256);
console.log(session.attestation.routeDigest); // the route manifest the router applied

// All traffic on `session.fetch` is end-to-end encrypted to the LB's enclave,
// underneath whatever TLS terminator sits in front of it. The path must start
// with "/"; Host defaults to the base URL's host.
const res = await session.fetch("/v1/chat", { method: "POST", body: prompt });
console.log(res.text());
```

Attestation and key exchange are **one request, run once per session** — not
per application request: the `Session` holds the derived per-direction
AES-256-GCM channel and its LB session id, and every `session.fetch` reuses
them. The LB keeps the session for its `--session-ttl` idle window (default 5
minutes, refreshed on use) and retires it unconditionally at
`--session-max-age` (default 5 hours); past either limit a tunnel request
fails with a typed `channel_error` (HTTP 401), and the embedding app re-runs
`client.connect()` to attest a fresh session. `session.exporter` exposes the
32-byte channel-binding exporter (also forwarded to the backend as the
`X-C8s-Exporter` header), so an application can bind bearer tokens to this
exact attested channel.

The router routes each tunnelled request by the `Host` header sealed inside it.
When your headers carry no `Host`, `session.fetch` adds the base URL's host
(with the port when non-default); to reach another virtual host on the same
router, pass `Host` yourself. More than one or an empty `Host`, an `Upgrade`
header, or a path not starting with `/` throws `invalid_request` before
anything is sent.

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
of pinning digests, pass `routeOperatorKeys`: a PEM bundle of the operator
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
transcript-derived mesh CA → hardware signature + certificate chain (WASM;
SEV-SNP VCEK or TDX DCAP, per the policy `platform`) → launch measurement ∈ a
non-empty allowlist → `report_data` commits the key exchange, session id,
nonce, leaf, CA, and route digest → leaf proof-of-possession signature →
route digest in `routeDigests` (only when pinned) → matched-workload stamp (only when
`workloadName`/`allowlist` is pinned, and only after the checks before it passed) →
route digest equal to the operator-signed published manifest's (only with
`routeOperatorKeys`).
The same transcript is the HKDF context. Any failure throws a typed
`C8sVerifyError` and no channel is established.

**Platform TCB and revocation policy (SEV-SNP).** The hardware verification
enforces the full endorsement-key policy — VEK chain to the bundled AMD
roots, VEK validity period, VMPL/debug rejection, and the VEK's chip-id/TCB
cross-validation against the report — but two checks need caller input,
because measurement pinning cannot provide them:

- `minTcb` pins a minimum SNP TCB (SPLs from AMD security bulletins). Without
  it, a genuine, correctly-measured guest on unpatched platform firmware
  verifies. Below the floor fails with `tcb_denied`.
- `snpCrl` supplies the DER AMD KDS CRL for the deployment's generation
  (`https://kdsintf.amd.com/vcek/v1/<product>/crl`) — the browser cannot
  fetch it itself. The verifier authenticates the CRL against the bundled AMD
  root and rejects stale lists, then requires the VEK to not be revoked
  (`collateral_denied` otherwise). Without it, revocation is not checked: the
  result says so (`collateralVerified: false` plus a warning), and
  `requireCollateral: true` turns that into a `collateral_required` failure
  for production policy.

**Platform TCB and revocation policy (bare-metal TDX).** `tdxCollateral`
supplies the Intel PCS v4 collateral for the quote's platform: the TCB Info
for its FMSPC and the TD QE Identity (bodies verbatim, with their issuer-chain
headers URL-decoded to PEM), the PCK CRL of the CA that issued its PCK
certificate, and the Intel SGX Root CA CRL. Intel PCS sends no CORS headers,
so fetch it server-side and pass the bytes. The verifier checks Intel's
signature on every item, that the TCB Info is the TDX one for the quote's
FMSPC, and that the TCB Info, QE Identity and both CRLs are current at `at`
(default now; Intel certificate validity is always checked against the
current time); it then requires the PCK chain to not be revoked and
evaluates the TCB status (`collateral_denied` if any of that fails). `tdxTcbStatuses` lists the
statuses to accept (default `["UpToDate"]`; others fail with `tcb_denied`,
and `Revoked` always fails). The evaluated status is on the result as
`tdxTcb: { status, fmspc, advisoryIds }`; without `tdxCollateral` it is
absent and `collateralVerified` is `false`. `requireCollateral: true` makes
the collateral mandatory. `platform: "tdx"` only: the az-tdx entry point has
no collateral input.

### Lower-level: verifying bare evidence

If you obtain TEE evidence through your own transport (e.g. a discovery document)
rather than a c8s-verify challenge-response bundle, use `verifyEvidence`
(`platform`: `"snp"` | `"az-snp"` | `"az-tdx"` | `"tdx"`).
It runs the same hardware verification + measurement/platform checks, and — when
you pass `expectedReportData` — the `report_data` binding, but requires no bundle,
nonce, session key, or TA-issued certificate (do any cluster-identity / mesh-CA chaining
yourself). The raw WASM entrypoints (`verifySnp`, `verifyAzSnp`, `verifyAzTdx`,
`verifyTdx`) are also exported for full control.

```js
import { verifyEvidence } from "c8s-verify";

const r = await verifyEvidence(evidence /* { attestation_report, cert_chain:{ vcek } } */, {
  generation: "genoa",                 // "milan" | "genoa" | "turin"
  measurements: ["<expected hex SHA-384 launch digest>"],
  expectedReportData,                  // optional Uint8Array; e.g. SHA-384(cert_spki ‖ challenge)
});
console.log(r.measurement, r.reportDataMatch, r.claims);
```

## Verifying a cluster from its policy pin

A cluster created with policy keys publishes a policy log: every document a
client relies on, signed by those keys. Pass its policy pin, and `connect`
derives everything else from the log: the mesh CA, the node images, the
RTMR[3] origin, the allowlist and the routes. No released C8s router serves
the log yet.

```js
import { C8sClient, policyPin } from "c8s-verify";

// "<cluster>:<64 hex>", or compute it from the policy keys you trust.
const pin = await policyPin("prod-eu", policyKeysPem);

const client = new C8sClient({
  baseUrl: "https://lb.example.com",
  policyPin: pin,
  logFloor: await loadFloor(),             // optional: the floor you stored
  onLogFloor: (floor) => saveFloor(floor), // persist the raised floor
});
const session = await client.connect();
const { position, proof, manifest } = session.attestation.policyLog;
```

`connect` fetches `/.well-known/c8s/log`, verifies it from the genesis, then
verifies the attest-pq evidence against it. The mesh CA must be the genesis
CA key, and the router leaf must be valid for at most a minute. The leaf's
head stamp must name a verified entry. The evidence must match a node image
the policy keys signed, and RTMR[3] must replay the node's adopted policy
entries to a position no older than the stamped head. The leaf's allowlist
and the route digest must be in force there. [PROTOCOL.md](PROTOCOL.md#policy-pin-and-policy-log)
lists every check and its error code.

Passing any other trust input beside `policyPin` (`measurements`,
`tdxImage`, `meshCaPem`, `allowlist`, `expectedRtmr3`,
`operatorPublicKeyPem`, `rtmrs`, `pinPolicies`, `allowPartial`,
`initDataHash`, `routeDigests`, `routeOperatorKeys`, `routeFloor`) throws
`invalid_request`, and so does `requireFreshness: false`: evidence not bound
to the connection proves no current position. The collateral options,
`workloadName` and `sandboxId` still apply.

| Option | Meaning |
|---|---|
| `policyPin` | `<cluster>:<digest>`, the one trust input |
| `logFloor` | `{ seq, hash }`: refuse a position below it, or a log without it (`below_floor`) |
| `onLogFloor` | called with the raised floor after each connection; `client.logFloor` returns it too |
| `allowUnprovenPosition` | accept SEV-SNP, which has no runtime register: the position is the one the Trust Authority stamped (`policyLog.proof` is `"trust-authority"`); without it, `position_unproven` |
| `maxLogPageBytes`, `maxLogBytes`, `maxLogEntries` | caps on the log, 4 MiB, 64 MiB and 4096 by default |

`session.attestation.policyLog` holds the cluster name, the verified head,
the leaf's head stamp, the node's position, its proof (`"register"` or
`"trust-authority"`), the cluster manifest the position signed, and the
matched node image. `session.policyLog` is the verified log itself, for an
audit of every signed document:

```js
const log = session.policyLog;
for (const entry of log.policy) {
  const docs = log.documents(entry.seq);
  // docs.allowlist and docs.routes are the exact bytes, docs.nodes the nodes
  // document, docs.acceptedBuilds the accepted Trust Authority builds.
}
```

To inspect a log without connecting, verify its pages yourself:

```js
import { verifyPolicyLog } from "c8s-verify";

const log = await verifyPolicyLog(pin, pages); // Uint8Array pages, in order
console.log(log.head, log.policy.map((e) => e.manifest));
```

## Judging the node's policy history

The replayed history says which allowlist documents the node enforced since
boot, not that you accept them. Pass `pinPolicies` with the ones you do, as
`sha256:<hex>` digests or as the documents themselves (the exact bytes
`GET /allowlist` served, hashed as is):

```js
const client = new C8sClient({
  baseUrl: "https://lb.example.com",
  meshCaPem: pinnedMeshCaPem,
  platform: "tdx",
  tdxImage: parseImageManifest(imageManifestBytes),
  operatorPublicKeyPem, // or expectedRtmr3: the bare seed
  pinPolicies: [allowlistBytes, "sha256:<64 lowercase hex>"],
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
import { C8sClient } from "c8s-verify";

// The exact canonical allowlist bytes, obtained out of band (or from
// `GET /allowlist`, which serves canonical bytes). Hash-exact: never
// re-serialize the JSON before pinning it.
const allowlist = new Uint8Array(await (await fetch(allowlistUrl)).arrayBuffer());

const client = new C8sClient({
  baseUrl: "https://lb.example.com",
  measurements: ["<expected hex launch digest>"],
  allowlist,                       // deployment-class anchor + policy pin
  workloadName: "sglang-kimi-k3",  // optional: exactly this entry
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
(it requires a real TEE LB to mint a fresh report — see PROTOCOL.md).

## Tests

```sh
npm run build:wasm             # once, if you haven't already (see Demo above)
npm test                       # runs the TypeScript sources via tsx under node:test — crypto, X.509, verification, end-to-end
npm run browser-check          # headless-Chromium run of the demo (needs `npx playwright install chromium`)
```

The library is written in TypeScript (`src/*.ts`) and compiled with `tsc` to a
flat `dist/` (the published `c8s-verify` package points at `dist/index.js` with
bundled `.d.ts` types). `npm run build` runs the compiler. `npm test` and `npm
run demo` run the sources directly via `tsx` (no build step); `npm run
browser-check` compiles a browser bundle first (`npm run build:demo`).

## Status

- **Implemented (client):** the TypeScript library (`src/`), the WASM verifier wiring, the
  PQ over-encryption channel, the mock LB, the browser demo, and the test suite.
- **Client only:** [policy-pin verification](#verifying-a-cluster-from-its-policy-pin).
  No released router serves `/.well-known/c8s/log` or stamps its leaves with
  a log head yet.
- **Implemented (server):** the Go router's `c8s ta-attest` sidecar serves
  `/.well-known/c8s/attest-pq` and the encrypted tunnel behind nginx. Each
  attestation response carries the router's mesh leaf and issuing CA in
  `ta_cert_pem`. This client requires the wire format introduced in
  [C8s v0.109.0](https://github.com/confidential-dot-ai/confidential-kubernetes/releases/tag/v0.109.0).
  See [TEST.md](TEST.md) to exercise the JavaScript demo or a deployed router.
