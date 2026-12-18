# c8s-verify wire protocol (`attest-pq`, binding `c8s/attest-pq/v1`)

This document specifies the browser-facing attestation + over-encryption protocol
between a JavaScript client (`c8s-verify-js`) and a C8s **Load Balancer (LB)**.
It is the canonical contract implemented by the Go LB and the JavaScript client.

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**,
**RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be
interpreted as described in [BCP 14](https://www.rfc-editor.org/info/bcp14)
when, and only when, they appear in all capitals.

Conforming implementations MUST reproduce the [interoperability
vectors](#interoperability-vectors) exactly.

## Terminology

| Term | Meaning |
|---|---|
| **Trust Authority (TA)** | Verifies TEE evidence and signs mesh leaf certificates. |
| **mesh CA** | The certificate authority whose key the TA holds inside its TEE. |
| **LB** | The user-facing C8s router. It presents a TA-issued mesh leaf in its attestation response. |
| **measurement / launch digest** | Hex SHA-384 of the router node's CVM launch state. The client pins the expected value out of band. |

## Trust model

The channel used to fetch the bundle (plain HTTPS) is **not trusted** — a malicious
TLS-terminating proxy may sit in front of the real LB. Verification is performed
entirely on the returned payload:

1. The LB returns **raw TEE evidence** (bare-metal AMD SEV-SNP or Intel TDX)
   whose hardware `report_data` binds the **complete key exchange** (the client's X-Wing encapsulation key and the
   LB's ciphertext), the session id, the client's nonce, the exact mesh leaf,
   and the issuing mesh CA.
2. The client verifies the evidence **directly in the browser** with the
   `attestation-rs` verifier compiled to WASM (bundled AMD ARK/ASK and Intel
   TDX roots, the VCEK inline, AMD/Intel revocation collateral supplied by the
   caller — no network during verification).
3. The client checks the measurement against its pinned allowlist, checks that the
   served mesh leaf chains to a **mesh CA** that is either pinned out of band
   (*specific-cluster*) or *derived from the identity transcript's commitment*
   (*deployment-class*, below), and verifies a per-session proof of possession
   made by that leaf key.
4. When a workload policy is pinned, the client then reads the **matched-workload
   stamp** off the chain-verified mesh leaf (see "Matched-workload extension"),
   checks the stamped allowlist digest against its pinned canonical allowlist
   bytes, and resolves the stamped name.
5. Only then does the client decapsulate the attested X-Wing ciphertext and
   derive the **post-quantum hybrid over-encryption channel**, so all
   subsequent application traffic is end-to-end confidential to the LB's TEE
   regardless of the outer TLS terminator. The session is live from the one
   attestation round trip — there is no separate handshake.

The user only verifies the **LB**; C8s's internal RA-TLS mesh transitively vouches for
the backend pods the LB talks to. A verdict identifies a member of the attested
cluster, not the router itself. To require the router, pin `workloadName`.

### Deriving the mesh CA: deployment-class vs specific-cluster

The mesh CA does not have to be pinned out of band. The identity proof commits
`mesh_ca_sha256`, and that commitment is folded into the hardware-bound identity
transcript and signed by the mesh leaf. With no pin, the client selects from the
served chain (`ta_cert_pem` blocks after the leaf) the certificate whose SHA-256
equals the commitment, and anchors the chain check to exactly that one. Selection
alone trusts nothing; the transcript verification that follows is what
authenticates the choice. That verification rests on the freshness binding
(report_data over the transcript), so the policy refuses `requireFreshness: false`
unless `meshCaPem` is pinned.

The chain check itself asks more than "does this signature verify". The
responder writes every byte of `ta_cert_pem`, so the selected anchor must also
*be* a certificate that could have issued the leaf: it must carry
`basicConstraints` with `cA=TRUE`, must permit `keyCertSign` if it carries a
`keyUsage` extension at all, must have a subject name byte-identical to the
leaf's issuer name, and must not be the leaf itself. Go's `CheckSignatureFrom`
and `Verify` impose the same rules server-side. Without them, one self-signed
certificate emitted twice would satisfy the chain check and its
matched-workload stamp would be attacker-chosen.

Certificate validity uses the server's window (`certutil.CheckValidity`):
`notBefore` is granted a 5-minute clock-skew allowance, `notAfter` none. The TA
mints leaves at `now` and the router reads them per request, so a
verifier whose clock trails the issuing TEE would otherwise reject a leaf that
had just rotated; an expired certificate, by contrast, is simply expired.

The two resulting verdicts are explicitly distinct:

- **Deployment-class** (derived CA): non-empty measurement pins plus exact
  canonical allowlist bytes enforced against the matched-workload stamp. The
  verdict says "a genuine instance of this measured deployment" — public-input
  anchors cannot distinguish "my cluster" from a genuine clone booted from the
  same measured images and serving byte-identical allowlist bytes.
- **Specific-cluster** (pinned CA): the same checks plus `meshCaPem`; the
  committed CA must be one the caller pinned out of band. Optional hardening,
  no longer a requirement.

A verdict from a derived CA MUST never be reported as "my cluster". After a
single-TA restart rotates the mesh CA, a deployment-class client can derive the
new CA on its next session. A specific-cluster client needs the new CA pin.

## Endpoints (LB, plain HTTPS)

All under the `/.well-known/c8s/` namespace.

### Client limits

The client bounds what it reads and decodes before a signature or attestation
covers it. "c8s verify" marks a limit that `c8s verify` applies too; the others
are this client's. A JSON value budget counts every value in the document.

| What | Limit | Source | Error |
|---|---|---|---|
| `attest-pq` or `attest-lb` answer | 1 MiB | c8s verify | `verification_failed` |
| Route publication body | 4 MiB (F2) | c8s verify | `route_manifest_invalid` |
| Route envelope | 16 JSON values | client | `route_manifest_invalid` |
| Route write token | 16 KiB | client | `route_manifest_denied` |
| `log` page | 4 MiB + 64 KiB (the router's 4 MiB of entries, plus framing) | client | `published_denied` |
| `log` page | 1024 JSON values | client | `published_denied` |
| `ca-evidence` | 1 MiB | c8s verify | `published_denied` |
| `ca-evidence` | 256 JSON values | client | `published_denied` |
| Chain entry body | 2,796,204 base64 characters (a 2 MiB entry) | client | `published_denied` |
| Chain entry signature | 256 base64 characters; longer does not verify | client | `published_denied` |
| Certificate from unauthenticated bytes | 64 KiB | client | `invalid_cert` or `published_denied` |

A certificate the caller pins, or one inside an operator-signed route
manifest, has no size limit.

### `POST /.well-known/c8s/attest-pq`

The client-first attestation + key-exchange request, `application/json`:

```jsonc
{
  "nonce": "<b64url 32-byte fresh random challenge>",
  "xwing_ek": "<b64url 1216-byte X-Wing encapsulation key>",
  "follow_digests": true,       // optional: ask for a following session
  "router_key": true            // optional: ask for the router key
}
```

`nonce` and `xwing_ek` are REQUIRED and exactly sized: the nonce MUST be 32 bytes and
`xwing_ek` MUST be 1216 bytes; anything else is refused with
`400 invalid_request` rather than truncated or padded. Both MUST be fresh per
request; the client MUST NOT reuse a nonce or a keypair across sessions. The
server bounds the request body (8 KiB).

`follow_digests` selects the session kind. Only when it is `true` is the
session **following**: its requests may name the digests they hold to, and a
digest refusal leaves it live. Without it the session is **strict**, the
default: it holds to the digests its handshake bound and ends with its first
digest refusal. The router refuses any value other than `true` or `false`
(`400 invalid_request`); the client sends the member only as `true`
(`connect({ followDigests: true })`).

`router_key: true` asks for the replica's router key (see
[Router key](#router-key)). The transcript then also commits the key; the
handshake is otherwise unchanged and still admits a session. The router
refuses any value other than `true` or `false` (`400 invalid_request`); the
client sends the member only as `true` (`connect({ routerKey: true })`).

The endpoint takes no other field or parameter — there is **no version, suite,
or binding negotiation and no fallback**: a `GET` (the pre-client-first shape),
the retired two-step `POST /.well-known/c8s/handshake`, and the former
`/.well-known/c8s/attestation` endpoint all return `400 invalid_request`
(no alias, no downgrade).

The response commits the server's X-Wing ciphertext and the minted session id
in the same hardware report as the client's key and nonce, and the session is
established server-side when the response leaves — the exchange completes in
one round trip.

A sibling endpoint, `GET /.well-known/c8s/attest-lb?nonce=…` (binding id
`c8s/attest-lb/v1`), binds the outer TLS serving leaf into the hardware
evidence instead of a key exchange. It is served only when that leaf's key is
TEE-held (front-door mode `ta` or `acme`), and is for clients whose transport
exposes the server certificate. Browsers and `fetch()` do not, so a browser
cannot use it. Its transcript is

```
SHA-384( LP("c8s/attest-lb/v1") || LP(front_door_mode) || LP(nonce) ||
         LP(SHA-256(serving_leaf_DER)) || LP(SHA-256(mesh_leaf_DER)) ||
         LP(SHA-256(mesh_CA_DER)) || LP(route_digest) )
```

and the response carries `serving_leaf_sha256` (base64url) in place of
`xwing_ek`, `xwing_ct` and `session_id`; everything else (evidence, mesh chain,
identity proof, route digest, measured policies) is the attest-pq bundle.
`verifyAttestLB` / `C8sClient.attestLB` run every attest-pq check on it and
return the serving leaf hash the verdict speaks for. A client then pins that
hash on each TLS connection it rides. Each verifier accepts only its own
binding id, so an attest-lb bundle never opens a channel and an attest-pq
bundle never authorizes TLS.

#### Router version compatibility

C8s v0.109.0 changed the mesh certificate field from `cds_cert_pem` to
`ta_cert_pem` and the TA-issued TLS mode from `cds` to `ta`. Both
v0.108.0 and v0.109.0 use the `c8s/attest-pq/v1` binding identifier.
Given an otherwise valid v0.108.0 response, `verifyAttestation` rejects with
a `C8sVerifyError` whose code is `identity_binding` and whose message is
`attestation response omitted ta_cert_pem`. The v0.109.0 Go verifier reports
`parse ta_cert_pem: no CERTIFICATE blocks found`.

The tunnel record layer v2 that `session.fetch()` speaks first ships in C8s
v0.141.0. Earlier routers attest, but answer every tunnel request with HTTP 400:
`channel_error` with `details.sealed` false.

A handshake that asks for the router key needs a router that commits the key
in the transcript ([Router key](#router-key)); against an earlier router it
fails, as does an earlier client against a router that commits it.

The [historical test captures](test/fixtures/c8s-verify-v1/) use the older
`c8s-verify/v1` envelope. Tests read them as recorded hardware evidence.

#### Response (`application/json`)

```jsonc
{
  "version": "c8s/attest-pq/v1",
  "platform": "snp",            // "snp" | "tdx"
  "generation": "genoa",        // declared AMD gen (milan|genoa|turin), must name the VEK chain the verifier used; empty for the other platforms
  "nonce": "<echoed b64url>",   // MUST equal the request nonce
  "evidence": {                 // attestation-rs SnpEvidence shape (std base64 fields)
    "attestation_report": "<base64 of the 1184-byte SNP report>",
    "cert_chain": { "vcek": "<base64 DER VCEK>" }
  },
  "ta_cert_pem": "-----BEGIN CERTIFICATE-----\n...", // exact mesh leaf + issuing CA
  "front_door_mode": "ta",                           // public TLS credential mode, committed by the transcript
  "xwing_ek": "<echoed b64url 1216-byte client encapsulation key>",
  "xwing_ct": "<b64url 1120-byte X-Wing ciphertext>",
  "session_id": "<b64url 16-byte session identifier>",
  "route_digest": "<64 lowercase hex: SHA-256 of the route manifest the router applied>",
  "identity_proof": {
    "algorithm": "ecdsa-sha384",
    "leaf_sha256": "<b64url SHA-256 of leaf DER>",
    "mesh_ca_sha256": "<b64url SHA-256 of issuing CA DER>",
    "signature": "<b64url ASN.1 DER ECDSA signature>"
  },
  "measured_policies": ["sha256:<64 hex>"],           // optional, TDX: allowlist policies extended into RTMR[3], in order
  "session_idle_ttl": 300,                            // optional: seconds an unused session lives
  "session_max_age": 18000,                           // optional: seconds a session lives after the handshake
  "follow_digests": true,                             // a following session only
  "router_key": {                                     // only when the request asked for it
    "key_id": "<b64url 16 bytes>",
    "xwing_ek": "<b64url 1216-byte X-Wing encapsulation key>",
    "proof": "<b64url ASN.1 DER ECDSA signature, as identity_proof's>"
  }
}
```

`session_idle_ttl` and `session_max_age` are outside the transcript. The
client uses them for scheduling and as the erasure deadline only (see
Session lifetime).

`follow_digests` is outside the transcript too: the bundle carries `true`
for a following session and no such member for a strict one. The client
requires it to state the kind it asked for, and fails with `key_binding`
when the member is missing after asking, is not `true`, or is present without
asking. The request secret binds the kind (below): a host that flips the
member in the request and in the bundle leaves no request authenticating.

In `ta` mode the router presents its TA-issued mesh leaf as its public HTTPS
certificate. In `acme` mode HTTPS uses a separate in-guest ACME key. In
`webpki` mode it uses a host-visible TLS Secret. In all three modes the
client verifies the mesh leaf from `ta_cert_pem` and uses the exact
`front_door_mode` string from the response to verify the session transcript.
The encrypted tunnel relies on this proof even when a proxy terminates HTTPS.
The client requires a nonempty mode. If verification succeeds with an
unrecognized mode, it returns the signed value unchanged in `frontDoorMode`
and adds a warning that the public TLS credential type is unknown.

All `b64url` fields are **unpadded** base64url (RFC 4648 §5 without `=`); the
`signature` is DER — a `SEQUENCE` spanning the whole value, holding exactly two
positive `INTEGER`s without redundant sign padding.

The `evidence` object shape follows the bundle's `platform`: the block above
shows bare `snp`; the bare `tdx` shape is specified in its section below.
Azure confidential VMs (`az-snp`, `az-tdx`) are not supported in this release
and are refused. Everything outside `evidence` (and the
binding recomputation) is platform-independent.

The `version`, `ta_cert_pem`, `front_door_mode`, `xwing_ek`, `xwing_ct`,
`session_id`, `route_digest`, and `identity_proof` fields are mandatory. A
client MUST refuse a `route_digest` that is not exactly 64 lowercase hex
characters. `verifyAttestation` fails with `key_binding` on a decoded
`xwing_ek`, `xwing_ct` or `session_id` other than 1216, 1120 or 16 bytes when it
builds the transcript, before it checks the evidence. A live client MUST check that `nonce`
and `xwing_ek` exactly echo the values it sent (`xwing_ek` is echoed so a
saved bundle stays verifiable offline; in that offline mode the result is not
a freshness proof). The LB re-reads the TEE-held mesh leaf, private key, and
CA for each request so certificate rotation cannot leave the bundle and proof
on different credential generations. There is no legacy or downgrade path.

`measured_policies` is the node's journal of allowlist-policy digests, each
extended into RTMR[3] after the operator-key seed as
`reg = SHA-384(reg || SHA-384(ascii digest))`. It is outside the transcript
and read after the quote, so it may run ahead of the register. A client with
an RTMR[3] pin accepts the quoted register when it equals the pin, or when the
shortest prefix of the list folded onto the pin equals it. Each entry MUST
match `^sha256:[0-9a-f]{64}$` and the list MUST hold at most 256 entries, or
verification fails with `rtmr3_denied`, the same code as a list that does not
replay. A client without an RTMR[3] pin ignores the field.

The replayed prefix is the node's policy history: the allowlist documents it
enforced since boot, in order, up to the quote. The replay proves which
documents the node enforced, not that they are acceptable, so a client judges
the history as `c8s verify --pin-policy` does:

- Without policy pins, a non-empty history leaves the verdict `partial`, never
  `verified`.
- With policy pins (`sha256:<hex>` digests, or allowlist documents hashed over
  their exact bytes), every history entry MUST be pinned, and so MUST the
  policy the mesh leaf's matched-workload stamp names; otherwise verification
  fails with `policy_history_not_pinned`. An empty history fails with
  `policy_history_absent`: a node that does not measure proves nothing about
  the policies it enforced.
- A pinned history stays `partial` when the leaf carries no stamp, when the
  stamp is only vouched for by a CA the client did not pin, or when no nonce of
  this check binds the quote (a saved bundle), since a policy pushed after the
  quote is not shown.

The RTMR[3] pin is the bare seed, given as the register value or derived from
the operator public-key PEM as `SHA-384(0x00*48 || SHA-384(pem bytes))`.

#### Report-data and mesh-identity binding

Define `LP(field) = uint32_be(len(field)) || field`, and:

```
leaf_hash = SHA-256(leaf_certificate_DER)
ca_hash   = SHA-256(issuing_mesh_CA_DER)

transcript = LP("c8s-verify/v1")
          || LP(front_door_mode)
          || LP(ca_hash(32))
          || LP(leaf_hash(32))
          || LP(xwing_ek(1216))
          || LP(xwing_ct(1120))
          || LP(session_id(16))
          || LP(nonce(32))
          || LP(route_digest(32))
          [ || LP("c8s/router-key-commit/v1")      only when the request
            || LP(key_id(16))                       has "router_key": true
            || LP(router_xwing_ek(1216)) ]

transcript_hash = SHA-384(transcript)
report_data      = transcript_hash, then zero-padded from 48 to 64 bytes
```

`key_id` and `router_xwing_ek` are the bundle's `router_key` members. A
request without `router_key` gets the nine-field transcript, byte for byte.
Every use of `transcript_hash` below (report data, identity proof, session
secrets, router key statement) takes the same value.

The transcript commits **both key-exchange messages**: tampering with either
the client's encapsulation key or the server's ciphertext anywhere on the path
changes `transcript_hash` and therefore fails the hardware `report_data`
match, the proof-of-possession signature, and the session secrets (whose salt is
`transcript_hash`) simultaneously.

`route_digest` is the 32 bytes the bundle's hex `route_digest` decodes to: the
SHA-256 of the route manifest the router had applied when it admitted the
session. The client recomputes the transcript with the bundle's value, so a
forged value fails the `report_data` match and the proof signature. The digest
identifies the manifest at admission; a manifest applied later routes the
session's later requests without new evidence. A client that pins
`routeDigests` refuses any other digest with `route_denied`.

**Operator-signed routes.** A client with `routeOperatorKeys` instead checks
the digest against the manifest the router publishes. It sends
`GET <baseUrl><prefix>/routes` (`/.well-known/c8s/routes` by default, with
`cache: "no-store"`) before the attest-pq POST, and evaluates it once the
transcript verifies; a failed transcript check is reported first. The
publication needs no transport trust and may come from another replica.

Each publication fetch is checked in this order, stopping at the first
failure:

| Step | Check | Error code |
|---|---|---|
| F1 | The request completes with status 200. A 404 means publication is off or no manifest is applied. | `route_manifest_unavailable` |
| F2 | The body is at most 4 MiB. | `route_manifest_invalid` |
| F3 | The body is strict JSON (one UTF-8 value, no duplicate member names, no unpaired surrogate escapes, no trailing data) holding exactly `{"manifest": "<standard padded base64 of the manifest bytes>", "token": "<write token>"}`, and `manifest` is canonical base64. | `route_manifest_invalid` |
| F4 | The token is a compact JWS whose header and claims are base64url JSON objects. `alg` is ES256, ES384 or ES512, there is no `crit`, and the raw `r \|\| s` signature (RFC 7515; DER is refused) over the ASCII `header.payload` text verifies under one of the keys on the matching curve: P-256, P-384 or P-521. | `route_manifest_denied` |
| F5 | The claims carry numeric `iat` and `exp` with `exp` − `iat` in (0, 300] seconds (c8s `MaxTokenValidity`, both truncated to whole seconds), `htm` `PUT`, `htu` `/routes`, and `pbh`, the unpadded base64url SHA-256 of the decoded manifest bytes. Whether `exp` or `nbf` has passed is not checked: the token authorized a past write. | `route_manifest_denied` |
| F6 | The manifest bytes satisfy the `c8s.routes/v1` schema of c8s `pkg/routes`. | `route_manifest_denied` |

Then the connection is checked in this order (the same C1–C4 steps, including
the below-floor single retry and floor raising, apply to `attest-lb` once its
transcript verifies; `attest-lb` derives no channel and creates no router
session):

| Step | Check | Error code |
|---|---|---|
| C1 | SHA-256 of the first manifest equals the transcript's `route_digest`. If not, the client fetches once more (F1–F6) and continues with that manifest. A first fetch that fails F1–F6 is final, as in `c8s verify`. | — |
| C2 | The re-fetched manifest's digest equals the transcript's `route_digest`. | `route_denied` |
| C3 | After the channel is derived (or after the transcript verifies, for `attest-lb`), the manifest's revision is not below the client's floor. If it is, the whole handshake is retried once, since a replica may lag behind; a second failure is final, with `details.reason` `below_floor`. | `route_manifest_denied` |
| C4 | A manifest at the floor's revision has the floor's digest. Not retried; `details.reason` `revision_conflict`. | `route_manifest_denied` |

An accepted manifest then raises the floor; rollback is decided by the floor
alone. For `attest-pq`, a connection refused after admission leaves its router
session unused until the idle TTL retires it (no session is created for
`attest-lb`). `Session.fetch` refuses with `route_unmatched` a request whose
sealed `Host` and path the manifest routes to no backend, under the router's
matching rules (reserved router paths are not applied).

The transcript's `"c8s-verify/v1"` domain tag is the original protocol name and
is deliberately unchanged by the endpoint move (as are the HKDF info string and
tunnel AADs below): only the bundle's `version` field carries the endpoint
binding id `c8s/attest-pq/v1`.

The route digest field changed this layout in place, under the same binding id
and with no negotiation: a client and a router on different layouts fail
verification, and the channel fails to open, with no version error.

The 64-byte anchor is identical on every platform: SEV-SNP `report_data` and
the TDX TD-quote `report_data` both carry 64 bytes natively.

Most-stable fields come first so an implementation can reuse the hash state up
to the per-session fields.

The LB also signs the transcript hash with the private key for the committed
leaf; the transcript's leading version tag already domain-separates it, so no
second tag is applied:

```
signature = ECDSA-SHA384(leaf_private_key, transcript_hash)
```

The client verifies the hardware evidence against `transcript_hash`, the launch
measurement against its non-empty allowlist, the leaf chain against the pinned
or transcript-derived CA, both certificate fingerprints, and the proof
signature. This defeats
the copied-public-chain attack: a genuine attacker-operated LB can copy the victim
cluster's public certificates, but cannot sign its own session transcript with the
victim leaf's private key.

The identity proof is currently ECDSA, so cluster authentication is **classical**.
The over-encryption key agreement is the X-Wing hybrid KEM (X25519 +
ML-KEM-768): recorded traffic retains post-quantum confidentiality as long as
ML-KEM-768 remains secure, but the protocol does not claim post-quantum
authentication.

> Note: a live LB binds the key exchange into a fresh hardware report per session.
> The demo/mock and the offline test fixtures use **recorded real evidence** with a
> fixed `report_data`; in that mode the client verifies the hardware signature +
> measurement for real and exercises the binding math against the fixture's
> recorded value.

#### `platform: "tdx"` (bare-metal Intel TDX)

The `evidence` object has the attestation-rs `TdxEvidence` shape:

```jsonc
"evidence": {
  "quote": "<base64 raw TD quote (v4/v5, embedded PCK chain)>",
  "cc_eventlog": "<optional base64 CCEL event log>"
}
```

The identity binding is carried directly in the TD quote's 64-byte
`report_data`, recomputed exactly as specified above, and the quote signature
is verified against the PCK chain embedded in the quote up to the bundled
Intel root. The DCAP collateral checks (PCK CRLs, TCB status, TD QE
identity) run on collateral the caller supplies (`tdxCollateral`, see the
WASM verifier I/O below); without it verification fails.
`claims.launch_digest` is the TD launch measurement (MRTD);
`generation` is not applicable and is empty. The runtime measurement
registers surface as `claims.platform_data.rtmr_0`…`rtmr_3`, each 96
lowercase hex chars.

**Platform-complete image pinning.** On TDX, MRTD covers only the TDVF
firmware — the guest kernel is measured into RTMR[1] and the guest rootfs
into RTMR[2] — so a complete image pin is the tuple **MRTD + RTMR[1] +
RTMR[2]** from one image-build manifest (a JSON object with `mrtd`, `rtmr1`,
`rtmr2`, nested under `tdx` as a confos build manifest has them or at the top
level, never both; each exactly 96 lowercase hex chars; all three required,
no key repeated in any letter case, unknown extra fields allowed). The policy layer (`tdxImage`, or `parseImageManifest`
over the manifest file) accepts the tuple's MRTD as the only launch digest
(the tuple and a `measurements` list are mutually exclusive) and compares
`rtmr1`/`rtmr2` exactly against the verified claims, failing closed on a
mismatch or an absent/malformed claim. A
deployment-class verdict rejects an MRTD-only TDX measurement policy; with a
pinned mesh CA the gap is a prominent warning instead. SEV-SNP needs no
equivalent: its launch measurement covers the full image, and the platform
has no runtime measurement registers by design.

## Sandbox-ID extension (`1.3.6.1.4.1.66378.1.4`)

The mesh leaf MAY carry a non-critical extension naming the CRI pod sandbox
it was issued to: a DER IA5String matching `^[A-Za-z0-9._-]{1,128}$`. The TA
places it in the signed area, so only a chain to a pinned mesh CA vouches for
it; a client pinning the sandbox ID MUST pin the CA. For such a client, a
malformed extension fails (`sandbox_denied`), never reads as absent.

## Matched-workload extension (`1.3.6.1.4.1.66378.1.5`)

The mesh leaf MAY carry a non-critical X.509 extension stamping the single
allowlist entry whose (digest, argv) policy the pod's attested container
inventory uniquely matched at issuance:

```
OID 1.3.6.1.4.1.66378.1.5  (matched-workload extension, non-critical)
MatchedWorkload ::= SEQUENCE {
    formatVersion    INTEGER,           -- exactly 1
    name             IA5String,         -- 1..63 bytes, [A-Za-z0-9][A-Za-z0-9._-]*
    allowlistVersion IA5String,         -- 1..20 ASCII decimal digits, no leading zero
    allowlistDigest  OCTET STRING (32)  -- SHA-256 of the canonical allowlist bytes
}
```

The stamp is CA-vouched: it sits in the CA-signed area, so it is meaningful only
on a chain-verified leaf. On the LB's own leaf it is additionally evidence-bound,
because the exact leaf DER is committed by the identity transcript.

Normative parser rules (shared with c8s `pkg/ratls` and TEErminator):

- minimal DER only, with no trailing bytes or fields;
- exactly one extension with this OID — duplicates fail closed;
- `formatVersion == 1`; unknown versions fail closed whenever workload identity
  is requested;
- name and version strings match the grammars above exactly; the digest is
  exactly 32 bytes;
- an unpinned diagnostic may report only that an unparseable extension exists,
  never any unverified field from it.

Cross-implementation golden vector — the one canonical encoding of
`{v1, name "api", allowlistVersion "7", digest 0x11×32}`:

```
302d0201011603617069160137
04201111111111111111111111111111111111111111111111111111111111111111
```

A client pinning a workload policy verifies, only after every identity check
has passed: parse the stamp (absent ⇒ `workload_not_attested`, malformed ⇒
`workload_invalid`), check `allowlistDigest` against SHA-256 of the **exact
canonical allowlist bytes** it holds (mismatch ⇒ `allowlist_denied`; the bytes
are hashed verbatim, never re-serialized), check the stamped name against an
explicit `workloadName` pin (mismatch ⇒ `workload_denied`), and resolve the
stamped name as a key lookup in the held document's `workloads` map (absent ⇒
`workload_unresolved`).

## WASM verifier I/O (`attestation-rs` `attestation-wasm`)

```
collateral_needed(envelopeJson: string) -> Promise<string (JSON array of URLs)> | throws
verify(envelopeJson: string, policiesJson: string,
       collateralJson: string) -> Promise<string (JSON)> | throws
evaluate(envelopeJson: string, policiesJson: string,
         collateralJson: string) -> Promise<string (JSON)> | throws
```

`envelopeJson` is `{ "platform": "<snp|tdx>", "evidence": { … } }`,
the evidence object in the shapes above. The JS layer refuses any other
platform with `invalid_request` before calling the verifier. `collateral_needed` lists the vendor
URLs whose responses the verifier needs: on SEV-SNP the AMD KDS CRL
(`https://kdsintf.amd.com/vcek/v1/<product>/crl`, or `vlek` for a
VLEK-signed report), and the VEK's own URL when the evidence carries no VEK;
on TDX the Intel PCS v4 TCB
Info for the quote's FMSPC, the TD QE Identity, the PCK CRL of the PCK
certificate's issuing CA, and the Intel SGX Root CA CRL. The JS layer answers
the VCEK CRL from `snpCrl`, the VLEK CRL from `snpVlekCrl` and the Intel
pieces from `tdxCollateral` as `collateralJson` (a VEK URL has no answer: c8s
evidence carries its VEK),
`[{ "url", "body" (base64), "issuer_chain" (PEM, URL-decoded header) }]`, and
fails with `collateral_required` before calling `verify` when one is missing.

`policiesJson` holds the params of the one accepted platform, in the
attestation-rs `Policies` shape. The JS layer sends:

```jsonc
{
  "<platform>": {
    "report_data": "<base64>",          // freshness anchor, when enforced
    // SEV-SNP
    "host_data": "<base64 32 bytes>",   // initDataHash
    "launch_digest": ["<base64 48 bytes>"],
    "min_tcb": { "bootloader": N, "tee": N, "snp": N, "microcode": N, "fmc"?: N },
    "host_data_binding": { "anchor" | "anchor_digest": "<base64>" },
    // TDX
    "init_data": "<base64 32 bytes>",   // initDataHash
    "mrtd": ["<base64 48 bytes>"],
    "rtmr1": ["…"], "rtmr2": ["…"], "rtmr3": ["…"],
    "accepted_tcb_statuses": ["UpToDate"],
    "rtmr3_binding": { "anchor" | "anchor_digest": "<base64>", "extends": ["sha256:<hex>"] }
  }
}
```

The verifier checks the evidence's signature and certificate chain to its
bundled vendor roots, the CC event log against RTMR0–3 when present, every
piece of collateral against the vendor's signature, and every param. `verify`
returns the verdict only when every rule held, with `passed: true`:

```jsonc
{
  "platform": "tdx",
  "passed": true,
  "report_data_match": true,      // null when no report_data was asked for
  "mrtd_match": true,             // launch_digest_match on SEV-SNP
  "rtmr_match": [null, true, true, null],
  "crl_ok": true,                 // no CRL revokes the VEK's ASK/ASVK, or the PCK chain
  "tcb_status": { "tcb_status": "UpToDate", "fmspc": "<hex>", "advisory_ids": [] },
  "tcb_status_accepted": true,
  "rtmr3_binding_match": null,
  "collateral": [{ "name": "tcb-info 70a06d070000", "current": true, … }],
  "claims": {
    "launch_digest": "<hex sha-384>",   // MRTD on TDX
    "report_data": "<hex 64 bytes>",
    "init_data": "<hex>",
    "platform_data": { "rtmr_0": "<hex>", … }
  }
}
```

It throws an `Error` with a `kind`: `policy_rejected` for genuine evidence
that broke a rule — a param mismatch, a revoked key, a TCB status not
accepted, or collateral past its nextUpdate plus 7 days' grace or below its
version floor — with `failures`, the rules broken, and `result`, the verdict
above with `passed: false`; `collateral_unavailable` for a missing piece;
`bad_request` for params it cannot apply; `platform_not_allowed`; and
`verification_failed` for evidence or collateral that is not genuine.
`evaluate` returns the `policy_rejected` verdict instead of throwing, for
reports; it is not an acceptance decision. Both judge time at the JS clock.

The JS layer accepts a verdict only if it lists the collateral it used and
every piece has `current: true`. attestation-rs passes a piece up to 7 days
past its nextUpdate (`stale: true`); the JS layer refuses it with
`collateral_denied` and `collateral <name> not current` in
`details.failures`.

The JS policy layer accepts the evidence iff `verify` returned and every check
it asked for reads `true` (a field left `null` by a verifier build that
ignored a param fails closed). It maps `policy_rejected` to its error codes by
the most significant failure: collateral or `crl_ok` → `collateral_denied`,
`tcb_status_accepted` or `min_tcb_met` → `tcb_denied`, `report_data_match` →
`report_data_mismatch`, `init_data_match`, `host_data_match` or
`host_data_binding_match` → `init_data_denied`, `launch_digest_match` or
`mrtd_match` → `measurement_denied`, `rtmr_match[1|2]` → `rtmr_denied`,
`rtmr_match[3]` or `rtmr3_binding_match` → `rtmr3_denied`, anything else →
`verification_failed`. Every such error carries `details.failures` and
`details.result`.

With an `rtmr3Binding` journal, the JS layer leaves `rtmr3_binding` out of the
params and, once `verify` passed, calls the WASM `match_binding_prefix` (or
`match_launch_file_digest_prefix`) on the verdict to find the journal prefix
RTMR[3] proves; no prefix fails with `rtmr3_denied`, with `details.failures`
`["rtmr3_binding_match"]` and the verdict as `details.result`.

## Over-encryption channel (post-quantum hybrid)

Key agreement is **X-Wing**
([draft-connolly-cfrg-xwing-kem-10](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-10)):
X25519 + ML-KEM-768 under the draft's SHA3-256 combiner, which binds the
X25519 ciphertext and recipient key into the shared secret. Byte lengths:
encapsulation key 1216 (ML-KEM-768 ek 1184 ‖ X25519 pk 32), ciphertext 1120
(ML-KEM-768 ct 1088 ‖ X25519 ephemeral pk 32), shared secret 32. An
incompatible X-Wing revision MUST NOT reuse this protocol's identifiers.

1. Client generates a fresh X-Wing keypair and sends `xwing_ek` in the
   attest-pq POST (above).
2. Server encapsulates — `(xwing_ct, ss) = X-Wing.Encaps(xwing_ek)` — and
   commits `xwing_ek`, `xwing_ct`, and the minted `session_id` in the
   transcript.
3. Client verifies the bundle (echoes, evidence, chain, proof), then
   decapsulates: `ss = X-Wing.Decaps(dk, xwing_ct)`. An ML-KEM-invalid
   ciphertext yields a non-matching secret (implicit rejection, surfacing as an
   AEAD failure on the first request rather than a decapsulation oracle). A
   low-order X25519 share fails as `key_binding`.
4. Both ends derive the session secrets with **HKDF-SHA256**, `ikm = ss`,
   `salt = transcript_hash` (48 bytes), one output per exact `info` string:

   | Output | `info` (exact ASCII) | Length |
   |---|---|---:|
   | `request_secret` | `c8s-verify/v2/request` (strict session) or `c8s-verify/v2/request-follow` (following session) | 32 |
   | `exporter` | `c8s-verify/v1/exporter` | 32 |

   The client derives the label of the kind it asked for, never the one the
   bundle states.

   Every request and response key derives from `request_secret` (see the
   tunnel below). A **holder** is any party with the session ID and the
   request secret: it can read and forge all of the session's traffic.

The client keeps neither `ss` nor the decapsulation key once the secrets are
derived, overwriting the byte arrays it owns. It imports `request_secret` as
a non-extractable WebCrypto HKDF key, overwrites the raw bytes (unless the
session is shareable, see Shared sessions below), and derives
every request and response key from it as a non-extractable AES-GCM key,
dropped once its request or response ended.

**Channel-binding exporter.** `exporter` is derived by both ends and never
sent on the wire; because the HKDF salt is the identity transcript hash, it is
bound to the attested identity and to this exact session. The LB forwards it
to the backend as the `X-C8s-Exporter` header (b64url, stripping any
client-supplied value first), so an application MAY bind bearer credentials to
it: a token bound to one channel's exporter is useless replayed over any other
channel.

## Over-encrypted application tunnel

All application traffic flows through a single endpoint, **`POST /.well-known/c8s/tunnel`**,
with header `X-C8s-Session: <b64url session_id>` and `Content-Type: application/octet-stream`.
Notation: `||` is concatenation, `be64`/`be32` are big-endian integers, all
HKDF is HKDF-SHA256.

**Per-request keys.** Each request gets a fresh 16-byte random request ID and
the holder's clock at sealing, in whole Unix seconds (`timestamp`, uint64),
corrected by the offset a `clock_skew` refusal taught it (see Replay and
clock below).
The router picks a fresh 16-byte random response ID for each response.

| Key (AES-256-GCM) | HKDF `ikm` | `salt` | `info` (exact ASCII) |
|---|---|---|---|
| request key | `request_secret` | `request_id \|\| be64(timestamp)` | `c8s-verify/v2/c2s` |
| response key | `request_secret` | `request_id \|\| be64(timestamp) \|\| response_id` | `c8s-verify/v2/s2c` |

**Frames.** The frames of one request or one response are numbered from 0:

```
nonce = 0x00000000 || be64(frame_number)                        (12 bytes)
final = 0x01 on the last frame, 0x00 otherwise                  (1 byte)
request  AAD = "c8s-verify/v2/tunnel-request"  || session_id(16) || request_id(16) || be64(timestamp) || final
response AAD = "c8s-verify/v2/tunnel-response" || session_id(16) || request_id(16) || response_id(16) || final
```

The nonce is unique because every request and response has its own key.

**Request.** One frame, number 0, final:

```
body = request_id(16) || be64(timestamp) || ciphertext
```

The router refuses a body over 8 MiB; `Session.fetch` refuses it with
`invalid_request` before sending.

**Response.** HTTP 200, `Content-Type: application/octet-stream`, no
`Content-Length`; the router writes each frame as the backend produces it:

```
body  = response_id(16) || frame*
frame = final(1) || be32(len(ciphertext)) || ciphertext        16 <= len(ciphertext) <= 65536
```

Frame 0 is the response head; frames 1..n carry the next bytes of the
response body, in order. The last frame is final. Frame 0 is final when the
body is empty, and a final frame may carry an empty plaintext.

**Holder rules.** A holder opens frames in order from 0, each with the wire
`final` byte as its AAD `final`, and rejects with `channel_error`:

- a `final` byte other than 0x00 or 0x01;
- a frame whose ciphertext is under 16 or over 65536 bytes;
- a frame that fails authentication;
- any byte after the final frame;
- a body that ends before a final frame, including one that ends inside the
  response ID or inside a frame.

The AADs bind each response to its request and session, and the nonces bind
each frame to its position, so the untrusted terminator can neither exchange
the responses of two requests nor replay, reorder or drop frames. A reader of
the body as a stream sees truncation as an error on the stream, even after
earlier bytes were delivered; no byte of a frame is delivered before the frame
authenticates. `Session.fetch` resolves once frame 0 authenticates, and opens
each later frame only when the consumer reads, never more than one frame
ahead; cancelling the body cancels the outer response.

**Replay and clock.** The router keeps a replay window per session over the
holders' timestamps. It remembers the request IDs it accepted stamped after
`high - 120`, where `high` is the newest timestamp it accepted, and applies
the first rule that matches:

| Rule | Refusal |
|---|---|
| request ID remembered | 400 `request_replayed` |
| timestamp at or below `high - 120` | 400 `request_expired` |
| timestamp more than 60 seconds ahead of the router's clock | 400 `clock_skew`, with `time` |
| accepting would remember more request IDs than the window's bound | 503 `tunnel_busy` |

A refusal records nothing. The router's clock serves the `clock_skew` rule
only, so holders share no counter but their clocks must agree within 120
seconds. After `clock_skew`, a holder keeps the offset between `time` and its
own clock and adds it to later timestamps, until a request stamped with it
gets `request_expired`. The window moves only when
the router accepts a request stamped later, not as time passes.

**Envelopes.** The entire request is sealed — method, path, headers, and
body — so a TLS-terminating proxy in front of the LB sees only ciphertext on
the wire (not even the path or `Authorization` header; inside the router's TEE,
plain request fields are decrypted for forwarding). The tunnel hides content,
not shape: request lengths, response frame lengths (one per backend write, so
roughly one per streamed token), timing, and the session or key ID are visible
to the TLS terminator and the network. Padding is planned. The request
plaintext and frame 0 of the response are each one definite-length CBOR
(RFC 8949) map with text keys, none repeated. Both ends refuse a map that
breaks this or carries a listed member of another CBOR type, and ignore unknown
members. Headers ride as an ordered array of `[name, value]` text pairs, so
duplicate fields (`Set-Cookie`) and field order survive the tunnel.

| Envelope | Member | CBOR type |
|---|---|---|
| request | `method`, `path` | text string |
| request | `headers` | array of `[name, value]` text pairs; absent when empty |
| request | `body` | byte string; absent when empty |
| request | `expect_route` | optional array of 1 to 8 byte strings of 32 bytes |
| request | `expect_router` | optional array of 1 to 8 byte strings |
| response head | `status` | unsigned integer |
| response head | `headers` | array of `[name, value]` text pairs; absent means empty |

```cbor
// request (frame 0 of the request)
{ "method": "POST", "path": "/v1/chat",
  "headers": [["host", "api.example"], ["cookie", "a=1"], ["cookie", "b=2"]],
  "body": h'<raw request body>' }

// response head (frame 0 of the response); the body follows in raw frames
{ "status": 200, "headers": [["set-cookie", "a=1"], ["set-cookie", "b=2"]] }
```

`expect_route` and `expect_router` name the route digests and router
(allowlist) digests the request may be routed under, in place of those the
handshake bound; an empty router digest names the empty digest. They let a
holder keep a session across a route manifest or allowlist change it has
verified. Only a following session uses them: the router refuses a strict
session's request that names any (sealed 400 `channel_error`) and never routes
it with them dropped, so a strict `Session` or `Holder` refuses `expect`
(`invalid_request`) before sealing. `Session.fetch` validates them before sealing (`invalid_request`).

**Refusals.** Once a request authenticates, the router refuses it with a
sealed response: one final frame 0 with `status` and `error`, and no
`headers`. A frame 0 with `error` that is not final, that has `headers`, or
whose `error` is empty, is malformed. The codes:

| Status | `error` | Members | Meaning |
|---|---|---|---|
| 400 | `channel_error` | | the plaintext is not a well-formed envelope, names digests on a strict session, or is a key request that does not name both a route digest and a router digest |
| 401 | `channel_error` | | the session is retired, or the router key's replica stopped |
| 400 | `request_replayed` | | an earlier copy of this request was accepted; its response is lost |
| 400 | `request_expired` | | the timestamp is behind the replay window; says nothing about an earlier copy |
| 400 | `clock_skew` | `time`: the router's clock, Unix seconds | the timestamp is ahead of the router's clock |
| 503 | `tunnel_busy` | | the replay window (the session's or the router key's) or the router's budget is full |
| 503 | `route_digest_changed` | `route_digest`: 32 bytes | another route manifest is applied; a following session stays, a strict one has ended, a key request ends nothing |
| 503 | `router_digest_changed` | `ta_cert_pem`: the mesh leaf and CA | the router's leaf renewed under another allowlist digest; a following session stays, a strict one has ended, a key request ends nothing |

A code's members are required: `time` is an unsigned integer, `route_digest`
a 32-byte byte string and `ta_cert_pem` a non-empty text string. A refusal
that lacks a member its code requires, or carries one of these members with
another type, is malformed.

`Session.fetch` surfaces a refusal as `channel_error` with
`details.sealed: true`, `details.status`, `details.code` and, by code,
`details.time`, `details.routeDigest` or `details.taCertPem`.

The router routes a tunnelled request by the `Host` header sealed in the
envelope, never by the outer request's host. The envelope MUST carry exactly
one `Host` (matched case-insensitively), or the router answers 400. `path`
MUST be in origin form (start with `/`); any other target matches no route
and gets 404. The tunnel carries no protocol upgrade, so the router also
answers 400 to a sealed `Upgrade` header. `Session.fetch` adds `Host` from the
base URL's host (with the port when non-default) when the caller sends none,
and throws `invalid_request` before sealing on a second `Host`, an `Upgrade`
header, or a path not starting with `/`. It also refuses an empty `Host`; that
check is client-side only: the router counts `Host` fields, so an empty value
passes, matches no manifest host, and gets 404.

**Session lifetime.** The session (and its request secret) is established once —
one attest-pq round trip — and reused for every subsequent tunnel request; no
per-request re-attestation. Two independent limits retire it, and the bundle
states both:

- **Idle TTL** (`session_idle_ttl`), refreshed on use. Only the router
  enforces it; `Session.idleTtlSeconds` exposes it for scheduling, and is
  undefined when the bundle states no positive integer.
- **Absolute max age** (`session_max_age`, default 5 hours), never
  refreshed: however busy a session is, its keys retire this long after
  establishment. Without it, whoever keeps requests flowing could keep one
  request secret alive indefinitely.

A tunnel request on an unknown or expired session returns HTTP 401
`channel_error`, upon which the client establishes a fresh session.

A holder drops its reference to the non-extractable request key and overwrites
the byte arrays it owns (`exporter` and any shareable secret on `Session`) when
it is closed, when the session ended (below), and no later than the session's
maximum age after it received the session; for the client that ran the
handshake, that period starts at the handshake. The maximum age is the bundle's
`session_max_age` when it is shorter than 5 hours, else 5 hours
(`Session.maxAgeSeconds`); a client also uses 5 hours when the value is absent
or is not a positive integer. Since the value is outside the transcript, it may
only shorten the default, which bounds what a forged one can do, and the router
retires the session on its own limit. The deadline is enforced on use: past it,
a request fails without being sent. A client connected with `shareable: true`
also overwrites its raw request secret and exporter at the deadline. A response
whose key is already derived may complete.

**Shared sessions.** The client that ran the handshake may hand the session
to other holders. Only that client holds the exporter, the X-Wing shared
secret and the decapsulation key, and it never shares them; a holder gets the
session ID, the request secret, the handshake time and the bundle's
lifetimes, as this JSON object
(`Session.share()` writes it, `openHolder` of
`@confidential.ai/c8s-verify/holder` reads it):

```json
{ "version": 1, "sessionId": "<b64url, 16 bytes>",
  "requestSecret": "<b64url, 32 bytes>", "establishedAt": 1800000000,
  "maxAgeSeconds": 18000, "idleTtlSeconds": 300, "followDigests": true }
```

Both strings are unpadded canonical base64url; `establishedAt` is whole Unix
seconds, and `maxAgeSeconds` and `idleTtlSeconds` are positive whole seconds.
`maxAgeSeconds` is the maximum age the sharing client applied;
`idleTtlSeconds` is present when the bundle stated it. `followDigests` is
`true` for a following session and absent for a strict one; a reader takes
an object without it as strict and refuses a value that is not a boolean.
All three are optional for a reader, which refuses any other field, length or
version. The
client keeps the raw request secret only when connected with
`shareable: true`, and overwrites it when the session ends.

`openHolder` returns a `Holder`. Its `fetch`, `prepare`, `expect`, `ended`
and `close` behave as on a `Session`, without route admission; it has no
exporter. `sessionId`, `maxAgeSeconds`, `idleTtlSeconds` and `followDigests`
expose the session ID, its lifetimes and its kind.

- **Who may hold what.** A holder runs no attestation: it relies on the
  verdict of the party that shared the session. Every holder can read and
  forge all of the session's traffic, including other holders'.
- **Erasure deadline.** A holder's deadline is the maximum age after
  `establishedAt`, and never later than the maximum age after it received the
  session. The maximum age is the smallest of the object's `maxAgeSeconds`,
  the holder's `maxAgeSeconds` option and 5 hours, the client's cap.
  `openHolder` refuses a session past it.
- **Digest changes.** A holder of a following session names verified digests
  in `expect_route` and `expect_router` as the client does, and never a
  digest nobody verified. A holder of a strict session names none, and its
  first sealed digest refusal ends it. Verifying them needs the full client:
  `routerDigest(taCertPem, meshCaPem)` of the main entry point checks a
  `router_digest_changed` leaf against the mesh CA the handshake trusted and
  returns its allowlist digest, which must still be one the policy accepts
  (an empty digest names an unstamped leaf), and a route digest is checked
  against the route manifest the operator signed.
- **Stop on error.** Each holder applies the stop rule of
  [Failure handling](#failure-handling) on its own: closing one holder leaves
  the others live, and each learns that the router ended the session from its
  own next request.
- **Clocks.** Holders share no counter, so the replay window runs on their
  timestamps: their clocks must agree within 120 seconds. `openHolder` refuses
  an `establishedAt` more than 120 seconds ahead of its clock.

**Termination and forwarding.** The router's `c8s ta-attest` sidecar opens the
request inside the TEE. It forwards the HTTP request according to the applied
route manifest and seals the backend response back to the client. The browser's
encrypted channel ends at the router. The manifest determines how the router
authenticates its backend.

### Router key

A shared session hands its request secret to every holder, so a store that
feeds stateless senders a session gives whoever reads it all of the session's
traffic. A router key lets the store hold only public values.

Each router replica generates an X-Wing key pair when it starts. The key ID is
16 bytes and never equals a session ID. The decapsulation key stays in the
replica's memory and lasts until the replica restarts; nothing else replaces
it.

**Verifying the key.** A client asks with `"router_key": true` and the bundle
carries `router_key`. The client reads the member once, checks its sizes, and
appends its key ID and encapsulation key to the transcript (see
[Report-data and mesh-identity binding](#report-data-and-mesh-identity-binding)),
so the hardware report data commits the key. A key other than the one the
router committed fails with `report_data_mismatch`, and the client refuses the
key when report data was not matched (`requireFreshness: false`). The key
statement is

```
SHA-384( LP("c8s/router-key/v1") || LP(key_id) || LP(xwing_ek) || LP(transcript_hash) )
```

where `LP(x)` is `be32(len(x)) || x` and `transcript_hash` is the handshake's
48-byte transcript hash. After every check of the bundle passes, the client
recomputes the statement from the transcript it verified, and verifies `proof`
(ECDSA over SHA-384, DER as in `identity_proof`) with the mesh leaf it verified
`identity_proof` with. A missing or malformed member, or a proof that does not
verify, is `key_binding`. A client uses `router_key` only when it asked for
one, and ignores one it did not ask for.

This is a wire change: a client and a router disagree on the transcript when
only one of them commits the key, so a handshake that asks for the router key
fails between versions on either side. Handshakes without `router_key` are
unaffected.

**Key record.** The client publishes what it verified as this JSON object
(`Session.keyRecord()` writes it, `openSender` reads it). `keyRecord()`
requires the handshake to have pinned `workloadName`, so the record names the
router workload's key; `{ allowUnpinnedWorkload: true }` publishes the key of
whichever mesh member answered.

```json
{ "version": 1, "keyId": "<b64url, 16 bytes>", "xwingEk": "<b64url, 1216 bytes>",
  "routeDigests": ["<64 hex>"], "routerDigests": ["<64 hex, or empty>"],
  "expiresAt": 1800003600, "signature": "<b64url, 64 bytes, optional>" }
```

Both strings are unpadded canonical base64url. `routeDigests` holds 1 to 8
distinct 32-byte digests, and `routerDigests` 1 to 8 digests of 32 bytes or
empty (an unstamped leaf). `expiresAt` is whole Unix seconds. A reader refuses
any other field, length or version. The bundle's lifetimes bind nothing here
and the router enforces no lifetime on its key, so the client sets the expiry,
one hour after the handshake by default and at most. A reader refuses a record
that expires more than one hour plus 120 seconds after its clock, or whose
clock is not a finite number (`key_record_denied`).

The record holds no secret, but its store needs integrity: a party that can
change a record can put its own key in it, then read and answer the senders'
requests. Without a record key, every writer of the store is trusted. With
one, the verifier signs the record with Ed25519 and a sender configured with
the public key refuses a record that is unsigned or whose signature does not
verify, before sealing any request (`key_record_denied`). The signature covers

```
LP("c8s/key-record/v1") || LP(be32(version)) || LP(key_id) || LP(xwing_ek)
  || LP(be32(n) || LP(route_digest_1) || ... || LP(route_digest_n))
  || LP(be32(m) || LP(router_digest_1) || ... || LP(router_digest_m))
  || LP(be64(expires_at))
```

over the decoded bytes, digests in record order, so every field is under the
signature. A store writer without the signing key can still delete a record
or put back an older signed one until it expires. A reader that does not
require a signature ignores one; a reader
that predates the field refuses a signed record as having an unknown field.

**Key requests.** A sender seals each request to the key with a fresh X-Wing
encapsulation:

```
request_secret = HKDF(ss, salt = key_id || ct, info = "c8s-verify/v2/request-key")
exporter       = HKDF(ss, salt = key_id || ct, info = "c8s-verify/v1/exporter")
body           = ct(1120) || request_id(16) || be64(timestamp) || ciphertext
```

From there a key request is a session's request with the key ID in place of
the session ID: in `X-C8s-Session`, in the keys and in the AADs. Its response
and refusals are a session's. Its envelope names both `expect_route` and
`expect_router`, the digests of the record it was sealed under, or the router
refuses it (sealed 400 `channel_error`). The sender drops the shared secret
once it derived the request secret, and the request secret once the response
ended. A prepared request keeps its secret while a resend can still be
answered; `Sender` drops a stale one at its next request or when closed.
A request over 8 MiB, ciphertext included, fails with `invalid_request` before
sending.

The router checks a key request as a session's, except:

- One replay window serves every sender of the key. It keys on the first 16
  bytes of `SHA-256(ct || request_id)`, so copying another sender's request ID
  gets nobody refused. It also refuses with `request_expired` a timestamp 120
  seconds or more behind the router's clock: senders' clocks must agree with
  the router's.
- Anyone can send key requests and fill the window; that costs liveness
  (`tunnel_busy`), never a replay.
- The router routes a key request only when its applied route digest and its
  router digest are among those named. A digest refusal ends nothing: a sender
  names the new digest only once a client verified it and published a record
  that holds it.
- The backend gets the exporter of the request's own encapsulation in
  `X-C8s-Exporter`.
- When the key's replica has stopped, the request gets 401 `channel_error`.
  The sender stops, and a client attests again and publishes a new record.
  Anyone on the path can forge that 401, so a publisher replaces a record
  only once a new handshake succeeds, and never deletes one on a 401.

**Costs.** A party that obtains a session's request secret reads at most
`session_max_age` of its traffic. A party that obtains a router key's
decapsulation key reads every key request and response sealed to it since the
replica started that it recorded. A client that runs the handshake itself,
such as a browser, keeps a session. The router learns nothing about who sent a
key request, so a backend authenticates its callers itself, for example with a
credential inside the sealed request.

## Failure handling

A non-200 response from the tunnel endpoint is not authenticated: it is an
availability signal. The router answers with its JSON error envelope
(`{"error": "<code>", "message": "..."}`) when it cannot seal: an unknown
session (401 `channel_error`), a body over 8 MiB (413), a request that fails
authentication (400 `channel_error`, also what a router on an earlier record
layer answers), or no tunnel budget (503 `tunnel_busy`). nginx answers some
errors itself (413, 429, 5xx pages). `Session.fetch` stops reading the body
once it holds 4 KiB, parses only that prefix, and fails with `channel_error`,
`details.sealed: false`, `details.status` and, for the envelope,
`details.code`.

A holder MUST stop using a session that answers 401 `channel_error`, sealed
or not, and a strict session that answers a sealed `route_digest_changed` or
`router_digest_changed`, which the router ended with that refusal: it marks
the session ended, drops its reference to the non-extractable request key and
overwrites the byte arrays it owns, and fails later requests without sending
them (`details.ended` names the code), so a strict session's digest refusal is
not repeatable on it: connect again. Every other refusal leaves the session
live, including a following session's digest refusals: after
`route_digest_changed` or `router_digest_changed`, verify the new digest and
name it in `expect_route` or `expect_router`, or connect again. An unsealed
digest refusal ends neither kind. A sender of key requests stops the same way
on 401 `channel_error`, and no digest refusal ends it.

What a holder may conclude about a request it sent:

- An unsealed answer says nothing about whether the router accepted the
  request: anyone on the path can forge it.
- To repeat a request that must not run twice, send the same sealed bytes
  again (`Session.prepare`, then `send()`), never a request sealed anew: the
  router runs one request ID at most once.
- `request_replayed` means an earlier copy was accepted and its response is
  lost. Accepted is not run: a copy refused for a digest was accepted too.
- `request_expired` says nothing about an earlier copy.
- A response that arrives after the session ended is not opened, but the
  router may have run the request: it fails with `channel_error`,
  `details.ended` and `details.sent: true`. A request that fails before it is
  sent carries `details.ended` alone.
- After a sealed digest refusal the router recorded the request and will not
  route it, so sealing it again is safe: on the same following session, or on
  a new session after a strict one ended.
- A sealed `clock_skew` or `tunnel_busy` refusal records nothing: a copy of
  the same bytes held on the path can still be accepted later, until the
  session accepts a request stamped 120 seconds or more after it or ends. A
  copy refused with `clock_skew` becomes acceptable once the router's clock
  catches up with its timestamp. Seal the
  request again only when it may run twice; otherwise send the same prepared
  request again later. `Session.fetch` with `repeatable: true` seals it again
  once after `clock_skew`; without it, the error reaches the caller.

The client MUST fail closed. Typed errors (mirroring c8s error codes) include:
`invalid_request`, `nonce_mismatch`, `verification_failed` (signature/chain/JsError),
`report_data_mismatch`, `measurement_denied`, `measurement_incomplete` (TDX
policy without the platform-complete mrtd+rtmr1+rtmr2 image tuple or both
manual image registers, unless `allowIncompleteTdxImage: true` is set), `rtmr_denied` (an RTMR[1]/RTMR[2] image-tuple register differs from the
pin, or the claims carry no comparable value), `rtmr3_denied` (RTMR[3] equals
neither the pin nor the pin extended by a prefix of `measured_policies`, that
list is malformed, or RTMR[3] is not the `rtmr3Binding` pin's), `invalid_cert` /
`cert_chain` (mesh leaf does not chain to the selected CA or is expired),
`identity_binding` (including a missing or malformed `route_digest`),
`key_binding` (a key exchange value of the wrong size or not echoed, a
low-order X25519 value, or a failed X-Wing operation, whose error is the
`cause`), and `route_denied` (the bound route digest is not in the
`routeDigests` pin set, or is not the operator-signed published manifest's).
With `routeOperatorKeys`, `route_manifest_unavailable` (the publication fetch
failed or returned a status other than 200), `route_manifest_invalid` (the body
exceeds 4 MiB or is not a well-formed envelope) and `route_manifest_denied` (the envelope does
not verify, or the floor refuses the attested manifest)
abort the connection, and `Session.fetch` throws `route_unmatched`.

The workload policy adds `workload_not_attested` (no stamp while a
workload/allowlist pin is set), `workload_invalid` (malformed or duplicated
stamp), `workload_denied` (stamped name differs from the pin),
`workload_unresolved` (stamped name absent from the held document) and
`allowlist_denied` (stamped digest differs from the held canonical bytes).
Pins that mirror `c8s verify` add `policy_history_absent`,
`policy_history_not_pinned` (see the measured policies above),
`policy_history_unproven` (the client refused a `partial` verdict because
`allowPartial` was not set),
`init_data_denied` (the evidence commits another init-data digest: HOST_DATA
on SNP, MRCONFIGID on TDX) and
`sandbox_denied` (the leaf names another sandbox, none, or a malformed one).
The hardware verifier adds `tcb_denied` (a TCB below `minTcb`, or a TDX TCB
status outside `tdxTcbStatuses`), `collateral_denied` (a revoked certificate in the VEK or PCK chain,
or expired or below-floor collateral) and `collateral_required` (collateral
the verifier needs was not supplied); a rejection by its policy carries
`details.failures` and `details.result` (see the WASM verifier I/O).
`_denied` means a check ran and failed; `_not_attested` means the leaf never
carried the stamp, which is a lifecycle state rather than an attack.

Any failure aborts before the over-encryption channel is established. The policy
rejects an empty measurement allowlist, the absence of both anchors (a mesh-CA
pin and pinned allowlist bytes), `requireFreshness: false` on `C8sClient` (or
without a mesh-CA pin on offline `verifyAttestation`), `at` on live
`connect()`, or any version other than `c8s/attest-pq/v1` — including
`c8s/attest-lb/v1` (verified by `verifyAttestLB` instead) and the retired
`c8s-verify/v1`. Freshness enforcement defaults to true. The recorded-evidence
demo calls offline `verifyAttestation` with a pinned `meshCaPem` and
`requireFreshness: false`. The client verifies the mesh leaf’s signature over
the new transcript hash and uses that hash as the HKDF salt. The recorded
hardware report predates the exchange, so the result carries a freshness
warning and `identityBound: false`. The encrypted echo demonstrates that the
two endpoints derived matching keys.

## Interoperability vectors

[`test-vectors/attest_pq_handshake_vectors.json`](test-vectors/attest_pq_handshake_vectors.json)
and [`test-vectors/tunnel_v2_vectors.json`](test-vectors/tunnel_v2_vectors.json)
are the normative cross-language golden vectors, shared verbatim with c8s
`pkg/overenc/testdata/` (regenerated there with `go test ./pkg/overenc -update`
after a deliberate contract change). Given the recorded X-Wing seed and
ciphertext, the handshake is deterministic; a conforming implementation MUST
reproduce the encapsulation key expanded from the seed, the decapsulated
shared secret, the identity transcript hash (committing `route_digest_hex`),
and the request secret and exporter byte for byte. Given fixed inputs, the
record layer is deterministic too: it MUST reproduce the request secret and
exporter, the request and response keys, the sealed request body for the
vector's request ID and timestamp, and the response body for the vector's
response ID, and open every response frame to its plaintext. The further
cases pin a head-only response, a body across a full frame, one sealed
refusal per member shape, a request carrying `expect_route` and
`expect_router`, a following session's request secret and one request and
response sealed under it, and inputs that MUST fail: a flipped `final` byte, swapped
frames and a trailing byte (framing or authentication), and envelopes that
repeat a key or mistype a member.
`test/vectors.test.ts` runs these checks here; `TestTunnelGoldenVectors` runs
them in Go.

[`test-vectors/route_v2_vectors.json`](test-vectors/route_v2_vectors.json) and
[`test-vectors/route_v2_edge_vectors.json`](test-vectors/route_v2_edge_vectors.json)
hold published envelopes, manifests, path normalizations and route selections
with the verdict of the c8s `pkg/routes` code; `test/routes.test.ts` requires
the same verdict for each.

The identity-transcript golden value for all-repeated-byte inputs is pinned
by `test/identity.test.ts` and Go's `TestIdentityTranscriptHashBindsEveryField`.
