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

1. The LB returns **raw TEE evidence** (AMD SEV-SNP or Intel TDX, bare metal or
   Azure vTPM-wrapped) whose hardware freshness anchor — `report_data` for the
   bare platforms, the vTPM quote's `extraData` for the Azure ones — binds the
   **complete key exchange** (the client's X-Wing encapsulation key and the
   LB's ciphertext), the session id, the client's nonce, the exact mesh leaf,
   and the issuing mesh CA.
2. The client verifies the evidence **directly in the browser** with the
   `attestation-rs` verifier compiled to WASM (bundled AMD ARK/ASK and Intel
   TDX roots, VCEK/DCAP collateral supplied inline — no network during
   verification).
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
the backend pods the LB talks to.

### Deriving the mesh CA: deployment-class vs specific-cluster

The mesh CA does not have to be pinned out of band. The identity proof commits
`mesh_ca_sha256`, and that commitment is folded into the hardware-bound identity
transcript and signed by the mesh leaf. With no pin, the client selects from the
served chain (`ta_cert_pem` blocks after the leaf) the certificate whose SHA-256
equals the commitment, and anchors the chain check to exactly that one. Selection
alone trusts nothing; the transcript verification that follows is what
authenticates the choice.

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

### `POST /.well-known/c8s/attest-pq`

The client-first attestation + key-exchange request, `application/json`:

```jsonc
{
  "nonce": "<b64url 32-byte fresh random challenge>",
  "xwing_ek": "<b64url 1216-byte X-Wing encapsulation key>"
}
```

Both fields are REQUIRED and exactly sized: the nonce MUST be 32 bytes and
`xwing_ek` MUST be 1216 bytes; anything else is refused with
`400 invalid_request` rather than truncated or padded. Both MUST be fresh per
request; the client MUST NOT reuse a nonce or a keypair across sessions. The
server bounds the request body (8 KiB).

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
`c8s/attest-lb/v1`), exists for **native clients only**: it binds the exact
outer TLS serving leaf into the hardware evidence and authorizes ordinary TLS
after per-handshake verification. Browsers cannot see peer certificates, so
`c8s-verify-js` neither implements it nor accepts its response shape — a bundle
whose `version` is not exactly `c8s/attest-pq/v1` is rejected even when its
evidence is otherwise valid.

#### Router version compatibility

C8s v0.109.0 changed the mesh certificate field from `cds_cert_pem` to
`ta_cert_pem` and the TA-issued TLS mode from `cds` to `ta`. Both
v0.108.0 and v0.109.0 use the `c8s/attest-pq/v1` binding identifier.
Given an otherwise valid v0.108.0 response, `verifyAttestation` rejects with
a `C8sVerifyError` whose code is `identity_binding` and whose message is
`attestation response omitted ta_cert_pem`. The v0.109.0 Go verifier reports
`parse ta_cert_pem: no CERTIFICATE blocks found`.

The [historical test captures](test/fixtures/c8s-verify-v1/) use the older
`c8s-verify/v1` envelope. Tests read them as recorded hardware evidence.

#### Response (`application/json`)

```jsonc
{
  "version": "c8s/attest-pq/v1",
  "platform": "snp",            // "snp" | "az-snp" | "az-tdx" | "tdx"
  "generation": "genoa",        // AMD gen for the bare-SNP WASM verifier (milan|genoa|turin); empty for the other platforms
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
  "measured_policies": ["sha256:<64 hex>"]            // optional, TDX: lines extended into RTMR[3], in order
}
```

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
shows bare `snp`; the vTPM (`az-snp`, `az-tdx`) and bare `tdx` shapes are
specified in their sections below. Everything outside `evidence` (and the
binding recomputation) is platform-independent.

The `version`, `ta_cert_pem`, `front_door_mode`, `xwing_ek`, `xwing_ct`,
`session_id`, `route_digest`, and `identity_proof` fields are mandatory. A
client MUST refuse a `route_digest` that is not exactly 64 lowercase hex
characters. A live client MUST check that `nonce`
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
replay. A client without an RTMR[3] pin ignores the field. In a cluster with
a policy log the lines are event lines of policy entries instead, replayed
from the image's register origin (see
[event line and register origin](#event-line-and-register-origin)); a
malformed list there fails with `journal_unmapped`.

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

transcript_hash = SHA-384(transcript)
report_data      = transcript_hash, then zero-padded from 48 to 64 bytes
```

The transcript commits **both key-exchange messages**: tampering with either
the client's encapsulation key or the server's ciphertext anywhere on the path
changes `transcript_hash` and therefore fails the hardware `report_data`
match, the proof-of-possession signature, and the key schedule (whose salt is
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

Then the connection is checked in this order:

| Step | Check | Error code |
|---|---|---|
| C1 | SHA-256 of the first manifest equals the transcript's `route_digest`. If not, the client fetches once more (F1–F6) and continues with that manifest. A first fetch that fails F1–F6 is final, as in `c8s verify`. | — |
| C2 | The re-fetched manifest's digest equals the transcript's `route_digest`. | `route_denied` |
| C3 | After the channel is derived, the manifest's revision is not below the client's floor. If it is, the whole connection is retried once, since a replica may lag behind; a second failure is final, with `details.reason` `below_floor`. | `route_manifest_denied` |
| C4 | A manifest at the floor's revision has the floor's digest. Not retried; `details.reason` `revision_conflict`. | `route_manifest_denied` |

An accepted manifest then raises the floor; rollback is decided by the floor
alone. A connection refused after admission leaves its router session unused
until the idle TTL retires it. `Session.fetch` refuses with `route_unmatched` a request whose sealed
`Host` and path the manifest routes to no backend, under the router's
matching rules (reserved router paths are not applied).

The transcript's `"c8s-verify/v1"` domain tag is the original protocol name and
is deliberately unchanged by the endpoint move (as are the HKDF info string and
tunnel AADs below): only the bundle's `version` field carries the endpoint
binding id `c8s/attest-pq/v1`.

The route digest field changed this layout in place, under the same binding id
and with no negotiation: a client and a router on different layouts fail
verification, and the channel fails to open, with no version error.

The 64-byte anchor is identical on every platform: SEV-SNP `report_data` and
the TDX TD-quote `report_data` both carry 64 bytes natively, and the Azure vTPM
platforms carry the same value in the TPM quote's `extraData` (see below).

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

#### `platform: "az-snp"` (Azure Confidential VM, vTPM)

Azure CVMs do not hand back a bare SNP report; the guest receives an **HCL report**
(the SNP report wrapped by the paravisor, with the vTPM AK public key in its runtime
data) plus a **vTPM quote**. The `evidence` object then has the attestation-rs
`AzSnpEvidence` shape (base64url fields):

```jsonc
"evidence": {
  "version": 1,
  "hcl_report": "<base64url HCL report: header + 1184-byte SNP report + runtime data>",
  "vcek":       "<base64url DER VCEK>",
  "tpm_quote": {
    "signature": "<hex RSA-2048 PKCS1v1.5 signature over message>",
    "message":   "<hex TPMS_ATTEST: magic, extraData(=freshness anchor), PCR digest, ...>",
    "pcrs":      ["<hex sha-256>", ... 24 entries]
  }
}
```

For az-snp the identity binding **moves out of the SNP `report_data` into the
vTPM quote's `extraData`**. The SNP `report_data` instead binds the AK to the TEE
(`report_data[..32] == SHA-256(runtime_data)`), and the quote, signed by that AK,
carries the session binding. The client computes the binding specified above and
passes it as `expected_report_data`; the verifier checks it against the quote's
`extraData`. A passing `report_data_match`
therefore proves the same freshness + key-binding property, now rooted in the AK
rather than the bare report. `generation` is auto-detected from the report CPUID and
is not required in the bundle for az-snp.

The `generation` field, the bare-SNP `evidence.attestation_report`/`cert_chain`
shape, and `platform: "az-snp"` are mutually exclusive with the bare-`snp` shape
above: a bundle is one or the other.

#### `platform: "az-tdx"` (Azure Confidential VM, Intel TDX)

Same vTPM construction as az-snp — the `evidence` object has the attestation-rs
`AzTdxEvidence` shape:

```jsonc
"evidence": {
  "version": 1,
  "hcl_report": "<base64url HCL report: header + TD report + runtime data>",
  "td_quote":   "<base64url TD quote from Azure IMDS>",
  "tpm_quote":  { "signature": "<hex>", "message": "<hex TPMS_ATTEST>", "pcrs": [ ... ] }
}
```

The identity binding lives in the vTPM quote's `extraData` exactly as for
az-snp: the client passes the computed binding as `expectedReportData` and the
verifier checks it against the quote `extraData` after binding the AK to the
TD (`td_report.report_data[..32] == SHA-256(runtime_data)`). `generation` is
not applicable and is empty.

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
identity) run only on collateral the caller supplies (`tdxCollateral`, see
the `verify_tdx` I/O below); without it `collateral_verified` is false.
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

## WASM verifier I/O (`attestation-rs` `verify_snp`)

```
verify_snp(evidenceJson: string, generation: "milan"|"genoa"|"turin",
           expectedReportData?: Uint8Array, minTcbJson?: string,
           crlDer?: Uint8Array) -> string (JSON) | throws
```

- **Throws** (JsError) if any enforced check fails: the VEK chain to the
  bundled AMD roots (ARK → ASK → VCEK, or ARK → ASVK → VLEK, auto-detected),
  the VEK validity period, the report signature, VMPL != 0 or debug policy,
  the VEK's chip-id/TCB certificate-extension cross-validation against the
  report, a reported TCB below the `minTcbJson` floor
  (`{ "bootloader": N, "tee": N, "snp": N, "microcode": N, "fmc"?: N }`), or
  — when `crlDer` is supplied — a CRL whose ARK signature, thisUpdate/
  nextUpdate freshness window, or revocation status rejects the VEK. These
  are the same endorsement and platform-security checks the native SNP
  verifier enforces; only VEK network fetching is out (the VEK is inline).
- On success returns:
  ```jsonc
  {
    "signature_valid": true,
    "platform": "snp",
    "report_version": 3,
    "report_data_match": true,        // bool, or null if no expected provided
    "collateral_verified": false,     // true iff a CRL was supplied and checked
    "claims": {
      "launch_digest": "<hex sha-384>",
      "report_data": "<hex 64 bytes>",
      "signed_data":  "<hex>",
      "init_data":    "<hex>",
      "tcb": { "type": "Snp", "bootloader": N, "tee": N, "snp": N, "microcode": N },
      "platform_data": { ... }
    }
  }
  ```

The JS policy layer treats verification as **passed** iff: `verify_snp` did not throw
(`signature_valid === true`), `report_data_match === true`, `platform` is acceptable, and
`claims.launch_digest` ∈ the caller's measurement allowlist (case-insensitive hex).

**Revocation collateral is caller-supplied.** The browser cannot reach AMD
KDS, so the CRL for the deployment's generation
(`https://kdsintf.amd.com/vcek/v1/<product>/crl`) is fetched or stapled by the
caller and passed as `snpCrl` in the JS policy. The bytes need no transport
trust — the verifier authenticates them against the bundled ARK and rejects
stale or future-dated lists — but *absence* is honest: without a CRL the
result carries `collateral_verified: false`, the JS layer surfaces
`collateralVerified: false` plus a warning, and `requireCollateral` turns
that into a `collateral_required` failure for production policy. A supplied
CRL that cannot be positively verified fails closed (`collateral_denied`),
never as "skipped". A minimum TCB floor (`minTcb`, from AMD security
bulletins) closes the remaining platform gap: measurement pinning alone
accepts a genuine, correctly-measured guest on unpatched firmware.

## WASM verifier I/O (`attestation-rs` `verify_az_snp`)

```
verify_az_snp(evidenceJson: string, expectedReportData?: Uint8Array,
              expectedInitDataHash?: Uint8Array, minTcbJson?: string,
              crlDer?: Uint8Array) -> string (JSON) | throws
```

Full Azure vTPM verification of an `AzSnpEvidence` object (above). Unlike `verify_snp`
it takes no `generation` (auto-detected) and verifies the vTPM quote in addition to the
hardware report:

1. TPM quote signature against the AK extracted from the HCL runtime data.
2. Quote `extraData` == `expectedReportData` (the freshness anchor).
3. PCR digest integrity, and optionally `expectedInitDataHash` bound to PCR[8].
4. AK-to-TEE binding: `snp.report_data[..32] == SHA-256(runtime_data)`.
5. VCEK chain to the bundled AMD roots, VCEK validity period, SNP report
   signature, VMPL/debug/TCB policy, and the optional `minTcbJson` floor.
6. When `crlDer` is supplied: the AMD KDS CRL's ARK signature and freshness,
   then the VCEK's revocation status (same semantics as `verify_snp`).

- **Throws** (JsError) if any check fails.
- On success returns the same shape as `verify_snp` with `platform: "az-snp"`;
  `collateral_verified` is true iff a CRL was supplied and checked, and
  `report_data_match` reflects the quote `extraData`, not the SNP report_data.

The JS policy layer applies the **same** pass/fail rule as for `verify_snp`.

## WASM verifier I/O (`attestation-rs` `verify_az_tdx`, `verify_tdx`)

```
verify_az_tdx(evidenceJson: string, expectedReportData?: Uint8Array,
              expectedInitDataHash?: Uint8Array) -> Promise<string (JSON)> | throws
verify_tdx(evidenceJson: string, expectedReportData?: Uint8Array,
           expectedInitDataHash?: Uint8Array, expectedRtmr3?: Uint8Array,
           collateralJson?: string) -> Promise<string (JSON)> | throws
```

`verify_az_tdx` mirrors `verify_az_snp` for an `AzTdxEvidence` object: full
vTPM quote verification with `extraData == expectedReportData` as the
freshness anchor, AK-to-TD binding, and TD-quote signature verification.
`verify_tdx` verifies a bare `TdxEvidence` TD quote (embedded PCK chain to the
bundled Intel root) and checks `expectedReportData` against the quote's
`report_data`. Both fail closed (throw) on a freshness mismatch, take no
`generation`, and surface the MRTD as `claims.launch_digest`.

`verify_az_tdx` always returns `collateral_verified: false`. `verify_tdx` does
too unless `collateralJson` carries Intel PCS v4 collateral:

```jsonc
{
  "tcb_info": "<body of GET /tdx/certification/v4/tcb?fmspc=…, verbatim>",
  "tcb_info_issuer_chain": "<PEM, TCB-Info-Issuer-Chain header, URL-decoded>",
  "qe_identity": "<body of GET /tdx/certification/v4/qe/identity, verbatim>",
  "qe_identity_issuer_chain": "<PEM, SGX-Enclave-Identity-Issuer-Chain header, URL-decoded>",
  "pck_crl": "<base64 DER or PEM PCK CRL of the PCK certificate's issuing CA>",
  "root_ca_crl": "<base64 DER or PEM Intel SGX Root CA CRL>",
  "at": 1791244800 // verification time, Unix seconds
}
```

The verifier requires Intel's signature on both JSON bodies, `id: "TDX"` and
the quote's FMSPC on the TCB Info, `id: "TD_QE"` on the QE Identity, both
CRLs signed by the quote's verified PCK chain, and the TCB Info, QE Identity
and both CRLs current at `at`; certificate validity (the PCK chain and both
issuer chains) is checked against the current time. It then checks PCK revocation and the QE identity and evaluates the TCB
status. On success `collateral_verified` is true and `tcb_status` is
`{ "tcb_status": "UpToDate" | …, "fmspc": "<hex>", "advisory_ids": [...] }`;
a collateral failure throws with a `TDX collateral:` prefix, and a `Revoked`
TCB always throws. The JS layer maps `tdxCollateral` and `at` to this input,
reports `tdxTcb`, and enforces `tdxTcbStatuses`.

The JS policy layer applies the **same** pass/fail rule as for `verify_snp`.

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
   decapsulates: `ss = X-Wing.Decaps(dk, xwing_ct)`. Decapsulation MUST use
   the draft's implicit rejection: an invalid ciphertext yields a
   non-matching secret, never an error, so the divergence surfaces as an AEAD
   failure on the first record rather than as a decapsulation oracle.
4. Both ends derive the key schedule with **HKDF-SHA256**, `ikm = ss`,
   `salt = transcript_hash` (48 bytes), one output per exact `info` string:

   | Output | `info` (exact ASCII) | Length |
   |---|---|---:|
   | `c2s_key` | `c8s-verify/v1/c2s-key` | 32 |
   | `s2c_key` | `c8s-verify/v1/s2c-key` | 32 |
   | `c2s_iv` | `c8s-verify/v1/c2s-iv` | 4 |
   | `s2c_iv` | `c8s-verify/v1/s2c-iv` | 4 |
   | `exporter` | `c8s-verify/v1/exporter` | 32 |

   `c2s_key`/`s2c_key` are AES-256-GCM keys (client-to-server /
   server-to-client); `c2s_iv`/`s2c_iv` are the per-direction nonce prefixes.

**Channel-binding exporter.** `exporter` is derived by both ends and never
sent on the wire; because the HKDF salt is the identity transcript hash, it is
bound to the attested identity and to this exact session. The LB forwards it
to the backend as the `X-C8s-Exporter` header (b64url, stripping any
client-supplied value first), so an application MAY bind bearer credentials to
it: a token bound to one channel's exporter is useless replayed over any other
channel.

## Over-encrypted application tunnel

All application traffic flows through a single endpoint, **`POST /.well-known/c8s/tunnel`**,
with header `X-C8s-Session: <session_id>` and `Content-Type: application/cbor`. The body
and the response are **CBOR** (RFC 8949), not JSON — so the body and the AES-GCM
ciphertext ride as raw byte strings with no base64 inflation. The body is one
AES-256-GCM record, a CBOR map with an unsigned sequence number and a
byte-string ciphertext:

```cbor
{ "seq": <uint ≥ 1>, "ct": h'<ciphertext+tag>' }
```

Record protection, for direction `dir` (`c2s` for requests, `s2c` for
responses) and sequence `seq`:

```
nonce = iv(dir)(4) || be64(seq)                 // deterministic 96-bit GCM nonce
AAD   = tag(dir) || session_id(16) || be64(seq)
        tag(c2s) = "c8s-verify/v1/tunnel-request"
        tag(s2c) = "c8s-verify/v1/tunnel-response"
ct    = AES-256-GCM-Seal(key(dir), nonce, plaintext, AAD)
```

The client allocates request sequences starting at 1, strictly increasing;
sequence 0 is invalid in both directions. **A response record MUST echo its
request's sequence**, and the client MUST reject a response whose sequence
does not equal the request it answers — this is what stops the untrusted
terminator crossing the responses of two concurrent requests. The server
enforces a 64-record sliding replay window over authenticated request
sequences: a duplicate, or a sequence 64 or more positions behind the highest
accepted one, is rejected. Clients SHOULD keep fewer than 64 requests
outstanding so reordered valid requests cannot fall outside the window. A
sequence MUST NOT be reused under one session's keys.

The **entire request** is sealed — method, path, headers, and body — so a
TLS-terminating proxy in front of the LB sees only ciphertext (not even the path or
`Authorization` header). The sealed plaintext is a CBOR envelope (`body` is a CBOR byte
string; absent/empty when there is no body). Headers ride as an ordered array of
`[name, value]` pair arrays, so duplicate fields (`Set-Cookie`) and field order
survive the tunnel:

```cbor
// request
{ "method": "POST", "path": "/v1/chat",
  "headers": [["host", "api.example"], ["cookie", "a=1"], ["cookie", "b=2"]],
  "body": h'<raw request body>' }

// response
{ "status": 200, "headers": [["set-cookie", "a=1"], ["set-cookie", "b=2"]],
  "body": h'<raw response body>' }
```

The router routes a tunnelled request by the `Host` header sealed in the
envelope, never by the outer request's host. The envelope MUST carry exactly
one `Host` (matched case-insensitively), or the router answers 400. `path`
MUST be in origin form (start with `/`); any other target matches no route
and gets 404. The tunnel carries one buffered response, so the router also
answers 400 to a sealed `Upgrade` header. `Session.fetch` adds `Host` from the
base URL's host (with the port when non-default) when the caller sends none,
and throws `invalid_request` before sealing on a second `Host`, an `Upgrade`
header, or a path not starting with `/`. It also refuses an empty `Host`; that
check is client-side only: the router counts `Host` fields, so an empty value
passes, matches no manifest host, and gets 404.

**Session lifetime.** The session (and its key schedule) is established once —
one attest-pq round trip — and reused for every subsequent tunnel record; no
per-request re-attestation. Two independent limits retire it:

- **Idle TTL** (`--session-ttl`, default 5 minutes), refreshed on use.
- **Absolute max age** (`--session-max-age`, default 5 hours), never
  refreshed: however busy a session is, its keys retire this long after
  establishment. Without it, whoever keeps records flowing could keep one
  key schedule alive indefinitely.

A tunnel request on an unknown or expired session returns HTTP 401
`channel_error`, upon which the client establishes a fresh session.

**Termination and forwarding.** The router's `c8s ta-attest` sidecar opens the
record inside the TEE. It forwards the HTTP request according to the applied
route manifest and seals the backend response back to the client. The browser's
encrypted channel ends at the router. The manifest determines how the router
authenticates its backend.

## Policy pin and policy log

A client MAY trust a cluster by one value, its **policy pin**, instead of the
pins the previous sections take out of band. The cluster then publishes its
policy log: every document a client relies on, signed by the cluster's policy
keys. The client derives the mesh CA, the node images, the RTMR[3] origin, the
allowlist and the routes from that log. No released C8s router serves the log
yet; this section specifies what the client implements and tests against
[`test-vectors/policy_log_vectors.json`](test-vectors/policy_log_vectors.json).

A client given a policy pin MUST refuse every other trust input
(`measurements`, `tdxImage`, `meshCaPem`, `allowlist`, `expectedRtmr3`,
`operatorPublicKeyPem`, `rtmrs`, `pinPolicies`, `allowPartial`, `initDataHash`,
`routeDigests`, `routeOperatorKeys`, `routeFloor`) and MUST NOT fall back to
them. It MUST require fresh evidence: a quote not bound to the connection
proves no current position.

### Policy pin

The pin is `<cluster>:<digest>`: the cluster name (an RFC 1123 label), a
colon, and the policy key set digest of the genesis policy keys in lowercase
hex:

```
digest = SHA-256("c8s-policy-key-set-v1" ‖ 0x00 ‖ F1 ‖ … ‖ Fn)
```

Each `Fi` is SHA-256 of one key's SubjectPublicKeyInfo DER (uncompressed
point), sorted bytewise with duplicates removed. Policy keys are ECDSA P-256.
`policyPin(cluster, pem)` computes the pin from a PEM bundle of the keys.

### `GET /.well-known/c8s/log?from=N`

No authentication, `Cache-Control: no-store`, 404 when the cluster has no
policy log. The response is one page:

```json
{"v":1,"cluster":"<name>","head":{"seq":11,"hash":"<64 hex>"},"entries":[{"body":"<base64>","sig":"<base64>"}]}
```

`entries` are in order from seq `N`, at least one when the log holds an entry
at or after `N`, at most 32. `head` is a hint: the client's verified head is
the last entry it verified. The client pages from `from=0` until a page is
empty or its last entry's seq equals its `head.seq`. It caps each page
(`maxLogPageBytes`, 4 MiB), the whole log (`maxLogBytes`, 64 MiB) and the
entry count (`maxLogEntries`, 4096); over a cap is `log_invalid`.

Pages and entry bodies are strict JSON: one UTF-8 value, no duplicate members,
no member outside those listed here, names compared exactly (a name that
differs only by case is unknown), no unpaired surrogate escapes, nothing after
the value. Base64 is standard, padded and canonical. `v` is the token `1`.

### Entries

`body` is the base64 of the exact entry bytes, at most 2 MiB:

| Member | Value |
|---|---|
| `v` | `1` |
| `cluster` | the pinned cluster name |
| `seq` | the entry's index, a decimal integer |
| `prev` | the hash of entry `seq − 1`, 64 zeros for the genesis |
| `type` | `genesis` (entry 0 only), a policy type (`policy`, `routes`, `accepted`, `nodes`, `policy-keys`) or an operator type (`operator-keys`, `member`, `secret`) |
| `manifest` | the cluster manifest; on policy entries only, where it is required |
| `payload` | the type's payload |

The entry hash is `SHA-256("c8s-cds-chain-entry-v1" ‖ 0x00 ‖ body)`. `sig` is
the base64 of a DER ECDSA signature over
`SHA-256("c8s-cds-chain-sign-v1" ‖ 0x00 ‖ body)`.

The genesis payload has `endpoints`, `members`, `operator_keys`, `ca_key` (one
PEM PUBLIC KEY, the mesh CA key) and `accepted` (the accepted Trust Authority
builds, a non-empty array of `{measurements, version}` strings), and MAY have
`evidence`. A cluster with a policy log has `policy_keys`, a PEM bundle of the
policy keys. The client checks operator entries and the genesis for linkage
only. It verifies each policy entry's signature under the policy keys in force
before it, and only those. Each policy type sets one document:

| Type | Payload | Document in force after it |
|---|---|---|
| `policy` | `{"allowlist": <object>}` | the allowlist: the exact bytes of the `allowlist` value in the body, never re-encoded |
| `routes` | `{"manifest": <base64>, "token"?: …}` | the route manifest: the decoded bytes |
| `nodes` | `{"nodes": <string>}` | the nodes document: the string's UTF-8 bytes |
| `accepted` | `{"accepted": [{measurements, version}, …]}` | the accepted builds |
| `policy-keys` | `{"keys": <PEM bundle>}` | the policy key set |

The `manifest` of a policy entry names the documents in force after it, and
the client MUST reject an entry whose manifest differs from the one it folds:

| Member | Value |
|---|---|
| `allowlist` | `sha256:<hex>` of the allowlist bytes, `""` before the first `policy` entry |
| `routes` | `sha256:<hex>` of the route manifest, `""` before the first `routes` entry |
| `nodes` | `sha256:<hex>` of the nodes document, `""` before the first `nodes` entry |
| `accepted` | `<seq>:<hash>` of the entry that set the accepted builds; an `accepted` entry names its own seq with 64 zeros |
| `policy_keys` | `sha256:<hex>` of the policy key set digest |

A log with no policy entry is `log_invalid`: the client relies on the genesis
only through a policy entry that follows it.

### Event line and register origin

A measured TDX node extends RTMR[3] once per policy entry it adopts, with the
entry's event line, the same way it extends a measured policy:

```
event line = "sha256:" ‖ hex(SHA-256("c8s-log-event/v1" ‖ 0x00 ‖ entry hash))
RTMR[3]   ← SHA-384(RTMR[3] ‖ SHA-384(event line))
```

The node reports the lines as `measured_policies`. Before its first runtime
extension, RTMR[3] holds the register origin of its image,
`SHA-384(0x00*48 ‖ SHA-384(launch file))`.

### Head stamp (`1.3.6.1.4.1.66378.1.12`)

The Trust Authority stamps each router leaf with its log head when it issued
the leaf: a non-critical extension, at most once, whose value is
`SEQUENCE { seq INTEGER, hash OCTET STRING (32) }` in minimal DER. A missing,
critical or malformed stamp is `stamp_unknown`.

### Node images

An image of a `nodes` document is eligible when it carries `launch_file`, and
neither `launch_file_field` nor `approver_key`; a TDX image also needs `mrtd`
and no `rtmr[3]`, a SEV-SNP image `measurement`. TDX evidence matches an image
when MRTD, RTMR[1] and RTMR[2] equal the image's `mrtd`, `rtmr[1]` and
`rtmr[2]`. SEV-SNP evidence matches when its measurement equals the image's
`measurement` and HOST_DATA equals SHA-256 of the image's launch file. Each
of these values is a hex string; an image that leaves one unpinned matches no
evidence.

### Client checks

The client checks in this order and fails closed with the code shown. L(h) is
the newest policy entry at or before entry h.

1. **Log.** Page and verify the log as above. A 404, any other status, a
   failed request or a log with no entry is `log_unavailable`. A genesis
   without `policy_keys` is `no_policy_role`, one whose key set digest is not
   the pin's `wrong_pin`. Anything else is `log_invalid`.
2. **Evidence.** Verify the attest-pq bundle as the previous sections define,
   on the platform the bundle declares (`tdx` or `snp`), with the mesh CA
   taken from the served chain. Any failure is `evidence_invalid`, with the
   check's own code in `details.code`.
3. **Mesh CA.** The CA's public key MUST equal the genesis `ca_key`
   (`wrong_ca`).
4. **Leaf.** `notAfter − notBefore` is at most 1 min and `notBefore` at most
   5 min after the client's clock (`leaf_invalid`). The head stamp `s` names
   an entry of the verified log at or after its first policy entry. On a miss
   the client fetches the log once more, then fails (`stamp_unknown`).
5. **Node image.** The evidence matches an eligible image of the `nodes`
   document in force at `s` (`node_image_denied`, also when none is in
   force).
6. **Position.** On TDX, the shortest prefix of `measured_policies` that
   replays from the matched image's register origin to RTMR[3] is the proven
   journal; no replay is `node_image_denied`, an empty journal
   `journal_empty`. Every proven line MUST be the event line of a policy entry,
   in strictly increasing seq (`journal_unmapped`). The position P is the
   entry of the last line. The image MUST also be in the `nodes` document in
   force at P (`node_image_denied`). SEV-SNP has no runtime register: the
   client fails with `position_unproven` unless the caller passed
   `allowUnprovenPosition`, and then takes P = L(s): the Trust Authority, not
   a register, vouches for it (`policyLog.proof` is `"trust-authority"`).
7. **Freshness.** P MUST be at or after L(s). On failure the client runs the
   handshake once more, then fails (`node_stale`).
8. **State.** The leaf's matched-workload stamp digest MUST equal
   `manifest.allowlist` of L(s); a leaf without that stamp fails too. The
   transcript's `route_digest` MUST equal `manifest.routes` of a policy entry
   from P to the verified head, inclusive (`state_mismatch`).
9. **Floor.** With `logFloor` `{seq, hash}`, the log MUST hold `hash` at
   `seq` and P MUST be at or after `seq` (`below_floor`). On success the floor
   becomes P; read it from `client.logFloor` or `onLogFloor` and persist it.

The result's `policyLog` carries the cluster, the verified head, the stamp,
P, its proof, the manifest P signed, and the matched image's name.
`session.policyLog` is the verified log: `documents(seq)` returns the
documents in force at any seq for an audit.

## Failure handling

The client MUST fail closed. Typed errors (mirroring c8s error codes) include:
`invalid_request`, `nonce_mismatch`, `verification_failed` (signature/chain/JsError),
`report_data_mismatch`, `measurement_denied`, `measurement_incomplete` (TDX
deployment-class verdict without the platform-complete mrtd+rtmr1+rtmr2 image
tuple), `rtmr_denied` (an RTMR[1]/RTMR[2] image-tuple register differs from the
pin, or the claims carry no comparable value), `rtmr3_denied` (RTMR[3] equals
neither the pin nor the pin extended by a prefix of `measured_policies`, or that
list is malformed), `invalid_cert` /
`cert_chain` (mesh leaf does not chain to the selected CA or is expired),
`identity_binding` (including a missing or malformed `route_digest`),
`key_binding`, and `route_denied` (the bound route digest is not in the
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
on SNP, MRCONFIGID on TDX, vTPM PCR[8] on the Azure platforms) and
`sandbox_denied` (the leaf names another sandbox, none, or a malformed one).
`_denied` means a check ran and failed; `_not_attested` means the leaf never
carried the stamp, which is a lifecycle state rather than an attack.
A policy-pinned client fails with the codes of the
[client checks](#client-checks): `log_unavailable`, `log_invalid`,
`no_policy_role`, `wrong_pin`, `evidence_invalid`, `wrong_ca`,
`leaf_invalid`, `stamp_unknown`, `node_image_denied`, `journal_empty`,
`journal_unmapped`, `node_stale`, `state_mismatch`, `below_floor` and
`position_unproven`.

Any failure aborts before the over-encryption channel is established. The policy
rejects an empty measurement allowlist, the absence of both anchors (a mesh-CA
pin and pinned allowlist bytes), or any version other than `c8s/attest-pq/v1` —
including `c8s/attest-lb/v1` and the retired `c8s-verify/v1`. Freshness
enforcement defaults to true. The recorded-evidence demo sets
`requireFreshness: false`. The client verifies the mesh leaf’s signature over
the new transcript hash and uses that hash as the HKDF salt. The recorded
hardware report predates the exchange, so the result carries a freshness
warning and `identityBound: false`. The encrypted echo demonstrates that the
two endpoints derived matching keys.

## Interoperability vectors

[`test-vectors/attest_pq_channel_vectors.json`](test-vectors/attest_pq_channel_vectors.json)
is the normative cross-language golden vector, shared verbatim with c8s
`pkg/overenc/testdata/` (regenerated there with `go test ./pkg/overenc -update`
after a deliberate contract change). Given the recorded X-Wing seed and
ciphertext, everything downstream is deterministic; a conforming
implementation MUST reproduce the encapsulation key expanded from the seed,
the decapsulated shared secret, the identity transcript hash (committing
`route_digest_hex`), every key-
schedule output (both keys, both IV prefixes, the exporter), and the sealed
request and response records byte for byte. `test/vectors.test.ts` runs this
check here; `TestChannelGoldenVectors` runs it in Go.

[`test-vectors/route_v2_vectors.json`](test-vectors/route_v2_vectors.json) and
[`test-vectors/route_v2_edge_vectors.json`](test-vectors/route_v2_edge_vectors.json)
hold published envelopes, manifests, path normalizations and route selections
with the verdict of the c8s `pkg/routes` code; `test/routes.test.ts` requires
the same verdict for each.

[`test-vectors/policy_log_vectors.json`](test-vectors/policy_log_vectors.json)
(format `c8s-policy-log-vectors/v1`) is copied byte for byte from c8s
`pkg/policylog/testdata/`. It holds a valid log as pages with every entry,
manifest and document in force, journals, an RTMR[3] replay, leaf, freshness,
state, floor and node image cases, and invalid logs with their codes;
`test/policylog.test.ts` requires the same result for each.

The identity-transcript golden value for all-repeated-byte inputs is pinned
by `test/identity.test.ts` and Go's `TestIdentityTranscriptHashBindsEveryField`.
