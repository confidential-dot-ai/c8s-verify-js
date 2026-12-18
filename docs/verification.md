# Verification, pins, and policies

Reference for configuring trust in `createPublishedClient` and `createPinnedClient`: anchors, platform/image/register pins, revocation collateral, TCB policy, routes, policy history, matched-workload stamps, and verification errors.
See [PROTOCOL.md](../PROTOCOL.md) for wire formats and transcripts, and [TEST.md](../TEST.md) *(repo)* for error troubleshooting.

## Published trust

`createPublishedClient` verifies what a C8s router publishes — its Trust Authority (TA) chain at `/.well-known/c8s/log` and CA evidence at `/.well-known/c8s/ca-evidence` — and derives every other pin from them (matching `c8s verify --ta-images --operator-keys`).

```js
import { createPublishedClient } from "@confidential.ai/c8s-verify";

const client = createPublishedClient({
  baseUrl: "https://lb.example.com",
  taImages: taImagesJson,        // TDX measurements document naming accepted TA builds
  operatorKeys: operatorKeysPem, // required: genesis must be signed by one of these keys
  tdxCollateral,                 // Intel PCS v4 collateral for the router (and TA by default)
  // taCollateral: { tdxCollateral, tdxTcbStatuses }, // when the TA runs on another platform/FMSPC
});
const session = await client.connect();
```

- **Cluster identity and operator authority:** Published trust identifies a cluster by its operator key alone. Use one operator key per cluster: a key that signed two genesis entries makes those clusters interchangeable to a client. In published trust, the holder of an `operatorKeys` key chooses the node image, the allowlist, and the routes. To set your own pins, use pinned trust (`createPinnedClient`) instead. Because TA images are public, the chain's genesis must be signed by one of `operatorKeys` (a genesis that only lists your key, signed by another, is refused).
- **What each `connect()` verifies:** checks the genesis signature against `operatorKeys` before decoding anything in it, walks the chain from genesis, checks signatures and links, requires CA evidence naming the chain's cluster, genesis, and a held head, carrying exactly one CA certificate for the genesis mesh CA key, at most 30 minutes old, and verifying against an image in `taImages` (MRTD, RTMR[1], RTMR[2], optional launch file, and RTMR[3] = launch file). It then verifies the router with that CA as `meshCaPem`, the chain's node image as `tdxImage`, its launch binding as the RTMR[3] seed, its allowlist and route digest, and the TA seed plus all chain allowlists as `pinPolicies`. Passing derived options, `routeFloor`, or bad `operatorKeys` throws `invalid_request`; non-TDX `taImages` or multi-node-image chains throw `unsupported`; TA chain/CA-evidence failures, including a log page or CA evidence over its limit ([client limits](../PROTOCOL.md#client-limits)), throw `published_denied`; router checks throw their normal error codes.
- **Caching and refresh:** the client caches the verified chain and CA evidence, fetching only entries after the kept head (failing without replacing the chain if the log diverges). It re-verifies CA evidence at 20 minutes, or as soon as the chain changes its accepted Trust Authority builds, and refuses it past 30 minutes (local clock). On a route digest mismatch, it reads new entries once and re-checks the evidence.
- **Limits:** TDX-only; one FMSPC and PCK CA per client (build one client per platform, plus optional `taCollateral` when the TA runs on another platform); the chain must pin exactly one node image; allowlists are hashed as published (matching canonical digests when written by `c8s ta`); browsers need a publicly trusted TLS cert and CORS on `/.well-known/c8s/`.

## Pinned trust

`createPinnedClient` takes out-of-band pins: launch measurement(s) (`measurements` or `tdxImage`), revocation collateral, and at least one cluster identity anchor.

### Identity anchors

| Anchor | `attestation.trustClass` | Properties and caveats |
|---|---|---|
| `meshCaPem` | `"specific-cluster"` | Unique per cluster. A mesh CA pin names the cluster; it does not show that the CA key is held by an attested Trust Authority (published trust does). Rotates on reinstall or single-TA restart. Prefer **one** PEM block: multiple blocks are each trusted independently (useful only during CA rotation). |
| `allowlist` | `"deployment-class"` | Exact canonical bytes (e.g. from `GET /allowlist`; strings are UTF-8 encoded verbatim — never re-serialize JSON). Derives the mesh CA from the hardware-bound transcript and enforces the leaf's matched-workload stamp. Proves an instance of the measured deployment, not a specific cluster; refuses `requireFreshness: false` without `meshCaPem`. |
| `operatorPublicKeyPem` / `expectedRtmr3` (TDX) | *(with anchor above)* | Cluster-unique RTMR[3] seed (`SHA-384(0x00*48 ‖ SHA-384(operator PEM))`). Publishable in advance; survives reinstalls and image rebuilds. Rejected on SNP. |

Pinning `meshCaPem` + `allowlist` (and on TDX, RTMR[3]) is strictly stronger than any single anchor.

### Platform, image, and register pins

Supported `platform` tags: `"snp"` (default for `createPinnedClient`) and `"tdx"`.

| Option | `c8s verify` flag | Platforms | Checks and constraints |
|---|---|---|---|
| `measurements` | `--measurement` | All | Non-empty list of hex SHA-384 launch digests. On TDX covers TDVF (`MRTD`) only — fails with `measurement_incomplete` unless `allowIncompleteTdxImage: true` is set (which warns). Excludes `tdxImage`. |
| `tdxImage` | `--image-manifest` | TDX | Complete `{ mrtd, rtmr1, rtmr2 }` tuple (96 lowercase hex each; use `parseImageManifest(bytes)`). Replaces `measurements`; `mrtd` mismatch throws `measurement_denied`, `rtmr1`/`rtmr2` throws `rtmr_denied`. Rejected on SNP. |
| `generation` | — | `"snp"` only | Pins AMD generation `"milan" \| "genoa" \| "turin"` against both the report's VEK chain and declared generation (mismatched/missing declared generation always fails with `verification_failed`). Rejected on other platforms. |
| `expectedRtmr3` | — | TDX | 96-hex bare RTMR[3] seed; replays `measured_policies` (up to 256 entries; bad replay throws `rtmr3_denied`). Rejected on SNP. |
| `operatorPublicKeyPem` | `--operator-pkey` | TDX | Derives RTMR[3] seed from operator PEM. Requires `tdxImage`; excludes `expectedRtmr3`. |
| `rtmrs: { 1, 2, 3 }` | `--rtmr` | TDX | Manual register pins: `1`/`2` exclude `tdxImage`; `3` requires `tdxImage` (`1`/`2` do not stand in for `tdxImage`). |
| `rtmr3Binding` | — | TDX | Pins RTMR[3] as `attestation-go/runtimemeasure` binds it: `{ anchor \| anchorDigest }` (launch file bytes or SHA-384 hex) plus `extends` or guest `journal` (prefix match; exposed as `rtmr3Extends`; mismatch throws `rtmr3_denied`). Requires `tdxImage`; excludes other RTMR[3] pins. |
| `hostDataBinding` | — | `"snp"` only | Pins bare SEV-SNP `HOSTDATA` to SHA-256 of a launch file (`anchor` or `anchorDigest`). Mismatch throws `init_data_denied`; excludes `initDataHash`. |
| `initDataHash` | `--init-data` | All | Expected SHA-256 hex of init-data (`HOST_DATA` or `MRCONFIGID`). |
| `sandboxId` | `--sandbox-id` | All | Expected pod sandbox ID on the mesh leaf. Requires `meshCaPem`. |

Offline helpers matching `runtimemeasure`: `parseJournal`, `rtmr3Expected`, `hostData`, `launchFileDigest`, `canonicalDigest`.

## Revocation collateral and TCB policy

WASM does no network I/O and vendor endpoints omit CORS headers, so fetch collateral server-side or via a cache. Omitting it fails with `collateral_required` (`details.missing` lists vendor URLs).

- **`snpCrl`** (SEV-SNP VCEK): DER CRL from `https://kdsintf.amd.com/vcek/v1/<product>/crl`.
- **`snpVlekCrl`** (SEV-SNP VLEK): DER CRL from `https://kdsintf.amd.com/vlek/v1/<product>/crl` (VCEK CRL never answers for VLEK).
- **`tdxCollateral`** (`tdx`): Intel PCS v4 object `{ tcbInfo, tcbInfoIssuerChain, qeIdentity, qeIdentityIssuerChain, pckCrl, pckCrlIssuerChain, rootCaCrl }` (bodies verbatim as string/`Uint8Array`, issuer chain headers URL-decoded to PEM).

Revoked endorsement certs, collateral past `nextUpdate` (**0-day grace**, stricter than `attestation-rs`'s 7-day grace), or collateral below the verifier's version floor fail with `collateral_denied`. Non-vendor collateral fails with `verification_failed`. Collateral and vendor certs are always judged at the current clock (`at` applies only to the mesh certificate chain).

- **SEV-SNP `minTcb`:** optional `{ bootloader, tee, snp, microcode, fmc? }` SPL floor. Reported, committed, and launch TCB must each meet it (`tcb_denied`). Without it, unpatched firmware passes and the verdict carries a warning. Pin a generation-specific floor (`milan`, `genoa`, or `turin` — include `fmc` on Turin) from the latest AMD SEV-SNP security bulletin and AMD KDS TCB values for your deployment's processor generation, and raise the floor as AMD publishes firmware advisories.
- **TDX `tdxTcbStatuses`:** defaults to `["UpToDate"]`. `Revoked` and `NoMatchingLevel` are never accepted. Evaluated status is on `attestation.tdxTcb` (`{ status, fmspc, advisoryIds }`).

## Routes

`session.attestation.routeDigest` (64 lowercase hex, hardware-bound when `identityBound` is true) records the route manifest applied at session admission. With `createPinnedClient` and no route options, `routePolicy` is `"unverified"` and the verdict carries a warning (`createPublishedClient` sets `"pinned"`).

- **`routeDigests`:** pin one or more expected digests (`c8s routes digest`); pass old and new during rollouts. Mismatch throws `route_denied`. Excludes `routeOperatorKeys`.
- **`routeOperatorKeys`:** PEM bundle of operator ECDSA public keys (P-256, P-384, or P-521; excludes `routeDigests` and `taImages`). Requires `router.routePublication.enabled` and browser CORS on `/.well-known/c8s/routes` (enabled by default in the c8s chart via `router.cors.protocolEndpoints`). `connect()` fetches the manifest before the handshake, verifies the signature, matches its digest (retrying once on mismatch), sets `routePolicy: "operator-signed"` and `routeRevision`, and makes `session.fetch()` fail closed (`route_unmatched`) for unrouted requests.
  - **Rollback floor:** tracked in memory; persist `client.routeFloor` and pass it back as `routeFloor` across restarts. Older revisions retry once (for lagging replicas) then fail; conflicting digests at the same revision fail immediately (`route_manifest_denied`). Unreachable/disabled publication throws `route_manifest_unavailable`; malformed/oversized (>4 MiB) throws `route_manifest_invalid`.
  - **Standalone check:** `verifyPublishedRoutes(body, operatorKeysPem)` verifies signature and schema; digest matching and floor tracking are then yours.

## Policy history and matched workload

### Policy history (`pinPolicies`)

On TDX nodes that measure allowlists into RTMR[3] (`measured_policies`), pass `pinPolicies` (`sha256:<hex>` digests or raw `GET /allowlist` bytes) alongside `tdxImage` and an RTMR[3] pin (`expectedRtmr3`, `operatorPublicKeyPem`, or `rtmrs[3]`). Checking operator signatures (`c8s verify --trust-operator`) is not supported yet.

```js
import { createPinnedClient, parseImageManifest } from "@confidential.ai/c8s-verify";

const client = createPinnedClient({
  baseUrl: "https://lb.example.com",
  meshCaPem: pinnedMeshCaPem,
  platform: "tdx",
  tdxImage: parseImageManifest(imageManifestBytes),
  operatorPublicKeyPem,
  pinPolicies: [allowlistBytes, "sha256:<64 lowercase hex>"],
  tdxCollateral,
});
const session = await client.connect();
```

Every result carries `verdict` (`"verified"` or `"partial"` with gaps in `notProven`), which judges policy history only — other gaps (such as `requireFreshness: false` on offline `verifyAttestation`, missing SNP `minTcb`, unverified routes, or opted-in MRTD-only TDX) stay in `warnings` even when `verdict === "verified"`. `connect()` throws `policy_history_unproven` on `"partial"` unless `allowPartial: true`. Published trust requires the leaf's stamp to be the chain's current allowlist, and accepts any allowlist the operator-signed chain ever held in the node's measured history.

| Node and options | Result |
|---|---|
| No measured history, no `pinPolicies` | `verified` |
| Non-empty history, no `pinPolicies` | `partial` (with warning) |
| History + leaf stamp all pinned, `meshCaPem` set, live check | `verified` |
| Unpinned entry or unpinned leaf stamp | fails: `policy_history_not_pinned` |
| `pinPolicies` set, nothing replays | fails: `policy_history_absent` |
| Pinned, but unstamped leaf, no `meshCaPem`, or no nonce binding | `partial` |

### Matched-workload stamp

The TA stamps mesh leaves with X.509 extension `1.3.6.1.4.1.66378.1.5` (matched workload name, allowlist version, and SHA-256 of canonical allowlist bytes).

```js
import { createPinnedClient } from "@confidential.ai/c8s-verify";

// Exact canonical allowlist bytes obtained out of band (never re-serialize the JSON).
const allowlist = new Uint8Array(await (await fetch(allowlistUrl)).arrayBuffer());
const client = createPinnedClient({
  baseUrl: "https://lb.example.com",
  measurements: ["<expected hex launch digest>"],
  allowlist,
  workloadName: "sglang-kimi-k3", // optional: require this exact entry
  snpCrl,
});
const session = await client.connect();
console.log(session.attestation.trustClass, session.attestation.workload?.name);
```

Checks run after identity verification: stamp parses (absent → `workload_not_attested`, malformed → `workload_invalid`) → digest matches `allowlist` (`allowlist_denied`) → name matches `workloadName` (`workload_denied`) → name exists in `workloads` (`workload_unresolved`). An unstamped leaf is a normal pre-renewal state, but pinned clients fail closed on both absence and damage. Lower-level exports (`parseMatchedWorkload`, `parseAllowlist`, `resolveWorkload`, `allowlistDigestHex`, `OID_MATCHED_WORKLOAD`) must only be used on chain-verified leaves.

## Verification order and errors

Order in `connect()`: nonce + `xwing_ek` echo → version `c8s/attest-pq/v1` → leaf chains to pinned/derived mesh CA → WASM hardware check (signature, cert chain, collateral, measurement, registers/bindings, TCB, `report_data`) → ECDSA leaf proof of possession → `routeDigests` → matched-workload stamp → `routeOperatorKeys` published manifest. The same transcript is the HKDF context.

Verification is fail-closed: any failure throws `C8sVerifyError` before a channel exists. `err.code` names the primary failure (`report_data_mismatch`, `measurement_denied`, `rtmr_denied`, `rtmr3_denied`, `init_data_denied`, `tcb_denied`, `collateral_denied`, …), `err.details.failures` lists every broken WASM rule, and `err.details.result` holds the full verifier verdict.
