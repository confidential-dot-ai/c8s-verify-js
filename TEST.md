# Test the JavaScript client against a C8s router

The browser client establishes an attested session with the Go router's
`c8s ta-attest` sidecar, then sends application requests over the encrypted
tunnel. You can exercise the JavaScript client offline or test interoperability
against a deployed router.

## Offline demo

From a checkout of this repository, follow the [demo setup](README.md#demo)
to build the WASM verifier and browser assets. The JS mock serves the demo at
`http://localhost:8799`. Run `npm test` for the automated end-to-end suite,
including the [Go interoperability vectors](test/vectors.test.ts).

The mock returns recorded, hardware-signed SEV-SNP evidence from the Genoa
fixture. The mock serves AMD KDS's current Genoa CRL for the VEK check, or
offline the one recorded in `vendor/attestation-rs`, which is current until
2026-11-16. `npm run browser-check` serves the recorded CRL and pins the page
clock; the test suite pins the clock the same way for each recorded fixture
and its collateral. Its fixed report data cannot bind a fresh key exchange, so the demo
uses `requireFreshness: false`. Its `ta_cert_pem` contains the test router leaf
(`demo/fixtures/ta-leaf.crt`) followed by the test CA (`mesh-ca.crt`).
The client verifies the signature made with `ta-leaf.key` and uses the
transcript hash as the HKDF salt for the session secrets. Expect a freshness
warning and `identityBound: false` even when the encrypted echo succeeds.
The mock runs the router's end of the tunnel with its replay window, clock
rule and sealed refusals, and `POST /v1/stream` through the tunnel returns
three server-sent events, one frame each, 100 ms apart. Its bundle sets
`session_max_age` to 5 minutes. It derives the session kind the handshake
asks for and states it in the bundle; on a following session, a request whose
`expect.route` omits the demo's route digest gets a sealed
`route_digest_changed`.
The recorded hardware report provides no evidence for this session's keys.
Unit tests use `mesh-ca.key` to mint leaves with specific workload and sandbox
extensions.
To recreate the demo certificates and keys together, run `npm run gen-fixtures`.

## Live Go router

This example uses a deployed C8s router on a bare-metal SEV-SNP node.
The sidecar needs live attestation evidence, its TA-issued mesh identity, and a
current signed route manifest from the TA. Configure a GET route to a test
backend with a known response. Choose its hostname for `ROUTER_URL` and its
path for `ROUTE_PATH`. The router's HTTPS certificate must cover that hostname.

Install the dependencies with `npm ci` and build the verifier as described in
the [WASM setup](src/wasm/README.md). Obtain the router node's expected SNP
launch measurement, the cluster's mesh CA certificate, and the expected route
digest from the operator. The digest is the output of `c8s routes digest` on
the operator's route manifest. Download the current AMD KDS CRL for the
node's processor generation, for example
`curl -o crl.der https://kdsintf.amd.com/vcek/v1/Genoa/crl`.

For HTTPS, Node must trust the issuer of the router's serving certificate.
In `ta` mode, set `NODE_EXTRA_CA_CERTS` to the mesh CA file before starting
Node. In `acme` or `webpki` mode, use the trust roots for that HTTPS
certificate. The client's `meshCaPem` pin verifies the attested mesh identity
in every mode.

Set the URL, request path, three pins and the CRL for your deployment.

```sh
export ROUTER_URL=https://router.example.com
export ROUTE_PATH=/v1/echo
export SNP_MEASUREMENT='<96 hex digits>'
export MESH_CA_FILE=/path/to/operator/mesh-ca.pem
export ROUTE_DIGEST='<64 hex digits>'
export SNP_CRL_FILE=crl.der

node --import tsx --input-type=module <<'JS'
import { readFile } from "node:fs/promises";
import { createPinnedClient } from "./src/index.js";

const client = createPinnedClient({
  baseUrl: process.env.ROUTER_URL,
  platform: "snp",
  measurements: [process.env.SNP_MEASUREMENT],
  meshCaPem: await readFile(process.env.MESH_CA_FILE, "utf8"),
  routeDigests: [process.env.ROUTE_DIGEST],
  snpCrl: new Uint8Array(await readFile(process.env.SNP_CRL_FILE)),
});
const session = await client.connect();
console.log(session.attestation.measurement, session.attestation.routeDigest);
const response = await session.fetch(process.env.ROUTE_PATH);
console.log(response.status, await response.text());
JS
```

A successful `connect()` verifies the live session binding and the configured
pins. This example checks the router's route digest against `routeDigests`.
If both `routeDigests` and `routeOperatorKeys` are omitted, the client reports
the attested digest with `routePolicy: "unverified"`. Check the tunnel
response against the test backend's expected status and body.

## Troubleshoot route evidence on a real cluster

| Symptom | Cause / fix |
| --- | --- |
| `identity_binding` with `attestation response omitted ta_cert_pem` | Check the router version. A v0.108.0 router sends the chain in `cds_cert_pem`. Use a router with the [v0.109.0 wire format](PROTOCOL.md#router-version-compatibility). |
| `attestation endpoint returned HTTP 503` | The router has no fresh route manifest (`routes_unavailable` or `routes_stale`); check that the router can reach its TA (node-provided address or `--ta-url`) and has applied the signed route manifest. |
| `identity_binding` with `details.field` `route_digest`, or a failed proof-of-possession signature | Go and JS on different transcript layouts: both must bind the route digest. |
| `route_denied` | The router applied a manifest outside your `routeDigests` pin set, or other than the one it publishes even after a re-fetch; during a rollout, connect again. |
| `route_manifest_unavailable` with `details.status` 404 | Route publication is off on the router, or it has applied no manifest yet. |
| `route_manifest_invalid` | The publication body is not a `{"manifest", "token"}` envelope, or exceeds 4 MiB. |
| `channel_error` with `details.sealed` false and `details.status` 400 on every tunnel request | The router runs an earlier tunnel record layer; this client needs record layer v2 (C8s v0.141.0 or later) with timestamp-salted keys and sealed refusals. |
| `channel_error` with `details.code` `request_replayed` | The router already accepted this request ID: an earlier copy was accepted, which does not mean it ran, and its response is lost. |
| `channel_error` with `details.code` `request_expired` | The request's timestamp trails the newest the session accepted by 120 seconds or more; check the clocks of every holder of the session. |
| `channel_error` with `details.code` `clock_skew` | The request's timestamp leads the router's clock by more than 60 seconds; the session now uses the router's clock, so requests sealed afterwards go through. A prepared request keeps its timestamp until the router's clock catches up. |
| `channel_error` with `details.code` `tunnel_busy` | The session's replay window or the router's budget is full; back off and retry. |
| `channel_error` with `details.code` `route_digest_changed` or `router_digest_changed` | The router applied another route manifest or renewed its leaf under another allowlist. A strict session has ended: call `connect()` again. On a following session, verify the digest and set `session.expect`, or call `connect()` again. |
| `invalid_request` naming a strict session | The request or `session.expect` names digests on a strict session; connect with `{ followDigests: true }` to name them. |
| `key_binding` naming `follow_digests` | The bundle states another session kind than the handshake asked for: the router predates following sessions, or something on the path changed the request or the bundle. |
| `channel_error` with `details.ended` | The session ended (`closed`, `expired`, `channel_error` from a 401, or a strict session's digest refusal code); call `connect()` again. With `details.sent` true, the router may have run the request: repeat it only if it may run twice. |
| `route_unmatched` | The attested manifest routes no backend for the request's `Host` and path; connect again to attest the current manifest. |
| `route_manifest_denied` | With `details.reason` `below_floor`: a router replica still serves a revision below `routeFloor` (the client already retried once), or the manifest was rolled back. With `revision_conflict`: the accepted revision now has another digest. A message naming the alg means the token was signed with an algorithm that does not match your key's curve, which c8s accepts; re-sign it with the matching one. Otherwise the token does not verify under your `routeOperatorKeys` on the matching curve, its claims do not cover this manifest, or the manifest fails the `c8s.routes/v1` schema. |
| `collateral_required` | The verifier needs collateral you did not pass; `details.missing` lists the vendor URLs. Pass `snpCrl` for a `vcek` CRL URL, `snpVlekCrl` for a `vlek` one, or `tdxCollateral` for that FMSPC on `tdx` and `az-tdx`. |
| `collateral_denied` | `details.failures` names `crl_ok` (a revoked certificate in the VEK or PCK chain) or a `collateral …` piece past its nextUpdate (`collateral <name> not current`: no grace), or below the verifier's version floor; fetch fresh collateral. |
| `tcb_denied` on TDX | Intel grades the platform's TCB other than `UpToDate` (`details.status`); list the status in `tdxTcbStatuses` to accept it, unless it is `Revoked` or `NoMatchingLevel`, which no policy accepts. |
