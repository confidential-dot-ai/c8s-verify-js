// c8s-verify: public API.
//
// Verify a C8s router's TEE attestation and TA-issued mesh identity, then
// send requests over a post-quantum over-encrypted channel that
// terminates inside the LB's enclave — so a malicious TLS-terminating proxy in
// front of the LB cannot read or forge application traffic.
//
//   const client = createPinnedClient({ baseUrl, measurements: [...], meshCaPem, snpCrl });
//   const session = await client.connect();
//   console.log(session.attestation.measurement);
//   const res = await session.fetch("/v1/chat", { method: "POST", body: "..." });

import { generateNonce } from "./nonce.js"
import {
  copyList,
  readMinTcb,
  requireVerified,
  validateCollateralPolicy,
  validatePins,
  validatePlatform,
  validateRouteDigests,
  verifiersOf,
  verifyAttestationWith,
  verifyAttestLBWith,
  type AttestationBundle,
  type AttestationResult,
  type LBAttestationResult,
  type EvidenceResult,
  type SnpMinTcb,
  type VerifyPolicy,
} from "./verify.js"
import { deriveSession, generateXWingKeyPair, xwingDecapsulate } from "./keyagreement.js"
import {
  DEFAULT_PREFIX,
  SESSION_MAX_AGE_SECONDS,
  Tunnel,
  originHost,
  type PreparedRequest,
  type RequestInit,
  type TunnelResponse,
} from "./tunnel.js"
import type { Expect } from "./envelope.js"
import { SHARED_SESSION_VERSION, type SharedSession } from "./holder.js"
import { bytesToBase64Url } from "./base64.js"
import { C8sVerifyError, fail } from "./errors.js"
import type { TdxImage } from "./manifest.js"
import type { RtmrPins } from "./pins.js"
import type { BindingPin, Rtmr3Binding } from "./binding.js"
import type { TdxCollateral } from "./collateral.js"
import type { TdxTcbStatus } from "./tdx-tcb.js"
import { readMeasurements, type Measurements } from "./measurements.js"
import {
  derivePublishedPolicy,
  type PublishedCache,
  type PublishedFamily,
  type RouterCheck,
} from "./published.js"
import { snpFamily } from "./published-snp.js"
import { tdxFamily, type CollateralPolicy } from "./published-tdx.js"
import {
  MAX_ROUTE_PUBLICATION_BYTES,
  checkRouteFloor,
  importRouteOperatorKeys,
  parseRouteFloor,
  parseRouteOperatorKeys,
  readRouteFloor,
  verifySignedRoutes,
  type PublishedRoutes,
  type RouteFloor,
} from "./routes.js"

export { C8sVerifyError } from "./errors.js"
export type { C8sErrorCode } from "./errors.js"
export { BINDING_ATTEST_LB, BINDING_ATTEST_PQ, TRANSCRIPT_DOMAIN_TAG } from "./identity.js"
export type { MeshIdentityProof } from "./identity.js"
export {
  requireVerified,
  routerDigest,
  verifyAttestation,
  verifyAttestLB,
  verifyEvidence,
} from "./verify.js"
export {
  verifySnpEvidence,
  verifyAzureSnpEvidence,
  verifyTdxEvidence,
  verifyAzureTdxEvidence,
  type AzureSnpEvidence,
  type AzureTdxEvidence,
  type VerifySnpEvidenceOptions,
  type VerifyAzureSnpEvidenceOptions,
  type VerifyTdxEvidenceOptions,
} from "./evidence.js"
export type {
  VerifyPolicy,
  AttestationBundle,
  AttestationResult,
  AttestLBOptions,
  LBAttestationResult,
  EvidenceResult,
  VerifyEvidenceOptions,
  CertInfo,
  WorkloadInfo,
  SnpMinTcb,
  Verdict,
} from "./verify.js"
export { operatorSeed } from "./pins.js"
export {
  canonicalDigest,
  hostData,
  launchFileDigest,
  parseJournal,
  rtmr3Expected,
  MAX_EXTENDS,
} from "./binding.js"
export type { BindingPin, Rtmr3Binding } from "./binding.js"
export type { RtmrPins } from "./pins.js"
// The matched-workload stamp: parse the mesh leaf's .1.5 extension and the
// allowlist document it pins. verifyAttestation applies these automatically
// when the policy pins workloadName/allowlist; they are exported for callers
// that verify certificates through their own transport.
export {
  OID_MATCHED_WORKLOAD,
  parseMatchedWorkload,
  parseAllowlist,
  resolveWorkload,
  allowlistDigestHex,
} from "./workload.js"
export type { MatchedWorkload, AllowlistDocument, AllowlistWorkload } from "./workload.js"
// The TDX image pin: parse a published build-artifact manifest into the
// mrtd+rtmr1+rtmr2 tuple `tdxImage` enforces.
export { parseImageManifest } from "./manifest.js"
export type { TdxImage } from "./manifest.js"
export type { TdxCollateral } from "./collateral.js"
export type { CollateralPolicy } from "./published-tdx.js"
export type { TdxTcbResult, TdxTcbStatus } from "./tdx-tcb.js"
// Signed route manifests: verify a /.well-known/c8s/routes body yourself.
export { verifyPublishedRoutes } from "./routes.js"
export type { PublishedRoutes, RouteFloor } from "./routes.js"
export { decodePEM, decodeOnePEM, encodePEM } from "./pem.js"
export { generateNonce } from "./nonce.js"
export { initVerifier, collateralNeeded, evaluateEnvelope, verifyEnvelope } from "./wasm-loader.js"
export type { Evidence, SnpEvidence, AzSnpEvidence, AzTdxEvidence, TdxEvidence } from "./hcl.js"
export type { PreparedRequest, RequestInit, TunnelResponse } from "./tunnel.js"
export type { Expect } from "./envelope.js"
export type { SharedSession } from "./holder.js"

export interface C8sClientOptions {
  baseUrl: string
  /** Accepted launch digests (hex SHA-384). Required unless `tdxImage` is set; mutually exclusive with it. */
  measurements?: string[]
  platform?: string
  /**
   * SEV-SNP processor generation ("milan" | "genoa" | "turin"), pinned out of
   * band; `platform: "snp"` only. Optional: the verifier picks the VEK chain
   * from the report. See `VerifyPolicy.generation`.
   */
  generation?: string
  /** See `VerifyPolicy.requireFreshness`; false requires `meshCaPem` or `taImages`. */
  requireFreshness?: boolean
  /**
   * Mesh CA pinned out of band — the specific-cluster anchor. At least one of
   * `meshCaPem` and `allowlist` is required; both together is fine.
   *
   * Multiple PEM blocks mean *each block is independently trusted* as an
   * anchor: the identity proof selects whichever one it names. That is
   * occasionally what you want during a CA rotation, and a footgun the rest
   * of the time, so prefer a single block.
   */
  meshCaPem?: string
  /**
   * Exact canonical allowlist bytes, pinned out of band — the
   * deployment-class anchor. A string is UTF-8-encoded verbatim, never
   * parsed-and-reserialized. Requires the mesh leaf's matched-workload stamp
   * to commit SHA-256 of exactly these bytes and resolves the stamped name in
   * the document; the mesh CA is then derived from the identity transcript's
   * commitment instead of pinned (`attestation.trustClass` reports which
   * verdict you got).
   */
  allowlist?: Uint8Array | string
  /**
   * Expected matched-workload name on the mesh leaf. Optional; enforced
   * against the CA-vouched stamp after the chain check, which either anchor
   * provides.
   */
  workloadName?: string
  at?: Date
  fetch?: typeof fetch
  /** The session clock, in Unix seconds: request timestamps and the erasure deadline. */
  now?: () => number
  wellKnownPrefix?: string
  /**
   * Expected TDX RTMR[3] (96 hex chars), pinned out of band. Optional but
   * strongly recommended: `measurements` proves the node runs the audited
   * build, not that it is *your* node — the images are reproducible, so anyone
   * can stand up an instance with the same launch digest. RTMR[3] carries the
   * operator key bound at launch, which is unique to a deployment and, unlike
   * `meshCaPem`, survives reinstalls and image rebuilds. Pin the bare
   * operator-key seed: a node that measures its allowlist policies is
   * accepted when its reported list replays from it and `pinPolicies` (or
   * `allowPartial`) covers the history. Requires a TDX platform.
   */
  expectedRtmr3?: string
  /**
   * The operator public key PEM, verbatim; pins RTMR[3] to its seed as
   * `c8s verify --operator-pkey` does. Excludes `expectedRtmr3`; requires
   * `tdxImage`. See `VerifyPolicy.operatorPublicKeyPem`.
   */
  operatorPublicKeyPem?: string
  /** TDX registers pinned by index (1, 2, 3). See `VerifyPolicy.rtmrs`. */
  rtmrs?: RtmrPins
  /** RTMR[3] as runtimemeasure binds it; requires `tdxImage`. See `VerifyPolicy.rtmr3Binding`. */
  rtmr3Binding?: Rtmr3Binding
  /** HOSTDATA as runtimemeasure binds it; `platform: "snp"` only. See `VerifyPolicy.hostDataBinding`. */
  hostDataBinding?: BindingPin
  /**
   * The allowlists the node may have enforced, as `sha256:<hex>` digests or
   * the documents themselves. Requires an RTMR[3] pin. See
   * `VerifyPolicy.pinPolicies`.
   */
  pinPolicies?: (string | Uint8Array)[]
  /**
   * Connect on a `"partial"` verdict, such as a node whose RTMR[3] replays a
   * policy history no `pinPolicies` judged; read `attestation.notProven`.
   * Without it, `connect` fails with `policy_history_unproven`.
   */
  allowPartial?: boolean
  /** Expected init-data digest (SHA-256 hex). See `VerifyPolicy.initDataHash`. */
  initDataHash?: string
  /** Expected pod sandbox ID on the mesh leaf; requires `meshCaPem`. See `VerifyPolicy.sandboxId`. */
  sandboxId?: string
  /**
   * The complete TDX guest-image pin: the mrtd+rtmr1+rtmr2 tuple published
   * with the image build (feed the manifest file to `parseImageManifest`).
   * `measurements` alone pins only MRTD — the TDVF firmware — while the guest
   * kernel and rootfs land in RTMR[1]/RTMR[2], so only the tuple identifies
   * the image. Replaces `measurements`. Required for a TDX deployment-class
   * verdict (no `meshCaPem`); strongly recommended otherwise. Requires a TDX
   * platform.
   */
  tdxImage?: TdxImage
  /**
   * Minimum SEV-SNP TCB floor, pinned from AMD security bulletins. A genuine,
   * correctly-measured guest on platform firmware below the floor is
   * rejected (`tcb_denied`). SNP platforms only. See `VerifyPolicy.minTcb`.
   */
  minTcb?: SnpMinTcb
  /**
   * DER AMD KDS CRL for the deployment's processor generation, fetched or
   * stapled by the caller. Required on SNP platforms: every verdict checks
   * the VEK's chain against it. See `VerifyPolicy.snpCrl`.
   */
  snpCrl?: Uint8Array
  /** DER AMD KDS VLEK CRL, for a VLEK-signed report. See `VerifyPolicy.snpVlekCrl`. */
  snpVlekCrl?: Uint8Array
  /** VCEKs by AMD KDS URL, for evidence without a chain. See `VerifyPolicy.snpVceks`. */
  snpVceks?: Readonly<Record<string, Uint8Array>>
  /**
   * Intel PCS collateral for the TDX quote, fetched by the caller. Required
   * on TDX platforms: every verdict checks PCK revocation and the TCB status
   * (`attestation.tdxTcb`). See `VerifyPolicy.tdxCollateral`.
   */
  tdxCollateral?: TdxCollateral
  /**
   * TDX TCB statuses to accept, default `["UpToDate"]`. See
   * `VerifyPolicy.tdxTcbStatuses`.
   */
  tdxTcbStatuses?: TdxTcbStatus[]
  /**
   * Accepted route digests (64 lowercase hex each, as `c8s routes digest`
   * prints them). Optional; any one must match the digest the evidence
   * binds. See `VerifyPolicy.routeDigests`. Excludes `routeOperatorKeys`.
   */
  routeDigests?: string[]
  /**
   * Operator public keys (PEM PUBLIC KEY blocks, ECDSA P-256, P-384 or
   * P-521) the route manifest must be signed under. Optional. Before each
   * handshake, `connect` fetches the manifest the router publishes at
   * `/.well-known/c8s/routes`, verifies it under these keys and requires its
   * digest to be the one the evidence binds, fetching once more on a
   * mismatch. Requires route publication on the router, and CORS on that
   * path for a browser. Excludes `routeDigests`. A malformed key fails construction; a
   * point WebCrypto refuses fails every `connect`, before the handshake.
   */
  routeOperatorKeys?: string
  /**
   * The revision and digest of the manifest last accepted, to refuse a
   * rollback: an older revision, or this revision with another digest.
   * Requires `routeOperatorKeys`. The client raises the floor in memory as it
   * accepts newer revisions, and retries a connection below it once, in case
   * a replica lags; read `routeFloor` to persist it.
   */
  routeFloor?: RouteFloor
  /**
   * The Trust Authority images you accept, as a TDX or SEV-SNP measurements
   * document (`c8s verify --ta-images`). The document's family chooses the
   * flow; each published factory refuses the other family's document. Each
   * `connect` then derives the other pins from what the router publishes: it
   * verifies the Trust Authority's chain from its genesis
   * (`/.well-known/c8s/log`), requires the evidence at
   * `/.well-known/c8s/ca-evidence` to bind the genesis mesh CA key, to verify
   * against an accepted build running one of these images and to be at most
   * 30 minutes old, then pins that mesh CA, the chain's node images, its
   * allowlist and route digest, and its allowlists and the Trust Authority's
   * seed as the node's accepted policy history. Excludes the pins it derives.
   */
  taImages?: string | Uint8Array
  /**
   * Your operator's public keys (PEM), required with `taImages`: the chain's
   * genesis must be signed by one of them. A genuine Trust Authority image runs
   * for anyone; only your operator's signature makes the chain your cluster's.
   */
  operatorKeys?: string
  /**
   * The Trust Authority quote's `tdxCollateral` and `tdxTcbStatuses`, when
   * they differ from the router's, such as on a platform with another FMSPC.
   * A field left unset is the router's. Requires `taImages`.
   */
  taCollateral?: CollateralPolicy
}

/** The options taImages derives, refused beside it. */
const DERIVED = [
  "meshCaPem",
  "allowlist",
  "measurements",
  "tdxImage",
  "expectedRtmr3",
  "operatorPublicKeyPem",
  "rtmrs",
  "rtmr3Binding",
  "pinPolicies",
  "routeDigests",
  "routeOperatorKeys",
] as const

type PublishedTrust = "taImages" | "operatorKeys" | "taCollateral"
type ManualPins = (typeof DERIVED)[number] | "routeFloor"

export type PinnedClientOptions = C8sClientOptions &
  Partial<Record<PublishedTrust, never>> &
  ({ meshCaPem: string } | { allowlist: string | Uint8Array })

export type PublishedClientOptions = C8sClientOptions &
  Partial<Record<ManualPins, never>> &
  Required<Pick<C8sClientOptions, "taImages" | "operatorKeys">>

/** The options a SEV-SNP published client refuses besides the pins the chain derives. */
type NotSnpPublished =
  | "tdxCollateral"
  | "tdxTcbStatuses"
  | "taCollateral"
  | "platform"
  | "initDataHash"
  | "hostDataBinding"

export type PublishedSnpClientOptions = C8sClientOptions &
  Partial<Record<ManualPins | NotSnpPublished, never>> &
  Required<Pick<C8sClientOptions, "taImages" | "operatorKeys" | "minTcb">> &
  ({ snpCrl: Uint8Array } | { snpVlekCrl: Uint8Array })

export function createPinnedClient(options: PinnedClientOptions): C8sClient {
  if (options?.taImages !== undefined) {
    fail("invalid_request", "createPinnedClient cannot accept taImages")
  }
  return new C8sClient(options)
}

/** The published factory that takes each family's TA images. */
const PUBLISHED_FACTORY: Record<Measurements["tee"], string> = {
  tdx: "createPublishedClient",
  "sev-snp": "createPublishedSnpClient",
}

export function createPublishedClient(options: PublishedClientOptions): C8sClient {
  requireTee(options?.taImages, "tdx")
  return new C8sClient(options)
}

export function createPublishedSnpClient(options: PublishedSnpClientOptions): C8sClient {
  requireTee(options?.taImages, "sev-snp")
  return new C8sClient(options)
}

/** Require a TA images document of `tee`; another family's names the factory that takes it. */
function requireTee(taImages: string | Uint8Array | undefined, tee: Measurements["tee"]): void {
  const factory = PUBLISHED_FACTORY[tee]
  if (taImages === undefined) {
    fail("invalid_request", `${factory} requires taImages`)
  }
  const got = readMeasurements(taImages, "taImages").tee
  if (got !== tee) {
    fail(
      "unsupported",
      `taImages: a ${got} measurements document is for ${PUBLISHED_FACTORY[got]}, not ${factory}`,
    )
  }
}

interface SessionOptions {
  baseUrl: string
  prefix: string
  fetch: typeof fetch
  sessionId: Uint8Array
  /** The request secret, as a non-extractable HKDF key. */
  requestSecret: CryptoKey
  /** Channel-binding exporter. */
  exporter: Uint8Array
  attestation: AttestationResult
  /** The operator-signed manifest the evidence binds; requests it does not route are refused. */
  routes?: PublishedRoutes
  /** Unix seconds of the handshake, from which the maximum age runs; default now. */
  establishedAt?: number
  /** The bundle's `session_max_age`, in seconds; default 5 hours, at most 24. */
  maxAgeSeconds?: number
  /** The bundle's `session_idle_ttl`, in seconds. */
  idleTtlSeconds?: number
  /** The clock, in Unix seconds. */
  now?: () => number
  /** The raw request secret, kept for `share()`; the session overwrites it when it ends. */
  shareableSecret?: Uint8Array
}

export interface ConnectOptions {
  /**
   * Keep the raw request secret so `Session.share()` can hand the session to
   * other holders. Default false: the secret then exists only as a
   * non-extractable WebCrypto key.
   */
  shareable?: boolean
}

export class C8sClient {
  readonly baseUrl: string
  readonly prefix: string
  readonly fetch: typeof fetch
  /** Verification policy applied to every connection. */
  readonly policy: VerifyPolicy
  private readonly routeKeys?: Promise<CryptoKey[]>
  private readonly allowPartial: boolean
  private readonly family?: PublishedFamily
  private readonly published: PublishedCache = {}
  private readonly operatorKeys: string = ""
  private readonly now: () => number
  private floor?: RouteFloor

  constructor(opts: C8sClientOptions) {
    if (!opts?.baseUrl) {
      throw new C8sVerifyError("invalid_request", "baseUrl is required")
    }
    if (opts.taImages !== undefined) {
      const given = DERIVED.filter((name) => opts[name] !== undefined)
      if (given.length > 0) {
        fail(
          "invalid_request",
          `${given.join(", ")} cannot be combined with taImages, which derives them from the cluster`,
        )
      }
      this.family = publishedFamily(opts.taImages, opts)
      if (opts.operatorKeys === undefined) {
        fail(
          "invalid_request",
          "taImages requires operatorKeys: any genuine Trust Authority can hold a chain, and only your operator's signature on its genesis makes it your cluster's",
        )
      }
      parseRouteOperatorKeys(opts.operatorKeys)
      this.operatorKeys = opts.operatorKeys
    } else if (opts.operatorKeys !== undefined) {
      fail("invalid_request", "operatorKeys requires taImages")
    }
    const tdxTcbStatuses = copyList(opts.tdxTcbStatuses)
    if (opts.taCollateral !== undefined && this.family === undefined) {
      fail("invalid_request", "taCollateral requires taImages")
    }
    // At least one anchor: a pinned mesh CA (specific-cluster), pinned
    // canonical allowlist bytes enforced against the workload stamp
    // (deployment-class), or both. verifyAttestation re-validates the shapes;
    // refusing an anchorless client here means the misconfiguration surfaces
    // at construction, not at the first connection.
    const hasPem = typeof opts.meshCaPem === "string" && opts.meshCaPem.trim() !== ""
    const hasAllowlist = opts.allowlist !== undefined && opts.allowlist.length > 0
    if (!hasPem && !hasAllowlist && this.family === undefined) {
      throw new C8sVerifyError(
        "invalid_request",
        "verification requires an anchor: pass meshCaPem to pin the mesh CA out of band " +
          "(specific-cluster), or allowlist with the exact canonical allowlist bytes to enforce " +
          "against the mesh leaf's matched-workload stamp (deployment-class), or both",
      )
    }
    const routeDigests = copyList(opts.routeDigests)
    const routeOperatorKeys = opts.routeOperatorKeys
    validateRouteDigests(routeDigests)
    if (routeDigests !== undefined && routeOperatorKeys !== undefined) {
      throw new C8sVerifyError(
        "invalid_request",
        "pass one of routeDigests and routeOperatorKeys: each is a complete route digest check",
      )
    }
    const routeFloor = readRouteFloor(opts)
    if (routeFloor !== undefined && routeOperatorKeys === undefined) {
      throw new C8sVerifyError("invalid_request", "routeFloor requires routeOperatorKeys")
    }
    const floor = parseRouteFloor(routeFloor)
    if (routeOperatorKeys !== undefined) {
      this.routeKeys = importRouteOperatorKeys(parseRouteOperatorKeys(routeOperatorKeys))
      // connect awaits it; until then, keep a rejection from going unhandled.
      this.routeKeys.catch(() => undefined)
      this.floor = floor
    }
    let baseUrl = opts.baseUrl
    while (baseUrl.endsWith("/")) {
      baseUrl = baseUrl.slice(0, -1)
    }
    this.baseUrl = baseUrl
    originHost(this.baseUrl)
    this.prefix = opts.wellKnownPrefix ?? DEFAULT_PREFIX
    this.allowPartial = opts.allowPartial === true
    const f = opts.fetch ?? globalThis.fetch?.bind(globalThis)
    if (!f) {
      throw new C8sVerifyError("invalid_request", "no fetch implementation available")
    }
    this.fetch = f
    this.now = opts.now ?? (() => Date.now() / 1000)
    this.policy = {
      measurements: opts.measurements,
      platform: opts.platform,
      generation: opts.generation,
      requireFreshness: opts.requireFreshness,
      meshCaPem: hasPem ? opts.meshCaPem : undefined,
      allowlist: opts.allowlist,
      workloadName: opts.workloadName,
      at: opts.at,
      expectedRtmr3: opts.expectedRtmr3,
      operatorPublicKeyPem: opts.operatorPublicKeyPem,
      rtmrs: opts.rtmrs,
      rtmr3Binding: opts.rtmr3Binding,
      hostDataBinding: opts.hostDataBinding,
      pinPolicies: opts.pinPolicies,
      initDataHash: opts.initDataHash,
      sandboxId: opts.sandboxId,
      tdxImage: opts.tdxImage,
      minTcb: readMinTcb(opts),
      snpCrl: opts.snpCrl,
      snpVlekCrl: opts.snpVlekCrl,
      snpVceks: opts.snpVceks,
      tdxCollateral: opts.tdxCollateral,
      tdxTcbStatuses,
      routeDigests,
    }
    const platform = this.policy.platform ?? this.family?.platform ?? "snp"
    validatePlatform(platform)
    if (this.family === undefined) {
      validatePins(this.policy)
    }
    this.policy.minTcb = validateCollateralPolicy(platform, this.policy).minTcb
  }

  private _url(path: string): string {
    return `${this.baseUrl}${path}`
  }

  /** The rollback floor: the newest manifest accepted under `routeOperatorKeys`. */
  get routeFloor(): RouteFloor | undefined {
    return this.floor && { ...this.floor }
  }

  /**
   * Check the route digest the evidence binds against the manifest the router
   * publishes, re-fetching once on a mismatch.
   */
  private async verifyRoutes(
    published: Promise<PublishedRoutes>,
    keys: CryptoKey[],
    digest: string,
  ): Promise<PublishedRoutes> {
    const first = await published
    if (first.routeDigest === digest) {
      return first
    }
    // The publication may have come from a replica on another revision.
    const fresh = await this.publishedRoutes(keys)
    if (fresh.routeDigest !== digest) {
      fail(
        "route_denied",
        `the evidence binds route digest ${digest}, the published manifest has ${fresh.routeDigest}`,
        {
          details: {
            expected: [fresh.routeDigest],
            got: digest,
          },
        },
      )
    }
    return fresh
  }

  /**
   * Raise the floor to an accepted manifest. Synchronous, so the check sees
   * any floor another connect raised while this one awaited.
   */
  private raiseRouteFloor(routes: PublishedRoutes): void {
    checkRouteFloor(routes, this.floor)
    if (this.floor === undefined || routes.revision > this.floor.revision) {
      this.floor = {
        revision: routes.revision,
        digest: routes.routeDigest,
      }
    }
  }

  /** Fetch the route publication and verify it under the keys. */
  private async publishedRoutes(keys: CryptoKey[]): Promise<PublishedRoutes> {
    const url = `${this._url(this.prefix)}/routes`
    let res: Response
    let body: Uint8Array | undefined
    try {
      // The operator signature authenticates the body, so no transport trust
      // is needed; a cached copy would only hide newer revisions.
      res = await this.fetch(url, {
        headers: {
          accept: "application/json",
        },
        cache: "no-store",
      })
      body = res.status === 200 ? await readCapped(res, MAX_ROUTE_PUBLICATION_BYTES) : undefined
    } catch (e) {
      fail("route_manifest_unavailable", `GET ${url} failed`, {
        cause: e,
      })
    }
    if (res.status !== 200) {
      try {
        await res.body?.cancel()
      } catch {
        // Releasing the connection is best effort; the status is the error.
      }
    }
    if (res.status === 404) {
      fail(
        "route_manifest_unavailable",
        `GET ${url} returned 404: the router publishes no route manifest (publication off, or none applied yet)`,
        {
          details: {
            status: 404,
          },
        },
      )
    }
    if (res.status !== 200) {
      fail("route_manifest_unavailable", `GET ${url} returned HTTP ${res.status}`, {
        details: {
          status: res.status,
        },
      })
    }
    if (body === undefined) {
      fail(
        "route_manifest_invalid",
        `GET ${url} returned more than ${MAX_ROUTE_PUBLICATION_BYTES} bytes`,
      )
    }
    return verifySignedRoutes(body, keys)
  }

  /**
   * POST the client-first attest-pq request — the fresh nonce and our X-Wing
   * encapsulation key — and return the bundle. There is no fallback, alias,
   * or version parameter: the endpoint is the version selector, and a server
   * that does not serve it is a server this client cannot verify.
   */
  async fetchAttestation<K extends { readonly ek: Uint8Array }>(
    nonce: Uint8Array,
    keyPair: K,
  ): Promise<AttestationBundle> {
    const res = await this.fetch(`${this._url(this.prefix)}/attest-pq`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify({
        nonce: bytesToBase64Url(nonce),
        xwing_ek: bytesToBase64Url(keyPair.ek),
      }),
    })
    if (!res.ok) {
      fail("verification_failed", `attestation endpoint returned HTTP ${res.status}`)
    }
    return (await res.json()) as AttestationBundle
  }

  /**
   * Run the full flow in one round trip: send our key exchange, verify the
   * returned evidence (which commits both sides of it), decapsulate, and
   * derive the over-encrypted channel. The session is live on return.
   */
  async connect(options: ConnectOptions = {}): Promise<Session> {
    const shareable = options?.shareable === true
    const establishedAt = this.now()
    const { attestation, routes, bundle, sharedSecret } = await this.attestKeyExchange()
    let session: Awaited<ReturnType<typeof deriveSession>>
    try {
      session = await deriveSession(sharedSecret, attestation.keyAgreementContext, shareable)
    } finally {
      sharedSecret.fill(0)
    }
    return new Session({
      baseUrl: this.baseUrl,
      prefix: this.prefix,
      fetch: this.fetch,
      sessionId: attestation.keyExchange.sessionId,
      requestSecret: session.requestSecret,
      exporter: session.exporter,
      attestation,
      routes,
      establishedAt,
      maxAgeSeconds: lifetime(bundle?.session_max_age),
      idleTtlSeconds: lifetime(bundle?.session_idle_ttl),
      now: this.now,
      shareableSecret: session.rawRequestSecret,
    })
  }

  /** Attest and decapsulate, over a fresh X-Wing key pair for each attempt. */
  private attestKeyExchange(): Promise<{
    attestation: AttestationResult
    routes?: PublishedRoutes
    bundle?: AttestationBundle
    sharedSecret: Uint8Array
  }> {
    return this.retriedBelowFloor(() => this.attestKeyExchangeOnce())
  }

  /**
   * Attest over a fresh X-Wing key pair and decapsulate the attested
   * ciphertext. The single-use secret key is zeroed on every path.
   */
  private async attestKeyExchangeOnce(): Promise<{
    attestation: AttestationResult
    routes?: PublishedRoutes
    bundle?: AttestationBundle
    sharedSecret: Uint8Array
  }> {
    const keyPair = await generateXWingKeyPair()
    try {
      let bundle: AttestationBundle | undefined
      const { attestation, routes } = await this.attestOnce(
        async (nonce) => (bundle = await this.fetchAttestation(nonce, keyPair)),
        (bundle, nonce, policy) =>
          verifyAttestationWith(verifiersOf(this), bundle, nonce, policy, keyPair.ek),
      )
      const sharedSecret = await xwingDecapsulate(keyPair, attestation.keyExchange.xwingCt)
      return {
        attestation,
        routes,
        bundle,
        sharedSecret,
      }
    } finally {
      keyPair.secretKey.fill(0)
    }
  }

  /**
   * Attest the router's serving TLS leaf (attest-lb) under the same policy as
   * {@link connect}. Nothing is encrypted by this library afterwards: the
   * verdict's `servingLeafSha256` is what the caller pins on its own TLS
   * connections, which therefore needs a transport that exposes the server
   * certificate (not browser or Workers `fetch()`). The verdict may be cached
   * and shared across requests on a bounded TTL.
   *
   * @param observedServingLeafSha256 the SHA-256 of the leaf the caller saw
   *   when it fetched the bundle, when its transport exposes it; the bundle
   *   must then name exactly that leaf.
   */
  async attestLB(observedServingLeafSha256?: Uint8Array): Promise<LBAttestationResult> {
    const { attestation } = await this.retriedBelowFloor(() =>
      this.attestOnce(
        (nonce) => this.fetchAttestLB(nonce),
        (bundle, nonce, policy) =>
          verifyAttestLBWith(verifiersOf(this), bundle, nonce, policy, {
            observedServingLeafSha256,
            live: true,
          }),
      ),
    )
    return attestation
  }

  /** GET the attest-lb challenge for `nonce` and return the bundle. */
  async fetchAttestLB(nonce: Uint8Array): Promise<AttestationBundle> {
    const res = await this.fetch(
      `${this._url(this.prefix)}/attest-lb?nonce=${bytesToBase64Url(nonce)}`,
      {
        headers: {
          accept: "application/json",
        },
        cache: "no-store",
      },
    )
    if (!res.ok) {
      fail("verification_failed", `attestation endpoint returned HTTP ${res.status}`)
    }
    return (await res.json()) as AttestationBundle
  }

  /**
   * Run a handshake attempt, and once more when the handshake and publication
   * agree on a revision below the floor (most likely a replica that has not
   * caught up).
   */
  private async retriedBelowFloor<T>(attempt: () => Promise<T>): Promise<T> {
    try {
      return await attempt()
    } catch (e) {
      if (!(e instanceof C8sVerifyError) || e.details.reason !== "below_floor") {
        throw e
      }
    }
    return attempt()
  }

  /** The router check's policy and check, with what the family derives from what the router publishes. */
  private async publishedCheck(family: PublishedFamily): Promise<RouterCheck<VerifyPolicy>> {
    const { pins, check } = await derivePublishedPolicy(
      family,
      verifiersOf(this),
      this.fetch,
      this._url(this.prefix),
      this.operatorKeys,
      this.policy,
      this.published,
    )
    return {
      pins: {
        ...this.policy,
        platform: this.policy.platform ?? family.platform,
        ...pins,
      },
      check,
    }
  }

  /** The policy and route steps both handshakes share. */
  private async attestOnce<R extends EvidenceResult & Pick<AttestationResult, "routeDigest">>(
    fetchBundle: (nonce: Uint8Array) => Promise<AttestationBundle>,
    verify: (bundle: AttestationBundle, nonce: Uint8Array, policy: VerifyPolicy) => Promise<R>,
  ): Promise<{ attestation: R; routes?: PublishedRoutes }> {
    const routeKeys = await this.routeKeys
    // Requested before the handshake, as c8s verify does: a manifest the
    // router applies between this request and admission shows up as a
    // mismatch the re-fetch resolves.
    const published = routeKeys && this.publishedRoutes(routeKeys)
    // Awaited after the transcript verifies; a failed handshake must not
    // leave its rejection unhandled.
    void published?.catch(() => undefined)
    const family = this.family
    const derive = async (): Promise<RouterCheck<VerifyPolicy>> =>
      family === undefined ? pinnedCheck(this.policy) : this.publishedCheck(family)
    const derived = await derive()
    const nonce = generateNonce()
    const bundle = await fetchBundle(nonce)
    const verified = async ({ pins, check }: RouterCheck<VerifyPolicy>): Promise<R> =>
      check(await verify(bundle, nonce, pins))
    let attestation: R
    try {
      attestation = await verified(derived)
    } catch (e) {
      // The router may have applied a routes entry after the chain was read:
      // read the new entries and check the same evidence once more.
      if (family === undefined || !(e instanceof C8sVerifyError) || e.code !== "route_denied") {
        throw e
      }
      attestation = await verified(await derive())
    }
    if (!this.allowPartial) {
      requireVerified(attestation)
    }
    let routes: PublishedRoutes | undefined
    if (routeKeys !== undefined && published !== undefined) {
      routes = await this.verifyRoutes(published, routeKeys, attestation.routeDigest)
      attestation = {
        ...attestation,
        routePolicy: "operator-signed",
        routeRevision: routes.revision,
      }
      this.raiseRouteFloor(routes)
    }
    return { attestation, routes }
  }
}

/** The published flow's TEE family, chosen by the caller's Trust Authority images document. */
function publishedFamily(taImages: string | Uint8Array, opts: C8sClientOptions): PublishedFamily {
  const doc = readMeasurements(taImages, "taImages")
  if (doc.tee === "sev-snp") {
    return snpFamily(doc.images, opts)
  }
  return tdxFamily(doc.images, opts.taCollateral)
}

/** A pinned client's router check: its own policy, and no check of the verified result. */
function pinnedCheck(policy: VerifyPolicy): RouterCheck<VerifyPolicy> {
  return {
    pins: policy,
    check: (result) => result,
  }
}

/** A bundle's session lifetime in seconds, or undefined when absent or not a positive integer. */
function lifetime(seconds: unknown): number | undefined {
  return Number.isSafeInteger(seconds) && (seconds as number) > 0 ? (seconds as number) : undefined
}

/**
 * An established, verified, over-encrypted session with the LB. It erases its
 * request secret once closed, once the router retires the session (401
 * `channel_error`, sealed or not), and on its first use `maxAgeSeconds` or
 * more after the handshake; later requests fail with `channel_error` without
 * being sent. A shareable session also erases it at that deadline, unused.
 */
export class Session {
  readonly baseUrl: string
  readonly prefix: string
  readonly sessionId: string
  /** Verification result: measurement, platform, cert info, warnings, ... */
  readonly attestation: AttestationResult
  /**
   * Channel-binding exporter (32 bytes): derived by both ends from the shared
   * secret under the attested transcript, never sent on the wire. The sidecar
   * hands the backend the same value as the X-C8s-Exporter header, so an
   * application can bind bearer credentials to this exact channel.
   */
  readonly exporter: Uint8Array
  /**
   * Seconds after the handshake at which the session's secret is erased: the
   * bundle's `session_max_age` when shorter than 5 hours, else 5 hours.
   */
  readonly maxAgeSeconds: number
  /**
   * The bundle's `session_idle_ttl`: seconds the router keeps an unused
   * session. Only the router enforces it; schedule a request or a new
   * handshake before it lapses.
   */
  readonly idleTtlSeconds?: number
  private readonly tunnel: Tunnel
  private readonly establishedAt: number
  private readonly shareable: boolean
  private shareableSecret?: Uint8Array
  private deadlineTimer?: ReturnType<typeof setTimeout>

  constructor(o: SessionOptions) {
    const now = o.now ?? (() => Date.now() / 1000)
    const routes = o.routes
    // INVARIANT: the bundle's unauthenticated maximum age may only shorten the default.
    this.maxAgeSeconds = Math.min(
      o.maxAgeSeconds ?? SESSION_MAX_AGE_SECONDS,
      SESSION_MAX_AGE_SECONDS,
    )
    this.idleTtlSeconds = o.idleTtlSeconds
    this.establishedAt = o.establishedAt ?? now()
    this.shareable = o.shareableSecret !== undefined
    this.shareableSecret = o.shareableSecret
    this.tunnel = new Tunnel({
      baseUrl: o.baseUrl,
      prefix: o.prefix,
      fetch: o.fetch,
      sessionId: o.sessionId,
      requestSecret: o.requestSecret,
      expiresAt: this.establishedAt + this.maxAgeSeconds,
      now,
      onEnd: () => {
        this.shareableSecret?.fill(0)
        this.shareableSecret = undefined
        clearTimeout(this.deadlineTimer)
      },
      admit:
        routes &&
        ((host, path) => {
          if (!routes.routes(host, path)) {
            fail(
              "route_unmatched",
              `the attested route manifest (revision ${routes.revision}) routes no backend for ` +
                `Host ${JSON.stringify(host)} and path ${JSON.stringify(path)}`,
            )
          }
        }),
    })
    if (this.shareable) {
      this.endAtDeadline(now)
    }
    this.baseUrl = o.baseUrl
    this.prefix = o.prefix
    this.sessionId = this.tunnel.sessionId
    this.attestation = o.attestation
    this.exporter = o.exporter
  }

  /** End the session at its deadline, waiting again for the time left when the timer fires early. */
  private endAtDeadline(now: () => number): void {
    const secondsLeft = this.establishedAt + this.maxAgeSeconds - now()
    this.deadlineTimer = setTimeout(
      () => {
        this.tunnel.endIfExpired()
        if (this.ended === undefined) {
          this.endAtDeadline(now)
        }
      },
      Math.max(0, secondsLeft) * 1000,
    )
    // INVARIANT: a pending deadline does not keep a Node process alive.
    this.deadlineTimer.unref?.()
  }

  /**
   * Make an over-encrypted request to the LB. The entire request — method, path,
   * headers, and body — is sealed with AES-256-GCM under a key of its own and
   * sent to the tunnel endpoint, so a TLS-terminating proxy in front of the LB
   * sees only ciphertext. The LB enclave decrypts it, forwards the plaintext
   * request to the backend (over the cluster raTLS mesh), and seals the response
   * back frame by frame as the backend sends it.
   *
   * The promise resolves once the status and headers authenticate; read the body
   * from `body`, `bytes()` or `text()`. A response cut short errors the body
   * with `channel_error`. Any number of requests may be outstanding.
   *
   * The router routes by the sealed `Host` header, so `path` must be in origin
   * form (start with `/`) and the headers may carry at most one `Host`. With
   * `routeOperatorKeys`, a request the attested manifest routes to no backend
   * is refused (`route_unmatched`); connect again to attest a newer manifest.
   * A sealed request over 8 MiB is refused (`invalid_request`).
   *
   * A refusal fails with `channel_error`. `details.sealed` says whether the
   * router authenticated it: a sealed refusal carries `details.status`,
   * `details.code` and, by code, `details.time`, `details.routeDigest` or
   * `details.taCertPem`; an unsealed one, a non-200 outer response, carries
   * `details.status` and, when the body is the router's JSON error envelope,
   * `details.code`. An unsealed answer says nothing about whether the router
   * ran the request. `fetch` is {@link Session.prepare} then `send`; with
   * `repeatable`, a `clock_skew` refusal seals the request again once.
   */
  fetch(path: string, init: RequestInit = {}): Promise<TunnelResponse> {
    return this.tunnel.fetch(path, init)
  }

  /**
   * Seal a request without sending it. Every `send()` posts the same bytes,
   * and the router runs one request ID at most once: to retry a request that
   * must not run twice, send the same prepared request again, never a new
   * one. A `request_replayed` refusal then means an earlier copy was
   * accepted, not that it ran, and its response is lost; `request_expired`
   * says nothing about an earlier copy.
   */
  prepare(path: string, init: RequestInit = {}): Promise<PreparedRequest> {
    return this.tunnel.prepare(path, init)
  }

  /**
   * The digests later requests may be routed under, in place of those the
   * handshake bound; a request's own `expect` replaces it. Set it after a
   * `route_digest_changed` or `router_digest_changed` refusal once you have
   * verified the new digest; sealing the request again is then safe.
   */
  get expect(): Expect | undefined {
    return this.tunnel.expect
  }

  set expect(expect: Expect | undefined) {
    this.tunnel.expect = expect
  }

  /** Why the session ended (`closed`, `expired` or `channel_error`), or undefined while live. */
  get ended(): string | undefined {
    return this.tunnel.ended
  }

  /** Erase the request secret; later requests fail without being sent. */
  close(): void {
    this.tunnel.close()
  }

  /**
   * Hand the session to other holders: the session ID, the request secret,
   * the handshake time, `maxAgeSeconds` and `idleTtlSeconds` (when the bundle
   * stated it), as plain JSON for `openHolder` of
   * `@confidential.ai/c8s-verify/holder`. Never the exporter. Every holder can
   * read and forge all of the session's traffic, and relies on this session's
   * attestation. Throws `invalid_request` unless the session was connected
   * with `{ shareable: true }`, and `channel_error` once it ended.
   */
  share(): SharedSession {
    if (!this.shareable) {
      fail("invalid_request", "the session is not shareable: connect with { shareable: true }")
    }
    const ended = this.ended
    if (ended !== undefined || this.shareableSecret === undefined) {
      fail("channel_error", `the session ended (${ended}): connect again`, {
        details: {
          ended,
        },
      })
    }
    return {
      version: SHARED_SESSION_VERSION,
      sessionId: this.sessionId,
      requestSecret: bytesToBase64Url(this.shareableSecret),
      establishedAt: Math.floor(this.establishedAt),
      maxAgeSeconds: this.maxAgeSeconds,
      ...(this.idleTtlSeconds !== undefined && {
        idleTtlSeconds: this.idleTtlSeconds,
      }),
    }
  }
}

/** Read a response body, or undefined once it exceeds max bytes. */
async function readCapped(res: Response, max: number): Promise<Uint8Array | undefined> {
  if (res.body === null) {
    return new Uint8Array(0)
  }
  const reader = res.body.getReader()
  const chunks: Uint8Array[] = []
  let length = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) {
      break
    }
    length += value.length
    if (length > max) {
      await reader.cancel()
      return undefined
    }
    chunks.push(value)
  }
  const body = new Uint8Array(length)
  let offset = 0
  for (const chunk of chunks) {
    body.set(chunk, offset)
    offset += chunk.length
  }
  return body
}
