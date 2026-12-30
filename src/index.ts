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

import { readCapped } from "./body.js"
import { generateNonce } from "./nonce.js"
import {
  UNVERIFIED_ROUTE_WARNING,
  copyList,
  readMinTcb,
  requireVerified,
  validateCollateralPolicy,
  validatePins,
  validateRouteDigests,
  verifiersOf,
  verifyAttestationWith,
  verifyAttestLBWith,
  type AttestationBundle,
  type AttestationResult,
  type LBAttestationResult,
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
import { bytesToBase64Url, bytesToHex, bytesToUtf8 } from "./base64.js"
import { KEY_RECORD_LIFETIME_SECONDS, KEY_RECORD_VERSION, type KeyRecord } from "./router-key.js"
import type { RouterKey } from "./router-key-proof.js"
import { C8sVerifyError, fail, quoteWire } from "./errors.js"
import type { TdxImage } from "./manifest.js"
import type { RtmrPins } from "./pins.js"
import type { BindingPin, Rtmr3Binding } from "./binding.js"
import { validateCollateral, type TdxCollateral } from "./collateral.js"
import { validateTdxTcbPolicy, type TdxTcbStatus } from "./tdx-tcb.js"
import { validatePlatform } from "./platforms.js"
import {
  parseChainFloor,
  parseImages,
  publishedPolicy,
  readChainFloor,
  type ChainFloor,
  type CollateralPolicy,
  type ImagePin,
  type PublishedCache,
} from "./published.js"
import { rejectTaApproverKey } from "./ta-evidence.js"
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
  verifyTdxEvidence,
  type VerifySnpEvidenceOptions,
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
import { parseShallowJson } from "./strict-json.js"
export type { MatchedWorkload, AllowlistDocument, AllowlistWorkload } from "./workload.js"
// The TDX image pin: parse a published build-artifact manifest into the
// mrtd+rtmr1+rtmr2 tuple `tdxImage` enforces.
export { parseImageManifest } from "./manifest.js"
export type { TdxImage } from "./manifest.js"
export type { TdxCollateral } from "./collateral.js"
export type { ChainFloor, CollateralPolicy } from "./published.js"
export type { TdxTcbResult, TdxTcbStatus } from "./tdx-tcb.js"
// Signed route manifests: verify a /.well-known/c8s/routes body yourself.
export { verifyPublishedRoutes } from "./routes.js"
export type { PublishedRoutes, RouteFloor } from "./routes.js"
export { decodePEM, decodeOnePEM, encodePEM } from "./pem.js"
export { generateNonce } from "./nonce.js"
export { initVerifier, collateralNeeded, evaluateEnvelope, verifyEnvelope } from "./wasm-loader.js"
export type { Evidence, SnpEvidence, TdxEvidence } from "./evidence-types.js"
export type { PreparedRequest, RequestInit, TunnelResponse } from "./tunnel.js"
export type { Expect } from "./envelope.js"
export type { SharedSession } from "./holder.js"
export type { KeyRecord, ParseKeyRecordOptions, VerifyKeyRecordOptions } from "./router-key.js"
// The sender entry point's API, for a bundle that has only this entry point.
export { openSender, Sender, signKeyRecord, verifyKeyRecord } from "./sender.js"
export type { SenderOptions, SenderRequestInit } from "./sender.js"
export type { RouterKey } from "./router-key-proof.js"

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
  /** Live connections always enforce freshness; passing `false` is rejected by `C8sClient` (use `verifyAttestation` for recorded evidence). */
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
  /** Allow an MRTD-only TDX policy without RTMR[1]/RTMR[2]. See `VerifyPolicy.allowIncompleteTdxImage`. */
  allowIncompleteTdxImage?: boolean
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
   * The Trust Authority images you accept, as a TDX measurements document
   * (`c8s verify --ta-images`). Each `connect` then derives the other pins
   * from what the router publishes: it verifies the Trust Authority's chain
   * from its genesis (`/.well-known/c8s/log`), requires the evidence at
   * `/.well-known/c8s/ca-evidence` to bind the genesis mesh CA key, to verify
   * against an accepted build running one of these images and to be at most
   * 30 minutes old, then pins that mesh CA, the chain's node image, its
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
  /**
   * A verified Trust Authority chain checkpoint (`{ genesis, seq, hash }`)
   * persisted from a prior verification (`client.chainFloor`). Requires
   * `taImages`. Any chain with a different genesis, a head behind `seq`, or a
   * diverging entry at `seq` is refused with `published_denied`.
   */
  chainFloor?: ChainFloor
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

type PublishedTrust = "taImages" | "operatorKeys" | "taCollateral" | "chainFloor"
type ManualPins = (typeof DERIVED)[number] | "routeFloor"

export type PinnedClientOptions = C8sClientOptions &
  Partial<Record<PublishedTrust, never>> &
  ({ meshCaPem: string } | { allowlist: string | Uint8Array })

export type PublishedClientOptions = C8sClientOptions &
  Partial<Record<ManualPins, never>> &
  Required<Pick<C8sClientOptions, "taImages" | "operatorKeys">>

export function createPinnedClient(options: PinnedClientOptions): C8sClient {
  if (options?.taImages !== undefined) {
    fail("invalid_request", "createPinnedClient cannot accept taImages")
  }
  return new C8sClient(options)
}

export function createPublishedClient(options: PublishedClientOptions): C8sClient {
  if (options?.taImages === undefined) {
    fail("invalid_request", "createPublishedClient requires taImages")
  }
  return new C8sClient(options)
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
  /** The bundle's `session_max_age`, in seconds; default and cap 5 hours. */
  maxAgeSeconds?: number
  /** The bundle's `session_idle_ttl`, in seconds. */
  idleTtlSeconds?: number
  /** The clock, in Unix seconds. */
  now?: () => number
  /** The raw request secret, kept for `share()`; the session overwrites it when it ends. */
  shareableSecret?: Uint8Array
  /** Whether the handshake asked for a following session; default strict. */
  followDigests?: boolean
  /**
   * The router key the handshake verified, the router digest of its leaf, and
   * whether the handshake's policy pinned `workloadName`.
   */
  routerKey?: { key: RouterKey; routerDigest: Uint8Array; workloadPinned: boolean }
}

export interface ConnectOptions {
  /**
   * Keep the raw request secret so `Session.share()` can hand the session to
   * other holders. Default false: the secret then exists only as a
   * non-extractable WebCrypto key.
   */
  shareable?: boolean
  /**
   * Ask for a following session: its requests may name the route and router
   * digests they hold to (`expect`), and a digest refusal leaves it live.
   * Default false, a strict session: it holds to the digests its handshake
   * bound, refuses `expect`, and ends with its first digest refusal.
   */
  followDigests?: boolean
  /**
   * Ask for the router's key: the session then exposes it as `routerKey`,
   * verified against this handshake, and builds key records for senders
   * (`keyRecord()`). Default false.
   */
  routerKey?: boolean
}

export class C8sClient {
  readonly baseUrl: string
  readonly prefix: string
  readonly fetch: typeof fetch
  /** Verification policy applied to every connection. */
  readonly policy: VerifyPolicy
  private readonly routeKeys?: Promise<CryptoKey[]>
  private readonly allowPartial: boolean
  private readonly taImages?: ImagePin[]
  private readonly published: PublishedCache = {}
  private readonly operatorKeys: string = ""
  private readonly taCollateral?: CollateralPolicy
  private readonly now: () => number
  private readonly initialChainFloor?: ChainFloor
  private floor?: RouteFloor

  constructor(opts: C8sClientOptions) {
    if (!opts?.baseUrl) {
      throw new C8sVerifyError("invalid_request", "baseUrl is required")
    }
    if (opts.requireFreshness === false) {
      fail(
        "invalid_request",
        "requireFreshness:false is not allowed on C8sClient: live connections always require freshness binding (use verifyAttestation for recorded evidence)",
      )
    }
    if (opts.taImages !== undefined) {
      const given = DERIVED.filter((name) => opts[name] !== undefined)
      if (given.length > 0) {
        fail(
          "invalid_request",
          `${given.join(", ")} cannot be combined with taImages, which derives them from the cluster`,
        )
      }
      this.taImages = parseImages(opts.taImages, "taImages")
      rejectTaApproverKey(this.taImages)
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
    const chainFloor = readChainFloor(opts)
    if (chainFloor !== undefined && this.taImages === undefined) {
      fail("invalid_request", "chainFloor requires taImages")
    }
    this.initialChainFloor = parseChainFloor(chainFloor)
    const tdxTcbStatuses = copyList(opts.tdxTcbStatuses)
    if (opts.taCollateral !== undefined) {
      if (this.taImages === undefined) {
        fail("invalid_request", "taCollateral requires taImages")
      }
      if (opts.taCollateral === null || typeof opts.taCollateral !== "object") {
        fail("invalid_request", "taCollateral must be an object")
      }
      const { tdxCollateral } = opts.taCollateral
      const taTcbStatuses = copyList(opts.taCollateral.tdxTcbStatuses)
      validateCollateral(false, true, "tdx", { tdxCollateral })
      validateTdxTcbPolicy(true, "tdx", taTcbStatuses)
      this.taCollateral = {
        tdxCollateral: tdxCollateral ?? opts.tdxCollateral,
        tdxTcbStatuses: taTcbStatuses ?? tdxTcbStatuses,
      }
    }
    // At least one anchor: a pinned mesh CA (specific-cluster), pinned
    // canonical allowlist bytes enforced against the workload stamp
    // (deployment-class), or both. verifyAttestation re-validates the shapes;
    // refusing an anchorless client here means the misconfiguration surfaces
    // at construction, not at the first connection.
    const hasPem = typeof opts.meshCaPem === "string" && opts.meshCaPem.trim() !== ""
    // Dropping it would silently turn the client deployment-class.
    if (opts.meshCaPem !== undefined && !hasPem) {
      fail("invalid_request", "meshCaPem is set but empty or not a string")
    }
    const hasAllowlist = opts.allowlist !== undefined && opts.allowlist.length > 0
    if (!hasPem && !hasAllowlist && this.taImages === undefined) {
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
      allowIncompleteTdxImage: opts.allowIncompleteTdxImage,
      minTcb: readMinTcb(opts),
      snpCrl: opts.snpCrl,
      snpVlekCrl: opts.snpVlekCrl,
      tdxCollateral: opts.tdxCollateral,
      tdxTcbStatuses,
      routeDigests,
    }
    const platform = this.policy.platform ?? (this.taImages === undefined ? "snp" : "tdx")
    validatePlatform(platform)
    if (this.taImages === undefined) {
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
   * The verified Trust Authority chain checkpoint: the newest chain head
   * accepted under `taImages`, or the configured `chainFloor` before the first
   * check. Persist it across restarts and pass it back as `chainFloor`.
   */
  get chainFloor(): ChainFloor | undefined {
    if (this.published.chain !== undefined) {
      const { hashes, seq } = this.published.chain.state
      return {
        genesis: hashes[0],
        seq,
        hash: hashes[seq],
      }
    }
    return this.initialChainFloor && { ...this.initialChainFloor }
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
        redirect: "manual",
        credentials: "omit",
        referrerPolicy: "no-referrer",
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
    followDigests = false,
    routerKey = false,
  ): Promise<AttestationBundle> {
    const res = await this.fetch(`${this._url(this.prefix)}/attest-pq`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
      },
      redirect: "manual",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      body: JSON.stringify({
        nonce: bytesToBase64Url(nonce),
        xwing_ek: bytesToBase64Url(keyPair.ek),
        ...(followDigests && {
          follow_digests: true,
        }),
        ...(routerKey && {
          router_key: true,
        }),
      }),
    })
    return readBundle(res)
  }

  /**
   * Run the full flow in one round trip: send our key exchange, verify the
   * returned evidence (which commits both sides of it), decapsulate, and
   * derive the over-encrypted channel. The session is live on return.
   */
  async connect(options: ConnectOptions = {}): Promise<Session> {
    if (this.policy.at !== undefined) {
      fail(
        "invalid_request",
        "at is not allowed on connect(): live connections judge certificate validity at the current clock",
      )
    }
    const shareable = options?.shareable === true
    const followDigests = options?.followDigests === true
    const establishedAt = this.now()
    const { attestation, routes, bundle, sharedSecret, routerKey } = await this.attestKeyExchange(
      followDigests,
      options?.routerKey === true,
    )
    let session: Awaited<ReturnType<typeof deriveSession>>
    try {
      session = await deriveSession(
        sharedSecret,
        attestation.keyAgreementContext,
        shareable,
        followDigests,
      )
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
      followDigests,
      routerKey,
    })
  }

  /** Attest and decapsulate, over a fresh X-Wing key pair for each attempt. */
  private attestKeyExchange(
    followDigests: boolean,
    routerKey: boolean,
  ): ReturnType<C8sClient["attestKeyExchangeOnce"]> {
    return this.retriedBelowFloor(() => this.attestKeyExchangeOnce(followDigests, routerKey))
  }

  /**
   * Attest over a fresh X-Wing key pair and decapsulate the attested
   * ciphertext. The single-use secret key is zeroed on every path.
   */
  private async attestKeyExchangeOnce(
    followDigests: boolean,
    askRouterKey: boolean,
  ): Promise<{
    attestation: AttestationResult
    routes?: PublishedRoutes
    bundle?: AttestationBundle
    sharedSecret: Uint8Array
    routerKey?: SessionOptions["routerKey"]
  }> {
    const keyPair = await generateXWingKeyPair()
    try {
      let bundle: AttestationBundle | undefined
      let workloadPinned = false
      const { attestation, routes } = await this.attestOnce(
        async (nonce) =>
          (bundle = await this.fetchAttestation(nonce, keyPair, followDigests, askRouterKey)),
        (bundle, nonce, policy) => {
          workloadPinned = policy.workloadName !== undefined
          return verifyAttestationWith(verifiersOf(this), bundle, nonce, policy, keyPair.ek, {
            routerKey: askRouterKey,
          })
        },
      )
      checkSessionKind(bundle, followDigests)
      const routerKey =
        attestation.routerKey === undefined
          ? undefined
          : { ...attestation.routerKey, workloadPinned }
      const sharedSecret = await xwingDecapsulate(keyPair, attestation.keyExchange.xwingCt)
      return {
        attestation,
        routes,
        bundle,
        sharedSecret,
        routerKey,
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
        redirect: "manual",
        credentials: "omit",
        referrerPolicy: "no-referrer",
      },
    )
    return readBundle(res)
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

  /** The policy and route steps both handshakes share. */
  private async attestOnce<
    R extends Pick<AttestationResult, "routeDigest" | "verdict" | "notProven" | "warnings">,
  >(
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
    const taImages = this.taImages
    const derivePolicies = async (): Promise<VerifyPolicy[]> => {
      if (taImages === undefined) {
        return [this.policy]
      }
      const derived = await publishedPolicy(
        verifiersOf(this),
        this.fetch,
        this._url(this.prefix),
        taImages,
        this.operatorKeys,
        this.taCollateral ?? this.policy,
        this.published,
        () => new Date(this.now() * 1000),
        this.initialChainFloor,
      )
      return derived.nodeImages.map((node) => ({
        ...this.policy,
        platform: this.policy.platform ?? "tdx",
        meshCaPem: derived.meshCaPem,
        tdxImage: node.tdxImage,
        expectedRtmr3: node.expectedRtmr3,
        pinPolicies: derived.pinPolicies,
        routeDigests: derived.routeDigests,
        allowlist: derived.allowlist,
      }))
    }
    // The router runs one of the node images the chain certifies: the
    // evidence must verify in full against one of them.
    const verifyAny = async (policies: VerifyPolicy[]): Promise<R> => {
      let last: unknown = new C8sVerifyError(
        "invalid_request",
        "No verification policies available",
      )
      for (const policy of policies) {
        try {
          return await verify(bundle, nonce, policy)
        } catch (e) {
          last = e
          const code = e instanceof C8sVerifyError ? e.code : undefined
          if (code !== "measurement_denied" && code !== "rtmr_denied" && code !== "rtmr3_denied") {
            break
          }
        }
      }
      throw last
    }
    const policies = await derivePolicies()
    const nonce = generateNonce()
    const bundle = await fetchBundle(nonce)
    let attestation: R
    try {
      attestation = await verifyAny(policies)
    } catch (e) {
      // The router may have applied a routes entry after the chain was read:
      // read the new entries and check the same evidence once more.
      if (taImages === undefined || !(e instanceof C8sVerifyError) || e.code !== "route_denied") {
        throw e
      }
      attestation = await verifyAny(await derivePolicies())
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
        warnings: attestation.warnings.filter((w) => w !== UNVERIFIED_ROUTE_WARNING),
      }
      this.raiseRouteFloor(routes)
    }
    return { attestation, routes }
  }
}

/**
 * Require the bundle to state the session kind the client asked for: a
 * following session's bundle carries `follow_digests: true`, a strict one's
 * no such member. The member is outside the transcript; the request secret's
 * label, from what the client asked, is what binds the kind.
 */
function checkSessionKind(bundle: AttestationBundle | undefined, followDigests: boolean): void {
  const member = (bundle as { follow_digests?: unknown } | undefined)?.follow_digests
  if (followDigests && member === undefined) {
    fail(
      "key_binding",
      "attestation bundle has no follow_digests: the router does not offer the following " +
        "session the handshake asked for",
    )
  }
  if (followDigests && member !== true) {
    fail(
      "key_binding",
      `attestation bundle follow_digests has type ${typeof member}, want true: the handshake ` +
        "asked for a following session",
    )
  }
  if (!followDigests && member !== undefined) {
    fail(
      "key_binding",
      `attestation bundle carries follow_digests (type ${typeof member}), but the handshake ` +
        "asked for a strict session",
    )
  }
}

/** A bundle's session lifetime in seconds, or undefined when absent or not a positive integer. */
function lifetime(seconds: unknown): number | undefined {
  return Number.isSafeInteger(seconds) && (seconds as number) > 0 ? (seconds as number) : undefined
}

/**
 * An established, verified, over-encrypted session with the LB. It drops its
 * reference to the non-extractable request key and overwrites the byte arrays
 * it owns (`exporter` and any shareable secret) once closed, once the router
 * retires the session (401 `channel_error`, sealed or not, or, on a strict
 * session, a sealed `route_digest_changed` or `router_digest_changed`), and on
 * its first use `maxAgeSeconds` or more after the handshake; later requests
 * fail with `channel_error` without being sent. A shareable session also ends
 * at that deadline, unused.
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
   * Seconds after the handshake at which the session retires: the
   * bundle's `session_max_age` when shorter than 5 hours, else 5 hours.
   */
  readonly maxAgeSeconds: number
  /**
   * The bundle's `session_idle_ttl`: seconds the router keeps an unused
   * session. Only the router enforces it; schedule a request or a new
   * handshake before it lapses.
   */
  readonly idleTtlSeconds?: number
  /**
   * Whether the session is following, as `connect({ followDigests })` asked:
   * its requests may name digests, and a digest refusal leaves it live. A
   * strict session refuses `expect` and ends with its first digest refusal.
   */
  readonly followDigests: boolean
  /**
   * The router's key, when the handshake asked for it (`connect({ routerKey:
   * true })`): the mesh leaf signed it for this handshake's transcript.
   */
  readonly routerKey?: RouterKey
  private readonly routerDigest?: Uint8Array
  private readonly workloadPinned: boolean
  private readonly tunnel: Tunnel
  private readonly establishedAt: number
  private readonly shareable: boolean
  #shareableSecret?: Uint8Array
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
    this.#shareableSecret = o.shareableSecret
    this.followDigests = o.followDigests === true
    this.routerKey = o.routerKey?.key
    this.routerDigest = o.routerKey?.routerDigest
    this.workloadPinned = o.routerKey?.workloadPinned === true
    this.exporter = o.exporter
    this.tunnel = new Tunnel({
      baseUrl: o.baseUrl,
      prefix: o.prefix,
      fetch: o.fetch,
      sessionId: o.sessionId,
      requestSecret: o.requestSecret,
      expiresAt: this.establishedAt + this.maxAgeSeconds,
      followDigests: this.followDigests,
      now,
      onEnd: () => {
        this.#shareableSecret?.fill(0)
        this.#shareableSecret = undefined
        this.exporter.fill(0)
        clearTimeout(this.deadlineTimer)
      },
      admit:
        routes &&
        ((host, path) => {
          if (!routes.routes(host, path)) {
            fail(
              "route_unmatched",
              `the attested route manifest (revision ${routes.revision}) routes no backend for ` +
                `Host ${quoteWire(host)} and path ${quoteWire(path)}`,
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
   * verified the new digest; sealing the request again is then safe. Only a
   * following session takes digests: on a strict one, setting any value but
   * undefined throws `invalid_request`.
   */
  get expect(): Expect | undefined {
    return this.tunnel.expect
  }

  set expect(expect: Expect | undefined) {
    this.tunnel.expect = expect
  }

  /**
   * Why the session ended (`closed`, `expired`, `channel_error`, or on a strict
   * session the digest refusal's code), or undefined while live.
   */
  get ended(): string | undefined {
    return this.tunnel.ended
  }

  /** Drop the request key reference and overwrite owned secret byte arrays; later requests fail without being sent. */
  close(): void {
    this.tunnel.close()
  }

  /** Serialize only the session identifier so logging or JSON.stringify never exposes secret material. */
  toJSON(): { sessionId: string } {
    return {
      sessionId: this.sessionId,
    }
  }

  /**
   * A key record for `openSender` of `@confidential.ai/c8s-verify/sender`:
   * the router key, the route digest and router digest this handshake
   * verified, and an expiry `lifetimeSeconds` after the handshake (default and
   * maximum one hour, {@link KEY_RECORD_LIFETIME_SECONDS}). Plain JSON that
   * holds no secret; senders rely on this session's attestation and on whoever
   * stores the record.
   *
   * Throws `invalid_request` unless the session was connected with
   * `{ routerKey: true }`, the handshake verified the route policy
   * (`routeDigests`, `routeOperatorKeys`, or `taImages`), `lifetimeSeconds` is
   * in `1..KEY_RECORD_LIFETIME_SECONDS`, the router leaf carried a
   * matched-workload stamp (unless `{ allowUnstampedRouter: true }` is set),
   * and the handshake pinned `workloadName`, so the key is the router
   * workload's. `{ allowUnpinnedWorkload: true }` publishes the key of
   * whichever mesh member answered the handshake.
   */
  keyRecord(
    options: {
      lifetimeSeconds?: number
      allowUnstampedRouter?: boolean
      allowUnpinnedWorkload?: boolean
    } = {},
  ): KeyRecord {
    if (this.routerKey === undefined || this.routerDigest === undefined) {
      fail("invalid_request", "the session has no router key: connect with { routerKey: true }")
    }
    if (this.attestation.routePolicy === "unverified") {
      fail(
        "invalid_request",
        "cannot build a key record without a verified route policy: pin routeDigests, routeOperatorKeys, or taImages",
      )
    }
    if (!this.workloadPinned && options?.allowUnpinnedWorkload !== true) {
      fail(
        "invalid_request",
        "cannot build a key record without a workloadName pin: pin the router's workload, or pass { allowUnpinnedWorkload: true }",
      )
    }
    if (this.routerDigest.length === 0 && options?.allowUnstampedRouter !== true) {
      fail(
        "invalid_request",
        "the router leaf carries no matched-workload stamp: pass { allowUnstampedRouter: true } only when connecting to an unstamped router",
      )
    }
    const lifetime = options?.lifetimeSeconds ?? KEY_RECORD_LIFETIME_SECONDS
    if (
      !Number.isSafeInteger(lifetime) ||
      lifetime <= 0 ||
      lifetime > KEY_RECORD_LIFETIME_SECONDS
    ) {
      fail(
        "invalid_request",
        `lifetimeSeconds must be a positive whole number of seconds up to ${KEY_RECORD_LIFETIME_SECONDS}`,
      )
    }
    return {
      version: KEY_RECORD_VERSION,
      keyId: this.routerKey.keyId,
      xwingEk: bytesToBase64Url(this.routerKey.xwingEk),
      routeDigests: [this.attestation.routeDigest],
      routerDigests: [bytesToHex(this.routerDigest)],
      expiresAt: Math.floor(this.establishedAt) + lifetime,
    }
  }

  /**
   * Hand the session to other holders: the session ID, the request secret,
   * the handshake time, `maxAgeSeconds`, `idleTtlSeconds` (when the bundle
   * stated it) and `followDigests: true` for a following session, as plain
   * JSON for `openHolder` of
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
    if (ended !== undefined || this.#shareableSecret === undefined) {
      fail("channel_error", `the session ended (${ended}): connect again`, {
        details: {
          ended,
        },
      })
    }
    return {
      version: SHARED_SESSION_VERSION,
      sessionId: this.sessionId,
      requestSecret: bytesToBase64Url(this.#shareableSecret),
      establishedAt: Math.floor(this.establishedAt),
      maxAgeSeconds: this.maxAgeSeconds,
      ...(this.followDigests && {
        followDigests: true,
      }),
      ...(this.idleTtlSeconds !== undefined && {
        idleTtlSeconds: this.idleTtlSeconds,
      }),
    }
  }
}

/**
 * The largest attestation bundle read, as c8s verify reads it: the evidence,
 * its certificates and the router's leaf are tens of KiB.
 */
const MAX_ATTESTATION_BYTES = 1 << 20

/** Read an attest-pq or attest-lb answer, capped before it is parsed. */
async function readBundle(res: Response): Promise<AttestationBundle> {
  if (res.status !== 200) {
    try {
      await res.body?.cancel()
    } catch {
      // Best-effort release; the non-200 status is the error.
    }
    fail("verification_failed", `attestation endpoint returned HTTP ${res.status}`)
  }
  const body = await readCapped(res, MAX_ATTESTATION_BYTES)
  if (body === undefined) {
    fail(
      "verification_failed",
      `attestation endpoint returned more than ${MAX_ATTESTATION_BYTES} bytes`,
    )
  }
  return parseShallowJson(bytesToUtf8(body)) as AttestationBundle
}
