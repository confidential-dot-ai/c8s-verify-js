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
  type SnpMinTcb,
  type VerifyPolicy,
} from "./verify.js"
import {
  deriveChannel,
  generateXWingKeyPair,
  xwingDecapsulate,
  type XWingKeyPair,
} from "./keyagreement.js"
import type { Channel, WireRecord } from "./channel.js"
import { cborEncode, cborDecode } from "./cbor.js"
import { bytesToBase64Url, bytesToUtf8, utf8ToBytes } from "./base64.js"
import { C8sVerifyError, fail } from "./errors.js"
import type { TdxImage } from "./manifest.js"
import type { RtmrPins } from "./pins.js"
import type { BindingPin, Rtmr3Binding } from "./binding.js"
import { validateCollateral, type TdxCollateral } from "./collateral.js"
import { validateTdxTcbPolicy, type TdxTcbStatus } from "./tdx-tcb.js"
import {
  parseImages,
  publishedPolicy,
  type CollateralPolicy,
  type ImagePin,
  type PublishedCache,
} from "./published.js"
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
export { requireVerified, verifyAttestation, verifyAttestLB, verifyEvidence } from "./verify.js"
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
export type { HardwareClaims, TcbClaim } from "./hardware.js"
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
export type { CollateralPolicy } from "./published.js"
export type { TdxTcbResult, TdxTcbStatus } from "./tdx-tcb.js"
// Signed route manifests: verify a /.well-known/c8s/routes body yourself.
export { verifyPublishedRoutes } from "./routes.js"
export type { PublishedRoutes, RouteFloor } from "./routes.js"
export { decodePEM, decodeOnePEM, encodePEM } from "./pem.js"
export { generateNonce } from "./nonce.js"
export { initVerifier, collateralNeeded, evaluateEnvelope, verifyEnvelope } from "./wasm-loader.js"
export type {
  Evidence,
  SnpEvidence,
  AzSnpEvidence,
  AzTdxEvidence,
  TdxEvidence,
} from "./evidence-types.js"

const WELL_KNOWN = "/.well-known/c8s"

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

export interface RequestInit {
  method?: string
  /**
   * Request headers: a plain record, or ordered [name, value] pairs when a
   * field repeats (Cookie). Duplicate pairs reach the backend intact. Without
   * a `Host` field, `Host` is the base URL's host; more than one is refused.
   * Names and values must be strings.
   */
  headers?: Record<string, string> | [string, string][]
  body?: string | Uint8Array
}

export interface TunnelResponse {
  status: number
  /** First value of each field. Use headersList for repeated fields. */
  headers: Record<string, string>
  /** Every header field in response order as [name, value] pairs. */
  headersList: [string, string][]
  bytes: Uint8Array
  text: () => string
}

/** Response envelope decoded from a sealed tunnel record. */
interface ResponseEnvelope {
  status: number
  headers?: [string, string][]
  body?: Uint8Array
}

interface SessionOptions {
  baseUrl: string
  prefix: string
  fetch: typeof fetch
  channel: Channel
  sessionId: string
  attestation: AttestationResult
  /** The operator-signed manifest the evidence binds; requests it does not route are refused. */
  routes?: PublishedRoutes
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
      this.taImages = parseImages(opts.taImages, "taImages")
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
    this.prefix = opts.wellKnownPrefix ?? WELL_KNOWN
    this.allowPartial = opts.allowPartial === true
    const f = opts.fetch ?? globalThis.fetch?.bind(globalThis)
    if (!f) {
      throw new C8sVerifyError("invalid_request", "no fetch implementation available")
    }
    this.fetch = f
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
  async fetchAttestation(nonce: Uint8Array, keyPair: XWingKeyPair): Promise<AttestationBundle> {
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
  async connect(): Promise<Session> {
    const keyPair = await generateXWingKeyPair()
    const { attestation, routes } = await this.attest(
      (nonce) => this.fetchAttestation(nonce, keyPair),
      (bundle, nonce, policy) =>
        verifyAttestationWith(verifiersOf(this), bundle, nonce, policy, keyPair.ek),
    )
    const sharedSecret = await xwingDecapsulate(keyPair, attestation.keyExchange.xwingCt)
    const channel = await deriveChannel(
      "client",
      sharedSecret,
      attestation.keyAgreementContext,
      attestation.keyExchange.sessionId,
    )

    return new Session({
      baseUrl: this.baseUrl,
      prefix: this.prefix,
      fetch: this.fetch,
      channel,
      sessionId: bytesToBase64Url(attestation.keyExchange.sessionId),
      attestation,
      routes,
    })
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
    const { attestation } = await this.attest(
      (nonce) => this.fetchAttestLB(nonce),
      (bundle, nonce, policy) =>
        verifyAttestLBWith(verifiersOf(this), bundle, nonce, policy, {
          observedServingLeafSha256,
          live: true,
        }),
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
   * The policy and route steps both handshakes share, retried once when the
   * handshake and publication agree on a revision below the floor (most
   * likely a replica that has not caught up).
   */
  private async attest<R extends Pick<AttestationResult, "routeDigest" | "verdict" | "notProven">>(
    fetchBundle: (nonce: Uint8Array) => Promise<AttestationBundle>,
    verify: (bundle: AttestationBundle, nonce: Uint8Array, policy: VerifyPolicy) => Promise<R>,
  ): Promise<{ attestation: R; routes?: PublishedRoutes }> {
    try {
      return await this.attestOnce(fetchBundle, verify)
    } catch (e) {
      if (!(e instanceof C8sVerifyError) || e.details.reason !== "below_floor") {
        throw e
      }
      return this.attestOnce(fetchBundle, verify)
    }
  }

  private async attestOnce<
    R extends Pick<AttestationResult, "routeDigest" | "verdict" | "notProven">,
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
    const derivePolicy = async (): Promise<VerifyPolicy> =>
      taImages === undefined
        ? this.policy
        : {
            ...this.policy,
            platform: this.policy.platform ?? "tdx",
            ...(await publishedPolicy(
              verifiersOf(this),
              this.fetch,
              this._url(this.prefix),
              taImages,
              this.operatorKeys,
              this.taCollateral ?? this.policy,
              this.published,
            )),
          }
    const policy = await derivePolicy()
    const nonce = generateNonce()
    const bundle = await fetchBundle(nonce)
    let attestation: R
    try {
      attestation = await verify(bundle, nonce, policy)
    } catch (e) {
      // The router may have applied a routes entry after the chain was read:
      // read the new entries and check the same evidence once more.
      if (taImages === undefined || !(e instanceof C8sVerifyError) || e.code !== "route_denied") {
        throw e
      }
      attestation = await verify(bundle, nonce, await derivePolicy())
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

/**
 * An established, verified, over-encrypted session with the LB.
 */
export class Session {
  readonly baseUrl: string
  readonly prefix: string
  private readonly _fetch: typeof fetch
  readonly channel: Channel
  readonly sessionId: string
  /** Verification result: measurement, platform, cert info, warnings, ... */
  readonly attestation: AttestationResult
  private readonly _host: string
  private readonly _routes?: PublishedRoutes

  constructor(o: SessionOptions) {
    this.baseUrl = o.baseUrl
    this._host = originHost(o.baseUrl)
    this.prefix = o.prefix
    this._fetch = o.fetch
    this.channel = o.channel
    this.sessionId = o.sessionId
    this.attestation = o.attestation
    this._routes = o.routes
  }

  /**
   * Channel-binding exporter (32 bytes): derived by both ends from the shared
   * secret under the attested transcript, never sent on the wire. The sidecar
   * hands the backend the same value as the X-C8s-Exporter header, so an
   * application can bind bearer credentials to this exact channel.
   */
  get exporter(): Uint8Array {
    return this.channel.exporter
  }

  /**
   * Make an over-encrypted request to the LB. The entire request — method, path,
   * headers, and body — is sealed with AES-256-GCM and sent to the tunnel
   * endpoint, so a TLS-terminating proxy in front of the LB sees only ciphertext.
   * The LB enclave decrypts it, forwards the plaintext request to the backend
   * (over the cluster raTLS mesh), and seals the response back.
   *
   * The router routes by the sealed `Host` header, so `path` must be in origin
   * form (start with `/`) and the headers may carry at most one `Host`. With
   * `routeOperatorKeys`, a request the attested manifest routes to no backend
   * is refused (`route_unmatched`); connect again to attest a newer manifest.
   */
  async fetch(path: string, init: RequestInit = {}): Promise<TunnelResponse> {
    if (typeof path !== "string" || !path.startsWith("/")) {
      fail("invalid_request", `request path must start with "/", got ${JSON.stringify(path)}`)
    }
    const method = (init.method ?? "GET").toUpperCase()
    const bodyBytes =
      init.body === undefined
        ? new Uint8Array(0)
        : typeof init.body === "string"
          ? utf8ToBytes(init.body)
          : init.body
    const headerPairs = withHost(
      Array.isArray(init.headers) ? init.headers : Object.entries(init.headers ?? {}),
      this._host,
    )
    if (this._routes !== undefined) {
      const host = headerPairs.find(([name]) => name.toLowerCase() === "host")?.[1] ?? ""
      if (!this._routes.routes(host, path)) {
        fail(
          "route_unmatched",
          `the attested route manifest (revision ${this._routes.revision}) routes no backend for ` +
            `Host ${JSON.stringify(host)} and path ${JSON.stringify(path)}`,
        )
      }
    }

    const envelope = {
      method,
      path,
      headers: headerPairs,
      body: bodyBytes,
    }
    const reqRecord = await this.channel.sealRequest(cborEncode(envelope))

    const res = await this._fetch(`${this.baseUrl}${this.prefix}/tunnel`, {
      method: "POST",
      headers: {
        "content-type": "application/cbor",
        "x-c8s-session": this.sessionId,
      },
      body: cborEncode({
        seq: reqRecord.seq,
        ct: reqRecord.ct,
      }),
    })
    if (!res.ok) {
      fail("channel_error", `over-encrypted request returned HTTP ${res.status}`)
    }
    const respRecord = cborDecode(new Uint8Array(await res.arrayBuffer())) as unknown as WireRecord
    const respEnvelope = cborDecode(
      await this.channel.openResponse(respRecord, reqRecord.seq),
    ) as unknown as ResponseEnvelope
    const headersList = responseHeaderPairs(respEnvelope.headers)
    const bytes = respEnvelope.body ?? new Uint8Array(0)
    return {
      status: respEnvelope.status,
      headers: firstValues(headersList),
      headersList,
      bytes,
      text: () => bytesToUtf8(bytes),
    }
  }
}

/**
 * The Host a sealed request defaults to: the base URL's host, with its port
 * when non-default. A relative base URL resolves against the page.
 */
function originHost(baseUrl: string): string {
  let url: URL | undefined
  try {
    url = new URL(baseUrl)
  } catch {
    try {
      const page: unknown = globalThis.location?.href
      if (typeof page === "string") {
        url = new URL(baseUrl, page)
      }
    } catch {
      // Reported below with the expected form; a runtime may throw on `location`.
    }
  }
  if (url === undefined || !["http:", "https:"].includes(url.protocol) || url.host === "") {
    fail(
      "invalid_request",
      `baseUrl ${JSON.stringify(baseUrl)} must be https://HOST[:PORT] (or http), or a path ` +
        "resolved against the page",
    )
  }
  return url.host
}

/** Return the request headers with exactly one Host field: the caller's, or `host` appended. */
function withHost(pairs: [string, string][], host: string): [string, string][] {
  let hosts = 0
  for (const pair of pairs) {
    if (!Array.isArray(pair) || typeof pair[0] !== "string" || typeof pair[1] !== "string") {
      fail("invalid_request", "request headers must be [name, value] string pairs")
    }
    const name = pair[0].toLowerCase()
    if (name === "upgrade") {
      fail("invalid_request", "the tunnel carries one buffered response, not a protocol upgrade")
    }
    if (name === "host") {
      if (pair[1].trim() === "") {
        fail("invalid_request", "request Host header is empty")
      }
      hosts++
    }
  }
  if (hosts > 1) {
    fail("invalid_request", `request carries ${hosts} Host headers; the router accepts one`)
  }
  if (hosts === 1) {
    return pairs
  }
  return [...pairs, ["Host", host]]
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

/** First value of each field, for the collapsed record view. */
function firstValues(pairs: [string, string][]): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [name, value] of pairs) {
    if (!(name in out)) {
      out[name] = value
    }
  }
  return out
}

/** Validate a response envelope's header pair list, refusing anything else. */
function responseHeaderPairs(headers: ResponseEnvelope["headers"]): [string, string][] {
  if (headers === undefined || headers === null) {
    return []
  }
  if (!Array.isArray(headers)) {
    fail("channel_error", "malformed headers in response envelope")
  }
  for (const pair of headers) {
    if (
      !Array.isArray(pair) ||
      pair.length !== 2 ||
      typeof pair[0] !== "string" ||
      typeof pair[1] !== "string"
    ) {
      fail("channel_error", "malformed header pair in response envelope")
    }
  }
  return headers
}
