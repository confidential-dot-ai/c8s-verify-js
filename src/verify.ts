// The verification policy layer. Wraps the attestation-rs WASM verifier and the
// X.509 chain check, and turns their raw outputs into a pass/fail decision against
// a caller-supplied policy (expected measurements, platform, freshness binding).

import * as z from "zod/mini"
import { collateralNeeded, verifyEnvelope } from "./wasm-loader.js"
import { assertsCA, verifyCertChain, type Certificate, type ChainResult } from "./x509.js"
import { decodePEM } from "./pem.js"
import {
  bytesToBase64,
  bytesToHex,
  base64ToBytes,
  constantTimeEqual,
  hexToBytes,
  strictBase64UrlToBytes,
} from "./base64.js"
import { C8sVerifyError, fail, quoteWire } from "./errors.js"
import { CALLER_REGISTER_HEX, CANONICAL_REGISTER_HEX } from "./formats.js"
import { validateNamedPlatform, validatePlatform } from "./platforms.js"
import type { Evidence, SnpEvidence } from "./evidence-types.js"
import {
  BINDING_ATTEST_LB,
  BINDING_ATTEST_PQ,
  ROUTE_DIGEST_BYTES,
  SERVING_LEAF_SHA256_BYTES,
  identityTranscriptHash,
  lbTranscriptHash,
  selectPinnedCA,
  verifyMeshIdentityProof,
  type MeshIdentityProof,
} from "./identity.js"
import {
  OID_MATCHED_WORKLOAD,
  allowlistDigestHex,
  parseAllowlist,
  parseMatchedWorkload,
  resolveWorkload,
} from "./workload.js"
import { requireTdxImage, type TdxImage } from "./manifest.js"
import {
  decodeRouterKey,
  verifyRouterKey,
  type RouterKey,
  type RouterKeyMember,
} from "./router-key-proof.js"
import {
  enforceTdxTcb,
  validateTdxTcbPolicy,
  type TdxTcbResult,
  type TdxTcbStatus,
  type WasmTcbStatus,
} from "./tdx-tcb.js"
import {
  heldCollateral,
  validateCollateral,
  type CallerCollateral,
  type TdxCollateral,
} from "./collateral.js"
import {
  matchJournal,
  resolveBinding,
  type BindingPin,
  type ResolvedBinding,
  type Rtmr3Binding,
} from "./binding.js"
import {
  judgePolicyHistory,
  replayMeasuredPolicies,
  validateMeasuredPolicies,
  type LeafPolicy,
} from "./rtmr3.js"
import {
  parseInitDataHash,
  policyPinDigests,
  resolveRegisterPins,
  sandboxIdFromLeaf,
  validateSandboxId,
  type RegisterPins,
  type RtmrPins,
} from "./pins.js"

/** The WASM hardware verifier; a parameter so tests can stand in for a quote. */
export interface Verifiers {
  collateralNeeded: typeof collateralNeeded
  verify: typeof verifyEnvelope
}

const WASM: Verifiers = {
  collateralNeeded,
  verify: verifyEnvelope,
}

// Kept out of the public API so a C8sClient cannot be made to skip the quote.
const clientVerifiers = new WeakMap<object, Verifiers>()

/** Make `client` verify with `verifiers` instead of the WASM build. Tests only. */
export function injectVerifiers<T extends object>(client: T, verifiers: Verifiers): T {
  clientVerifiers.set(client, verifiers)
  return client
}

/** The hardware verifiers `client` uses: injected ones, else the WASM build. */
export function verifiersOf(client: object): Verifiers {
  return clientVerifiers.get(client) ?? WASM
}

/**
 * Minimum SEV-SNP TCB floor: security patch levels (SPLs) the reported TCB
 * must meet or exceed, component by component. Values come from AMD security
 * bulletins for the deployment's processor generation; `fmc` exists only on
 * Turin and a floor requiring it rejects reports that do not carry it.
 */
export interface SnpMinTcb {
  bootloader: number
  tee: number
  snp: number
  microcode: number
  fmc?: number
}

export interface VerifyPolicy {
  /**
   * Accepted launch digests (hex SHA-384). Required unless `tdxImage` is set;
   * the two are mutually exclusive.
   */
  measurements?: string[]
  /** default "snp"; also "tdx" (bare-metal Intel TDX) */
  platform?: string
  /**
   * SEV-SNP processor generation ("milan" | "genoa" | "turin"), pinned out of
   * band. `platform: "snp"` only — TDX declares none, so a pin elsewhere
   * would enforce nothing and is rejected rather than dropped.
   *
   * Optional: the verifier picks the VEK chain from the report, not from the
   * generation the response declares. A pin requires both the declared
   * generation and the chain the verifier used to be this one.
   */
  generation?: string
  /**
   * Default true: report_data must bind the selected session transcript.
   * false is for recorded evidence and requires `meshCaPem`: a derived mesh CA
   * is authenticated only by that binding.
   */
  requireFreshness?: boolean
  /**
   * Mesh CA pinned out of band. Optional: the required anchor is this pin OR
   * `allowlist`. When absent, the anchor is the transcript-committed CA
   * selected from the served chain — the identity transcript authenticates
   * the choice, and the verdict is deployment-class rather than
   * specific-cluster (see {@link AttestationResult.trustClass}).
   */
  meshCaPem?: string
  /**
   * Exact canonical allowlist bytes (`GET /allowlist` response, or the output
   * of the canonicalization tool), pinned out of band. A string is
   * UTF-8-encoded verbatim, never parsed-and-reserialized — the stamp commits
   * SHA-256 over these exact bytes.
   *
   * Pinning it requires the mesh leaf to carry a matched-workload stamp whose
   * allowlist digest equals SHA-256 of these bytes, and resolves the stamped
   * name in this document. Serves as the trust anchor when `meshCaPem` is
   * absent.
   */
  allowlist?: Uint8Array | string
  /**
   * Expected matched-workload name. Requires the mesh leaf to carry a stamp
   * naming exactly this workload. The stamp is CA-vouched, so this is
   * enforced only after the chain check — which either anchor provides.
   */
  workloadName?: string
  /**
   * Validity reference time for the mesh certificate chain (default now).
   * The hardware verifier judges vendor certificates and collateral at the
   * current clock.
   */
  at?: Date
  /**
   * Expected TDX RTMR[3] (96 hex chars), pinned out of band. Optional.
   *
   * `measurements` pins the *code*, but the c8s images are open source and
   * reproducible, so a valid launch digest only proves "a genuine instance of
   * the audited build on real silicon" — which an attacker can also stand up
   * and proxy you to. RTMR[3] is extended after launch with the operator key
   * bound at boot (and any per-workload measurements chained onto it), so it
   * is unique to a deployment. Pinning it is what makes the verdict "this
   * operator's cluster" rather than "some genuine cluster".
   *
   * Complements `meshCaPem`, which pins the mesh CA held by the Trust Authority
   * (TA). The operator key can outlive a mesh CA rotation or image rebuild,
   * so its pin can be published in advance.
   *
   * Pin the bare operator-key seed. A node that measures its allowlist
   * policies extends RTMR[3] once per policy after the seed and reports the
   * list as the bundle's `measured_policies`; it is accepted when a prefix of
   * that list replays from the pin to the quoted register (see
   * {@link AttestationResult.measuredPolicies}); a non-empty replayed history
   * leaves the verdict partial unless `pinPolicies` judges it. Without this
   * pin the list is ignored.
   *
   * TDX only — the register does not exist on SNP, and the verifier consults
   * it only on the TDX path. Combining it with any other platform is rejected
   * rather than silently ignored.
   */
  expectedRtmr3?: string
  /**
   * The operator public key PEM, verbatim: the bytes the guest initrd hashed.
   * Pins RTMR[3] to the bare operator-key seed,
   * SHA-384(0x00*48 ‖ SHA-384(pem)), as `c8s verify --operator-pkey` does.
   * Excludes `expectedRtmr3` and `rtmrs[3]`; requires `tdxImage`.
   */
  operatorPublicKeyPem?: string
  /**
   * TDX runtime registers pinned by index (96 hex chars each), as
   * `c8s verify --rtmr` takes them. `1` and `2` pin the guest kernel and
   * rootfs by hand and exclude `tdxImage`; `3` is `expectedRtmr3` under the
   * `c8s verify` rule that it requires `tdxImage` (by-hand `1` and `2` do not
   * count, so `{ 1, 2, 3 }` is rejected).
   */
  rtmrs?: RtmrPins
  /**
   * RTMR[3] as attestation-go's runtimemeasure convention binds it: the seed
   * of the launch file `anchor` (or of the file whose SHA-384 is
   * `anchorDigest`), extended with exactly `extends`, or with a prefix of
   * the guest's `journal`, which may run ahead of the quote. A mismatch fails
   * with `rtmr3_denied`; {@link AttestationResult.rtmr3Extends} lists the
   * workloads proven. TDX platforms only; excludes the other RTMR[3] pins.
   * Requires `tdxImage`: RTMR[3] is guest-extendable, so it proves what ran
   * only in a guest whose image is pinned.
   */
  rtmr3Binding?: Rtmr3Binding
  /**
   * HOSTDATA as runtimemeasure binds it: SHA-256 of the launch file `anchor`,
   * or `anchorDigest` itself. A mismatch fails with `init_data_denied`.
   * `platform: "snp"` only; excludes `initDataHash`, which pins the same
   * field.
   */
  hostDataBinding?: BindingPin
  /**
   * The allowlists the node may have enforced, as `c8s verify --pin-policy`
   * takes them: `sha256:<64 lowercase hex>` digests, or the documents
   * themselves (the exact canonical bytes `GET /allowlist` serves; a string
   * is a JSON document hashed as UTF-8 verbatim). Requires an RTMR[3] pin. Every policy in
   * the replayed history, and the policy the mesh leaf was issued under,
   * must be one of these, or the verdict fails
   * (`policy_history_not_pinned`); an empty history fails too
   * (`policy_history_absent`). An unstamped leaf, a stamp without
   * `meshCaPem`, or evidence not bound to this check's nonce leave the
   * verdict partial.
   */
  pinPolicies?: (string | Uint8Array)[]
  /**
   * Expected init-data digest: SHA-256 hex of the init-data document the
   * guest carries, as `c8s verify --init-data` takes it. Compared against
   * HOST_DATA on SNP and MRCONFIGID on TDX (`init_data_denied` on a
   * mismatch).
   */
  initDataHash?: string
  /**
   * Expected CRI pod sandbox ID on the mesh leaf, as `c8s verify
   * --sandbox-id` takes it (`sandbox_denied` otherwise). Requires
   * `meshCaPem`: the TA's signature on the leaf is what vouches for the ID.
   */
  sandboxId?: string
  /**
   * The complete TDX guest-image pin: MRTD + RTMR[1] + RTMR[2] as one tuple,
   * each exactly 96 lowercase hex chars, published with the image build (feed
   * a manifest file to {@link parseImageManifest}). `measurements` alone pins
   * only MRTD, which covers the TDVF firmware — the guest kernel and rootfs
   * land in RTMR[1]/RTMR[2], so only the tuple identifies the image. All three
   * registers are compared exactly against the verified claims, and the tuple
   * replaces `measurements` rather than adding to it: a separate launch-digest
   * list could only admit an image the tuple does not describe, so passing
   * both is rejected. All three registers or none: a partial tuple is
   * rejected rather than partially enforced.
   *
   * Required for TDX verification unless `allowIncompleteTdxImage: true` is
   * set, since MRTD alone covers only the TDVF firmware.
   *
   * TDX only — SNP's launch measurement already covers the full image and has
   * no runtime-register equivalent, so combining this with any other platform
   * is rejected rather than silently ignored.
   */
  tdxImage?: TdxImage
  /**
   * Allow an MRTD-only TDX policy (`measurements` without `tdxImage` or both
   * `rtmrs[1]` and `rtmrs[2]`). Default false: incomplete TDX image policies
   * fail with `measurement_incomplete`, even when `meshCaPem` is pinned.
   */
  allowIncompleteTdxImage?: boolean
  /**
   * Accepted route digests, each 64 lowercase hex characters: SHA-256 of a
   * route manifest, as `c8s routes digest` prints it. Optional. When set, a
   * bundle whose route digest is not one of these fails (`route_denied`).
   * Pass the old and the new digest together to roll a manifest over.
   */
  routeDigests?: string[]
  /**
   * Minimum SEV-SNP TCB floor, pinned from AMD security bulletins. A verified
   * report whose reported TCB is below any component fails closed
   * (`tcb_denied`). Measurement pinning does not replace this: a genuine,
   * correctly-measured guest on unpatched platform firmware verifies without
   * it. `platform: "snp"` only — TDX has its own TCB model, so
   * the pin is rejected elsewhere rather than silently dropped.
   */
  minTcb?: SnpMinTcb
  /**
   * DER-encoded AMD KDS VCEK CRL for the deployment's processor generation
   * (`https://kdsintf.amd.com/vcek/v1/<product>/crl`), fetched or stapled by
   * the caller — the WASM verifier cannot reach AMD KDS itself. SNP
   * platforms only, and required there: every verdict checks the VEK's chain
   * against it, and without it verification fails with
   * `collateral_required`. The bytes need no transport trust: the verifier
   * checks the CRL's signature against the bundled AMD root. A revoked ASK
   * or ASVK, or a CRL outside its thisUpdate..nextUpdate window, fails with
   * `collateral_denied`.
   */
  snpCrl?: Uint8Array
  /**
   * DER AMD KDS VLEK CRL (`https://kdsintf.amd.com/vlek/v1/<product>/crl`),
   * for a report signed by a VLEK instead of a VCEK. Same rules as
   * {@link snpCrl}; a VLEK-signed report without it fails with
   * `collateral_required`.
   */
  snpVlekCrl?: Uint8Array
  /**
   * Intel PCS collateral for the quote, fetched by the caller (Intel PCS sends
   * no CORS headers, so the browser cannot fetch it). TDX platforms only, and
   * required there: every verdict checks PCK revocation, the TD QE identity
   * and the TCB status (`tdxTcb`), and without it verification fails with
   * `collateral_required`. Revoked or out-of-date collateral fails with
   * `collateral_denied`.
   */
  tdxCollateral?: TdxCollateral
  /**
   * TDX TCB statuses the verdict accepts; any other fails with `tcb_denied`.
   * Default `["UpToDate"]`: list any other status to accept it. `Revoked`
   * and `NoMatchingLevel` are never accepted. TDX platforms only.
   */
  tdxTcbStatuses?: TdxTcbStatus[]
}

export interface AttestationBundle {
  version: string
  platform: string
  /**
   * SNP processor generation the responder declares. Not used to verify: the
   * verifier picks the VEK chain from the report. On `platform: "snp"` it must
   * name that chain (case-insensitive) and equal a
   * {@link VerifyPolicy.generation} pin exactly.
   */
  generation: string
  nonce: string
  evidence: Evidence
  /** PEM chain containing the router's mesh leaf followed by its issuing CA. */
  ta_cert_pem: string
  /** Nonempty public TLS credential mode, included verbatim in the identity transcript. */
  front_door_mode: string
  /** attest-pq: echo of the client's X-Wing encapsulation key (base64url, 1216 bytes). */
  xwing_ek?: string
  /** attest-pq: the server's X-Wing ciphertext (base64url, 1120 bytes). */
  xwing_ct?: string
  /** attest-pq: the session identifier (base64url, 16 bytes), committed by report_data. */
  session_id?: string
  /**
   * attest-lb: SHA-256 (base64url) of the serving TLS leaf the router
   * presents, committed by report_data.
   */
  serving_leaf_sha256?: string
  /**
   * SHA-256 of the route manifest the router had applied (64 lowercase hex),
   * committed by the transcript.
   */
  route_digest: string
  identity_proof: MeshIdentityProof
  /**
   * The node's journal of allowlist-policy digests measured into RTMR[3]
   * after the seed, in order. Outside the transcript: read only under an
   * `expectedRtmr3` pin, and trusted only as far as it replays.
   */
  measured_policies?: string[]
  /**
   * attest-pq: seconds a session may stay unused before the router retires
   * it. Unauthenticated: used for scheduling only.
   */
  session_idle_ttl?: number
  /**
   * attest-pq: seconds after the handshake at which the router retires the
   * session. Unauthenticated: used for scheduling and as the erasure
   * deadline, at most 5 hours.
   */
  session_max_age?: number
}

/** Claims block inside the WASM verifier's JSON result. */
export interface WasmClaims {
  launch_digest: string
  report_data?: string
  [key: string]: unknown
}

/**
 * The WASM verifier's verdict JSON. A check field is `true` when the rule
 * held, `false` when it broke, and `null` when no param asked for it.
 */
export interface WasmVerifyResult {
  platform: string
  passed: boolean
  report_data_match: boolean | null
  /** TDX MRCONFIGID against the init-data digest. */
  init_data_match?: boolean | null
  /** SNP HOST_DATA against the init-data digest. */
  host_data_match?: boolean | null
  /** SNP launch digest against the accepted ones. */
  launch_digest_match?: boolean | null
  /** TDX MRTD against the accepted ones. */
  mrtd_match?: boolean | null
  /** RTMR[0..3] against their pins. */
  rtmr_match?: (boolean | null)[]
  /** No CRL revokes the endorsement chain (SNP: the VEK's ASK/ASVK; TDX: the PCK chain). */
  crl_ok?: boolean | null
  min_tcb_met?: boolean | null
  tcb_status?: WasmTcbStatus | null
  tcb_status_accepted?: boolean | null
  /** Every piece of collateral the verdict used, e.g. `amd-crl genoa`. */
  collateral?: WasmCollateralUsed[]
  claims: WasmClaims
}

/** A piece of vendor collateral a verdict used. */
export interface WasmCollateralUsed {
  /** For example `amd-crl genoa`, `amd-crl genoa vlek`, `tcb-info 70a06d070000`. */
  name: string
  from?: string
  version?: number | null
  /** Unix seconds. */
  next_update?: number | null
  /** Inside its thisUpdate..nextUpdate window at the verifier's clock. */
  current: boolean
  /** Past nextUpdate but inside attestation-rs's 7-day grace, which this library refuses. */
  stale?: boolean
  floor?: number
}

export interface CertInfo {
  subjectCN: string | null
  issuerCN: string | null
  sha256: string
  caSha256: string
  notAfter: string
}

/** A verified matched-workload stamp, surfaced on the result. */
export interface WorkloadInfo {
  /** The stamped (and, when pinned, matched) workload name. */
  name: string
  /** Allowlist store version the stamp's match was decided under. */
  allowlistVersion: string
  /** Hex SHA-256 of the canonical allowlist bytes the stamp commits to. */
  allowlistDigestHex: string
}

export interface AttestationResult extends EvidenceResult {
  /**
   * Whether report_data binds the session transcript. With
   * `requireFreshness: false` it is compared only on bare `snp`, and is
   * `null` elsewhere.
   */
  reportDataMatch: boolean | null
  /** true only when the identity transcript is hardware-bound (report_data matched). */
  identityBound: boolean
  /**
   * Verified identity transcript hash used as the HKDF salt. Hardware-bound
   * only when {@link identityBound} is true.
   */
  keyAgreementContext: Uint8Array
  /** The decoded, echo-checked key exchange: our ek, the server's ct, the session id. */
  keyExchange: KeyExchangeEcho
  /**
   * The router key, when verification asked for it (`{ routerKey: true }`):
   * committed by report_data and signed by the mesh leaf. `routerDigest` is
   * the leaf stamp's allowlist digest, empty for an unstamped leaf.
   */
  routerKey?: { key: RouterKey; routerDigest: Uint8Array }
  /** The front-door credential model the endpoint committed into the verified transcript. */
  frontDoorMode: string
  /**
   * The route digest (64 lowercase hex) the verified transcript commits: the
   * route manifest the router had applied when it admitted the session.
   */
  routeDigest: string
  /**
   * How the route digest was checked: `"pinned"` against `routeDigests`,
   * `"operator-signed"` against the manifest the router publishes, verified
   * under `routeOperatorKeys` (C8sClient only), or `"unverified"`: reported,
   * not checked.
   */
  routePolicy: "pinned" | "operator-signed" | "unverified"
  /** The revision of the operator-signed manifest; set with `"operator-signed"`. */
  routeRevision?: number
  cert: CertInfo
  /**
   * The mesh leaf's verified matched-workload stamp. Present only when a
   * workload policy (`workloadName` and/or `allowlist`) was pinned and every
   * check passed; without a pin the stamp is not read at all.
   */
  workload?: WorkloadInfo
  /**
   * What the verdict identifies. `"specific-cluster"` iff `meshCaPem` was
   * pinned: the chain anchors to a CA the caller chose out of band.
   * `"deployment-class"` means the CA was derived from the transcript
   * commitment — the verdict says "a genuine instance of this measured
   * deployment", never "my cluster"; a genuine clone cluster booted from the
   * same measured images and policy is indistinguishable by public inputs.
   */
  trustClass: "deployment-class" | "specific-cluster"
  /** The mesh leaf's pod sandbox ID; present only when `sandboxId` was pinned and matched. */
  sandboxId?: string
}

/** The policy-history judgement; see {@link AttestationResult.verdict}. */
export type Verdict = "verified" | "partial"

/** Warning added to verdicts whose route digest was not verified by a route policy. */
export const UNVERIFIED_ROUTE_WARNING =
  "route policy is unverified: no routeDigests or routeOperatorKeys checked the route manifest the router applied"

/** Fail with `policy_history_unproven` on a `"partial"` verdict. */
export function requireVerified(result: { verdict: Verdict; notProven?: string[] }): void {
  if (result.verdict === "verified") {
    return
  }
  fail(
    "policy_history_unproven",
    `the node's policy history is not proven: ${result.notProven?.join("; ")} ` +
      "(pass pinPolicies, or allowPartial to accept a partial verdict)",
    {
      details: {
        notProven: result.notProven,
      },
    },
  )
}

/** The verdict fields for what a policy-history judgement left unproven. */
function verdictOf(notProven: string[]): { verdict: Verdict; notProven?: string[] } {
  return notProven.length === 0
    ? {
        verdict: "verified",
      }
    : {
        verdict: "partial",
        notProven,
      }
}

/** Best-effort error message for embedding in a typed failure. */
function errMessage(e: unknown): string {
  return String((e as { message?: unknown })?.message ?? e)
}

/** The platforms the TDX-only policy rules apply to. */
const TDX_PLATFORMS = new Set(["tdx"])

function isTdxPlatform(platform: string): boolean {
  return TDX_PLATFORMS.has(platform.trim().toLowerCase())
}

/** How the TDX-only policy rules name the platforms they accept. */
const TDX_PLATFORM_LIST = [...TDX_PLATFORMS].map((p) => JSON.stringify(p)).join(" | ")

/**
 * The platforms this library's SNP-only policy rules (minTcb, snpCrl) apply
 * to.
 */
const SNP_PLATFORMS = new Set(["snp"])

/** How the SNP-only policy rules name the platforms they accept. */
const SNP_PLATFORM_LIST = [...SNP_PLATFORMS].map((p) => JSON.stringify(p)).join(" | ")

function isSnpPlatform(platform: string): boolean {
  return SNP_PLATFORMS.has(platform.trim().toLowerCase())
}

/** A NaN Date would pass every validity window and serialize as null. */
function validateAt(at: Date | undefined): void {
  if (at !== undefined && !(at instanceof Date && Number.isFinite(at.getTime()))) {
    fail("invalid_request", "at must be a valid Date")
  }
}

/** An SPL component: an integer in a u8's range. */
const Spl = z.int().check(z.minimum(0), z.maximum(255))

const SnpMinTcbSchema = z.object({
  bootloader: Spl,
  tee: Spl,
  snp: Spl,
  microcode: Spl,
  fmc: z.optional(Spl),
})

/** Parse a minimum SNP TCB floor; SNP platforms only. */
function parseMinTcb(platform: string, minTcb: SnpMinTcb | undefined): SnpMinTcb | undefined {
  if (minTcb === undefined) {
    return undefined
  }
  if (!isSnpPlatform(platform)) {
    fail(
      "invalid_request",
      `minTcb requires an SNP platform (${SNP_PLATFORM_LIST}; got ${JSON.stringify(platform)}): the SEV-SNP TCB floor has no meaning elsewhere, so the pin could not be enforced`,
    )
  }
  try {
    const parsed = SnpMinTcbSchema.safeParse(readMinTcbComponents(minTcb))
    if (parsed.success) {
      return parsed.data
    }
  } catch (cause) {
    failMinTcb(cause)
  }
  failMinTcb()
}

/** Read the caller's minTcb option once; a getter that throws makes the floor malformed. */
export function readMinTcb(o: Pick<VerifyPolicy, "minTcb">): SnpMinTcb | undefined {
  try {
    return o.minTcb
  } catch (cause) {
    failMinTcb(cause)
  }
}

/** Each component read once into a plain object, so the parsed floor is the one enforced. */
function readMinTcbComponents(minTcb: SnpMinTcb): SnpMinTcb {
  const { bootloader, tee, snp, microcode, fmc } = minTcb
  return { bootloader, tee, snp, microcode, fmc }
}

function failMinTcb(cause?: unknown): never {
  fail(
    "invalid_request",
    "minTcb components (bootloader, tee, snp, microcode, and optional fmc) must each be an integer 0–255",
    cause === undefined ? undefined : { cause },
  )
}

/** The collateral policy {@link VerifyPolicy} and {@link VerifyEvidenceOptions} share. */
interface CollateralOptions extends CallerCollateral {
  minTcb?: SnpMinTcb
  tdxTcbStatuses?: TdxTcbStatus[]
}

/** A validated collateral policy: the values the hardware verifier enforces. */
interface CheckedCollateral extends CallerCollateral {
  minTcb?: SnpMinTcb
  tcbStatuses?: readonly TdxTcbStatus[]
}

/** Validate the collateral policy, reading each field once. */
export function validateCollateralPolicy(
  platform: string,
  o: CollateralOptions,
): CheckedCollateral {
  const minTcb = parseMinTcb(platform, readMinTcb(o))
  const caller = {
    snpCrl: o.snpCrl,
    snpVlekCrl: o.snpVlekCrl,
    tdxCollateral: o.tdxCollateral,
  }
  validateCollateral(isSnpPlatform(platform), isTdxPlatform(platform), platform, caller)
  const tcbStatuses = validateTdxTcbPolicy(
    isTdxPlatform(platform),
    platform,
    copyList(o.tdxTcbStatuses),
  )
  return { ...caller, minTcb, tcbStatuses }
}

/** A private copy of a caller's list, so the entries validated are the entries used. */
export function copyList<T>(list: T): T {
  return Array.isArray(list) ? (Array.from(list) as T) : list
}

/** What the hardware verifier is asked to enforce. */
interface HardwareRequest extends CheckedCollateral {
  platform: string
  evidence: Evidence
  /** The freshness anchor to enforce, when enforced. */
  reportData?: Uint8Array
  initData?: Uint8Array
  /** Accepted launch digests (hex); empty accepts any. */
  measurements: string[]
  /** RTMR pins (hex) compared exactly. */
  rtmrs: RtmrPins
  /** The SEV-SNP generation, declared or pinned, the VEK chain must be AMD's for. */
  generation?: string
  rtmr3Pin?: ResolvedBinding
  hostDataPin?: ResolvedBinding
}

/** The attestation-rs params for `req`, keyed by its platform. */
function policiesFor(req: HardwareRequest): string {
  const b64 = (hex: string) => bytesToBase64(hexToBytes(hex.toLowerCase()))
  const params: Record<string, unknown> = {}
  if (req.reportData !== undefined) {
    params.report_data = bytesToBase64(req.reportData)
  }
  const digests = req.measurements.length > 0 ? req.measurements.map(b64) : undefined
  if (isSnpPlatform(req.platform)) {
    if (req.initData !== undefined) {
      params.host_data = bytesToBase64(req.initData)
    }
    if (digests !== undefined) {
      params.launch_digest = digests
    }
    if (req.minTcb !== undefined) {
      const { bootloader, tee, snp, microcode, fmc } = req.minTcb
      params.min_tcb = { bootloader, tee, snp, microcode, ...(fmc !== undefined ? { fmc } : {}) }
    }
    if (req.hostDataPin !== undefined) {
      params.host_data_binding = req.hostDataPin.params
    }
  } else {
    if (req.initData !== undefined) {
      params.init_data = bytesToBase64(req.initData)
    }
    if (digests !== undefined) {
      params.mrtd = digests
    }
    for (const i of [1, 2, 3] as const) {
      const pin = req.rtmrs[i]
      if (pin !== undefined) {
        params[`rtmr${i}`] = [b64(pin)]
      }
    }
    params.accepted_tcb_statuses = req.tcbStatuses
    // A journal may run ahead of the quote: its prefix is matched after.
    if (req.rtmr3Pin !== undefined && req.rtmr3Pin.journal === undefined) {
      params.rtmr3_binding = req.rtmr3Pin.params
    }
  }
  return JSON.stringify({
    [req.platform]: params,
  })
}

/**
 * Verify the evidence in WASM with every pin in `req` pushed into the
 * verifier, then check the verdict holds each of them: a field the verifier
 * left unchecked fails closed, so a build that ignored a param can never
 * read as a pin that held.
 */
async function verifyHardware(
  verifiers: Verifiers,
  req: HardwareRequest,
): Promise<WasmVerifyResult> {
  const envelope = JSON.stringify({
    platform: req.platform,
    evidence: req.evidence,
  })
  const policies = policiesFor(req)
  let result: WasmVerifyResult
  try {
    const needed = JSON.parse(await verifiers.collateralNeeded(envelope)) as string[]
    const held = heldCollateral(needed, req)
    result = JSON.parse(
      await verifiers.verify(envelope, policies, JSON.stringify(held)),
    ) as WasmVerifyResult
  } catch (e) {
    if (e instanceof C8sVerifyError) {
      throw e
    }
    verifierFailure(e, req)
  }
  if (result.platform !== req.platform) {
    fail("verification_failed", `unexpected platform ${result.platform}, want ${req.platform}`)
  }
  const unchecked = requested(req).filter((field) => checkOf(result, field) !== true)
  if (result.passed !== true || unchecked.length > 0) {
    rejectWith(unchecked.length > 0 ? unchecked : ["passed"], result, req)
  }
  const outdated = outdatedCollateral(result)
  if (outdated.length > 0) {
    rejectWith(outdated, result, req)
  }
  if (req.generation !== undefined) {
    // VCEK and VLEK chains of one generation share its ARK.
    const crl = `amd-crl ${req.generation.toLowerCase()}`
    if (!result.collateral?.some((c) => c.name === crl || c.name === `${crl} vlek`)) {
      fail(
        "verification_failed",
        `the verifier did not check the VEK against AMD's ${req.generation} chain, the declared or pinned generation`,
        {
          details: {
            generation: req.generation,
            collateral: result.collateral?.map((c) => c.name),
          },
        },
      )
    }
  }
  return result
}

/**
 * The collateral the verdict used outside its validity window. attestation-rs
 * passes a piece up to 7 days past its nextUpdate; this library does not. A
 * verdict that lists no collateral fails too: every route needs some.
 */
function outdatedCollateral(result: WasmVerifyResult): string[] {
  const used: unknown = result.collateral
  if (!Array.isArray(used) || used.length === 0) {
    return ["collateral none listed"]
  }
  return (used as Partial<WasmCollateralUsed>[])
    .filter((c) => c?.current !== true)
    .map((c) => `collateral ${String(c?.name)} not current`)
}

/** The verified report's version: the SNP report's (u32 LE at offset 0), 0 on TDX. */
function reportVersionOf(platform: string, evidence: Evidence): number {
  if (!isSnpPlatform(platform)) {
    return 0
  }
  const report = base64ToBytes((evidence as SnpEvidence).attestation_report)
  if (report.length < 4) {
    fail("verification_failed", "SNP report too short")
  }
  return new DataView(report.buffer, report.byteOffset, 4).getUint32(0, true)
}

/** The verdict fields that must be `true` for `req`. */
function requested(req: HardwareRequest): string[] {
  const snp = isSnpPlatform(req.platform)
  const fields = ["crl_ok"]
  if (req.reportData !== undefined) {
    fields.push("report_data_match")
  }
  if (req.initData !== undefined) {
    fields.push(snp ? "host_data_match" : "init_data_match")
  }
  if (req.measurements.length > 0) {
    fields.push(snp ? "launch_digest_match" : "mrtd_match")
  }
  if (req.minTcb !== undefined) {
    fields.push("min_tcb_met")
  }
  if (req.hostDataPin !== undefined) {
    fields.push("host_data_binding_match")
  }
  if (req.rtmr3Pin !== undefined && req.rtmr3Pin.journal === undefined) {
    fields.push("rtmr3_binding_match")
  }
  if (!snp) {
    fields.push("tcb_status_accepted")
    for (const i of [1, 2, 3] as const) {
      if (req.rtmrs[i] !== undefined) {
        fields.push(`rtmr_match[${i}]`)
      }
    }
  }
  return fields
}

function checkOf(result: WasmVerifyResult, field: string): unknown {
  const rtmr = /^rtmr_match\[(\d)\]$/.exec(field)
  if (rtmr) {
    return result.rtmr_match?.[Number(rtmr[1])]
  }
  return (result as unknown as Record<string, unknown>)[field]
}

/** Map a verifier throw to its typed failure. */
function verifierFailure(e: unknown, req: HardwareRequest): never {
  const kind = (e as { kind?: unknown })?.kind
  if (kind === "policy_rejected") {
    const { failures, result } = e as { failures?: unknown; result?: unknown }
    rejectWith(
      Array.isArray(failures) ? failures.map(String) : [],
      result as WasmVerifyResult | undefined,
      req,
      e,
    )
  }
  if (kind === "collateral_unavailable") {
    fail("collateral_required", `the verifier lacks collateral: ${errMessage(e)}`, {
      cause: e,
    })
  }
  if (kind === "bad_request") {
    fail("invalid_request", `the verifier refused the policy: ${errMessage(e)}`, {
      cause: e,
    })
  }
  if (kind === "platform_not_allowed") {
    fail("verification_failed", `the evidence is not ${req.platform}: ${errMessage(e)}`, {
      cause: e,
    })
  }
  fail("verification_failed", `hardware attestation failed: ${errMessage(e)}`, {
    cause: e,
  })
}

/**
 * Fail with the code of the most significant broken rule. `details.failures`
 * lists every rule the verifier names, `details.result` is its verdict.
 */
function rejectWith(
  failures: string[],
  result: WasmVerifyResult | undefined,
  req: HardwareRequest,
  cause?: unknown,
): never {
  const has = (...names: string[]) => failures.some((f) => names.includes(f))
  const base = { failures, ...(result !== undefined ? { result } : {}) }
  const opts = (details: Record<string, unknown> = {}) => ({
    details: { ...details, ...base },
    cause,
  })
  const listed = failures.join(", ")
  if (has("crl_ok") || failures.some((f) => f.startsWith("collateral "))) {
    fail(
      "collateral_denied",
      `a certificate in the endorsement chain is revoked, or the revocation collateral is out of date (${listed})`,
      opts(),
    )
  }
  if (has("tcb_status_accepted")) {
    const tcb = result?.tcb_status
    fail(
      "tcb_denied",
      `TDX TCB status is ${tcb?.tcb_status}, not one of the accepted ${req.tcbStatuses?.join(", ")}: genuine silicon, but platform firmware or configuration the policy does not accept`,
      opts({
        status: tcb?.tcb_status,
        fmspc: tcb?.fmspc,
        accepted: req.tcbStatuses,
      }),
    )
  }
  if (has("min_tcb_met")) {
    fail(
      "tcb_denied",
      "reported SNP TCB is below the pinned minimum: genuine silicon, but platform firmware older than the policy floor",
      opts({
        minTcb: req.minTcb,
      }),
    )
  }
  if (has("report_data_match")) {
    fail(
      "report_data_mismatch",
      "report_data does not bind the expected session and identity transcript (stale or substituted evidence)",
      opts({
        expected: req.reportData && bytesToHex(req.reportData),
        got: result?.claims.report_data,
      }),
    )
  }
  if (has("host_data_binding_match")) {
    fail(
      "init_data_denied",
      "HOSTDATA is not the hostDataBinding pin's: the guest was launched with another anchor",
      opts({
        got: result?.claims.init_data,
      }),
    )
  }
  if (has("init_data_match", "host_data_match")) {
    fail(
      "init_data_denied",
      "the evidence commits an init-data digest other than initDataHash",
      opts({
        expected: req.initData && bytesToHex(req.initData),
      }),
    )
  }
  if (has("launch_digest_match", "mrtd_match")) {
    const measurement = String(result?.claims.launch_digest).toLowerCase()
    fail(
      "measurement_denied",
      `launch digest ${measurement} is not in the allowlist`,
      opts({
        measurement,
        allowed: req.measurements.map((m) => m.toLowerCase()),
      }),
    )
  }
  for (const i of [1, 2] as const) {
    if (has(`rtmr_match[${i}]`)) {
      fail(
        "rtmr_denied",
        `RTMR[${i}] (guest ${i === 1 ? "kernel" : "rootfs"}) is not the pinned value: the TD is not running the pinned guest image, even though its launch digest may match`,
        opts({
          register: `rtmr_${i}`,
          expected: req.rtmrs[i],
        }),
      )
    }
  }
  if (has("rtmr_match[3]", "rtmr3_binding_match")) {
    fail(
      "rtmr3_denied",
      "RTMR[3] does not match the pinned value: this is a genuine TEE, but not the deployment the pin was taken from",
      opts({
        register: "rtmr_3",
        ...(req.rtmrs[3] !== undefined
          ? {
              expected: req.rtmrs[3],
            }
          : {}),
        got: result && rtmrFromClaims(result, 3),
      }),
    )
  }
  fail("verification_failed", `the verifier rejected the evidence: ${listed}`, opts())
}

/** The TDX verifier reports the registers under claims.platform_data. */
function rtmrFromClaims(result: WasmVerifyResult, idx: number): unknown {
  const pd = result.claims.platform_data as Record<string, unknown> | undefined
  return pd?.[`rtmr_${idx}`]
}

/**
 * The `rtmrsPinned` entry an `rtmr3Binding` pin proves: the verified RTMR[3].
 * A claim that is absent or malformed fails closed.
 */
function boundRtmr3(result: WasmVerifyResult): string {
  const got = rtmrFromClaims(result, 3)
  if (typeof got !== "string" || !CANONICAL_REGISTER_HEX.test(got)) {
    fail("rtmr3_denied", "the verifier held the RTMR[3] binding but reported no RTMR[3]", {
      details: {
        register: "rtmr_3",
        got,
      },
    })
  }
  return `3:${got}`
}

/**
 * Enforce the RTMR[1]/RTMR[2] half of a TDX image pin against the VERIFIED
 * claims (the tuple's MRTD is enforced as the only accepted launch digest
 * instead). Register-exact lowercase-hex comparison; an absent or malformed
 * claim fails closed — a claim that cannot be compared must never read as a
 * pin that held. Returns the `rtmrsPinned` entries ("<idx>:<hex>") recorded on
 * the result. Exported for direct testing of the fail-closed paths; callers
 * go through {@link verifyAttestation} / {@link verifyEvidence}.
 */
export function enforceTdxImagePins(result: WasmVerifyResult, image: TdxImage): string[] {
  return [
    enforceRegisterPin(result, 1, "guest kernel", image.rtmr1, "rtmr_denied"),
    enforceRegisterPin(result, 2, "guest rootfs", image.rtmr2, "rtmr_denied"),
  ]
}

/**
 * Compare one RTMR against a pin, using the VERIFIED claims as the source of
 * truth. Register-exact lowercase-hex comparison; an absent or malformed claim
 * fails closed, because a claim that cannot be compared must never read as a
 * pin that held. Returns the `rtmrsPinned` entry ("<idx>:<hex>").
 */
function enforceRegisterPin(
  result: WasmVerifyResult,
  idx: number,
  meaning: string,
  want: string,
  code: "rtmr_denied" | "rtmr3_denied",
): string {
  const got = rtmrFromClaims(result, idx)
  if (typeof got !== "string" || !CANONICAL_REGISTER_HEX.test(got)) {
    fail(
      code,
      `cannot enforce the RTMR[${idx}] pin: the verified claims carry no well-formed ` +
        `rtmr_${idx} — refusing to report a pin that was never compared`,
      {
        details: {
          register: `rtmr_${idx}`,
          expected: want,
          got,
        },
      },
    )
  }
  if (got !== want) {
    fail(
      code,
      idx === 3
        ? "RTMR[3] does not match the pinned value: this is a genuine TEE, but not the " +
            "deployment the pin was taken from"
        : `RTMR[${idx}] (${meaning}) is ${got}, expected ${want}: the TD is not running the ` +
            "pinned guest image, even though its launch digest may match",
      {
        details: {
          register: `rtmr_${idx}`,
          expected: want,
          got,
        },
      },
    )
  }
  return `${idx}:${want}`
}

/**
 * Enforce the RTMR[3] pin against the verified claims. With measured policies
 * the register may also be the pin extended by a prefix of them; that prefix
 * is returned (empty when the register equals the pin) for
 * {@link judgePolicyHistory}. Exported for direct testing; callers go through
 * {@link verifyAttestation} / {@link verifyEvidence}.
 */
export function enforceRtmr3Pin(
  result: WasmVerifyResult,
  pin: Uint8Array,
  measured: string[],
): string[] {
  const want = bytesToHex(pin)
  const got = rtmrFromClaims(result, 3)
  if (
    measured.length > 0 &&
    typeof got === "string" &&
    CANONICAL_REGISTER_HEX.test(got) &&
    got !== want
  ) {
    const replayed = replayMeasuredPolicies(want, measured, got)
    if (replayed === undefined) {
      fail(
        "rtmr3_denied",
        "RTMR[3] does not match the pinned value, and the node's measured policy list " +
          "does not replay from it: this is a genuine TEE, but not the deployment the pin " +
          "was taken from",
        {
          details: {
            expected: want,
            got,
            measuredPolicies: measured,
          },
        },
      )
    }
    return replayed
  }
  enforceRegisterPin(result, 3, "deployment identity", want, "rtmr3_denied")
  return []
}

/** The workloads RTMR[3] proves under an `rtmr3Binding` pin, if one is set. */
async function bindingExtends(
  result: WasmVerifyResult,
  pin: ResolvedBinding | undefined,
): Promise<string[] | undefined> {
  if (pin === undefined) {
    return undefined
  }
  if (pin.journal === undefined) {
    return pin.params.extends ?? []
  }
  const n = await matchJournal(JSON.stringify(result), pin, {
    register: "rtmr_3",
    got: rtmrFromClaims(result, 3),
    failures: ["rtmr3_binding_match"],
    result,
  })
  return pin.journal.slice(0, n)
}

interface PreparedIdentity {
  chain: ChainResult
  proof: MeshIdentityProof
  transcript: Uint8Array
  frontDoorMode: string
  routeDigest: string
}

/**
 * The launch digests a verdict accepts. `tdxImage` and `measurements` are
 * mutually exclusive, as in the c8s and TEErminator verifiers: the tuple pins
 * MRTD exactly, so a second list could only admit a firmware the tuple's
 * RTMR[1]/RTMR[2] were never measured under. An empty result means no pin.
 */
function acceptedMeasurements(
  measurements: string[] | undefined,
  tdxImage: TdxImage | undefined,
): string[] {
  if (measurements !== undefined) {
    if (!Array.isArray(measurements)) {
      fail("invalid_request", "measurements must be an array of hex strings")
    }
    for (const m of measurements) {
      if (typeof m !== "string" || !CALLER_REGISTER_HEX.test(m)) {
        fail(
          "invalid_request",
          `measurements entry ${JSON.stringify(m)} is not 96 hex characters (SHA-384)`,
        )
      }
    }
    if (tdxImage !== undefined && measurements.length > 0) {
      fail(
        "invalid_request",
        "measurements and tdxImage are mutually exclusive: the tuple pins MRTD, RTMR[1] and " +
          "RTMR[2] exactly against one build, so a separate launch-digest list could only " +
          "admit an image it does not describe",
      )
    }
  }
  return tdxImage !== undefined ? [tdxImage.mrtd] : (measurements ?? [])
}

const ROUTE_DIGEST_HEX = new RegExp(`^[0-9a-f]{${ROUTE_DIGEST_BYTES * 2}}$`)

/** Validate the routeDigests pin set; shared with the client constructor. */
export function validateRouteDigests(routeDigests: string[] | undefined): void {
  if (routeDigests === undefined) {
    return
  }
  if (!Array.isArray(routeDigests) || routeDigests.length === 0) {
    fail(
      "invalid_request",
      "routeDigests must be a non-empty array when set: an empty pin set accepts nothing",
    )
  }
  for (const digest of routeDigests) {
    if (typeof digest !== "string" || !ROUTE_DIGEST_HEX.test(digest)) {
      fail(
        "invalid_request",
        `routeDigests entry ${JSON.stringify(digest)} is not ${ROUTE_DIGEST_BYTES * 2} lowercase hex characters`,
      )
    }
  }
}

const RouteDigestSchema = z.string().check(z.regex(ROUTE_DIGEST_HEX))

/**
 * Check the response's route digest for the transcript. The value is not
 * trusted here: the transcript recomputed from it fails unless it is the
 * digest the evidence commits.
 */
function parseRouteDigest(digest: unknown): string {
  const parsed = RouteDigestSchema.safeParse(digest)
  if (!parsed.success) {
    fail(
      "identity_binding",
      `attestation response route_digest must be ${ROUTE_DIGEST_BYTES * 2} lowercase hex characters, got ${JSON.stringify(digest)}`,
      {
        details: {
          field: "route_digest",
        },
      },
    )
  }
  return parsed.data
}

/** Check a transcript-verified route digest against the pin set. */
function enforceRouteDigests(digest: string, pins: string[] | undefined): void {
  if (pins === undefined || pins.includes(digest)) {
    return
  }
  fail(
    "route_denied",
    `the evidence binds route digest ${digest}, want one of ${pins.join(", ")}`,
    {
      details: {
        expected: [...pins],
        got: digest,
      },
    },
  )
}

/** A validated policy's derived pins. */
export interface ResolvedPins {
  registers: RegisterPins
  pinDigests?: string[]
  initDataHash?: Uint8Array
  rtmr3Binding?: ResolvedBinding
  hostDataBinding?: ResolvedBinding
}

type BindingPinOptions = Pick<VerifyPolicy, "rtmr3Binding" | "hostDataBinding" | "tdxImage">

/** Validate the binding pins against the platform and the other pins on their fields. */
function bindingPins(
  platform: string,
  o: BindingPinOptions,
  registers: RegisterPins,
  initDataHash: Uint8Array | undefined,
): Pick<ResolvedPins, "rtmr3Binding" | "hostDataBinding"> {
  const out: Pick<ResolvedPins, "rtmr3Binding" | "hostDataBinding"> = {}
  if (o.rtmr3Binding !== undefined) {
    if (!isTdxPlatform(platform)) {
      fail(
        "invalid_request",
        `rtmr3Binding requires a TDX platform (${TDX_PLATFORM_LIST}; got ${JSON.stringify(platform)})`,
      )
    }
    if (registers.rtmr3 !== undefined) {
      fail(
        "invalid_request",
        "rtmr3Binding excludes expectedRtmr3, operatorPublicKeyPem and rtmrs[3]: they pin the same register",
      )
    }
    if (o.tdxImage === undefined) {
      fail(
        "invalid_request",
        "rtmr3Binding requires tdxImage (by-hand rtmrs[1] and rtmrs[2] do not count): a guest " +
          "running an image the host chose can extend RTMR[3] with any anchor and digests",
      )
    }
    out.rtmr3Binding = resolveBinding("rtmr3Binding", o.rtmr3Binding, 48)
  }
  if (o.hostDataBinding !== undefined) {
    if (platform !== "snp") {
      fail(
        "invalid_request",
        `hostDataBinding requires platform "snp" (got ${JSON.stringify(platform)}): TDX has no HOSTDATA`,
      )
    }
    if (initDataHash !== undefined) {
      fail("invalid_request", "hostDataBinding excludes initDataHash: both pin HOSTDATA")
    }
    const pin = resolveBinding("hostDataBinding", o.hostDataBinding, 32)
    if (pin.journal !== undefined || pin.params.extends !== undefined) {
      fail(
        "invalid_request",
        "hostDataBinding takes no extends or journal: HOSTDATA is fixed at launch",
      )
    }
    out.hostDataBinding = pin
  }
  return out
}

type RegisterPinOptions = Pick<
  VerifyPolicy,
  "expectedRtmr3" | "operatorPublicKeyPem" | "rtmrs" | "tdxImage"
>

/**
 * Resolve the register pins and refuse them off TDX: a pin the verifier would
 * silently drop is worse than no pin, because the caller believes it holds.
 */
function registerPins(platform: string, o: RegisterPinOptions): RegisterPins {
  const { expectedRtmr3, operatorPublicKeyPem, rtmrs, tdxImage } = o
  const set = [
    expectedRtmr3 !== undefined && "expectedRtmr3",
    operatorPublicKeyPem !== undefined && "operatorPublicKeyPem",
    rtmrs !== undefined && "rtmrs",
  ].find((name) => name !== false)
  if (set !== undefined && !isTdxPlatform(platform)) {
    fail(
      "invalid_request",
      `${set} requires a TDX platform (${TDX_PLATFORM_LIST}; got ${JSON.stringify(platform)}): the runtime measurement registers are TDX-only, so the pin could not be enforced`,
    )
  }
  return resolveRegisterPins({
    expectedRtmr3,
    operatorPublicKeyPem,
    rtmrs,
    imagePinned: tdxImage !== undefined,
  })
}

function validateTdxImagePlatform(platform: string): void {
  if (!isTdxPlatform(platform)) {
    fail(
      "invalid_request",
      `tdxImage requires a TDX platform (${TDX_PLATFORM_LIST}; got ${JSON.stringify(platform)}): SNP's launch measurement already covers the full image and has no runtime-register equivalent, so the pin could not be enforced`,
    )
  }
}

/** A validated policy's pins, and the policy values each read once for enforcement. */
interface CheckedPolicy {
  pins: ResolvedPins
  generation?: string
  routeDigests?: string[]
}

function validatePolicy(policy: VerifyPolicy): CheckedPolicy {
  if (!policy) {
    fail("invalid_request", "verification policy is required")
  }
  validatePlatform(policy.platform ?? "snp")
  validateAt(policy.at)
  // The required anchor: a mesh CA pinned out of band, OR canonical allowlist
  // bytes enforced against the stamp on the derived-CA chain. Both together is
  // fine (specific-cluster plus policy skew detection); neither leaves the
  // measurement pins anchoring nothing cluster- or deployment-specific.
  if (policy.meshCaPem !== undefined) {
    if (typeof policy.meshCaPem !== "string" || policy.meshCaPem.trim() === "") {
      fail("identity_binding", "meshCaPem must be a non-empty PEM string when set")
    }
  }
  if (policy.allowlist !== undefined) {
    const empty =
      typeof policy.allowlist === "string"
        ? policy.allowlist.length === 0
        : !(policy.allowlist instanceof Uint8Array) || policy.allowlist.length === 0
    if (empty) {
      fail(
        "invalid_request",
        "allowlist must be the non-empty exact canonical document bytes (or the same as a " +
          "verbatim UTF-8 string)",
      )
    }
  }
  if (policy.meshCaPem === undefined && policy.allowlist === undefined) {
    fail(
      "identity_binding",
      "verification requires an anchor: pin meshCaPem out of band (specific-cluster), or pin " +
        "the exact canonical allowlist bytes to enforce against the mesh leaf's " +
        "matched-workload stamp (deployment-class)",
    )
  }
  if (policy.workloadName !== undefined) {
    if (typeof policy.workloadName !== "string" || policy.workloadName === "") {
      fail(
        "invalid_request",
        "workloadName must be a non-empty workload entry name — an empty pin that enforces " +
          "nothing is worse than no pin",
      )
    }
  }
  const generation = policy.generation
  validateGeneration(policy.platform ?? "snp", generation)
  const pins = validatePins(policy)
  if (policy.tdxImage !== undefined) {
    validateTdxImagePlatform(policy.platform ?? "snp")
    requireTdxImage("tdxImage", policy.tdxImage)
  }
  if (
    policy.allowIncompleteTdxImage !== undefined &&
    typeof policy.allowIncompleteTdxImage !== "boolean"
  ) {
    fail("invalid_request", "allowIncompleteTdxImage must be a boolean when set")
  }
  const routeDigests = copyList(policy.routeDigests)
  validateRouteDigests(routeDigests)
  if (acceptedMeasurements(policy.measurements, policy.tdxImage).length === 0) {
    fail(
      "invalid_request",
      "verification requires a non-empty measurement allowlist, or tdxImage on TDX",
    )
  }
  return { pins, generation, routeDigests }
}

const GENERATIONS = ["milan", "genoa", "turin"]

/**
 * Validate a SEV-SNP generation pin. Same rule as the register pins: a pin the
 * verifier would silently drop is worse than no pin.
 */
function validateGeneration(platform: string, generation: unknown): void {
  if (generation === undefined) {
    return
  }
  if (typeof generation !== "string" || !GENERATIONS.includes(generation)) {
    fail("invalid_request", 'generation must be "milan", "genoa" or "turin" when set')
  }
  if (platform !== "snp") {
    fail(
      "invalid_request",
      `generation requires platform "snp" (got ${JSON.stringify(platform)}): TDX has no generation, so the pin could not be enforced`,
    )
  }
}

/** Validate and resolve the pins that mirror `c8s verify`; shared with the client constructor. */
export function validatePins(policy: VerifyPolicy): ResolvedPins {
  const registers = registerPins(policy.platform ?? "snp", policy)
  const pinDigests = policyPinDigests(
    policy.pinPolicies,
    registers.rtmr3 !== undefined && policy.tdxImage !== undefined,
  )
  const initDataHash = parseInitDataHash(policy.initDataHash)
  validateSandboxId(policy.sandboxId)
  if (policy.sandboxId !== undefined && policy.meshCaPem === undefined) {
    fail(
      "invalid_request",
      "sandboxId requires meshCaPem: the TA's signature on the leaf is what vouches for the ID, " +
        "and only a pinned CA authenticates that signature",
    )
  }
  if (policy.requireFreshness === false && policy.meshCaPem === undefined) {
    fail(
      "invalid_request",
      "requireFreshness:false requires meshCaPem: a derived mesh CA is authenticated only by " +
        "report_data binding the identity transcript",
    )
  }
  return {
    registers,
    pinDigests,
    initDataHash,
    ...bindingPins(policy.platform ?? "snp", policy, registers, initDataHash),
  }
}

/** Decode a 96-hex-char RTMR[3] pin. Callers validate the shape first. */
function decodeRtmr3(hex: string): Uint8Array {
  const out = new Uint8Array(48)
  for (let i = 0; i < 48; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

/** The decoded key-exchange half of the bundle. */
export interface KeyExchangeEcho {
  xwingEk: Uint8Array
  xwingCt: Uint8Array
  sessionId: Uint8Array
}

const KeyExchangeFieldsSchema = z.object({
  nonce: z.string(),
  xwing_ek: z.string(),
  xwing_ct: z.string(),
  session_id: z.string(),
})

function decodeKeyExchange(
  bundle: AttestationBundle,
  sentNonce: Uint8Array,
  expectedEk: Uint8Array | undefined,
): KeyExchangeEcho {
  const { nonce, xwing_ek, xwing_ct, session_id }: Partial<AttestationBundle> = bundle ?? {}
  const parsed = KeyExchangeFieldsSchema.safeParse({ nonce, xwing_ek, xwing_ct, session_id })
  if (!parsed.success) {
    fail(
      "invalid_request",
      "attestation bundle is missing nonce, xwing_ek, xwing_ct, or session_id fields",
    )
  }
  const fields = parsed.data

  let echoed: Uint8Array
  try {
    echoed = strictBase64UrlToBytes(fields.nonce)
  } catch (cause) {
    fail("invalid_request", "attestation bundle nonce is not canonical unpadded base64url", {
      cause,
    })
  }
  if (!constantTimeEqual(echoed, sentNonce)) {
    fail("nonce_mismatch", "attestation bundle nonce does not match the nonce we sent")
  }

  let decoded: KeyExchangeEcho
  try {
    decoded = {
      xwingEk: strictBase64UrlToBytes(fields.xwing_ek),
      xwingCt: strictBase64UrlToBytes(fields.xwing_ct),
      sessionId: strictBase64UrlToBytes(fields.session_id),
    }
  } catch (cause) {
    fail(
      "invalid_request",
      "attestation bundle key-exchange fields are not canonical unpadded base64url",
      { cause },
    )
  }
  // Exactly like the nonce echo: a live client sent its own encapsulation key
  // and must see it committed, or the evidence speaks for someone else's
  // exchange. Offline re-verification of a saved bundle passes undefined.
  if (expectedEk !== undefined && !constantTimeEqual(decoded.xwingEk, expectedEk)) {
    fail("key_binding", "attestation bundle xwing_ek does not echo the key we sent")
  }
  return decoded
}

const MeshIdentityProofSchema = z.object({
  algorithm: z.string(),
  leaf_sha256: z.string(),
  mesh_ca_sha256: z.string(),
  signature: z.string(),
})

/** Read and parse the proof once, failing as identity_binding even when a read throws. */
function parseIdentityProof(bundle: AttestationBundle): MeshIdentityProof {
  try {
    const parsed = MeshIdentityProofSchema.safeParse(bundle.identity_proof)
    if (parsed.success) {
      return parsed.data
    }
  } catch (cause) {
    fail("identity_binding", "attestation response omitted or malformed identity_proof", { cause })
  }
  fail("identity_binding", "attestation response omitted or malformed identity_proof")
}

const TaCertPemSchema = z.string().check(z.refine((pem) => pem.trim() !== ""))

const FrontDoorModeSchema = z.string().check(z.minLength(1))

/** The identity fields of a response, each read once. */
interface IdentityFields {
  proof: MeshIdentityProof
  taCertPem: string
  frontDoorMode: string
  /** 64 lowercase hex. */
  routeDigest: string
}

/**
 * Check the response's identity fields. `version` must be exactly the binding
 * id the caller's endpoint selects: the other protocol's bundle, or a stale
 * pre-cutover c8s-verify/v1 bundle, carries otherwise-valid evidence for a
 * DIFFERENT trust decision, so it is rejected here rather than adapted to.
 */
function parseIdentityFields(bundle: AttestationBundle, binding: HandshakeBinding): IdentityFields {
  const version = bundle.version
  if (version !== binding.version) {
    fail(
      "identity_binding",
      `attestation response has version ${quoteWire(version)}, want ${binding.version}`,
    )
  }
  const proof = parseIdentityProof(bundle)
  const taCertPem = TaCertPemSchema.safeParse(bundle.ta_cert_pem)
  if (!taCertPem.success) {
    fail("identity_binding", "attestation response omitted ta_cert_pem")
  }
  const frontDoorMode = FrontDoorModeSchema.safeParse(
    binding.version === BINDING_ATTEST_LB ? binding.frontDoorMode : bundle.front_door_mode,
  )
  if (!frontDoorMode.success) {
    fail("identity_binding", "attestation response omitted front_door_mode")
  }
  return {
    proof,
    taCertPem: taCertPem.data,
    frontDoorMode: frontDoorMode.data,
    routeDigest: parseRouteDigest(bundle.route_digest),
  }
}

/**
 * What a handshake's transcript commits besides the mesh chain and route
 * digest: the attest-pq key exchange, or the attest-lb serving leaf.
 */
type HandshakeBinding =
  | { version: typeof BINDING_ATTEST_PQ; keyExchange: KeyExchangeEcho; routerKey?: RouterKeyMember }
  | { version: typeof BINDING_ATTEST_LB; servingLeafSha256: Uint8Array; frontDoorMode: string }

function transcriptOf(
  binding: HandshakeBinding,
  frontDoorMode: string,
  nonce: Uint8Array,
  leafDer: Uint8Array,
  caDer: Uint8Array,
  routeDigest: Uint8Array,
): Promise<Uint8Array> {
  if (binding.version === BINDING_ATTEST_LB) {
    return lbTranscriptHash(
      frontDoorMode,
      nonce,
      binding.servingLeafSha256,
      leafDer,
      caDer,
      routeDigest,
    )
  }
  const { xwingEk, xwingCt, sessionId } = binding.keyExchange
  return identityTranscriptHash(
    frontDoorMode,
    xwingEk,
    xwingCt,
    sessionId,
    nonce,
    leafDer,
    caDer,
    routeDigest,
    binding.routerKey,
  )
}

async function prepareIdentity(
  fields: IdentityFields,
  binding: HandshakeBinding,
  nonce: Uint8Array,
  policy: VerifyPolicy,
  warnings: string[],
): Promise<PreparedIdentity> {
  if (!["ta", "webpki", "acme"].includes(fields.frontDoorMode)) {
    warnings.push("unrecognized front_door_mode: the public TLS credential type is unknown")
  }

  const leafBlocks = decodePEM(fields.taCertPem, "CERTIFICATE")
  if (leafBlocks.length === 0) {
    fail("invalid_cert", "identity verification requires a served leaf certificate")
  }

  let selectedCA: Uint8Array | undefined
  if (policy.meshCaPem !== undefined) {
    const pinnedCAs = decodePEM(policy.meshCaPem, "CERTIFICATE")
    if (pinnedCAs.length === 0) {
      fail("invalid_cert", "meshCaPem contains no PEM CERTIFICATE block")
    }
    // Multi-block meshCaPem means "every block in here is independently
    // trusted", and selectPinnedCA will happily anchor to whichever one the
    // proof names. That is the documented contract, but it is also what a
    // caller gets by accident if they pass a chain the *server* handed them —
    // at which point the pin is not a pin.
    if (pinnedCAs.length > 1) {
      warnings.push(
        `meshCaPem pins ${pinnedCAs.length} certificates and each is independently trusted as ` +
          "an anchor; pass a single CA",
      )
    }
    selectedCA = await selectPinnedCA(fields.proof, pinnedCAs)
    if (!selectedCA) {
      fail("identity_binding", "identity proof does not name any pinned mesh CA")
    }
  } else {
    // No pin: derive the anchor from the SERVED chain (blocks after the leaf)
    // by the proof's mesh_ca_sha256 commitment. Selection alone trusts
    // nothing — the transcript verification that follows binds the selected
    // CA's digest into hardware-signed report_data and the leaf's proof of
    // possession, which is what authenticates the choice. The verdict is
    // deployment-class: the CA identifies the deployment the evidence came
    // from, not a cluster the caller chose (see AttestationResult.trustClass).
    selectedCA = await selectPinnedCA(fields.proof, leafBlocks.slice(1))
    if (!selectedCA) {
      fail(
        "identity_binding",
        "no served CA certificate matches the identity proof's mesh CA commitment, so the " +
          "anchor cannot be derived from this response",
      )
    }
  }
  const chain = await verifyCertChain(leafBlocks[0], selectedCA, {
    at: policy.at,
    pinnedCA: policy.meshCaPem !== undefined,
  })
  const transcript = await transcriptOf(
    binding,
    fields.frontDoorMode,
    nonce,
    chain.leaf.der,
    chain.ca.der,
    hexToBytes(fields.routeDigest),
  )
  return {
    chain,
    proof: fields.proof,
    transcript,
    frontDoorMode: fields.frontDoorMode,
    routeDigest: fields.routeDigest,
  }
}

function exactRegisterPins(
  policy: Pick<VerifyPolicy, "tdxImage">,
  registers: RegisterPins,
  measuredPolicies: readonly string[],
): RtmrPins {
  return {
    1: policy.tdxImage?.rtmr1 ?? registers.rtmr1,
    2: policy.tdxImage?.rtmr2 ?? registers.rtmr2,
    // INVARIANT: Replay measured history against the verified RTMR[3] claim.
    3: measuredPolicies.length === 0 ? registers.rtmr3 : undefined,
  }
}

function verifiedRegisterPins(
  result: WasmVerifyResult,
  policy: Pick<VerifyPolicy, "tdxImage">,
  registers: RegisterPins,
  rtmr3Extends: readonly string[] | undefined,
): string[] {
  const pinned: string[] = []
  if (policy.tdxImage !== undefined) {
    pinned.push(...enforceTdxImagePins(result, policy.tdxImage))
  }
  pinned.push(...enforceManualRegisterPins(result, registers))
  if (registers.rtmr3 !== undefined) {
    pinned.push(`3:${registers.rtmr3}`)
  }
  if (rtmr3Extends !== undefined) {
    pinned.push(boundRtmr3(result))
  }
  return pinned
}

/** RTMR[1]/RTMR[2] pins set by hand, as `rtmrsPinned` entries. */
function enforceManualRegisterPins(result: WasmVerifyResult, pins: RegisterPins): string[] {
  const out: string[] = []
  if (pins.rtmr1 !== undefined) {
    out.push(enforceRegisterPin(result, 1, "guest kernel", pins.rtmr1, "rtmr_denied"))
  }
  if (pins.rtmr2 !== undefined) {
    out.push(enforceRegisterPin(result, 2, "guest rootfs", pins.rtmr2, "rtmr_denied"))
  }
  return out
}

/**
 * Enforce `sandboxId` against the chain-verified mesh leaf. The ID is
 * CA-vouched, so it runs only after the chain check.
 */
function enforceSandboxId(leaf: Certificate, want: string | undefined): string | undefined {
  if (want === undefined) {
    return undefined
  }
  const got = sandboxIdFromLeaf(leaf)
  if (got !== want) {
    fail(
      "sandbox_denied",
      got === undefined
        ? "the mesh leaf carries no sandbox ID, but sandboxId is pinned"
        : `the mesh leaf names sandbox ${quoteWire(got)}, not the pinned ${quoteWire(want)}`,
      {
        details: {
          expected: want,
          got,
        },
      },
    )
  }
  return got
}

function verifyMeasurement(result: WasmVerifyResult, allowlist: string[]): string {
  const measurement = String(result.claims.launch_digest).toLowerCase()
  const allowed = allowlist.map((entry) => entry.toLowerCase())
  if (!allowed.includes(measurement)) {
    fail("measurement_denied", `launch digest ${measurement} is not in the allowlist`, {
      details: { measurement, allowed },
    })
  }
  return measurement
}

function verifyFreshness(
  result: WasmVerifyResult,
  reportDataMatch: boolean | null,
  expected: Uint8Array,
  requireFreshness: boolean,
  warnings: string[],
): void {
  if (reportDataMatch === true) {
    return
  }
  if (requireFreshness) {
    fail(
      "report_data_mismatch",
      "report_data does not bind the expected session and identity transcript",
      {
        details: {
          expected: bytesToHex(expected),
          got: result.claims.report_data,
        },
      },
    )
  }
  warnings.push(
    "freshness binding not enforced (requireFreshness=false): hardware signature and " +
      "measurement are verified, but report_data is not bound to this session transcript",
  )
}

/**
 * Whether a verified bare SNP report's report_data is `expected`, zero-padded
 * as the verifier pads it. Soft mode leaves the comparison out of the
 * verifier, which would otherwise reject on a mismatch, yet a bound session
 * should still read as bound.
 */
function reportDataBinds(result: WasmVerifyResult, expected: Uint8Array): boolean {
  const got = result.claims.report_data
  if (typeof got !== "string" || !/^[0-9a-f]{128}$/.test(got) || expected.length > 64) {
    return false
  }
  const padded = new Uint8Array(64)
  padded.set(expected)
  return constantTimeEqual(hexToBytes(got), padded)
}

/**
 * Enforce the workload policy against the CHAIN-VERIFIED mesh leaf. The stamp
 * is placed by the TA in the CA-signed area, so the chain — not the hardware
 * evidence — is what vouches for it; verifyAttestation calls this only after
 * every identity check has passed. Order: parse → digest check (when the
 * allowlist is pinned) → name-pin check → name resolution.
 */
async function verifyWorkloadPolicy(
  leaf: Certificate,
  policy: VerifyPolicy,
): Promise<WorkloadInfo | undefined> {
  if (policy.workloadName === undefined && policy.allowlist === undefined) {
    return undefined
  }
  const extnValue = leaf.extensions.get(OID_MATCHED_WORKLOAD)
  if (extnValue === undefined) {
    // Absence is a real lifecycle state (a leaf issued before the pod's match
    // resolved carries no stamp), not damage — hence _not_attested, not
    // _denied. A pinned client still fails closed on it.
    fail(
      "workload_not_attested",
      "a workload/allowlist pin is set but the mesh leaf carries no matched-workload " +
        `extension (${OID_MATCHED_WORKLOAD}): the pod has no verified workload identity ` +
        "(unnamed leaves are issued mid-lifecycle by design)",
    )
  }
  const stamp = parseMatchedWorkload(extnValue)
  const stampDigestHex = bytesToHex(stamp.allowlistDigest)

  if (policy.allowlist !== undefined) {
    const pinnedDigestHex = await allowlistDigestHex(policy.allowlist)
    if (stampDigestHex !== pinnedDigestHex) {
      fail(
        "allowlist_denied",
        `the stamp's allowlist digest ${stampDigestHex} does not match the pinned canonical ` +
          `bytes (${pinnedDigestHex}): the TA decided this match under a different policy ` +
          "document than the one pinned (hash the exact canonical bytes, never a " +
          "re-serialized copy)",
        {
          details: {
            stamped: stampDigestHex,
            pinned: pinnedDigestHex,
          },
        },
      )
    }
  }
  if (policy.workloadName !== undefined && stamp.name !== policy.workloadName) {
    fail(
      "workload_denied",
      `mesh leaf is stamped for workload ${quoteWire(stamp.name)}, not the pinned ` +
        quoteWire(policy.workloadName),
      {
        details: {
          stamped: stamp.name,
          pinned: policy.workloadName,
        },
      },
    )
  }
  if (policy.allowlist !== undefined) {
    resolveWorkload(parseAllowlist(policy.allowlist), stamp.name)
  }

  return {
    name: stamp.name,
    allowlistVersion: stamp.allowlistVersion,
    allowlistDigestHex: stampDigestHex,
  }
}

/**
 * Verify an attestation bundle end to end.
 *
 * @param bundle the LB attest-pq response
 * @param nonce the nonce WE generated and sent
 * @param policy the verification policy
 * @param expectedXwingEk the X-Wing encapsulation key WE sent; the bundle must
 *   echo it exactly. Omit only when re-verifying a saved bundle offline, where
 *   the result is not a freshness or key-binding proof for this caller.
 * @param options `routerKey: true` when the request asked for the router key:
 *   the transcript then commits the bundle's `router_key`, report_data must
 *   match it, and the result carries the key.
 */
export function verifyAttestation(
  bundle: AttestationBundle,
  nonce: Uint8Array,
  policy: VerifyPolicy,
  expectedXwingEk?: Uint8Array,
  options?: { routerKey?: boolean },
): Promise<AttestationResult> {
  return verifyAttestationWith(WASM, bundle, nonce, policy, expectedXwingEk, options)
}

/** {@link verifyAttestation} over the given hardware verifiers. */
export async function verifyAttestationWith(
  verifiers: Verifiers,
  bundle: AttestationBundle,
  nonce: Uint8Array,
  policy: VerifyPolicy,
  expectedXwingEk?: Uint8Array,
  options?: { routerKey?: boolean },
): Promise<AttestationResult> {
  let keyExchange!: KeyExchangeEcho
  let member: RouterKeyMember | undefined
  const { transcript, leaf, verdict } = await verifyBundle(
    verifiers,
    bundle,
    nonce,
    policy,
    (sentNonce) => {
      keyExchange = decodeKeyExchange(bundle, sentNonce, expectedXwingEk)
      // Read once: the transcript commits exactly the key the proof check and the caller see.
      member =
        options?.routerKey === true
          ? decodeRouterKey((bundle as { router_key?: unknown }).router_key)
          : undefined
      return {
        version: BINDING_ATTEST_PQ,
        keyExchange,
        routerKey: member,
      }
    },
    expectedXwingEk !== undefined,
  )
  if (member !== undefined && verdict.reportDataMatch !== true) {
    fail(
      "report_data_mismatch",
      "the router key is committed only by report_data, which this verification did not match",
    )
  }
  return {
    ...verdict,
    keyAgreementContext: transcript,
    keyExchange,
    ...(member !== undefined && {
      routerKey: await verifyRouterKey(member, transcript, leaf),
    }),
  }
}

/** An attest-lb verdict: everything an attest-pq one carries except the key exchange. */
export interface LBAttestationResult extends Omit<
  AttestationResult,
  "keyAgreementContext" | "keyExchange" | "routerKey"
> {
  /**
   * Lowercase hex SHA-256 of the serving TLS leaf the evidence binds. The
   * verdict speaks only for TLS connections that present exactly this leaf:
   * a client that reuses it must compare every connection's leaf to it.
   */
  servingLeafSha256: string
  /**
   * Whether the caller supplied `observedServingLeafSha256` from its own TLS
   * connection and it matched the attested leaf. When false, the verdict
   * proves only the returned evidence and does not pin subsequent traffic.
   */
  leafObserved: boolean
}

export interface AttestLBOptions {
  /**
   * SHA-256 of the serving leaf the caller saw on its own TLS connection.
   * The bundle must name exactly this leaf. Omitted, the verdict binds the
   * leaf the bundle names, which the caller must then pin.
   */
  observedServingLeafSha256?: Uint8Array
  /**
   * The caller generated `nonce` just now and fetched the bundle with it.
   * Only a live check counts as fresh for the measured policy history; omit
   * when re-verifying a saved bundle.
   */
  live?: boolean
}

/**
 * Verify an attest-lb bundle end to end: the same evidence, measurement,
 * mesh-identity, route and workload checks as {@link verifyAttestation}, with
 * a transcript that binds the router's serving TLS leaf instead of a key
 * exchange. Only TEE-held serving keys (front-door mode `ta` or `acme`) are
 * accepted: a host-visible key could terminate TLS outside the TEE.
 */
export function verifyAttestLB(
  bundle: AttestationBundle,
  nonce: Uint8Array,
  policy: VerifyPolicy,
  opts?: AttestLBOptions,
): Promise<LBAttestationResult> {
  return verifyAttestLBWith(WASM, bundle, nonce, policy, opts)
}

/** {@link verifyAttestLB} over the given hardware verifiers. */
export async function verifyAttestLBWith(
  verifiers: Verifiers,
  bundle: AttestationBundle,
  nonce: Uint8Array,
  policy: VerifyPolicy,
  opts: AttestLBOptions = {},
): Promise<LBAttestationResult> {
  let servingLeafSha256!: Uint8Array
  const { verdict } = await verifyBundle(
    verifiers,
    bundle,
    nonce,
    policy,
    (sentNonce) => {
      const served = decodeServingLeaf(bundle, sentNonce, opts.observedServingLeafSha256)
      servingLeafSha256 = served.servingLeafSha256
      return {
        version: BINDING_ATTEST_LB,
        ...served,
      }
    },
    opts.live === true,
  )
  const leafObserved = opts.observedServingLeafSha256 !== undefined
  if (!leafObserved) {
    verdict.warnings.push(
      "serving leaf was not observed on this connection (unpinned): attest-lb does not protect traffic unless the caller pins servingLeafSha256 on every TLS connection",
    )
  }
  return {
    ...verdict,
    servingLeafSha256: bytesToHex(servingLeafSha256),
    leafObserved,
  }
}

const ServingLeafFieldsSchema = z.object({
  nonce: z.string(),
  serving_leaf_sha256: z.string(),
})

function decodeServingLeaf(
  bundle: AttestationBundle,
  sentNonce: Uint8Array,
  observed: Uint8Array | undefined,
): { servingLeafSha256: Uint8Array; frontDoorMode: string } {
  const source: Partial<AttestationBundle> = bundle ?? {}
  const { nonce, serving_leaf_sha256 } = source
  const fields = ServingLeafFieldsSchema.safeParse({ nonce, serving_leaf_sha256 })
  if (!fields.success) {
    fail("invalid_request", "attest-lb bundle is missing nonce or serving_leaf_sha256 fields")
  }
  let echoed: Uint8Array
  let named: Uint8Array
  try {
    echoed = strictBase64UrlToBytes(fields.data.nonce)
    named = strictBase64UrlToBytes(fields.data.serving_leaf_sha256)
  } catch (cause) {
    fail(
      "invalid_request",
      "attest-lb bundle nonce or serving_leaf_sha256 is not canonical unpadded base64url",
      {
        cause,
      },
    )
  }
  if (!constantTimeEqual(echoed, sentNonce)) {
    fail("nonce_mismatch", "attestation bundle nonce does not match the nonce we sent")
  }
  if (named.length !== SERVING_LEAF_SHA256_BYTES) {
    fail("identity_binding", "attest-lb serving_leaf_sha256 is not a SHA-256 digest")
  }
  if (observed !== undefined && !constantTimeEqual(named, observed)) {
    fail(
      "identity_binding",
      "attest-lb bundle names a serving leaf other than the one observed on the connection",
    )
  }
  const frontDoorMode = source.front_door_mode
  if (frontDoorMode !== "ta" && frontDoorMode !== "acme") {
    fail(
      "identity_binding",
      `attest-lb requires a TEE-held serving key (front-door mode ta or acme), got ${quoteWire(frontDoorMode)}`,
    )
  }
  return {
    servingLeafSha256: named,
    frontDoorMode,
  }
}

type BundleVerdict = Omit<AttestationResult, "keyAgreementContext" | "keyExchange" | "routerKey">

/**
 * The checks both handshakes share. `bind` decodes the handshake-specific
 * half of the bundle once the policy is known to be valid; `live` says the
 * caller fetched the bundle with its own fresh nonce just now.
 * INVARIANT: each bundle field is read once, by the check that needs it, and
 * generation and evidence are read before the first await.
 */
async function verifyBundle(
  verifiers: Verifiers,
  bundle: AttestationBundle,
  nonce: Uint8Array,
  policy: VerifyPolicy,
  bind: (sentNonce: Uint8Array) => HandshakeBinding,
  live: boolean,
): Promise<{ transcript: Uint8Array; leaf: Certificate; verdict: BundleVerdict }> {
  const { pins, generation, routeDigests } = validatePolicy(policy)
  const { registers } = pins
  const { rtmr3 } = registers
  const warnings: string[] = []
  const wantPlatform = policy.platform ?? "snp"
  const collateral = validateCollateralPolicy(wantPlatform, policy)
  const requireFreshness = policy.requireFreshness !== false
  const sentNonce = Uint8Array.from(nonce)
  const binding = bind(sentNonce)
  const fields = parseIdentityFields(bundle, binding)
  // The policy, not the response, picks the verifier, but a response naming a
  // platform this library refuses must not pass as the policy's.
  validateNamedPlatform(bundle.platform)
  const declared = wantPlatform === "snp" ? bundle.generation : undefined
  const evidence = bundle.evidence
  const identity = await prepareIdentity(fields, binding, sentNonce, policy, warnings)
  // `generation` is the one responder-supplied field that reaches a verdict.
  // The verifier picks the VEK chain from the report itself; the declared
  // generation must name that chain, and a pin makes a disagreement a stated
  // policy decision.
  if (generation !== undefined && declared !== generation) {
    fail(
      "verification_failed",
      `attestation bundle declares SNP generation ${quoteWire(declared)}, ` +
        `not the pinned ${quoteWire(generation)}`,
      {
        details: {
          declared,
          pinned: generation,
        },
      },
    )
  }
  // The list never widens anything: without the pin it is not even read.
  const measured = rtmr3 === undefined ? [] : validateMeasuredPolicies(bundle.measured_policies)
  // With an image tuple its MRTD is the only accepted launch digest.
  const accepted = acceptedMeasurements(policy.measurements, policy.tdxImage)
  if (
    wantPlatform === "snp" &&
    !(typeof declared === "string" && GENERATIONS.includes(declared.toLowerCase()))
  ) {
    fail(
      "verification_failed",
      `attestation bundle declares no SNP generation: ${quoteWire(declared)}`,
    )
  }
  const result = await verifyHardware(verifiers, {
    ...collateral,
    platform: wantPlatform,
    generation: declared,
    evidence,
    reportData: requireFreshness ? identity.transcript : undefined,
    initData: pins.initDataHash,
    measurements: accepted,
    rtmrs: exactRegisterPins(policy, registers, measured),
    rtmr3Pin: pins.rtmr3Binding,
    hostDataPin: pins.hostDataBinding,
  })
  const rtmr3Extends = await bindingExtends(result, pins.rtmr3Binding)
  const measuredPolicies =
    rtmr3 === undefined ? [] : enforceRtmr3Pin(result, decodeRtmr3(rtmr3), measured)
  const tdxTcb =
    collateral.tcbStatuses === undefined
      ? undefined
      : enforceTdxTcb(result.tcb_status, collateral.tcbStatuses)
  const measurement = verifyMeasurement(result, accepted)
  const rtmrsPinned = verifiedRegisterPins(result, policy, registers, rtmr3Extends)
  const reportDataMatch =
    !requireFreshness && wantPlatform === "snp"
      ? reportDataBinds(result, identity.transcript)
      : result.report_data_match
  verifyFreshness(result, reportDataMatch, identity.transcript, requireFreshness, warnings)
  await verifyMeshIdentityProof(
    identity.proof,
    identity.transcript,
    identity.chain.leaf,
    identity.chain.ca,
  )
  enforceRouteDigests(identity.routeDigest, routeDigests)
  // Workload policy runs LAST: the stamp is CA-vouched, so it is meaningful
  // only once steps 1–5 (versions, evidence, measurement, transcript, proof,
  // chain) have all passed.
  const workload = await verifyWorkloadPolicy(identity.chain.leaf, policy)
  const sandboxId = enforceSandboxId(identity.chain.leaf, policy.sandboxId)
  // Only a live check binds the quote to this nonce: a saved bundle may
  // predate a policy the operator pushed since.
  const fresh = requireFreshness && live
  if (isSnpPlatform(wantPlatform) && collateral.minTcb === undefined) {
    warnings.push(
      "no SEV-SNP minTcb floor set: platform firmware SPLs were not checked against a minimum TCB",
    )
  }
  const notProven =
    rtmr3 === undefined
      ? []
      : judgePolicyHistory(
          measuredPolicies,
          pins.pinDigests,
          pins.pinDigests === undefined || measuredPolicies.length === 0
            ? {
                kind: "none",
              }
            : leafPolicy(identity.chain.leaf, policy.meshCaPem !== undefined),
          fresh,
          warnings,
        )

  // On TDX, MRTD covers only the TDVF firmware — the guest kernel and rootfs
  // live in RTMR[1]/RTMR[2] — so without the tdxImage tuple (or both manual
  // image registers) the measurement policy is not platform-complete. Fail
  // closed unless the caller explicitly opts in with allowIncompleteTdxImage.
  if (isTdxPlatform(wantPlatform) && !imageComplete(policy.tdxImage, registers)) {
    if (policy.allowIncompleteTdxImage !== true) {
      fail(
        "measurement_incomplete",
        "TDX verification requires a platform-complete image pin: MRTD alone covers only " +
          "the TDVF firmware, leaving the guest kernel and rootfs (RTMR[1]/RTMR[2]) " +
          "unmeasured, so `measurements` is not a complete TDX image policy. Pass " +
          "tdxImage with the mrtd+rtmr1+rtmr2 tuple from the image build's manifest (see " +
          "parseImageManifest), or set allowIncompleteTdxImage: true to opt in",
      )
    }
    warnings.push(
      "TDX measurement policy is not platform-complete: only MRTD (and optionally RTMR[3]) " +
        "is pinned, not RTMR[1]/RTMR[2], so the guest kernel and rootfs are not covered by " +
        "the image pin. Pass tdxImage with the mrtd+rtmr1+rtmr2 tuple from the image " +
        "build's manifest to close the gap",
    )
  }
  if (isSnpPlatform(wantPlatform) && collateral.minTcb === undefined) {
    warnings.push(
      "no SEV-SNP minTcb floor set: platform firmware SPLs were not checked against a minimum TCB",
    )
  }
  if (routeDigests === undefined) {
    warnings.push(UNVERIFIED_ROUTE_WARNING)
  }

  const verdict: BundleVerdict = {
    ok: true,
    platform: result.platform,
    measurement,
    reportVersion: reportVersionOf(wantPlatform, evidence),
    reportDataMatch,
    identityBound: reportDataMatch === true,
    ...(tdxTcb !== undefined ? { tdxTcb } : {}),
    frontDoorMode: identity.frontDoorMode,
    routeDigest: identity.routeDigest,
    routePolicy: routeDigests === undefined ? "unverified" : "pinned",
    cert: certInfo(identity.chain),
    claims: result.claims,
    workload,
    trustClass: policy.meshCaPem !== undefined ? "specific-cluster" : "deployment-class",
    ...(rtmrsPinned.length > 0 ? { rtmrsPinned } : {}),
    ...(rtmr3Extends !== undefined ? { rtmr3Extends } : {}),
    ...(measuredPolicies.length > 0 ? { measuredPolicies } : {}),
    ...verdictOf(notProven),
    ...(sandboxId !== undefined ? { sandboxId } : {}),
    warnings,
  }
  return {
    transcript: identity.transcript,
    leaf: identity.chain.leaf,
    verdict,
  }
}

/**
 * Whether the TDX policy pins the whole guest image: the tuple, or both
 * image registers by hand next to the MRTD in `measurements`.
 */
function imageComplete(tdxImage: TdxImage | undefined, registers: RegisterPins): boolean {
  return tdxImage !== undefined || (registers.rtmr1 !== undefined && registers.rtmr2 !== undefined)
}

/**
 * The policy the chain-verified mesh leaf was issued under. A stamp that does
 * not parse fails with `workload_invalid`.
 */
function leafPolicy(leaf: Certificate, vouched: boolean): LeafPolicy {
  const digest = stampedDigest(leaf)
  if (digest === undefined) {
    return {
      kind: "unstamped",
    }
  }
  return {
    kind: "stamped",
    digest: `sha256:${bytesToHex(digest)}`,
    vouched,
  }
}

/** The allowlist digest a mesh leaf is stamped with, or undefined when unstamped. */
function stampedDigest(leaf: Certificate): Uint8Array | undefined {
  const extnValue = leaf.extensions.get(OID_MATCHED_WORKLOAD)
  return extnValue === undefined ? undefined : parseMatchedWorkload(extnValue).allowlistDigest
}

/**
 * The router digest of a mesh leaf: the allowlist digest its stamp carries,
 * as `expect.router` names it, or empty bytes for an unstamped leaf.
 * `taCertPem` is the mesh leaf followed by its CA, as a
 * `router_digest_changed` refusal or a bundle carries it; the leaf must chain
 * to a CA of `meshCaPem`, the anchor the handshake was verified against, and
 * be valid at `at` (default now; an invalid `Date` fails `invalid_request`).
 * A damaged stamp fails `workload_invalid`.
 */
export async function routerDigest(
  taCertPem: string,
  meshCaPem: string,
  options: { at?: Date } = {},
): Promise<Uint8Array> {
  validateAt(options.at)
  const [leaf] = decodePEM(taCertPem, "CERTIFICATE")
  if (leaf === undefined) {
    fail("invalid_cert", "ta_cert_pem carries no certificate")
  }
  const anchors = decodePEM(meshCaPem, "CERTIFICATE")
  if (anchors.length === 0) {
    fail("invalid_cert", "meshCaPem contains no PEM CERTIFICATE block")
  }
  let failure: unknown
  for (const ca of anchors) {
    let chain: ChainResult
    try {
      chain = await verifyCertChain(leaf, ca, {
        at: options.at,
        pinnedCA: true,
      })
    } catch (e) {
      failure = e
      continue
    }
    if (assertsCA(chain.leaf)) {
      fail(
        "cert_chain",
        "router leaf certificate asserts basicConstraints cA=TRUE and cannot be used as a leaf",
      )
    }
    return stampedDigest(chain.leaf)?.slice() ?? new Uint8Array(0)
  }
  throw failure
}

function certInfo(chain: ChainResult): CertInfo {
  return {
    subjectCN: chain.leaf.subjectCN,
    issuerCN: chain.leaf.issuerCN,
    sha256: chain.leafSha256,
    caSha256: chain.caSha256,
    notAfter: chain.leaf.notAfter.toISOString(),
  }
}

export interface VerifyEvidenceOptions {
  /**
   * SEV-SNP generation ("milan" | "genoa" | "turin") the VEK must chain to;
   * optional, `platform: "snp"` only. The verifier detects it from the
   * report, so a pin only makes a mismatch a stated failure.
   */
  generation?: string
  /**
   * accepted launch digests (hex sha-384); empty = warn only. Mutually
   * exclusive with `tdxImage`.
   */
  measurements?: string[]
  /**
   * raw bytes the freshness anchor must equal (e.g. SHA-384(pubkey ‖ nonce));
   * required unless `allowUnpinned` is true. Must be a non-empty `Uint8Array`.
   * Shorter values are zero-padded to the report field.
   */
  expectedReportData?: Uint8Array
  /**
   * Allow omitting `measurements`/`tdxImage` or `expectedReportData` (default
   * false). When false, missing either fails with `invalid_request`.
   */
  allowUnpinned?: boolean
  /** default "snp"; set "tdx" for bare-metal Intel TDX DCAP evidence */
  platform?: string
  /**
   * expected TDX RTMR[3] (96 hex chars), pinned out of band; a mismatch fails
   * closed. Where `measurements` pins the build, this pins the deployment —
   * RTMR[3] carries the operator key bound at launch, which a reproducible
   * image digest cannot. Pin the bare operator-key seed; a node that measures
   * its allowlist policies is accepted when a prefix of `measuredPolicies`
   * replays from it. Requires a TDX platform.
   */
  expectedRtmr3?: string
  /**
   * The node's measured allowlist-policy digests (`sha256:<hex>`, at most
   * 256), as reported next to the evidence; see
   * {@link AttestationBundle.measured_policies}. Read only with
   * `expectedRtmr3`.
   */
  measuredPolicies?: string[]
  /** Operator public key PEM; see {@link VerifyPolicy.operatorPublicKeyPem}. */
  operatorPublicKeyPem?: string
  /** Registers pinned by index; see {@link VerifyPolicy.rtmrs}. */
  rtmrs?: RtmrPins
  /** RTMR[3] binding pin; see {@link VerifyPolicy.rtmr3Binding}. */
  rtmr3Binding?: Rtmr3Binding
  /** HOSTDATA binding pin; see {@link VerifyPolicy.hostDataBinding}. */
  hostDataBinding?: BindingPin
  /**
   * The allowlists the node may have enforced, as digests or documents; see
   * {@link VerifyPolicy.pinPolicies}. Requires an RTMR[3] pin. Bare evidence
   * carries no leaf, so only the history is judged, and the verdict stays
   * partial unless `nonceBound` is set.
   */
  pinPolicies?: (string | Uint8Array)[]
  /** Expected init-data digest; see {@link VerifyPolicy.initDataHash}. */
  initDataHash?: string
  /**
   * Set when `expectedReportData` commits a nonce generated for this check,
   * so the quote is no older than the check. A pinned policy history from
   * evidence without it, such as a discovery document or a saved quote, may
   * predate a policy pushed since, and leaves the verdict partial. Requires
   * `expectedReportData`.
   */
  nonceBound?: boolean
  /**
   * The complete TDX guest-image pin (mrtd + rtmr1 + rtmr2, each 96 lowercase
   * hex chars; see {@link VerifyPolicy.tdxImage} and `parseImageManifest`).
   * All three registers are compared exactly and the tuple replaces
   * `measurements`; a mismatch or an uncomparable claim fails closed.
   * Requires a TDX platform.
   */
  tdxImage?: TdxImage
  /** Minimum SEV-SNP TCB floor; see {@link VerifyPolicy.minTcb}. SNP only. */
  minTcb?: SnpMinTcb
  /**
   * DER AMD KDS CRL for the deployment's generation; see
   * {@link VerifyPolicy.snpCrl}. SNP only.
   */
  snpCrl?: Uint8Array
  /** DER AMD KDS VLEK CRL; see {@link VerifyPolicy.snpVlekCrl}. SNP only. */
  snpVlekCrl?: Uint8Array
  /** Intel PCS collateral for the quote; see {@link VerifyPolicy.tdxCollateral}. TDX only. */
  tdxCollateral?: TdxCollateral
  /** Accepted TDX TCB statuses; see {@link VerifyPolicy.tdxTcbStatuses}. */
  tdxTcbStatuses?: TdxTcbStatus[]
}

export interface EvidenceResult {
  ok: true
  platform: string
  measurement: string
  /** The SEV-SNP report's version (e.g. 5); 0 on TDX. */
  reportVersion: number
  reportDataMatch: boolean | null
  /** The TDX TCB status this verdict evaluated and accepted; present on TDX platforms. */
  tdxTcb?: TdxTcbResult
  claims: WasmClaims
  /**
   * TDX register pins enforced by this verdict, as "<index>:<hex>". Absent
   * when no register pin was enforced. For RTMR[3], the value can be a
   * policy replay seed or the register verified by `rtmr3Binding`.
   */
  rtmrsPinned?: string[]
  /**
   * The workload digests RTMR[3] proves were measured after the
   * `rtmr3Binding` anchor's seed, in order; present with that pin.
   */
  rtmr3Extends?: string[]
  /**
   * The measured allowlist policies that replay from the `expectedRtmr3` pin
   * to the quoted RTMR[3], in measurement order. Present only when at least
   * one did; absent means RTMR[3] equals the pin (or no pin was set).
   */
  measuredPolicies?: string[]
  /**
   * The policy-history judgement: `"partial"` when the evidence verified but
   * left the node's measured policy history unproven, listed in
   * {@link notProven} (no `pinPolicies` judged it, or the evidence cannot
   * fully vouch for a pinned one); `"verified"` otherwise. It covers nothing
   * else: gaps such as unenforced freshness stay in {@link warnings}.
   */
  verdict: Verdict
  /** What a partial verdict leaves unproven; present only when `verdict` is `"partial"`. */
  notProven?: string[]
  warnings: string[]
}

/**
 * Verify a bare SEV-SNP evidence object: the AMD hardware signature + VCEK chain
 * (in WASM, bundled roots), the launch-measurement allowlist, the platform, and
 * — when the caller supplies one — a `report_data` binding.
 *
 * Unlike {@link verifyAttestation}, this takes the raw `attestation-rs`
 * `SnpEvidence` directly and needs no `attest-pq` bundle, client nonce,
 * session key, or TA-issued certificate. Use it when you fetch evidence over your own
 * transport and compute the `report_data` binding yourself (e.g. a discovery
 * document binding `SHA-384(cert_spki ‖ challenge)`). Cluster identity
 * (mesh-CA chaining) must then be checked separately. Fails closed with a typed
 * {@link C8sVerifyError}.
 */
export function verifyEvidence(
  evidence: Evidence,
  opts: VerifyEvidenceOptions,
): Promise<EvidenceResult> {
  return verifyEvidenceWith(WASM, evidence, opts)
}

/** {@link verifyEvidence} over the given hardware verifiers. */
export async function verifyEvidenceWith(
  verifiers: Verifiers,
  evidence: Evidence,
  opts: VerifyEvidenceOptions,
): Promise<EvidenceResult> {
  if (!evidence || typeof evidence !== "object") {
    fail("invalid_request", "evidence object is required")
  }
  if (!opts) {
    fail("invalid_request", "verification options are required")
  }
  const warnings: string[] = []
  const wantPlatform = opts.platform ?? "snp"
  validatePlatform(wantPlatform)
  const generation = opts.generation
  validateGeneration(wantPlatform, generation)
  const registers = registerPins(wantPlatform, opts)
  const wantRtmr3 = registers.rtmr3 === undefined ? undefined : decodeRtmr3(registers.rtmr3)
  const pinDigests = policyPinDigests(
    opts.pinPolicies,
    wantRtmr3 !== undefined && opts.tdxImage !== undefined,
  )
  const initDataHash = parseInitDataHash(opts.initDataHash)
  const bindings = bindingPins(wantPlatform, opts, registers, initDataHash)
  if (opts.nonceBound !== undefined && typeof opts.nonceBound !== "boolean") {
    fail("invalid_request", "nonceBound must be a boolean when set")
  }
  if (opts.nonceBound === true && opts.expectedReportData === undefined) {
    fail("invalid_request", "nonceBound requires expectedReportData: no binding, no nonce")
  }
  const measured = wantRtmr3 === undefined ? [] : validateMeasuredPolicies(opts.measuredPolicies)
  if (opts.tdxImage !== undefined) {
    validateTdxImagePlatform(wantPlatform)
    requireTdxImage("tdxImage", opts.tdxImage)
  }
  const allow = acceptedMeasurements(opts.measurements, opts.tdxImage).map((m) => m.toLowerCase())
  const collateral = validateCollateralPolicy(wantPlatform, opts)
  const expected = opts.expectedReportData
  if (expected !== undefined) {
    if (!(expected instanceof Uint8Array)) {
      fail("invalid_request", "expectedReportData must be a Uint8Array")
    }
    if (expected.length === 0) {
      fail("invalid_request", "expectedReportData must not be empty")
    }
  }
  if (opts.allowUnpinned !== undefined && typeof opts.allowUnpinned !== "boolean") {
    fail("invalid_request", "allowUnpinned must be a boolean when set")
  }
  if (opts.allowUnpinned !== true) {
    if (allow.length === 0) {
      fail(
        "invalid_request",
        "verifyEvidence requires measurements (or tdxImage on TDX) unless allowUnpinned is true",
      )
    }
    if (expected === undefined) {
      fail(
        "invalid_request",
        "verifyEvidence requires expectedReportData unless allowUnpinned is true",
      )
    }
  }

  const result = await verifyHardware(verifiers, {
    ...collateral,
    platform: wantPlatform,
    generation,
    evidence,
    reportData: expected,
    initData: initDataHash,
    measurements: allow,
    rtmrs: exactRegisterPins(opts, registers, measured),
    rtmr3Pin: bindings.rtmr3Binding,
    hostDataPin: bindings.hostDataBinding,
  })
  const rtmr3Extends = await bindingExtends(result, bindings.rtmr3Binding)
  const tdxTcb =
    collateral.tcbStatuses === undefined
      ? undefined
      : enforceTdxTcb(result.tcb_status, collateral.tcbStatuses)
  const measuredPolicies =
    wantRtmr3 === undefined ? [] : enforceRtmr3Pin(result, wantRtmr3, measured)

  // Measurement allowlist (case-insensitive hex), or the image tuple's MRTD.
  const measurement = String(result.claims.launch_digest).toLowerCase()
  if (allow.length === 0) {
    warnings.push("no measurement allowlist provided — launch digest was not checked")
  } else if (!allow.includes(measurement)) {
    fail("measurement_denied", `launch digest ${measurement} is not in the allowlist`, {
      details: {
        measurement,
        allowed: allow,
      },
    })
  }
  const rtmrsPinned = verifiedRegisterPins(result, opts, registers, rtmr3Extends)
  if (isTdxPlatform(wantPlatform) && allow.length > 0 && !imageComplete(opts.tdxImage, registers)) {
    warnings.push(
      "TDX measurement policy is not platform-complete: only MRTD (and optionally RTMR[3]) " +
        "is pinned, not RTMR[1]/RTMR[2], so the guest kernel and rootfs are not covered by " +
        "the image pin. Pass tdxImage with the mrtd+rtmr1+rtmr2 tuple from the image " +
        "build's manifest",
    )
  }

  // report_data binding — only enforced when the caller supplies an expected value.
  if (expected !== undefined) {
    if (result.report_data_match !== true) {
      fail(
        "report_data_mismatch",
        "report_data does not match the expected binding (stale or substituted evidence)",
        {
          details: {
            expected: bytesToHex(expected),
            got: result.claims.report_data,
          },
        },
      )
    }
  } else {
    warnings.push(
      "no expectedReportData provided — report_data freshness/key binding was not verified",
    )
  }
  if (isSnpPlatform(wantPlatform) && collateral.minTcb === undefined) {
    warnings.push(
      "no SEV-SNP minTcb floor set: platform firmware SPLs were not checked against a minimum TCB",
    )
  }
  const notProven =
    wantRtmr3 === undefined
      ? []
      : judgePolicyHistory(
          measuredPolicies,
          pinDigests,
          {
            kind: "none",
          },
          opts.nonceBound === true,
          warnings,
        )

  return {
    ok: true,
    platform: result.platform,
    measurement,
    reportVersion: reportVersionOf(wantPlatform, evidence),
    reportDataMatch: result.report_data_match,
    ...(tdxTcb !== undefined ? { tdxTcb } : {}),
    claims: result.claims,
    ...(rtmrsPinned.length > 0 ? { rtmrsPinned } : {}),
    ...(rtmr3Extends !== undefined ? { rtmr3Extends } : {}),
    ...(measuredPolicies.length > 0 ? { measuredPolicies } : {}),
    ...verdictOf(notProven),
    warnings,
  }
}
