// The verification policy layer. Wraps the attestation-rs WASM verifier and the
// X.509 chain check, and turns their raw outputs into a pass/fail decision against
// a caller-supplied policy (expected measurements, platform, freshness binding).

import { verifySnp, verifyAzSnp, verifyAzTdx, verifyTdx } from "./wasm-loader.js";
import { verifyCertChain, type Certificate, type ChainResult } from "./x509.js";
import { decodePEM } from "./pem.js";
import { bytesToHex, base64UrlToBytes, constantTimeEqual, hexToBytes } from "./base64.js";
import { fail } from "./errors.js";
import type { Evidence } from "./hcl.js";
import {
  BINDING_ATTEST_PQ,
  ROUTE_DIGEST_BYTES,
  identityTranscriptHash,
  selectPinnedCA,
  verifyMeshIdentityProof,
  type MeshIdentityProof,
} from "./identity.js";
import {
  OID_MATCHED_WORKLOAD,
  allowlistDigestHex,
  parseAllowlist,
  parseMatchedWorkload,
  resolveWorkload,
} from "./workload.js";
import { requireTdxImage, type TdxImage } from "./manifest.js";
import {
  enforceTdxTcb,
  isTdxCollateralFailure,
  tdxCollateralJson,
  validateTdxTcbPolicy,
  type TdxCollateral,
  type TdxTcbResult,
  type TdxTcbStatus,
  type WasmTcbStatus,
} from "./tdx-tcb.js";
import {
  judgePolicyHistory,
  replayMeasuredPolicies,
  validateMeasuredPolicies,
  type LeafPolicy,
} from "./rtmr3.js";
import type { ClusterManifest, LogRef } from "./policylog.js";
import {
  parseInitDataHash,
  policyPinDigests,
  resolveRegisterPins,
  sandboxIdFromLeaf,
  validateSandboxId,
  type RegisterPins,
  type RtmrPins,
} from "./pins.js";

/** The WASM hardware verifiers; a parameter so tests can stand in for a quote. */
export interface Verifiers {
  verifySnp: typeof verifySnp;
  verifyAzSnp: typeof verifyAzSnp;
  verifyAzTdx: typeof verifyAzTdx;
  verifyTdx: typeof verifyTdx;
}

const WASM: Verifiers = { verifySnp, verifyAzSnp, verifyAzTdx, verifyTdx };

// Kept out of the public API so a C8sClient cannot be made to skip the quote.
const clientVerifiers = new WeakMap<object, Verifiers>();

/** Make `client` verify with `verifiers` instead of the WASM build. Tests only. */
export function injectVerifiers<T extends object>(client: T, verifiers: Verifiers): T {
  clientVerifiers.set(client, verifiers);
  return client;
}

/** The hardware verifiers `client` uses: injected ones, else the WASM build. */
export function verifiersOf(client: object): Verifiers {
  return clientVerifiers.get(client) ?? WASM;
}

/**
 * Minimum SEV-SNP TCB floor: security patch levels (SPLs) the reported TCB
 * must meet or exceed, component by component. Values come from AMD security
 * bulletins for the deployment's processor generation; `fmc` exists only on
 * Turin and a floor requiring it rejects reports that do not carry it.
 */
export interface SnpMinTcb {
  bootloader: number;
  tee: number;
  snp: number;
  microcode: number;
  fmc?: number;
}

export interface VerifyPolicy {
  /**
   * Accepted launch digests (hex SHA-384). Required unless `tdxImage` is set;
   * the two are mutually exclusive.
   */
  measurements?: string[];
  /** default "snp"; also "az-snp" | "az-tdx" | "tdx" (bare-metal Intel TDX) */
  platform?: string;
  /**
   * SEV-SNP processor generation ("milan" | "genoa" | "turin"), pinned out of
   * band. `platform: "snp"` only — az-snp auto-detects it from the report
   * CPUID and TDX has no such concept, so a pin elsewhere would enforce
   * nothing and is rejected rather than dropped.
   *
   * Optional because the generation is *authenticated*, not merely asserted:
   * it selects the VCEK/ASK/ARK chain the report is verified against, so a
   * responder that declares the wrong one fails its own chain check. Left
   * unset, the value is taken from the response — the only responder-supplied
   * field that reaches a verification decision. Pinning it turns a mismatch
   * into a stated policy decision instead of a chain failure, and documents
   * which silicon the caller believes it is talking to.
   */
  generation?: string;
  /** default true: report_data must bind the selected session transcript */
  requireFreshness?: boolean;
  /**
   * Mesh CA pinned out of band. Optional: the required anchor is this pin OR
   * `allowlist`. When absent, the anchor is the transcript-committed CA
   * selected from the served chain — the identity transcript authenticates
   * the choice, and the verdict is deployment-class rather than
   * specific-cluster (see {@link AttestationResult.trustClass}).
   */
  meshCaPem?: string;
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
  allowlist?: Uint8Array | string;
  /**
   * Expected matched-workload name. Requires the mesh leaf to carry a stamp
   * naming exactly this workload. The stamp is CA-vouched, so this is
   * enforced only after the chain check — which either anchor provides.
   */
  workloadName?: string;
  /** validity reference time (default now) */
  at?: Date;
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
  expectedRtmr3?: string;
  /**
   * The operator public key PEM, verbatim: the bytes the guest initrd hashed.
   * Pins RTMR[3] to the bare operator-key seed,
   * SHA-384(0x00*48 ‖ SHA-384(pem)), as `c8s verify --operator-pkey` does.
   * Excludes `expectedRtmr3` and `rtmrs[3]`; requires `tdxImage`.
   */
  operatorPublicKeyPem?: string;
  /**
   * TDX runtime registers pinned by index (96 hex chars each), as
   * `c8s verify --rtmr` takes them. `1` and `2` pin the guest kernel and
   * rootfs by hand and exclude `tdxImage`; `3` is `expectedRtmr3` under the
   * `c8s verify` rule that it requires `tdxImage` (by-hand `1` and `2` do not
   * count, so `{ 1, 2, 3 }` is rejected).
   */
  rtmrs?: RtmrPins;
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
  pinPolicies?: (string | Uint8Array)[];
  /**
   * Expected init-data digest: SHA-256 hex of the init-data document the
   * guest carries, as `c8s verify --init-data` takes it. Compared against
   * HOST_DATA on SNP, MRCONFIGID on TDX and vTPM PCR[8] on the Azure
   * platforms (`init_data_denied` on a mismatch).
   */
  initDataHash?: string;
  /**
   * Expected CRI pod sandbox ID on the mesh leaf, as `c8s verify
   * --sandbox-id` takes it (`sandbox_denied` otherwise). Requires
   * `meshCaPem`: the TA's signature on the leaf is what vouches for the ID.
   */
  sandboxId?: string;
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
   * Required for a TDX deployment-class verdict (no `meshCaPem`), where the
   * measurement policy is the entire anchor; with a pinned mesh CA it is
   * strongly recommended, and its absence is a prominent warning.
   *
   * TDX only — SNP's launch measurement already covers the full image and has
   * no runtime-register equivalent, so combining this with any other platform
   * is rejected rather than silently ignored.
   */
  tdxImage?: TdxImage;
  /**
   * Accepted route digests, each 64 lowercase hex characters: SHA-256 of a
   * route manifest, as `c8s routes digest` prints it. Optional. When set, a
   * bundle whose route digest is not one of these fails (`route_denied`).
   * Pass the old and the new digest together to roll a manifest over.
   */
  routeDigests?: string[];
  /**
   * Minimum SEV-SNP TCB floor, pinned from AMD security bulletins. A verified
   * report whose reported TCB is below any component fails closed
   * (`tcb_denied`). Measurement pinning does not replace this: a genuine,
   * correctly-measured guest on unpatched platform firmware verifies without
   * it. SNP platforms only ("snp" | "az-snp") — TDX has its own TCB model, so
   * the pin is rejected elsewhere rather than silently dropped.
   */
  minTcb?: SnpMinTcb;
  /**
   * DER-encoded AMD KDS CRL for the deployment's processor generation
   * (`https://kdsintf.amd.com/vcek/v1/<product>/crl`), fetched or stapled by
   * the caller — the WASM verifier cannot reach AMD KDS itself. The bytes
   * need no transport trust: the verifier checks the CRL's signature against
   * the bundled AMD root and its thisUpdate/nextUpdate freshness window
   * before trusting it, then requires the VEK to not be revoked. Supplying it
   * makes revocation part of the verdict (`collateralVerified: true`); a
   * supplied CRL that cannot be positively verified fails closed
   * (`collateral_denied`), never as "skipped". SNP platforms only.
   */
  snpCrl?: Uint8Array;
  /**
   * Intel PCS collateral for the quote, fetched by the caller (Intel PCS sends
   * no CORS headers, so the browser cannot fetch it). Supplying it makes PCK
   * revocation, TD QE identity and the TCB status part of the verdict
   * (`collateralVerified: true`, `tdxTcb` set); collateral that cannot be
   * positively verified at `at` fails closed (`collateral_denied`).
   * `platform: "tdx"` only.
   */
  tdxCollateral?: TdxCollateral;
  /**
   * TDX TCB statuses the verdict accepts; any other fails with `tcb_denied`.
   * Default `["UpToDate"]`. A `Revoked` TCB always fails. Requires
   * `tdxCollateral`.
   */
  tdxTcbStatuses?: TdxTcbStatus[];
  /**
   * Require the revocation collateral to be verified for the verdict to pass
   * (production policy). With this set, a result whose collateral was never
   * checked fails with `collateral_required` instead of verifying with a
   * warning. Requires `snpCrl` on SNP or `tdxCollateral` on `platform: "tdx"`
   * — requiring collateral while supplying none could never succeed and is
   * rejected upfront, as is any other platform.
   */
  requireCollateral?: boolean;
}

export interface AttestationBundle {
  version: string;
  platform: string;
  /**
   * SNP processor generation the responder declares. Not trusted on its own:
   * it selects the VCEK/ASK/ARK chain the report is verified against, so a
   * wrong value fails that chain — and {@link VerifyPolicy.generation} pins it
   * outright when the caller wants the mismatch stated rather than inferred.
   */
  generation: string;
  nonce: string;
  evidence: Evidence;
  /** PEM chain containing the router's mesh leaf followed by its issuing CA. */
  ta_cert_pem: string;
  /** Nonempty public TLS credential mode, included verbatim in the identity transcript. */
  front_door_mode: string;
  /** Echo of the client's X-Wing encapsulation key (base64url, 1216 bytes). */
  xwing_ek: string;
  /** The server's X-Wing ciphertext (base64url, 1120 bytes). */
  xwing_ct: string;
  /** The session identifier (base64url, 16 bytes), committed by report_data. */
  session_id: string;
  /**
   * SHA-256 of the route manifest the router had applied (64 lowercase hex),
   * committed by the transcript.
   */
  route_digest: string;
  identity_proof: MeshIdentityProof;
  /**
   * The node's journal of the lines measured into RTMR[3] after the seed, in
   * order: allowlist-policy digests, or the event lines of policy log entries
   * in a cluster with a policy log. Outside the transcript: read only under
   * an `expectedRtmr3` pin or a `policyPin`, and trusted only as far as it
   * replays.
   */
  measured_policies?: string[];
}

/** Claims block inside the WASM verifier's JSON result. */
export interface WasmClaims {
  launch_digest: string;
  report_data?: string;
  [key: string]: unknown;
}

/** Parsed JSON result returned by the WASM verifier. */
export interface WasmVerifyResult {
  signature_valid: boolean;
  platform: string;
  generation?: string;
  // Present for snp/az-snp; az-tdx has no SNP report version.
  report_version?: number;
  report_data_match: boolean | null;
  /** Init-data comparison result, present only when a digest was supplied. */
  init_data_match?: boolean | null;
  collateral_verified?: boolean;
  /**
   * RTMR[3] comparison result, present only when a pin was supplied. The
   * verifier core omits the field entirely when it never performed the
   * comparison, so `undefined` means "not checked" — never "fine".
   */
  rtmr3_match?: boolean | null;
  /** The evaluated TDX TCB status; present only when collateral was checked. */
  tcb_status?: WasmTcbStatus | null;
  claims: WasmClaims;
}

export interface CertInfo {
  subjectCN: string | null;
  issuerCN: string | null;
  sha256: string;
  caSha256: string;
  notAfter: string;
}

/** A verified matched-workload stamp, surfaced on the result. */
export interface WorkloadInfo {
  /** The stamped (and, when pinned, matched) workload name. */
  name: string;
  /** Allowlist store version the stamp's match was decided under. */
  allowlistVersion: string;
  /** Hex SHA-256 of the canonical allowlist bytes the stamp commits to. */
  allowlistDigestHex: string;
}

export interface AttestationResult {
  ok: true;
  platform: string;
  measurement: string;
  reportVersion: number;
  reportDataMatch: boolean | null;
  /** true only when the identity transcript is hardware-bound (report_data matched). */
  identityBound: boolean;
  /**
   * Whether endorsement/revocation collateral was verified as part of this
   * verdict (for SNP: the AMD KDS CRL's signature and freshness checked, and
   * the VEK not on it; for TDX: the PCK CRLs, TD QE identity and TCB Info).
   * `false` means revocation was never checked — the verdict is
   * hardware-signature- and measurement-complete but not
   * collateral-complete, and a matching warning says so. Set
   * {@link VerifyPolicy.requireCollateral} to make `false` a failure instead.
   */
  collateralVerified: boolean;
  /**
   * The TDX TCB status this verdict evaluated and accepted. Present only when
   * {@link VerifyPolicy.tdxCollateral} was supplied; absent means the TCB
   * status was not checked.
   */
  tdxTcb?: TdxTcbResult;
  /**
   * Verified identity transcript hash used as the HKDF salt. Hardware-bound
   * only when {@link identityBound} is true.
   */
  keyAgreementContext: Uint8Array;
  /** The decoded, echo-checked key exchange: our ek, the server's ct, the session id. */
  keyExchange: KeyExchangeEcho;
  /** The front-door credential model the endpoint committed into the verified transcript. */
  frontDoorMode: string;
  /**
   * The route digest (64 lowercase hex) the verified transcript commits: the
   * route manifest the router had applied when it admitted the session.
   */
  routeDigest: string;
  /**
   * How the route digest was checked: `"pinned"` against `routeDigests`,
   * `"operator-signed"` against the manifest the router publishes, verified
   * under `routeOperatorKeys` (C8sClient only), `"policy-signed"` against the
   * manifests of the verified policy log (C8sClient with `policyPin`), or
   * `"unverified"`: reported, not checked.
   */
  routePolicy: "pinned" | "operator-signed" | "policy-signed" | "unverified";
  /** The revision of the operator-signed manifest; set with `"operator-signed"`. */
  routeRevision?: number;
  cert: CertInfo;
  claims: WasmClaims;
  /**
   * The mesh leaf's verified matched-workload stamp. Present only when a
   * workload policy (`workloadName` and/or `allowlist`) was pinned, or the
   * client verified the cluster from its `policyPin`, and every check
   * passed; otherwise the stamp is not read at all.
   */
  workload?: WorkloadInfo;
  /**
   * What the verdict identifies. `"specific-cluster"` when `meshCaPem` was
   * pinned, or when a `policyPin` named the cluster: the chain anchors to a
   * CA the caller chose out of band, or the genesis CA of the pinned log.
   * `"deployment-class"` means the CA was derived from the transcript
   * commitment — the verdict says "a genuine instance of this measured
   * deployment", never "my cluster"; a genuine clone cluster booted from the
   * same measured images and policy is indistinguishable by public inputs.
   */
  trustClass: "deployment-class" | "specific-cluster";
  /**
   * The TDX runtime measurement registers this verdict compared exactly, as
   * "<index>:<expected hex>" (e.g. "1:<rtmr1>", "2:<rtmr2>" from the
   * `tdxImage` tuple, "3:<rtmr3>" from `expectedRtmr3`). Present only when at
   * least one register pin was enforced — absent means only the launch digest
   * was pinned.
   */
  rtmrsPinned?: string[];
  /**
   * The measured lines that replay from the `expectedRtmr3` pin, or from the
   * node image's register origin under a `policyPin`, to the quoted RTMR[3],
   * in measurement order. Present only when at least one did; absent means
   * RTMR[3] equals the pin (or no pin was set).
   */
  measuredPolicies?: string[];
  /**
   * The policy-history judgement: `"partial"` when the evidence verified but
   * left the node's measured policy history unproven, listed in
   * {@link notProven} (no `pinPolicies` judged it, or the evidence cannot
   * fully vouch for a pinned one); `"verified"` otherwise. It covers nothing
   * else: gaps such as unenforced freshness stay in {@link warnings}.
   */
  verdict: Verdict;
  /** What a partial verdict leaves unproven; present only when `verdict` is `"partial"`. */
  notProven?: string[];
  /** The mesh leaf's pod sandbox ID; present only when `sandboxId` was pinned and matched. */
  sandboxId?: string;
  /**
   * Where the node stands in the cluster's verified policy log. Present only
   * when C8sClient verified the cluster from its `policyPin`.
   */
  policyLog?: LogPosition;
  warnings: string[];
}

/** A node's position in the verified policy log of its cluster. */
export interface LogPosition {
  /** The cluster name the policy pin names. */
  cluster: string;
  /** The last entry the client verified. */
  head: LogRef;
  /** The head the Trust Authority stamped into the router leaf. */
  stamp: LogRef;
  /** The newest policy entry the node enforces. */
  position: LogRef;
  /**
   * What proves the position: `"register"` when the node's RTMR[3] replays
   * to it, `"trust-authority"` when the platform has no runtime register and
   * the caller opted in (`allowUnprovenPosition`): the Trust Authority's
   * head stamp, not the node, vouches for it.
   */
  proof: "register" | "trust-authority";
  /** The cluster manifest the policy entry at the position signed. */
  manifest: ClusterManifest;
  /** The name of the node image the evidence matched. */
  nodeImage: string;
}

/** The policy-history judgement; see {@link AttestationResult.verdict}. */
export type Verdict = "verified" | "partial";

/** Fail with `policy_history_unproven` on a `"partial"` verdict. */
export function requireVerified(result: { verdict: Verdict; notProven?: string[] }): void {
  if (result.verdict === "verified") return;
  fail(
    "policy_history_unproven",
    `the node's policy history is not proven: ${result.notProven?.join("; ")} ` +
      "(pass pinPolicies, or allowPartial to accept a partial verdict)",
    { details: { notProven: result.notProven } },
  );
}

/** The verdict fields for what a policy-history judgement left unproven. */
function verdictOf(notProven: string[]): { verdict: Verdict; notProven?: string[] } {
  return notProven.length === 0 ? { verdict: "verified" } : { verdict: "partial", notProven };
}

// The vTPM (az-snp, az-tdx) and bare-tdx verifiers bind the freshness anchor in
// the verifier core and FAIL CLOSED — they throw on a mismatch rather than
// returning a non-throwing report_data_match=false (which is what bare
// `verify_snp` does). Recognize that specific failure by message so the policy
// layer can surface it as the precise `report_data_mismatch` code instead of a
// generic `verification_failed`, and so the soft (requireFreshness=false) path
// can tell a freshness mismatch apart from a real hardware/signature failure.
function isFreshnessMismatch(e: unknown): boolean {
  const msg = String((e as { message?: unknown })?.message ?? e);
  return /report_data mismatch|TPM nonce (length )?mismatch/i.test(msg);
}

/** Best-effort error message for embedding in a typed failure. */
function errMessage(e: unknown): string {
  return String((e as { message?: unknown })?.message ?? e);
}

/**
 * The SNP verifiers fail closed (throw) when the reported TCB is below the
 * supplied floor. Recognise that throw by message so it surfaces as the
 * precise `tcb_denied` code — a caller telling "unpatched platform" apart
 * from "broken evidence" needs the codes to differ.
 */
function isTcbBelowFloor(e: unknown): boolean {
  return /below minimum/i.test(errMessage(e));
}

/**
 * A supplied CRL that fails any of its own checks (signature, freshness,
 * parse) or names the VEK throws inside the verifier. Recognise it so the
 * failure surfaces as `collateral_denied` rather than the generic
 * `verification_failed` used for chain and signature failures.
 */
function isCollateralFailure(e: unknown): boolean {
  return /CRL check|revoked/i.test(errMessage(e));
}

/** Map a tagged TDX collateral throw to its precise code; no-op otherwise. */
function failTdxCollateral(e: unknown): void {
  if (!isTdxCollateralFailure(e)) return;
  if (errMessage(e).includes("TCB status is Revoked")) {
    fail("tcb_denied", "TDX TCB status is Revoked", { cause: e });
  }
  fail("collateral_denied", `TDX collateral check failed: ${errMessage(e)}`, { cause: e });
}

/**
 * The TDX platform family, as c8s's `ratls.NormalizePlatform` defines it: the
 * bare-metal tag and the cloud-prefixed ones name one TEE, so every TDX-only
 * policy rule applies to all of them.
 *
 * Kept apart from the routing tags used elsewhere in this file, which must stay
 * exact — routing picks a verifier entry point (bare DCAP vs. the vTPM path),
 * while the *policy class* must not depend on which cloud stamped the evidence.
 * Conflating the two is how az-tdx used to escape the measurement policy
 * outright: its MRTD surfaces as `claims.launch_digest` and it carries
 * `platform_data.rtmr_*` exactly like bare TDX, yet an image tuple or an
 * RTMR[3] pin was refused as "not TDX" — leaving an az-tdx deployment on
 * MRTD-only policy with no pin available and no warning that the guest kernel
 * and rootfs went unmeasured.
 */
const TDX_PLATFORMS = new Set(["tdx", "az-tdx", "gcp-tdx"]);

/** Whether a platform tag names Intel TDX, whatever the cloud prefix. */
function isTdxPlatform(platform: string): boolean {
  return TDX_PLATFORMS.has(platform.trim().toLowerCase());
}

/** How the TDX-only policy rules name the platforms they accept. */
const TDX_PLATFORM_LIST = [...TDX_PLATFORMS].map((p) => JSON.stringify(p)).join(" | ");

/**
 * The platforms this library's SNP-only policy rules (minTcb, snpCrl,
 * requireCollateral) apply to — the two SNP routing tags the verifier
 * dispatches on.
 */
const SNP_PLATFORMS = new Set(["snp", "az-snp"]);

/** How the SNP-only policy rules name the platforms they accept. */
const SNP_PLATFORM_LIST = [...SNP_PLATFORMS].map((p) => JSON.stringify(p)).join(" | ");

/**
 * The platform tags the verifier dispatches on, compared exactly: anything
 * else would fall through to the bare-SNP entry point.
 */
const ROUTED_PLATFORMS = new Set(["snp", "az-snp", "tdx", "az-tdx"]);

export function validatePlatform(platform: string): void {
  if (!ROUTED_PLATFORMS.has(platform)) {
    fail(
      "invalid_request",
      `unsupported platform ${JSON.stringify(platform)}: want one of ${[...ROUTED_PLATFORMS].map((p) => JSON.stringify(p)).join(" | ")}`,
    );
  }
}

/** A NaN Date would pass every validity window and serialize as null. */
export function validateAt(at: Date | undefined): void {
  if (at !== undefined && !(at instanceof Date && Number.isFinite(at.getTime()))) {
    fail("invalid_request", "at must be a valid Date");
  }
}

/** An SPL component: an integer in a u8's range. */
function isSpl(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 255;
}

/**
 * Validate the SNP collateral/TCB policy fields shared by
 * {@link VerifyPolicy} and {@link VerifyEvidenceOptions}, failing closed on
 * any pin the verifier could not enforce.
 */
export function validateSnpPolicy(
  platform: string,
  minTcb: SnpMinTcb | undefined,
  snpCrl: Uint8Array | undefined,
  requireCollateral: boolean | undefined,
  tdxCollateral: TdxCollateral | undefined,
): void {
  const isSnp = SNP_PLATFORMS.has(platform.trim().toLowerCase());
  if (minTcb !== undefined) {
    if (!isSnp) {
      fail(
        "invalid_request",
        `minTcb requires an SNP platform (${SNP_PLATFORM_LIST}; got ${JSON.stringify(platform)}): the SEV-SNP TCB floor has no meaning elsewhere, so the pin could not be enforced`,
      );
    }
    const { bootloader, tee, snp, microcode, fmc } = minTcb;
    if (
      !isSpl(bootloader) ||
      !isSpl(tee) ||
      !isSpl(snp) ||
      !isSpl(microcode) ||
      (fmc !== undefined && !isSpl(fmc))
    ) {
      fail(
        "invalid_request",
        "minTcb components (bootloader, tee, snp, microcode, and optional fmc) must each be an integer 0–255",
      );
    }
  }
  if (snpCrl !== undefined) {
    if (!isSnp) {
      fail(
        "invalid_request",
        `snpCrl requires an SNP platform (${SNP_PLATFORM_LIST}; got ${JSON.stringify(platform)}): the AMD KDS CRL vouches for SNP endorsement keys only`,
      );
    }
    if (!(snpCrl instanceof Uint8Array) || snpCrl.length === 0) {
      fail("invalid_request", "snpCrl must be the non-empty DER bytes of the AMD KDS CRL");
    }
  }
  if (requireCollateral) {
    if (platform === "tdx") {
      if (tdxCollateral === undefined) {
        fail(
          "invalid_request",
          "requireCollateral is set but no tdxCollateral is supplied: the verifier has no collateral to verify, so the requirement could never be met — fetch the Intel PCS collateral and pass it as tdxCollateral",
        );
      }
      return;
    }
    if (!isSnp) {
      fail(
        "invalid_request",
        `requireCollateral requires an SNP platform (${SNP_PLATFORM_LIST}) or "tdx" (got ${JSON.stringify(platform)}): the browser verifier has no collateral path there, so the requirement could never be met`,
      );
    }
    if (snpCrl === undefined) {
      fail(
        "invalid_request",
        "requireCollateral is set but no snpCrl is supplied: the verifier has no collateral to verify, so the requirement could never be met — fetch the AMD KDS CRL and pass it as snpCrl",
      );
    }
  }
}

/** Serialize a validated minTcb to the SnpTcb JSON the WASM verifier takes. */
function minTcbJson(minTcb: SnpMinTcb | undefined): string | undefined {
  if (minTcb === undefined) return undefined;
  const { bootloader, tee, snp, microcode, fmc } = minTcb;
  return JSON.stringify({ bootloader, tee, snp, microcode, ...(fmc !== undefined ? { fmc } : {}) });
}

/**
 * Enforce the collateral outcome against the policy, using the VERIFIED
 * result as the source of truth: a supplied CRL (or an explicit
 * requireCollateral) demands `collateral_verified === true` — a verifier
 * build that silently dropped the argument must never read as verified.
 * Returns whether collateral was verified; when it was not and the policy
 * tolerates that, the gap is surfaced as a warning instead.
 */
export function enforceCollateralPolicy(
  result: WasmVerifyResult,
  platform: string,
  supplied: boolean,
  requireCollateral: boolean | undefined,
  warnings: string[],
): boolean {
  const verified = result.collateral_verified === true;
  if (verified) return true;
  if (supplied || requireCollateral) {
    fail(
      "collateral_required",
      "revocation collateral was not verified (no collateral_verified in the result) — refusing to report a collateral policy that was never enforced",
    );
  }
  const p = platform.trim().toLowerCase();
  warnings.push(
    SNP_PLATFORMS.has(p)
      ? "endorsement-key revocation was not checked: no snpCrl supplied, so an AMD-revoked " +
          "VEK would still verify. Fetch the AMD KDS CRL for the deployment's generation and " +
          "pass it as snpCrl (and set requireCollateral in production policy)"
      : p === "tdx"
        ? "DCAP collateral (PCK CRL, TCB status, QE identity) was not checked: no " +
          "tdxCollateral supplied, so a revoked PCK certificate or an out-of-date TCB would " +
          "still verify. Fetch the Intel PCS collateral and pass it as tdxCollateral (and set " +
          "requireCollateral in production policy)"
        : "DCAP collateral (PCK CRL, TCB status, QE identity) was not checked: the browser " +
          "verifier has no collateral path for this platform; use the native verifier where " +
          "revocation must be part of the verdict",
  );
  return false;
}

/** The TDX verifier reports the registers under claims.platform_data. */
function rtmrFromClaims(result: WasmVerifyResult, idx: number): unknown {
  const pd = result.claims.platform_data as Record<string, unknown> | undefined;
  return pd?.[`rtmr_${idx}`];
}

function rtmr3FromClaims(result: WasmVerifyResult): string {
  const rtmr3 = rtmrFromClaims(result, 3);
  return typeof rtmr3 === "string" ? rtmr3 : "";
}

/** The exact register encoding the claims carry: 96 lowercase hex chars. */
const CLAIM_REGISTER_HEX = /^[0-9a-f]{96}$/;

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
  ];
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
  const got = rtmrFromClaims(result, idx);
  if (typeof got !== "string" || !CLAIM_REGISTER_HEX.test(got)) {
    fail(
      code,
      `cannot enforce the RTMR[${idx}] pin: the verified claims carry no well-formed ` +
        `rtmr_${idx} — refusing to report a pin that was never compared`,
      { details: { register: `rtmr_${idx}`, expected: want, got } },
    );
  }
  if (got !== want) {
    fail(
      code,
      idx === 3
        ? "RTMR[3] does not match the pinned value: this is a genuine TEE, but not the " +
            "deployment the pin was taken from"
        : `RTMR[${idx}] (${meaning}) is ${got}, expected ${want}: the TD is not running the ` +
            "pinned guest image, even though its launch digest may match",
      { details: { register: `rtmr_${idx}`, expected: want, got } },
    );
  }
  return `${idx}:${want}`;
}

/**
 * The TDX verifier throws on an RTMR[3] mismatch (it fails closed rather than
 * only reporting), so recognise that specific throw and surface it as
 * rtmr3_denied instead of the generic verification_failed used for chain and
 * signature failures. A caller distinguishing "wrong cluster" from "broken
 * evidence" needs the codes to differ.
 */
function isRtmr3Mismatch(e: unknown): boolean {
  return /RTMR\[3\] does not match/i.test(errMessage(e));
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
  isTdx: boolean,
  pin: Uint8Array,
  measured: string[],
): string[] {
  const want = bytesToHex(pin);
  if (measured.length === 0) {
    // Bare TDX takes the pin as a verifier argument and fails closed inside
    // WASM, but do not rely on that alone: an older or substituted build that
    // ignored the argument would return a valid-looking result with the field
    // absent. `undefined` means the comparison never ran, which is a failure.
    if (isTdx && result.rtmr3_match !== true) {
      fail(
        "rtmr3_denied",
        result.rtmr3_match === false
          ? "RTMR[3] does not match the pinned value: this is a genuine TEE, but not the deployment the pin was taken from"
          : "RTMR[3] was not checked by the verifier (no rtmr3_match in the result) — refusing to report a pin that was never enforced",
        { details: { expected: want, got: rtmr3FromClaims(result) } },
      );
    }
  } else {
    const got = rtmrFromClaims(result, 3);
    if (typeof got === "string" && CLAIM_REGISTER_HEX.test(got) && got !== want) {
      const replayed = replayMeasuredPolicies(want, measured, got);
      if (replayed === undefined) {
        fail(
          "rtmr3_denied",
          "RTMR[3] does not match the pinned value, and the node's measured policy list " +
            "does not replay from it: this is a genuine TEE, but not the deployment the pin " +
            "was taken from",
          { details: { expected: want, got, measuredPolicies: measured } },
        );
      }
      return replayed;
    }
  }
  // The verified claim is where the pin is enforced on az-tdx, whose vTPM
  // entry point takes no RTMR[3] argument; bare TDX runs the same comparison.
  enforceRegisterPin(result, 3, "deployment identity", want, "rtmr3_denied");
  return [];
}

interface PreparedIdentity {
  chain: ChainResult;
  proof: MeshIdentityProof;
  transcript: Uint8Array;
  frontDoorMode: string;
  routeDigest: string;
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
    if (
      !Array.isArray(measurements) ||
      !measurements.every((measurement) => typeof measurement === "string")
    ) {
      fail("invalid_request", "measurements must be an array of hex strings");
    }
    if (tdxImage !== undefined && measurements.length > 0) {
      fail(
        "invalid_request",
        "measurements and tdxImage are mutually exclusive: the tuple pins MRTD, RTMR[1] and " +
          "RTMR[2] exactly against one build, so a separate launch-digest list could only " +
          "admit an image it does not describe",
      );
    }
  }
  return tdxImage !== undefined ? [tdxImage.mrtd] : (measurements ?? []);
}

const ROUTE_DIGEST_HEX = new RegExp(`^[0-9a-f]{${ROUTE_DIGEST_BYTES * 2}}$`);

/** Validate the routeDigests pin set; shared with the client constructor. */
export function validateRouteDigests(routeDigests: string[] | undefined): void {
  if (routeDigests === undefined) return;
  if (!Array.isArray(routeDigests) || routeDigests.length === 0) {
    fail(
      "invalid_request",
      "routeDigests must be a non-empty array when set: an empty pin set accepts nothing",
    );
  }
  for (const digest of routeDigests) {
    if (typeof digest !== "string" || !ROUTE_DIGEST_HEX.test(digest)) {
      fail(
        "invalid_request",
        `routeDigests entry ${JSON.stringify(digest)} is not ${ROUTE_DIGEST_BYTES * 2} lowercase hex characters`,
      );
    }
  }
}

/**
 * Decode the bundle's route digest for the transcript. The value is not
 * trusted here: the transcript recomputed from it fails unless it is the
 * digest the evidence commits.
 */
function decodeRouteDigest(bundle: AttestationBundle): Uint8Array {
  const digest = bundle.route_digest;
  if (typeof digest !== "string" || !ROUTE_DIGEST_HEX.test(digest)) {
    fail(
      "identity_binding",
      `attestation response route_digest must be ${ROUTE_DIGEST_BYTES * 2} lowercase hex characters, got ${JSON.stringify(digest)}`,
      { details: { field: "route_digest" } },
    );
  }
  return hexToBytes(digest);
}

/** Check a transcript-verified route digest against the pin set. */
function enforceRouteDigests(digest: string, pins: string[] | undefined): void {
  if (pins === undefined || pins.includes(digest)) return;
  fail(
    "route_denied",
    `the evidence binds route digest ${digest}, want one of ${pins.join(", ")}`,
    { details: { expected: [...pins], got: digest } },
  );
}

/** A validated policy's derived pins. */
export interface ResolvedPins {
  registers: RegisterPins;
  pinDigests?: string[];
  initDataHash?: Uint8Array;
}

/**
 * Resolve the register pins and refuse them off TDX: a pin the verifier would
 * silently drop is worse than no pin, because the caller believes it holds.
 */
function registerPins(
  platform: string,
  o: {
    expectedRtmr3?: string;
    operatorPublicKeyPem?: string;
    rtmrs?: RtmrPins;
    tdxImage?: TdxImage;
  },
): RegisterPins {
  const set = [
    o.expectedRtmr3 !== undefined && "expectedRtmr3",
    o.operatorPublicKeyPem !== undefined && "operatorPublicKeyPem",
    o.rtmrs !== undefined && "rtmrs",
  ].find((name) => name !== false);
  if (set !== undefined && !isTdxPlatform(platform)) {
    fail(
      "invalid_request",
      `${set} requires a TDX platform (${TDX_PLATFORM_LIST}; got ${JSON.stringify(platform)}): the runtime measurement registers are TDX-only, so the pin could not be enforced`,
    );
  }
  return resolveRegisterPins({ ...o, imagePinned: o.tdxImage !== undefined });
}

function validatePolicy(policy: VerifyPolicy): ResolvedPins {
  if (!policy) {
    fail("invalid_request", "verification policy is required");
  }
  validatePlatform(policy.platform ?? "snp");
  validateAt(policy.at);
  // The required anchor: a mesh CA pinned out of band, OR canonical allowlist
  // bytes enforced against the stamp on the derived-CA chain. Both together is
  // fine (specific-cluster plus policy skew detection); neither leaves the
  // measurement pins anchoring nothing cluster- or deployment-specific.
  if (policy.meshCaPem !== undefined) {
    if (typeof policy.meshCaPem !== "string" || policy.meshCaPem.trim() === "") {
      fail("identity_binding", "meshCaPem must be a non-empty PEM string when set");
    }
  }
  if (policy.allowlist !== undefined) {
    const empty =
      typeof policy.allowlist === "string"
        ? policy.allowlist.length === 0
        : !(policy.allowlist instanceof Uint8Array) || policy.allowlist.length === 0;
    if (empty) {
      fail(
        "invalid_request",
        "allowlist must be the non-empty exact canonical document bytes (or the same as a " +
          "verbatim UTF-8 string)",
      );
    }
  }
  if (policy.meshCaPem === undefined && policy.allowlist === undefined) {
    fail(
      "identity_binding",
      "verification requires an anchor: pin meshCaPem out of band (specific-cluster), or pin " +
        "the exact canonical allowlist bytes to enforce against the mesh leaf's " +
        "matched-workload stamp (deployment-class)",
    );
  }
  if (policy.workloadName !== undefined) {
    if (typeof policy.workloadName !== "string" || policy.workloadName === "") {
      fail(
        "invalid_request",
        "workloadName must be a non-empty workload entry name — an empty pin that enforces " +
          "nothing is worse than no pin",
      );
    }
  }
  if (policy.generation !== undefined) {
    // Same rule as the register pins: a pin the verifier would silently drop
    // is worse than no pin.
    const platform = policy.platform ?? "snp";
    if (typeof policy.generation !== "string" || policy.generation === "") {
      fail("invalid_request", 'generation must be "milan", "genoa" or "turin" when set');
    }
    if (platform !== "snp") {
      fail(
        "invalid_request",
        `generation requires platform "snp" (got ${JSON.stringify(platform)}): az-snp detects it from the report CPUID and TDX has no generation, so the pin could not be enforced`,
      );
    }
  }
  const pins = validatePins(policy);
  if (policy.tdxImage !== undefined) {
    // Same platform rule as expectedRtmr3: a pin the verifier would silently
    // drop is worse than no pin.
    const platform = policy.platform ?? "snp";
    if (!isTdxPlatform(platform)) {
      fail(
        "invalid_request",
        `tdxImage requires a TDX platform (${TDX_PLATFORM_LIST}; got ${JSON.stringify(platform)}): SNP's launch measurement already covers the full image and has no runtime-register equivalent, so the pin could not be enforced`,
      );
    }
    requireTdxImage("tdxImage", policy.tdxImage);
  }
  validateRouteDigests(policy.routeDigests);
  if (acceptedMeasurements(policy.measurements, policy.tdxImage).length === 0) {
    fail(
      "invalid_request",
      "verification requires a non-empty measurement allowlist, or tdxImage on TDX",
    );
  }
  validateSnpPolicy(
    policy.platform ?? "snp",
    policy.minTcb,
    policy.snpCrl,
    policy.requireCollateral,
    policy.tdxCollateral,
  );
  return pins;
}

/** Validate and resolve the pins that mirror `c8s verify`; shared with the client constructor. */
export function validatePins(policy: VerifyPolicy): ResolvedPins {
  const registers = registerPins(policy.platform ?? "snp", policy);
  const pinDigests = policyPinDigests(
    policy.pinPolicies,
    registers.rtmr3 !== undefined && policy.tdxImage !== undefined,
  );
  const initDataHash = parseInitDataHash(policy.initDataHash);
  validateSandboxId(policy.sandboxId);
  if (policy.sandboxId !== undefined && policy.meshCaPem === undefined) {
    fail(
      "invalid_request",
      "sandboxId requires meshCaPem: the TA's signature on the leaf is what vouches for the ID, " +
        "and only a pinned CA authenticates that signature",
    );
  }
  return { registers, pinDigests, initDataHash };
}

/** Decode a 96-hex-char RTMR[3] pin. Callers validate the shape first. */
function decodeRtmr3(hex: string): Uint8Array {
  const out = new Uint8Array(48);
  for (let i = 0; i < 48; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** The decoded key-exchange half of the bundle. */
export interface KeyExchangeEcho {
  xwingEk: Uint8Array;
  xwingCt: Uint8Array;
  sessionId: Uint8Array;
}

export function decodeKeyExchange(
  bundle: AttestationBundle,
  nonce: Uint8Array,
  expectedEk: Uint8Array | undefined,
): KeyExchangeEcho {
  if (
    typeof bundle?.nonce !== "string" ||
    typeof bundle?.xwing_ek !== "string" ||
    typeof bundle?.xwing_ct !== "string" ||
    typeof bundle?.session_id !== "string"
  ) {
    fail(
      "invalid_request",
      "attestation bundle is missing nonce, xwing_ek, xwing_ct, or session_id fields",
    );
  }

  let echoed: Uint8Array;
  try {
    echoed = base64UrlToBytes(bundle.nonce);
  } catch (cause) {
    fail("invalid_request", "attestation bundle nonce is not base64url", { cause });
  }
  if (!constantTimeEqual(echoed, nonce)) {
    fail("nonce_mismatch", "attestation bundle nonce does not match the nonce we sent");
  }

  let decoded: KeyExchangeEcho;
  try {
    decoded = {
      xwingEk: base64UrlToBytes(bundle.xwing_ek),
      xwingCt: base64UrlToBytes(bundle.xwing_ct),
      sessionId: base64UrlToBytes(bundle.session_id),
    };
  } catch (cause) {
    fail("invalid_request", "attestation bundle key-exchange fields are not base64url", { cause });
  }
  // Exactly like the nonce echo: a live client sent its own encapsulation key
  // and must see it committed, or the evidence speaks for someone else's
  // exchange. Offline re-verification of a saved bundle passes undefined.
  if (expectedEk !== undefined && !constantTimeEqual(decoded.xwingEk, expectedEk)) {
    fail("key_binding", "attestation bundle xwing_ek does not echo the key we sent");
  }
  return decoded;
}

function isMeshIdentityProof(proof: MeshIdentityProof | undefined): proof is MeshIdentityProof {
  return (
    proof !== undefined &&
    typeof proof.algorithm === "string" &&
    typeof proof.leaf_sha256 === "string" &&
    typeof proof.mesh_ca_sha256 === "string" &&
    typeof proof.signature === "string"
  );
}

export async function prepareIdentity(
  bundle: AttestationBundle,
  keyExchange: KeyExchangeEcho,
  nonce: Uint8Array,
  policy: VerifyPolicy,
  warnings: string[],
): Promise<PreparedIdentity> {
  // Exactly the attest-pq binding id: an attest-lb response (native-client
  // sibling protocol) or a stale pre-cutover c8s-verify/v1 bundle carries
  // otherwise-valid evidence for a DIFFERENT trust decision, so both are
  // rejected here rather than adapted to.
  if (bundle?.version !== BINDING_ATTEST_PQ) {
    fail(
      "identity_binding",
      `attestation response has version ${JSON.stringify(bundle?.version)}, ` +
        `want ${BINDING_ATTEST_PQ}`,
    );
  }
  if (!isMeshIdentityProof(bundle.identity_proof)) {
    fail("identity_binding", "attestation response omitted or malformed identity_proof");
  }
  if (typeof bundle.ta_cert_pem !== "string" || bundle.ta_cert_pem.trim() === "") {
    fail("identity_binding", "attestation response omitted ta_cert_pem");
  }
  if (typeof bundle.front_door_mode !== "string" || bundle.front_door_mode === "") {
    fail("identity_binding", "attestation response omitted front_door_mode");
  }
  if (!["ta", "webpki", "acme"].includes(bundle.front_door_mode)) {
    warnings.push("unrecognized front_door_mode: the public TLS credential type is unknown");
  }
  const routeDigest = decodeRouteDigest(bundle);

  const leafBlocks = decodePEM(bundle.ta_cert_pem, "CERTIFICATE");
  if (leafBlocks.length === 0) {
    fail("invalid_cert", "identity verification requires a served leaf certificate");
  }

  let selectedCA: Uint8Array | undefined;
  if (policy.meshCaPem !== undefined) {
    const pinnedCAs = decodePEM(policy.meshCaPem, "CERTIFICATE");
    if (pinnedCAs.length === 0) {
      fail("invalid_cert", "meshCaPem contains no PEM CERTIFICATE block");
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
      );
    }
    selectedCA = await selectPinnedCA(bundle.identity_proof, pinnedCAs);
    if (!selectedCA) {
      fail("identity_binding", "identity proof does not name any pinned mesh CA");
    }
  } else {
    // No pin: derive the anchor from the SERVED chain (blocks after the leaf)
    // by the proof's mesh_ca_sha256 commitment. Selection alone trusts
    // nothing — the transcript verification that follows binds the selected
    // CA's digest into hardware-signed report_data and the leaf's proof of
    // possession, which is what authenticates the choice. The verdict is
    // deployment-class: the CA identifies the deployment the evidence came
    // from, not a cluster the caller chose (see AttestationResult.trustClass).
    selectedCA = await selectPinnedCA(bundle.identity_proof, leafBlocks.slice(1));
    if (!selectedCA) {
      fail(
        "identity_binding",
        "no served CA certificate matches the identity proof's mesh CA commitment, so the " +
          "anchor cannot be derived from this response",
      );
    }
  }
  const chain = await verifyCertChain(leafBlocks[0], selectedCA, { at: policy.at });
  const transcript = await identityTranscriptHash(
    bundle.front_door_mode,
    keyExchange.xwingEk,
    keyExchange.xwingCt,
    keyExchange.sessionId,
    nonce,
    chain.leaf.der,
    chain.ca.der,
    routeDigest,
  );
  return {
    chain,
    proof: bundle.identity_proof,
    transcript,
    frontDoorMode: bundle.front_door_mode,
    routeDigest: bundle.route_digest,
  };
}

export async function verifyHardwareAttestation(
  verifiers: Verifiers,
  bundle: AttestationBundle,
  expected: Uint8Array,
  wantPlatform: string,
  requireFreshness: boolean,
  pinnedGeneration?: string,
  expectedRtmr3?: Uint8Array,
  minTcb?: SnpMinTcb,
  snpCrl?: Uint8Array,
  tdxCollateral?: string,
  measured: string[] = [],
  initDataHash?: Uint8Array,
): Promise<{ result: WasmVerifyResult; measuredPolicies: string[] }> {
  // The Azure vTPM platforms (az-snp, az-tdx) get full verification (HCL report
  // + vTPM quote + hardware quote), with the transcript checked against the TPM
  // quote's extraData. Bare tdx verifies the TD quote + DCAP chain directly,
  // and bare snp the SNP report only, each checking the transcript against the
  // quote's report_data. All return the same result shape, so the policy checks
  // stay platform-agnostic.
  const isAzSnp = wantPlatform === "az-snp";
  const isAzTdx = wantPlatform === "az-tdx";
  const isTdx = wantPlatform === "tdx";
  // These verifiers fail closed (throw) on a freshness mismatch, so in soft
  // mode (requireFreshness=false) we omit the anchor to get a non-throwing
  // result and warn later; bare snp returns a non-throwing bool either way.
  const failsClosedOnMismatch = isAzSnp || isAzTdx || isTdx;
  const hardAnchor = requireFreshness ? expected : undefined;
  // WASM compares RTMR[3] to the pin exactly, so a measured history is
  // replayed against the verified claim instead.
  const wasmRtmr3 = measured.length === 0 ? expectedRtmr3 : undefined;
  // `generation` is the one responder-supplied field that reaches a
  // verification decision. It is safe unpinned because it is authenticated
  // rather than asserted — it selects the VCEK/ASK/ARK chain the report is
  // verified against, so a wrong value fails that chain instead of relaxing
  // anything. When the caller does pin it, the disagreement is reported here
  // as a policy decision rather than surfacing later as an opaque chain
  // failure. Checked outside the try so it is not re-wrapped as one.
  if (pinnedGeneration !== undefined && bundle.generation !== pinnedGeneration) {
    fail(
      "verification_failed",
      `attestation bundle declares SNP generation ${JSON.stringify(bundle.generation)}, ` +
        `not the pinned ${JSON.stringify(pinnedGeneration)}`,
      { details: { declared: bundle.generation, pinned: pinnedGeneration } },
    );
  }
  let result: WasmVerifyResult;
  try {
    let out: string;
    const tcbFloor = minTcbJson(minTcb);
    if (isAzSnp)
      out = await verifiers.verifyAzSnp(
        JSON.stringify(bundle.evidence),
        hardAnchor,
        initDataHash,
        tcbFloor,
        snpCrl,
      );
    else if (isAzTdx)
      out = await verifiers.verifyAzTdx(JSON.stringify(bundle.evidence), hardAnchor, initDataHash);
    else if (isTdx)
      out = await verifiers.verifyTdx(
        JSON.stringify(bundle.evidence),
        hardAnchor,
        initDataHash,
        wasmRtmr3,
        tdxCollateral,
      );
    else
      out = await verifiers.verifySnp(
        bundle.evidence,
        pinnedGeneration ?? bundle.generation,
        expected,
        tcbFloor,
        snpCrl,
      );
    result = JSON.parse(out) as WasmVerifyResult;
  } catch (e) {
    if (failsClosedOnMismatch && requireFreshness && isFreshnessMismatch(e)) {
      fail(
        "report_data_mismatch",
        "report_data does not bind this session transcript (stale or substituted evidence)",
        { details: { expected: bytesToHex(expected) }, cause: e },
      );
    }
    if (wasmRtmr3 !== undefined && isRtmr3Mismatch(e)) {
      fail(
        "rtmr3_denied",
        "RTMR[3] does not match the pinned value: this is a genuine TEE, but not the deployment the pin was taken from",
        { details: { expected: bytesToHex(wasmRtmr3) }, cause: e },
      );
    }
    failInitDataMismatch(e, initDataHash);
    if (minTcb !== undefined && isTcbBelowFloor(e)) {
      fail(
        "tcb_denied",
        "reported SNP TCB is below the pinned minimum: genuine silicon, but platform firmware older than the policy floor",
        { details: { minTcb }, cause: e },
      );
    }
    if (snpCrl !== undefined && isCollateralFailure(e)) {
      fail("collateral_denied", `endorsement-key collateral check failed: ${errMessage(e)}`, {
        cause: e,
      });
    }
    if (tdxCollateral !== undefined) failTdxCollateral(e);
    fail("verification_failed", `hardware attestation failed: ${errMessage(e)}`, { cause: e });
  }

  if (result.signature_valid !== true) {
    fail("verification_failed", "attestation signature is not valid");
  }
  if (result.platform !== wantPlatform) {
    fail("verification_failed", `unexpected platform ${result.platform}, want ${wantPlatform}`);
  }
  enforceInitData(result, wantPlatform, initDataHash);
  const measuredPolicies =
    expectedRtmr3 === undefined ? [] : enforceRtmr3Pin(result, isTdx, expectedRtmr3, measured);
  return { result, measuredPolicies };
}

// The second form is the Azure verifiers refusing a quote without PCR[8]:
// the pin was never compared, which is a denial, not a broken verifier.
const INIT_DATA_DENIED = /init_data \/ host_data mismatch|init_data check requires PCR\[/i;

/** Map the verifier's init-data mismatch throw to `init_data_denied`; no-op otherwise. */
function failInitDataMismatch(e: unknown, pin: Uint8Array | undefined): void {
  if (pin === undefined || !INIT_DATA_DENIED.test(errMessage(e))) return;
  fail("init_data_denied", "the evidence commits an init-data digest other than initDataHash", {
    details: { expected: bytesToHex(pin) },
    cause: e,
  });
}

/**
 * Require the init-data comparison to have run and matched. Bare SNP's
 * verifier takes no init-data argument, so HOST_DATA is compared in the
 * verified claims; an absent claim fails, since it was never compared.
 */
function enforceInitData(
  result: WasmVerifyResult,
  platform: string,
  pin: Uint8Array | undefined,
): void {
  if (pin === undefined) return;
  if (platform !== "snp") {
    if (result.init_data_match !== true) {
      fail("init_data_denied", "the verifier did not confirm initDataHash", {
        details: { expected: bytesToHex(pin), got: result.init_data_match },
      });
    }
    return;
  }
  const got = result.claims.init_data;
  if (typeof got !== "string" || got.toLowerCase() !== bytesToHex(pin)) {
    fail("init_data_denied", "the evidence's HOST_DATA is not initDataHash", {
      details: { expected: bytesToHex(pin), got },
    });
  }
}

/** RTMR[1]/RTMR[2] pins set by hand, as `rtmrsPinned` entries. */
function enforceManualRegisterPins(result: WasmVerifyResult, pins: RegisterPins): string[] {
  const out: string[] = [];
  if (pins.rtmr1 !== undefined) {
    out.push(enforceRegisterPin(result, 1, "guest kernel", pins.rtmr1, "rtmr_denied"));
  }
  if (pins.rtmr2 !== undefined) {
    out.push(enforceRegisterPin(result, 2, "guest rootfs", pins.rtmr2, "rtmr_denied"));
  }
  return out;
}

/**
 * Enforce `sandboxId` against the chain-verified mesh leaf. The ID is
 * CA-vouched, so it runs only after the chain check.
 */
export function enforceSandboxId(leaf: Certificate, want: string | undefined): string | undefined {
  if (want === undefined) return undefined;
  const got = sandboxIdFromLeaf(leaf);
  if (got !== want) {
    fail(
      "sandbox_denied",
      got === undefined
        ? "the mesh leaf carries no sandbox ID, but sandboxId is pinned"
        : `the mesh leaf names sandbox ${JSON.stringify(got)}, not the pinned ${JSON.stringify(want)}`,
      { details: { expected: want, got } },
    );
  }
  return got;
}

function verifyMeasurement(result: WasmVerifyResult, allowlist: string[]): string {
  const measurement = String(result.claims.launch_digest).toLowerCase();
  const allowed = allowlist.map((entry) => entry.toLowerCase());
  if (!allowed.includes(measurement)) {
    fail("measurement_denied", `launch digest ${measurement} is not in the allowlist`, {
      details: { measurement, allowed },
    });
  }
  return measurement;
}

export function verifyFreshness(
  result: WasmVerifyResult,
  expected: Uint8Array,
  requireFreshness: boolean,
  warnings: string[],
): void {
  if (result.report_data_match === true) return;
  if (requireFreshness) {
    fail(
      "report_data_mismatch",
      "report_data does not bind the expected session and identity transcript",
      { details: { expected: bytesToHex(expected), got: result.claims.report_data } },
    );
  }
  warnings.push(
    "freshness binding not enforced (requireFreshness=false): hardware signature and " +
      "measurement are verified, but report_data is not bound to this session transcript",
  );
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
    return undefined;
  }
  const extnValue = leaf.extensions.get(OID_MATCHED_WORKLOAD);
  if (extnValue === undefined) {
    // Absence is a real lifecycle state (a leaf issued before the pod's match
    // resolved carries no stamp), not damage — hence _not_attested, not
    // _denied. A pinned client still fails closed on it.
    fail(
      "workload_not_attested",
      "a workload/allowlist pin is set but the mesh leaf carries no matched-workload " +
        `extension (${OID_MATCHED_WORKLOAD}): the pod has no verified workload identity ` +
        "(unnamed leaves are issued mid-lifecycle by design)",
    );
  }
  const stamp = parseMatchedWorkload(extnValue);
  const stampDigestHex = bytesToHex(stamp.allowlistDigest);

  if (policy.allowlist !== undefined) {
    const pinnedDigestHex = await allowlistDigestHex(policy.allowlist);
    if (stampDigestHex !== pinnedDigestHex) {
      fail(
        "allowlist_denied",
        `the stamp's allowlist digest ${stampDigestHex} does not match the pinned canonical ` +
          `bytes (${pinnedDigestHex}): the TA decided this match under a different policy ` +
          "document than the one pinned (hash the exact canonical bytes, never a " +
          "re-serialized copy)",
        { details: { stamped: stampDigestHex, pinned: pinnedDigestHex } },
      );
    }
  }
  if (policy.workloadName !== undefined && stamp.name !== policy.workloadName) {
    fail(
      "workload_denied",
      `mesh leaf is stamped for workload ${JSON.stringify(stamp.name)}, not the pinned ` +
        JSON.stringify(policy.workloadName),
      { details: { stamped: stamp.name, pinned: policy.workloadName } },
    );
  }
  if (policy.allowlist !== undefined) {
    resolveWorkload(parseAllowlist(policy.allowlist), stamp.name);
  }

  return {
    name: stamp.name,
    allowlistVersion: stamp.allowlistVersion,
    allowlistDigestHex: stampDigestHex,
  };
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
 */
export function verifyAttestation(
  bundle: AttestationBundle,
  nonce: Uint8Array,
  policy: VerifyPolicy,
  expectedXwingEk?: Uint8Array,
): Promise<AttestationResult> {
  return verifyAttestationWith(WASM, bundle, nonce, policy, expectedXwingEk);
}

/** {@link verifyAttestation} over the given hardware verifiers. */
export async function verifyAttestationWith(
  verifiers: Verifiers,
  bundle: AttestationBundle,
  nonce: Uint8Array,
  policy: VerifyPolicy,
  expectedXwingEk?: Uint8Array,
): Promise<AttestationResult> {
  const pins = validatePolicy(policy);
  const rtmr3 = pins.registers.rtmr3;
  const warnings: string[] = [];
  const wantPlatform = policy.platform ?? "snp";
  const acceptedTcb = validateTdxTcbPolicy(
    wantPlatform,
    policy.tdxCollateral,
    policy.tdxTcbStatuses,
  );
  const requireFreshness = policy.requireFreshness !== false;
  const keyExchange = decodeKeyExchange(bundle, nonce, expectedXwingEk);
  const identity = await prepareIdentity(bundle, keyExchange, nonce, policy, warnings);
  // The list never widens anything: without the pin it is not even read.
  const measured = rtmr3 === undefined ? [] : validateMeasuredPolicies(bundle.measured_policies);
  const { result, measuredPolicies } = await verifyHardwareAttestation(
    verifiers,
    bundle,
    identity.transcript,
    wantPlatform,
    requireFreshness,
    policy.generation,
    rtmr3 === undefined ? undefined : decodeRtmr3(rtmr3),
    policy.minTcb,
    policy.snpCrl,
    policy.tdxCollateral === undefined
      ? undefined
      : tdxCollateralJson(policy.tdxCollateral, policy.at),
    measured,
    pins.initDataHash,
  );
  const collateralVerified = enforceCollateralPolicy(
    result,
    wantPlatform,
    policy.snpCrl !== undefined || policy.tdxCollateral !== undefined,
    policy.requireCollateral,
    warnings,
  );
  const tdxTcb =
    acceptedTcb === undefined
      ? undefined
      : enforceTdxTcb(result.tcb_status, collateralVerified, acceptedTcb);
  // With an image tuple its MRTD is the only accepted launch digest;
  // RTMR[1]/[2] are compared exactly below.
  const measurement = verifyMeasurement(
    result,
    acceptedMeasurements(policy.measurements, policy.tdxImage),
  );
  const rtmrsPinned: string[] = [];
  if (policy.tdxImage !== undefined) {
    rtmrsPinned.push(...enforceTdxImagePins(result, policy.tdxImage));
  }
  rtmrsPinned.push(...enforceManualRegisterPins(result, pins.registers));
  if (rtmr3 !== undefined) {
    // Enforced above by verifyHardwareAttestation; recorded here so the
    // result reports every register the verdict pinned.
    rtmrsPinned.push(`3:${rtmr3}`);
  }
  verifyFreshness(result, identity.transcript, requireFreshness, warnings);
  await verifyMeshIdentityProof(
    identity.proof,
    identity.transcript,
    identity.chain.leaf,
    identity.chain.ca,
  );
  enforceRouteDigests(identity.routeDigest, policy.routeDigests);
  // Workload policy runs LAST: the stamp is CA-vouched, so it is meaningful
  // only once steps 1–5 (versions, evidence, measurement, transcript, proof,
  // chain) have all passed.
  const workload = await verifyWorkloadPolicy(identity.chain.leaf, policy);
  const sandboxId = enforceSandboxId(identity.chain.leaf, policy.sandboxId);
  // Only a live check binds the quote to this nonce: a saved bundle may
  // predate a policy the operator pushed since.
  const fresh = requireFreshness && expectedXwingEk !== undefined;
  const notProven =
    rtmr3 === undefined
      ? []
      : judgePolicyHistory(
          measuredPolicies,
          pins.pinDigests,
          pins.pinDigests === undefined || measuredPolicies.length === 0
            ? { kind: "none" }
            : leafPolicy(identity.chain.leaf, policy.meshCaPem !== undefined),
          fresh,
          warnings,
        );

  // On TDX, MRTD covers only the TDVF firmware — the guest kernel and rootfs
  // live in RTMR[1]/RTMR[2] — so without the tdxImage tuple the measurement
  // policy is not platform-complete. A derived-CA (deployment-class) verdict
  // rests entirely on the measurement policy identifying the deployment, so
  // there the incomplete policy is rejected outright; with a pinned mesh CA
  // cluster identity does not depend on the measurement pins, so the gap is a
  // prominent warning instead.
  if (isTdxPlatform(wantPlatform) && !imageComplete(policy.tdxImage, pins.registers)) {
    if (policy.meshCaPem === undefined) {
      fail(
        "measurement_incomplete",
        "TDX deployment-class verdict requires a platform-complete image pin: MRTD alone " +
          "covers only the TDVF firmware, leaving the guest kernel and rootfs (RTMR[1]/" +
          "RTMR[2]) unmeasured, so `measurements` is not a complete TDX image policy. Pass " +
          "tdxImage with the mrtd+rtmr1+rtmr2 tuple from the image build's manifest (see " +
          "parseImageManifest), or pin meshCaPem for a specific-cluster verdict",
      );
    }
    warnings.push(
      "TDX measurement policy is not platform-complete: only MRTD (and optionally RTMR[3]) " +
        "is pinned, not RTMR[1]/RTMR[2], so the guest kernel and rootfs are not covered by " +
        "the image pin; cluster identity rests on the meshCaPem pin alone. Pass tdxImage " +
        "with the mrtd+rtmr1+rtmr2 tuple from the image build's manifest to close the gap",
    );
  }

  return {
    ok: true,
    platform: result.platform,
    measurement,
    reportVersion: result.report_version ?? 0,
    reportDataMatch: result.report_data_match,
    identityBound: result.report_data_match === true,
    collateralVerified,
    ...(tdxTcb !== undefined ? { tdxTcb } : {}),
    keyAgreementContext: identity.transcript,
    keyExchange,
    frontDoorMode: identity.frontDoorMode,
    routeDigest: identity.routeDigest,
    routePolicy: policy.routeDigests === undefined ? "unverified" : "pinned",
    cert: certInfo(identity.chain),
    claims: result.claims,
    workload,
    trustClass: policy.meshCaPem !== undefined ? "specific-cluster" : "deployment-class",
    ...(rtmrsPinned.length > 0 ? { rtmrsPinned } : {}),
    ...(measuredPolicies.length > 0 ? { measuredPolicies } : {}),
    ...verdictOf(notProven),
    ...(sandboxId !== undefined ? { sandboxId } : {}),
    warnings,
  };
}

/**
 * Whether the TDX policy pins the whole guest image: the tuple, or both
 * image registers by hand next to the MRTD in `measurements`.
 */
function imageComplete(tdxImage: TdxImage | undefined, registers: RegisterPins): boolean {
  return tdxImage !== undefined || (registers.rtmr1 !== undefined && registers.rtmr2 !== undefined);
}

/**
 * The policy the chain-verified mesh leaf was issued under. A stamp that does
 * not parse fails with `workload_invalid`.
 */
function leafPolicy(leaf: Certificate, vouched: boolean): LeafPolicy {
  const extnValue = leaf.extensions.get(OID_MATCHED_WORKLOAD);
  if (extnValue === undefined) return { kind: "unstamped" };
  const digest = parseMatchedWorkload(extnValue).allowlistDigest;
  return { kind: "stamped", digest: `sha256:${bytesToHex(digest)}`, vouched };
}

export function certInfo(chain: ChainResult): CertInfo {
  return {
    subjectCN: chain.leaf.subjectCN,
    issuerCN: chain.leaf.issuerCN,
    sha256: chain.leafSha256,
    caSha256: chain.caSha256,
    notAfter: chain.leaf.notAfter.toISOString(),
  };
}

export interface VerifyEvidenceOptions {
  /**
   * "milan" | "genoa" | "turin"; required for "snp", ignored for "az-snp"
   * (auto-detected from CPUID) and the TDX platforms
   */
  generation?: string;
  /**
   * accepted launch digests (hex sha-384); empty = warn only. Mutually
   * exclusive with `tdxImage`.
   */
  measurements?: string[];
  /**
   * raw bytes the freshness anchor must equal (e.g. SHA-384(pubkey ‖ nonce));
   * when provided, a mismatch fails closed. For "snp" and "tdx" this is the
   * hardware quote's report_data; for "az-snp"/"az-tdx" it is the vTPM
   * quote's extraData.
   */
  expectedReportData?: Uint8Array;
  /**
   * default "snp"; set "az-snp"/"az-tdx" for full Azure vTPM verification, or
   * "tdx" for bare-metal Intel TDX DCAP evidence
   */
  platform?: string;
  /**
   * expected TDX RTMR[3] (96 hex chars), pinned out of band; a mismatch fails
   * closed. Where `measurements` pins the build, this pins the deployment —
   * RTMR[3] carries the operator key bound at launch, which a reproducible
   * image digest cannot. Pin the bare operator-key seed; a node that measures
   * its allowlist policies is accepted when a prefix of `measuredPolicies`
   * replays from it. Requires a TDX platform.
   */
  expectedRtmr3?: string;
  /**
   * The node's measured allowlist-policy digests (`sha256:<hex>`, at most
   * 256), as reported next to the evidence; see
   * {@link AttestationBundle.measured_policies}. Read only with
   * `expectedRtmr3`.
   */
  measuredPolicies?: string[];
  /** Operator public key PEM; see {@link VerifyPolicy.operatorPublicKeyPem}. */
  operatorPublicKeyPem?: string;
  /** Registers pinned by index; see {@link VerifyPolicy.rtmrs}. */
  rtmrs?: RtmrPins;
  /**
   * The allowlists the node may have enforced, as digests or documents; see
   * {@link VerifyPolicy.pinPolicies}. Requires an RTMR[3] pin. Bare evidence
   * carries no leaf, so only the history is judged, and the verdict stays
   * partial unless `nonceBound` is set.
   */
  pinPolicies?: (string | Uint8Array)[];
  /** Expected init-data digest; see {@link VerifyPolicy.initDataHash}. */
  initDataHash?: string;
  /**
   * Set when `expectedReportData` commits a nonce generated for this check,
   * so the quote is no older than the check. A pinned policy history from
   * evidence without it, such as a discovery document or a saved quote, may
   * predate a policy pushed since, and leaves the verdict partial. Requires
   * `expectedReportData`.
   */
  nonceBound?: boolean;
  /**
   * The complete TDX guest-image pin (mrtd + rtmr1 + rtmr2, each 96 lowercase
   * hex chars; see {@link VerifyPolicy.tdxImage} and `parseImageManifest`).
   * All three registers are compared exactly and the tuple replaces
   * `measurements`; a mismatch or an uncomparable claim fails closed.
   * Requires a TDX platform.
   */
  tdxImage?: TdxImage;
  /** Minimum SEV-SNP TCB floor; see {@link VerifyPolicy.minTcb}. SNP only. */
  minTcb?: SnpMinTcb;
  /**
   * DER AMD KDS CRL for the deployment's generation; see
   * {@link VerifyPolicy.snpCrl}. SNP only.
   */
  snpCrl?: Uint8Array;
  /** Intel PCS collateral for the quote; see {@link VerifyPolicy.tdxCollateral}. `"tdx"` only. */
  tdxCollateral?: TdxCollateral;
  /** Accepted TDX TCB statuses; see {@link VerifyPolicy.tdxTcbStatuses}. */
  tdxTcbStatuses?: TdxTcbStatus[];
  /**
   * Time `tdxCollateral` must be current at (default now). Intel certificate
   * validity is checked against the current time regardless.
   */
  at?: Date;
  /**
   * Require the revocation collateral to be verified for the verdict to
   * pass; see {@link VerifyPolicy.requireCollateral}. Requires `snpCrl` or
   * `tdxCollateral`.
   */
  requireCollateral?: boolean;
}

export interface EvidenceResult {
  ok: true;
  platform: string;
  measurement: string;
  reportVersion: number;
  reportDataMatch: boolean | null;
  /** Whether revocation collateral was verified; see {@link AttestationResult.collateralVerified}. */
  collateralVerified: boolean;
  /** The evaluated TDX TCB status; see {@link AttestationResult.tdxTcb}. */
  tdxTcb?: TdxTcbResult;
  claims: WasmClaims;
  /** Register pins this verdict compared exactly; see {@link AttestationResult.rtmrsPinned}. */
  rtmrsPinned?: string[];
  /** Replayed measured policies; see {@link AttestationResult.measuredPolicies}. */
  measuredPolicies?: string[];
  /** See {@link AttestationResult.verdict}. */
  verdict: Verdict;
  /** What a partial verdict leaves unproven; present only when `verdict` is `"partial"`. */
  notProven?: string[];
  warnings: string[];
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
  return verifyEvidenceWith(WASM, evidence, opts);
}

/** {@link verifyEvidence} over the given hardware verifiers. */
export async function verifyEvidenceWith(
  verifiers: Verifiers,
  evidence: Evidence,
  opts: VerifyEvidenceOptions,
): Promise<EvidenceResult> {
  if (!evidence || typeof evidence !== "object") {
    fail("invalid_request", "evidence object is required");
  }
  if (!opts) {
    fail("invalid_request", "verification options are required");
  }
  const warnings: string[] = [];
  const wantPlatform = opts.platform ?? "snp";
  validatePlatform(wantPlatform);
  validateAt(opts.at);
  const isAzSnp = wantPlatform === "az-snp";
  const isAzTdx = wantPlatform === "az-tdx";
  const isTdx = wantPlatform === "tdx";
  const isVtpm = isAzSnp || isAzTdx;
  // The vTPM platforms auto-detect the generation from the report, and TDX has
  // no generation concept; bare snp needs it.
  if (!isVtpm && !isTdx && !opts.generation) {
    fail("invalid_request", 'generation is required ("milan" | "genoa" | "turin")');
  }
  const registers = registerPins(wantPlatform, opts);
  const wantRtmr3 = registers.rtmr3 === undefined ? undefined : decodeRtmr3(registers.rtmr3);
  const pinDigests = policyPinDigests(
    opts.pinPolicies,
    wantRtmr3 !== undefined && opts.tdxImage !== undefined,
  );
  const initDataHash = parseInitDataHash(opts.initDataHash);
  if (opts.nonceBound !== undefined && typeof opts.nonceBound !== "boolean") {
    fail("invalid_request", "nonceBound must be a boolean when set");
  }
  if (opts.nonceBound === true && opts.expectedReportData === undefined) {
    fail("invalid_request", "nonceBound requires expectedReportData: no binding, no nonce");
  }
  const measured = wantRtmr3 === undefined ? [] : validateMeasuredPolicies(opts.measuredPolicies);
  const wasmRtmr3 = measured.length === 0 ? wantRtmr3 : undefined;
  if (opts.tdxImage !== undefined) {
    // Same platform rule as expectedRtmr3: a pin the verifier would silently
    // drop is worse than no pin.
    if (!isTdxPlatform(wantPlatform)) {
      fail(
        "invalid_request",
        `tdxImage requires a TDX platform (${TDX_PLATFORM_LIST}; got ${JSON.stringify(wantPlatform)}): SNP's launch measurement already covers the full image and has no runtime-register equivalent, so the pin could not be enforced`,
      );
    }
    requireTdxImage("tdxImage", opts.tdxImage);
  }
  const allow = acceptedMeasurements(opts.measurements, opts.tdxImage).map((m) => m.toLowerCase());
  validateSnpPolicy(
    wantPlatform,
    opts.minTcb,
    opts.snpCrl,
    opts.requireCollateral,
    opts.tdxCollateral,
  );
  const acceptedTcb = validateTdxTcbPolicy(wantPlatform, opts.tdxCollateral, opts.tdxTcbStatuses);
  const expected = opts.expectedReportData;

  // Hardware attestation via WASM (throws on VCEK chain / report signature failure).
  let result: WasmVerifyResult;
  try {
    let out: string;
    const tcbFloor = minTcbJson(opts.minTcb);
    if (isAzSnp)
      out = await verifiers.verifyAzSnp(
        JSON.stringify(evidence),
        expected,
        initDataHash,
        tcbFloor,
        opts.snpCrl,
      );
    else if (isAzTdx)
      out = await verifiers.verifyAzTdx(JSON.stringify(evidence), expected, initDataHash);
    else if (isTdx)
      out = await verifiers.verifyTdx(
        JSON.stringify(evidence),
        expected,
        initDataHash,
        wasmRtmr3,
        opts.tdxCollateral === undefined
          ? undefined
          : tdxCollateralJson(opts.tdxCollateral, opts.at),
      );
    else
      out = await verifiers.verifySnp(evidence, opts.generation!, expected, tcbFloor, opts.snpCrl);
    result = JSON.parse(out) as WasmVerifyResult;
  } catch (e) {
    // The vTPM/tdx verifiers fail closed (throw) on a freshness mismatch when an
    // anchor is supplied — map it to the precise report_data_mismatch code
    // instead of the generic verification_failed used for chain/signature failures.
    if (wasmRtmr3 !== undefined && isRtmr3Mismatch(e)) {
      fail(
        "rtmr3_denied",
        "RTMR[3] does not match the pinned value: this is a genuine TEE, but not the deployment the pin was taken from",
        { details: { expected: bytesToHex(wasmRtmr3) }, cause: e },
      );
    }
    failInitDataMismatch(e, initDataHash);
    if ((isVtpm || isTdx) && expected !== undefined && isFreshnessMismatch(e)) {
      fail(
        "report_data_mismatch",
        "report_data does not match the expected binding (stale or substituted evidence)",
        { details: { expected: bytesToHex(expected) }, cause: e },
      );
    }
    if (opts.minTcb !== undefined && isTcbBelowFloor(e)) {
      fail(
        "tcb_denied",
        "reported SNP TCB is below the pinned minimum: genuine silicon, but platform firmware older than the policy floor",
        { details: { minTcb: opts.minTcb }, cause: e },
      );
    }
    if (opts.snpCrl !== undefined && isCollateralFailure(e)) {
      fail("collateral_denied", `endorsement-key collateral check failed: ${errMessage(e)}`, {
        cause: e,
      });
    }
    if (opts.tdxCollateral !== undefined) failTdxCollateral(e);
    fail("verification_failed", `hardware attestation failed: ${errMessage(e)}`, { cause: e });
  }

  if (result.signature_valid !== true) {
    fail("verification_failed", "attestation signature is not valid");
  }
  if (result.platform !== wantPlatform) {
    fail("verification_failed", `unexpected platform ${result.platform}, want ${wantPlatform}`);
  }
  const collateralVerified = enforceCollateralPolicy(
    result,
    wantPlatform,
    opts.snpCrl !== undefined || opts.tdxCollateral !== undefined,
    opts.requireCollateral,
    warnings,
  );
  const tdxTcb =
    acceptedTcb === undefined
      ? undefined
      : enforceTdxTcb(result.tcb_status, collateralVerified, acceptedTcb);

  enforceInitData(result, wantPlatform, initDataHash);
  const measuredPolicies =
    wantRtmr3 === undefined ? [] : enforceRtmr3Pin(result, isTdx, wantRtmr3, measured);

  // Measurement allowlist (case-insensitive hex), or the image tuple's MRTD.
  const measurement = String(result.claims.launch_digest).toLowerCase();
  if (allow.length === 0) {
    warnings.push("no measurement allowlist provided — launch digest was not checked");
  } else if (!allow.includes(measurement)) {
    fail("measurement_denied", `launch digest ${measurement} is not in the allowlist`, {
      details: { measurement, allowed: allow },
    });
  }
  const rtmrsPinned: string[] = [];
  if (opts.tdxImage !== undefined) {
    rtmrsPinned.push(...enforceTdxImagePins(result, opts.tdxImage));
  }
  rtmrsPinned.push(...enforceManualRegisterPins(result, registers));
  if (registers.rtmr3 !== undefined) {
    rtmrsPinned.push(`3:${registers.rtmr3}`);
  }
  if (isTdxPlatform(wantPlatform) && allow.length > 0 && !imageComplete(opts.tdxImage, registers)) {
    warnings.push(
      "TDX measurement policy is not platform-complete: only MRTD (and optionally RTMR[3]) " +
        "is pinned, not RTMR[1]/RTMR[2], so the guest kernel and rootfs are not covered by " +
        "the image pin. Pass tdxImage with the mrtd+rtmr1+rtmr2 tuple from the image " +
        "build's manifest",
    );
  }

  // report_data binding — only enforced when the caller supplies an expected value.
  if (expected !== undefined) {
    if (result.report_data_match !== true) {
      fail(
        "report_data_mismatch",
        "report_data does not match the expected binding (stale or substituted evidence)",
        { details: { expected: bytesToHex(expected), got: result.claims.report_data } },
      );
    }
  } else {
    warnings.push(
      "no expectedReportData provided — report_data freshness/key binding was not verified",
    );
  }
  const notProven =
    wantRtmr3 === undefined
      ? []
      : judgePolicyHistory(
          measuredPolicies,
          pinDigests,
          { kind: "none" },
          opts.nonceBound === true,
          warnings,
        );

  return {
    ok: true,
    platform: result.platform,
    measurement,
    reportVersion: result.report_version ?? 0,
    reportDataMatch: result.report_data_match,
    collateralVerified,
    ...(tdxTcb !== undefined ? { tdxTcb } : {}),
    claims: result.claims,
    ...(rtmrsPinned.length > 0 ? { rtmrsPinned } : {}),
    ...(measuredPolicies.length > 0 ? { measuredPolicies } : {}),
    ...verdictOf(notProven),
    warnings,
  };
}
