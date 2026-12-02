// Verify a router's attest-pq evidence against the cluster's verified policy
// log instead of pins supplied out of band: the mesh CA, the node images, the
// RTMR[3] origin, the allowlist and the route manifest all come from entries
// the policy keys signed.

import { bytesToHex } from "./base64.js";
import { C8sVerifyError, fail } from "./errors.js";
import { verifyMeshIdentityProof } from "./identity.js";
import {
  OID_HEAD_STAMP,
  checkLeaf,
  headStamp,
  type LogRef,
  type NodeImage,
  type PolicyLog,
} from "./policylog.js";
import { replayMeasuredPolicies, validateMeasuredPolicies } from "./rtmr3.js";
import { parseStrictJson, type JsonValue } from "./strict-json.js";
import {
  enforceTdxTcb,
  tdxCollateralJson,
  validateTdxTcbPolicy,
  type TdxCollateral,
  type TdxTcbStatus,
} from "./tdx-tcb.js";
import {
  certInfo,
  decodeKeyExchange,
  enforceCollateralPolicy,
  enforceSandboxId,
  prepareIdentity,
  validateAt,
  validateSnpPolicy,
  verifyFreshness,
  verifyHardwareAttestation,
  type AttestationBundle,
  type AttestationResult,
  type SnpMinTcb,
  type Verifiers,
  type WasmVerifyResult,
} from "./verify.js";
import { OID_MATCHED_WORKLOAD, parseMatchedWorkload, type MatchedWorkload } from "./workload.js";

/** The platforms a policy-pinned client verifies: those whose node images a nodes document describes. */
const FAMILY: Record<string, string> = { tdx: "tdx", snp: "sev-snp" };

/** What a policy-pinned verification takes besides the log. */
export interface ClusterVerifyOptions {
  /** The platform the evidence must be for; default: the one the bundle declares. */
  platform?: string;
  generation?: string;
  requireFreshness?: boolean;
  workloadName?: string;
  sandboxId?: string;
  at?: Date;
  minTcb?: SnpMinTcb;
  snpCrl?: Uint8Array;
  requireCollateral?: boolean;
  tdxCollateral?: TdxCollateral;
  tdxTcbStatuses?: TdxTcbStatus[];
  /** Accept a node without a runtime register at the position the head stamp vouches for. */
  allowUnprovenPosition?: boolean;
  /** The lowest position the caller accepts. */
  floor?: LogRef;
  /** Fetch the log again, continuing from what the client verified, when the head stamp is not in it. */
  refresh: () => Promise<PolicyLog>;
}

/** A verified attestation and the log it was verified against. */
export interface ClusterAttestation {
  attestation: AttestationResult;
  log: PolicyLog;
}

/**
 * Verify an attest-pq bundle against `log`. Fails with the first check that
 * does not hold: `evidence_invalid`, `wrong_ca`, `leaf_invalid`,
 * `stamp_unknown`, `node_image_denied`, `journal_empty`,
 * `journal_unmapped`, `position_unproven`, `node_stale`, `state_mismatch` or
 * `below_floor`.
 */
export async function verifyClusterAttestation(
  verifiers: Verifiers,
  bundle: AttestationBundle,
  nonce: Uint8Array,
  expectedXwingEk: Uint8Array,
  log: PolicyLog,
  opts: ClusterVerifyOptions,
): Promise<ClusterAttestation> {
  const platform = opts.platform ?? bundle?.platform;
  if (typeof platform !== "string" || !(platform in FAMILY)) {
    fail(
      "evidence_invalid",
      `the evidence is for platform ${JSON.stringify(platform)}; a policy-pinned client verifies "tdx" or "snp"`,
    );
  }
  validateAt(opts.at);
  if (opts.generation !== undefined && platform !== "snp") {
    fail("invalid_request", `generation requires platform "snp" (got ${JSON.stringify(platform)})`);
  }
  validateSnpPolicy(platform, opts.minTcb, opts.snpCrl, opts.requireCollateral, opts.tdxCollateral);
  const acceptedTcb = validateTdxTcbPolicy(platform, opts.tdxCollateral, opts.tdxTcbStatuses);
  const requireFreshness = opts.requireFreshness !== false;
  const warnings: string[] = [];

  // The handshake, the hardware evidence and the transcript, as without a pin.
  const evidence = await asEvidence(async () => {
    if (bundle.platform !== platform) {
      fail(
        "verification_failed",
        `the bundle declares platform ${JSON.stringify(bundle.platform)}`,
      );
    }
    const keyExchange = decodeKeyExchange(bundle, nonce, expectedXwingEk);
    const identity = await prepareIdentity(bundle, keyExchange, nonce, { at: opts.at }, warnings);
    const { result } = await verifyHardwareAttestation(
      verifiers,
      bundle,
      identity.transcript,
      platform,
      requireFreshness,
      opts.generation,
      undefined,
      opts.minTcb,
      opts.snpCrl,
      opts.tdxCollateral === undefined ? undefined : tdxCollateralJson(opts.tdxCollateral, opts.at),
    );
    const collateralVerified = enforceCollateralPolicy(
      result,
      platform,
      opts.snpCrl !== undefined || opts.tdxCollateral !== undefined,
      opts.requireCollateral,
      warnings,
    );
    const tdxTcb =
      acceptedTcb === undefined
        ? undefined
        : enforceTdxTcb(result.tcb_status, collateralVerified, acceptedTcb);
    verifyFreshness(result, identity.transcript, requireFreshness, warnings);
    await verifyMeshIdentityProof(
      identity.proof,
      identity.transcript,
      identity.chain.leaf,
      identity.chain.ca,
    );
    return { keyExchange, identity, result, collateralVerified, tdxTcb };
  });
  const { identity, result } = evidence;
  const leaf = identity.chain.leaf;

  // The mesh CA, the leaf and the head stamp.
  log.checkCA(identity.chain.ca.spki);
  checkLeaf(leaf.notBefore, leaf.notAfter, opts.at ?? new Date());
  const stamp = headStamp(leaf);
  if (!log.holds(stamp)) log = await opts.refresh();
  log.checkStamp(stamp);

  // The node image and the position the evidence proves.
  const images = log.nodeImages(stamp).filter((image) => image.tee === FAMILY[platform]);
  const matched =
    platform === "tdx"
      ? tdxPosition(log, images, result, bundle.measured_policies)
      : snpPosition(log, images, result, stamp, opts.allowUnprovenPosition === true);
  const { image, position, lines } = matched;
  log.checkNodeImage(position.seq, image);
  log.checkFresh(position.seq, stamp);

  // The documents the node and the Trust Authority enforce.
  const workload = allowlistStamp(leaf.extensions.get(OID_MATCHED_WORKLOAD));
  log.checkState(position.seq, stamp, bytesToHex(workload.allowlistDigest), identity.routeDigest);
  if (opts.workloadName !== undefined && workload.name !== opts.workloadName) {
    fail(
      "workload_denied",
      `mesh leaf is stamped for workload ${JSON.stringify(workload.name)}, not the pinned ` +
        JSON.stringify(opts.workloadName),
      { details: { stamped: workload.name, pinned: opts.workloadName } },
    );
  }
  const sandboxId = enforceSandboxId(leaf, opts.sandboxId);
  if (opts.floor !== undefined) log.checkFloor(position.seq, opts.floor);

  const entry = log.policy.find((e) => e.seq === position.seq)!;
  const attestation: AttestationResult = {
    ok: true,
    platform: result.platform,
    measurement: String(result.claims.launch_digest).toLowerCase(),
    reportVersion: result.report_version ?? 0,
    reportDataMatch: result.report_data_match,
    identityBound: result.report_data_match === true,
    collateralVerified: evidence.collateralVerified,
    ...(evidence.tdxTcb !== undefined ? { tdxTcb: evidence.tdxTcb } : {}),
    keyAgreementContext: identity.transcript,
    keyExchange: evidence.keyExchange,
    frontDoorMode: identity.frontDoorMode,
    routeDigest: identity.routeDigest,
    routePolicy: "policy-signed",
    cert: certInfo(identity.chain),
    claims: result.claims,
    workload: {
      name: workload.name,
      allowlistVersion: workload.allowlistVersion,
      allowlistDigestHex: bytesToHex(workload.allowlistDigest),
    },
    trustClass: "specific-cluster",
    ...(lines.length > 0 ? { measuredPolicies: lines } : {}),
    verdict: "verified",
    ...(sandboxId !== undefined ? { sandboxId } : {}),
    policyLog: {
      cluster: log.cluster,
      head: log.head,
      stamp,
      position,
      proof: platform === "tdx" ? "register" : "trust-authority",
      manifest: entry.manifest,
      nodeImage: image.name,
    },
    warnings,
  };
  return { attestation, log };
}

/** Run the evidence checks, reporting any failure as `evidence_invalid` with its own code in `details.code`. */
export async function asEvidence<T>(check: () => Promise<T>): Promise<T> {
  try {
    return await check();
  } catch (e) {
    if (!(e instanceof C8sVerifyError)) {
      throw new C8sVerifyError("evidence_invalid", `attestation failed: ${String(e)}`, {
        cause: e,
      });
    }
    // The chain check bounds the leaf's notBefore by the same allowance, and
    // refuses a repeated extension: report those as the leaf checks would.
    if (e.code === "invalid_cert" && e.details.certificate === "leaf" && "notBefore" in e.details) {
      throw new C8sVerifyError("leaf_invalid", e.message, { cause: e });
    }
    if (e.details.duplicateExtension === OID_HEAD_STAMP) {
      throw new C8sVerifyError("stamp_unknown", e.message, { cause: e });
    }
    throw new C8sVerifyError("evidence_invalid", e.message, {
      cause: e,
      details: { ...e.details, code: e.code },
    });
  }
}

interface Matched {
  image: NodeImage;
  position: LogRef;
  /** The journal lines the register replays, in order. */
  lines: string[];
}

/**
 * Match TDX evidence to an image by MRTD, RTMR[1] and RTMR[2], then replay
 * the node's journal from that image's register origin to the quoted RTMR[3].
 */
function tdxPosition(
  log: PolicyLog,
  images: NodeImage[],
  result: WasmVerifyResult,
  journal: unknown,
): Matched {
  const claims = result.claims.platform_data as Record<string, unknown> | undefined;
  const claim = (name: string) => {
    const v = name === "mrtd" ? result.claims.launch_digest : claims?.[name];
    return typeof v === "string" ? v.toLowerCase() : undefined;
  };
  const candidates = images.filter((image) => {
    const fields = imageFields(image);
    const registers = fields.get("rtmr");
    const rtmr = (i: number) =>
      registers?.kind === "array" ? accepted(registers.items[i]) : undefined;
    return (
      includes(accepted(fields.get("mrtd")), claim("mrtd")) &&
      includes(rtmr(1), claim("rtmr_1")) &&
      includes(rtmr(2), claim("rtmr_2"))
    );
  });
  if (candidates.length === 0) {
    fail(
      "node_image_denied",
      "the evidence's MRTD, RTMR[1] and RTMR[2] match no eligible node image",
    );
  }
  const rtmr3 = claim("rtmr_3");
  if (rtmr3 === undefined || !/^[0-9a-f]{96}$/.test(rtmr3)) {
    fail("node_image_denied", "the verified claims carry no well-formed RTMR[3]");
  }
  let reported: string[];
  try {
    reported = validateMeasuredPolicies(journal);
  } catch (e) {
    fail("journal_unmapped", (e as Error).message, { cause: e });
  }
  for (const image of candidates) {
    const origin = bytesToHex(image.origin!);
    const lines = rtmr3 === origin ? [] : replayMeasuredPolicies(origin, reported, rtmr3);
    if (lines !== undefined) return { image, position: log.position(lines), lines };
  }
  fail(
    "node_image_denied",
    "RTMR[3] does not replay from the register origin of any matching node image",
    { details: { rtmr3, images: candidates.map((i) => i.name) } },
  );
}

/**
 * Match SEV-SNP evidence to an image by launch measurement and HOST_DATA, the
 * SHA-256 of the image's launch file. The platform has no runtime register,
 * so the position is the stamped one, and only with the caller's opt-in.
 */
function snpPosition(
  log: PolicyLog,
  images: NodeImage[],
  result: WasmVerifyResult,
  stamp: LogRef,
  optedIn: boolean,
): Matched {
  const measurement = String(result.claims.launch_digest).toLowerCase();
  const hostData = result.claims.init_data;
  const image = images.find(
    (i) =>
      includes(accepted(imageFields(i).get("measurement")), measurement) &&
      typeof hostData === "string" &&
      hostData.toLowerCase() === bytesToHex(i.launchFileDigest),
  );
  if (image === undefined) {
    fail(
      "node_image_denied",
      "the evidence's measurement and HOST_DATA match no eligible node image",
    );
  }
  return { image, position: log.unprovenPosition(stamp, optedIn), lines: [] };
}

function imageFields(image: NodeImage): Map<string, JsonValue> {
  const v = parseStrictJson(image.image);
  return v.kind === "object" ? v.members : new Map<string, JsonValue>();
}

/** The lowercase value a measurement field pins, if it is a string. */
function accepted(value: JsonValue | undefined): string[] {
  return value?.kind === "string" ? [value.value.toLowerCase()] : [];
}

const includes = (values: string[] | undefined, v: string | undefined) =>
  v !== undefined && v !== "" && values?.includes(v) === true;

/**
 * The leaf's matched-workload stamp: its allowlist digest is what the Trust
 * Authority issued the leaf under. A leaf without one, or with a malformed
 * one, names no allowlist (`state_mismatch`).
 */
function allowlistStamp(extension: Uint8Array | undefined): MatchedWorkload {
  if (extension === undefined) {
    fail("state_mismatch", "the router leaf carries no allowlist stamp");
  }
  try {
    return parseMatchedWorkload(extension);
  } catch (e) {
    fail("state_mismatch", `the router leaf's allowlist stamp: ${(e as Error).message}`, {
      cause: e,
    });
  }
}
