// The public policy log of a C8s cluster whose genesis names policy keys.
//
// A client trusts such a cluster by one value, the policy pin: the cluster
// name and the digest of the genesis policy key set. It verifies the log from
// its genesis, folds the documents each policy entry puts in force, and then
// checks a node's journal, a leaf's head stamp and its own floor against the
// verified log. Parity: c8s pkg/policylog, whose golden vectors this module
// passes byte for byte (test-vectors/policy_log_vectors.json).

import { sha256, sha384 } from "@noble/hashes/sha2.js";
import { decodeOID, readChildren, readTLV, requireMinimalLength, TAG } from "./asn1.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "./base64.js";
import { subtle } from "./crypto-env.js";
import { C8sVerifyError, fail, type C8sErrorCode } from "./errors.js";
import { canonicalBase64, pemBundle } from "./routes.js";
import { parseStrictJson, type JsonValue } from "./strict-json.js";
import { ecdsaDerToRaw, type Certificate } from "./x509.js";

const POLICY_KEY_SET_DOMAIN = utf8ToBytes("c8s-policy-key-set-v1\0");
const SIGN_DOMAIN = utf8ToBytes("c8s-cds-chain-sign-v1\0");
const ENTRY_DOMAIN = utf8ToBytes("c8s-cds-chain-entry-v1\0");
const EVENT_DOMAIN = utf8ToBytes("c8s-log-event/v1\0");

/** The largest entry body a log may hold, in bytes. */
export const MAX_LOG_BODY_BYTES = 2 << 20;

/** The longest validity a router leaf may have. */
export const MAX_ROUTER_LEAF_SPAN_MS = 60 * 1000;

/** How far a leaf's notBefore may be ahead of the client's clock. */
export const LEAF_CLOCK_ALLOWANCE_MS = 5 * 60 * 1000;

const POLICY_TYPES = new Set(["policy", "routes", "accepted", "nodes", "policy-keys"]);
const OTHER_TYPES = new Set(["operator-keys", "member", "secret"]);

/** The payload member each policy entry type sets. */
const PAYLOAD_MEMBER: Record<string, string> = {
  policy: "allowlist",
  routes: "manifest",
  accepted: "accepted",
  nodes: "nodes",
  "policy-keys": "keys",
};

const HASH_HEX = /^[0-9a-f]{64}$/;
const UINT = /^(?:0|[1-9][0-9]*)$/;
const MAX_UINT64 = (1n << 64n) - 1n;

/** One entry of a log: its seq and its entry hash, 64 lowercase hex. */
export interface LogRef {
  seq: number;
  hash: string;
}

/** What a client trusts a cluster by: its name and the digest of the genesis policy key set. */
export interface PolicyPin {
  cluster: string;
  /** The policy key set digest, 64 lowercase hex. */
  digest: string;
}

/**
 * The cluster manifest a policy entry signs: the digests of the documents in
 * force after the entry applies, `""` for a document not yet set.
 */
export interface ClusterManifest {
  allowlist: string;
  routes: string;
  nodes: string;
  /** `<seq>:<hash>` of the entry that set the accepted builds. */
  accepted: string;
  policy_keys: string;
}

/** One accepted Trust Authority build. */
export interface AcceptedBuild {
  /** The build's measurements document, verbatim. */
  measurements: string;
  version: string;
}

/** The documents in force at one position of a log. */
export interface PolicyDocuments {
  /** The allowlist bytes exactly as the policy entry carries them; undefined before the first `policy` entry. */
  allowlist?: Uint8Array;
  /** The route manifest bytes; undefined before the first `routes` entry. */
  routes?: Uint8Array;
  /** The node pin document; `""` before the first `nodes` entry. */
  nodes: string;
  /** The entry that set the accepted builds: the genesis or an `accepted` entry. */
  accepted: LogRef;
  acceptedBuilds: AcceptedBuild[];
  /** The digest of the policy key set in force, 64 lowercase hex. */
  policyKeys: string;
}

/** One verified policy entry and the manifest it signed. */
export interface PolicyEntry {
  seq: number;
  hash: string;
  type: string;
  manifest: ClusterManifest;
}

/**
 * A node image a client may match a node's evidence against: an image of the
 * nodes document that embeds its launch file, pins the platform measurement,
 * and fixes neither RTMR[3] nor an approver key.
 */
export interface NodeImage {
  name: string;
  /** The document's TEE family: `"tdx"` or `"sev-snp"`. */
  tee: string;
  /** The image's object exactly as the document holds it. */
  image: Uint8Array;
  /** The launch file the image embeds. */
  launchFile: Uint8Array;
  /** SHA-384 of the launch file on TDX; SHA-256, the HOST_DATA, on SEV-SNP. */
  launchFileDigest: Uint8Array;
  /** The RTMR[3] value before the node's first runtime extension; undefined on SEV-SNP. */
  origin?: Uint8Array;
}

/** A policy key or a CA key: its curve and uncompressed point. */
interface EcKey {
  curve: string;
  point: Uint8Array;
}

const EC_PUBLIC_KEY = "1.2.840.10045.2.1";
const CURVES: Record<string, { name: string; size: number }> = {
  "1.3.132.0.33": { name: "P-224", size: 28 },
  "1.2.840.10045.3.1.7": { name: "P-256", size: 32 },
  "1.3.132.0.34": { name: "P-384", size: 48 },
  "1.3.132.0.35": { name: "P-521", size: 66 },
};
/** SubjectPublicKeyInfo DER of a P-256 key up to its point, as Go marshals it. */
const P256_SPKI_PREFIX = hexToBytes("3059301306072a8648ce3d020106082a8648ce3d030107034200");

const invalid = (message: string): never => fail("log_invalid", message);

/** Read `<cluster>:<digest>`. A malformed pin is a usage error (`invalid_request`). */
export function parsePolicyPin(pin: string): PolicyPin {
  const at = typeof pin === "string" ? pin.indexOf(":") : -1;
  if (at < 0) {
    fail("invalid_request", `policy pin ${JSON.stringify(pin)} is not <cluster>:<digest>`);
  }
  const cluster = pin.slice(0, at);
  const digest = pin.slice(at + 1);
  checkCluster(cluster);
  if (!HASH_HEX.test(digest)) {
    fail("invalid_request", "policy pin digest is not 64 lowercase hex characters");
  }
  return { cluster, digest };
}

/**
 * Compute the policy pin of `cluster` from its genesis policy keys: one or
 * more PEM PUBLIC KEY blocks, each an ECDSA P-256 key.
 */
export async function policyPin(cluster: string, policyKeysPem: string): Promise<string> {
  checkCluster(cluster);
  let keys: PolicyKeys;
  try {
    keys = await parsePolicyKeys(policyKeysPem);
  } catch (e) {
    rethrowUnsupported(e);
    fail("invalid_request", `policy keys: ${(e as Error).message}`, { cause: e });
  }
  return `${cluster}:${keys.digest}`;
}

/** A cluster name is an RFC 1123 label, as a genesis requires. */
function checkCluster(name: string): void {
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(name)) {
    fail("invalid_request", `cluster ${JSON.stringify(name)} is not an RFC 1123 label`);
  }
}

/** The event line a node measures when it adopts the policy entry whose hash is `entryHash` (hex). */
export function logEventLine(entryHash: string): string {
  return `sha256:${bytesToHex(sha256(concatBytes(EVENT_DOMAIN, hexToBytes(entryHash))))}`;
}

/**
 * Bound a router leaf's validity: at most {@link MAX_ROUTER_LEAF_SPAN_MS}
 * long, starting at most {@link LEAF_CLOCK_ALLOWANCE_MS} after `now`
 * (`leaf_invalid`).
 */
export function checkLeaf(notBefore: Date, notAfter: Date, now: Date): void {
  const span = notAfter.getTime() - notBefore.getTime();
  if (!(span >= 0 && span <= MAX_ROUTER_LEAF_SPAN_MS)) {
    fail("leaf_invalid", `the router leaf is valid for ${span / 1000} s, more than 60 s`);
  }
  if (notBefore.getTime() > now.getTime() + LEAF_CLOCK_ALLOWANCE_MS) {
    fail(
      "leaf_invalid",
      `the router leaf is valid from ${notBefore.toISOString()}, more than 5 min after ${now.toISOString()}`,
    );
  }
}

/** The head stamp extension a Trust Authority puts on the leaves it issues. */
export const OID_HEAD_STAMP = "1.3.6.1.4.1.66378.1.12";

/**
 * Read a leaf's head stamp: the non-critical extension
 * `SEQUENCE { seq INTEGER, hash OCTET STRING (32) }` in minimal DER, at most
 * once. A missing, critical or malformed stamp fails with `stamp_unknown`.
 */
export function headStamp(leaf: Certificate): LogRef {
  const value = leaf.extensions.get(OID_HEAD_STAMP);
  if (value === undefined) fail("stamp_unknown", "the router leaf carries no head stamp");
  if (leaf.criticalExtensions.has(OID_HEAD_STAMP)) {
    fail("stamp_unknown", "the router leaf's head stamp is marked critical");
  }
  let stamp: LogRef | undefined;
  try {
    const top = readTLV(value, 0);
    requireMinimalLength(top, "head stamp");
    const [seq, hash, extra] = readChildren(value, top);
    for (const node of [seq, hash]) requireMinimalLength(node, "head stamp");
    const int = seq.content;
    const minimal =
      int.length > 0 &&
      (int[0] & 0x80) === 0 &&
      !(int.length > 1 && int[0] === 0 && !(int[1] & 0x80));
    if (
      top.tag === TAG.SEQUENCE &&
      top.end === value.length &&
      extra === undefined &&
      seq.tag === TAG.INTEGER &&
      minimal &&
      hash.tag === TAG.OCTET_STRING &&
      hash.content.length === 32
    ) {
      stamp = { seq: Number(BigInt(`0x${bytesToHex(int)}`)), hash: bytesToHex(hash.content) };
    }
  } catch {
    // Reported below.
  }
  if (stamp === undefined) fail("stamp_unknown", "the router leaf's head stamp is malformed");
  if (!Number.isSafeInteger(stamp.seq)) {
    fail("stamp_unknown", "the router leaf's head stamp names a seq past any verifiable log");
  }
  return stamp;
}

/** Rethrow `e` when the environment, not the input, is at fault. */
function rethrowUnsupported(e: unknown): void {
  if (e instanceof C8sVerifyError && e.code === "unsupported") throw e;
}

interface PolicyKeys {
  keys: CryptoKey[];
  digest: string;
}

/** Read a policy key set and digest it: P-256 keys only, at least one. */
async function parsePolicyKeys(bundle: string): Promise<PolicyKeys> {
  const fingerprints: string[] = [];
  const keys: CryptoKey[] = [];
  for (const [i, block] of pemBundle(utf8ToBytes(bundle), "PUBLIC KEY").entries()) {
    const key = parseEcKey(block.bytes);
    if (key.curve !== "P-256") throw new Error(`policy key ${i} is on ${key.curve}, not P-256`);
    const der = concatBytes(P256_SPKI_PREFIX, key.point);
    const webCrypto = subtle();
    try {
      keys.push(
        await webCrypto.importKey("spki", der, { name: "ECDSA", namedCurve: "P-256" }, false, [
          "verify",
        ]),
      );
    } catch {
      throw new Error(`policy key ${i} is not a point on P-256`);
    }
    fingerprints.push(bytesToHex(sha256(der)));
  }
  const unique = [...new Set(fingerprints)].sort();
  const digest = sha256(concatBytes(POLICY_KEY_SET_DOMAIN, ...unique.map(hexToBytes)));
  return { keys, digest: bytesToHex(digest) };
}

/** Read one ECDSA SubjectPublicKeyInfo with an uncompressed point, the form Go's x509 parses. */
function parseEcKey(spki: Uint8Array): EcKey {
  try {
    const top = readTLV(spki, 0);
    requireMinimalLength(top, "key");
    const [alg, bits, extra] = readChildren(spki, top);
    const [oid, params, more] = readChildren(spki, alg);
    const curve =
      top.tag === TAG.SEQUENCE &&
      top.end === spki.length &&
      extra === undefined &&
      more === undefined &&
      oid?.tag === TAG.OID &&
      decodeOID(oid.content) === EC_PUBLIC_KEY &&
      params?.tag === TAG.OID
        ? CURVES[decodeOID(params.content)]
        : undefined;
    const point = bits?.tag === TAG.BIT_STRING ? bits.content : undefined;
    if (
      curve !== undefined &&
      point?.length === 2 + 2 * curve.size &&
      point[0] === 0 &&
      point[1] === 0x04
    ) {
      return { curve: curve.name, point: point.subarray(1) };
    }
  } catch {
    // Reported below.
  }
  throw new Error("not an uncompressed ECDSA public key");
}

/** Read the genesis CA key: exactly one PEM PUBLIC KEY block, an ECDSA key. */
function parseCaKey(pem: string): EcKey {
  const blocks = pemBundle(utf8ToBytes(pem), "PUBLIC KEY");
  if (blocks.length !== 1) throw new Error(`want one CA key, got ${blocks.length}`);
  return parseEcKey(blocks[0].bytes);
}

/** Verify a DER ECDSA P-256 signature over `domain || body` under any of `keys`. */
async function verifySignature(
  keys: CryptoKey[],
  body: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  let raw: Uint8Array;
  try {
    // Go's ASN.1 signature reader is DER: minimal lengths and integers.
    const seq = readTLV(signature, 0);
    requireMinimalLength(seq, "signature");
    for (const int of readChildren(signature, seq)) requireMinimalLength(int, "signature");
    raw = ecdsaDerToRaw(signature, 32);
  } catch {
    return false;
  }
  const message = concatBytes(SIGN_DOMAIN, body);
  for (const key of keys) {
    if (await subtle().verify({ name: "ECDSA", hash: "SHA-256" }, key, raw, message)) return true;
  }
  return false;
}

/** The members of a JSON object: every required one, none outside required and optional. */
function object(
  value: JsonValue | undefined,
  required: string[],
  optional: string[] = [],
): Map<string, JsonValue> {
  if (value?.kind !== "object") throw new Error("not a JSON object");
  for (const name of required) {
    if (!value.members.has(name)) throw new Error(`member ${JSON.stringify(name)} is missing`);
  }
  for (const name of value.members.keys()) {
    if (!required.includes(name) && !optional.includes(name)) {
      throw new Error(`unknown member ${JSON.stringify(name)}`);
    }
  }
  return value.members;
}

function str(value: JsonValue | undefined): string {
  if (value?.kind !== "string") throw new Error("not a JSON string");
  return value.value;
}

/** A JSON array; `null` reads as empty, as Go decodes it into a slice. */
function items(value: JsonValue | undefined): JsonValue[] {
  if (value?.kind === "literal" && value.value === null) return [];
  if (value?.kind !== "array") throw new Error("not a JSON array");
  return value.items;
}

function hashField(value: JsonValue | undefined): string {
  const s = str(value);
  if (!HASH_HEX.test(s)) throw new Error("a hash is 64 lowercase hex characters");
  return s;
}

function base64Field(value: JsonValue | undefined): Uint8Array {
  const decoded = canonicalBase64(str(value));
  if (decoded === undefined) throw new Error("not standard padded base64");
  return decoded;
}

/** A uint64 JSON number, as Go decodes one. */
function uint64(value: JsonValue | undefined): bigint {
  if (value?.kind !== "number" || !UINT.test(value.text) || BigInt(value.text) > MAX_UINT64) {
    throw new Error("not an unsigned 64-bit integer");
  }
  return BigInt(value.text);
}

function parseBuilds(value: JsonValue | undefined): AcceptedBuild[] {
  const list = items(value);
  if (list.length === 0) throw new Error("not a non-empty array");
  return list.map((item, i) => {
    try {
      const fields = object(item, ["measurements", "version"]);
      return { measurements: str(fields.get("measurements")), version: str(fields.get("version")) };
    } catch (e) {
      throw new Error(`build ${i}: ${(e as Error).message}`);
    }
  });
}

function parseManifest(value: JsonValue | undefined): ClusterManifest {
  const names = ["allowlist", "routes", "nodes", "accepted", "policy_keys"] as const;
  const fields = object(value, [...names]);
  const out = {} as ClusterManifest;
  for (const name of names) {
    try {
      out[name] = str(fields.get(name));
    } catch (e) {
      throw new Error(`manifest ${name}: ${(e as Error).message}`);
    }
  }
  return out;
}

function documentDigest(document: Uint8Array | undefined): string {
  return document === undefined || document.length === 0
    ? ""
    : `sha256:${bytesToHex(sha256(document))}`;
}

/** The manifest of a policy entry after which `docs` are in force. */
function manifestOf(docs: PolicyDocuments): ClusterManifest {
  return {
    allowlist: documentDigest(docs.allowlist),
    routes: documentDigest(docs.routes),
    nodes: documentDigest(utf8ToBytes(docs.nodes)),
    accepted: `${docs.accepted.seq}:${docs.accepted.hash}`,
    policy_keys: `sha256:${docs.policyKeys}`,
  };
}

const sameManifest = (a: ClusterManifest, b: ClusterManifest) =>
  a.allowlist === b.allowlist &&
  a.routes === b.routes &&
  a.nodes === b.nodes &&
  a.accepted === b.accepted &&
  a.policy_keys === b.policy_keys;

const ZERO_HASH = "0".repeat(64);

/** The head and entry count of one page a {@link PolicyLogVerifier} accepted. */
export interface LogPage {
  /** The head the page names: a hint, never trusted. */
  head: { seq: bigint; hash: string };
  /** How many entries the page held. */
  entries: number;
}

/**
 * Verifies a policy log page by page, from its genesis. Await each
 * {@link addPage} before the next. A failure is final: every later call
 * throws it again.
 */
export class PolicyLogVerifier {
  private readonly pin: PolicyPin;
  private readonly hashes: string[] = [];
  private readonly policy: PolicyEntry[] = [];
  private readonly documents: PolicyDocuments[] = [];
  private readonly events = new Map<string, number>();
  private genesis?: PolicyDocuments;
  private caKey?: EcKey;
  private keys: CryptoKey[] = [];
  private docs?: PolicyDocuments;
  private failure?: Error;

  /** A verifier of the log `pin` names, given as `<cluster>:<digest>` or parsed. */
  constructor(pin: string | PolicyPin) {
    this.pin = parsePolicyPin(typeof pin === "string" ? pin : `${pin.cluster}:${pin.digest}`);
  }

  /** The seq the next page starts at: the `from` parameter of the next fetch. */
  get next(): number {
    return this.hashes.length;
  }

  /** Verify one log page, whose entries continue the entries verified so far. */
  async addPage(page: Uint8Array): Promise<LogPage> {
    if (this.failure !== undefined) throw this.failure;
    try {
      return await this.add(page);
    } catch (e) {
      this.failure = e instanceof Error ? e : new Error(String(e));
      throw this.failure;
    }
  }

  /**
   * The verified log. It refuses a log with no entry (`log_unavailable`) or
   * no policy entry (`log_invalid`): a client relies on the genesis only
   * through a policy entry that follows it.
   */
  log(): PolicyLog {
    if (this.failure !== undefined) throw this.failure;
    if (this.hashes.length === 0) fail("log_unavailable", "the log holds no entry");
    if (this.policy.length === 0) fail("log_invalid", "the log holds no policy entry");
    return new PolicyLog(
      this.pin.cluster,
      [...this.hashes],
      [...this.policy],
      [...this.documents],
      this.genesis!,
      this.caKey!,
      new Map(this.events),
    );
  }

  private async add(page: Uint8Array): Promise<LogPage> {
    let fields: Map<string, JsonValue>;
    let head: LogPage["head"];
    let entries: JsonValue[];
    try {
      fields = object(parseStrictJson(page), ["v", "cluster", "head", "entries"]);
      if (raw(page, fields.get("v")) !== "1") throw new Error("version is not 1");
      if (str(fields.get("cluster")) !== this.pin.cluster) {
        throw new Error(`cluster is not ${JSON.stringify(this.pin.cluster)}`);
      }
      const headFields = object(fields.get("head"), ["seq", "hash"]);
      head = { seq: uint64(headFields.get("seq")), hash: hashField(headFields.get("hash")) };
      const list = fields.get("entries");
      if (list?.kind !== "array") throw new Error("entries are not an array");
      entries = list.items;
    } catch (e) {
      return invalid(`log page: ${(e as Error).message}`);
    }
    for (const entry of entries) await this.addEntry(entry);
    return { head, entries: entries.length };
  }

  private async addEntry(entry: JsonValue): Promise<void> {
    const seq = this.next;
    let body: Uint8Array;
    let sig: Uint8Array;
    let fields: Map<string, JsonValue>;
    let type: string;
    try {
      const envelope = object(entry, ["body", "sig"]);
      body = base64Field(envelope.get("body"));
      if (body.length > MAX_LOG_BODY_BYTES) {
        throw new Error(`body exceeds ${MAX_LOG_BODY_BYTES} bytes`);
      }
      sig = base64Field(envelope.get("sig"));
      fields = object(
        parseStrictJson(body),
        ["v", "cluster", "seq", "prev", "type", "payload"],
        ["manifest"],
      );
      if (raw(body, fields.get("v")) !== "1") throw new Error("format version is not 1");
      if (str(fields.get("cluster")) !== this.pin.cluster) {
        throw new Error(`cluster is not ${JSON.stringify(this.pin.cluster)}`);
      }
      const at = fields.get("seq");
      if (at?.kind !== "number" || at.text !== String(seq)) throw new Error(`seq is not ${seq}`);
      if (hashField(fields.get("prev")) !== (seq === 0 ? ZERO_HASH : this.hashes[seq - 1])) {
        throw new Error(`prev does not name entry ${seq - 1}`);
      }
      type = str(fields.get("type"));
      if (!POLICY_TYPES.has(type) && !OTHER_TYPES.has(type) && type !== "genesis") {
        throw new Error("unknown type");
      }
      if ((type === "genesis") !== (seq === 0)) {
        throw new Error("a genesis is entry 0 and entry 0 a genesis");
      }
    } catch (e) {
      return invalid(`entry ${seq}: ${(e as Error).message}`);
    }
    const hash = bytesToHex(sha256(concatBytes(ENTRY_DOMAIN, body)));
    if (type === "genesis") {
      await this.addGenesis(fields, hash);
    } else if (POLICY_TYPES.has(type)) {
      await this.addPolicy(seq, type, fields, body, sig, hash);
    } else if (fields.has("manifest")) {
      invalid(`entry ${seq}: a ${type} entry carries a manifest`);
    }
    this.hashes.push(hash);
  }

  private async addGenesis(body: Map<string, JsonValue>, hash: string): Promise<void> {
    if (body.has("manifest")) invalid("the genesis carries a manifest");
    let fields: Map<string, JsonValue>;
    try {
      fields = object(
        body.get("payload"),
        ["endpoints", "members", "operator_keys", "ca_key", "accepted"],
        // evidence is for replicas, which verify it before they start.
        ["policy_keys", "evidence"],
      );
    } catch (e) {
      return invalid(`genesis: ${(e as Error).message}`);
    }
    if (!fields.has("policy_keys")) fail("no_policy_role", "the genesis names no policy keys");
    let keys: PolicyKeys;
    try {
      keys = await parsePolicyKeys(str(fields.get("policy_keys")));
    } catch (e) {
      rethrowUnsupported(e);
      return invalid(`genesis policy keys: ${(e as Error).message}`);
    }
    if (keys.digest !== this.pin.digest) {
      fail(
        "wrong_pin",
        `the genesis policy keys digest to ${keys.digest}, the pin names ${this.pin.digest}`,
      );
    }
    let acceptedBuilds: AcceptedBuild[];
    try {
      this.caKey = parseCaKey(str(fields.get("ca_key")));
      acceptedBuilds = parseBuilds(fields.get("accepted"));
    } catch (e) {
      return invalid(`genesis: ${(e as Error).message}`);
    }
    this.keys = keys.keys;
    this.docs = { nodes: "", accepted: { seq: 0, hash }, acceptedBuilds, policyKeys: keys.digest };
    this.genesis = this.docs;
  }

  /** Verify a policy entry under the keys in force before it, and its manifest against the documents after it. */
  private async addPolicy(
    seq: number,
    type: string,
    body: Map<string, JsonValue>,
    bytes: Uint8Array,
    sig: Uint8Array,
    hash: string,
  ): Promise<void> {
    const at = `entry ${seq} (${type})`;
    if (!body.has("manifest")) invalid(`${at}: no manifest`);
    let signed: ClusterManifest;
    try {
      signed = parseManifest(body.get("manifest"));
    } catch (e) {
      return invalid(`${at}: ${(e as Error).message}`);
    }
    if (!(await verifySignature(this.keys, bytes, sig))) {
      invalid(`${at}: not signed by a policy key in force`);
    }
    let docs: PolicyDocuments;
    let keys: CryptoKey[] | undefined;
    try {
      [docs, keys] = await apply(this.docs!, type, body.get("payload"), bytes);
    } catch (e) {
      rethrowUnsupported(e);
      return invalid(`${at}: ${(e as Error).message}`);
    }
    // An accepted entry cannot name its own hash, which covers its manifest:
    // its manifest names its seq with an all-zero hash.
    if (type === "accepted") docs.accepted = { seq, hash: ZERO_HASH };
    const want = manifestOf(docs);
    if (!sameManifest(signed, want)) {
      invalid(`${at}: the signed manifest is not the one the log yields`);
    }
    if (type === "accepted") docs.accepted = { seq, hash };
    if (keys !== undefined) this.keys = keys;
    this.docs = docs;
    this.events.set(logEventLine(hash), this.policy.length);
    this.policy.push({ seq, hash, type, manifest: signed });
    this.documents.push(docs);
  }
}

/** The raw text of a value, for members compared by their exact bytes. */
function raw(bytes: Uint8Array, value: JsonValue | undefined): string | undefined {
  if (value === undefined) return undefined;
  return new TextDecoder().decode(bytes.subarray(value.start, value.end));
}

/** The documents in force after a policy entry, and the policy keys it sets. */
async function apply(
  docs: PolicyDocuments,
  type: string,
  payload: JsonValue | undefined,
  body: Uint8Array,
): Promise<[PolicyDocuments, CryptoKey[] | undefined]> {
  const member = PAYLOAD_MEMBER[type];
  let fields: Map<string, JsonValue>;
  try {
    fields = object(payload, [member], type === "routes" ? ["token"] : []);
  } catch (e) {
    throw new Error(`payload: ${(e as Error).message}`);
  }
  const value = fields.get(member)!;
  const next = { ...docs };
  switch (type) {
    case "policy":
      // The allowlist digest is over these exact bytes, never re-encoded.
      if (value.kind !== "object") throw new Error("the allowlist is not a JSON object");
      next.allowlist = body.slice(value.start, value.end);
      return [next, undefined];
    case "routes":
      next.routes = base64Field(value);
      if (next.routes.length === 0) throw new Error("empty route manifest");
      return [next, undefined];
    case "accepted":
      next.acceptedBuilds = parseBuilds(value);
      return [next, undefined];
    case "nodes":
      next.nodes = str(value);
      if (next.nodes === "") throw new Error("empty nodes document");
      return [next, undefined];
    default: {
      const keys = await parsePolicyKeys(str(value));
      next.policyKeys = keys.digest;
      return [next, keys.keys];
    }
  }
}

/**
 * A verified policy log: every entry from the genesis to {@link head}.
 * Immutable; build one with {@link PolicyLogVerifier} or {@link verifyPolicyLog}.
 */
export class PolicyLog {
  /** The last verified entry: the client's verified head. */
  readonly head: LogRef;

  /** @internal Built by {@link PolicyLogVerifier.log}. */
  constructor(
    /** The cluster name the pin names. */
    readonly cluster: string,
    private readonly hashes: string[],
    /** Every policy entry, by increasing seq. */
    readonly policy: readonly PolicyEntry[],
    private readonly documentsAfter: PolicyDocuments[],
    private readonly genesis: PolicyDocuments,
    private readonly caKey: EcKey,
    private readonly events: Map<string, number>,
  ) {
    this.head = { seq: hashes.length - 1, hash: hashes[hashes.length - 1] };
  }

  /** The genesis mesh CA public key's curve and uncompressed point (hex). */
  get meshCaKey(): { curve: string; point: string } {
    return { curve: this.caKey.curve, point: bytesToHex(this.caKey.point) };
  }

  /** The documents in force at `seq`, or undefined when `seq` is past the head. */
  documents(seq: number): PolicyDocuments | undefined {
    if (!Number.isInteger(seq) || seq < 0 || seq > this.head.seq) return undefined;
    const i = this.newestAt(seq);
    return i < 0 ? this.genesis : this.documentsAfter[i];
  }

  /** Whether the log holds `ref`. */
  holds(ref: LogRef): boolean {
    return Number.isInteger(ref.seq) && ref.seq >= 0 && this.hashes[ref.seq] === ref.hash;
  }

  /** The node images eligible at `stamp`, the head a Trust Authority stamped into a leaf. */
  nodeImages(stamp: LogRef): NodeImage[] {
    this.stamped(stamp);
    const { nodes } = this.documents(stamp.seq)!;
    const where = `at head stamp ${stamp.seq}:${stamp.hash}`;
    if (nodes === "") fail("node_image_denied", `no nodes document is in force ${where}`);
    let images: NodeImage[];
    try {
      images = nodeImages(nodes);
    } catch (e) {
      fail("node_image_denied", `nodes document ${where}: ${(e as Error).message}`);
    }
    if (images.length === 0) {
      fail("node_image_denied", `no image of the nodes document ${where} is eligible`);
    }
    return images;
  }

  /** Require `image`, the one the node's evidence matched, to be in the nodes document in force at `position`. */
  checkNodeImage(position: number, image: NodeImage): void {
    const nodes = this.documents(position)?.nodes ?? "";
    if (nodes !== "") {
      try {
        const same = (other: NodeImage) =>
          other.tee === image.tee && bytesToHex(other.image) === bytesToHex(image.image);
        if (nodeImages(nodes).some(same)) return;
      } catch {
        // Not in force: reported below.
      }
    }
    fail(
      "node_image_denied",
      `image ${JSON.stringify(image.name)} is not in force at position ${position}`,
    );
  }

  /**
   * Map the journal lines a node's register proves to the policy entries
   * they name, and return the last: the node's position. Every line must be
   * the event of a policy entry, in strictly increasing seq.
   */
  position(lines: string[]): LogRef {
    if (lines.length === 0) fail("journal_empty", "the journal proves no line");
    let last = -1;
    for (const line of lines) {
      const i = this.events.get(line);
      if (i === undefined) {
        fail(
          "journal_unmapped",
          `journal line ${JSON.stringify(line)} is no policy entry of the log`,
        );
      }
      if (i <= last) {
        fail(
          "journal_unmapped",
          `journal line ${JSON.stringify(line)} names entry ${this.policy[i].seq} after entry ${this.policy[last].seq}`,
        );
      }
      last = i;
    }
    return ref(this.policy[last]);
  }

  /**
   * The position of a node on a platform without a runtime register: the
   * newest policy entry at or before `stamp`, which the Trust Authority
   * vouches for and no register proves. Refuses unless `optedIn`.
   */
  unprovenPosition(stamp: LogRef, optedIn: boolean): LogRef {
    if (!optedIn) {
      fail("position_unproven", "the node has no runtime register to prove its position");
    }
    return ref(this.stamped(stamp));
  }

  /** Require `stamp` to be an entry of the log at or after its first policy entry. */
  checkStamp(stamp: LogRef): void {
    this.stamped(stamp);
  }

  /** Require `position` to be at or after the newest policy entry at or before `stamp`. */
  checkFresh(position: number, stamp: LogRef): void {
    const at = this.stamped(stamp);
    if (position < at.seq) {
      fail(
        "node_stale",
        `position ${position} is before policy entry ${at.seq} at head stamp ${stamp.seq}`,
      );
    }
  }

  /**
   * Require the leaf's allowlist stamp digest to equal the manifest
   * allowlist of the newest policy entry at or before `stamp`, under which
   * the Trust Authority issued the leaf, and the route digest to be in the
   * manifest of a policy entry from `position` to the head. Digests are 64
   * lowercase hex.
   */
  checkState(position: number, stamp: LogRef, allowlist: string, routes: string): void {
    const at = this.stamped(stamp);
    if (at.manifest.allowlist !== `sha256:${allowlist}`) {
      fail(
        "state_mismatch",
        `allowlist sha256:${allowlist} is not the allowlist ${JSON.stringify(at.manifest.allowlist)} of entry ${at.seq} at head stamp ${stamp.seq}`,
      );
    }
    const want = `sha256:${routes}`;
    if (!this.policy.some((e) => e.seq >= position && e.manifest.routes === want)) {
      fail("state_mismatch", `routes ${want} are in no manifest from entry ${position} on`);
    }
  }

  /** Require `position` to be at or after `floor`, an entry the log must hold. */
  checkFloor(position: number, floor: LogRef): void {
    if (!this.holds(floor)) {
      fail("below_floor", `the log does not hold floor ${floor.seq}:${floor.hash}`);
    }
    if (position < floor.seq) {
      fail("below_floor", `position ${position} is below floor ${floor.seq}:${floor.hash}`);
    }
  }

  /** Require `spki`, a SubjectPublicKeyInfo DER, to be the mesh CA key the genesis names. */
  checkCA(spki: Uint8Array): void {
    let key: EcKey | undefined;
    try {
      key = parseEcKey(spki);
    } catch {
      // Reported below.
    }
    if (key?.curve !== this.caKey.curve || bytesToHex(key.point) !== bytesToHex(this.caKey.point)) {
      fail("wrong_ca", "the mesh CA key is not the genesis CA key");
    }
  }

  /** The newest policy entry at or before `stamp`. */
  private stamped(stamp: LogRef): PolicyEntry {
    if (!this.holds(stamp)) {
      fail("stamp_unknown", `head stamp ${stamp.seq}:${stamp.hash} is no entry of the log`);
    }
    const i = this.newestAt(stamp.seq);
    if (i < 0) {
      fail("stamp_unknown", `head stamp ${stamp.seq} is before the first policy entry`);
    }
    return this.policy[i];
  }

  /** The index in {@link policy} of the newest policy entry at or before `seq`, or -1. */
  private newestAt(seq: number): number {
    let lo = 0;
    let hi = this.policy.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (this.policy[mid].seq > seq) hi = mid;
      else lo = mid + 1;
    }
    return lo - 1;
  }
}

const ref = (e: PolicyEntry): LogRef => ({ seq: e.seq, hash: e.hash });

/**
 * Verify a whole policy log, given as its pages in order, against `pin`
 * (`<cluster>:<digest>`). Throws a C8sVerifyError with the code of the first
 * check that fails.
 */
export async function verifyPolicyLog(
  pin: string,
  pages: Iterable<Uint8Array>,
): Promise<PolicyLog> {
  const verifier = new PolicyLogVerifier(pin);
  for (const page of pages) await verifier.addPage(page);
  return verifier.log();
}

/** The eligible images of a nodes document. */
function nodeImages(document: string): NodeImage[] {
  const bytes = utf8ToBytes(document);
  const fields = object(parseStrictJson(bytes), ["schema_version", "tee", "measurements"]);
  const tee = str(fields.get("tee"));
  const images: NodeImage[] = [];
  items(fields.get("measurements")).forEach((item, i) => {
    let image: NodeImage | undefined;
    try {
      image = nodeImage(tee, item, bytes);
    } catch (e) {
      throw new Error(`measurements[${i}]: ${(e as Error).message}`);
    }
    if (image !== undefined) images.push(image);
  });
  return images;
}

/** Read one image, undefined when it is not eligible. */
function nodeImage(tee: string, item: JsonValue, document: Uint8Array): NodeImage | undefined {
  const fields = object(
    item,
    ["name"],
    [
      "measurement",
      "mrtd",
      "rtmr",
      "approver_key",
      "launch_file",
      "launch_file_digest",
      "launch_file_field",
    ],
  );
  const name = str(fields.get("name"));
  if (!fields.has("launch_file") || fields.has("launch_file_field") || fields.has("approver_key")) {
    return undefined;
  }
  const file = fields.get("launch_file");
  if (file?.kind !== "string" || file.value === "") {
    throw new Error("launch_file is not a non-empty string");
  }
  const launchFile = utf8ToBytes(file.value);
  const image = document.slice(item.start, item.end);
  switch (tee) {
    case "tdx": {
      if (fixesRtmr3(fields.get("rtmr")) || !fields.has("mrtd")) return undefined;
      const launchFileDigest = sha384(launchFile);
      const origin = sha384(concatBytes(new Uint8Array(48), launchFileDigest));
      return { name, tee, image, launchFile, launchFileDigest, origin };
    }
    case "sev-snp":
      if (!fields.has("measurement")) return undefined;
      return { name, tee, image, launchFile, launchFileDigest: sha256(launchFile) };
    default:
      return undefined;
  }
}

function fixesRtmr3(value: JsonValue | undefined): boolean {
  if (value === undefined) return false;
  let registers: JsonValue[];
  try {
    registers = items(value);
  } catch (e) {
    throw new Error(`rtmr: ${(e as Error).message}`);
  }
  const third = registers[3];
  return third !== undefined && !(third.kind === "literal" && third.value === null);
}

/** Every code a policy-pin verification can fail with, in the order the shared vectors list them. */
export const POLICY_LOG_ERROR_CODES: readonly C8sErrorCode[] = [
  "log_unavailable",
  "log_invalid",
  "no_policy_role",
  "wrong_pin",
  "evidence_invalid",
  "wrong_ca",
  "leaf_invalid",
  "stamp_unknown",
  "journal_empty",
  "journal_unmapped",
  "node_image_denied",
  "node_stale",
  "state_mismatch",
  "below_floor",
  "position_unproven",
];
