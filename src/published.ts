// What a router publishes for a client that verifies its cluster with no file
// from the operator, read as c8s pkg/published reads it: the Trust
// Authority's chain from its genesis, held to the rules replicas hold it to
// (c8s pkg/cdschain), and that Trust Authority's evidence over the mesh CA
// key. `publishedPolicy` verifies both and returns the pins of the router
// check `c8s verify --ta-images` then runs.
//
// The walker decodes only the payloads the client reads. It does not
// canonicalize allowlists: a policy entry's document and the launch file's
// seed are hashed as they are, which equals c8s's digest of the canonical
// form whenever the bytes are canonical, as replicas and `c8s ta` write them;
// other bytes fail the policy history check rather than pass it.

import { sha256, sha384 } from "@noble/hashes/sha2.js"
import { parse as parseYaml } from "yaml"
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "./base64.js"
import { subtle } from "./crypto-env.js"
import { C8sVerifyError, fail, quoteWire } from "./errors.js"
import { CANONICAL_REGISTER_HEX } from "./formats.js"
import type { TdxImage } from "./manifest.js"
import { readCapped } from "./body.js"
import { encodePEM } from "./pem.js"
import { launchSeed } from "./pins.js"
import {
  base64,
  decoding,
  denied,
  goBase64,
  hash,
  int,
  members,
  object,
  STD_ALPHABET,
  stringValue as str,
  strings,
} from "./published-wire.js"
import { importRouteOperatorKeys, parseRouteOperatorKeys } from "./routes.js"
import { parseStrictJson, type JsonValue } from "./strict-json.js"
import {
  checkEvidence,
  MAX_AGE,
  readEvidence,
  rejectTaApproverKey,
  verifyTAEvidence,
  type CAEvidence,
} from "./ta-evidence.js"
import type { Verifiers, VerifyEvidenceOptions } from "./verify.js"
import { allowlistDigestHex, parseAllowlist } from "./workload.js"
import { ecdsaDerToRaw } from "./x509.js"

/** Kept evidence is verified again from this age. */
const REVERIFY_AGE = MAX_AGE - 10 * 60
/** A page holds at most 32 entries. */
const MAX_PAGES = 4096
/**
 * A router's page holds at most 32 entries and, since c8s v0.141.0, at most
 * 4 MiB of their base64 bodies and signatures; the rest is JSON framing.
 */
const MAX_PAGE_BYTES = (4 << 20) + (64 << 10)
/** The base64 length of one entry of at most 2 MiB (cdschain.MaxEntryBytes). */
const MAX_ENTRY_BODY_CHARS = 4 * Math.ceil((2 << 20) / 3)
/** 32 entries of a body and a signature, and the head. */
const MAX_PAGE_VALUES = 1024
/** The mesh CA evidence: a quote and a certificate, tens of KiB. */
const MAX_EVIDENCE_BYTES = 1 << 20
/** Base64 of the longest DER ECDSA signature, with room for whitespace. */
const MAX_SIGNATURE_CHARS = 256
const SIGN_DOMAIN = utf8ToBytes("c8s-cds-chain-sign-v1\0")
const ENTRY_DOMAIN = utf8ToBytes("c8s-cds-chain-entry-v1\0")
const LABEL = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/
const IPV4 = /^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/
/** golang.org/x/mod/semver.IsValid. */
const SEMVER =
  /^v(0|[1-9]\d*)(\.(0|[1-9]\d*)(\.(0|[1-9]\d*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?)?)?$/
const CURVE_BYTES: Record<string, number> = {
  "P-256": 32,
  "P-384": 48,
  "P-521": 66,
}

/** An accepted Trust Authority image: its guest registers and launch file pinned (CheckPins). */
export type TAImage = ImagePin & { rtmr1: string; rtmr2: string; launchFile: string }

/** One TDX image of a measurements document (attestation-go refvalues). */
export interface ImagePin {
  name: string
  mrtd: string
  rtmr1?: string
  rtmr2?: string
  /** The launch binding: at most one is set. */
  approverKey?: string
  launchFile?: string
  launchFileDigest?: string
}

interface Key {
  spki: Uint8Array
  curve: string
  key: CryptoKey
}

export interface State {
  cluster: string
  /** The hash of every entry, by seq. */
  hashes: string[]
  seq: number
  endpoints: number
  members: string[]
  operatorKeys: Key[]
  caKey: Uint8Array
  /** The images of every accepted build. */
  accepted: TAImage[]
  policy?: Uint8Array
  policySeq?: number
  nodes?: ImagePin[]
  manifest?: Uint8Array
  secrets: Set<string>
}

/**
 * A verified Trust Authority chain checkpoint: the cluster's genesis entry
 * hash, and the sequence number and entry hash of the newest chain head the
 * client accepted. Passing it as `chainFloor` refuses any chain whose genesis
 * differs, whose head is older than `seq`, or whose entry at `seq` diverges
 * from `hash`.
 */
export interface ChainFloor {
  /** SHA-256 hex (64 lowercase hex) of the chain's genesis entry (seq 0). */
  genesis: string
  /** Sequence number of the verified checkpoint entry (>= 0). */
  seq: number
  /** SHA-256 hex (64 lowercase hex) of the entry at `seq`. */
  hash: string
}

const CHAIN_HASH_HEX = /^[0-9a-f]{64}$/
const MALFORMED_CHAIN_FLOOR =
  "chainFloor must be { genesis: 64 lowercase hex, seq: integer from 0 to 2^53-1, hash: 64 lowercase hex }"

/** Read the caller's chain floor option once; a getter that throws makes it malformed. */
export function readChainFloor(opts: { chainFloor?: ChainFloor }): ChainFloor | undefined {
  try {
    return opts.chainFloor
  } catch (cause) {
    fail("invalid_request", MALFORMED_CHAIN_FLOOR, { cause })
  }
}

/** Validate a caller-supplied chain floor and return a defensive copy. */
export function parseChainFloor(floor: ChainFloor | undefined): ChainFloor | undefined {
  if (floor === undefined) {
    return undefined
  }
  if (typeof floor !== "object" || floor === null || Array.isArray(floor)) {
    fail("invalid_request", MALFORMED_CHAIN_FLOOR)
  }
  let genesis: unknown
  let seq: unknown
  let hashValue: unknown
  try {
    genesis = floor.genesis
    seq = floor.seq
    hashValue = floor.hash
  } catch (cause) {
    fail("invalid_request", MALFORMED_CHAIN_FLOOR, { cause })
  }
  if (
    typeof genesis !== "string" ||
    !CHAIN_HASH_HEX.test(genesis) ||
    typeof seq !== "number" ||
    !Number.isSafeInteger(seq) ||
    seq < 0 ||
    typeof hashValue !== "string" ||
    !CHAIN_HASH_HEX.test(hashValue) ||
    (seq === 0 && hashValue !== genesis)
  ) {
    fail("invalid_request", MALFORMED_CHAIN_FLOOR)
  }
  return {
    genesis,
    seq,
    hash: hashValue,
  }
}

/** Refuse a chain whose genesis differs, whose head is behind `floor`, or whose history diverges at `floor.seq`. */
function checkChainFloor(state: State, floor: ChainFloor): void {
  if (state.hashes[0] !== floor.genesis) {
    denied(
      `the published chain genesis ${state.hashes[0]} does not match the chain floor genesis ${floor.genesis}`,
    )
  }
  if (state.seq < floor.seq || state.hashes[floor.seq] !== floor.hash) {
    denied(
      `the published chain head ${state.seq} does not reach the chain floor ${floor.seq} (${floor.hash})`,
    )
  }
}

/** The pins of the router check, derived from what the router publishes. */
/** One node image the chain certifies, as a router check pins it. */
export interface NodeImagePin {
  tdxImage: TdxImage
  expectedRtmr3: string
}

export interface PublishedPolicy {
  meshCaPem: string
  /**
   * Every node image of the chain's nodes entry. A fleet rolling to a new
   * image certifies the old and the new at once; the router runs one of them.
   */
  nodeImages: NodeImagePin[]
  /** The Trust Authority's seed allowlist and every allowlist of the chain. */
  pinPolicies: string[]
  routeDigests: string[]
  allowlist: Uint8Array
  /** The verified chain head, to persist as `chainFloor` across restarts. */
  chainHead: ChainFloor
}

const BINDINGS = ["approver_key", "launch_file", "launch_file_digest", "launch_file_field"]

/** Parse a TDX measurements document as attestation-go refvalues.Parse does. */
export function parseImages(doc: string | Uint8Array, at: string): ImagePin[] {
  return decoding(at, () => {
    const top = object(parseStrictJson(typeof doc === "string" ? utf8ToBytes(doc) : doc), at, [
      "schema_version",
      "tee",
      "measurements",
    ])
    const version = str(top("schema_version"), "schema_version")
    if (!["1", "2", "3"].includes(version)) {
      throw new Error(`schema_version ${quoteWire(version)}`)
    }
    if (str(top("tee"), "tee") !== "tdx") {
      fail("unsupported", `${at}: only a tdx measurements document is supported`)
    }
    const list = top("measurements")
    if (list?.kind !== "array" || list.items.length === 0) {
      throw new Error("measurements must name at least one image")
    }
    const names = new Set<string>()
    return list.items.map((item, i) => {
      const where = `measurements[${i}]`
      const m = members(item, where, ["name", "mrtd"], ["rtmr", ...BINDINGS])
      const image: ImagePin = {
        name: str(m.get("name"), `${where}.name`),
        mrtd: "",
      }
      if (image.name.trim() === "" || names.has(image.name)) {
        throw new Error(`${where}: a name is required and unique`)
      }
      names.add(image.name)
      image.mrtd = register(m.get("mrtd"), `${where}.mrtd`)
      const rtmr = m.get("rtmr")
      if (rtmr !== undefined) {
        if (rtmr.kind !== "array" || rtmr.items.length > 4) {
          throw new Error(`${where}.rtmr: at most 4 registers`)
        }
        rtmr.items.forEach((v, r) => {
          if (v.kind === "literal" && v.value === null) {
            return
          }
          if (r === 0) {
            throw new Error(`${where}.rtmr[0] must be null`)
          }
          if (r === 3) {
            fail("unsupported", `${at}: ${where} pins RTMR[3], which is not supported`)
          }
          const value = v.kind === "string" && v.value === "" ? "0".repeat(96) : undefined
          image[r === 1 ? "rtmr1" : "rtmr2"] = value ?? register(v, `${where}.rtmr[${r}]`)
        })
      }
      const bindings = BINDINGS.filter((b) => m.has(b))
      if (bindings.length > 1) {
        throw new Error(`${where}: at most one launch binding`)
      }
      if (bindings[0] === "launch_file_field") {
        fail("unsupported", `${at}: ${where}.launch_file_field is not supported`)
      }
      if (bindings.length > 0 && bindings[0] !== "approver_key" && version === "1") {
        throw new Error(`${bindings[0]} requires schema_version 2 or 3`)
      }
      const value = bindings.length > 0 ? str(m.get(bindings[0]), bindings[0]) : undefined
      if (bindings[0] === "approver_key") {
        image.approverKey = value
      }
      if (bindings[0] === "launch_file") {
        image.launchFile = value
      }
      if (bindings[0] === "launch_file_digest") {
        image.launchFileDigest = register(
          m.get("launch_file_digest"),
          `${where}.launch_file_digest`,
        )
      }
      if (value === "") {
        throw new Error(`${where}.${bindings[0]} is empty`)
      }
      return image
    })
  })
}

function register(value: JsonValue | undefined, at: string): string {
  const s = str(value, at)
  if (!CANONICAL_REGISTER_HEX.test(s)) {
    throw new Error(`${at}: must be 96 lowercase hex characters`)
  }
  return s
}

/** The RTMR[3] seed of an image's launch binding, or undefined when it binds none. */
function seedOf(image: ImagePin): string | undefined {
  if (image.launchFileDigest !== undefined) {
    return launchSeed(hexToBytes(image.launchFileDigest))
  }
  const anchor = image.launchFile ?? image.approverKey
  return anchor === undefined ? undefined : launchSeed(sha384(utf8ToBytes(anchor)))
}

async function parseKeys(pem: string, at: string): Promise<Key[]> {
  try {
    const keys = parseRouteOperatorKeys(pem)
    const imported = await importRouteOperatorKeys(keys)
    return keys.map((k, i) => ({
      ...k,
      key: imported[i],
    }))
  } catch (e) {
    throw new C8sVerifyError("published_denied", `${at}: not an EC public key bundle`, {
      cause: e,
    })
  }
}

async function parseKey(pem: string, at: string): Promise<Key> {
  const keys = await parseKeys(pem, at)
  if (keys.length !== 1) {
    denied(`${at}: want one public key, got ${keys.length}`)
  }
  return keys[0]
}

/** A chain entry's raw body and the detached signature over it. */
interface SignedEntry {
  body: Uint8Array
  sig: string
}

/** Whether one of keys signed the entry's body (operatorauth.VerifyDetached). */
async function signedBy(keys: Key[], entry: SignedEntry): Promise<boolean> {
  // A DER ECDSA signature on the largest curve is under 150 bytes.
  if (entry.sig.length > MAX_SIGNATURE_CHARS) {
    return false
  }
  const der = goBase64(entry.sig.trim(), STD_ALPHABET, true)
  if (der === undefined || der.length === 0) {
    return false
  }
  const data = concatBytes(SIGN_DOMAIN, entry.body)
  for (const { key, curve } of keys) {
    try {
      const raw = ecdsaDerToRaw(der, CURVE_BYTES[curve])
      if (
        await subtle().verify(
          {
            name: "ECDSA",
            hash: "SHA-256",
          },
          key,
          raw,
          data,
        )
      ) {
        return true
      }
    } catch {
      // A signature that does not parse for this curve does not verify.
    }
  }
  return false
}

/** Verify one entry after state (undefined: the genesis) and return the state after it. */
async function apply(state: State | undefined, entry: SignedEntry): Promise<State> {
  // An entry after the genesis is decoded only once a key it may be signed by
  // has signed it; readChain holds the genesis to the pinned keys first.
  const byOperator = state !== undefined && (await signedBy(state.operatorKeys, entry))
  if (state !== undefined && !byOperator) {
    const members = await Promise.all(state.members.map((m) => parseKey(m, "member key")))
    if (!(await signedBy(members, entry))) {
      denied(`entry ${state.seq + 1}: signature does not verify`)
    }
  }
  const b = decoding("entry body", () => {
    const get = object(parseStrictJson(entry.body), "entry body", [
      "v",
      "cluster",
      "seq",
      "prev",
      "type",
      "payload",
    ])
    if (int(get("v"), "v") !== 1) {
      throw new Error("format version is not 1")
    }
    const prev = hash(get("prev"), "prev")
    return {
      cluster: str(get("cluster"), "cluster"),
      seq: int(get("seq"), "seq"),
      prev,
      type: str(get("type"), "type"),
      payload: get("payload"),
    }
  })
  const at = `entry ${b.seq} (${b.type})`
  const payload = (names: string[]) => decoding(at, () => object(b.payload, at, names))
  const entryHash = bytesToHex(sha256(concatBytes(ENTRY_DOMAIN, entry.body)))
  let next: State
  if (state === undefined) {
    if (b.seq !== 0 || b.prev !== "0".repeat(64) || b.type !== "genesis") {
      denied("entry 0 must be a genesis at seq 0")
    }
    if (!LABEL.test(b.cluster)) {
      denied(`cluster ${quoteWire(b.cluster)} is not an RFC1123 label`)
    }
    const get = payload(["endpoints", "members", "operator_keys", "ca_key", "accepted"])
    const { endpoints, memberKeys, operatorPem, caPem } = decoding(at, () => ({
      endpoints: strings(get("endpoints"), "endpoints"),
      memberKeys: strings(get("members"), "members"),
      operatorPem: str(get("operator_keys"), "operator_keys"),
      caPem: str(get("ca_key"), "ca_key"),
    }))
    const operatorKeys = await parseKeys(operatorPem, "genesis operator keys")
    if (!(await signedBy(operatorKeys, entry))) {
      denied("genesis: signature does not verify")
    }
    checkEndpoints(endpoints)
    if (memberKeys.length !== endpoints.length) {
      denied(`genesis names ${memberKeys.length} members for ${endpoints.length} endpoints`)
    }
    next = {
      cluster: b.cluster,
      hashes: [entryHash],
      seq: 0,
      endpoints: endpoints.length,
      members: [],
      operatorKeys,
      caKey: (await parseKey(caPem, "genesis CA key")).spki,
      accepted: [],
      secrets: new Set(),
    }
    for (const [slot, key] of memberKeys.entries()) {
      await setMember(next, slot, key)
    }
    next.accepted = acceptedImages(get("accepted"), at)
    return next
  }
  if (b.cluster !== state.cluster) {
    denied(`entry of cluster ${quoteWire(b.cluster)}, not ${quoteWire(state.cluster)}`)
  }
  const head = state.hashes[state.seq]
  if (b.seq !== state.seq + 1 || b.prev !== head) {
    denied(`entry ${b.seq} after ${b.prev} does not follow head ${state.seq} (${head})`)
  }
  // Only a member entry may be signed by a member.
  if (!byOperator && b.type !== "member") {
    denied(`entry ${b.seq}: signature does not verify`)
  }
  next = {
    ...state,
    hashes: [...state.hashes, entryHash],
    members: [...state.members],
    seq: b.seq,
  }
  switch (b.type) {
    case "operator-keys": {
      const get = payload(["keys"])
      next.operatorKeys = await parseKeys(
        decoding(at, () => str(get("keys"), "keys")),
        at,
      )
      break
    }
    case "member": {
      const get = payload(["slot", "key"])
      const { slot, key } = decoding(at, () => ({
        slot: int(get("slot"), "slot"),
        key: str(get("key"), "key"),
      }))
      await setMember(next, slot, key)
      break
    }
    case "policy": {
      const doc = payload(["allowlist"])("allowlist")
      if (doc?.kind !== "object") {
        denied(`${at}: the allowlist is not a JSON object`)
      }
      const policy = utf8ToBytes(doc.text)
      decoding(at, () => parseAllowlist(policy))
      next.policy = policy
      next.policySeq = b.seq
      break
    }
    case "routes": {
      const get = payload(["manifest", "token"])
      const manifest = decoding(at, () => {
        str(get("token"), "token")
        return base64(get("manifest"), "manifest")
      })
      if (manifest.length === 0) {
        denied(`${at}: routes entry carries no manifest`)
      }
      next.manifest = manifest
      break
    }
    case "accepted":
      next.accepted = acceptedImages(payload(["accepted"])("accepted"), at)
      break
    case "nodes": {
      const nodes = parseImages(
        decoding(at, () => str(payload(["nodes"])("nodes"), "nodes")),
        at,
      )
      const unbound = nodes.find((image) => seedOf(image) === undefined)
      if (unbound !== undefined) {
        denied(`${at}: entry ${quoteWire(unbound.name)} binds no launch`)
      }
      next.nodes = nodes
      break
    }
    case "secret": {
      const m = decoding(at, () => members(b.payload, at, ["path"], ["sealed"]))
      const path = decoding(at, () => str(m.get("path"), "path"))
      const sealed = m.get("sealed")
      const deletes = sealed === undefined || (sealed.kind === "literal" && sealed.value === null)
      if (!deletes) {
        decoding(at, () => hash(sealed, "sealed"))
      }
      if (!canonicalSecretPath(path)) {
        denied(`${at}: secret path ${quoteWire(path)} is not canonical`)
      }
      if (deletes && !state.secrets.has(path)) {
        denied(`${at}: no secret at ${quoteWire(path)} to delete`)
      }
      next.secrets = new Set(state.secrets)
      if (deletes) {
        next.secrets.delete(path)
      } else {
        next.secrets.add(path)
      }
      break
    }
    default:
      denied(`${at}: unknown entry type`)
  }
  return next
}

/** 1, 3 or 5 distinct <host>:<port>, host an IPv4 address or a lowercase DNS name (taidentity.ValidateEndpoints). */
function checkEndpoints(endpoints: string[]): void {
  if (![1, 3, 5].includes(endpoints.length)) {
    denied(`genesis names ${endpoints.length} endpoints: a replica set has 1, 3 or 5`)
  }
  const seen = new Set<string>()
  for (const endpoint of endpoints) {
    const [, host, port] = /^([^:]*):([0-9]+)$/.exec(endpoint) ?? []
    const dns = host?.length <= 253 && host.split(".").every((label) => LABEL.test(label))
    if (!(IPV4.test(host ?? "") || dns) || !(Number(port) > 0 && Number(port) < 65536)) {
      denied(`genesis endpoint ${quoteWire(endpoint)} is not <IPv4 or DNS name>:<port>`)
    }
    const dialled = `${host}:${Number(port)}`
    if (seen.has(dialled)) {
      denied(`genesis endpoint ${quoteWire(endpoint)} is listed twice`)
    }
    seen.add(dialled)
  }
}

/** allowlist.CanonicalSecretPath: absolute, clean, no "%" or "*", no trailing "/". */
function canonicalSecretPath(p: string): boolean {
  if (p === "/") {
    return true
  }
  const segments = p.split("/").slice(1)
  return (
    p.startsWith("/") &&
    !/[%*]/.test(p) &&
    segments.every((s) => s !== "" && s !== "." && s !== "..")
  )
}

/** Name key for slot; a key holds at most one slot (cdschain setMember). */
async function setMember(state: State, slot: number, key: string): Promise<void> {
  if (slot < 0 || slot >= state.endpoints) {
    denied(`member slot ${slot} outside the ${state.endpoints} endpoints`)
  }
  await parseKey(key, `member key of slot ${slot}`)
  const other = state.members.findIndex((k, i) => i !== slot && k === key)
  if (other >= 0) {
    denied(`member key of slot ${slot} already holds slot ${other}`)
  }
  state.members[slot] = key
}

/** The images of a set of accepted builds (cdschain setAccepted). */
function acceptedImages(value: JsonValue | undefined, at: string): TAImage[] {
  const builds = decoding(at, () => {
    if (value?.kind !== "array" || value.items.length === 0) {
      throw new Error("no accepted build pins an image")
    }
    return value.items.map((v, i) => {
      const get = object(v, `accepted[${i}]`, ["measurements", "version"])
      return {
        measurements: str(get("measurements"), "measurements"),
        version: str(get("version"), "version"),
      }
    })
  })
  const seen = new Set<string>()
  const images: TAImage[] = []
  for (const b of builds) {
    if (!SEMVER.test(b.version)) {
      denied(`${at}: build version ${quoteWire(b.version)} is not a semantic version`)
    }
    const pins = parseImages(b.measurements, `${at}: build ${b.version}`)
    // taidentity.CheckPins: a Trust Authority is pinned to its image and the
    // configuration it runs on.
    const bound = (image: ImagePin): image is TAImage =>
      image.rtmr1 !== undefined &&
      image.rtmr2 !== undefined &&
      !!image.launchFile &&
      image.launchFile === pins[0].launchFile
    if (!pins.every(bound)) {
      const name = pins.find((image) => !bound(image))?.name
      denied(
        `${at}: build ${b.version} entry ${quoteWire(name)} leaves RTMR[1] or RTMR[2] unpinned, or binds no launch file or another one`,
      )
    }
    if (images.length > 0 && pins[0].launchFile !== images[0].launchFile) {
      denied(
        `${at}: build ${b.version} binds another configuration than build ${builds[0].version}`,
      )
    }
    if (seen.has(b.measurements)) {
      denied(`${at}: build ${b.version} is listed twice`)
    }
    seen.add(b.measurements)
    images.push(...pins)
  }
  return images
}

async function getBytes(f: typeof fetch, url: string, max: number): Promise<Uint8Array> {
  let res: Response
  try {
    res = await f(url, {
      headers: {
        accept: "application/json",
      },
      cache: "no-store",
      // The endpoints are fixed paths of the router: a redirect is refused as
      // any other status. Not "error", which Workers rejects without a flag.
      redirect: "manual",
      credentials: "omit",
      referrerPolicy: "no-referrer",
    })
  } catch (e) {
    throw new C8sVerifyError("published_denied", `GET ${url} failed`, {
      cause: e,
    })
  }
  if (res.status !== 200) {
    denied(`GET ${url} returned HTTP ${res.status}`)
  }
  let body: Uint8Array | undefined
  try {
    body = await readCapped(res, max)
  } catch (e) {
    throw new C8sVerifyError("published_denied", `GET ${url} failed`, {
      cause: e,
    })
  }
  if (body === undefined) {
    denied(`GET ${url} returned more than ${max} bytes`)
  }
  return body
}

interface Chain {
  state: State
  /** The digest of every allowlist of the chain. */
  policies: string[]
}

/**
 * Read the chain at `url` (the router's /.well-known/c8s prefix) page by page
 * from its genesis, or from the entry after a kept chain's head, and verify
 * it (published.ReadChain, Chain.Extend, Chain.SignedBy). A new genesis must
 * be signed by one of `trusted` before any of it is decoded.
 */
async function readChain(
  f: typeof fetch,
  url: string,
  trusted: Key[],
  kept?: Chain,
): Promise<Chain> {
  let state = kept?.state
  const policies = [...(kept?.policies ?? [])]
  for (let page = 0; page < MAX_PAGES; page++) {
    const from = state === undefined ? 0 : state.seq + 1
    const body = await getBytes(f, `${url}/log?from=${from}`, MAX_PAGE_BYTES)
    const entries = decoding("a log page", () => {
      const list = object(parseStrictJson(body, MAX_PAGE_VALUES), "log page", ["entries", "head"])(
        "entries",
      )
      if (list?.kind === "literal" && list.value === null) {
        return []
      }
      if (list?.kind !== "array") {
        throw new Error("entries must be an array")
      }
      return list.items.map((e, i): SignedEntry => {
        const get = object(e, `entries[${i}]`, ["body", "sig"])
        const body = get("body")
        if (body?.kind === "string" && body.value.length > MAX_ENTRY_BODY_CHARS) {
          throw new Error(`body: longer than ${MAX_ENTRY_BODY_CHARS} characters`)
        }
        return {
          body: base64(body, "body"),
          sig: str(get("sig"), "sig"),
        }
      })
    })
    if (entries.length === 0) {
      if (state === undefined) {
        denied("the router publishes an empty chain")
      }
      // An empty extension must not invalidate other readers of the same snapshot.
      if (kept?.state === state) {
        return kept
      }
      return { state, policies }
    }
    for (const e of entries) {
      // A genesis may name any keys, but only their holder can sign it: this
      // signature ties the chain to your operator. Checked first, so a genesis
      // no operator key signs costs one signature check, whatever it holds.
      if (state === undefined && !(await signedBy(trusted, e))) {
        denied("the chain's genesis is signed by none of the operator keys you trust")
      }
      state = await apply(state, e)
      if (state.policy !== undefined && state.policySeq === state.seq) {
        policies.push(`sha256:${await allowlistDigestHex(state.policy)}`)
      }
    }
  }
  return denied(`the chain runs past ${MAX_PAGES} pages`)
}

/**
 * The allowlist a replica serves before the chain's first policy entry: the
 * workloads of the accepted build's launch file.
 */
function seedAllowlist(state: State): Uint8Array {
  // CheckPins holds every accepted image to one launch file.
  let workloads: unknown
  try {
    workloads = (parseYaml(state.accepted[0].launchFile) as { workloads?: unknown } | null)
      ?.workloads
  } catch (e) {
    throw new C8sVerifyError("published_denied", "the Trust Authority's launch file is not YAML", {
      cause: e,
    })
  }
  if (typeof workloads !== "string") {
    denied("the Trust Authority's launch file names no workloads")
  }
  decoding("the Trust Authority's seed allowlist", () => parseAllowlist(workloads))
  return utf8ToBytes(workloads)
}

/**
 * What a client keeps between checks: the verified chain, which it extends
 * from its head, and the verified evidence, which it uses until it is
 * REVERIFY_AGE old or the chain changes its accepted Trust Authority builds.
 */
export interface PublishedCache {
  chain?: Chain
  evidence?: CAEvidence
  /** The accepted builds the kept evidence was verified against. */
  accepted?: State["accepted"]
}

/** The Trust Authority quote's collateral policy, as the router check's. */
export type CollateralPolicy = Pick<VerifyEvidenceOptions, "tdxCollateral" | "tdxTcbStatuses">

/**
 * Extend the kept chain and evidence, as one snapshot, and commit both once
 * they verify unless another check committed since the snapshot was taken.
 * `renew` fetches evidence past REVERIFY_AGE. A retry passes false and reuses
 * what the winning check committed until MAX_AGE, so each check renews once.
 */
async function refresh(
  verifiers: Verifiers,
  f: typeof fetch,
  url: string,
  taImages: ImagePin[],
  operatorKeys: string,
  collateral: CollateralPolicy,
  kept: PublishedCache,
  now: () => Date,
  renew: boolean,
  floor?: ChainFloor,
): Promise<{ chain: Chain; ca: Uint8Array; committed: boolean }> {
  const start = { ...kept }
  // A kept chain keeps its genesis, so only a new one needs the keys.
  const trusted = start.chain === undefined ? await parseKeys(operatorKeys, "operatorKeys") : []
  const chain = await readChain(f, url, trusted, start.chain)
  if (floor !== undefined) {
    checkChainFloor(chain.state, floor)
  }
  // Evidence age is judged on the clock read after the fetch it follows, as
  // checkEvidence judges it, so a slow answer cannot stretch it.
  let evidence = start.evidence
  if (
    evidence === undefined ||
    start.accepted !== chain.state.accepted ||
    Math.floor(now().getTime() / 1000) - evidence.issuedAt > (renew ? REVERIFY_AGE : MAX_AGE)
  ) {
    evidence = readEvidence(await getBytes(f, `${url}/ca-evidence`, MAX_EVIDENCE_BYTES))
    const { reportData } = checkEvidence(chain.state, evidence, now())
    await verifyTAEvidence(verifiers, chain.state, taImages, evidence, reportData, collateral)
  }
  // Kept evidence skips the quote check while the chain accepts the same
  // builds, but must still bind to this chain and stay fresh.
  const { ca } = checkEvidence(chain.state, evidence, now())
  const committed = kept.chain === start.chain && kept.evidence === start.evidence
  if (committed) {
    kept.chain = chain
    kept.evidence = evidence
    kept.accepted = chain.state.accepted
  } else if (kept.chain !== undefined) {
    // An empty retry page cannot show a fork at or before the committed head.
    // Compare the two verified histories while we still have both.
    const current = kept.chain.state
    const common = Math.min(current.seq, chain.state.seq)
    if (chain.state.hashes[common] !== current.hashes[common]) {
      denied(`the published chain diverges from the kept chain at or before entry ${common}`)
    }
  }
  return { chain, ca, committed }
}

/**
 * Verify the router's chain and its Trust Authority's evidence over the mesh
 * CA key against the Trust Authority images the caller accepts, then derive
 * the router check's pins (c8s verify --ta-images): the evidence's mesh CA,
 * the chain's node images and allowlist history, its allowlist and its route
 * digest. `url` is the router's /.well-known/c8s prefix. `now` is a fixed
 * time or a clock, read after each fetch; default the system clock.
 */
export async function publishedPolicy(
  verifiers: Verifiers,
  f: typeof fetch,
  url: string,
  taImages: ImagePin[],
  operatorKeys: string,
  collateral: CollateralPolicy = {},
  kept: PublishedCache = {},
  now: Date | (() => Date) = () => new Date(),
  chainFloor?: ChainFloor,
): Promise<PublishedPolicy> {
  const floor = parseChainFloor(chainFloor)
  rejectTaApproverKey(taImages)
  const clock = typeof now === "function" ? now : () => now
  // Each answer is one the cache committed: a check that another committed
  // ahead of extends what that one kept, so it never answers from a head
  // older than, or diverging from, the cache's.
  let checked
  let renew = true
  do {
    checked = await refresh(
      verifiers,
      f,
      url,
      taImages,
      operatorKeys,
      collateral,
      kept,
      clock,
      renew,
      floor,
    )
    renew = false
  } while (!checked.committed)
  const { state, policies } = checked.chain
  const { ca } = checked
  if (state.nodes === undefined) {
    denied("the chain holds no nodes entry: no node image is pinned by it")
  }
  if (state.manifest === undefined) {
    denied("the chain holds no routes entry: no route digest is pinned by it")
  }
  const nodeImages = state.nodes.map((node) => {
    const nodeSeed = seedOf(node)
    if (node.rtmr1 === undefined || node.rtmr2 === undefined || nodeSeed === undefined) {
      denied(`node image ${quoteWire(node.name)} leaves RTMR[1] or RTMR[2] unpinned`)
    }
    return {
      tdxImage: {
        mrtd: node.mrtd,
        rtmr1: node.rtmr1,
        rtmr2: node.rtmr2,
      },
      expectedRtmr3: nodeSeed,
    }
  })
  const seed = seedAllowlist(state)
  return {
    meshCaPem: encodePEM(ca),
    nodeImages,
    pinPolicies: [`sha256:${await allowlistDigestHex(seed)}`, ...policies],
    routeDigests: [bytesToHex(sha256(state.manifest))],
    // The allowlist the cluster serves now: the newest policy entry's, or the seed.
    allowlist: state.policy ?? seed,
    chainHead: {
      genesis: state.hashes[0],
      seq: state.seq,
      hash: state.hashes[state.seq],
    },
  }
}
