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
import { bytesToHex, concatBytes, constantTimeEqual, hexToBytes, utf8ToBytes } from "./base64.js"
import { subtle } from "./crypto-env.js"
import { C8sVerifyError, fail } from "./errors.js"
import type { Evidence } from "./hcl.js"
import type { TdxImage } from "./manifest.js"
import { decodeOnePEM, encodePEM } from "./pem.js"
import { launchSeed } from "./pins.js"
import {
  goBase64,
  importRouteOperatorKeys,
  members,
  parseRouteOperatorKeys,
  STD_ALPHABET,
  stringValue as str,
} from "./routes.js"
import { readTLV } from "./asn1.js"
import { parseStrictJson, type JsonValue } from "./strict-json.js"
import { verifyEvidenceWith, type Verifiers, type VerifyEvidenceOptions } from "./verify.js"
import { allowlistDigestHex, parseAllowlist } from "./workload.js"
import { assertsCA, ecdsaDerToRaw, parseCertificate } from "./x509.js"

/** The oldest evidence accepted, and how far ahead of this clock, in seconds. */
const MAX_AGE = 30 * 60
/** Kept evidence is verified again from this age. */
const REVERIFY_AGE = MAX_AGE - 10 * 60
const CLOCK_ALLOWANCE = 5 * 60
/** A page holds at most 32 entries. */
const MAX_PAGES = 4096
const SIGN_DOMAIN = utf8ToBytes("c8s-cds-chain-sign-v1\0")
const ENTRY_DOMAIN = utf8ToBytes("c8s-cds-chain-entry-v1\0")
const EVIDENCE_DOMAIN = utf8ToBytes("c8s-mesh-ca/v1")
const HASH = /^[0-9a-f]{64}$/
const LABEL = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/
const IPV4 = /^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/
/** golang.org/x/mod/semver.IsValid. */
const SEMVER =
  /^v(0|[1-9]\d*)(\.(0|[1-9]\d*)(\.(0|[1-9]\d*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?)?)?$/
const REGISTER = /^[0-9a-f]{96}$/
const CURVE_BYTES: Record<string, number> = {
  "P-256": 32,
  "P-384": 48,
  "P-521": 66,
}

/** An accepted Trust Authority image: its guest registers and launch file pinned (CheckPins). */
type TAImage = ImagePin & { rtmr1: string; rtmr2: string; launchFile: string }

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

interface State {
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

/** The pins of the router check, derived from what the router publishes. */
export interface PublishedPolicy {
  meshCaPem: string
  tdxImage: TdxImage
  expectedRtmr3: string
  /** The Trust Authority's seed allowlist and every allowlist of the chain. */
  pinPolicies: string[]
  routeDigests: string[]
  allowlist: Uint8Array
}

function denied(message: string): never {
  fail("published_denied", message)
}

/** Run `f`, reporting a malformed document as published_denied under `at`. */
function decoding<T>(at: string, f: () => T): T {
  try {
    return f()
  } catch (e) {
    if (e instanceof C8sVerifyError) {
      throw e
    }
    throw new C8sVerifyError("published_denied", `${at}: ${(e as Error).message}`, {
      cause: e,
    })
  }
}

function object(value: JsonValue | undefined, at: string, names: string[]) {
  const m = members(value, at, names, [])
  return (name: string) => m.get(name)
}

function strings(value: JsonValue | undefined, at: string): string[] {
  if (value?.kind === "literal" && value.value === null) {
    return []
  } // a Go nil slice
  if (value?.kind !== "array") {
    throw new Error(`${at}: must be an array`)
  }
  return value.items.map((v, i) => str(v, `${at}[${i}]`))
}

function int(value: JsonValue | undefined, at: string): number {
  if (value?.kind !== "number" || !/^-?(0|[1-9][0-9]{0,14})$/.test(value.text)) {
    throw new Error(`${at}: must be an integer`)
  }
  return Number(value.text)
}

function hash(value: JsonValue | undefined, at: string): string {
  const s = str(value, at)
  if (!HASH.test(s)) {
    throw new Error(`${at}: must be 64 lowercase hex characters`)
  }
  return s
}

function base64(value: JsonValue | undefined, at: string): Uint8Array {
  const bytes = goBase64(str(value, at), STD_ALPHABET, true)
  if (bytes === undefined) {
    throw new Error(`${at}: must be standard base64`)
  }
  return bytes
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
      throw new Error(`schema_version ${version}`)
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
  if (!REGISTER.test(s)) {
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

/** Whether one of keys signed body (operatorauth.VerifyDetached). */
async function signedBy(keys: Key[], body: Uint8Array, sig: string): Promise<boolean> {
  const der = goBase64(sig.trim(), STD_ALPHABET, true)
  if (der === undefined || der.length === 0) {
    return false
  }
  const data = concatBytes(SIGN_DOMAIN, body)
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
async function apply(state: State | undefined, body: Uint8Array, sig: string): Promise<State> {
  const b = decoding("entry body", () => {
    const get = object(parseStrictJson(body), "entry body", [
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
  const entryHash = bytesToHex(sha256(concatBytes(ENTRY_DOMAIN, body)))
  let next: State
  if (state === undefined) {
    if (b.seq !== 0 || b.prev !== "0".repeat(64) || b.type !== "genesis") {
      denied("entry 0 must be a genesis at seq 0")
    }
    if (!LABEL.test(b.cluster)) {
      denied(`cluster ${JSON.stringify(b.cluster)} is not an RFC1123 label`)
    }
    const get = payload(["endpoints", "members", "operator_keys", "ca_key", "accepted"])
    const { endpoints, memberKeys, operatorPem, caPem } = decoding(at, () => ({
      endpoints: strings(get("endpoints"), "endpoints"),
      memberKeys: strings(get("members"), "members"),
      operatorPem: str(get("operator_keys"), "operator_keys"),
      caPem: str(get("ca_key"), "ca_key"),
    }))
    const operatorKeys = await parseKeys(operatorPem, "genesis operator keys")
    if (!(await signedBy(operatorKeys, body, sig))) {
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
    denied(`entry of cluster ${b.cluster}, not ${state.cluster}`)
  }
  const head = state.hashes[state.seq]
  if (b.seq !== state.seq + 1 || b.prev !== head) {
    denied(`entry ${b.seq} after ${b.prev} does not follow head ${state.seq} (${head})`)
  }
  let signers = state.operatorKeys
  if (b.type === "member") {
    signers = [...signers, ...(await Promise.all(state.members.map((m) => parseKey(m, at))))]
  }
  if (!(await signedBy(signers, body, sig))) {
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
        denied(`${at}: entry ${JSON.stringify(unbound.name)} binds no launch`)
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
        denied(`${at}: secret path ${JSON.stringify(path)} is not canonical`)
      }
      if (deletes && !state.secrets.has(path)) {
        denied(`${at}: no secret at ${path} to delete`)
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
      denied(`genesis endpoint ${JSON.stringify(endpoint)} is not <IPv4 or DNS name>:<port>`)
    }
    const dialled = `${host}:${Number(port)}`
    if (seen.has(dialled)) {
      denied(`genesis endpoint ${JSON.stringify(endpoint)} is listed twice`)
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
      denied(`${at}: build version ${b.version} is not a semantic version`)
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
        `${at}: build ${b.version} entry ${name} leaves RTMR[1] or RTMR[2] unpinned, or binds no launch file or another one`,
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

async function getBytes(f: typeof fetch, url: string): Promise<Uint8Array> {
  let res: Response
  try {
    res = await f(url, {
      headers: {
        accept: "application/json",
      },
      cache: "no-store",
    })
  } catch (e) {
    throw new C8sVerifyError("published_denied", `GET ${url} failed`, {
      cause: e,
    })
  }
  if (res.status !== 200) {
    denied(`GET ${url} returned HTTP ${res.status}`)
  }
  try {
    return new Uint8Array(await res.arrayBuffer())
  } catch (e) {
    throw new C8sVerifyError("published_denied", `GET ${url} failed`, {
      cause: e,
    })
  }
}

interface Chain {
  state: State
  genesis: { body: Uint8Array; sig: string }
  /** The digest of every allowlist of the chain. */
  policies: string[]
}

/**
 * Read the chain at `url` (the router's /.well-known/c8s prefix) page by page
 * from its genesis, or from the entry after a kept chain's head, and verify
 * it (published.ReadChain, Chain.Extend).
 */
async function readChain(f: typeof fetch, url: string, kept?: Chain): Promise<Chain> {
  let state = kept?.state
  let genesis = kept?.genesis
  const policies = [...(kept?.policies ?? [])]
  for (let page = 0; page < MAX_PAGES; page++) {
    const from = state === undefined ? 0 : state.seq + 1
    const body = await getBytes(f, `${url}/log?from=${from}`)
    const entries = decoding("a log page", () => {
      const list = object(parseStrictJson(body), "log page", ["entries", "head"])("entries")
      if (list?.kind === "literal" && list.value === null) {
        return []
      }
      if (list?.kind !== "array") {
        throw new Error("entries must be an array")
      }
      return list.items.map((e, i) => {
        const get = object(e, `entries[${i}]`, ["body", "sig"])
        return {
          body: base64(get("body"), "body"),
          sig: str(get("sig"), "sig"),
        }
      })
    })
    if (entries.length === 0) {
      if (state === undefined || genesis === undefined) {
        denied("the router publishes an empty chain")
      }
      return { state, policies, genesis }
    }
    for (const e of entries) {
      genesis ??= e
      state = await apply(state, e.body, e.sig)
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
 * REVERIFY_AGE old.
 */
export interface PublishedCache {
  chain?: Chain
  evidence?: CAEvidence
}

/** The Trust Authority quote's collateral policy, as the router check's. */
export type CollateralPolicy = Pick<VerifyEvidenceOptions, "tdxCollateral" | "tdxTcbStatuses">

/**
 * Verify the router's chain and its Trust Authority's evidence over the mesh
 * CA key against the Trust Authority images the caller accepts, then derive
 * the router check's pins (c8s verify --ta-images): the evidence's mesh CA,
 * the chain's node image and allowlist history, its allowlist and its route
 * digest. `url` is the router's /.well-known/c8s prefix.
 */
export async function publishedPolicy(
  verifiers: Verifiers,
  f: typeof fetch,
  url: string,
  taImages: ImagePin[],
  operatorKeys: string,
  collateral: CollateralPolicy = {},
  kept: PublishedCache = {},
  now = new Date(),
): Promise<PublishedPolicy> {
  const chain = await readChain(f, url, kept.chain)
  // A genesis may name any keys, but only their holder can sign it: this
  // signature ties the chain to your operator. A kept chain keeps its genesis.
  if (kept.chain === undefined) {
    const keys = await parseKeys(operatorKeys, "operatorKeys")
    if (!(await signedBy(keys, chain.genesis.body, chain.genesis.sig))) {
      denied("the chain's genesis is signed by none of the operator keys you trust")
    }
  }
  const { state, policies } = (kept.chain = chain)
  // Evidence age is judged on this clock.
  let evidence = kept.evidence
  if (evidence === undefined || now.getTime() / 1000 - evidence.issuedAt > REVERIFY_AGE) {
    evidence = readEvidence(await getBytes(f, `${url}/ca-evidence`))
    const { reportData } = checkEvidence(state, evidence, now)
    await verifyTAEvidence(verifiers, state, taImages, evidence, reportData, collateral)
    kept.evidence = evidence
  }
  const { ca } = checkEvidence(state, evidence, now)
  if (state.nodes === undefined) {
    denied("the chain holds no nodes entry: no node image is pinned by it")
  }
  if (state.manifest === undefined) {
    denied("the chain holds no routes entry: no route digest is pinned by it")
  }
  if (state.nodes.length !== 1) {
    fail("unsupported", `the chain pins ${state.nodes.length} node images; one is supported`)
  }
  const node = state.nodes[0]
  const nodeSeed = seedOf(node)
  if (node.rtmr1 === undefined || node.rtmr2 === undefined || nodeSeed === undefined) {
    denied(`node image ${JSON.stringify(node.name)} leaves RTMR[1] or RTMR[2] unpinned`)
  }
  const seed = seedAllowlist(state)
  return {
    meshCaPem: encodePEM(ca),
    tdxImage: {
      mrtd: node.mrtd,
      rtmr1: node.rtmr1,
      rtmr2: node.rtmr2,
    },
    expectedRtmr3: nodeSeed,
    pinPolicies: [`sha256:${await allowlistDigestHex(seed)}`, ...policies],
    routeDigests: [bytesToHex(sha256(state.manifest))],
    // The allowlist the cluster serves now: the newest policy entry's, or the seed.
    allowlist: state.policy ?? seed,
  }
}

function readEvidence(body: Uint8Array) {
  return decoding("the Trust Authority's evidence", () => {
    const get = object(parseStrictJson(body), "ca-evidence", [
      "cluster",
      "ca_cert",
      "genesis",
      "head",
      "issued_at",
      "evidence",
    ])
    const head = object(get("head"), "head", ["seq", "hash"])
    const envelope = object(parseStrictJson(base64(get("evidence"), "evidence")), "evidence", [
      "platform",
      "evidence",
    ])
    const evidence = envelope("evidence")
    if (evidence?.kind !== "object") {
      throw new Error("evidence.evidence must be an object")
    }
    return {
      cluster: str(get("cluster"), "cluster"),
      caCert: str(get("ca_cert"), "ca_cert"),
      genesis: hash(get("genesis"), "genesis"),
      head: {
        seq: int(head("seq"), "head.seq"),
        hash: hash(head("hash"), "head.hash"),
      },
      issuedAt: int(get("issued_at"), "issued_at"),
      platform: str(envelope("platform"), "evidence.platform"),
      evidence: JSON.parse(evidence.text) as Evidence,
    }
  })
}

type CAEvidence = ReturnType<typeof readEvidence>

/**
 * Hold the evidence to the chain (published.CAEvidence.Check): its cluster
 * and genesis, a head the chain holds, exactly one CA certificate, of the
 * genesis CA key, and an issue time at most MAX_AGE before `at`. Returns the
 * certificate's DER and the report data the evidence must bind:
 * SHA-384(domain ‖ 0x00 ‖ u8(len(cluster)) ‖ cluster ‖ SHA-256(CA SPKI DER) ‖
 * genesis ‖ u64be(head seq) ‖ head hash ‖ u64be(issued_at)).
 */
function checkEvidence(state: State, e: CAEvidence, at: Date) {
  if (e.cluster !== state.cluster) {
    denied(
      `the Trust Authority's evidence is of cluster ${e.cluster}, the chain of ${state.cluster}`,
    )
  }
  if (e.genesis !== state.hashes[0]) {
    denied(
      `the Trust Authority's evidence names genesis ${e.genesis}, the chain's is ${state.hashes[0]}`,
    )
  }
  if (state.hashes[e.head.seq] !== e.head.hash) {
    denied(
      `the chain does not hold the head ${e.head.seq} (${e.head.hash}) the Trust Authority attested`,
    )
  }
  let der: Uint8Array
  let ca: ReturnType<typeof parseCertificate>
  try {
    der = decodeOnePEM(e.caCert)
    ca = parseCertificate(der)
    if (readTLV(der, 0).end !== der.length) {
      throw new Error("trailing bytes")
    }
  } catch (err) {
    throw new C8sVerifyError(
      "published_denied",
      "the Trust Authority's evidence must carry exactly one CA certificate",
      {
        cause: err,
      },
    )
  }
  if (!assertsCA(ca) || !constantTimeEqual(ca.spki, state.caKey)) {
    denied(
      "the Trust Authority's evidence carries a CA certificate of another key than the genesis names",
    )
  }
  const age = Math.floor(at.getTime() / 1000) - e.issuedAt
  if (age > MAX_AGE) {
    denied(`the Trust Authority's evidence was taken ${age}s ago, more than ${MAX_AGE}s`)
  }
  if (age < -CLOCK_ALLOWANCE) {
    denied(`the Trust Authority's evidence is dated ${-age}s ahead of this clock`)
  }
  const u64 = (n: number) => {
    const out = new Uint8Array(8)
    new DataView(out.buffer).setBigUint64(0, BigInt(n))
    return out
  }
  const cluster = utf8ToBytes(e.cluster)
  const reportData = sha384(
    concatBytes(
      EVIDENCE_DOMAIN,
      Uint8Array.of(0, cluster.length),
      cluster,
      sha256(ca.spki),
      hexToBytes(e.genesis),
      u64(e.head.seq),
      hexToBytes(e.head.hash),
      u64(e.issuedAt),
    ),
  )
  return {
    ca: der,
    reportData,
  }
}

/**
 * Require the evidence to verify, binding reportData, against an accepted
 * Trust Authority build whose image is one of taImages: equal MRTD, RTMR[1]
 * and RTMR[2] (published.AcceptedImages), and RTMR[3] the build's launch
 * file.
 */
async function verifyTAEvidence(
  verifiers: Verifiers,
  state: State,
  taImages: ImagePin[],
  e: CAEvidence,
  reportData: Uint8Array,
  collateral: CollateralPolicy,
): Promise<void> {
  // The same image, and the launch file where taImages pins one.
  const same = (build: TAImage, image: ImagePin) =>
    build.mrtd === image.mrtd &&
    build.rtmr1 === image.rtmr1 &&
    build.rtmr2 === image.rtmr2 &&
    (image.launchFile ?? build.launchFile) === build.launchFile &&
    (image.launchFileDigest === undefined ||
      image.launchFileDigest === bytesToHex(sha384(utf8ToBytes(build.launchFile))))
  const accepted = state.accepted.filter((b) => taImages.some((image) => same(b, image)))
  if (accepted.length === 0) {
    denied("no Trust Authority build the chain accepts runs an image taImages names")
  }
  let last: unknown
  for (const image of accepted) {
    try {
      await verifyEvidenceWith(verifiers, e.evidence, {
        tdxCollateral: collateral.tdxCollateral,
        tdxTcbStatuses: collateral.tdxTcbStatuses,
        platform: e.platform,
        tdxImage: {
          mrtd: image.mrtd,
          rtmr1: image.rtmr1,
          rtmr2: image.rtmr2,
        },
        expectedRtmr3: launchSeed(sha384(utf8ToBytes(image.launchFile))),
        expectedReportData: reportData,
      })
      return
    } catch (err) {
      last = err
      const code = err instanceof C8sVerifyError ? err.code : undefined
      if (code !== "measurement_denied" && code !== "rtmr_denied" && code !== "rtmr3_denied") {
        break
      }
    }
  }
  throw new C8sVerifyError(
    "published_denied",
    `the Trust Authority's evidence: ${(last as Error).message}`,
    {
      cause: last,
    },
  )
}
