// What a router publishes for a client that verifies its cluster with no file
// from the operator, read as c8s pkg/published reads it: the Trust
// Authority's chain from its genesis, held to the rules replicas hold it to
// (c8s pkg/cdschain), and that Trust Authority's evidence over the mesh CA
// key. `derivePublishedPolicy` verifies both and returns the pins of the router
// check `c8s verify --ta-images` then runs.
//
// The walker decodes only the payloads the client reads. It does not
// canonicalize allowlists: a policy entry's document and the launch file's
// seed are hashed as they are, which equals c8s's digest of the canonical
// form whenever the bytes are canonical, as replicas and `c8s ta` write them;
// other bytes fail the policy history check rather than pass it.

import { sha256 } from "@noble/hashes/sha2.js"
import { parse as parseYaml } from "yaml"
import { bytesToHex, concatBytes, utf8ToBytes } from "./base64.js"
import { subtle } from "./crypto-env.js"
import { C8sVerifyError } from "./errors.js"
import { readMeasurements, type Measurements } from "./measurements.js"
import {
  bindsLaunch,
  isNonEmpty,
  mapNonEmpty,
  type LaunchBinding,
  type LaunchFileBinding,
  type NonEmpty,
} from "./measurements-entry.js"
import type { SnpImagePin, SnpMeasurements } from "./measurements-snp.js"
import { tdxImages, type ImagePin, type TdxMeasurements } from "./measurements-tdx.js"
import { encodePEM } from "./pem.js"
import type { TAImage } from "./published-tdx.js"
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
import { checkEvidence, MAX_AGE, readEvidence, type CAEvidence } from "./ta-evidence.js"
import type { EvidenceResult, Verifiers, VerifyEvidenceOptions, VerifyPolicy } from "./verify.js"
import { allowlistDigestHex, parseAllowlist } from "./workload.js"
import { ecdsaDerToRaw } from "./x509.js"

/** Kept evidence is verified again from this age. */
const REVERIFY_AGE = MAX_AGE - 10 * 60
/** A page holds at most 32 entries. */
const MAX_PAGES = 4096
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

/** An accepted SEV-SNP Trust Authority image: its launch file pinned (CheckPins). */
export type SnpTAImage = { name: string; measurement: string } & LaunchFileBinding

/** The images of every accepted build, all of one TEE family. */
export type AcceptedImages = TdxMeasurements<TAImage> | SnpMeasurements<SnpTAImage>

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
  accepted: AcceptedImages
  policy?: Uint8Array
  policySeq?: number
  nodes?: Measurements
  manifest?: Uint8Array
  secrets: Set<string>
}

/** The router check's pins a family derives from the chain's nodes entry. */
export type RouterPins = Partial<VerifyPolicy>

/** The pins of the router check, derived from what the router publishes. */
export type PublishedPolicy<Pins extends RouterPins = RouterPins> = Pins & {
  meshCaPem: string
  routeDigests: string[]
  allowlist: Uint8Array
}

/** The router check one derivation gives: its pins, and the check of the result verified under them. */
export interface RouterCheck<Pins extends RouterPins = RouterPins> {
  pins: Pins
  /** Runs on each result verified under `pins`, before the verdict is gated. */
  check: <R extends EvidenceResult>(result: R) => R
}

/** Verify the Trust Authority's evidence, binding reportData, against the builds it was derived for. */
export type TrustAuthorityCheck = (
  verifiers: Verifiers,
  evidence: CAEvidence,
  reportData: Uint8Array,
  router: VerifyEvidenceOptions,
) => Promise<void>

/** What the published flow does by TEE family, chosen once from the caller's TA images. */
export interface PublishedFamily<Pins extends RouterPins = RouterPins> {
  /** The router's platform when the caller pins none. */
  readonly platform: string
  /**
   * The chain's accepted builds the caller's TA images name, refused when of
   * another family or none, and the check of the evidence against them.
   */
  trustAuthority(state: State): TrustAuthorityCheck
  /** The router check from the nodes entry and the chain's allowlist history. */
  routerCheck(nodes: Measurements, history: string[]): RouterCheck<Pins>
}

/** Read a measurements document the published flow takes as TDX images. */
export function parseImages(doc: string | Uint8Array, at: string): ImagePin[] {
  return tdxImages(readMeasurements(doc, at), at)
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
    if (!(await signedBy(operatorKeys, entry))) {
      denied("genesis: signature does not verify")
    }
    checkEndpoints(endpoints)
    if (memberKeys.length !== endpoints.length) {
      denied(`genesis names ${memberKeys.length} members for ${endpoints.length} endpoints`)
    }
    const genesis = {
      cluster: b.cluster,
      hashes: [entryHash],
      seq: 0,
      endpoints: endpoints.length,
      members: [],
      operatorKeys,
      caKey: (await parseKey(caPem, "genesis CA key")).spki,
      secrets: new Set<string>(),
    }
    for (const [slot, key] of memberKeys.entries()) {
      await setMember(genesis, slot, key)
    }
    return {
      ...genesis,
      accepted: acceptedImages(get("accepted"), at),
    }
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
  if (!(await signedBy(signers, entry))) {
    denied(`entry ${b.seq}: signature does not verify`)
  }
  const next: State = {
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
    case "nodes":
      next.nodes = readNodes(payload(["nodes"])("nodes"), at)
      break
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

/** A nodes entry's images, every one binding a launch (cdschain CheckNodes). */
function readNodes(value: JsonValue | undefined, at: string): Measurements {
  const nodes = readMeasurements(
    decoding(at, () => str(value, "nodes")),
    at,
  )
  const unbound = nodes.images.find((image) => !bindsLaunch(image))
  if (unbound !== undefined) {
    denied(`${at}: entry ${JSON.stringify(unbound.name)} binds no launch`)
  }
  return nodes
}

/** Name key for slot; a key holds at most one slot (cdschain setMember). */
async function setMember(
  state: Pick<State, "endpoints" | "members">,
  slot: number,
  key: string,
): Promise<void> {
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

interface Build {
  measurements: string
  version: string
}

/** The images of a set of accepted builds (cdschain setAccepted). */
function acceptedImages(value: JsonValue | undefined, at: string): AcceptedImages {
  const builds = readBuilds(value, at)
  refuseRepeatedBuilds(builds, at)
  const sets = mapNonEmpty(builds, (b) => buildImages(b, at))
  requireOneFamily(sets, at)
  requireOneLaunchFile(sets, builds, at)
  return joinBuilds(sets)
}

function readBuilds(value: JsonValue | undefined, at: string): NonEmpty<Build> {
  return decoding(at, () => {
    if (value?.kind !== "array" || !isNonEmpty(value.items)) {
      throw new Error("no accepted build pins an image")
    }
    return mapNonEmpty(value.items, (v, i) => {
      const get = object(v, `accepted[${i}]`, ["measurements", "version"])
      return {
        measurements: str(get("measurements"), "measurements"),
        version: str(get("version"), "version"),
      }
    })
  })
}

function refuseRepeatedBuilds(builds: Build[], at: string): void {
  const seen = new Set<string>()
  for (const b of builds) {
    if (seen.has(b.measurements)) {
      denied(`${at}: build ${b.version} is listed twice`)
    }
    seen.add(b.measurements)
  }
}

function buildImages(b: Build, at: string): AcceptedImages {
  if (!SEMVER.test(b.version)) {
    denied(`${at}: build version ${b.version} is not a semantic version`)
  }
  const where = `${at}: build ${b.version}`
  return trustAuthorityImages(readMeasurements(b.measurements, where), where)
}

// taidentity.CheckPins: a Trust Authority is pinned to its image and the
// configuration it runs on.
function trustAuthorityImages(doc: Measurements, where: string): AcceptedImages {
  const launchFile = doc.images[0].launchFile
  if (doc.tee === "tdx") {
    return {
      tee: "tdx",
      images: mapNonEmpty(doc.images, (image) => tdxTAImage(image, launchFile, where)),
    }
  }
  return {
    tee: "sev-snp",
    images: mapNonEmpty(doc.images, (image) => snpTAImage(image, launchFile, where)),
  }
}

function tdxTAImage(image: ImagePin, launchFile: string | undefined, where: string): TAImage {
  const { rtmr1, rtmr2 } = image
  if (rtmr1 === undefined || rtmr2 === undefined || !runsLaunchFile(image, launchFile)) {
    denied(
      `${where} entry ${image.name} leaves RTMR[1] or RTMR[2] unpinned, or binds no launch file or another one`,
    )
  }
  return {
    ...image,
    rtmr1,
    rtmr2,
  }
}

function snpTAImage(image: SnpImagePin, launchFile: string | undefined, where: string): SnpTAImage {
  if (!runsLaunchFile(image, launchFile)) {
    denied(`${where} entry ${image.name} binds no launch file or another one`)
  }
  return image
}

function runsLaunchFile<T extends LaunchBinding>(
  image: T,
  launchFile: string | undefined,
): image is Extract<T, LaunchFileBinding> {
  return image.launchFile !== undefined && image.launchFile === launchFile
}

function requireOneFamily(sets: NonEmpty<AcceptedImages>, at: string): void {
  const other = sets.find((set) => set.tee !== sets[0].tee)
  if (other !== undefined) {
    denied(`${at}: accepted builds use different TEE families: ${sets[0].tee} and ${other.tee}`)
  }
}

function requireOneLaunchFile(
  sets: NonEmpty<AcceptedImages>,
  builds: NonEmpty<Build>,
  at: string,
): void {
  const launchFile = sets[0].images[0].launchFile
  const other = sets.findIndex((set) => set.images[0].launchFile !== launchFile)
  if (other >= 0) {
    denied(
      `${at}: build ${builds[other].version} binds another configuration than build ${builds[0].version}`,
    )
  }
}

/** Every build's images, as one set of the first build's family. */
function joinBuilds([first, ...rest]: NonEmpty<AcceptedImages>): AcceptedImages {
  if (first.tee === "tdx") {
    return {
      tee: "tdx",
      images: [...first.images, ...rest.flatMap((set) => (set.tee === "tdx" ? set.images : []))],
    }
  }
  return {
    tee: "sev-snp",
    images: [...first.images, ...rest.flatMap((set) => (set.tee === "sev-snp" ? set.images : []))],
  }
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
  genesis: SignedEntry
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
      return list.items.map((e, i): SignedEntry => {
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
    workloads = (parseYaml(state.accepted.images[0].launchFile) as { workloads?: unknown } | null)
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

/**
 * Verify the router's chain and its Trust Authority's evidence over the mesh
 * CA key against the Trust Authority images the family accepts, then derive
 * the router check (c8s verify --ta-images): pins of the evidence's mesh CA,
 * the family's pins from the nodes entry and allowlist history, the chain's
 * allowlist and its route digest, and the family's check of the verified
 * result. `url` is the router's /.well-known/c8s prefix; `router` is the
 * router check's collateral.
 */
export async function derivePublishedPolicy<Pins extends RouterPins>(
  family: PublishedFamily<Pins>,
  verifiers: Verifiers,
  f: typeof fetch,
  url: string,
  operatorKeys: string,
  router: VerifyEvidenceOptions,
  kept: PublishedCache = {},
  now = new Date(),
): Promise<RouterCheck<PublishedPolicy<Pins>>> {
  const chain = await readChain(f, url, kept.chain)
  if (kept.chain === undefined) {
    await requireOperatorGenesis(chain, operatorKeys)
  }
  const { state, policies } = (kept.chain = chain)
  // INVARIANT: the accepted builds are judged on every derivation, kept evidence or not.
  const verifyTrustAuthority = family.trustAuthority(state)
  // Evidence age is judged on this clock.
  let evidence = kept.evidence
  if (evidence === undefined || now.getTime() / 1000 - evidence.issuedAt > REVERIFY_AGE) {
    evidence = readEvidence(await getBytes(f, `${url}/ca-evidence`))
    const { reportData } = checkEvidence(state, evidence, now)
    await verifyTrustAuthority(verifiers, evidence, reportData, router)
    kept.evidence = evidence
  }
  // Kept evidence skips the quote check, but must still bind to this chain and stay fresh.
  const { ca } = checkEvidence(state, evidence, now)
  return routerPolicy(family, state, policies, ca)
}

// A genesis may name any keys, but only their holder can sign it: this
// signature ties the chain to your operator. A kept chain keeps its genesis.
async function requireOperatorGenesis(chain: Chain, operatorKeys: string): Promise<void> {
  const keys = await parseKeys(operatorKeys, "operatorKeys")
  if (!(await signedBy(keys, chain.genesis))) {
    denied("the chain's genesis is signed by none of the operator keys you trust")
  }
}

async function routerPolicy<Pins extends RouterPins>(
  family: PublishedFamily<Pins>,
  state: State,
  policies: string[],
  ca: Uint8Array,
): Promise<RouterCheck<PublishedPolicy<Pins>>> {
  if (state.nodes === undefined) {
    denied("the chain holds no nodes entry: no node image is pinned by it")
  }
  if (state.manifest === undefined) {
    denied("the chain holds no routes entry: no route digest is pinned by it")
  }
  const seed = seedAllowlist(state)
  const history = [`sha256:${await allowlistDigestHex(seed)}`, ...policies]
  const { pins, check } = family.routerCheck(state.nodes, history)
  return {
    pins: {
      ...pins,
      meshCaPem: encodePEM(ca),
      routeDigests: [bytesToHex(sha256(state.manifest))],
      // The allowlist the cluster serves now: the newest policy entry's, or the seed.
      allowlist: state.policy ?? seed,
    },
    check,
  }
}
