// Public chain replay of attestation-spec PROTOCOL.md §3 "Public policy": who may sign each
// entry, from the measured anchors' keys at genesis to the signer of the attested head.

import { bytesToHex } from "../base64.js"
import {
  parsePublicEntry,
  verifyEntry,
  type Envelope,
  type GenesisEntry,
  type PublicEntry,
  type PublicKey,
  type VerifiedBody,
  type VerifiedEntry,
} from "./chain-entry.js"

type PayloadOf<T extends PublicEntry["type"]> = Extract<PublicEntry, { type: T }>["payload"]
export type TaBuild = PayloadOf<"accepted_ta">["builds"][number]
export type WorkerPool = PayloadOf<"nodes">["pools"][number]
export type AllowlistDigest = PayloadOf<"allowlist_digest">

/** The measured anchors' initial operator keys, P-256 SPKI DER. No `worker` skips its check. */
export interface AnchorKeys {
  ta: Uint8Array[]
  worker?: Uint8Array[]
}

/** A public chain entry by seq and lowercase hex entry hash. */
export interface PublicHead {
  seq: number
  hash: string
}

/**
 * A public chain replayed from genesis, lists in chain order. The caller matches `cluster` to the
 * anchor's `cluster_id`, the CA key to the mesh CA, `replicaSlots` to the TA anchor, and `genesis`
 * to a worker anchor's `ta_genesis`. Key sets are in force before and after the head entry.
 */
export interface PublicState {
  cluster: string
  /** `ta_genesis`, the hash of entry 0. */
  genesis: string
  head: PublicHead
  caPublicKey: PublicKey
  replicaSlots: GenesisEntry["payload"]["replica_slots"]
  acceptedTa: TaBuild[]
  /** Every build accepted since genesis, once, in first-accepted order. */
  taHistory: TaBuild[]
  pools: WorkerPool[]
  /** Every activation; the last is active. */
  allowlistDigests: AllowlistDigest[]
  /** The latest canonical c8s.routes/v2 bytes, for parseRoutes. */
  routes?: Uint8Array
  preHeadKeys: PublicKey[]
  activeKeys: PublicKey[]
  /** The first key of `preHeadKeys` that signed the head. */
  headSigner: PublicKey
}

/** What replay does to each entry: verify its signature, then parse its body. */
export interface PublicSteps {
  verify: (entry: Envelope, keys: Uint8Array[]) => VerifiedEntry
  parse: (body: VerifiedBody) => PublicEntry
}

type Replayed = Omit<PublicState, "headSigner">

/**
 * Replay `entries` from genesis under the anchors' keys and require the tip to be `head`.
 * Throws the first refusal; error text never quotes the input.
 */
export function replayPublicLog(
  entries: readonly Envelope[],
  anchors: AnchorKeys,
  head: PublicHead,
): PublicState {
  return replayPublicLogWith(entries, anchors, head, {
    verify: verifyEntry,
    parse: parsePublicEntry,
  })
}

/** {@link replayPublicLog} with its verify and parse steps given. */
export function replayPublicLogWith(
  entries: readonly Envelope[],
  anchors: AnchorKeys,
  head: PublicHead,
  steps: PublicSteps,
): PublicState {
  if (entries.length === 0) {
    throw new Error("public chain has no genesis")
  }
  const [genesis, ...later] = entries
  let state = replayGenesis(genesis, anchors, steps)
  for (const entry of later) {
    state = nextState(state, entry, steps)
  }
  return endingAt(state, head, entries[entries.length - 1])
}

// INVARIANT: verifyThenParse parses an entry only after it verifies under keys.
function verifyThenParse(stored: Envelope, keys: Uint8Array[], steps: PublicSteps) {
  const { body, entryHash } = steps.verify(stored, keys)
  return [steps.parse(body), entryHash] as const
}

function replayGenesis(stored: Envelope, anchors: AnchorKeys, steps: PublicSteps): Replayed {
  // Only the anchors' keys are known before entry 0 parses; then its first key must have signed it.
  const [genesis, hash] = verifyThenParse(stored, anchors.ta, steps)
  if (genesis.type !== "genesis") {
    throw new Error("public chain does not start with a genesis")
  }
  const keys = genesisOperatorKeys(stored, genesis, anchors)
  const { ca_pubkey_pem, replica_slots, accepted_ta } = genesis.payload
  return {
    cluster: genesis.cluster,
    genesis: hash,
    head: headAt(0, hash),
    caPublicKey: ca_pubkey_pem,
    replicaSlots: replica_slots,
    acceptedTa: accepted_ta,
    taHistory: [...accepted_ta],
    pools: [],
    allowlistDigests: [],
    preHeadKeys: keys,
    activeKeys: keys,
  }
}

function genesisOperatorKeys(
  stored: Envelope,
  genesis: GenesisEntry,
  anchors: AnchorKeys,
): PublicKey[] {
  const keys = genesis.payload.operator_keys
  const workerAgrees = anchors.worker === undefined || isSameKeySet(keys, anchors.worker)
  if (!isSameKeySet(keys, anchors.ta) || !workerAgrees) {
    throw new Error("genesis operator keys are not the measured anchors' initial keys")
  }
  if (!isSignedBy(stored, keys[0].der)) {
    throw new Error("genesis is not signed by its first operator key")
  }
  return keys
}

// The state after `stored`, which must verify under the keys in force before it.
function nextState(state: Replayed, stored: Envelope, steps: PublicSteps): Replayed {
  const [entry, hash] = verifyThenParse(stored, dersOf(state.activeKeys), steps)
  if (!isFollowedBy(state, entry)) {
    throw new Error("public entry does not follow the previous entry of its cluster")
  }
  const next = {
    ...state,
    preHeadKeys: state.activeKeys,
    head: headAt(entry.seq, hash),
  }
  return applied(next, entry)
}

function isFollowedBy(state: Replayed, entry: PublicEntry): boolean {
  const { cluster, head } = state
  return entry.cluster === cluster && entry.seq === head.seq + 1 && entry.prev === head.hash
}

function applied(state: Replayed, entry: PublicEntry): Replayed {
  const next = { ...state }
  switch (entry.type) {
    case "operator_keys":
      next.activeKeys = entry.payload.keys
      return next
    case "accepted_ta":
      next.acceptedTa = entry.payload.builds
      next.taHistory = withNewBuilds(state.taHistory, entry.payload.builds)
      return next
    case "nodes":
      next.pools = entry.payload.pools
      return next
    case "allowlist_digest":
      next.allowlistDigests = [...state.allowlistDigests, entry.payload]
      return next
    case "routes":
      next.routes = entry.payload
      return next
    case "genesis":
      throw new Error("public chain has a second genesis")
  }
}

// Builds come from canonical JSON through one schema, so equal builds print equal text.
function withNewBuilds(history: TaBuild[], builds: TaBuild[]): TaBuild[] {
  const seen = new Set(history.map((build) => JSON.stringify(build)))
  return [...history, ...builds.filter((build) => !seen.has(JSON.stringify(build)))]
}

function endingAt(state: Replayed, attested: PublicHead, tip: Envelope): PublicState {
  if (state.head.seq !== attested.seq || state.head.hash !== attested.hash) {
    throw new Error("replayed public chain does not end at the attested head")
  }
  const headSigner = state.preHeadKeys.find((key) => isSignedBy(tip, key.der))
  if (headSigner === undefined) {
    throw new Error("no key in force before the head signed it")
  }
  return { ...state, headSigner }
}

const headAt = (seq: number, hash: string): PublicHead => ({ seq, hash })
const dersOf = (keys: PublicKey[]) => keys.map((key) => key.der)

function isSignedBy(stored: Envelope, key: Uint8Array): boolean {
  try {
    verifyEntry(stored, [key])
    return true
  } catch {
    return false
  }
}

function isSameKeySet(keys: PublicKey[], anchor: Uint8Array[]): boolean {
  return containsEvery(dersOf(keys), anchor) && containsEvery(anchor, dersOf(keys))
}

function containsEvery(set: Uint8Array[], keys: Uint8Array[]): boolean {
  const members = new Set(set.map(bytesToHex))
  return keys.every((key) => members.has(bytesToHex(key)))
}
