// authorization.json is copied byte for byte from github.com/confidential-dot-ai/attestation-spec
// at 0c56475593261e5c5c97decb8aa2ac47d0c2f415; to bump, copy it and update the commit and SHA-256.

import { test } from "node:test"
import assert from "node:assert/strict"
import { createHash, generateKeyPairSync, sign } from "node:crypto"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { base64ToBytes, concatBytes, utf8ToBytes } from "../src/base64.js"
import { canonicalize } from "../src/jcs.js"
import { parseStrictJson } from "../src/strict-json.js"
import {
  parsePublicEntry,
  verifyEntry,
  type Envelope,
  type VerifiedBody,
} from "../src/v2/chain-entry.js"
import {
  replayPublicLog,
  replayPublicLogWith,
  type AnchorKeys,
  type PublicHead,
} from "../src/v2/public-log.js"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")
const AUTHORIZATION_SHA256 = "e1cc1619ee1d2c56c150800a9a1e9a086e051128df1ebb65e597096e80076bfd"
const SIGN_DOMAIN = utf8ToBytes("c8s-public-chain-sign/v2\0")
const ENTRY_DOMAIN = utf8ToBytes("c8s-public-chain-entry/v2\0")
const ZERO = "0".repeat(64)
const HEADER = {
  v: 2,
  cluster: "c8s-test",
}

interface AuthorizationCase {
  name: string
  input: Record<string, any>
  expected: { accepted: boolean; trace: string[] }
}

const sha256Hex = (data: Uint8Array) => createHash("sha256").update(data).digest("hex")

const vectors = await readFile(join(ROOT, "test-vectors", "authorization.json"))
assert.ok(sha256Hex(vectors) === AUTHORIZATION_SHA256, "authorization.json is the pinned copy")
const cases = (JSON.parse(vectors.toString("utf8")) as { cases: AuthorizationCase[] }).cases

function newSigner(namedCurve = "P-256") {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve })
  const pem = publicKey.export({
    type: "spki",
    format: "pem",
  }) as string
  const der = base64ToBytes(pem.replace(/-----[A-Z ]+-----|\n/g, ""))
  return { privateKey, der, pem }
}

type Signer = ReturnType<typeof newSigner>

const [A, B, C, OUTSIDER] = [newSigner(), newSigner(), newSigner(), newSigner()]
const CA = newSigner("P-384")
const digest = (c: string) => `sha256:${c.repeat(64)}`
const manifestRef = (c: string) => ({
  url: `https://releases.example/${c}`,
  sha256: digest(c),
})
const activation = (c: string) => ({
  sha256: digest(c),
  manifest_ref: manifestRef(c),
})
const release = (c: string) => ({
  platform: "snp",
  boot: {
    snp: {
      measurement: c.repeat(96),
    },
  },
  c8s_rootfs: digest(c),
  boot_ref: manifestRef(c),
  c8s_ref: manifestRef(c),
})
const taBuild = (c: string) => ({
  ...release(c),
  trust_anchor_sha256: digest(c),
})
const pools = (...names: string[]) => ({
  pools: names.map((pool) => ({
    ...release("e"),
    pool,
    trust_anchor_b64: "AAAA",
  })),
})
const rotation = (keys: string[]) => ({ keys })
const accepted = (...builds: object[]) => ({ builds })
const genesis = (operator_keys: string[]) => ({
  operator_keys,
  ca_pubkey_pem: CA.pem,
  accepted_ta: [taBuild("a")],
  replica_slots: 3,
})
const pemsOf = (...signers: Signer[]) => signers.map((s) => s.pem)
const keyOf = ({ der, pem }: Signer) => ({ der, pem })
const headAt = (seq: number, hash: string): PublicHead => ({ seq, hash })
const anchorsOf = (...signers: Signer[]): AnchorKeys => ({
  ta: signers.map((s) => s.der),
})

function signedEntry(doc: object, signer: Signer): { envelope: Envelope; hash: string } {
  const body = canonicalize(parseStrictJson(utf8ToBytes(JSON.stringify(doc))))
  const message = concatBytes(SIGN_DOMAIN, body)
  const envelope = {
    body,
    signature: new Uint8Array(sign("sha256", message, signer.privateKey)),
  }
  return {
    envelope,
    hash: sha256Hex(concatBytes(ENTRY_DOMAIN, body)),
  }
}

type Step = [type: string, payload: object, signer: Signer, change?: object]

// Consecutive seq and prev in one cluster unless `change` overrides them; the head is the tip.
function signedChain(...steps: Step[]): [Envelope[], PublicHead] {
  const entries: Envelope[] = []
  let prev = ZERO
  for (const [seq, [type, payload, signer, change]] of steps.entries()) {
    const entry = signedEntry({ ...HEADER, seq, prev, type, payload, ...change }, signer)
    entries.push(entry.envelope)
    prev = entry.hash
  }
  return [entries, headAt(steps.length - 1, prev)]
}

const GENESIS: Step = ["genesis", genesis(pemsOf(A, B)), A]

function refusal(...steps: Step[]): string {
  const [entries, head] = signedChain(...steps)
  try {
    replayPublicLog(entries, anchorsOf(A, B), head)
  } catch (e) {
    return String(e)
  }
  assert.fail("accepted")
}

// Each key label gets a real key and a null signer is a key outside every set. Each hash
// label is its entry's real hash; the genesis prev and unknown labels are the zero hash.
function vectorLog(input: Record<string, any>): Parameters<typeof replayPublicLog> {
  const signers = new Map<string, Signer>()
  const signer = (label: string) =>
    signers.get(label) ?? signers.set(label, newSigner()).get(label)!
  const pems = (labels: string[] = []) => labels.map((label) => signer(label).pem)
  const hashes = new Map<string, string>()
  const entries = input.entries.map(({ body, hash, verified_by }: Record<string, any>) => {
    const { type, seq, operator_keys, keys } = body
    const payloads: Record<string, object> = {
      genesis: genesis(pems(operator_keys)),
      operator_keys: rotation(pems(keys)),
      nodes: pools(),
    }
    const payload = payloads[type]
    const prev = seq === 0 ? ZERO : (hashes.get(body.prev) ?? ZERO)
    const entry = signedEntry(
      { ...HEADER, seq, prev, type, payload },
      verified_by === null ? OUTSIDER : signer(verified_by),
    )
    hashes.set(hash, entry.hash)
    return entry.envelope
  })
  const keysOf = (labels: string[]) => labels.map((label) => signer(label).der)
  const anchors = {
    ta: keysOf(input.measured_ta),
    worker: keysOf(input.measured_worker),
  }
  const { seq, hash } = input.attested_head
  return [entries, anchors, headAt(seq, hashes.get(hash) ?? ZERO)]
}

// Records `verify:N` and `parse:N` around the real steps.
function tracedReplay(input: Record<string, any>): [accepted: boolean, trace: string] {
  const [entries, anchors, head] = vectorLog(input)
  const trace: string[] = []
  const entryOf = new Map<VerifiedBody, number>()
  const verify = (entry: Envelope, keys: Uint8Array[]) => {
    trace.push(`verify:${entries.indexOf(entry)}`)
    const verified = verifyEntry(entry, keys)
    entryOf.set(verified.body, entries.indexOf(entry))
    return verified
  }
  const parse = (body: VerifiedBody) => {
    trace.push(`parse:${entryOf.get(body)}`)
    return parsePublicEntry(body)
  }
  try {
    replayPublicLogWith(entries, anchors, head, { verify, parse })
    return [true, trace.join()]
  } catch {
    return [false, trace.join()]
  }
}

test("authorization vectors: acceptance and the verify-before-parse trace", () => {
  assert.equal(cases.length, 11)
  for (const { name, input, expected } of cases) {
    const [accepted, trace] = tracedReplay(input)
    assert.ok(accepted === expected.accepted, `${name}: accepted`)
    assert.ok(trace === expected.trace.join(), `${name}: trace`)
  }
})

test("a replay reports the state at the head, lists in chain order, and the head's signer", () => {
  // Members in canonical order, so the JSON text is the signed text.
  const routes = {
    routes: [],
    schema: "c8s.routes/v2",
  }
  const [entries, head] = signedChain(
    GENESIS,
    ["accepted_ta", accepted(taBuild("b"), taBuild("a")), B],
    ["accepted_ta", accepted(taBuild("b")), A],
    ["nodes", pools("gpu"), A],
    ["nodes", pools("cpu"), B],
    ["allowlist_digest", activation("c"), A],
    ["allowlist_digest", activation("d"), B],
    ["allowlist_digest", activation("c"), A],
    ["routes", {}, B],
    ["routes", routes, A],
    ["operator_keys", rotation(pemsOf(C)), B],
  )
  assert.deepEqual(replayPublicLog(entries, anchorsOf(A, B), head), {
    cluster: "c8s-test",
    genesis: verifyEntry(entries[0], [A.der]).entryHash,
    head,
    caPublicKey: keyOf(CA),
    replicaSlots: 3,
    acceptedTa: [taBuild("b")],
    taHistory: [taBuild("a"), taBuild("b")],
    pools: pools("cpu").pools,
    allowlistDigests: [activation("c"), activation("d"), activation("c")],
    routes: utf8ToBytes(JSON.stringify(routes)),
    preHeadKeys: [A, B].map(keyOf),
    activeKeys: [keyOf(C)],
    headSigner: keyOf(B),
  })
})

test("a log that breaks the chain is refused", () => {
  const changed = ([type, payload, signer]: Step, ...fields: [string, unknown][]): Step => [
    type,
    payload,
    signer,
    Object.fromEntries(fields),
  ]
  const NODES: Step = ["nodes", pools(), A]
  assert.throws(() => replayPublicLog([], anchorsOf(A), headAt(0, ZERO)), /no genesis/)
  assert.match(refusal(GENESIS, changed(NODES, ["seq", 2])), /does not follow/)
  assert.match(refusal(GENESIS, changed(NODES, ["prev", "ab".repeat(32)])), /does not follow/)
  assert.match(refusal(GENESIS, changed(NODES, ["cluster", "c8s-other"])), /does not follow/)
  assert.match(refusal(GENESIS, changed(GENESIS, ["seq", 0], ["prev", ZERO])), /does not follow/)
  assert.match(refusal(changed(NODES, ["seq", 1])), /start with a genesis/)
})

test("genesis is signed by its first key, and its keys equal each anchor's as a set", () => {
  assert.match(refusal(["genesis", genesis(pemsOf(A, B)), B]), /first operator key/)
  const crlf = B.pem.replaceAll("\n", "\r\n")
  const [entries, head] = signedChain(["genesis", genesis([crlf, A.pem]), B])
  assert.equal(replayPublicLog(entries, anchorsOf(A, B), head).headSigner.pem, crlf)
  assert.throws(() => replayPublicLog(entries, anchorsOf(B), head), /initial keys/)
  const worker = [B.der]
  const workerLacksA = { ...anchorsOf(A, B), worker }
  assert.throws(() => replayPublicLog(entries, workerLacksA, head), /initial keys/)
})
