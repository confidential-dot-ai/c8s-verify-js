import { mock, test, type TestContext } from "node:test"
import assert from "node:assert/strict"
import { createHash, generateKeyPairSync, sign, X509Certificate } from "node:crypto"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import {
  C8sClient,
  createPinnedClient,
  createPublishedClient,
  type C8sClientOptions,
  type TdxCollateral,
} from "../src/index.js"
import { C8sVerifyError } from "../src/errors.js"
import { base64UrlToBytes } from "../src/base64.js"
import { parseImages, publishedPolicy, type PublishedCache } from "../src/published.js"
import { injectVerifiers, verifiersOf, verifyAttestation, type Verifiers } from "../src/verify.js"
import { extendRegister } from "../src/rtmr3.js"
import { launchSeed } from "../src/pins.js"
import { hexToBytes } from "../src/base64.js"
import type { XWingKeyPair } from "../src/keyagreement.js"
import { buildBundle, loadFixtures, quoting } from "./helpers.js"
import {
  DEC_2026,
  fixtureCollateral,
  OCT_2026,
  pinClock,
  recordedTdxCollateral,
  tdxCollateral,
} from "./collateral.js"
import { encodeMatchedWorkload, extension, mintLeaf, OID_15_DER } from "./mint-cert.js"

// Recorded from a TDX cluster built from C8s #2081 (router pubmin.lunal.dev):
// its chain pages, its Trust Authority's mesh CA evidence and, at the same
// time, one attest-pq bundle with the nonce it answered. C8s should own these
// vectors.
const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "published")
const read = (name: string) => readFile(join(FIX, name), "utf8")
const PREFIX = "https://router.test/.well-known/c8s"

// The Intel collateral for the recorded quotes, fetched when they were.
pinClock(DEC_2026)
const RECORDED = {
  tdxCollateral: recordedTdxCollateral(join(FIX, "collateral")),
}

async function served(change: (name: string, body: string) => string = (_, b) => b) {
  const routes: Record<string, string> = {
    "/log?from=0": "log-from-0.json",
    "/log?from=4": "log-from-4.json",
    "/ca-evidence": "ca-evidence.json",
  }
  const bodies = new Map<string, string>()
  for (const [path, name] of Object.entries(routes)) {
    bodies.set(PREFIX + path, change(name, await read(name)))
  }
  return ((url: string) => {
    const body = bodies.get(url)
    return Promise.resolve(
      new Response(body ?? "", {
        status: body === undefined ? 404 : 200,
      }),
    )
  }) as unknown as typeof fetch
}

async function recorded() {
  const { at, nonce, bundle } = JSON.parse(await read("attest-pq.json"))
  return {
    at: new Date(at),
    nonce: base64UrlToBytes(nonce),
    bundle,
  }
}

const taImages = async () => parseImages(await read("ta-images.json"), "taImages")

async function derive(
  f: typeof fetch,
  at: Date,
  images?: ReturnType<typeof parseImages>,
  operatorKeys?: string,
) {
  return publishedPolicy(
    verifiersOf({}),
    f,
    PREFIX,
    images ?? (await taImages()),
    operatorKeys ?? (await read("operator-keys.pem")),
    RECORDED,
    {},
    at,
  )
}

test("a router's publication pins the check its recorded bundle passes", async () => {
  const { at, nonce, bundle } = await recorded()
  const pins = await derive(await served(), at)
  assert.deepEqual(pins.pinPolicies, [
    "sha256:4abb0cf76dfdbd9552e0ee8f13435c583e61cdbb719d076b67b3c6266bf95e80",
    "sha256:d988a9b2d884a1903a5d8e5758d923d74d50479a03e3c2c8dd61f948a2bb8f77",
  ])
  const { nodeImages, ...rest } = pins
  assert.equal(nodeImages.length, 1)
  const r = await verifyAttestation(bundle, nonce, {
    ...rest,
    ...nodeImages[0],
    ...RECORDED,
    platform: "tdx",
    at,
  })
  // Offline, the bundle's nonce is not one this check generated.
  assert.equal(r.verdict, "partial")
  assert.match(r.notProven!.join(), /no nonce of this check binds/)
  assert.equal(r.workload?.allowlistDigestHex, pins.pinPolicies[1].slice("sha256:".length))
  assert.equal(r.trustClass, "specific-cluster")
  // c8s verify reports the same history for this node.
  assert.deepEqual(r.measuredPolicies, [pins.pinPolicies[1]])
  assert.deepEqual([r.routeDigest], pins.routeDigests)
})

const deniedWith = (pattern: RegExp) => (e: unknown) =>
  e instanceof C8sVerifyError && e.code === "published_denied" && pattern.test(e.message)

test("evidence age is judged on the clock read after the log is fetched", async (t) => {
  const { at } = await recorded()
  pinClock(at, t)
  const f = await served()
  const late: typeof fetch = async (input, init) => {
    // The router holds the log answer past the evidence's maximum age.
    mock.timers.setTime(at.getTime() + 31 * 60_000)
    return f(input, init)
  }
  await assert.rejects(
    publishedPolicy(
      verifiersOf({}),
      late,
      PREFIX,
      await taImages(),
      await read("operator-keys.pem"),
      RECORDED,
    ),
    deniedWith(/evidence was taken \d+s ago/),
  )
})

test("a redirect from the router is refused, not followed", async () => {
  const { at } = await recorded()
  const f = await served()
  const followed: string[] = []
  const redirecting: typeof fetch = async (input, init) => {
    if (init?.redirect !== "manual") {
      followed.push(input instanceof Request ? input.url : String(input))
      return f(input, init)
    }
    return new Response(null, {
      status: 302,
      headers: {
        location: "https://elsewhere.test/",
      },
    })
  }
  await assert.rejects(derive(redirecting, at), deniedWith(/log\?from=0 returned HTTP 302/))
  assert.deepEqual(followed, [])
})

test("an entry whose signature does not verify fails the chain", async () => {
  const { at } = await recorded()
  const f = await served((name, body) => {
    if (name !== "log-from-0.json") {
      return body
    }
    const page = JSON.parse(body)
    const sig = page.entries[2].sig
    page.entries[2].sig = page.entries[3].sig
    page.entries[3].sig = sig
    return JSON.stringify(page)
  })
  await assert.rejects(derive(f, at), deniedWith(/entry 2: signature does not verify/))
})

test("a self-signed genesis accepting an unbound Trust Authority image is refused", async () => {
  const { at } = await recorded()
  const real = JSON.parse(await read("log-from-0.json"))
  const genesis = JSON.parse(Buffer.from(real.entries[0].body, "base64").toString())
  const ta = JSON.parse(genesis.payload.accepted[0].measurements)
  // The real image again, launched with no binding: RTMR[3] would go unchecked.
  const unbound = {
    ...ta.measurements[0],
    name: "unbound",
  }
  delete unbound.launch_file
  ta.measurements.push(unbound)
  const key = () =>
    generateKeyPairSync("ec", {
      namedCurve: "P-256",
    })
  const operator = key()
  const pem = (k: ReturnType<typeof key>) =>
    k.publicKey
      .export({
        type: "spki",
        format: "pem",
      })
      .toString()
  const body = Buffer.from(
    JSON.stringify({
      ...genesis,
      payload: {
        ...genesis.payload,
        members: [pem(key())],
        operator_keys: pem(operator),
        accepted: [
          {
            measurements: JSON.stringify(ta),
            version: "v1.0.0",
          },
        ],
      },
    }),
  )
  const sig = sign(
    "sha256",
    Buffer.concat([Buffer.from("c8s-cds-chain-sign-v1\0"), body]),
    operator.privateKey,
  )
  const f = await served((name, page) =>
    name === "log-from-0.json"
      ? JSON.stringify({
          entries: [
            {
              body: body.toString("base64"),
              sig: sig.toString("base64"),
            },
          ],
          head: real.head,
        })
      : page,
  )
  await assert.rejects(
    derive(f, at, undefined, pem(operator)),
    deniedWith(/entry "unbound" leaves RTMR\[1\] or RTMR\[2\] unpinned, or binds no launch file/),
  )
})

test("evidence older than 30 minutes is refused", async () => {
  const { at } = await recorded()
  const issued = JSON.parse(await read("ca-evidence.json")).issued_at
  const late = new Date((issued + 30 * 60 + 1) * 1000)
  assert.ok(late > at)
  await assert.rejects(derive(await served(), late), deniedWith(/more than 1800s/))
})

test("evidence naming a head the chain does not hold is refused", async () => {
  const { at } = await recorded()
  const f = await served((name, body) => {
    if (name !== "ca-evidence.json") {
      return body
    }
    const e = JSON.parse(body)
    e.head.seq -= 1
    return JSON.stringify(e)
  })
  await assert.rejects(derive(f, at), deniedWith(/does not hold the head/))
})

test("evidence naming a platform this library does not route is refused", async () => {
  const { at } = await recorded()
  for (const platform of ["az-tdx", "az-snp", "gcp-tdx"]) {
    const f = await served((name, body) => {
      if (name !== "ca-evidence.json") {
        return body
      }
      const e = JSON.parse(body)
      const envelope = JSON.parse(Buffer.from(e.evidence, "base64").toString())
      e.evidence = Buffer.from(JSON.stringify({ ...envelope, platform })).toString("base64")
      return JSON.stringify(e)
    })
    await assert.rejects(
      derive(f, at),
      (e: unknown) =>
        deniedWith(/unsupported platform/)(e) &&
        (e as C8sVerifyError).cause instanceof C8sVerifyError &&
        ((e as C8sVerifyError).cause as C8sVerifyError).code === "invalid_request",
      platform,
    )
  }
})

test("evidence of a Trust Authority image the caller does not accept is refused", async () => {
  const { at } = await recorded()
  const other = (await taImages()).map((image) => ({
    ...image,
    rtmr2: "0".repeat(96),
  }))
  await assert.rejects(derive(await served(), at, other), deniedWith(/no Trust Authority build/))
})

test("the Trust Authority's quote needs its collateral", async () => {
  const { at } = await recorded()
  const f = await served()
  const images = await taImages()
  await assert.rejects(
    publishedPolicy(
      verifiersOf({}),
      f,
      PREFIX,
      images,
      await read("operator-keys.pem"),
      {},
      {},
      at,
    ),
    deniedWith(/collateral/),
  )
})

test("a kept chain reads only new entries, and kept evidence is verified again when 20 minutes old", async () => {
  const issued = JSON.parse(await read("ca-evidence.json")).issued_at
  const urls: string[] = []
  const f = await served()
  const logged = ((url: string) => (urls.push(url.slice(PREFIX.length)), f(url))) as typeof fetch
  const kept: PublishedCache = {}
  const check = async (minutes: number) => {
    urls.length = 0
    const at = new Date((issued + minutes * 60) * 1000)
    await publishedPolicy(
      verifiersOf({}),
      logged,
      PREFIX,
      await taImages(),
      await read("operator-keys.pem"),
      RECORDED,
      kept,
      at,
    )
    return [...urls]
  }
  assert.deepEqual(await check(1), ["/log?from=0", "/log?from=4", "/ca-evidence"])
  assert.deepEqual(await check(2), ["/log?from=4"])
  assert.deepEqual(await check(21), ["/log?from=4", "/ca-evidence"])
})

test("a page that does not extend the kept head fails and keeps the chain", async () => {
  const { at } = await recorded()
  const real = JSON.parse(await read("log-from-0.json"))
  const kept: PublishedCache = {}
  await publishedPolicy(
    verifiersOf({}),
    await served(),
    PREFIX,
    await taImages(),
    await read("operator-keys.pem"),
    RECORDED,
    kept,
    at,
  )
  const head = kept.chain
  // A fork: entry 1 again where entry 4 belongs.
  const f = await served((name, page) =>
    name === "log-from-4.json"
      ? JSON.stringify({
          entries: [real.entries[1]],
          head: real.head,
        })
      : page,
  )
  await assert.rejects(
    publishedPolicy(
      verifiersOf({}),
      f,
      PREFIX,
      await taImages(),
      await read("operator-keys.pem"),
      RECORDED,
      kept,
      at,
    ),
    deniedWith(/entry 1 after .* does not follow head 3/),
  )
  assert.equal(kept.chain, head)
})

test("a refresh that finishes after a newer one does not roll the kept chain back", async () => {
  const { at } = await recorded()
  const real = JSON.parse(await read("log-from-0.json"))
  const kept: PublishedCache = {}
  const policy = async (f: typeof fetch) =>
    publishedPolicy(
      verifiersOf({}),
      f,
      PREFIX,
      await taImages(),
      await read("operator-keys.pem"),
      RECORDED,
      kept,
      at,
    )
  // The router as it was at entry 1, answering only once the newer check is done.
  let open: () => void = () => undefined
  const opened = new Promise<void>((resolve) => (open = resolve))
  const earlier = await served((name, page) =>
    name === "log-from-0.json"
      ? JSON.stringify({
          entries: real.entries.slice(0, 2),
          head: real.head,
        })
      : page,
  )
  const slow = policy(((url: string) =>
    opened.then(() =>
      url.endsWith("/log?from=2")
        ? new Response(
            JSON.stringify({
              entries: null,
              head: real.head,
            }),
          )
        : earlier(url),
    )) as typeof fetch).catch(() => undefined)
  await policy(await served())
  const head = kept.chain
  assert.equal(head?.state.seq, 3)
  open()
  await slow
  // Compared by identity: a failing deepEqual would diff two whole chains.
  assert.equal(kept.chain?.state.seq, 3)
  assert.ok(kept.chain === head)
})

test("connect refuses at, and attestLB judges evidence age on the local clock, not on at", async () => {
  const { at } = await recorded()
  const client = new C8sClient({
    baseUrl: "https://router.test",
    taImages: await read("ta-images.json"),
    operatorKeys: await read("operator-keys.pem"),
    at,
    fetch: await served(),
  })
  await assert.rejects(
    client.connect(),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "invalid_request" &&
      e.message.includes("at is not allowed on connect()"),
  )
  await assert.rejects(client.attestLB(), deniedWith(/more than 1800s/))
})

// The fixture TD's Intel collateral, current at OCT_2026.
const SYNTHETIC = {
  tdxCollateral: tdxCollateral("00a06d080000"),
}

// A cluster the test signs itself: the demo mesh CA, the fixture TD's image
// for both the Trust Authority and the node, and a quote verifier that
// accepts that TD's quote with any report data and the RTMR[3] each check
// expects.
const TD = {
  mrtd: "9309eaae9c151e766de0f97b1d1aaeb76b8c8c366080803943fb566521c8f0cf00a142d8b7b0683ed1d42c5a27198ba1",
  rtmr1:
    "e0aaa1f273b80e1e4e5032b789f34fc3f78c88719717b266cb3152aa4bc6490f13fe3a9cea8e00b48a3719074e06c05a",
  rtmr2:
    "15d4452b636e411b9c85a9fdb8b9c75b8ac7abb7eafe846aed987495a8b44b3b22a9681521961b382bdfe170efc4adeb",
}
const NODE_LAUNCH = "ab".repeat(48)
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex")
const sha256hex = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex")

async function syntheticCluster(listed = "") {
  const { meshCaPem, caDer, caKeyPem } = await loadFixtures()
  const allowlist = await readFile(join(FIX, "..", "ta-allowlist.json"), "utf8")
  const seedDigest = `sha256:${sha256hex(allowlist)}`
  const nodeSeed = launchSeed(Buffer.from(NODE_LAUNCH, "hex"))
  const pair = () =>
    generateKeyPairSync("ec", {
      namedCurve: "P-256",
    })
  const pem = (k: ReturnType<typeof pair>) =>
    k.publicKey
      .export({
        type: "spki",
        format: "pem",
      })
      .toString()
  const operator = pair()
  const image = (binding: Record<string, string>) =>
    JSON.stringify({
      schema_version: "2",
      tee: "tdx",
      measurements: [
        {
          name: "td",
          mrtd: TD.mrtd,
          rtmr: [null, TD.rtmr1, TD.rtmr2, null],
          ...binding,
        },
      ],
    })
  const entries: { body: string; sig: string }[] = []
  const hashes: string[] = []
  const add = (type: string, payload: unknown, prev = hashes.at(-1) ?? "0".repeat(64)) => {
    const body = Buffer.from(
      JSON.stringify({
        v: 1,
        cluster: "syn",
        seq: entries.length,
        prev,
        type,
        payload,
      }),
    )
    const signed = Buffer.concat([Buffer.from("c8s-cds-chain-sign-v1\0"), body])
    entries.push({
      body: body.toString("base64"),
      sig: sign("sha256", signed, operator.privateKey).toString("base64"),
    })
    hashes.push(sha256hex(Buffer.concat([Buffer.from("c8s-cds-chain-entry-v1\0"), body])))
  }
  add("genesis", {
    endpoints: ["ta.test:8443"],
    members: [pem(pair())],
    operator_keys: pem(operator) + listed,
    ca_key: new X509Certificate(meshCaPem).publicKey.export({
      type: "spki",
      format: "pem",
    }),
    accepted: [
      {
        measurements: image({
          launch_file: `workloads: ${JSON.stringify(allowlist)}\n`,
        }),
        version: "v1.0.0",
      },
    ],
  })
  const routes = (manifest: string) =>
    add("routes", {
      manifest: Buffer.from(manifest).toString("base64"),
      token: "t",
    })

  const { evidence: quote } = JSON.parse(
    await readFile(join(FIX, "..", "c8s-verify-v1", "tdx-bundle.json"), "utf8"),
  )
  const verifiers: Verifiers = quoting({
    rtmr3: (pin) => pin ?? hex(extendRegister(hexToBytes(nodeSeed), seedDigest)),
  })
  const urls: string[] = []
  let onAttest: () => void = () => undefined
  const name = Object.keys(JSON.parse(allowlist).workloads)[0]
  const leaf = mintLeaf(caDer, caKeyPem, {
    extensions: [
      extension(
        OID_15_DER,
        encodeMatchedWorkload(name, "1", Buffer.from(sha256hex(allowlist), "hex")),
      ),
    ],
  })
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = (input as string).slice(PREFIX.length)
    urls.push(url)
    const from = /^\/log\?from=(\d+)$/.exec(url)?.[1]
    if (from !== undefined) {
      const head = {
        v: 1,
        cluster: "syn",
        seq: entries.length - 1,
        hash: hashes.at(-1),
      }
      return Response.json({
        entries: entries.slice(Number(from), Number(from) + 32),
        head,
      })
    }
    if (url === "/ca-evidence") {
      return Response.json({
        cluster: "syn",
        ca_cert: meshCaPem,
        genesis: hashes[0],
        head: {
          seq: entries.length - 1,
          hash: hashes.at(-1),
        },
        issued_at: Math.floor(Date.now() / 1000),
        evidence: Buffer.from(
          JSON.stringify({
            platform: "tdx",
            evidence: quote,
          }),
        ).toString("base64"),
      })
    }
    onAttest()
    const { nonce, xwing_ek } = JSON.parse(init?.body as string)
    const manifest = Buffer.from(
      JSON.parse(Buffer.from(entries.at(-1)!.body, "base64").toString()).payload.manifest,
      "base64",
    )
    const built = await buildBundle(base64UrlToBytes(nonce), {
      evidence: quote,
      platform: "tdx",
      leaf,
      routeDigest: createHash("sha256").update(manifest).digest(),
      clientKeyPair: {
        ek: base64UrlToBytes(xwing_ek),
      } as XWingKeyPair,
    })
    return Response.json({
      ...built.bundle,
      measured_policies: [seedDigest],
    })
  }) as typeof globalThis.fetch
  return {
    operatorPem: pem(operator),
    add,
    routes,
    image,
    hashes,
    verifiers,
    fetch,
    urls,
    attesting: (f: () => void) => (onAttest = f),
  }
}

test("createPinnedClient accepts a mesh CA, an allowlist or both", () => {
  const baseUrl = "https://router.test"
  const meshCaPem = "pinned CA"
  const allowlist = new Uint8Array([1])
  for (const pins of [{ meshCaPem }, { allowlist }, { meshCaPem, allowlist }]) {
    const options = { baseUrl, ...pins, ...fixtureCollateral("snp") }
    const client = createPinnedClient(options)
    assert.ok(client instanceof C8sClient)
    assert.deepEqual(client.policy, new C8sClient(options).policy)
  }
})

test("createPublishedClient connects using the cluster's published pins", async (t) => {
  pinClock(OCT_2026, t)
  const c = await syntheticCluster()
  c.add("nodes", {
    nodes: c.image({
      launch_file_digest: NODE_LAUNCH,
    }),
  })
  c.routes("m1")
  const client = createPublishedClient({
    baseUrl: "https://router.test",
    taImages: c.image({}),
    operatorKeys: c.operatorPem,
    fetch: c.fetch,
    ...SYNTHETIC,
  })
  const session = await injectVerifiers(client, c.verifiers).connect()
  assert.equal(session.attestation.verdict, "verified")
  assert.equal(session.attestation.routeDigest, sha256hex("m1"))
})

test("connect verifies a router running any of the node images the chain certifies", async (t) => {
  pinClock(OCT_2026, t)
  const nodes = (rtmr2s: string[]) =>
    JSON.stringify({
      schema_version: "2",
      tee: "tdx",
      measurements: rtmr2s.map((rtmr2, i) => ({
        name: `node-${i}`,
        mrtd: TD.mrtd,
        rtmr: [null, TD.rtmr1, rtmr2, null],
        launch_file_digest: NODE_LAUNCH,
      })),
    })
  const connect = async (rtmr2s: string[]) => {
    const c = await syntheticCluster()
    c.add("nodes", {
      nodes: nodes(rtmr2s),
    })
    c.routes("m1")
    const client = createPublishedClient({
      baseUrl: "https://router.test",
      taImages: c.image({}),
      operatorKeys: c.operatorPem,
      fetch: c.fetch,
      ...SYNTHETIC,
    })
    return injectVerifiers(client, c.verifiers).connect()
  }
  // A fleet rolling to a new image: the chain certifies both, and the router
  // runs the second.
  const session = await connect(["00".repeat(48), TD.rtmr2])
  assert.equal(session.attestation.verdict, "verified")
  await assert.rejects(connect(["00".repeat(48), "11".repeat(48)]), {
    name: "C8sVerifyError",
    code: "rtmr_denied",
  })
})

test("the client factories refuse missing or mixed trust anchors", async () => {
  const baseUrl = "https://router.test"
  const taImages = await read("ta-images.json")
  const operatorKeys = await read("operator-keys.pem")
  const pinned = {
    baseUrl,
    meshCaPem: "pinned CA",
  }
  const published = { baseUrl, taImages, operatorKeys }
  const mixed = { ...published, ...pinned }
  const invalid = {
    name: "C8sVerifyError",
    code: "invalid_request",
  }
  assert.throws(() => createPinnedClient({ ...pinned, ...RECORDED }), invalid)
  assert.throws(() => createPublishedClient({ ...published, ...fixtureCollateral("snp") }), invalid)
  // @ts-expect-error A pinned client requires a mesh CA or allowlist.
  assert.throws(() => createPinnedClient({ baseUrl }), invalid)
  // @ts-expect-error A published client requires operator keys.
  assert.throws(() => createPublishedClient({ baseUrl, taImages }), invalid)
  // @ts-expect-error A published configuration cannot stand in for pinned trust.
  assert.throws(() => createPinnedClient(published), invalid)

  // @ts-expect-error Published images cannot select trust for a pinned client.
  assert.throws(() => createPinnedClient(mixed), invalid)
  // @ts-expect-error A published client derives its mesh CA.
  assert.throws(() => createPublishedClient(mixed), invalid)
  // @ts-expect-error A pinned configuration cannot stand in for the publication.
  assert.throws(() => createPublishedClient(pinned), invalid)
  // @ts-expect-error Operator keys require published images.
  assert.throws(() => createPinnedClient({ ...pinned, operatorKeys }), invalid)
  assert.throws(
    () =>
      createPinnedClient({
        ...pinned,
        // @ts-expect-error Trust Authority collateral requires published images.
        taCollateral: {},
      }),
    invalid,
  )
  const routeFloor = {
    revision: 1,
    digest: "01".repeat(32),
  }
  // @ts-expect-error Published clients derive their route policy.
  assert.throws(() => createPublishedClient({ ...published, routeFloor }), invalid)
})

test("connect reads the routes entry the router applied after the chain was read", async (t) => {
  pinClock(OCT_2026, t)
  const c = await syntheticCluster()
  c.add("nodes", {
    nodes: c.image({
      launch_file_digest: NODE_LAUNCH,
    }),
  })
  c.routes("m1")
  // The router applies m2 while this client attests: the evidence binds m2.
  c.attesting(() => c.routes("m2"))
  const client = new C8sClient({
    baseUrl: "https://router.test",
    taImages: c.image({}),
    operatorKeys: c.operatorPem,
    fetch: c.fetch,
    ...SYNTHETIC,
  })
  const session = await injectVerifiers(client, c.verifiers).connect()
  assert.equal(session.attestation.verdict, "verified")
  assert.equal(session.attestation.routeDigest, sha256hex("m2"))
  assert.deepEqual(c.urls, [
    "/log?from=0",
    "/log?from=3",
    "/ca-evidence",
    "/attest-pq",
    "/log?from=3",
    "/log?from=4",
  ])
})

test("taCollateral judges the Trust Authority's quote, apart from the router's", async (t) => {
  pinClock(OCT_2026, t)
  const c = await syntheticCluster()
  c.add("nodes", {
    nodes: c.image({
      launch_file_digest: NODE_LAUNCH,
    }),
  })
  c.routes("m1")
  const client = (opts: Partial<C8sClientOptions>) =>
    injectVerifiers(
      new C8sClient({
        baseUrl: "https://router.test",
        taImages: c.image({}),
        operatorKeys: c.operatorPem,
        fetch: c.fetch,
        ...opts,
      }),
      c.verifiers,
    )
  const session = await client({
    ...SYNTHETIC,
    taCollateral: {
      tdxTcbStatuses: ["UpToDate", "OutOfDate"],
    },
  }).connect()
  assert.equal(session.attestation.verdict, "verified")
  const is = (code: string, cause?: string) => (e: unknown) =>
    e instanceof C8sVerifyError &&
    e.code === code &&
    (cause === undefined || (e.cause as C8sVerifyError).code === cause)
  const cases: { name: string; opts: Partial<C8sClientOptions>; check: (e: unknown) => boolean }[] =
    [
      {
        name: "the Trust Authority's statuses",
        opts: {
          ...SYNTHETIC,
          taCollateral: {
            tdxTcbStatuses: ["OutOfDate"],
          },
        },
        check: is("published_denied", "tcb_denied"),
      },
      {
        name: "the router's statuses",
        opts: {
          ...SYNTHETIC,
          tdxTcbStatuses: ["OutOfDate"],
          taCollateral: {
            tdxTcbStatuses: ["UpToDate"],
          },
        },
        check: is("tcb_denied"),
      },
      {
        name: "collateral for the Trust Authority only",
        opts: {
          taCollateral: SYNTHETIC,
        },
        check: is("collateral_required"),
      },
    ]
  for (const k of cases) {
    await assert.rejects(client(k.opts).connect(), k.check, k.name)
  }
})

test("taCollateral requires taImages and well-formed collateral", async () => {
  const taImages = await read("ta-images.json")
  const operatorKeys = await read("operator-keys.pem")
  const cases: { name: string; opts: C8sClientOptions }[] = [
    {
      name: "without taImages",
      opts: {
        baseUrl: PREFIX,
        meshCaPem: "pem",
        taCollateral: {
          tdxTcbStatuses: ["UpToDate"],
        },
      },
    },
    {
      name: "null",
      opts: {
        baseUrl: PREFIX,
        taImages,
        operatorKeys,
        taCollateral: null as never,
      },
    },
    {
      name: "a string",
      opts: {
        baseUrl: PREFIX,
        taImages,
        operatorKeys,
        taCollateral: "collateral" as never,
      },
    },
    {
      name: "Revoked accepted",
      opts: {
        baseUrl: PREFIX,
        taImages,
        operatorKeys,
        taCollateral: {
          tdxTcbStatuses: ["Revoked"],
        },
      },
    },
    {
      name: "empty collateral",
      opts: {
        baseUrl: PREFIX,
        taImages,
        operatorKeys,
        taCollateral: {
          tdxCollateral: {} as TdxCollateral,
        },
      },
    },
  ]
  for (const c of cases) {
    assert.throws(
      () => new C8sClient(c.opts),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      c.name,
    )
  }
})

test("a chain crosses its 32-entry pages, and an entry off its prev link fails", async (t) => {
  pinClock(OCT_2026, t)
  const c = await syntheticCluster()
  c.add("nodes", {
    nodes: c.image({
      launch_file_digest: NODE_LAUNCH,
    }),
  })
  for (let i = 0; i < 33; i++) {
    c.routes(`m${i}`)
  }
  const pins = await publishedPolicy(
    c.verifiers,
    c.fetch,
    PREFIX,
    parseImages(c.image({}), "t"),
    c.operatorPem,
    SYNTHETIC,
  )
  assert.deepEqual(pins.routeDigests, [sha256hex("m32")])
  assert.deepEqual(c.urls, ["/log?from=0", "/log?from=32", "/log?from=35", "/ca-evidence"])

  const forked = await syntheticCluster()
  forked.add("nodes", {
    nodes: forked.image({
      launch_file_digest: NODE_LAUNCH,
    }),
  })
  for (let i = 0; i < 31; i++) {
    forked.routes(`m${i}`)
  }
  forked.add(
    "routes",
    {
      manifest: "bTMy",
      token: "t",
    },
    forked.hashes[30],
  )
  await assert.rejects(
    publishedPolicy(
      forked.verifiers,
      forked.fetch,
      PREFIX,
      parseImages(forked.image({}), "t"),
      forked.operatorPem,
      SYNTHETIC,
    ),
    deniedWith(/entry 33 after .* does not follow head 32/),
  )
})

test("a signed nodes entry naming an unbound node image is refused", async (t) => {
  pinClock(OCT_2026, t)
  const c = await syntheticCluster()
  c.add("nodes", {
    nodes: c.image({}),
  })
  await assert.rejects(
    publishedPolicy(
      c.verifiers,
      c.fetch,
      PREFIX,
      parseImages(c.image({}), "t"),
      c.operatorPem,
      SYNTHETIC,
    ),
    deniedWith(/entry 1 \(nodes\): entry "td" binds no launch/),
  )
})

test("another operator's cluster is refused", async (t) => {
  pinClock(OCT_2026, t)
  const pinned = await read("operator-keys.pem")
  const other = await syntheticCluster()
  other.add("nodes", {
    nodes: other.image({
      launch_file_digest: NODE_LAUNCH,
    }),
  })
  other.routes("m1")
  const signedBy = deniedWith(/genesis is signed by none of the operator keys you trust/)
  const images = parseImages(other.image({}), "t")
  await assert.rejects(
    publishedPolicy(other.verifiers, other.fetch, PREFIX, images, pinned, SYNTHETIC),
    signedBy,
  )
  // Listing your key in its genesis does not help: it signs with its own.
  const listing = await syntheticCluster(pinned)
  listing.add("nodes", {
    nodes: listing.image({
      launch_file_digest: NODE_LAUNCH,
    }),
  })
  listing.routes("m1")
  await assert.rejects(
    publishedPolicy(
      listing.verifiers,
      listing.fetch,
      PREFIX,
      parseImages(listing.image({}), "t"),
      pinned,
      SYNTHETIC,
    ),
    signedBy,
  )
  assert.ok(
    await publishedPolicy(
      other.verifiers,
      other.fetch,
      PREFIX,
      images,
      other.operatorPem,
      SYNTHETIC,
    ),
  )
})

test("a pinned client defaults to SNP without setting an explicit platform", () => {
  const options = {
    baseUrl: "https://router.test",
    meshCaPem: "pinned CA",
  }
  const { snpCrl } = fixtureCollateral("snp")
  const { tdxCollateral } = RECORDED
  const client = new C8sClient({ ...options, snpCrl })
  assert.equal(client.policy.platform, undefined)
  assert.throws(
    () => new C8sClient({ ...options, tdxCollateral }),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "invalid_request" &&
      e.message.includes("tdxCollateral"),
  )
})

test("a taImages client defaults to TDX without setting an explicit platform", async () => {
  const options = {
    baseUrl: PREFIX,
    taImages: await read("ta-images.json"),
    operatorKeys: await read("operator-keys.pem"),
  }
  const { tdxCollateral } = RECORDED
  const { snpCrl } = fixtureCollateral("snp")
  const client = new C8sClient({ ...options, tdxCollateral })
  assert.equal(client.policy.platform, undefined)
  assert.equal(client.policy.meshCaPem, undefined)
  assert.throws(
    () => new C8sClient({ ...options, snpCrl }),
    (e: unknown) =>
      e instanceof C8sVerifyError && e.code === "invalid_request" && e.message.includes("snpCrl"),
  )
})

test("a pinned client refuses Trust Authority operator keys", async () => {
  const operatorKeys = await read("operator-keys.pem")
  assert.throws(
    () =>
      new C8sClient({
        baseUrl: PREFIX,
        meshCaPem: "pinned CA",
        operatorKeys,
      }),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "invalid_request" &&
      e.message.includes("operatorKeys requires taImages"),
  )
})

test("a published client refuses a separate route floor", async () => {
  const taImages = await read("ta-images.json")
  const operatorKeys = await read("operator-keys.pem")
  const routeFloor = {
    revision: 1,
    digest: "01".repeat(32),
  }
  assert.throws(
    () =>
      new C8sClient({
        baseUrl: PREFIX,
        taImages,
        operatorKeys,
        routeFloor,
      }),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "invalid_request" &&
      e.message.includes("routeFloor requires routeOperatorKeys"),
  )
})

test("taImages requires operatorKeys", async () => {
  assert.throws(
    () =>
      new C8sClient({
        baseUrl: PREFIX,
        taImages: "",
        operatorKeys: undefined,
      }),
    (e: unknown) => e instanceof C8sVerifyError,
  )
  const taImages = await read("ta-images.json")
  assert.throws(
    () =>
      new C8sClient({
        baseUrl: PREFIX,
        taImages,
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.message.includes("requires operatorKeys"),
  )
})

test("a taImages client refuses requireFreshness:false", async () => {
  const taImages = await read("ta-images.json")
  const operatorKeys = await read("operator-keys.pem")
  assert.throws(
    () =>
      new C8sClient({
        baseUrl: PREFIX,
        taImages,
        operatorKeys,
        requireFreshness: false,
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
})

test("a launch file taImages pins must be the accepted build's", async () => {
  const { at } = await recorded()
  const doc = JSON.parse(await read("ta-images.json"))
  doc.schema_version = "2"
  doc.measurements[0].launch_file_digest = "00".repeat(48)
  const images = parseImages(JSON.stringify(doc), "taImages")
  await assert.rejects(derive(await served(), at, images), deniedWith(/no Trust Authority build/))
})

test("taImages refuses the pins it derives", () => {
  assert.throws(
    () =>
      new C8sClient({
        baseUrl: PREFIX,
        taImages: "{}",
        meshCaPem: "pem",
      }),
    (e: unknown) =>
      e instanceof C8sVerifyError && e.message.includes("meshCaPem cannot be combined"),
  )
  assert.throws(
    () =>
      new C8sClient({
        baseUrl: PREFIX,
        taImages: "{}",
        rtmr3Binding: {
          anchor: "pem",
        },
      }),
    (e: unknown) =>
      e instanceof C8sVerifyError && e.message.includes("rtmr3Binding cannot be combined"),
  )
})

test(
  "a delayed CA evidence refresh cannot replace evidence of the newer head",
  {
    timeout: 10000,
  },
  async (t) => {
    pinClock(OCT_2026, t)
    const c = await syntheticCluster()
    c.add("nodes", {
      nodes: c.image({
        launch_file_digest: NODE_LAUNCH,
      }),
    })
    c.routes("revision 1")
    const kept: PublishedCache = {}
    const derive = (f: typeof fetch) =>
      publishedPolicy(
        c.verifiers,
        f,
        PREFIX,
        parseImages(c.image({}), "t"),
        c.operatorPem,
        SYNTHETIC,
        kept,
      )
    let unblock!: () => void
    let signal!: () => void
    const gate = new Promise<void>((resolve) => (unblock = resolve))
    const ready = new Promise<void>((resolve) => (signal = resolve))
    const slow = derive(async (input, init) => {
      const response = await c.fetch(input, init)
      if ((input instanceof Request ? input.url : String(input)).endsWith("/ca-evidence")) {
        signal()
        await gate
      }
      return response
    })
    await ready
    c.routes("revision 2")
    const fast = await derive(c.fetch)
    const newerHead = kept.evidence?.head
    assert.equal(newerHead?.seq, 3)
    unblock()
    const delayed = await slow
    assert.deepEqual(kept.evidence?.head, newerHead)
    assert.deepEqual(delayed.routeDigests, fast.routeDigests)
  },
)

for (const extra of [0, 1]) {
  test(
    `a divergent parallel log with ${extra} extra entries leaves the established chain usable`,
    {
      timeout: 10000,
    },
    async (t) => {
      pinClock(OCT_2026, t)
      const first = await syntheticCluster()
      const other = await syntheticCluster()
      for (const c of [first, other]) {
        c.add("nodes", {
          nodes: c.image({
            launch_file_digest: NODE_LAUNCH,
          }),
        })
        c.routes("revision 1")
      }
      if (extra === 1) {
        other.routes("revision 2")
      }
      const kept: PublishedCache = {}
      const keys = first.operatorPem + other.operatorPem
      const derive = (f: typeof fetch) =>
        publishedPolicy(
          first.verifiers,
          f,
          PREFIX,
          parseImages(first.image({}), "t"),
          keys,
          SYNTHETIC,
          kept,
        )
      let unblock!: () => void
      let signal!: () => void
      const gate = new Promise<void>((resolve) => (unblock = resolve))
      const ready = new Promise<void>((resolve) => (signal = resolve))
      const delayed = derive(async (input, init) => {
        if ((input instanceof Request ? input.url : String(input)).endsWith("/log?from=0")) {
          signal()
          await gate
        }
        return other.fetch(input, init)
      })
      await ready
      const accepted = await derive(first.fetch)
      unblock()
      await assert.rejects(delayed, deniedWith(/diverges from the kept chain/))
      assert.deepEqual((await derive(first.fetch)).routeDigests, accepted.routeDigests)
    },
  )
}

test("parallel checks of an unchanged warm chain do not invalidate each other", async () => {
  const { at } = await recorded()
  const f = await served()
  const images = await taImages()
  const keys = await read("operator-keys.pem")
  const kept: PublishedCache = {}
  const check = (get: typeof fetch) =>
    publishedPolicy(verifiersOf({}), get, PREFIX, images, keys, RECORDED, kept, at)
  const expected = await check(f)
  let reads = 0
  const count: typeof fetch = (input, init) => {
    reads++
    return f(input, init)
  }
  const parallel = 16
  const results = await Promise.all(
    Array.from(
      {
        length: parallel,
      },
      () => check(count),
    ),
  )
  for (const result of results) {
    assert.deepEqual(result.routeDigests, expected.routeDigests)
  }
  assert.ok(reads <= parallel, `${parallel} checks made ${reads} requests`)
})

test("parallel checks of evidence due for renewal fetch it at most once each", async () => {
  const { at } = await recorded()
  const issued = JSON.parse(await read("ca-evidence.json")).issued_at
  // Past REVERIFY_AGE, within MAX_AGE: every check renews, and each renewal commits.
  const due = new Date((issued + 25 * 60) * 1000)
  assert.ok(due > at)
  const f = await served()
  const images = await taImages()
  const keys = await read("operator-keys.pem")
  const kept: PublishedCache = {}
  const check = (get: typeof fetch) =>
    publishedPolicy(verifiersOf({}), get, PREFIX, images, keys, RECORDED, kept, due)
  const expected = await check(f)
  let reads = 0
  let renewals = 0
  const count: typeof fetch = (input, init) => {
    reads++
    if ((input instanceof Request ? input.url : String(input)).endsWith("/ca-evidence")) {
      renewals++
    }
    return f(input, init)
  }
  const parallel = 16
  const results = await Promise.all(
    Array.from(
      {
        length: parallel,
      },
      () => check(count),
    ),
  )
  for (const result of results) {
    assert.deepEqual(result.routeDigests, expected.routeDigests)
  }
  assert.ok(renewals <= parallel, `${parallel} checks fetched evidence ${renewals} times`)
  assert.ok(reads <= 4 * parallel, `${parallel} checks made ${reads} requests`)
})

const MAX_AGE_S = 30 * 60

/** A synthetic cluster with one node image and routes, and a check over it. */
async function servedCluster(t: TestContext) {
  pinClock(OCT_2026, t)
  const c = await syntheticCluster()
  c.add("nodes", {
    nodes: c.image({
      launch_file_digest: NODE_LAUNCH,
    }),
  })
  c.routes("revision 1")
  const kept: PublishedCache = {}
  const derive = (f: typeof fetch, now?: Date) =>
    publishedPolicy(
      c.verifiers,
      f,
      PREFIX,
      parseImages(c.image({}), "t"),
      c.operatorPem,
      SYNTHETIC,
      kept,
      now,
    )
  return { c, kept, derive }
}

/** Serve the cluster's CA evidence as issued at `issued` (seconds). */
const issuedAt =
  (f: typeof fetch, issued: number): typeof fetch =>
  async (input, init) => {
    const response = await f(input, init)
    if (!(input as string).endsWith("/ca-evidence")) {
      return response
    }
    return Response.json({
      ...(await response.json()),
      issued_at: issued,
    })
  }

test("a retry renews evidence the winning check committed that is past MAX_AGE on its clock", async (t) => {
  const { c, kept, derive } = await servedCluster(t)
  const at = Math.floor(OCT_2026.getTime() / 1000)
  // The early check's evidence is in MAX_AGE on its clock and past it on the late one's.
  const early = new Date(at * 1000)
  const late = new Date((at + 10) * 1000)
  let unblock!: () => void
  let signal!: () => void
  const gate = new Promise<void>((resolve) => (unblock = resolve))
  const ready = new Promise<void>((resolve) => (signal = resolve))
  const fresh = issuedAt(c.fetch, at + 10)
  const lateCheck = derive(async (input, init) => {
    const response = await fresh(input, init)
    if ((input as string).endsWith("/ca-evidence")) {
      signal()
      await gate
    }
    return response
  }, late)
  await ready
  await derive(issuedAt(c.fetch, at - MAX_AGE_S + 5), early)
  assert.equal(kept.evidence?.issuedAt, at - MAX_AGE_S + 5)
  unblock()
  await lateCheck
  assert.equal(kept.evidence?.issuedAt, at + 10)
})

test("kept evidence is verified again once the chain stops accepting its build", async (t) => {
  const { c, kept, derive } = await servedCluster(t)
  await derive(c.fetch)
  assert.ok(kept.evidence !== undefined)
  // Young kept evidence, but the build it was verified against is no longer accepted.
  c.add("accepted", {
    accepted: [
      {
        measurements: c.image({
          mrtd: "cd".repeat(48),
          launch_file: "workloads: {}\n",
        }),
        version: "v2.0.0",
      },
    ],
  })
  await assert.rejects(derive(c.fetch), deniedWith(/no Trust Authority build the chain accepts/))
})

test("chainFloor refuses a truncated chain with fresh evidence at an older head, a fork, or another genesis", async (t) => {
  pinClock(OCT_2026, t)
  const c = await syntheticCluster()
  c.add("nodes", {
    nodes: c.image({
      launch_file_digest: NODE_LAUNCH,
    }),
  })
  c.routes("revision 1")
  // Snapshot a frozen/truncated view at seq 2 carrying fresh /ca-evidence at seq 2.
  const snapshotResp = await c.fetch(`${PREFIX}/log?from=0`)
  const truncatedLog = (await snapshotResp.json()) as {
    entries: unknown[]
    head: { seq: number; hash: string }
  }
  assert.equal(truncatedLog.entries.length, 3)
  const truncatedFetch: typeof fetch = async (input, init) => {
    const url = (input as string).slice(PREFIX.length)
    const from = /^\/log\?from=(\d+)$/.exec(url)?.[1]
    if (from !== undefined) {
      return Response.json({
        entries: truncatedLog.entries.slice(Number(from)),
        head: truncatedLog.head,
      })
    }
    const res = await c.fetch(input, init)
    if (url === "/ca-evidence") {
      return Response.json({
        ...(await res.json()),
        head: {
          seq: 2,
          hash: c.hashes[2],
        },
        issued_at: Math.floor(Date.now() / 1000),
      })
    }
    return res
  }

  // Advance the real chain to seq 3 and capture the verified checkpoint.
  c.routes("revision 2")
  const firstClient = createPublishedClient({
    baseUrl: "https://router.test",
    taImages: c.image({}),
    operatorKeys: c.operatorPem,
    fetch: c.fetch,
    ...SYNTHETIC,
  })
  assert.equal(firstClient.chainFloor, undefined)
  const firstSession = await injectVerifiers(firstClient, c.verifiers).connect()
  assert.equal(firstSession.attestation.verdict, "verified")
  const checkpoint = firstClient.chainFloor
  assert.deepEqual(checkpoint, {
    genesis: c.hashes[0],
    seq: 3,
    hash: c.hashes[3],
  })

  // Sanity check: the truncated view has fresh, valid evidence at seq 2 so a cold
  // client without a chainFloor accepts it.
  const withoutFloor = await publishedPolicy(
    c.verifiers,
    truncatedFetch,
    PREFIX,
    parseImages(c.image({}), "t"),
    c.operatorPem,
    SYNTHETIC,
  )
  assert.deepEqual(withoutFloor.chainHead, {
    genesis: c.hashes[0],
    seq: 2,
    hash: c.hashes[2],
  })

  // A cold client seeded with the persisted chainFloor refuses the truncated
  // chain even though its evidence is fresh.
  const coldWithFloor = createPublishedClient({
    baseUrl: "https://router.test",
    taImages: c.image({}),
    operatorKeys: c.operatorPem,
    chainFloor: checkpoint,
    fetch: truncatedFetch,
    ...SYNTHETIC,
  })
  assert.deepEqual(coldWithFloor.chainFloor, checkpoint)
  await assert.rejects(
    injectVerifiers(coldWithFloor, c.verifiers).connect(),
    deniedWith(/does not reach the chain floor 3/),
  )

  // A head with a diverging hash at floor.seq is refused.
  await assert.rejects(
    publishedPolicy(
      c.verifiers,
      c.fetch,
      PREFIX,
      parseImages(c.image({}), "t"),
      c.operatorPem,
      SYNTHETIC,
      {},
      undefined,
      {
        genesis: c.hashes[0],
        seq: 3,
        hash: "ff".repeat(32),
      },
    ),
    deniedWith(/does not reach the chain floor 3/),
  )

  // A chain with a different genesis is refused even when signed by a trusted key.
  await assert.rejects(
    publishedPolicy(
      c.verifiers,
      c.fetch,
      PREFIX,
      parseImages(c.image({}), "t"),
      c.operatorPem,
      SYNTHETIC,
      {},
      undefined,
      {
        genesis: "ee".repeat(32),
        seq: 0,
        hash: "ee".repeat(32),
      },
    ),
    deniedWith(/does not match the chain floor genesis/),
  )

  // A chain at or beyond the checkpoint succeeds and advances client.chainFloor.
  c.routes("revision 3")
  const resumed = createPublishedClient({
    baseUrl: "https://router.test",
    taImages: c.image({}),
    operatorKeys: c.operatorPem,
    chainFloor: checkpoint,
    fetch: c.fetch,
    ...SYNTHETIC,
  })
  await injectVerifiers(resumed, c.verifiers).connect()
  assert.deepEqual(resumed.chainFloor, {
    genesis: c.hashes[0],
    seq: 4,
    hash: c.hashes[4],
  })
})

test("chainFloor option validation on C8sClient", async () => {
  const taImages = await read("ta-images.json")
  const operatorKeys = await read("operator-keys.pem")
  const valid = {
    genesis: "01".repeat(32),
    seq: 2,
    hash: "02".repeat(32),
  }
  assert.throws(
    () =>
      new C8sClient({
        baseUrl: PREFIX,
        meshCaPem: "pinned CA",
        chainFloor: valid,
      }),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "invalid_request" &&
      e.message.includes("chainFloor requires taImages"),
  )
  for (const bad of [
    null,
    "floor",
    [],
    {
      ...valid,
      seq: -1,
    },
    {
      ...valid,
      seq: 1.5,
    },
    {
      ...valid,
      genesis: "ZZ".repeat(32),
    },
    {
      ...valid,
      hash: "02".repeat(31),
    },
    // seq 0 must match genesis
    {
      genesis: "01".repeat(32),
      seq: 0,
      hash: "02".repeat(32),
    },
  ]) {
    assert.throws(
      () =>
        new C8sClient({
          baseUrl: PREFIX,
          taImages,
          operatorKeys,
          chainFloor: bad as never,
        }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      JSON.stringify(bad),
    )
  }
})

test("taImages carrying approver_key is refused with invalid_request", async () => {
  const doc = JSON.parse(await read("ta-images.json"))
  delete doc.measurements[0].launch_file
  delete doc.measurements[0].launch_file_digest
  doc.measurements[0].approver_key = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
  const taImagesJson = JSON.stringify(doc)
  const operatorKeys = await read("operator-keys.pem")
  const isInvalid = (e: unknown) =>
    e instanceof C8sVerifyError &&
    e.code === "invalid_request" &&
    e.message.includes("approver_key")
  assert.throws(
    () =>
      new C8sClient({
        baseUrl: PREFIX,
        taImages: taImagesJson,
        operatorKeys,
      }),
    isInvalid,
  )
  const parsed = parseImages(taImagesJson, "taImages")
  await assert.rejects(derive(await served(), (await recorded()).at, parsed), isInvalid)
})

test("published fetches omit credentials, drop referrer, and refuse redirects", async () => {
  const seen: RequestInit[] = []
  const base = await served()
  const spy: typeof fetch = (input, init) => {
    seen.push(init ?? {})
    return base(input, init)
  }
  await derive(spy, (await recorded()).at)
  assert.ok(seen.length >= 2)
  for (const init of seen) {
    assert.equal(init.redirect, "manual")
    assert.equal(init.credentials, "omit")
    assert.equal(init.referrerPolicy, "no-referrer")
  }
})

test("oversized wire strings in published documents produce bounded quoted error messages", async () => {
  const huge = "x".repeat(1 << 20)
  const { at } = await recorded()
  const f = await served((name, page) => {
    if (name !== "ca-evidence.json") {
      return page
    }
    const ev = JSON.parse(page) as Record<string, unknown>
    ev.cluster = huge
    return JSON.stringify(ev)
  })
  await assert.rejects(
    derive(f, at),
    (e: unknown) =>
      e instanceof C8sVerifyError && e.code === "published_denied" && e.message.length < 300,
  )
})
