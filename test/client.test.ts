// C8sClient request-shaping tests with an injected fetch — no server needed.

import { test } from "node:test"
import assert from "node:assert/strict"

import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import {
  C8sClient as Client,
  Session,
  requireVerified,
  type C8sClientOptions,
} from "../src/index.js"
import { C8sVerifyError } from "../src/errors.js"
import { generateNonce } from "../src/nonce.js"
import { deriveSession, generateXWingKeyPair } from "../src/keyagreement.js"
import { cborDecode, cborEncode } from "../src/cbor.js"
import { TunnelServer } from "../src/tunnel-server.js"
import { injectVerifiers, type AttestationResult, type Verifiers } from "../src/verify.js"
import { extendRegister } from "../src/rtmr3.js"
import { base64UrlToBytes, bytesToBase64Url, bytesToHex, hexToBytes } from "../src/base64.js"
import type { XWingKeyPair } from "../src/keyagreement.js"
import { buildBundle, loadFixtures, quoting } from "./helpers.js"
import { fixtureCollateral, OCT_2026, pinClock } from "./collateral.js"

/** C8sClient with the recorded collateral of its fixture. */
class C8sClient extends Client {
  constructor(o: C8sClientOptions) {
    super({ ...fixtureCollateral(o.platform), ...o })
  }
}

pinClock(OCT_2026)

/** A fetch stub that records request URLs and returns an empty JSON body. */
function captureFetch(urls: string[]): typeof fetch {
  return (input: RequestInfo | URL) => {
    urls.push(input instanceof Request ? input.url : String(input))
    return Promise.resolve(
      new Response("{}", {
        status: 200,
        headers: {
          "content-type": "application/json",
        },
      }),
    )
  }
}

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "fixtures")
const readAllowlist = () => readFile(join(FIXTURES, "ta-allowlist.json"))

test("fetchAttestation POSTs attest-pq with only nonce and xwing_ek — no negotiation", async () => {
  const urls: string[] = []
  const client = new C8sClient({
    baseUrl: "http://lb.test",
    measurements: ["measurement"],
    meshCaPem: "pinned CA",
    fetch: captureFetch(urls),
  })
  const keyPair = await generateXWingKeyPair()
  await client.fetchAttestation(generateNonce(), keyPair)
  const url = new URL(urls[0])
  assert.equal(url.pathname, "/.well-known/c8s/attest-pq")
  // The challenge travels in the body, not the query — no negotiation surface.
  assert.deepEqual([...url.searchParams.keys()], [])
})

test("fetchAttestation sends the encapsulation key of any key pair that carries one", async () => {
  const sent: string[] = []
  const client = new C8sClient({
    baseUrl: "http://lb.test",
    measurements: ["measurement"],
    meshCaPem: "pinned CA",
    fetch: (_input, init) => {
      sent.push(JSON.parse(init?.body as string).xwing_ek)
      return Promise.resolve(Response.json({}))
    },
  })
  const nonce = generateNonce()
  const ek = new Uint8Array(1216).fill(7)
  await client.fetchAttestation(nonce, { ek })
  await client.fetchAttestation(nonce, {
    ek,
    mlkemPriv: {} as CryptoKey,
    x25519Priv: {} as CryptoKey,
  })
  assert.deepEqual(sent, [bytesToBase64Url(ek), bytesToBase64Url(ek)])
  // @ts-expect-error The encapsulation key is required.
  await assert.rejects(client.fetchAttestation(nonce, {}))
})

test("fetchAttestation asks for a following session only when told to", async () => {
  const bodies: Record<string, unknown>[] = []
  const client = new C8sClient({
    baseUrl: "http://lb.test",
    measurements: ["measurement"],
    meshCaPem: "pinned CA",
    fetch: (_input, init) => {
      bodies.push(JSON.parse(init?.body as string))
      return Promise.resolve(Response.json({}))
    },
  })
  const ek = new Uint8Array(1216).fill(7)
  await client.fetchAttestation(generateNonce(), { ek })
  await client.fetchAttestation(generateNonce(), { ek }, false)
  await client.fetchAttestation(generateNonce(), { ek }, true)
  assert.deepEqual(
    bodies.map((body) => Object.keys(body)),
    [
      ["nonce", "xwing_ek"],
      ["nonce", "xwing_ek"],
      ["nonce", "xwing_ek", "follow_digests"],
    ],
  )
  assert.equal(bodies[2].follow_digests, true)
})

test("connect zeroes its secret key when the attestation fails", async () => {
  const sentKeyPairs: XWingKeyPair[] = []
  class RecordingClient extends C8sClient {
    override fetchAttestation<K extends { readonly ek: Uint8Array }>(
      nonce: Uint8Array,
      keyPair: K,
    ) {
      sentKeyPairs.push(keyPair as unknown as XWingKeyPair)
      return super.fetchAttestation(nonce, keyPair)
    }
  }
  const client = new RecordingClient({
    baseUrl: "http://lb.test",
    measurements: ["measurement"],
    meshCaPem: "pinned CA",
    fetch: () =>
      Promise.resolve(
        new Response(null, {
          status: 503,
        }),
      ),
  })
  await assert.rejects(
    client.connect(),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "verification_failed",
  )
  assert.equal(sentKeyPairs.length, 1)
  assert.deepEqual(sentKeyPairs[0].secretKey, new Uint8Array(32))
})

// ---------------------------------------------------------------------------
// Anchor rules: meshCaPem (specific-cluster) OR allowlist (deployment-class)
// ---------------------------------------------------------------------------

test("requires an anchor: neither meshCaPem nor allowlist is refused", () => {
  assert.throws(
    () =>
      new C8sClient({
        baseUrl: "http://lb.test",
        measurements: ["m"],
        fetch: captureFetch([]),
      }),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "invalid_request" &&
      e.message.includes("requires an anchor"),
  )
})

test("a meshCaPem that is empty or not a string is refused, even beside an allowlist", () => {
  for (const meshCaPem of ["", "  \n", new Uint8Array(1)]) {
    assert.throws(
      () =>
        new C8sClient({
          baseUrl: "http://lb.test",
          measurements: ["m"],
          meshCaPem: meshCaPem as string,
          allowlist: "{}",
          fetch: captureFetch([]),
        }),
      (e: unknown) =>
        e instanceof C8sVerifyError &&
        e.code === "invalid_request" &&
        e.message.includes("meshCaPem"),
    )
  }
})

test("an empty allowlist is no anchor", () => {
  for (const allowlist of ["", new Uint8Array(0)]) {
    assert.throws(
      () =>
        new C8sClient({
          baseUrl: "http://lb.test",
          measurements: ["m"],
          allowlist,
          fetch: captureFetch([]),
        }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
    )
  }
})

test("an allowlist alone anchors a deployment-class client", async () => {
  const client = new C8sClient({
    baseUrl: "http://lb.test",
    measurements: ["m"],
    allowlist: new Uint8Array(await readAllowlist()),
    fetch: captureFetch([]),
  })
  assert.equal(client.policy.meshCaPem, undefined)
  assert.ok(client.policy.allowlist)
})

test("C8sClient refuses requireFreshness:false even with a pinned mesh CA", async () => {
  for (const extra of [
    {
      allowlist: new Uint8Array(await readAllowlist()),
    },
    {
      meshCaPem: "pinned CA",
    },
  ]) {
    assert.throws(
      () =>
        new C8sClient({
          baseUrl: "http://lb.test",
          measurements: ["m"],
          requireFreshness: false,
          fetch: captureFetch([]),
          ...extra,
        }),
      (e: unknown) =>
        e instanceof C8sVerifyError &&
        e.code === "invalid_request" &&
        e.message.includes("requireFreshness:false is not allowed on C8sClient"),
    )
  }
})

// A collateral policy the verifier could not enforce surfaces at
// construction, not at the first connection.
test("the constructor refuses a collateral policy it could not enforce", () => {
  const base = {
    baseUrl: "http://lb.test",
    meshCaPem: "pinned CA",
    fetch: captureFetch([]),
  }
  const { snpCrl } = fixtureCollateral("snp")
  const { tdxCollateral } = fixtureCollateral("tdx")
  const cases: { name: string; options: Partial<C8sClientOptions> }[] = [
    {
      name: "snpCrl on TDX",
      options: {
        platform: "tdx",
        snpCrl,
      },
    },
    {
      name: "snpVlekCrl on TDX",
      options: {
        platform: "tdx",
        snpVlekCrl: snpCrl,
      },
    },
    {
      name: "tdxCollateral on SNP",
      options: {
        platform: "snp",
        tdxCollateral,
      },
    },
    {
      name: "empty tdxTcbStatuses",
      options: {
        platform: "tdx",
        tdxTcbStatuses: [],
      },
    },
    {
      name: "minTcb out of range",
      options: {
        minTcb: {
          bootloader: 256,
          tee: 0,
          snp: 0,
          microcode: 0,
        },
      },
    },
    {
      name: "a platform that is not a string",
      options: {
        platform: 5 as never,
      },
    },
    {
      name: "a platform that is not a string, beside a register pin",
      options: {
        platform: 5 as never,
        expectedRtmr3: "00".repeat(48),
      },
    },
    {
      name: "minTcb on TDX",
      options: {
        platform: "tdx",
        minTcb: {
          bootloader: 0,
          tee: 0,
          snp: 0,
          microcode: 0,
        },
      },
    },
  ]
  for (const c of cases) {
    assert.throws(
      () => new Client({ ...base, ...c.options }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      c.name,
    )
  }
  assert.ok(new Client({ ...base, snpCrl }))
})

test("both anchors together are accepted", async () => {
  const client = new C8sClient({
    baseUrl: "http://lb.test",
    measurements: ["m"],
    meshCaPem: "pinned CA",
    allowlist: new Uint8Array(await readAllowlist()),
    fetch: captureFetch([]),
  })
  assert.equal(client.policy.meshCaPem, "pinned CA")
  assert.ok(client.policy.allowlist)
})

test("workloadName passes through to the verification policy", () => {
  const client = new C8sClient({
    baseUrl: "http://lb.test",
    measurements: ["m"],
    meshCaPem: "pinned CA",
    workloadName: "sglang-dev",
    fetch: captureFetch([]),
  })
  assert.equal(client.policy.workloadName, "sglang-dev")
})

test("generation passes through to the verification policy", () => {
  const client = new C8sClient({
    baseUrl: "http://lb.test",
    measurements: ["m"],
    meshCaPem: "pinned CA",
    generation: "genoa",
    fetch: captureFetch([]),
  })
  assert.equal(client.policy.generation, "genoa")
})

test("tdxImage passes through to the verification policy", () => {
  const tdxImage = {
    mrtd: "1a".repeat(48),
    rtmr1: "2b".repeat(48),
    rtmr2: "3c".repeat(48),
  }
  const client = new C8sClient({
    baseUrl: "http://lb.test",
    measurements: ["m"],
    platform: "tdx",
    meshCaPem: "pinned CA",
    tdxImage,
    fetch: captureFetch([]),
  })
  assert.deepEqual(client.policy.tdxImage, tdxImage)
})

// ---------------------------------------------------------------------------
// Session.fetch: the router routes by the sealed Host and an origin-form path
// ---------------------------------------------------------------------------

interface SentEnvelope {
  method: string
  path: string
  headers: [string, string][]
}

/**
 * A Session against `baseUrl` whose tunnel stub opens each sealed request,
 * records its envelope, and seals an empty 200 back.
 */
async function tunnelSession(
  baseUrl: string,
  sent: SentEnvelope[],
  clock: { now?: () => number; establishedAt?: number } = {},
): Promise<Session> {
  const sessionId = new Uint8Array(16).fill(0x0f)
  const { requestSecret, exporter } = await deriveSession(
    new Uint8Array(32).fill(0x07),
    new Uint8Array(48).fill(0x33),
  )
  const server = new TunnelServer(sessionId, requestSecret)
  const stub = async (_input: RequestInfo | URL, init?: RequestInit) => {
    const opened = await server.openRequest(init?.body as Uint8Array)
    sent.push(cborDecode(opened.plaintext) as unknown as SentEnvelope)
    const writer = await server.respond(opened)
    return new Response(
      await writer.head(
        cborEncode({
          status: 200,
        }),
        true,
      ),
      {
        status: 200,
      },
    )
  }
  return new Session({
    baseUrl,
    prefix: "/.well-known/c8s",
    fetch: stub,
    sessionId,
    requestSecret,
    exporter,
    attestation: {} as AttestationResult,
    ...clock,
  })
}

test("a session erases its secret 5 hours after the handshake, and on close", async () => {
  let now = 1_000_000
  const sent: SentEnvelope[] = []
  const session = await tunnelSession("https://lb.test", sent, {
    now: () => now,
    establishedAt: now,
  })
  now += 5 * 60 * 60 - 1
  await session.fetch("/")
  assert.equal(session.ended, undefined)
  now += 1
  await assert.rejects(
    () => session.fetch("/"),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "channel_error",
  )
  assert.equal(session.ended, "expired")
  assert.equal(sent.length, 1)

  const closed = await tunnelSession("https://lb.test", sent)
  closed.close()
  assert.equal(closed.ended, "closed")
  await assert.rejects(() => closed.fetch("/"))
  assert.equal(sent.length, 1)
})

test("a prepared request sends under its prepare() signal unless send() names one", async () => {
  const { requestSecret, exporter } = await deriveSession(
    new Uint8Array(32).fill(0x07),
    new Uint8Array(48).fill(0x33),
  )
  const signals: (AbortSignal | null | undefined)[] = []
  const untilAborted = (_input: RequestInfo | URL, init?: RequestInit) => {
    const signal = init?.signal
    signals.push(signal)
    return new Promise<Response>((_resolve, reject) => {
      if (!signal) {
        reject(new Error("sent without a signal"))
        return
      }
      signal.addEventListener("abort", () => reject(signal.reason as Error))
    })
  }
  const session = new Session({
    baseUrl: "https://lb.test",
    prefix: "/.well-known/c8s",
    fetch: untilAborted,
    sessionId: new Uint8Array(16).fill(0x0f),
    requestSecret,
    exporter,
    attestation: {} as AttestationResult,
  })
  const prepared = new AbortController()
  const other = new AbortController()
  const request = await session.prepare("/", {
    signal: prepared.signal,
  })

  const sent = request.send()
  prepared.abort(new Error("prepared"))
  await assert.rejects(sent, /prepared/)
  const overridden = request.send({
    signal: other.signal,
  })
  other.abort(new Error("other"))
  await assert.rejects(overridden, /other/)
  assert.deepEqual(signals, [prepared.signal, other.signal])
})

const hosts = (envelope: SentEnvelope) =>
  envelope.headers.filter(([name]) => name.toLowerCase() === "host").map(([, value]) => value)

test("fetch seals Host from the base URL when the caller sends none", async () => {
  const cases = [
    {
      baseUrl: "https://lb.test",
      want: "lb.test",
    },
    {
      baseUrl: "https://lb.test:443",
      want: "lb.test",
    },
    {
      baseUrl: "https://lb.test:8443",
      want: "lb.test:8443",
    },
    {
      baseUrl: "http://lb.test:80",
      want: "lb.test",
    },
    {
      baseUrl: "http://[::1]:8080",
      want: "[::1]:8080",
    },
  ]
  for (const { baseUrl, want } of cases) {
    const sent: SentEnvelope[] = []
    const session = await tunnelSession(baseUrl, sent)
    await session.fetch("/v1/chat", {
      headers: {
        accept: "text/plain",
      },
    })
    assert.deepEqual(hosts(sent[0]), [want], baseUrl)
  }
})

test("fetch keeps a caller Host of any case and adds none", async () => {
  for (const headers of [
    {
      HOST: "api.test",
    },
    [["host", "api.test"]] as [string, string][],
  ]) {
    const sent: SentEnvelope[] = []
    const session = await tunnelSession("https://lb.test", sent)
    await session.fetch("/", { headers })
    assert.deepEqual(hosts(sent[0]), ["api.test"])
  }
})

test("fetch refuses an empty Host and an Upgrade before sealing", async () => {
  const sent: SentEnvelope[] = []
  const session = await tunnelSession("https://lb.test", sent)
  const cases: Record<string, string>[] = [
    {
      Host: "",
    },
    {
      host: "  ",
    },
    {
      Upgrade: "websocket",
    },
  ]
  for (const headers of cases) {
    await assert.rejects(
      () => session.fetch("/", { headers }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      JSON.stringify(headers),
    )
  }
  assert.equal(sent.length, 0)
})

test("fetch refuses headers that are neither a record nor pairs before sealing", async () => {
  const sent: SentEnvelope[] = []
  const session = await tunnelSession("https://lb.test", sent)
  const cases: unknown[] = [
    new Headers({
      authorization: "Bearer t",
    }),
    new Map([["authorization", "Bearer t"]]),
    "authorization: Bearer t",
  ]
  for (const headers of cases) {
    await assert.rejects(
      // An untyped caller: the type admits only a record or pairs.
      () => session.fetch("/", { headers } as Parameters<typeof session.fetch>[1]),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      String(headers),
    )
  }
  assert.equal(sent.length, 0)
})

test("fetch refuses more than one Host before sealing", async () => {
  const sent: SentEnvelope[] = []
  const session = await tunnelSession("https://lb.test", sent)
  await assert.rejects(
    () =>
      session.fetch("/", {
        headers: [
          ["Host", "a.test"],
          ["host", "b.test"],
        ],
      }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
  assert.equal(sent.length, 0)
})

test("fetch refuses a path that is not in origin form before sealing", async () => {
  const sent: SentEnvelope[] = []
  const session = await tunnelSession("https://lb.test", sent)
  for (const path of ["", "v1/chat", "https://other.test/v1", "*"]) {
    await assert.rejects(
      () => session.fetch(path),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      path,
    )
  }
  assert.equal(sent.length, 0)
})

test("a base URL with no host to resolve against is refused at construction", () => {
  for (const baseUrl of ["/lb", "/", "localhost:8080", "lb.test:8443", "file:///x"]) {
    assert.throws(
      () =>
        new C8sClient({
          baseUrl,
          measurements: ["m"],
          meshCaPem: "pinned CA",
          fetch: captureFetch([]),
        }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      baseUrl,
    )
  }
})

test("routeDigests are validated at construction and reach the policy", () => {
  const options = {
    baseUrl: "http://lb.test",
    measurements: ["m"],
    meshCaPem: "pinned CA",
    fetch: captureFetch([]),
  }
  const pins = ["ab".repeat(32), "cd".repeat(32)]
  assert.deepEqual(
    new C8sClient({
      ...options,
      routeDigests: pins,
    }).policy.routeDigests,
    pins,
  )
  for (const routeDigests of [[], ["AB".repeat(32)], ["ab".repeat(31)]]) {
    assert.throws(
      () => new C8sClient({ ...options, routeDigests }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      JSON.stringify(routeDigests),
    )
  }
})

// ---------------------------------------------------------------------------
// The c8s verify pins: validated at construction, judged at connect
// ---------------------------------------------------------------------------

const TDX_IMAGE = {
  mrtd: "9309eaae9c151e766de0f97b1d1aaeb76b8c8c366080803943fb566521c8f0cf00a142d8b7b0683ed1d42c5a27198ba1",
  rtmr1:
    "e0aaa1f273b80e1e4e5032b789f34fc3f78c88719717b266cb3152aa4bc6490f13fe3a9cea8e00b48a3719074e06c05a",
  rtmr2:
    "15d4452b636e411b9c85a9fdb8b9c75b8ac7abb7eafe846aed987495a8b44b3b22a9681521961b382bdfe170efc4adeb",
}
const TDX_RTMR3 =
  "21df104d732e863ffd57be4311de7ac2721b29550bc482ec1d2e85d572bfcb9c669b7f498d5910f9ba5a795209f215a6"
const MEASURED = "sha256:" + "1".repeat(64)

test("the c8s verify pins are validated at construction", () => {
  const options = {
    baseUrl: "http://lb.test",
    meshCaPem: "pinned CA",
    platform: "tdx",
    tdxImage: TDX_IMAGE,
    fetch: captureFetch([]),
  }
  const cases: { name: string; opts: Partial<ConstructorParameters<typeof C8sClient>[0]> }[] = [
    {
      name: "rtmrs off TDX",
      opts: {
        platform: "snp",
        rtmrs: {
          3: TDX_RTMR3,
        },
      },
    },
    {
      name: "two RTMR[3] pins",
      opts: {
        expectedRtmr3: TDX_RTMR3,
        rtmrs: {
          3: TDX_RTMR3,
        },
      },
    },
    {
      name: "pinPolicies without RTMR[3]",
      opts: {
        pinPolicies: [MEASURED],
      },
    },
    {
      name: "bad initDataHash",
      opts: {
        initDataHash: "00",
      },
    },
    {
      name: "bad sandboxId",
      opts: {
        sandboxId: "a/b",
      },
    },
    {
      name: "rtmr3Binding beside another RTMR[3] pin",
      opts: {
        expectedRtmr3: TDX_RTMR3,
        rtmr3Binding: {
          anchor: "pem",
        },
      },
    },
    {
      name: "rtmr3Binding without an anchor",
      opts: {
        rtmr3Binding: {
          extends: [MEASURED],
        },
      },
    },
    {
      name: "rtmr3Binding without tdxImage",
      opts: {
        tdxImage: undefined,
        measurements: [TDX_IMAGE.mrtd],
        rtmr3Binding: {
          anchor: "pem",
        },
      },
    },
    {
      name: "hostDataBinding off SNP",
      opts: {
        hostDataBinding: {
          anchor: "pem",
        },
      },
    },
    {
      name: "sandboxId without meshCaPem",
      opts: {
        meshCaPem: undefined,
        allowlist: "{}",
        sandboxId: "abc",
      },
    },
  ]
  for (const c of cases) {
    assert.throws(
      () => new C8sClient({ ...options, ...c.opts }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      c.name,
    )
  }
})

/** The fixture TD's quote, reporting RTMR[3] as the pinned seed extended by MEASURED. */
const measuring: Verifiers = quoting({
  rtmr3: () => bytesToHex(extendRegister(hexToBytes(TDX_RTMR3), MEASURED)),
})

function measuringClient(opts: C8sClientOptions): C8sClient {
  return injectVerifiers(new C8sClient(opts), measuring)
}

/** A node that measures one policy, answering attest-pq for the request's nonce and key. */
const measuringNode: typeof fetch = async (_input, init) => {
  const { nonce, xwing_ek } = JSON.parse(init?.body as string)
  const { evidence } = JSON.parse(
    await readFile(join(FIXTURES, "c8s-verify-v1", "tdx-bundle.json"), "utf8"),
  )
  const built = await buildBundle(base64UrlToBytes(nonce), {
    evidence,
    platform: "tdx",
    clientKeyPair: {
      ek: base64UrlToBytes(xwing_ek),
    } as XWingKeyPair,
  })
  return Response.json({
    ...built.bundle,
    measured_policies: [MEASURED],
  })
}

test("connect refuses a partial verdict unless allowPartial is set", async () => {
  const { meshCaPem } = await loadFixtures()
  const options = {
    baseUrl: "http://lb.test",
    meshCaPem,
    platform: "tdx",
    tdxImage: TDX_IMAGE,
    expectedRtmr3: TDX_RTMR3,
    fetch: measuringNode,
  }
  await assert.rejects(
    measuringClient(options).connect(),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "policy_history_unproven",
  )
  const session = await measuringClient({
    ...options,
    allowPartial: true,
  }).connect()
  assert.equal(session.attestation.verdict, "partial")
  assert.deepEqual(session.attestation.measuredPolicies, [MEASURED])
  assert.throws(
    () => requireVerified(session.attestation),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "policy_history_unproven",
  )
})

test("connect fails closed on a policy rejection and carries its failures", async () => {
  const { meshCaPem } = await loadFixtures()
  const client = new C8sClient({
    baseUrl: "http://lb.test",
    meshCaPem,
    platform: "tdx",
    tdxImage: TDX_IMAGE,
    // The fixture's TCB is UpToDate, and its report_data binds no live session.
    tdxTcbStatuses: ["OutOfDate"],
    fetch: measuringNode,
  })
  await assert.rejects(
    client.connect(),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "tcb_denied" &&
      (e.details.failures as string[]).includes("tcb_status_accepted") &&
      (e.details.failures as string[]).includes("report_data_match") &&
      (e.details.result as { passed: boolean }).passed === false,
  )
})

test("Session hides shareableSecret from serialization and zeroes exporter on close", async () => {
  const secret = new Uint8Array(32).fill(0x5a)
  const exporter = new Uint8Array(32).fill(0xa5)
  const derived = await deriveSession(
    new Uint8Array(32).fill(0x11),
    new Uint8Array(48).fill(0x22),
    true,
  )
  const session = new Session({
    baseUrl: "https://lb.test",
    prefix: "/.well-known/c8s",
    fetch: captureFetch([]),
    sessionId: new Uint8Array(16).fill(0x33),
    requestSecret: derived.requestSecret,
    exporter,
    attestation: {} as AttestationResult,
    shareableSecret: secret,
  })
  // shareableSecret must not be an enumerable field, and JSON.stringify must emit only sessionId.
  assert.ok(!Object.keys(session).includes("shareableSecret"))
  assert.deepEqual(JSON.parse(JSON.stringify(session)), {
    sessionId: session.sessionId,
  })
  assert.ok(!JSON.stringify(session).includes(bytesToBase64Url(secret)))
  assert.ok(session.exporter.some((b) => b !== 0))

  session.close()
  assert.ok(secret.every((b) => b === 0))
  assert.ok(session.exporter.every((b) => b === 0))
})

test("library fetches set redirect manual, credentials omit, referrerPolicy no-referrer, and refuse 302", async () => {
  const { meshCaPem } = await loadFixtures()
  const inits: Record<string, RequestInit> = {}
  const redirect302: typeof fetch = (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input))
    inits[url.pathname] = init ?? {}
    return Promise.resolve(
      new Response("", {
        status: 302,
        headers: {
          location: "https://evil.example/",
        },
      }),
    )
  }

  const client = new C8sClient({
    baseUrl: "https://lb.test",
    measurements: ["m"],
    meshCaPem,
    fetch: redirect302,
  })
  const keyPair = await generateXWingKeyPair()
  await assert.rejects(
    client.fetchAttestation(generateNonce(), keyPair),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "verification_failed",
  )
  await assert.rejects(
    client.fetchAttestLB(generateNonce()),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "verification_failed",
  )

  const derived = await deriveSession(new Uint8Array(32).fill(0x11), new Uint8Array(48).fill(0x22))
  const session = new Session({
    baseUrl: "https://lb.test",
    prefix: "/.well-known/c8s",
    fetch: redirect302,
    sessionId: new Uint8Array(16).fill(0x33),
    requestSecret: derived.requestSecret,
    exporter: derived.exporter,
    attestation: {} as AttestationResult,
  })
  await assert.rejects(
    session.fetch("/v1/chat"),
    (e: unknown) =>
      e instanceof C8sVerifyError && e.code === "channel_error" && e.details.status === 302,
  )

  for (const path of [
    "/.well-known/c8s/attest-pq",
    "/.well-known/c8s/attest-lb",
    "/.well-known/c8s/tunnel",
  ]) {
    assert.equal(inits[path]?.redirect, "manual", path)
    assert.equal(inits[path]?.credentials, "omit", path)
    assert.equal(inits[path]?.referrerPolicy, "no-referrer", path)
  }

  // Oversized invalid request path produces a bounded error message.
  await assert.rejects(
    session.fetch("x".repeat(1 << 20)),
    (e: unknown) =>
      e instanceof C8sVerifyError && e.code === "invalid_request" && e.message.length < 300,
  )
})
