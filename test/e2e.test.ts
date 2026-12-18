import { test } from "node:test"
import assert from "node:assert/strict"
import { spawn, type ChildProcess } from "node:child_process"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { C8sClient as Client, C8sVerifyError, type C8sClientOptions } from "../src/index.js"
import { generateKeyPairSync, sign } from "node:crypto"

import { openHolder } from "../src/holder.js"
import { openSender } from "../src/sender.js"
import { base64UrlToBytes, bytesToBase64Url, hexToBytes } from "../src/base64.js"
import { DEMO_MEASUREMENTS, DEMO_REQUIRE_FRESHNESS, DEMO_ROUTE_DIGEST } from "../demo/config.js"
import { loadFixtures } from "./helpers.js"
import { fixtureCollateral, OCT_2026, pinClock } from "./collateral.js"

/** C8sClient with the recorded collateral of its fixture. */
class C8sClient extends Client {
  constructor(o: C8sClientOptions) {
    super({ ...fixtureCollateral(o.platform), ...o })
  }
}

pinClock(OCT_2026)

// Run from source via tsx; the repo root is one directory up (test/ -> root),
// and the mock LB server is a TypeScript source run through the tsx loader.
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")

/** Start the mock LB on an ephemeral port; resolve once it logs readiness. */
function startServer(port: number): Promise<ChildProcess> {
  const child = spawn(process.execPath, ["--import", "tsx", join(ROOT, "demo", "server.ts")], {
    env: {
      ...process.env,
      PORT: String(port),
    },
    stdio: ["ignore", "pipe", "inherit"],
  })
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => {
      child.kill()
      reject(new Error("server did not start in time"))
    }, 8000)
    child.stdout?.on("data", (d: Buffer) => {
      if (d.toString().includes("listening")) {
        clearTimeout(t)
        resolve(child)
      }
    })
    child.on("exit", (code) => reject(new Error(`server exited early (${code})`)))
  })
}

test("end-to-end: identity-bound attestation and transcript-keyed channel", async () => {
  const port = 8900 + Math.floor(Math.random() * 200)
  const server = await startServer(port)
  try {
    const { meshCaPem } = await loadFixtures()
    const client = new C8sClient({
      baseUrl: `http://localhost:${port}`,
      measurements: DEMO_MEASUREMENTS,
      requireFreshness: DEMO_REQUIRE_FRESHNESS,
      meshCaPem,
      routeDigests: [DEMO_ROUTE_DIGEST],
    })
    // Following, so the session survives the digest refusal below.
    const session = await client.connect({
      followDigests: true,
    })
    assert.equal(session.followDigests, true)
    assert.equal(session.attestation.platform, "snp")
    assert.equal(session.attestation.measurement, DEMO_MEASUREMENTS[0])
    assert.equal(session.attestation.identityBound, false) // recorded evidence
    assert.equal(session.attestation.keyAgreementContext.length, 48)
    assert.equal(session.attestation.cert.subjectCN, "lb.demo.c8s.local")
    assert.equal(session.attestation.trustClass, "specific-cluster") // meshCaPem pinned
    assert.equal(session.attestation.routeDigest, DEMO_ROUTE_DIGEST)

    const msg = "round-trip over the post-quantum channel"
    const res = await session.fetch("/v1/echo", {
      method: "POST",
      body: msg,
    })
    assert.equal(res.status, 200)
    const text = await res.text()
    assert.match(text, /over-encrypted channel/)
    assert.ok(text.includes(JSON.stringify(msg)))
    assert.equal(res.headers["content-type"], "text/plain; charset=utf-8")

    // Duplicate header fields survive the tunnel in both directions: the
    // mock echoes the request's pairs into the response.
    const dup = await session.fetch("/v1/echo", {
      method: "POST",
      headers: [
        ["cookie", "a=1"],
        ["cookie", "b=2"],
      ],
      body: "dup",
    })
    assert.deepEqual(
      dup.headersList.filter(([name]) => name === "cookie"),
      [
        ["cookie", "a=1"],
        ["cookie", "b=2"],
      ],
    )
    assert.equal(dup.headers.cookie, "a=1") // collapsed view keeps the first value

    // A request naming another route digest gets a sealed refusal carrying
    // the applied one, and the session stays usable.
    await assert.rejects(
      session.fetch("/v1/echo", {
        expect: {
          route: [new Uint8Array(32)],
        },
      }),
      (e: unknown) =>
        e instanceof C8sVerifyError &&
        e.details.sealed === true &&
        e.details.code === "route_digest_changed" &&
        Buffer.from(e.details.routeDigest as Uint8Array).toString("hex") === DEMO_ROUTE_DIGEST,
    )
    assert.equal((await session.fetch("/v1/echo")).status, 200)

    // A shared session reaches the router through a holder that ran no handshake.
    const shareable = await new C8sClient({
      baseUrl: `http://localhost:${port}`,
      measurements: DEMO_MEASUREMENTS,
      requireFreshness: DEMO_REQUIRE_FRESHNESS,
      meshCaPem,
      routeDigests: [DEMO_ROUTE_DIGEST],
    }).connect({
      shareable: true,
    })
    const holder = await openHolder(JSON.parse(JSON.stringify(shareable.share())), {
      baseUrl: `http://localhost:${port}`,
    })
    const held = await holder.fetch("/v1/echo", {
      method: "POST",
      body: "from a holder",
    })
    assert.equal(held.status, 200)
    assert.ok((await held.text()).includes(JSON.stringify("from a holder")))
    holder.close()
    assert.equal(
      (
        await shareable.fetch("/v1/echo", {
          method: "POST",
          body: "x",
        })
      ).status,
      200,
    )

    // The retired endpoint and the query selectors are explicit 400s — no
    // alias, no downgrade.
    const retired = await fetch(`http://localhost:${port}/.well-known/c8s/attestation?nonce=x`)
    assert.equal(retired.status, 400)
    const selector = await fetch(
      `http://localhost:${port}/.well-known/c8s/attest-pq?nonce=x&pq=false`,
    )
    assert.equal(selector.status, 400)

    // The client's clock stamps requests and runs the session's deadline.
    let now = Math.floor(Date.now() / 1000)
    const clocked = await new C8sClient({
      baseUrl: `http://localhost:${port}`,
      measurements: DEMO_MEASUREMENTS,
      requireFreshness: DEMO_REQUIRE_FRESHNESS,
      meshCaPem,
      routeDigests: [DEMO_ROUTE_DIGEST],
      now: () => now,
    }).connect()
    assert.equal(
      (
        await clocked.fetch("/v1/echo", {
          method: "POST",
          body: "x",
        })
      ).status,
      200,
    )
    // The mock's bundle sets session_max_age to 5 minutes.
    assert.equal(clocked.maxAgeSeconds, 300)
    now += clocked.maxAgeSeconds
    await assert.rejects(
      clocked.fetch("/v1/echo", {
        method: "POST",
        body: "x",
      }),
    )
    assert.equal(clocked.ended, "expired")
  } finally {
    server.kill()
  }
})

/** Rewrites the attest-pq request and bundle in transit, as a hostile host would. */
interface Rewrite {
  request?: (body: Record<string, unknown>) => void
  bundle?: (bundle: Record<string, unknown>) => void
}

function rewriting(rewrite: Rewrite): typeof fetch {
  return async (input, init) => {
    const url = input instanceof Request ? input.url : String(input)
    if (!url.endsWith("/attest-pq")) {
      return fetch(input, init)
    }
    const body = JSON.parse(init?.body as string) as Record<string, unknown>
    rewrite.request?.(body)
    const res = await fetch(input, {
      ...init,
      body: JSON.stringify(body),
    })
    const bundle = (await res.json()) as Record<string, unknown>
    rewrite.bundle?.(bundle)
    return Response.json(bundle, {
      status: res.status,
    })
  }
}

test("end-to-end: strict and following sessions, and a host that flips the kind", async () => {
  const port = 8900 + Math.floor(Math.random() * 200)
  const server = await startServer(port)
  try {
    const { meshCaPem } = await loadFixtures()
    const client = (rewrite: Rewrite = {}) =>
      new C8sClient({
        baseUrl: `http://localhost:${port}`,
        measurements: DEMO_MEASUREMENTS,
        requireFreshness: DEMO_REQUIRE_FRESHNESS,
        meshCaPem,
        routeDigests: [DEMO_ROUTE_DIGEST],
        fetch: rewriting(rewrite),
      })
    const sent: Record<string, unknown>[] = []
    const record: Rewrite = {
      request: (body) => void sent.push({ ...body }),
    }

    // Each kind connects, names its kind in the handshake only when following,
    // and reaches the router; a strict one refuses expected digests.
    for (const followDigests of [false, true]) {
      const session = await client(record).connect({
        followDigests,
      })
      assert.equal(session.followDigests, followDigests)
      assert.equal(sent.at(-1)!.follow_digests, followDigests ? true : undefined)
      assert.equal((await session.fetch("/v1/echo")).status, 200)
      const named = session.fetch("/v1/echo", {
        expect: {
          route: [new Uint8Array(32).fill(0x01)],
        },
      })
      await assert.rejects(
        named,
        (e: unknown) =>
          e instanceof C8sVerifyError &&
          (followDigests
            ? e.details.code === "route_digest_changed"
            : e.code === "invalid_request"),
      )
    }
    for (const followDigests of [false, true]) {
      const session = await client().connect({
        followDigests,
        shareable: true,
      })
      const holder = await openHolder(JSON.parse(JSON.stringify(session.share())), {
        baseUrl: `http://localhost:${port}`,
      })
      assert.equal(holder.followDigests, followDigests)
      assert.equal((await holder.fetch("/v1/echo")).status, 200)
    }

    // A holder told that a strict session is following names digests: the
    // router refuses the request sealed, and the session stays.
    const strict = await client().connect({
      shareable: true,
    })
    const misled = await openHolder(
      {
        ...JSON.parse(JSON.stringify(strict.share())),
        followDigests: true,
      },
      {
        baseUrl: `http://localhost:${port}`,
      },
    )
    await assert.rejects(
      misled.fetch("/v1/echo", {
        expect: {
          route: [hexToBytes(DEMO_ROUTE_DIGEST)],
        },
      }),
      (e: unknown) =>
        e instanceof C8sVerifyError &&
        e.details.sealed === true &&
        e.details.status === 400 &&
        e.details.code === "channel_error",
    )
    assert.equal((await strict.fetch("/v1/echo")).status, 200)

    // A host that flips the request's member fails the bundle check.
    const bundleCheck = (message: RegExp) => (e: unknown) =>
      e instanceof C8sVerifyError && e.code === "key_binding" && message.test(e.message)
    await assert.rejects(
      client({
        request: (body) => delete body.follow_digests,
      }).connect({
        followDigests: true,
      }),
      bundleCheck(/has no follow_digests/),
    )
    await assert.rejects(
      client({
        request: (body) => (body.follow_digests = true),
      }).connect(),
      bundleCheck(/carries follow_digests true, but the handshake asked for a strict session/),
    )
    await assert.rejects(
      client({
        bundle: (bundle) => (bundle.follow_digests = "true"),
      }).connect({
        followDigests: true,
      }),
      bundleCheck(/follow_digests is "true", want true/),
    )
    await assert.rejects(
      client({
        bundle: (bundle) => (bundle.follow_digests = false),
      }).connect(),
      bundleCheck(/carries follow_digests false/),
    )

    // One that forges the bundle as well connects, but no request authenticates.
    const forged: [Rewrite, boolean][] = [
      [
        {
          request: (body) => delete body.follow_digests,
          bundle: (bundle) => (bundle.follow_digests = true),
        },
        true,
      ],
      [
        {
          request: (body) => (body.follow_digests = true),
          bundle: (bundle) => delete bundle.follow_digests,
        },
        false,
      ],
    ]
    for (const [rewrite, followDigests] of forged) {
      const session = await client(rewrite).connect({
        followDigests,
      })
      await assert.rejects(
        session.fetch("/v1/echo"),
        (e: unknown) =>
          e instanceof C8sVerifyError &&
          e.details.sealed === false &&
          e.details.status === 400 &&
          e.details.code === "channel_error",
      )
    }
  } finally {
    server.kill()
  }
})

test("end-to-end: a router key, its record and senders", async () => {
  const port = 8900 + Math.floor(Math.random() * 200)
  const server = await startServer(port)
  const baseUrl = `http://localhost:${port}`
  // The mock stamps and checks key requests with its own clock, which the
  // file's pinned Date does not reach.
  const now = () => (performance.timeOrigin + performance.now()) / 1000
  try {
    const { meshCaPem } = await loadFixtures()
    const client = (rewrite: Rewrite = {}) =>
      new C8sClient({
        baseUrl,
        measurements: DEMO_MEASUREMENTS,
        requireFreshness: DEMO_REQUIRE_FRESHNESS,
        meshCaPem,
        routeDigests: [DEMO_ROUTE_DIGEST],
        fetch: rewriting(rewrite),
        now,
      })
    const sent: Record<string, unknown>[] = []
    const session = await client({
      request: (body) => void sent.push({ ...body }),
    }).connect({
      routerKey: true,
    })
    assert.equal(sent[0].router_key, true)
    assert.ok(session.routerKey)
    assert.equal(session.routerKey.xwingEk.length, 1216)
    // The demo leaf is unstamped, so keyRecord() refuses unless opted in.
    assert.throws(
      () => session.keyRecord(),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
    )
    const record = session.keyRecord({
      allowUnstampedRouter: true,
    })
    assert.deepEqual(record.routeDigests, [DEMO_ROUTE_DIGEST])
    assert.deepEqual(record.routerDigests, [""], "the demo leaf is unstamped")
    assert.equal(record.keyId, session.routerKey.keyId)
    assert.notEqual(record.keyId, session.sessionId)
    assert.ok(record.expiresAt - now() > 3590 && record.expiresAt - now() <= 3600)
    assert.equal(
      session.keyRecord({
        lifetimeSeconds: 60,
        allowUnstampedRouter: true,
      }).expiresAt,
      record.expiresAt - 3540,
    )
    for (const lifetimeSeconds of [0, -1, 1.5, 3601, Infinity]) {
      assert.throws(
        () =>
          session.keyRecord({
            lifetimeSeconds,
            allowUnstampedRouter: true,
          }),
        /lifetimeSeconds/,
      )
    }

    // A session without a verified route policy cannot mint a key record.
    const unverifiedRouteSession = await new C8sClient({
      baseUrl,
      measurements: DEMO_MEASUREMENTS,
      requireFreshness: DEMO_REQUIRE_FRESHNESS,
      meshCaPem,
      now,
    }).connect({
      routerKey: true,
    })
    assert.equal(unverifiedRouteSession.attestation.routePolicy, "unverified")
    assert.throws(
      () =>
        unverifiedRouteSession.keyRecord({
          allowUnstampedRouter: true,
        }),
      (e: unknown) =>
        e instanceof C8sVerifyError &&
        e.code === "invalid_request" &&
        e.message.includes("verified route policy"),
    )
    unverifiedRouteSession.close()

    // Two senders from one record, and the session, against the same router.
    const stored = JSON.parse(JSON.stringify(record)) as unknown
    assert.throws(
      () => openSender(stored, { baseUrl, now }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
    )
    const [a, b] = [
      openSender(stored, {
        baseUrl,
        now,
        allowUnstampedRouter: true,
      }),
      openSender(stored, {
        baseUrl,
        now,
        allowUnstampedRouter: true,
      }),
    ]
    const res = await a.fetch("/v1/echo", {
      method: "POST",
      body: "sealed to the key",
    })
    assert.equal(res.status, 200)
    assert.ok((await res.text()).includes(JSON.stringify("sealed to the key")))
    const stream = await b.fetch("/v1/stream")
    assert.equal(stream.headers["content-type"], "text/event-stream")
    assert.equal((await stream.text()).split("\n\n").length, 4)
    assert.equal((await session.fetch("/v1/echo")).status, 200)

    // The same sealed bytes twice: the router runs them once.
    const prepared = await a.prepare("/v1/echo", {
      method: "POST",
      body: "once",
    })
    const sentOnce = await prepared.send()
    await sentOnce.bytes()
    await assert.rejects(prepared.send(), /answered/)

    // A record whose digests the router does not apply is refused sealed, and
    // the sender stays live.
    const refusedWith = (code: string) => (e: unknown) =>
      e instanceof C8sVerifyError && e.details.sealed === true && e.details.code === code
    await assert.rejects(
      openSender(
        {
          ...record,
          routeDigests: ["01".repeat(32)],
        },
        {
          baseUrl,
          now,
          allowUnstampedRouter: true,
        },
      ).fetch("/v1/echo"),
      refusedWith("route_digest_changed"),
    )
    const otherRouter = openSender(
      {
        ...record,
        routerDigests: ["02".repeat(32)],
      },
      { baseUrl, now },
    )
    await assert.rejects(
      otherRouter.fetch("/v1/echo"),
      (e: unknown) =>
        refusedWith("router_digest_changed")(e) &&
        typeof (e as C8sVerifyError).details.taCertPem === "string",
    )
    assert.equal(otherRouter.ended, undefined)

    // A record with a flipped key: nothing authenticates at the router. The
    // flipped byte is in the ML-KEM seed, so the key still encapsulates.
    const ek = base64UrlToBytes(record.xwingEk)
    ek[1152] ^= 1
    await assert.rejects(
      openSender(
        {
          ...record,
          xwingEk: bytesToBase64Url(ek),
        },
        {
          baseUrl,
          now,
          allowUnstampedRouter: true,
        },
      ).fetch("/v1/echo"),
      (e: unknown) =>
        e instanceof C8sVerifyError &&
        e.details.sealed === false &&
        e.details.status === 400 &&
        e.details.code === "channel_error",
    )

    // A session that did not ask has no key, even when a host adds the member.
    const unasked = await client({
      request: (body) => (body.router_key = true),
    }).connect()
    assert.equal(unasked.routerKey, undefined)
    assert.throws(() => unasked.keyRecord(), /connect with \{ routerKey: true \}/)

    // A host that removes the member, or forges the key or its proof, fails the handshake.
    const keyBinding = (message: RegExp) => (e: unknown) =>
      e instanceof C8sVerifyError && e.code === "key_binding" && message.test(e.message)
    await assert.rejects(
      client({
        request: (body) => delete body.router_key,
      }).connect({
        routerKey: true,
      }),
      keyBinding(/has no router_key/),
    )
    let earlier: Record<string, unknown> | undefined
    await client({
      bundle: (bundle) => void (earlier = bundle.router_key as Record<string, unknown>),
    }).connect({
      routerKey: true,
    })
    const stranger = generateKeyPairSync("ec", {
      namedCurve: "P-256",
    }).privateKey
    const forged: [string, (key: Record<string, unknown>) => void][] = [
      ["a proof over another transcript", (key) => (key.proof = earlier!.proof)],
      [
        "another key",
        (key) => {
          const flipped = base64UrlToBytes(key.xwing_ek as string)
          flipped[1] ^= 1
          key.xwing_ek = bytesToBase64Url(flipped)
        },
      ],
      ["another key ID", (key) => (key.key_id = bytesToBase64Url(new Uint8Array(16)))],
      [
        "a proof by another key",
        (key) =>
          (key.proof = bytesToBase64Url(
            sign("sha384", new Uint8Array(48), {
              key: stranger,
              dsaEncoding: "der",
            }),
          )),
      ],
    ]
    for (const [name, forge] of forged) {
      await assert.rejects(
        client({
          bundle: (bundle) => forge(bundle.router_key as Record<string, unknown>),
        }).connect({
          routerKey: true,
        }),
        keyBinding(/router key proof does not verify with the mesh leaf/),
        name,
      )
    }

    // A bundle that shows another leaf once the handshake verified one fails.
    class Shifting extends C8sClient {
      reads = 0
      shiftAfter = Infinity
      override async fetchAttestation<K extends { readonly ek: Uint8Array }>(
        nonce: Uint8Array,
        keyPair: K,
        followDigests?: boolean,
        routerKey?: boolean,
      ) {
        const bundle = await super.fetchAttestation(nonce, keyPair, followDigests, routerKey)
        const pem = bundle.ta_cert_pem
        const ca = pem.slice(pem.indexOf("-----BEGIN", 1))
        Object.defineProperty(bundle, "ta_cert_pem", {
          enumerable: true,
          get: () => (++this.reads > this.shiftAfter ? ca : pem),
        })
        return bundle
      }
    }
    const shiftingClient = () =>
      new Shifting({
        baseUrl,
        measurements: DEMO_MEASUREMENTS,
        requireFreshness: DEMO_REQUIRE_FRESHNESS,
        meshCaPem,
        routeDigests: [DEMO_ROUTE_DIGEST],
        now,
      })
    const counting = shiftingClient()
    await counting.connect({
      routerKey: true,
    })
    const shifted = shiftingClient()
    // The router key's check reads the leaf last.
    shifted.shiftAfter = counting.reads - 1
    await assert.rejects(
      shifted.connect({
        routerKey: true,
      }),
      keyBinding(/not the one the handshake verified/),
    )
    for (const [name, value] of [
      [
        "a short key",
        {
          ...earlier,
          xwing_ek: bytesToBase64Url(new Uint8Array(1215)),
        },
      ],
      [
        "a padded key ID",
        {
          ...earlier,
          key_id: `${earlier!.key_id as string}==`,
        },
      ],
      [
        "no proof",
        {
          ...earlier,
          proof: undefined,
        },
      ],
      ["a string", "key"],
    ] as const) {
      await assert.rejects(
        client({
          bundle: (bundle) => (bundle.router_key = value),
        }).connect({
          routerKey: true,
        }),
        keyBinding(/router_key/),
        name,
      )
    }

    // The router refuses every other type of the request member before any key work.
    for (const value of ["true", null, 1, {}]) {
      const answer = await fetch(`${baseUrl}/.well-known/c8s/attest-pq`, {
        method: "POST",
        body: JSON.stringify({
          nonce: bytesToBase64Url(new Uint8Array(32)),
          xwing_ek: bytesToBase64Url(new Uint8Array(1216)),
          router_key: value,
        }),
      })
      assert.equal(answer.status, 400, JSON.stringify(value))
      assert.match(((await answer.json()) as { message: string }).message, /router_key/)
    }
  } finally {
    server.kill()
  }
})
