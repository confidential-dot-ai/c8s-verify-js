import { test } from "node:test"
import assert from "node:assert/strict"
import { spawn, type ChildProcess } from "node:child_process"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { C8sClient as Client, C8sVerifyError, type C8sClientOptions } from "../src/index.js"
import { openHolder } from "../src/holder.js"
import { hexToBytes } from "../src/base64.js"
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
