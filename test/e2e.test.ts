import { test } from "node:test"
import assert from "node:assert/strict"
import { spawn, type ChildProcess } from "node:child_process"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { C8sClient as Client, C8sVerifyError, type C8sClientOptions } from "../src/index.js"
import { openHolder } from "../src/holder.js"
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
    const session = await client.connect()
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
