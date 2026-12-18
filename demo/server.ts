// Mock C8s Load Balancer for the demo. Implements the attest-pq protocol
// (bundle version c8s/attest-pq/v1, see ../PROTOCOL.md) so the browser library
// can run the full flow offline.
//
// TEST/DEMO ONLY. It mirrors c8s's own test/mock-ta: it serves REAL recorded
// SNP hardware evidence (verified for real by the WASM verifier) but does not run
// inside a TEE, so it cannot bind a live key exchange into a fresh hardware report.
// Everything else — the X-Wing key exchange, the mesh identity proof, and the
// AES-256-GCM tunnel with its replay window and streamed responses — is real. Because the recorded report_data
// can never match a fresh transcript, the demo explicitly disables freshness.

import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join, normalize, extname } from "node:path"
import { Buffer } from "node:buffer"

import { deriveSession, xwingEncapsulate, XWING_EK_BYTES } from "../src/keyagreement.js"
import { MAX_REQUEST_BYTES } from "../src/tunnel.js"
import { RouterKeyServer, TunnelServer, type ResponseWriter } from "../src/tunnel-server.js"
import type { TunnelRequestEnvelope } from "../src/envelope.js"
import { cborEncode, type CborValue } from "../src/cbor.js"
import {
  bytesToBase64Url,
  base64UrlToBytes,
  hexToBytes,
  utf8ToBytes,
  bytesToUtf8,
} from "../src/base64.js"
import { decodePEM } from "../src/pem.js"
import { NONCE_BYTES } from "../src/nonce.js"
import { mintIdentityProof, mintRouterKey } from "../test/mint-identity.js"
import { DEMO_RECORDED_CRL, DEMO_ROUTE_DIGEST, DEMO_SNP_CRL } from "./config.js"

const __dirname = dirname(fileURLToPath(import.meta.url))
// Run from source via tsx; this file lives at demo/, so the repo root — the
// static root, also holding demo/fixtures — is one directory up.
const REPO = join(__dirname, "..") // package root, served statically
const FIX = join(REPO, "demo", "fixtures")
const PORT = Number(process.env.PORT ?? 8799)

// ---- load fixtures ----------------------------------------------------------
const evidence = JSON.parse(await readFile(join(FIX, "snp-evidence-genoa.json"), "utf8"))
const snpEvidence = evidence.evidence ?? evidence // tolerate wrapped or bare
const meshCaPem = await readFile(join(FIX, "mesh-ca.crt"), "utf8")
const leafPem = await readFile(join(FIX, "ta-leaf.crt"), "utf8")
const leafKeyPem = await readFile(join(FIX, "ta-leaf.key"), "utf8")
// Bundle the leaf followed by the mesh CA so the client can chain leaf -> CA.
const taCertPem = leafPem.trim() + "\n" + meshCaPem.trim() + "\n"
const leafDer = decodePEM(leafPem, "CERTIFICATE")[0]
const caDer = decodePEM(meshCaPem, "CERTIFICATE")[0]

let liveCrl: { bytes: Uint8Array; fetchedAt: number } | undefined
// AMD KDS rate-limits; one fetch an hour is plenty for a CRL.
const LIVE_CRL_TTL_MS = 60 * 60 * 1000

/**
 * The AMD Genoa VCEK CRL: AMD KDS's current one, else the recorded one. With
 * DEMO_RECORDED_CRL=1 (browser-check) always the recorded one.
 */
async function genoaCrl(): Promise<Uint8Array> {
  if (process.env.DEMO_RECORDED_CRL === "1") {
    return readFile(join(REPO, DEMO_RECORDED_CRL))
  }
  if (liveCrl !== undefined && Date.now() - liveCrl.fetchedAt < LIVE_CRL_TTL_MS) {
    return liveCrl.bytes
  }
  let why: string
  try {
    const res = await fetch("https://kdsintf.amd.com/vcek/v1/Genoa/crl", {
      signal: AbortSignal.timeout(5000),
    })
    if (res.ok) {
      liveCrl = {
        bytes: new Uint8Array(await res.arrayBuffer()),
        fetchedAt: Date.now(),
      }
      return liveCrl.bytes
    }
    why = `HTTP ${res.status}`
  } catch (e) {
    why = String(e)
  }
  if (liveCrl !== undefined) {
    return liveCrl.bytes
  }
  console.error("AMD KDS CRL unavailable (%s): serving the recorded CRL, which may be expired", why)
  return readFile(join(REPO, DEMO_RECORDED_CRL))
}

// ---- router key ---------------------------------------------------------------
// One key for the server's lifetime, as a replica keeps; requests sealed to it
// name the digests they are routed under. The demo leaf carries no
// matched-workload stamp, so its router digest is empty.
const routerKey = await RouterKeyServer.fromSeed(
  crypto.getRandomValues(new Uint8Array(16)),
  crypto.getRandomValues(new Uint8Array(32)),
)
const routerKeyId = bytesToBase64Url(routerKey.keyId)
const ROUTER_DIGEST = new Uint8Array(0)

// ---- session state ----------------------------------------------------------
interface SessionEntry {
  server: TunnelServer
  createdAt: number
  /** Whether the handshake asked for a following session. */
  followDigests: boolean
}
const sessions = new Map<string, SessionEntry>()
const TTL_MS = 5 * 60 * 1000

function sweep(): void {
  const now = Date.now()
  for (const [k, v] of sessions) {
    if (now - v.createdAt > TTL_MS) {
      sessions.delete(k)
    }
  }
}

// ---- helpers ----------------------------------------------------------------
function json(res: ServerResponse, status: number, obj: unknown): void {
  const body = JSON.stringify(obj)
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(body),
  })
  res.end(body)
}
function text(res: ServerResponse, status: number, body: string, type = "text/plain"): void {
  res.writeHead(status, {
    "content-type": type,
  })
  res.end(body)
}
/** Seal a whole response: the head, then the body in frames, then the final frame. */
async function sealed(
  res: ServerResponse,
  writer: ResponseWriter,
  status: number,
  headers: CborValue[],
  body: Uint8Array,
): Promise<void> {
  // Sealed before the status is committed: a head too large for a frame throws.
  const head = await writer.head(
    cborEncode({
      status,
      headers,
    }),
    body.length === 0,
  )
  res.writeHead(200, {
    "content-type": "application/octet-stream",
  })
  if (body.length === 0) {
    res.end(head)
    return
  }
  res.write(head)
  res.write(await writer.write(body))
  res.end(await writer.finish())
}
/** Read a request body, or undefined once it exceeds max bytes. */
async function readBodyBytes(
  req: IncomingMessage,
  max = Number.MAX_SAFE_INTEGER,
): Promise<Uint8Array | undefined> {
  const chunks: Buffer[] = []
  let length = 0
  for await (const c of req) {
    length += (c as Buffer).length
    if (length > max) {
      return undefined
    }
    chunks.push(c as Buffer)
  }
  return new Uint8Array(Buffer.concat(chunks))
}
async function readBody(req: IncomingMessage): Promise<string> {
  return Buffer.from((await readBodyBytes(req))!).toString("utf8")
}

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
  ".css": "text/css; charset=utf-8",
  ".map": "application/json",
}

async function serveStatic(res: ServerResponse, urlPath: string): Promise<void> {
  // Map "/" to the demo page; everything else resolves under the package root.
  const rel = urlPath === "/" ? "demo/index.html" : urlPath.replace(/^\/+/, "")
  const abs = normalize(join(REPO, rel))
  if (!abs.startsWith(REPO)) {
    return text(res, 403, "forbidden")
  } // path traversal guard
  try {
    const data = await readFile(abs)
    res.writeHead(200, {
      "content-type": MIME[extname(abs)] ?? "application/octet-stream",
    })
    res.end(data)
  } catch {
    text(res, 404, "not found")
  }
}

/** Answer an accepted tunnel request as the backend would: an echo, or server-sent events. */
async function answer(
  res: ServerResponse,
  writer: ResponseWriter,
  env: TunnelRequestEnvelope,
): Promise<void> {
  // Mirror the router: exactly one sealed Host and no Upgrade, or 400; a
  // target not in origin form matches no route, 404.
  const sealedNames = env.headers.map(([name]) => name.toLowerCase())
  const refusal: [number, string] | undefined =
    sealedNames.filter((name) => name === "host").length !== 1
      ? [400, "the sealed request must carry exactly one Host header"]
      : sealedNames.includes("upgrade")
        ? [400, "the tunnel does not carry protocol upgrades"]
        : !env.path.startsWith("/")
          ? [404, "404 page not found"]
          : undefined
  if (refusal !== undefined) {
    return await sealed(res, writer, refusal[0], [], utf8ToBytes(refusal[1]))
  }
  // Server-sent events, one frame each, so a client can watch them arrive.
  if (env.path === "/v1/stream") {
    res.writeHead(200, {
      "content-type": "application/octet-stream",
    })
    res.write(
      await writer.head(
        cborEncode({
          status: 200,
          headers: [["content-type", "text/event-stream"]],
        }),
      ),
    )
    for (let i = 1; i <= 3; i++) {
      await new Promise((resolve) => setTimeout(resolve, 100))
      res.write(await writer.write(utf8ToBytes(`data: event ${i} of 3\n\n`)))
    }
    res.end(await writer.finish())
    return
  }
  const body = env.body
  const reply = utf8ToBytes(
    `LB enclave received ${body.length} bytes over the over-encrypted channel for ` +
      `${env.method} ${env.path}: ${JSON.stringify(bytesToUtf8(body))}`,
  )
  // Echo the request's header pairs after content-type, so a client can
  // see its duplicate fields survive the round trip.
  return await sealed(
    res,
    writer,
    200,
    [["content-type", "text/plain; charset=utf-8"], ...env.headers],
    reply,
  )
}

/** Whether `digests` names `digest`. */
function names(digests: Uint8Array[] | undefined, digest: Uint8Array): boolean {
  return (
    digests?.some((d) => d.length === digest.length && d.every((b, i) => b === digest[i])) === true
  )
}

// ---- request router ---------------------------------------------------------
const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
  try {
    const url = new URL(req.url ?? "/", `http://${req.headers.host}`)
    const p = url.pathname

    // The retired endpoint and its query selectors: an explicit 400, no alias
    // or downgrade — mirroring the real sidecar's post-cutover behavior.
    if (p === "/.well-known/c8s/attestation") {
      return json(res, 400, {
        error: "invalid_request",
        message: "the /attestation endpoint is retired; use /attest-pq",
      })
    }

    // The pre-client-first GET shape: an explicit 400, mirroring the sidecar.
    if (req.method === "GET" && p === "/.well-known/c8s/attest-pq") {
      return json(res, 400, {
        error: "invalid_request",
        message: "attest-pq is client-first: POST a JSON body with nonce and xwing_ek",
      })
    }

    if (req.method === "POST" && p === "/.well-known/c8s/attest-pq") {
      sweep()
      const body = JSON.parse(await readBody(req)) as {
        nonce?: string
        xwing_ek?: string
        follow_digests?: unknown
        router_key?: unknown
      }
      if (typeof body.nonce !== "string" || typeof body.xwing_ek !== "string") {
        return json(res, 400, {
          error: "invalid_request",
          message: "missing nonce or xwing_ek",
        })
      }
      if (body.follow_digests !== undefined && typeof body.follow_digests !== "boolean") {
        return json(res, 400, {
          error: "invalid_request",
          message: "follow_digests must be true or false",
        })
      }
      if (body.router_key !== undefined && typeof body.router_key !== "boolean") {
        return json(res, 400, {
          error: "invalid_request",
          message: "router_key must be true or false",
        })
      }
      const followDigests = body.follow_digests === true
      let nonce: Uint8Array
      let xwingEk: Uint8Array
      try {
        nonce = base64UrlToBytes(body.nonce)
        xwingEk = base64UrlToBytes(body.xwing_ek)
      } catch {
        return json(res, 400, {
          error: "invalid_request",
          message: "fields are not base64url",
        })
      }
      if (nonce.length !== NONCE_BYTES) {
        return json(res, 400, {
          error: "invalid_request",
          message: `nonce must be ${NONCE_BYTES} bytes, got ${nonce.length}`,
        })
      }
      if (xwingEk.length !== XWING_EK_BYTES) {
        return json(res, 400, {
          error: "invalid_request",
          message: `xwing_ek must be ${XWING_EK_BYTES} bytes, got ${xwingEk.length}`,
        })
      }

      // Encapsulate to the client's key and commit the whole exchange in the
      // transcript. A real LB asks the hardware to bind this transcript into
      // report_data; the recorded fixture cannot, so report_data_match is
      // always false against the mock.
      const { ct, sharedSecret } = await xwingEncapsulate(xwingEk)
      let sessionId: Uint8Array
      do {
        sessionId = crypto.getRandomValues(new Uint8Array(16))
      } while (bytesToBase64Url(sessionId) === routerKeyId)
      const minted = await mintIdentityProof(
        "ta",
        xwingEk,
        ct,
        sessionId,
        nonce,
        leafDer,
        caDer,
        hexToBytes(DEMO_ROUTE_DIGEST),
        leafKeyPem,
        body.router_key === true
          ? {
              keyId: routerKey.keyId,
              xwingEk: routerKey.ek,
            }
          : undefined,
      )
      const { requestSecret } = await deriveSession(
        sharedSecret,
        minted.transcript,
        false,
        followDigests,
      )
      const sessionIdB64 = bytesToBase64Url(sessionId)
      sessions.set(sessionIdB64, {
        server: new TunnelServer(sessionId, requestSecret),
        createdAt: Date.now(),
        followDigests,
      })
      const bundle: Record<string, unknown> = {
        ...minted.bundleFields,
        platform: "snp",
        generation: "genoa",
        nonce: body.nonce,
        evidence: snpEvidence,
        ta_cert_pem: taCertPem,
        xwing_ek: body.xwing_ek,
        xwing_ct: bytesToBase64Url(ct),
        session_id: sessionIdB64,
        session_max_age: TTL_MS / 1000,
        ...(followDigests && {
          follow_digests: true,
        }),
        ...(body.router_key === true && {
          router_key: await mintRouterKey(
            routerKey.keyId,
            routerKey.ek,
            minted.transcript,
            leafKeyPem,
          ),
        }),
      }
      return json(res, 200, bundle)
    }

    // The retired two-step handshake: an explicit 400, mirroring the sidecar.
    if (p === "/.well-known/c8s/handshake") {
      return json(res, 400, {
        error: "invalid_request",
        message: "the handshake endpoint is gone: attest-pq establishes the session in one POST",
      })
    }

    // Over-encryption termination: open the sealed request, refuse a replay,
    // "forward" to the backend (echo here), and stream the sealed response
    // back. A real LB forwards the reconstructed plaintext request to the
    // upstream over the raTLS mesh.
    if (
      req.method === "POST" &&
      p === "/.well-known/c8s/tunnel" &&
      req.headers["x-c8s-session"] === routerKeyId
    ) {
      const record = await readBodyBytes(req, MAX_REQUEST_BYTES)
      if (record === undefined) {
        return json(res, 413, {
          error: "channel_error",
          message: "tunnel record exceeds 8 MiB; send a smaller request",
        })
      }
      // The router's rules for a key request: decapsulate, authenticate,
      // decode (both kinds of digest named), the key's replay window, then
      // the digests it names.
      const admission = await routerKey.accept(record)
      if ("unsealed" in admission) {
        return json(res, admission.unsealed.status, {
          error: admission.unsealed.code,
          message: "decrypt failed",
        })
      }
      if ("refused" in admission) {
        res.writeHead(200, {
          "content-type": "application/octet-stream",
        })
        return res.end(admission.refused)
      }
      const { request: env, writer } = admission
      const routeDigest = hexToBytes(DEMO_ROUTE_DIGEST)
      const refusal = !names(env.expect?.route, routeDigest)
        ? {
            status: 503,
            code: "route_digest_changed",
            routeDigest,
          }
        : !names(env.expect?.router, ROUTER_DIGEST)
          ? {
              status: 503,
              code: "router_digest_changed",
              taCertPem,
            }
          : undefined
      if (refusal !== undefined) {
        res.writeHead(200, {
          "content-type": "application/octet-stream",
        })
        return res.end(await writer.refuse(refusal))
      }
      return await answer(res, writer, env)
    }

    if (req.method === "POST" && p === "/.well-known/c8s/tunnel") {
      const sid = req.headers["x-c8s-session"]
      const entry = typeof sid === "string" ? sessions.get(sid) : undefined
      if (!entry) {
        return json(res, 401, {
          error: "channel_error",
          message: "no over-encryption session",
        })
      }
      const record = await readBodyBytes(req, MAX_REQUEST_BYTES)
      if (record === undefined) {
        return json(res, 413, {
          error: "channel_error",
          message: "tunnel record exceeds 8 MiB; send a smaller request",
        })
      }
      // The router's rules: authenticate, decode, replay window, clock.
      // Refusals after authentication are sealed.
      const admission = await entry.server.accept(record)
      if ("unsealed" in admission) {
        return json(res, admission.unsealed.status, {
          error: admission.unsealed.code,
          message: "decrypt failed",
        })
      }
      if ("refused" in admission) {
        res.writeHead(200, {
          "content-type": "application/octet-stream",
        })
        return res.end(admission.refused)
      }
      const { request: env, writer } = admission
      // A strict session's request that names digests is refused, never
      // routed with them dropped.
      if (!entry.followDigests && env.expect !== undefined) {
        res.writeHead(200, {
          "content-type": "application/octet-stream",
        })
        return res.end(
          await writer.refuse({
            status: 400,
            code: "channel_error",
          }),
        )
      }
      // A following session's request naming route digests is refused under
      // any other manifest.
      const routeDigest = hexToBytes(DEMO_ROUTE_DIGEST)
      if (
        entry.followDigests &&
        env.expect?.route !== undefined &&
        !env.expect.route.some((digest) => digest.every((b, i) => b === routeDigest[i]))
      ) {
        res.writeHead(200, {
          "content-type": "application/octet-stream",
        })
        return res.end(
          await writer.refuse({
            status: 503,
            code: "route_digest_changed",
            routeDigest,
          }),
        )
      }
      return await answer(res, writer, env)
    }

    if (req.method === "GET" && p === DEMO_SNP_CRL) {
      const crl = await genoaCrl()
      res.writeHead(200, {
        "content-type": "application/pkix-crl",
      })
      return res.end(crl)
    }

    // Static demo assets (index.html, /dist/*, /wasm/*, /node_modules/*).
    if (req.method === "GET") {
      return serveStatic(res, p)
    }

    text(res, 405, "method not allowed")
  } catch (e) {
    console.error("request failed: %s %s", req.method, req.url, e)
    json(res, 500, {
      error: "internal",
      message: "internal server error",
    })
  }
})

server.listen(PORT, () => {
  console.log(`mock C8s LB listening on http://localhost:${PORT}  (open this in a browser)`)
})
