// Browser demo: drives the c8s-verify library step by step against the mock LB,
// visualising each verification stage. Imports the library straight from the
// compiled output (no bundler) using the import map in index.html for the
// mlkem-wasm dependency. Built by `npm run build:demo`; sibling imports
// (`../src/*.js`) resolve to `dist-demo/src` once compiled.

import { generateNonce } from "../src/nonce.js"
import { verifyAttestation, type AttestationResult } from "../src/verify.js"
import { initVerifier } from "../src/wasm-loader.js"
import { deriveChannel, generateXWingKeyPair, xwingDecapsulate } from "../src/keyagreement.js"
import { cborEncode, cborDecode } from "../src/cbor.js"
import {
  bytesToBase64Url,
  base64ToBytes,
  bytesToBase64,
  utf8ToBytes,
  bytesToUtf8,
} from "../src/base64.js"
import {
  DEMO_MEASUREMENTS,
  DEMO_REQUIRE_FRESHNESS,
  DEMO_ROUTE_DIGEST,
  DEMO_SNP_CRL,
} from "./config.js"

const stepsEl = document.getElementById("steps")!
const runBtn = document.getElementById("run") as HTMLButtonElement
const tamperEl = document.getElementById("tamper") as HTMLInputElement

type StepState = "run" | "ok" | "bad" | "warn" | "pending"

const STEPS: [string, string][] = [
  ["nonce", "Generate a nonce and an X-Wing keypair"],
  ["fetch", "POST the key exchange, get the bundle"],
  ["wasm", "Verify SEV-SNP hardware evidence (WASM)"],
  ["measure", "Check launch measurement against allowlist"],
  ["binding", "Bind the full key exchange + nonce (freshness)"],
  ["cert", "Verify the router certificate chains to the mesh CA"],
  ["channel", "Decapsulate (X-Wing) and derive the channel"],
  ["echo", "Send an over-encrypted request"],
]

const nodes: Record<string, HTMLElement> = {}
function render(): void {
  stepsEl.innerHTML = ""
  for (const [id, title] of STEPS) {
    const el = document.createElement("div")
    el.className = "step pending"
    el.innerHTML = `<div class="row"><span class="icon">○</span><span class="title">${title}</span></div><div class="detail"></div>`
    stepsEl.appendChild(el)
    nodes[id] = el
  }
}
function set(id: string, state: StepState, detail?: string): void {
  const el = nodes[id]
  el.className = `step ${state}`
  const icon =
    (
      {
        run: "◌",
        ok: "✓",
        bad: "✗",
        warn: "⚠",
      } as Record<string, string>
    )[state] ?? "○"
  el.querySelector(".icon")!.textContent = icon
  if (detail !== undefined) {
    el.querySelector(".detail")!.textContent = detail
  }
}

const PREFIX = "/.well-known/c8s"

async function fetchPinnedMeshCa(): Promise<string> {
  // Out-of-band trust anchor: in production the operator ships you the mesh CA.
  const res = await fetch("/demo/fixtures/mesh-ca.crt")
  return res.text()
}

async function fetchSnpCrl(): Promise<Uint8Array> {
  // Fetched or stapled by the caller in production: AMD KDS sends no CORS headers.
  const res = await fetch(DEMO_SNP_CRL)
  if (!res.ok) {
    throw new Error(`AMD CRL: HTTP ${res.status}`)
  }
  return new Uint8Array(await res.arrayBuffer())
}

async function run(): Promise<void> {
  render()
  runBtn.disabled = true
  const tamper = tamperEl.checked
  try {
    await initVerifier()

    // 1. nonce + client key exchange
    set("nonce", "run")
    const nonce = generateNonce()
    const keyPair = await generateXWingKeyPair()
    set("nonce", "ok", `nonce = ${bytesToBase64Url(nonce)}\nX-Wing ek = ${keyPair.ek.length}B`)

    // 2. client-first POST: nonce + encapsulation key, bundle back.
    set("fetch", "run")
    const bundleRes = await fetch(`${PREFIX}/attest-pq`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify({
        nonce: bytesToBase64Url(nonce),
        xwing_ek: bytesToBase64Url(keyPair.ek),
      }),
    })
    if (!bundleRes.ok) {
      throw new Error(`HTTP ${bundleRes.status}`)
    }
    const bundle = await bundleRes.json()
    set(
      "fetch",
      "ok",
      `platform=${bundle.platform} generation=${bundle.generation}\n` +
        `evidence report ${base64ToBytes(bundle.evidence.attestation_report).length} bytes, ` +
        `vcek ${base64ToBytes(bundle.evidence.cert_chain.vcek).length} bytes`,
    )

    if (tamper) {
      // Flip one byte of the signed report — the hardware signature must now fail.
      const rep = base64ToBytes(bundle.evidence.attestation_report)
      rep[200] ^= 0x01
      bundle.evidence.attestation_report = bytesToBase64(rep)
    }

    const pinnedCa = await fetchPinnedMeshCa()
    const snpCrl = await fetchSnpCrl()

    // 3–6: verifyAttestation runs WASM verify + measurement + binding + cert chain.
    // We surface the sub-results by inspecting the returned object / thrown error.
    set("wasm", "run")
    let result!: AttestationResult
    try {
      result = await verifyAttestation(
        bundle,
        nonce,
        {
          measurements: DEMO_MEASUREMENTS,
          requireFreshness: DEMO_REQUIRE_FRESHNESS,
          meshCaPem: pinnedCa,
          routeDigests: [DEMO_ROUTE_DIGEST],
          snpCrl,
        },
        keyPair.ek,
      )
    } catch (e) {
      // Attribute the failure to the right step.
      const err = e as {
        code?: string
        message?: string
        details?: { field?: unknown; failures?: string[] }
      }
      const code = err.code ?? "verification_failed"
      // The verifier names every rule a rejected verdict broke.
      const broken = err.details?.failures
        ? `\nbroken rules: ${err.details.failures.join(", ")}`
        : ""
      if (
        code === "verification_failed" ||
        code === "tcb_denied" ||
        code.startsWith("collateral_")
      ) {
        set("wasm", "bad", `✗ ${err.message}${broken}`)
      } else if (code === "measurement_denied") {
        set("wasm", "ok", "signature OK")
        set("measure", "bad", `✗ ${err.message}${broken}`)
      } else if (code === "report_data_mismatch" || code === "route_denied") {
        set("wasm", "ok")
        set("measure", "ok")
        set("binding", "bad", `✗ ${err.message}${broken}`)
      } else if (
        code === "nonce_mismatch" ||
        (code === "identity_binding" && err.details?.field === "route_digest")
      ) {
        set("fetch", "bad", `✗ ${err.message}`)
      } else if (code === "identity_binding" || code.includes("cert")) {
        set("wasm", "ok")
        set("measure", "ok")
        set("cert", "bad", `✗ ${err.message}`)
      } else {
        set("fetch", "bad", `✗ ${code}: ${err.message}`)
      }
      throw e
    }

    set(
      "wasm",
      "ok",
      `genuine, VEK chain not revoked · report v${result.reportVersion} · platform=${result.platform}`,
    )
    set("measure", "ok", `launch_digest ∈ allowlist\n${result.measurement}`)

    if (result.reportDataMatch === true) {
      set("binding", "ok", "report_data = identity transcript ✓ live-bound")
    } else {
      set(
        "binding",
        "warn",
        "report_data not bound to this session (recorded fixture).\n" +
          "The hardware signature, measurement, certificate chain, and identity proof are still real.",
      )
    }

    set(
      "cert",
      "ok",
      `leaf CN=${result.cert.subjectCN}  issuer CN=${result.cert.issuerCN}\n` +
        `leaf sha256=${result.cert.sha256.slice(0, 32)}…\n` +
        `mesh-CA sha256=${result.cert.caSha256.slice(0, 32)}… (pinned)\n` +
        `route digest=${result.routeDigest.slice(0, 32)}… (${result.routePolicy})`,
    )

    // 7. decapsulate the attested ciphertext and derive the channel: no second
    // round trip — the session went live when the bundle was minted.
    set("channel", "run")
    const session_id = bundle.session_id as string
    const sharedSecret = await xwingDecapsulate(keyPair, result.keyExchange.xwingCt)
    const channel = await deriveChannel(
      "client",
      sharedSecret,
      result.keyAgreementContext,
      result.keyExchange.sessionId,
    )
    set(
      "channel",
      "ok",
      `X-Wing ct ${result.keyExchange.xwingCt.length}B → SHA3-256 combiner → HKDF-SHA256\n` +
        `→ AES-256-GCM per direction · session ${session_id.slice(0, 16)}…`,
    )

    // 8. over-encrypted request through the tunnel (full request envelope sealed).
    // The transport is CBOR end to end (record and envelope), matching the
    // library's Session.fetch and the mock LB: raw byte bodies, no base64/JSON.
    set("echo", "run")
    const msg = "hello from a browser that verified the enclave 🛡️"
    const envelope = {
      method: "POST",
      path: "/v1/echo",
      // The router routes by the sealed Host; Session.fetch adds it for you.
      headers: [
        ["content-type", "text/plain"],
        ["host", location.host],
      ],
      body: utf8ToBytes(msg),
    }
    const rec = await channel.sealRequest(cborEncode(envelope))
    const echoRes = await fetch(`${PREFIX}/tunnel`, {
      method: "POST",
      headers: {
        "content-type": "application/cbor",
        "x-c8s-session": session_id,
      },
      body: cborEncode({
        seq: rec.seq,
        ct: rec.ct,
      }),
    })
    if (!echoRes.ok) {
      throw new Error(`tunnel returned HTTP ${echoRes.status}`)
    }
    const respRec = cborDecode(new Uint8Array(await echoRes.arrayBuffer())) as unknown as {
      seq: number
      ct: Uint8Array
    }
    const respEnv = cborDecode(await channel.openResponse(respRec, rec.seq)) as {
      body?: Uint8Array
    }
    const plain = bytesToUtf8(respEnv.body ?? new Uint8Array(0))
    set("echo", "ok", `sent (sealed envelope): ${JSON.stringify(msg)}\nrecv (opened): ${plain}`)
  } catch (e) {
    // Steps already mark themselves; mark any still-pending as not-reached.
    for (const [id] of STEPS) {
      if (nodes[id].classList.contains("pending") || nodes[id].classList.contains("run")) {
        set(id, nodes[id].classList.contains("run") ? "bad" : "pending")
      }
    }
    console.error(e)
  } finally {
    runBtn.disabled = false
  }
}

render()
runBtn.addEventListener("click", run)
