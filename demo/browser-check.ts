// Standalone headless-browser smoke test (run via `npm run browser-check`).
// Kept out of `node --test` so the unit suite has no browser dependency.
// Launches the mock LB, drives the real demo page in Chromium, and asserts the
// verification steps reach their expected states — proving the library runs in a
// browser (X-Wing from @noble/post-quantum + attestation-rs WASM).
// Then verifies the spec Sigstore bundles in Chromium with its sandbox on.

import { spawn, type ChildProcess } from "node:child_process"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"
import { chromium, type Page } from "playwright"
import { DEMO_CLOCK } from "./config.js"

const PORT = 8855
// Run from source via tsx; the mock LB server is the TypeScript source alongside
// this file, run through the tsx loader (the browser demo JS it serves is the
// separate `dist-demo/` build — see `npm run build:demo`).
const SERVER = join(dirname(fileURLToPath(import.meta.url)), "server.ts")

function startServer(): Promise<ChildProcess> {
  const child = spawn(process.execPath, ["--import", "tsx", SERVER], {
    env: {
      ...process.env,
      PORT: String(PORT),
      DEMO_RECORDED_CRL: "1",
    },
    stdio: ["ignore", "pipe", "inherit"],
  })
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("server timeout")), 8000)
    child.stdout?.on("data", (d: Buffer) => {
      if (d.toString().includes("listening")) {
        clearTimeout(t)
        resolve(child)
      }
    })
  })
}

const stepState = (page: Page, id: number): Promise<string> =>
  page.$eval(`#steps .step:nth-child(${id})`, (el: Element) => {
    for (const s of ["ok", "bad", "warn", "run", "pending"]) {
      if (el.classList.contains(s)) {
        return s
      }
    }
    return "?"
  })

// step indices (1-based) in demo.ts order
const STEP: Record<string, number> = {
  nonce: 1,
  fetch: 2,
  wasm: 3,
  measure: 4,
  binding: 5,
  cert: 6,
  channel: 7,
  echo: 8,
  stream: 9,
}

async function runOnce(
  page: Page,
  { tamper }: { tamper: boolean },
): Promise<Record<string, string>> {
  if (tamper) {
    await page.check("#tamper")
  } else {
    await page.uncheck("#tamper")
  }
  await page.click("#run")
  // Wait until the run button re-enables (flow finished).
  await page.waitForFunction(
    () => !(document.getElementById("run") as HTMLButtonElement).disabled,
    null,
    {
      timeout: 20000,
    },
  )
  const states: Record<string, string> = {}
  for (const [k, i] of Object.entries(STEP)) {
    states[k] = await stepState(page, i)
  }
  return states
}

const SIGSTORE_EXPECTED: Record<string, string> = {
  cosign: "pass",
  inference: "pass",
  "artifact bit flipped": "SIGNATURE_ERROR",
  "SAN prefix": "IDENTITY_MISMATCH",
}

const isLoopback = (url: string): boolean =>
  ["localhost", "127.0.0.1"].includes(new URL(url).hostname)

// GitHub's ubuntu-24.04 AppArmor lets only the preinstalled Google Chrome use its sandbox.
const SANDBOXED_CHANNEL = process.env.GITHUB_ACTIONS === "true" ? "chrome" : undefined

async function sigstoreInSandboxedChromium(): Promise<{
  outcomes: Record<string, string>
  abortedRequests: number
}> {
  const browser = await chromium.launch({
    channel: SANDBOXED_CHANNEL,
    chromiumSandbox: true,
  })
  let abortedRequests = 0
  try {
    const page = await browser.newPage()
    await page.route("**/*", (route) => {
      if (isLoopback(route.request().url())) {
        return route.continue()
      }
      abortedRequests++
      return route.abort()
    })
    await page.goto(`http://localhost:${PORT}/demo/sigstore.html`)
    const result = await page.waitForFunction(() => document.body.dataset.result ?? "", null, {
      timeout: 20000,
    })
    return {
      outcomes: JSON.parse(await result.jsonValue()),
      abortedRequests,
    }
  } finally {
    await browser.close()
  }
}

const server = await startServer()
let failures = 0
const expect = (cond: boolean, msg: string): void => {
  if (!cond) {
    failures++
    console.error("  ✗", msg)
  } else {
    console.log("  ✓", msg)
  }
}

try {
  const browser = await chromium.launch()
  const page = await browser.newPage()
  // The server serves the recorded CRL, current at DEMO_CLOCK.
  await page.clock.setFixedTime(new Date(DEMO_CLOCK))
  page.on("console", (m) => {
    if (m.type() === "error") {
      console.error("   [browser]", m.text())
    }
  })
  await page.goto(`http://localhost:${PORT}/`, {
    waitUntil: "load",
  })

  console.log("happy path:")
  const ok = await runOnce(page, {
    tamper: false,
  })
  console.log("   states:", JSON.stringify(ok))
  expect(ok.nonce === "ok", "nonce generated")
  expect(ok.fetch === "ok", "attestation fetched")
  expect(ok.wasm === "ok", "SNP evidence verified in WASM")
  expect(ok.measure === "ok", "measurement in allowlist")
  expect(ok.binding === "warn", "freshness shown as warning (recorded fixture)")
  expect(ok.cert === "ok", "router certificate chains to pinned mesh CA")
  expect(ok.channel === "ok", "X-Wing session secrets derived")
  expect(ok.echo === "ok", "over-encrypted echo round-tripped")
  expect(ok.stream === "ok", "streamed response opened frame by frame")

  console.log("tamper path:")
  const bad = await runOnce(page, {
    tamper: true,
  })
  console.log("   states:", JSON.stringify(bad))
  expect(bad.wasm === "bad", "tampered evidence fails WASM verification (fail-closed)")
  expect(bad.echo !== "ok", "no channel established after failed verification")
  expect(bad.stream !== "ok", "nothing streamed after failed verification")

  await browser.close()

  console.log("sigstore in sandboxed Chromium:")
  const sigstore = await sigstoreInSandboxedChromium()
  for (const [name, want] of Object.entries(SIGSTORE_EXPECTED)) {
    expect(sigstore.outcomes[name] === want, `${name}: ${want}`)
  }
  expect(sigstore.abortedRequests === 0, "no request left loopback")
} finally {
  server.kill()
}

if (failures) {
  console.error(`\n${failures} browser assertion(s) failed`)
  process.exit(1)
}
console.log("\nbrowser smoke test passed")
