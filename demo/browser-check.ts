// Standalone headless-browser smoke test (run via `npm run browser-check`).
// Kept out of `node --test` so the unit suite has no browser dependency.
// Launches the mock LB, drives the real demo page in Chromium, and asserts the
// verification steps reach their expected states — proving the library runs in a
// browser (WebCrypto X25519 + ML-KEM-768 WASM + the TypeScript hardware verifier).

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
  hardware: 3,
  measure: 4,
  binding: 5,
  cert: 6,
  channel: 7,
  echo: 8,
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
  const requested: string[] = []
  page.on("request", (r) => requested.push(r.url()))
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
  expect(ok.hardware === "ok", "SNP evidence verified")
  expect(ok.measure === "ok", "measurement in allowlist")
  expect(ok.binding === "warn", "freshness shown as warning (recorded fixture)")
  expect(ok.cert === "ok", "router certificate chains to pinned mesh CA")
  expect(ok.channel === "ok", "X-Wing channel derivation completed")
  expect(ok.echo === "ok", "over-encrypted echo round-tripped")

  console.log("tamper path:")
  const bad = await runOnce(page, {
    tamper: true,
  })
  console.log("   states:", JSON.stringify(bad))
  expect(bad.hardware === "bad", "tampered evidence fails hardware verification (fail-closed)")
  expect(bad.echo !== "ok", "no channel established after failed verification")
  expect(
    !requested.some((url) => url.includes("attestation_wasm")),
    "no attestation WASM asset requested",
  )

  await browser.close()
} finally {
  server.kill()
}

if (failures) {
  console.error(`\n${failures} browser assertion(s) failed`)
  process.exit(1)
}
console.log("\nbrowser smoke test passed")
