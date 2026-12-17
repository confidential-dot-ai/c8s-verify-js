// The Worker side of `npm run worker-check`: runs attestLB() as the Cron
// Worker example does, against whatever router the check serves, and reports
// how it failed.

import wasm from "./attestation_wasm_bg.wasm"
import { createPinnedClient, createPublishedClient, initVerifier } from "../../src/index.js"
import { C8sVerifyError } from "../../src/errors.js"

interface Env {
  TA_IMAGES: string
  OPERATOR_KEYS: string
}

const BASE_URL = "https://router.test"

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      return await attest(request, env)
    } catch (e) {
      return Response.json({
        code: "uncaught",
        message: String((e as Error).stack),
      })
    }
  },
}

async function attest(request: Request, env: Env): Promise<Response> {
  await initVerifier(wasm)
  const trust = new URL(request.url).searchParams.get("trust")
  const client =
    trust === "published"
      ? createPublishedClient({
          baseUrl: BASE_URL,
          taImages: env.TA_IMAGES,
          operatorKeys: env.OPERATOR_KEYS,
        })
      : createPinnedClient({
          baseUrl: BASE_URL,
          platform: "tdx",
          measurements: ["0".repeat(96)],
          meshCaPem: "pinned CA",
        })
  const started = Date.now()
  try {
    const v = await client.attestLB()
    return Response.json({
      verdict: v.verdict,
    })
  } catch (e) {
    return Response.json({
      code: e instanceof C8sVerifyError ? e.code : "uncaught",
      message: String((e as Error).message),
      ms: Date.now() - started,
    })
  }
}
