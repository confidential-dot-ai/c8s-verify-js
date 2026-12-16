// Recorded vendor collateral for the fixtures, from the attestation-rs
// submodule, and the clock pins it is current at. The WASM verifier reads the
// JS clock, so each test pins Date to a time its collateral covers.

import { readdirSync, readFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"
import { mock, type TestContext } from "node:test"

import {
  heldCollateral,
  type CallerCollateral,
  type HeldResponse,
  type TdxCollateral,
} from "../src/collateral.js"
import {
  verifyHardware,
  type HardwareRequest,
  type HardwareResult,
} from "@confidential.ai/attestation-js"
import { base64ToBytes, utf8ToBytes } from "../src/base64.js"
import type { WasmVerifyResult } from "../src/verify.js"
import type { TdxTcbStatus } from "../src/tdx-tcb.js"
import { collateralNeeded, verifyEnvelope } from "../src/wasm-loader.js"

const DATA = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "vendor",
  "attestation-rs",
  "crates",
  "attestation",
  "test_data",
)
const OCT = join(DATA, "collateral", "2026-10-14")

/** Every piece under collateral/2026-10-14 is current then. */
export const OCT_2026 = new Date("2026-10-20T00:00:00Z")

/**
 * The shared TDX RTMR[3] hardware vector, captured 2026-12-04T09:15:19Z with
 * its Intel collateral.
 */
export const HW_DIR = join(DATA, "tdx-rtmr3-hw")

/**
 * The Intel collateral recorded with the hardware vector and with
 * test/fixtures/published is current then.
 */
export const DEC_2026 = new Date("2026-12-04T10:00:00Z")

let filePin: Date | undefined

/**
 * Pin the clock the verifier and the X.509 checks read: for the rest of test
 * `t`, or without one for the rest of the file.
 */
export function pinClock(at: Date, t?: TestContext): void {
  if (t === undefined) {
    mock.timers.enable({
      apis: ["Date"],
      now: at,
    })
    filePin = at
  } else if (filePin === undefined) {
    t.mock.timers.enable({
      apis: ["Date"],
      now: at,
    })
  } else {
    const restore = filePin
    mock.timers.setTime(at.getTime())
    t.after(() => mock.timers.setTime(restore.getTime()))
  }
}

/** The DER AMD KDS VCEK CRL for `generation`, current at {@link OCT_2026}. */
export function snpCrl(generation: "milan" | "genoa" | "turin"): Uint8Array {
  return new Uint8Array(readFileSync(join(OCT, `amd_crl_${generation}.der`)))
}

/** Intel PCS collateral for `fmspc`, current at {@link OCT_2026}. */
export function tdxCollateral(fmspc: string): TdxCollateral {
  const text = (f: string) => readFileSync(join(OCT, f), "utf8")
  return {
    tcbInfo: text(`tcb_info_${fmspc}.json`),
    tcbInfoIssuerChain: text("tcb_signing_chain.pem"),
    qeIdentity: text("td_qe_identity.json"),
    qeIdentityIssuerChain: text("tcb_signing_chain.pem"),
    pckCrl: text("pck_crl_platform.pem"),
    pckCrlIssuerChain: text("pck_crl_platform_chain.pem"),
    rootCaCrl: new Uint8Array(readFileSync(join(OCT, "root_ca_crl.der"))),
  }
}

/**
 * Intel PCS collateral from a directory of recorded vendor responses, each a
 * `{ url, body, issuer_chain }` JSON file.
 */
export function recordedTdxCollateral(dir: string): TdxCollateral {
  const pieces = readdirSync(dir)
    .filter((f) => f.endsWith(".json"))
    .map((f) => JSON.parse(readFileSync(join(dir, f), "utf8")) as HeldResponse)
  const piece = (url: RegExp) => pieces.find((p) => url.test(p.url))!
  const [tcb, qe, pck] = [/fmspc=/, /\/qe\/identity$/, /pckcrl\?ca=/].map(piece)
  return {
    tcbInfo: base64ToBytes(tcb.body),
    tcbInfoIssuerChain: tcb.issuer_chain!,
    qeIdentity: base64ToBytes(qe.body),
    qeIdentityIssuerChain: qe.issuer_chain!,
    pckCrl: base64ToBytes(pck.body),
    pckCrlIssuerChain: pck.issuer_chain!,
    rootCaCrl: base64ToBytes(piece(/IntelSGXRootCA\.der$/).body),
  }
}

/**
 * Run the WASM verifier directly on `platform` evidence under `params`, with
 * the caller collateral it names.
 */
export async function wasmVerify(
  platform: string,
  evidence: unknown,
  params: Record<string, unknown>,
  collateral: CallerCollateral,
): Promise<WasmVerifyResult> {
  const envelope = JSON.stringify({ platform, evidence })
  const needed = JSON.parse(await collateralNeeded(envelope)) as string[]
  const held = heldCollateral(needed, collateral)
  const policies = JSON.stringify({
    [platform]: params,
  })
  return JSON.parse(await verifyEnvelope(envelope, policies, JSON.stringify(held)))
}

export function hardwareVerify(
  platform: HardwareRequest["platform"],
  evidence: unknown,
  requirements: Record<string, unknown>,
  collateral: CallerCollateral,
): Promise<HardwareResult> {
  return verifyHardware({
    platform,
    evidence,
    requirements,
    collateral: recordsOf(collateral),
  } as HardwareRequest)
}

function recordsOf(c: CallerCollateral): Record<string, unknown> {
  const tdx = c.tdxCollateral
  if (tdx === undefined) {
    return { ...c }
  }
  const bytes = (v: string | Uint8Array) => (typeof v === "string" ? utf8ToBytes(v) : v)
  return {
    ...tdx,
    tcbInfo: bytes(tdx.tcbInfo),
    qeIdentity: bytes(tdx.qeIdentity),
    pckCrl: bytes(tdx.pckCrl),
    rootCaCrl: bytes(tdx.rootCaCrl),
  }
}

/** The recorded collateral of the fixtures on `platform`, current at {@link OCT_2026}. */
export function fixtureCollateral(platform = "snp"): {
  snpCrl?: Uint8Array
  tdxCollateral?: TdxCollateral
  tdxTcbStatuses?: TdxTcbStatus[]
} {
  switch (platform) {
    case "snp":
      return {
        snpCrl: snpCrl("genoa"),
      }
    case "az-snp":
      return {
        snpCrl: snpCrl("milan"),
      }
    case "tdx":
      return {
        tdxCollateral: tdxCollateral("00a06d080000"),
      }
    case "az-tdx":
      // Intel grades the az-tdx fixture's TDX module OutOfDate.
      return {
        tdxCollateral: tdxCollateral("00806f050000"),
        tdxTcbStatuses: ["UpToDate", "OutOfDate"],
      }
    default:
      return {}
  }
}
