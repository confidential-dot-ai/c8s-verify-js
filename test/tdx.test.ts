import { test } from "node:test"
import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import {
  enforceRtmr3Pin,
  enforceTdxImagePins,
  verifyEvidence as verifyEvidenceAnyTime,
  type VerifyEvidenceOptions,
  type WasmVerifyResult,
} from "../src/verify.js"
import { C8sVerifyError } from "../src/errors.js"
import { verifyTdxEvidence } from "../src/index.js"
import { base64UrlToBytes, bytesToHex, utf8ToBytes } from "../src/base64.js"
import { extendRegister, MAX_MEASURED_POLICIES } from "../src/rtmr3.js"
import type { Evidence, TdxEvidence } from "../src/hcl.js"
import { OCT_2026, pinClock, tdxCollateral, wasmVerify as wasmVerifyWith } from "./collateral.js"

pinClock(OCT_2026)
const TDX_COLLATERAL = tdxCollateral("00a06d080000")

/** verifyEvidence with the fixture's recorded Intel collateral on TDX. */
function verifyEvidence(evidence: Evidence, opts: VerifyEvidenceOptions) {
  const tdx = ["tdx", "az-tdx"].includes(opts.platform ?? "snp")
  return verifyEvidenceAnyTime(
    evidence,
    tdx
      ? {
          tdxCollateral: TDX_COLLATERAL,
          ...opts,
        }
      : opts,
  )
}

// Run from source via tsx; fixtures live alongside this file in test/fixtures.
const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures")

// A LIVE-captured bare-metal Intel TDX attestation bundle from a c8s cluster's
// attestation sidecar (`GET /.well-known/c8s/attestation?nonce=…&pq=false`):
// platform "tdx", tls-cert binding, evidence = { quote, cc_eventlog }. The TD
// quote's report_data binds SHA-384(serving_leaf_SPKI ‖ nonce), zero-padded to
// 64 bytes; the SPKI below is the serving certificate's SubjectPublicKeyInfo
// captured from the same TLS session that fetched the bundle.
async function tdxBundle(): Promise<{ nonce: string; evidence: TdxEvidence }> {
  return JSON.parse(await readFile(join(FIX, "c8s-verify-v1", "tdx-bundle.json"), "utf8"))
}

// SubjectPublicKeyInfo (DER, hex) of the TLS leaf served when the bundle was
// captured — the first half of the report_data preimage.
const LEAF_SPKI_HEX =
  "3059301306072a8648ce3d020106082a8648ce3d03010703420004ffe8cdbe2d0b32ee21c8987f61f326e1" +
  "32cd2529acbba3966502eedb415a1f0898371a35388ec4bdb9f435e9437afba215f6a488c3b582f72a98b3" +
  "686c35ff4f"

// MRTD (TD launch measurement) surfaced by the verifier as claims.launch_digest.
// This is what a client would pin for the guest image on this cluster.
const TDX_MRTD =
  "9309eaae9c151e766de0f97b1d1aaeb76b8c8c366080803943fb566521c8f0cf00a142d8b7b0683ed1d42c5a27198ba1"

function hexToBytes(hex: string): Uint8Array {
  return new Uint8Array(hex.match(/../g)!.map((b) => parseInt(b, 16)))
}

/** report_data anchor: SHA-384(serving_leaf_SPKI ‖ nonce). */
async function tlsCertAnchor(): Promise<Uint8Array> {
  const { nonce } = await tdxBundle()
  const h = createHash("sha384")
  h.update(hexToBytes(LEAF_SPKI_HEX))
  h.update(base64UrlToBytes(nonce))
  return new Uint8Array(h.digest())
}

// --- The WASM verifier on bare TDX: direct DCAP verification, no vTPM ---
//
// It verifies the TD quote's ECDSA signature, the DCAP chain to the pinned
// Intel SGX Root CA and Intel's collateral, rejects debug TDs, replays the CC
// event log against RTMR0-3, and binds report_data directly.

/** Run the WASM verifier on bare TDX evidence with the fixture's collateral. */
function wasmVerify(evidence: TdxEvidence, params: Record<string, unknown> = {}) {
  return wasmVerifyWith(
    "tdx",
    evidence,
    {
      accepted_tcb_statuses: ["UpToDate"],
      ...params,
    },
    {
      tdxCollateral: TDX_COLLATERAL,
    },
  )
}

test("the WASM verifier verifies a live-captured bare-metal TDX bundle", async () => {
  const { evidence } = await tdxBundle()
  const out = await wasmVerify(evidence)
  assert.equal(out.platform, "tdx")
  assert.equal(out.passed, true, "TD quote signature + DCAP chain + collateral must verify")
  assert.equal(out.report_data_match, null, "no expected anchor → freshness not enforced, null")
  assert.equal(out.crl_ok, true)
  assert.equal(out.claims.launch_digest, TDX_MRTD, "MRTD surfaces as claims.launch_digest")
})

test("the WASM verifier binds report_data to the tls-cert anchor (SPKI ‖ nonce)", async () => {
  const { evidence } = await tdxBundle()
  const out = await wasmVerify(evidence, {
    report_data: Buffer.from(await tlsCertAnchor()).toString("base64"),
  })
  assert.equal(out.report_data_match, true, "SHA-384(SPKI ‖ nonce) must match report_data")
})

test("the WASM verifier fails closed (throws) on a freshness mismatch", async () => {
  const { evidence } = await tdxBundle()
  await assert.rejects(
    wasmVerify(evidence, {
      report_data: Buffer.alloc(48).toString("base64"),
    }),
    (e: unknown) =>
      (e as { kind?: unknown }).kind === "policy_rejected" &&
      (e as { failures: string[] }).failures.includes("report_data_match"),
  )
})

test("the WASM verifier fails closed on a tampered CC event log", async () => {
  const { evidence } = await tdxBundle()
  // Truncate the event log deep into the measured events: the replay of what
  // remains against RTMR0-3 must fail, even though the quote itself is
  // untouched and genuine. (Flipping a byte in an event's *data* would not do —
  // per-event digests are precomputed in the log, so only the digests enter
  // the replay; and cutting in the zero-padded tail of the CCEL region would
  // leave the measured prefix intact.)
  const raw = Buffer.from(evidence.cc_eventlog!, "base64")
  const truncated = raw.subarray(0, 1024).toString("base64")
  await assert.rejects(
    wasmVerify({
      ...evidence,
      cc_eventlog: truncated,
    }),
    (e: unknown) =>
      (e as { kind?: unknown }).kind === "verification_failed" &&
      /eventlog integrity/i.test((e as Error).message),
  )
})

// --- Policy layer routing: verifyEvidence with platform:"tdx" ---

test('verifyEvidence platform:"tdx" verifies without a generation', async () => {
  const { evidence } = await tdxBundle()
  const res = await verifyEvidence(evidence, {
    platform: "tdx",
    measurements: [TDX_MRTD],
    expectedReportData: await tlsCertAnchor(),
  })
  assert.equal(res.ok, true)
  assert.equal(res.platform, "tdx")
  assert.equal(res.measurement, TDX_MRTD)
  assert.equal(res.reportDataMatch, true)
  // MRTD-only is not a platform-complete TDX image policy: warn prominently.
  assert.ok(
    res.warnings.some((w) => w.includes("not platform-complete")),
    `expected the platform-completeness warning, got: ${JSON.stringify(res.warnings)}`,
  )
})

test('verifyEvidence platform:"tdx" accepts an uppercase measurement pin', async () => {
  const { evidence } = await tdxBundle()
  const res = await verifyEvidence(evidence, {
    platform: "tdx",
    measurements: [TDX_MRTD.toUpperCase()],
  })
  assert.equal(res.ok, true)
  assert.equal(res.measurement, TDX_MRTD)
})

test('verifyEvidence platform:"tdx" denies a wrong measurement pin', async () => {
  const { evidence } = await tdxBundle()
  await assert.rejects(
    verifyEvidence(evidence, {
      platform: "tdx",
      measurements: ["ab".repeat(48)],
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "measurement_denied",
  )
})

test('verifyEvidence platform:"tdx" maps a stale anchor to report_data_mismatch', async () => {
  const { evidence } = await tdxBundle()
  await assert.rejects(
    verifyEvidence(evidence, {
      platform: "tdx",
      measurements: [TDX_MRTD],
      expectedReportData: new Uint8Array(48),
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "report_data_mismatch",
  )
})

// RTMR[3] of the TD that produced the fixture. Unlike MRTD, this register is
// extended after launch — on a c8s node with the operator public key bound at
// boot — so it identifies a specific deployment rather than a build. Pinning it
// is what separates "a genuine instance of the audited image" (which anyone can
// stand up, since the image is reproducible) from "this operator's cluster".
const TDX_RTMR3 =
  "21df104d732e863ffd57be4311de7ac2721b29550bc482ec1d2e85d572bfcb9c669b7f498d5910f9ba5a795209f215a6"

test('verifyEvidence platform:"tdx" accepts a matching RTMR[3] pin', async () => {
  const { evidence } = await tdxBundle()
  const res = await verifyEvidence(evidence, {
    platform: "tdx",
    measurements: [TDX_MRTD],
    expectedRtmr3: TDX_RTMR3,
  })
  assert.equal(res.ok, true)
  assert.equal((res.claims.platform_data as Record<string, unknown>).rtmr_3, TDX_RTMR3)
})

test('verifyEvidence platform:"tdx" denies a wrong RTMR[3] pin', async () => {
  const { evidence } = await tdxBundle()
  await assert.rejects(
    verifyEvidence(evidence, {
      platform: "tdx",
      measurements: [TDX_MRTD],
      expectedRtmr3: "ff".repeat(48),
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "rtmr3_denied",
  )
})

// The pin must survive a correct measurement: a matching MRTD says the right
// code booted, and must not be allowed to stand in for deployment identity.
test('verifyEvidence platform:"tdx" denies a wrong RTMR[3] even when MRTD matches', async () => {
  const { evidence } = await tdxBundle()
  await assert.rejects(
    verifyEvidence(evidence, {
      platform: "tdx",
      measurements: [TDX_MRTD],
      expectedRtmr3: TDX_RTMR3.slice(0, 94) + "00",
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "rtmr3_denied",
  )
})

// The register is TDX-only, so a pin combined with an SNP platform must be
// refused up front rather than silently dropped — a pin that looks configured
// and enforces nothing is worse than no pin. "TDX" is the family, though, not
// the bare-metal tag: az-tdx carries the same registers and accepts the pin
// (see az-tdx.test.ts), which is why only the SNP tags appear here.
test("verifyEvidence refuses an RTMR[3] pin on a non-TDX platform", async () => {
  const { evidence } = await tdxBundle()
  for (const platform of ["snp", "az-snp"]) {
    await assert.rejects(
      verifyEvidence(evidence, {
        platform,
        generation: "milan",
        measurements: [TDX_MRTD],
        expectedRtmr3: TDX_RTMR3,
      }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      `platform ${platform} must refuse the pin`,
    )
  }
})

test("verifyEvidence refuses a malformed RTMR[3] pin", async () => {
  const { evidence } = await tdxBundle()
  for (const bad of ["", "deadbeef", "z".repeat(96), TDX_RTMR3.slice(0, 95)]) {
    await assert.rejects(
      verifyEvidence(evidence, {
        platform: "tdx",
        measurements: [TDX_MRTD],
        expectedRtmr3: bad,
      }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      `pin ${JSON.stringify(bad)} must be refused`,
    )
  }
})

// Omitting the pin must stay valid: existing callers keep working, and the
// result then carries no rtmr3_match at all.
test('verifyEvidence platform:"tdx" without a pin does not check RTMR[3]', async () => {
  const { evidence } = await tdxBundle()
  const res = await verifyEvidence(evidence, {
    platform: "tdx",
    measurements: [TDX_MRTD],
  })
  assert.equal(res.ok, true)
})

// ---------------------------------------------------------------------------
// The TDX image tuple: MRTD + RTMR[1] + RTMR[2] pinned as one unit
// ---------------------------------------------------------------------------

// RTMR[1]/RTMR[2] of the TD that produced the fixture: the guest kernel and
// rootfs measurements that, together with MRTD, form the complete image
// identity — the tuple a build publishes in its image manifest.
const TDX_RTMR1 =
  "e0aaa1f273b80e1e4e5032b789f34fc3f78c88719717b266cb3152aa4bc6490f13fe3a9cea8e00b48a3719074e06c05a"
const TDX_RTMR2 =
  "15d4452b636e411b9c85a9fdb8b9c75b8ac7abb7eafe846aed987495a8b44b3b22a9681521961b382bdfe170efc4adeb"
const TDX_IMAGE = {
  mrtd: TDX_MRTD,
  rtmr1: TDX_RTMR1,
  rtmr2: TDX_RTMR2,
}

test("verifyTdxEvidence matches TDX image and deployment checks and missing-pin warnings", async () => {
  const { evidence } = await tdxBundle()
  const pinned = {
    tdxImage: TDX_IMAGE,
    expectedRtmr3: TDX_RTMR3,
  }
  for (const options of [{}, pinned]) {
    assert.deepEqual(
      await verifyTdxEvidence(evidence, {
        tdxCollateral: TDX_COLLATERAL,
        ...options,
      }),
      await verifyEvidence(evidence, {
        platform: "tdx",
        ...options,
      }),
    )
  }
  await assert.rejects(
    verifyTdxEvidence(evidence, {
      tdxCollateral: TDX_COLLATERAL,
      expectedRtmr3: "ff".repeat(48),
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "rtmr3_denied",
  )
  const options = {
    tdxCollateral: TDX_COLLATERAL,
    snpCrl: new Uint8Array(),
  }
  await assert.rejects(
    // @ts-expect-error TDX uses Intel collateral.
    verifyTdxEvidence(evidence, options),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
})

test('verifyEvidence platform:"tdx" accepts a matching image tuple', async () => {
  const { evidence } = await tdxBundle()
  // The tuple's MRTD joins the allowlist, so no separate `measurements` pin is
  // needed; the result reports both registers as compared.
  const res = await verifyEvidence(evidence, {
    platform: "tdx",
    tdxImage: TDX_IMAGE,
  })
  assert.equal(res.ok, true)
  assert.equal(res.measurement, TDX_MRTD)
  assert.deepEqual(res.rtmrsPinned, [`1:${TDX_RTMR1}`, `2:${TDX_RTMR2}`])
  assert.ok(!res.warnings.some((w) => w.includes("not platform-complete")))
})

test("a full tuple pin also records RTMR[3] when that pin is set", async () => {
  const { evidence } = await tdxBundle()
  const res = await verifyEvidence(evidence, {
    platform: "tdx",
    tdxImage: TDX_IMAGE,
    expectedRtmr3: TDX_RTMR3,
  })
  assert.deepEqual(res.rtmrsPinned, [`1:${TDX_RTMR1}`, `2:${TDX_RTMR2}`, `3:${TDX_RTMR3}`])
})

// A matching MRTD must not stand in for the image: the same firmware boots
// any guest kernel/rootfs, so a diverging RTMR[1] or RTMR[2] is a different
// image and fails with the register-precise code.
test("a wrong RTMR[1] or RTMR[2] fails with rtmr_denied even when MRTD matches", async () => {
  const { evidence } = await tdxBundle()
  for (const bad of [
    {
      ...TDX_IMAGE,
      rtmr1: "ff".repeat(48),
    },
    {
      ...TDX_IMAGE,
      rtmr2: TDX_RTMR2.slice(0, 94) + "00",
    },
  ]) {
    await assert.rejects(
      verifyEvidence(evidence, {
        platform: "tdx",
        tdxImage: bad,
      }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "rtmr_denied",
    )
  }
})
test("verifyEvidence refuses tdxImage next to a measurements list", async () => {
  const { evidence } = await tdxBundle()
  await assert.rejects(
    verifyEvidence(evidence, {
      platform: "tdx",
      measurements: ["ab".repeat(48)],
      tdxImage: TDX_IMAGE,
    }),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "invalid_request" &&
      e.message.includes("mutually exclusive"),
  )
})

// All three registers or none: a partial tuple would silently verify only
// part of the image, so it is refused up front — as are bad hex, uppercase
// (the claims are lowercase and comparisons are byte-exact), and wrong length.
test("a partial or malformed tuple is refused with invalid_request", async () => {
  const { evidence } = await tdxBundle()
  const partials = [
    {
      rtmr1: TDX_RTMR1,
      rtmr2: TDX_RTMR2,
    },
    {
      mrtd: TDX_MRTD,
      rtmr2: TDX_RTMR2,
    },
    {
      mrtd: TDX_MRTD,
      rtmr1: TDX_RTMR1,
    },
    {
      ...TDX_IMAGE,
      rtmr1: "",
    },
    {
      ...TDX_IMAGE,
      mrtd: "zz".repeat(48),
    },
    {
      ...TDX_IMAGE,
      rtmr2: TDX_RTMR2.toUpperCase(),
    },
    {
      ...TDX_IMAGE,
      rtmr1: TDX_RTMR1.slice(0, 95),
    },
  ]
  for (const bad of partials) {
    await assert.rejects(
      verifyEvidence(evidence, {
        platform: "tdx",
        tdxImage: bad as unknown as typeof TDX_IMAGE,
      }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      `tuple ${JSON.stringify(bad).slice(0, 60)}… must be refused`,
    )
  }
})

// An absent or malformed claim must fail closed, never read as "held": a
// verifier build whose claims omit the registers cannot vouch for the pin.
// Real evidence always carries them, so the fail-closed paths are exercised
// directly on hand-built results.
test("enforceTdxImagePins fails closed on absent or malformed register claims", () => {
  const base = {
    platform: "tdx",
    passed: true,
    report_data_match: null,
  }
  for (const claims of [
    {
      launch_digest: TDX_MRTD,
    }, // no platform_data at all
    {
      launch_digest: TDX_MRTD,
      platform_data: {},
    }, // registers absent
    {
      launch_digest: TDX_MRTD,
      platform_data: {
        rtmr_1: TDX_RTMR1,
      },
    }, // rtmr_2 absent
    // present but not a comparable register encoding
    {
      launch_digest: TDX_MRTD,
      platform_data: {
        rtmr_1: TDX_RTMR1.toUpperCase(),
        rtmr_2: TDX_RTMR2,
      },
    },
    {
      launch_digest: TDX_MRTD,
      platform_data: {
        rtmr_1: "abcd",
        rtmr_2: TDX_RTMR2,
      },
    },
    {
      launch_digest: TDX_MRTD,
      platform_data: {
        rtmr_1: 7,
        rtmr_2: TDX_RTMR2,
      },
    },
  ]) {
    const result: WasmVerifyResult = { ...base, claims }
    assert.throws(
      () => enforceTdxImagePins(result, TDX_IMAGE),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "rtmr_denied",
      `claims ${JSON.stringify(claims).slice(0, 80)}… must fail closed`,
    )
  }
  // The same helper passes on well-formed matching claims.
  const ok = enforceTdxImagePins(
    {
      ...base,
      claims: {
        launch_digest: TDX_MRTD,
        platform_data: {
          rtmr_1: TDX_RTMR1,
          rtmr_2: TDX_RTMR2,
        },
      },
    },
    TDX_IMAGE,
  )
  assert.deepEqual(ok, [`1:${TDX_RTMR1}`, `2:${TDX_RTMR2}`])
})

// Mirror of the expectedRtmr3 platform rule: the registers exist only on TDX
// (SNP's launch measurement already covers the full image by design), so a
// tuple combined with an SNP platform is a policy error, never ignored — and,
// equally, never refused on az-tdx, which has the registers.
test("verifyEvidence refuses an image tuple on a non-TDX platform", async () => {
  const { evidence } = await tdxBundle()
  for (const platform of ["snp", "az-snp"]) {
    await assert.rejects(
      verifyEvidence(evidence, {
        platform,
        generation: "milan",
        tdxImage: TDX_IMAGE,
      }),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      `platform ${platform} must refuse the tuple`,
    )
  }
})

// ---------------------------------------------------------------------------
// RTMR[3] measured policies: a node that extends RTMR[3] once per allowlist
// policy after the operator-key seed, and reports the list next to the quote
// ---------------------------------------------------------------------------

interface MeasuredPoliciesVector {
  anchor_pem: string
  seed_hex: string
  digests: string[]
  rtmr3_after_hex: string[]
}

async function measuredVector(): Promise<MeasuredPoliciesVector> {
  const path = join(FIX, "..", "..", "test-vectors", "rtmr3_measured_policies_vector.json")
  return JSON.parse(await readFile(path, "utf8")) as MeasuredPoliciesVector
}

// Shared with the Go implementation: seed = SHA-384(0^48 ‖ SHA-384(anchor)),
// then one extend per digest.
test("measured-policy replay matches the Go golden vector", async () => {
  const v = await measuredVector()
  const anchorDigest = createHash("sha384").update(utf8ToBytes(v.anchor_pem)).digest()
  const seed = createHash("sha384").update(new Uint8Array(48)).update(anchorDigest).digest()
  assert.equal(seed.toString("hex"), v.seed_hex, "seed from the anchor PEM")

  let reg: Uint8Array = hexToBytes(v.seed_hex)
  for (const [i, d] of v.digests.entries()) {
    reg = extendRegister(reg, d)
    assert.equal(bytesToHex(reg), v.rtmr3_after_hex[i], `register after ${i + 1} extends`)
  }
})

function rtmr3Result(rtmr3: string): WasmVerifyResult {
  return {
    platform: "tdx",
    passed: true,
    report_data_match: null,
    claims: {
      launch_digest: TDX_MRTD,
      platform_data: {
        rtmr_3: rtmr3,
      },
    },
  }
}

test("enforceRtmr3Pin replays the measured policies from the pinned seed", async () => {
  const v = await measuredVector()
  const seed = hexToBytes(v.seed_hex)
  const cases: { name: string; register: string; measured: string[]; want: string[] }[] = [
    {
      name: "register is the bare seed",
      register: v.seed_hex,
      measured: v.digests,
      want: [],
    },
    {
      name: "seed plus one policy",
      register: v.rtmr3_after_hex[0],
      measured: v.digests.slice(0, 1),
      want: v.digests.slice(0, 1),
    },
    {
      name: "seed plus two policies",
      register: v.rtmr3_after_hex[1],
      measured: v.digests,
      want: v.digests,
    },
    {
      name: "list ahead of the quote",
      register: v.rtmr3_after_hex[0],
      measured: v.digests,
      want: v.digests.slice(0, 1),
    },
  ]
  for (const c of cases) {
    assert.deepEqual(enforceRtmr3Pin(rtmr3Result(c.register), seed, c.measured), c.want, c.name)
  }
})

test("enforceRtmr3Pin denies a register the measured policies do not replay to", async () => {
  const v = await measuredVector()
  const seed = hexToBytes(v.seed_hex)
  const cases: { name: string; register: string; measured: string[] }[] = [
    {
      name: "unrelated register",
      register: "ff".repeat(48),
      measured: v.digests,
    },
    {
      name: "list behind the quote",
      register: v.rtmr3_after_hex[1],
      measured: [v.digests[0]],
    },
    {
      name: "list out of order",
      register: v.rtmr3_after_hex[1],
      measured: [...v.digests].reverse(),
    },
    {
      name: "malformed claim",
      register: "zz".repeat(48),
      measured: v.digests,
    },
  ]
  for (const c of cases) {
    assert.throws(
      () => enforceRtmr3Pin(rtmr3Result(c.register), seed, c.measured),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "rtmr3_denied",
      c.name,
    )
  }
})

// With no list the claim must equal the pin exactly, even past the verifier.
test("enforceRtmr3Pin without measured policies compares the claim exactly", async () => {
  const v = await measuredVector()
  const seed = hexToBytes(v.seed_hex)
  assert.deepEqual(enforceRtmr3Pin(rtmr3Result(v.seed_hex), seed, []), [])
  for (const register of [v.rtmr3_after_hex[0], "zz".repeat(48)]) {
    assert.throws(
      () => enforceRtmr3Pin(rtmr3Result(register), seed, []),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "rtmr3_denied",
      register,
    )
  }
})

const D1 = "sha256:" + "1".repeat(64)

// The live TD's RTMR[3] equals the pin, so the list is accepted without a
// replay. The pin then skips the WASM comparison: a wrong pin is denied by
// the replay in JS, not by the verifier's own RTMR[3] check.
test('verifyEvidence platform:"tdx" accepts a measured list when RTMR[3] equals the pin', async () => {
  const { evidence } = await tdxBundle()
  const res = await verifyEvidence(evidence, {
    platform: "tdx",
    measurements: [TDX_MRTD],
    expectedRtmr3: TDX_RTMR3,
    measuredPolicies: [D1],
  })
  assert.equal(res.ok, true)
  assert.equal(res.verdict, "verified")
  assert.equal(res.measuredPolicies, undefined)
  assert.ok(!res.warnings.some((w) => w.includes("none judged")))
  assert.ok(res.rtmrsPinned?.includes(`3:${TDX_RTMR3}`))
})

// The live TD does not measure its policies: RTMR[3] is the bare seed.
test("verifyEvidence pinPolicies fails a node whose RTMR[3] replays no policy", async () => {
  const { evidence } = await tdxBundle()
  await assert.rejects(
    verifyEvidence(evidence, {
      platform: "tdx",
      tdxImage: TDX_IMAGE,
      expectedRtmr3: TDX_RTMR3,
      measuredPolicies: [D1],
      pinPolicies: [D1],
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "policy_history_absent",
  )
})

test("verifyEvidence refuses pinPolicies and nonceBound it cannot enforce", async () => {
  const { evidence } = await tdxBundle()
  const base = {
    platform: "tdx",
    tdxImage: TDX_IMAGE,
  }
  const cases: { name: string; opts: VerifyEvidenceOptions }[] = [
    {
      name: "pinPolicies without expectedRtmr3",
      opts: {
        ...base,
        pinPolicies: [D1],
      },
    },
    {
      name: "pinPolicies with expectedRtmr3 but no tdxImage",
      opts: {
        platform: "tdx",
        measurements: [TDX_MRTD],
        expectedRtmr3: TDX_RTMR3,
        pinPolicies: [D1],
      },
    },
    {
      name: "empty pinPolicies",
      opts: {
        ...base,
        expectedRtmr3: TDX_RTMR3,
        pinPolicies: [],
      },
    },
    {
      name: "non-canonical pinPolicies entry",
      opts: {
        ...base,
        expectedRtmr3: TDX_RTMR3,
        pinPolicies: [D1.toUpperCase()],
      },
    },
    {
      name: "nonceBound without expectedReportData",
      opts: {
        ...base,
        nonceBound: true,
      },
    },
  ]
  for (const c of cases) {
    await assert.rejects(
      verifyEvidence(evidence, c.opts),
      (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
      c.name,
    )
  }
})

test("an image pinned by hand does not admit an RTMR[3] pin, as in c8s verify", async () => {
  const { evidence } = await tdxBundle()
  await assert.rejects(
    verifyEvidence(evidence, {
      platform: "tdx",
      measurements: [TDX_MRTD],
      rtmrs: {
        1: TDX_RTMR1,
        2: TDX_RTMR2,
        3: TDX_RTMR3,
      },
      pinPolicies: [D1],
    }),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "invalid_request" &&
      e.message.includes("rtmrs[1] and rtmrs[2] do not count"),
  )
})

test("a wrong RTMR[3] pin goes through WASM without a list and through the replay with one", async () => {
  const { evidence } = await tdxBundle()
  const base = {
    platform: "tdx",
    measurements: [TDX_MRTD],
    expectedRtmr3: "ff".repeat(48),
  }
  await assert.rejects(
    verifyEvidence(evidence, base),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "rtmr3_denied" &&
      (e.details.failures as string[]).includes("rtmr_match[3]"),
  )
  await assert.rejects(
    verifyEvidence(evidence, {
      ...base,
      measuredPolicies: [D1],
    }),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "rtmr3_denied" &&
      e.message.includes("does not replay"),
  )
})

test("verifyEvidence refuses a malformed or oversized measured list under an RTMR[3] pin", async () => {
  const { evidence } = await tdxBundle()
  const bad: unknown[] = [
    "sha256:" + "1".repeat(64),
    [D1.toUpperCase()],
    ["SHA256:" + "1".repeat(64)],
    ["sha256:" + "1".repeat(63)],
    ["sha256:" + "1".repeat(64) + "\n"],
    ["1".repeat(64)],
    [42],
    Array.from(
      {
        length: MAX_MEASURED_POLICIES + 1,
      },
      () => D1,
    ),
  ]
  for (const measuredPolicies of bad) {
    await assert.rejects(
      verifyEvidence(evidence, {
        platform: "tdx",
        measurements: [TDX_MRTD],
        expectedRtmr3: TDX_RTMR3,
        measuredPolicies: measuredPolicies as string[],
      }),
      (e: unknown) =>
        e instanceof C8sVerifyError &&
        e.code === "rtmr3_denied" &&
        e.message.includes("measured policy list is malformed"),
      `list ${JSON.stringify(measuredPolicies).slice(0, 80)} must be refused`,
    )
  }
  const res = await verifyEvidence(evidence, {
    platform: "tdx",
    measurements: [TDX_MRTD],
    expectedRtmr3: TDX_RTMR3,
    measuredPolicies: Array.from(
      {
        length: MAX_MEASURED_POLICIES,
      },
      () => D1,
    ),
  })
  assert.equal(res.ok, true, `${MAX_MEASURED_POLICIES} entries are allowed`)
})

test("verifyEvidence ignores the measured list without an RTMR[3] pin", async () => {
  const { evidence } = await tdxBundle()
  const res = await verifyEvidence(evidence, {
    platform: "tdx",
    measurements: [TDX_MRTD],
    measuredPolicies: ["not a digest"],
  })
  assert.equal(res.ok, true)
  assert.equal(res.measuredPolicies, undefined)
})

test("verifyEvidence pins init-data and RTMR[1]/RTMR[2] by hand", async () => {
  const { evidence } = await tdxBundle()
  const base = {
    platform: "tdx",
    measurements: [TDX_MRTD],
  }
  const res = await verifyEvidence(evidence, {
    ...base,
    initDataHash: "00".repeat(32),
    rtmrs: {
      1: "e0aaa1f273b80e1e4e5032b789f34fc3f78c88719717b266cb3152aa4bc6490f13fe3a9cea8e00b48a3719074e06c05a",
      2: "15d4452b636e411b9c85a9fdb8b9c75b8ac7abb7eafe846aed987495a8b44b3b22a9681521961b382bdfe170efc4adeb",
    },
  })
  assert.equal(res.verdict, "verified")
  assert.equal(res.rtmrsPinned?.length, 2)
  assert.ok(!res.warnings.some((w) => w.includes("not platform-complete")))
  await assert.rejects(
    verifyEvidence(evidence, {
      ...base,
      initDataHash: "11".repeat(32),
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "init_data_denied",
  )
  await assert.rejects(
    verifyEvidence(evidence, {
      ...base,
      rtmrs: {
        1: "ff".repeat(48),
      },
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "rtmr_denied",
  )
  await assert.rejects(
    verifyEvidence(evidence, {
      platform: "snp",
      generation: "genoa",
      rtmrs: {
        1: "ff".repeat(48),
      },
    }),
    (e: unknown) => e instanceof C8sVerifyError && e.code === "invalid_request",
  )
})
