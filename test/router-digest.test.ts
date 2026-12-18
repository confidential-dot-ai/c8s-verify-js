// routerDigest: the allowlist digest a router_digest_changed refusal's mesh
// leaf names, verified against the mesh CA the handshake trusted.

import { test } from "node:test"
import assert from "node:assert/strict"

import { routerDigest } from "../src/index.js"
import { C8sVerifyError } from "../src/errors.js"
import {
  basicConstraintsExt,
  encodeMatchedWorkload,
  extension,
  keyUsageExt,
  mintLeaf,
  mintSelfSigned,
  OID_15_DER,
} from "./mint-cert.js"
import { loadFixtures } from "./helpers.js"

const DIGEST = new Uint8Array(32).fill(0x5a)

const isError = (code: string) => (e: unknown) => e instanceof C8sVerifyError && e.code === code

async function stamped(stamp = encodeMatchedWorkload("router", "7", DIGEST)) {
  const { caDer, caKeyPem, meshCaPem } = await loadFixtures()
  const leaf = mintLeaf(caDer, caKeyPem, {
    extensions: [extension(OID_15_DER, stamp)],
  })
  return {
    taCertPem: leaf.leafPem + meshCaPem,
    meshCaPem,
  }
}

test("routerDigest reads the stamp of a leaf that chains to the mesh CA", async () => {
  const { taCertPem, meshCaPem } = await stamped()
  assert.deepEqual(await routerDigest(taCertPem, meshCaPem), DIGEST)
})

test("routerDigest is empty for an unstamped leaf", async () => {
  const { caDer, caKeyPem, meshCaPem } = await loadFixtures()
  const leaf = mintLeaf(caDer, caKeyPem)
  assert.deepEqual(await routerDigest(leaf.leafPem, meshCaPem), new Uint8Array(0))
})

test("routerDigest accepts any CA of a multi-block anchor", async () => {
  const other = mintSelfSigned({
    subjectCN: "other mesh CA",
    extensions: [basicConstraintsExt(true), keyUsageExt(true)],
  })
  const { taCertPem, meshCaPem } = await stamped()
  assert.deepEqual(await routerDigest(taCertPem, other.leafPem + meshCaPem), DIGEST)
})

test("routerDigest refuses a leaf from another CA, even when it brings that CA", async () => {
  const other = mintSelfSigned({
    subjectCN: "other mesh CA",
    extensions: [basicConstraintsExt(true), keyUsageExt(true)],
  })
  const forged = mintLeaf(other.leafDer, other.leafKeyPem, {
    extensions: [extension(OID_15_DER, encodeMatchedWorkload("router", "7", DIGEST))],
  })
  const { meshCaPem } = await loadFixtures()
  await assert.rejects(
    routerDigest(forged.leafPem + other.leafPem, meshCaPem),
    isError("cert_chain"),
  )
})

test("routerDigest refuses a leaf block that is not base64 as invalid_cert", async () => {
  const { taCertPem, meshCaPem } = await stamped()
  const damaged = taCertPem.replace(
    "-----BEGIN CERTIFICATE-----\n",
    "-----BEGIN CERTIFICATE-----\n*",
  )
  await assert.rejects(routerDigest(damaged, meshCaPem), isError("invalid_cert"))
})

test("routerDigest checks validity at the given time", async () => {
  const { taCertPem, meshCaPem } = await stamped()
  await assert.rejects(
    routerDigest(taCertPem, meshCaPem, {
      at: new Date("2100-01-01T00:00:00Z"),
    }),
    isError("invalid_cert"),
  )
})

test("routerDigest refuses an invalid time before checking the leaf", async () => {
  const { taCertPem, meshCaPem } = await stamped()
  await assert.rejects(
    routerDigest(taCertPem, meshCaPem, {
      at: new Date(NaN),
    }),
    isError("invalid_request"),
  )
})

test("routerDigest refuses a damaged stamp and missing certificates", async () => {
  const damaged = await stamped(new Uint8Array([0x30, 0x00]))
  await assert.rejects(
    routerDigest(damaged.taCertPem, damaged.meshCaPem),
    isError("workload_invalid"),
  )
  const { taCertPem, meshCaPem } = await stamped()
  await assert.rejects(routerDigest("", meshCaPem), isError("invalid_cert"))
  await assert.rejects(routerDigest(taCertPem, ""), isError("invalid_cert"))
})

test("routerDigest refuses a leaf that asserts basicConstraints cA=TRUE", async () => {
  const { caDer, caKeyPem, meshCaPem } = await loadFixtures()
  const caLeaf = mintLeaf(caDer, caKeyPem, {
    extensions: [
      basicConstraintsExt(true),
      extension(OID_15_DER, encodeMatchedWorkload("router", "7", DIGEST)),
    ],
  })
  await assert.rejects(routerDigest(caLeaf.leafPem + meshCaPem, meshCaPem), isError("cert_chain"))
})
