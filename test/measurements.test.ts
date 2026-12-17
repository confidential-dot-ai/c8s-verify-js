import { test } from "node:test"
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

import { C8sVerifyError } from "../src/errors.js"
import { readMeasurements } from "../src/measurements.js"
import type { SnpImagePin } from "../src/measurements-snp.js"
import { tdxImages } from "../src/measurements-tdx.js"

// `c8s measurements derive --tee sev-snp` of the v0.140.0 Trust Authority manifest.
const SAMPLE = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "ta-images-sev-snp.json")
const M = "0b".repeat(48)
const DIGEST = "ab".repeat(32)

/** A one-entry document; `fields` are the entry's JSON members after its name. */
const doc = (tee: string, fields: string, version = "2") =>
  `{"schema_version":"${version}","tee":"${tee}","measurements":[{"name":"image"${fields}}]}`
const snp = (fields: string, version?: string) =>
  doc("sev-snp", `,"measurement":"${M}"${fields}`, version)

test("a SEV-SNP measurements document reads into its family's images", async () => {
  const read = readMeasurements(await readFile(SAMPLE, "utf8"), "taImages")
  assert.equal(read.tee, "sev-snp")
  assert.deepEqual(
    read.images.map((image) => image.name),
    ["ta-v0.140.0-smp2", "ta-v0.140.0-smp4", "ta-v0.140.0-smp8", "ta-v0.140.0-smp16"],
  )
  assert.equal(
    read.images[0].measurement,
    "0bc90a1ad69820f1cc3a144db1ed91d8b53e4ff16e3766b06c33297e117d6df4a863de634e2b887f4efe3429ceb6eb8e",
  )
})

test("an entry carries its launch binding as written, and snp is an alias of sev-snp", () => {
  const cases = [
    ["approver_key", "approverKey", "PEM"],
    ["launch_file", "launchFile", "file"],
    ["launch_file_digest", "launchFileDigest", DIGEST],
  ]
  for (const [field, key, value] of cases) {
    const read = readMeasurements(snp(`,"${field}":"${value}"`), "t")
    assert.deepEqual(
      read.images,
      [
        {
          name: "image",
          measurement: M,
          [key]: value,
        },
      ],
      field,
    )
  }
  const alias = readMeasurements(doc("snp", `,"measurement":"${M}"`, "1"), "t")
  assert.deepEqual(alias, {
    tee: "sev-snp",
    images: [
      {
        name: "image",
        measurement: M,
      },
    ],
  })
})

test("a measurements document the reference does not allow is refused", () => {
  const cases: [string, RegExp][] = [
    [doc("sev-snp", ""), /missing member "measurement"/],
    [doc("sev-snp", `,"measurement":"${DIGEST}"`), /measurement: must be 96 lowercase hex/],
    [doc("sev-snp", `,"measurement":"${M.toUpperCase()}"`), /must be 96 lowercase hex/],
    [snp(`,"mrtd":"${M}"`), /unknown member "mrtd"/],
    [snp(`,"rtmr":[null]`), /unknown member "rtmr"/],
    [doc("tdx", `,"mrtd":"${M}","measurement":"${M}"`), /unknown member "measurement"/],
    [snp(`,"launch_file":"f","approver_key":"k"`), /at most one launch binding/],
    [snp(`,"launch_file":"f"`, "1"), /launch_file requires schema_version 2 or 3/],
    [snp(`,"launch_file_digest":"${M}"`), /launch_file_digest: must be 64 lowercase hex/],
    [snp(`,"launch_file_field":"init_data"`), /unknown member "launch_file_field"/],
    [snp(`,"chip_id":"00"`), /unknown member "chip_id"/],
  ]
  for (const [refused, pattern] of cases) {
    assert.throws(
      () => readMeasurements(refused, "t"),
      (e: unknown) =>
        e instanceof C8sVerifyError && e.code === "published_denied" && pattern.test(e.message),
      refused,
    )
  }
  assert.throws(
    () => readMeasurements(doc("az-snp", `,"measurement":"${M}"`), "t"),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "unsupported" &&
      e.message === "t: only a tdx or sev-snp measurements document is supported",
  )
})

test("the TDX narrowing returns a TDX document's images and refuses a SEV-SNP document by name", async () => {
  const tdx = readMeasurements(doc("tdx", `,"mrtd":"${M}"`), "t")
  assert.deepEqual(tdxImages(tdx, "t"), [
    {
      name: "image",
      mrtd: M,
    },
  ])
  const snp = readMeasurements(await readFile(SAMPLE, "utf8"), "taImages")
  assert.throws(
    () => tdxImages(snp, "taImages"),
    (e: unknown) =>
      e instanceof C8sVerifyError &&
      e.code === "unsupported" &&
      e.message === "taImages: a SEV-SNP measurements document is not supported",
  )
})

test("an image's type holds at most one launch binding", () => {
  const both = {
    name: "image",
    measurement: M,
    launchFile: "f",
    approverKey: "k",
  }
  // @ts-expect-error An image binds at most one launch.
  const image: SnpImagePin = both
  assert.equal(image.name, "image")
})
