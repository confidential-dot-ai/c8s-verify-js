// The TDX entries of a measurements document: MRTD, RTMR[1] and RTMR[2],
// and a launch binding whose digest is SHA-384.

import { fail } from "./errors.js"
import {
  BINDING_MEMBERS,
  launchBinding,
  mapNonEmpty,
  sha384Digest,
  uniqueName,
  type LaunchBinding,
  type MeasurementsFamily,
  type NonEmpty,
  type Reading,
} from "./measurements-entry.js"
import type { SnpMeasurements } from "./measurements-snp.js"
import { members } from "./published-wire.js"
import type { JsonValue } from "./strict-json.js"

/** A TDX image's registers (attestation-go refvalues). */
export interface TdxRegisters {
  name: string
  mrtd: string
  rtmr1?: string
  rtmr2?: string
}

/** One TDX image of a measurements document. */
export type ImagePin = TdxRegisters & LaunchBinding

/** A TDX measurements document's images. */
export interface TdxMeasurements<Image = ImagePin> {
  tee: "tdx"
  images: NonEmpty<Image>
}

export const tdxMeasurements: MeasurementsFamily<TdxMeasurements> = {
  read: (entries, reading) => ({
    tee: "tdx",
    images: mapNonEmpty(entries, (entry, i) => tdxImage(entry, `measurements[${i}]`, reading)),
  }),
}

/** The TDX images of a document; a SEV-SNP document is refused by name. */
export function tdxImages<Image extends ImagePin>(
  doc: TdxMeasurements<Image> | SnpMeasurements,
  at: string,
): NonEmpty<Image> {
  if (doc.tee === "sev-snp") {
    fail("unsupported", `${at}: a SEV-SNP measurements document is not supported`)
  }
  return doc.images
}

function tdxImage(entry: JsonValue, where: string, reading: Reading): ImagePin {
  const optional = ["rtmr", ...BINDING_MEMBERS, "launch_file_field"]
  const m = members(entry, where, ["name", "mrtd"], optional)
  const image: TdxRegisters = {
    name: uniqueName(m, where, reading.names),
    mrtd: sha384Digest(m.get("mrtd"), `${where}.mrtd`),
  }
  const rtmr = m.get("rtmr")
  if (rtmr !== undefined) {
    readRtmrs(image, rtmr, where, reading.at)
  }
  return {
    ...image,
    ...launchBinding(m, where, reading, sha384Digest),
  }
}

function readRtmrs(image: TdxRegisters, rtmr: JsonValue, where: string, at: string): void {
  if (rtmr.kind !== "array" || rtmr.items.length > 4) {
    throw new Error(`${where}.rtmr: at most 4 registers`)
  }
  rtmr.items.forEach((v, r) => {
    if (v.kind === "literal" && v.value === null) {
      return
    }
    if (r === 0) {
      throw new Error(`${where}.rtmr[0] must be null`)
    }
    if (r === 3) {
      fail("unsupported", `${at}: ${where} pins RTMR[3], which is not supported`)
    }
    const value = v.kind === "string" && v.value === "" ? "0".repeat(96) : undefined
    image[r === 1 ? "rtmr1" : "rtmr2"] = value ?? sha384Digest(v, `${where}.rtmr[${r}]`)
  })
}
