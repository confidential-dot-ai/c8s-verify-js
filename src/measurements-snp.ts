// The SEV-SNP entries of a measurements document: the launch measurement,
// and a launch binding whose digest is SHA-256 (HOST_DATA).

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
import type { TdxMeasurements } from "./measurements-tdx.js"
import { hash as sha256Digest, members } from "./published-wire.js"
import type { JsonValue } from "./strict-json.js"

/** One SEV-SNP image of a measurements document: its launch measurement and binding. */
export type SnpImagePin = { name: string; measurement: string } & LaunchBinding

/** A SEV-SNP measurements document's images. */
export interface SnpMeasurements<Image = SnpImagePin> {
  tee: "sev-snp"
  images: NonEmpty<Image>
}

export const snpMeasurements: MeasurementsFamily<SnpMeasurements> = {
  read: (entries, reading) => ({
    tee: "sev-snp",
    images: mapNonEmpty(entries, (entry, i) => snpImage(entry, `measurements[${i}]`, reading)),
  }),
}

/** The SEV-SNP images of a document; a TDX document is refused by name. */
export function snpImages<Image extends SnpImagePin>(
  doc: SnpMeasurements<Image> | TdxMeasurements,
  at: string,
): NonEmpty<Image> {
  if (doc.tee === "tdx") {
    fail("unsupported", `${at}: a TDX measurements document is not supported by the SEV-SNP client`)
  }
  return doc.images
}

function snpImage(entry: JsonValue, where: string, reading: Reading): SnpImagePin {
  const m = members(entry, where, ["name", "measurement"], BINDING_MEMBERS)
  return {
    name: uniqueName(m, where, reading.names),
    measurement: sha384Digest(m.get("measurement"), `${where}.measurement`),
    ...launchBinding(m, where, reading, sha256Digest),
  }
}
