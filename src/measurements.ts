// A measurements document (attestation-go refvalues): the images one TEE
// family may run, read as refvalues.Parse reads it. measurements-tdx.ts and
// measurements-snp.ts read each family's entries.

import { utf8ToBytes } from "./base64.js"
import { fail } from "./errors.js"
import {
  isNonEmpty,
  type MeasurementsFamily,
  type NonEmpty,
  type Reading,
} from "./measurements-entry.js"
import { snpMeasurements, type SnpMeasurements } from "./measurements-snp.js"
import { tdxMeasurements, type TdxMeasurements } from "./measurements-tdx.js"
import { decoding, object, stringValue as str } from "./published-wire.js"
import { parseStrictJson, type JsonValue } from "./strict-json.js"

/** A document's images, at least one, tagged with their TEE family. */
export type Measurements = TdxMeasurements | SnpMeasurements

const FAMILIES = new Map<string, MeasurementsFamily<Measurements>>([
  ["tdx", tdxMeasurements],
  ["sev-snp", snpMeasurements],
  ["snp", snpMeasurements],
])

/** Read a measurements document of either TEE family. */
export function readMeasurements(doc: string | Uint8Array, at: string): Measurements {
  return decoding(at, () => {
    const top = object(parseStrictJson(typeof doc === "string" ? utf8ToBytes(doc) : doc), at, [
      "schema_version",
      "tee",
      "measurements",
    ])
    const reading: Reading = {
      at,
      version: schemaVersion(top("schema_version")),
      names: new Set(),
    }
    const family = familyOf(top("tee"), at)
    return family.read(imageEntries(top("measurements")), reading)
  })
}

function schemaVersion(value: JsonValue | undefined): string {
  const version = str(value, "schema_version")
  if (!["1", "2", "3"].includes(version)) {
    throw new Error(`schema_version ${version}`)
  }
  return version
}

function familyOf(value: JsonValue | undefined, at: string): MeasurementsFamily<Measurements> {
  const family = FAMILIES.get(str(value, "tee"))
  if (family === undefined) {
    fail("unsupported", `${at}: only a tdx or sev-snp measurements document is supported`)
  }
  return family
}

function imageEntries(value: JsonValue | undefined): NonEmpty<JsonValue> {
  if (value?.kind !== "array" || !isNonEmpty(value.items)) {
    throw new Error("measurements must name at least one image")
  }
  return value.items
}
