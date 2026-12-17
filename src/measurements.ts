// A measurements document (attestation-go refvalues): the images one TEE
// family may run, read as refvalues.Parse reads it.

import { utf8ToBytes } from "./base64.js"
import { fail } from "./errors.js"
import { CANONICAL_REGISTER_HEX } from "./formats.js"
import { decoding, hash, members, object, stringValue as str } from "./published-wire.js"
import { parseStrictJson, type JsonValue } from "./strict-json.js"

/** A binding to the approver key (PEM) that signs the launch configuration. */
export interface ApproverKeyBinding {
  approverKey: string
  launchFile?: never
  launchFileDigest?: never
}

/** A binding to the launch file's exact bytes. */
export interface LaunchFileBinding {
  launchFile: string
  approverKey?: never
  launchFileDigest?: never
}

/** A binding to the launch file's digest (lowercase hex). */
export interface LaunchFileDigestBinding {
  launchFileDigest: string
  approverKey?: never
  launchFile?: never
}

/** No launch binding. */
export interface Unbound {
  approverKey?: never
  launchFile?: never
  launchFileDigest?: never
}

/** An entry's launch binding: one of its three kinds, or none. */
export type LaunchBinding =
  | ApproverKeyBinding
  | LaunchFileBinding
  | LaunchFileDigestBinding
  | Unbound

/** A TDX image's registers (attestation-go refvalues). */
export interface TdxRegisters {
  name: string
  mrtd: string
  rtmr1?: string
  rtmr2?: string
}

/** One TDX image of a measurements document. */
export type ImagePin = TdxRegisters & LaunchBinding

/** One SEV-SNP image of a measurements document: its launch measurement and binding. */
export type SnpImagePin = { name: string; measurement: string } & LaunchBinding

/** A list with at least one item. */
export type NonEmpty<T> = [T, ...T[]]

/** A document's images, at least one, tagged with their TEE family. */
export type Measurements =
  | { tee: "tdx"; images: NonEmpty<ImagePin> }
  | { tee: "sev-snp"; images: NonEmpty<SnpImagePin> }

const TEES = new Map<string, Measurements["tee"]>([
  ["tdx", "tdx"],
  ["sev-snp", "sev-snp"],
  ["snp", "sev-snp"],
])
const BINDINGS = ["approver_key", "launch_file", "launch_file_digest", "launch_file_field"]
const SNP_BINDINGS = ["approver_key", "launch_file", "launch_file_digest"]
const sha384Digest = register
const sha256Digest = hash

interface Reading {
  at: string
  version: string
  names: Set<string>
}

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
    const tee = teeOf(top("tee"), at)
    const entries = imageEntries(top("measurements"))
    if (tee === "tdx") {
      return {
        tee,
        images: mapNonEmpty(entries, (entry, i) => tdxImage(entry, `measurements[${i}]`, reading)),
      }
    }
    return {
      tee,
      images: mapNonEmpty(entries, (entry, i) => snpImage(entry, `measurements[${i}]`, reading)),
    }
  })
}

/** The TDX images of a document; a SEV-SNP document is refused by name. */
export function tdxImages(doc: Measurements, at: string): ImagePin[] {
  if (doc.tee === "sev-snp") {
    fail("unsupported", `${at}: a SEV-SNP measurements document is not supported`)
  }
  return doc.images
}

function schemaVersion(value: JsonValue | undefined): string {
  const version = str(value, "schema_version")
  if (!["1", "2", "3"].includes(version)) {
    throw new Error(`schema_version ${version}`)
  }
  return version
}

function teeOf(value: JsonValue | undefined, at: string): Measurements["tee"] {
  const tee = TEES.get(str(value, "tee"))
  if (tee === undefined) {
    fail("unsupported", `${at}: only a tdx or sev-snp measurements document is supported`)
  }
  return tee
}

function imageEntries(value: JsonValue | undefined): NonEmpty<JsonValue> {
  if (value?.kind !== "array" || !isNonEmpty(value.items)) {
    throw new Error("measurements must name at least one image")
  }
  return value.items
}

function isNonEmpty<T>(items: T[]): items is NonEmpty<T> {
  return items.length > 0
}

function mapNonEmpty<T, U>(items: NonEmpty<T>, f: (item: T, i: number) => U): NonEmpty<U> {
  const [first, ...rest] = items
  return [f(first, 0), ...rest.map((item, i) => f(item, i + 1))]
}

function tdxImage(entry: JsonValue, where: string, reading: Reading): ImagePin {
  const m = members(entry, where, ["name", "mrtd"], ["rtmr", ...BINDINGS])
  const image: TdxRegisters = {
    name: uniqueName(m, where, reading.names),
    mrtd: register(m.get("mrtd"), `${where}.mrtd`),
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

function snpImage(entry: JsonValue, where: string, reading: Reading): SnpImagePin {
  const m = members(entry, where, ["name", "measurement"], SNP_BINDINGS)
  return {
    name: uniqueName(m, where, reading.names),
    measurement: register(m.get("measurement"), `${where}.measurement`),
    ...launchBinding(m, where, reading, sha256Digest),
  }
}

function uniqueName(m: Map<string, JsonValue>, where: string, names: Set<string>): string {
  const name = str(m.get("name"), `${where}.name`)
  if (name.trim() === "" || names.has(name)) {
    throw new Error(`${where}: a name is required and unique`)
  }
  names.add(name)
  return name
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
    image[r === 1 ? "rtmr1" : "rtmr2"] = value ?? register(v, `${where}.rtmr[${r}]`)
  })
}

function launchBinding(
  m: Map<string, JsonValue>,
  where: string,
  reading: Reading,
  digest: (value: JsonValue | undefined, at: string) => string,
): LaunchBinding {
  const kinds = BINDINGS.filter((b) => m.has(b))
  checkBindingKinds(kinds, where, reading)
  if (kinds.length === 0) {
    return {}
  }
  const [kind] = kinds
  const value = str(m.get(kind), kind)
  const pinned = kind === "launch_file_digest" ? digest(m.get(kind), `${where}.${kind}`) : value
  if (value === "") {
    throw new Error(`${where}.${kind} is empty`)
  }
  return bindingOf(kind, pinned)
}

function bindingOf(kind: string, value: string): LaunchBinding {
  if (kind === "approver_key") {
    return {
      approverKey: value,
    }
  }
  if (kind === "launch_file") {
    return {
      launchFile: value,
    }
  }
  return {
    launchFileDigest: value,
  }
}

function checkBindingKinds(kinds: string[], where: string, reading: Reading): void {
  if (kinds.length > 1) {
    throw new Error(`${where}: at most one launch binding`)
  }
  if (kinds[0] === "launch_file_field") {
    fail("unsupported", `${reading.at}: ${where}.launch_file_field is not supported`)
  }
  if (kinds.length > 0 && kinds[0] !== "approver_key" && reading.version === "1") {
    throw new Error(`${kinds[0]} requires schema_version 2 or 3`)
  }
}

function register(value: JsonValue | undefined, at: string): string {
  const s = str(value, at)
  if (!CANONICAL_REGISTER_HEX.test(s)) {
    throw new Error(`${at}: must be 96 lowercase hex characters`)
  }
  return s
}
