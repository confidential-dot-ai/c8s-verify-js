// What every entry of a measurements document shares, whatever its TEE
// family: the launch binding, the unique name and the digest readers.

import { fail } from "./errors.js"
import { CANONICAL_REGISTER_HEX } from "./formats.js"
import { stringValue as str } from "./published-wire.js"
import type { JsonValue } from "./strict-json.js"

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

/** Whether an entry binds the launch of the guests it admits (cdschain BindsLaunch). */
export function bindsLaunch(image: LaunchBinding): boolean {
  return (
    image.approverKey !== undefined ||
    image.launchFile !== undefined ||
    image.launchFileDigest !== undefined
  )
}

/** A list with at least one item. */
export type NonEmpty<T> = [T, ...T[]]

/** What every entry of one document is read under. */
export interface Reading {
  at: string
  version: string
  names: Set<string>
}

/** One TEE family's entries of a measurements document. */
export interface MeasurementsFamily<Doc> {
  /** The family's document of `entries`, each read under `reading`. */
  read(entries: NonEmpty<JsonValue>, reading: Reading): Doc
}

/** The binding members an entry may carry. */
export const BINDING_MEMBERS = ["approver_key", "launch_file", "launch_file_digest"]

export function isNonEmpty<T>(items: T[]): items is NonEmpty<T> {
  return items.length > 0
}

export function mapNonEmpty<T, U>(items: NonEmpty<T>, f: (item: T, i: number) => U): NonEmpty<U> {
  const [first, ...rest] = items
  return [f(first, 0), ...rest.map((item, i) => f(item, i + 1))]
}

export function uniqueName(m: Map<string, JsonValue>, where: string, names: Set<string>): string {
  const name = str(m.get("name"), `${where}.name`)
  if (name.trim() === "" || names.has(name)) {
    throw new Error(`${where}: a name is required and unique`)
  }
  names.add(name)
  return name
}

/** An entry's launch binding, its digest read by `digest`. */
export function launchBinding(
  m: Map<string, JsonValue>,
  where: string,
  reading: Reading,
  digest: (value: JsonValue | undefined, at: string) => string,
): LaunchBinding {
  const kinds = [...BINDING_MEMBERS, "launch_file_field"].filter((b) => m.has(b))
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

/** A SHA-384 digest or register: 96 lowercase hex characters. */
export function sha384Digest(value: JsonValue | undefined, at: string): string {
  const s = str(value, at)
  if (!CANONICAL_REGISTER_HEX.test(s)) {
    throw new Error(`${at}: must be 96 lowercase hex characters`)
  }
  return s
}
