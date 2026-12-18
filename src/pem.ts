// PEM <-> DER. Minimal, dependency-free.

import { base64ToBytes, bytesToBase64 } from "./base64.js"
import { C8sVerifyError } from "./errors.js"

/**
 * Decode all PEM blocks of the given label from a string. A block body that
 * is not base64 fails `invalid_cert`.
 * @returns DER bodies, in order
 */
export function decodePEM(pem: string, label = "CERTIFICATE"): Uint8Array[] {
  // A scan, not a lazy regex: with many BEGIN lines and no END the regex
  // rescans the rest of the input from each one, quadratic in its length.
  const begin = `-----BEGIN ${label}-----`
  const end = `-----END ${label}-----`
  const out: Uint8Array[] = []
  let from = 0
  for (;;) {
    const start = pem.indexOf(begin, from)
    if (start < 0) {
      return out
    }
    const body = start + begin.length
    const stop = pem.indexOf(end, body)
    // A BEGIN without a matching END is a truncated or damaged PEM input.
    if (stop < 0) {
      throw new C8sVerifyError("invalid_cert", `truncated PEM ${label} block: missing ${end}`)
    }
    try {
      out.push(base64ToBytes(pem.slice(body, stop)))
    } catch (e) {
      throw new C8sVerifyError("invalid_cert", `PEM ${label} block is not base64`, {
        cause: e,
      })
    }
    from = stop + end.length
  }
}

/**
 * Decode exactly one PEM block, throwing if zero or more than one is present.
 */
export function decodeOnePEM(pem: string, label = "CERTIFICATE"): Uint8Array {
  const blocks = decodePEM(pem, label)
  if (blocks.length === 0) {
    throw new C8sVerifyError("invalid_cert", `no PEM ${label} block found`)
  }
  if (blocks.length > 1) {
    throw new C8sVerifyError(
      "invalid_cert",
      `expected exactly one PEM ${label} block, got ${blocks.length}`,
    )
  }
  return blocks[0]
}

/**
 * Encode DER bytes as a PEM block.
 */
export function encodePEM(der: Uint8Array, label = "CERTIFICATE"): string {
  const b64 = bytesToBase64(der)
  const lines = b64.match(/.{1,64}/g) ?? [""]
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`
}
