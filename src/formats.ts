// Canonical values are lowercase only; caller register pins accept either case.

/** A canonical SHA-256 digest: `sha256:` and 64 lowercase hex characters. */
export const CANONICAL_SHA256_DIGEST = /^sha256:[0-9a-f]{64}$/

/** A canonical TDX register value: 96 lowercase hex characters (48 bytes, SHA-384). */
export const CANONICAL_REGISTER_HEX = /^[0-9a-f]{96}$/

/** A caller's TDX register pin: 96 hex characters in either case, lowercased before comparison. */
export const CALLER_REGISTER_HEX = /^[0-9a-fA-F]{96}$/
