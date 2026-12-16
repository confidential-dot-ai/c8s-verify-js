// Request-time check of the KV verdict written by worker.ts's cron.

export interface CachedVerdict {
  verdict: string
  trust_class: string
  serving_leaf_sha256: string
  at: number
}

export type VerdictError =
  | "verdict_missing"
  | "verdict_invalid"
  | "verdict_stale"
  | "config_invalid"

const DEFAULT_TTL_SECONDS = 300
const SHA256_HEX = /^[0-9a-f]{64}$/

/** Returns undefined when `raw` is a verified specific-cluster verdict aged 0..TTL at `nowMs`. */
export function validateCachedVerdict(
  raw: string | null,
  nowMs: number,
  ttlSeconds: string | undefined,
): VerdictError | undefined {
  const maxAgeSeconds = ttlSecondsValue(ttlSeconds)
  if (maxAgeSeconds === undefined) {
    return "config_invalid"
  }
  if (raw === null) {
    return "verdict_missing"
  }
  const at = verifiedAt(raw)
  if (at === undefined) {
    return "verdict_invalid"
  }
  const ageMs = nowMs - at
  if (ageMs < 0 || ageMs / 1000 > maxAgeSeconds) {
    return "verdict_stale"
  }
  return undefined
}

function ttlSecondsValue(ttlSeconds: string | undefined): number | undefined {
  const seconds = ttlSeconds === undefined ? DEFAULT_TTL_SECONDS : Number(ttlSeconds)
  return seconds > 0 && Number.isFinite(seconds * 1000) ? seconds : undefined
}

function verifiedAt(raw: string): number | undefined {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return undefined
  }
  return isVerifiedVerdict(parsed) ? parsed.at : undefined
}

function isVerifiedVerdict(value: unknown): value is CachedVerdict {
  if (typeof value !== "object" || value === null) {
    return false
  }
  const v = value as Partial<Record<keyof CachedVerdict, unknown>>
  return (
    v.verdict === "verified" &&
    v.trust_class === "specific-cluster" &&
    typeof v.serving_leaf_sha256 === "string" &&
    SHA256_HEX.test(v.serving_leaf_sha256) &&
    Number.isFinite(v.at)
  )
}
