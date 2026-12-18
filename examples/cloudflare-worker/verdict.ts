// Request-time check of the KV verdict written by worker.ts's cron.

export interface CachedVerdict {
  verdict: string
  trust_class: string
  serving_leaf_sha256: string
  upstream: string
  at: number
}

export type VerdictError =
  | "verdict_missing"
  | "verdict_invalid"
  | "verdict_stale"
  | "config_invalid"

export const DEFAULT_TTL_SECONDS = 300
export const MAX_TTL_SECONDS = 3600
export const CLOCK_SKEW_MS = 5000
const SHA256_HEX = /^[0-9a-f]{64}$/

/** Normalized upstream identifier bound into cached verdicts. */
export function upstreamKey(url: URL): string {
  return (url.origin + url.pathname).replace(/\/+$/, "")
}

/**
 * Returns undefined when `raw` is a verified specific-cluster verdict for
 * `expectedUpstream`, aged `-CLOCK_SKEW_MS..TTL` at `nowMs`.
 */
export function validateCachedVerdict(
  raw: string | null,
  nowMs: number,
  ttlSeconds: string | undefined,
  expectedUpstream: string,
): VerdictError | undefined {
  const maxAgeSeconds = ttlSecondsValue(ttlSeconds)
  if (maxAgeSeconds === undefined) {
    return "config_invalid"
  }
  if (raw === null) {
    return "verdict_missing"
  }
  const verdict = parseVerifiedVerdict(raw)
  if (verdict === undefined || verdict.upstream !== expectedUpstream) {
    return "verdict_invalid"
  }
  const ageMs = nowMs - verdict.at
  if (ageMs < -CLOCK_SKEW_MS || ageMs / 1000 > maxAgeSeconds) {
    return "verdict_stale"
  }
  return undefined
}

export function ttlSecondsValue(ttlSeconds: string | undefined): number | undefined {
  if (ttlSeconds !== undefined && ttlSeconds.trim() === "") {
    return undefined
  }
  const seconds = ttlSeconds === undefined ? DEFAULT_TTL_SECONDS : Number(ttlSeconds)
  return seconds > 0 && seconds <= MAX_TTL_SECONDS && Number.isFinite(seconds * 1000)
    ? seconds
    : undefined
}

function parseVerifiedVerdict(raw: string): CachedVerdict | undefined {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return undefined
  }
  return isVerifiedVerdict(parsed) ? parsed : undefined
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
    typeof v.upstream === "string" &&
    v.upstream.length > 0 &&
    Number.isFinite(v.at)
  )
}
