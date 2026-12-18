// The KV values tunnel-worker.ts reads and refresh-key.ts writes. It imports
// nothing, so the Worker, the refresher and the tests share it.

/** Holds a signed key record. It holds no secret; the Worker uses it only if signed with the refresher's key. */
export const KEY_KEY = "c8s:key";
/** Holds a digest {@link Signal}, the Worker's note to the refresher. */
export const SIGNAL_KEY = "c8s:signal";
/** Holds a {@link Signal} that the record is retired: its sender ended or it cannot be opened. A digest signal does not overwrite it. */
export const RETIRED_KEY = "c8s:retired";
/** Holds the persisted Trust Authority chain checkpoint (`{ genesis, seq, hash }`). */
export const CHAIN_FLOOR_KEY = "c8s:chain-floor";

/** How long a record lasts after its handshake. */
export const RECORD_LIFETIME_SECONDS = 60 * 60;
/** The refresher runs a new handshake this long before the record expires. */
export const ROTATE_BEFORE_SECONDS = 12 * 60;

/** A persisted Trust Authority chain checkpoint, passed as `chainFloor` to `createPublishedClient`. */
export interface ChainFloor {
  genesis: string;
  seq: number;
  hash: string;
}

const HASH_HEX = /^[0-9a-f]{64}$/;

/** Parse `UPSTREAM_BASE_URL`: must be a valid `https:` URL. */
export function parseHttpsBaseUrl(raw: string | undefined): URL | undefined {
  if (typeof raw !== "string") {
    return undefined;
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return undefined;
  }
  return url.protocol === "https:" ? url : undefined;
}

/**
 * Parse a persisted chain floor from KV. Returns undefined when absent, and
 * throws when present but malformed so a corrupted checkpoint fails closed.
 */
export function parseChainFloor(raw: string | null | undefined): ChainFloor | undefined {
  if (raw === null || raw === undefined) {
    return undefined;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("invalid chain floor in KV: malformed JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("invalid chain floor in KV: must be an object");
  }
  const { genesis, seq, hash } = parsed as Partial<Record<keyof ChainFloor, unknown>>;
  if (
    typeof genesis !== "string" ||
    !HASH_HEX.test(genesis) ||
    typeof seq !== "number" ||
    !Number.isSafeInteger(seq) ||
    seq < 0 ||
    typeof hash !== "string" ||
    !HASH_HEX.test(hash) ||
    (seq === 0 && hash !== genesis)
  ) {
    throw new Error("invalid chain floor in KV: expected { genesis, seq, hash }");
  }
  return { genesis, seq, hash };
}

/** A key record, as `session.keyRecord()` returns it; `openSender` validates the rest. */
export interface KeyRecord {
  version: number;
  keyId: string;
  xwingEk: string;
  /** Route digests, hex, the refresher verified; every request names them all. */
  routeDigests: string[];
  /** Router digests, hex, the handshake verified. */
  routerDigests: string[];
  expiresAt: number;
  /** Ed25519 signature by the refresher's record key, base64url. */
  signature?: string;
}

/** What the Worker learned about the record in KV, for the refresher to act on. */
export interface Signal {
  /** The record it is about: its key ID and expiry. */
  keyId: string;
  expiresAt: number;
  /** `sender_ended` or `record_invalid` under {@link RETIRED_KEY}; `route_digest_changed` or `router_digest_changed` under {@link SIGNAL_KEY}. */
  code: string;
  /** The applied route digest, hex, with `route_digest_changed`. */
  routeDigest?: string;
  /** The router's mesh leaf and CA, with `router_digest_changed`. */
  taCertPem?: string;
}

/** Unix seconds from which the refresher replaces the record. */
export function rotateAt(record: KeyRecord): number {
  return record.expiresAt - ROTATE_BEFORE_SECONDS;
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
