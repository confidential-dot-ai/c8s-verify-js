// The KV values tunnel-worker.ts reads and refresh-key.ts writes. It imports
// nothing, so the Worker, the refresher and the tests share it.

/** Holds a key record. It holds no secret, but whoever writes it picks the key the Worker seals to. */
export const KEY_KEY = "c8s:key";
/** Holds a digest {@link Signal}, the Worker's note to the refresher. */
export const SIGNAL_KEY = "c8s:signal";
/** Holds a {@link Signal} that the record is retired: its sender ended or it cannot be opened. A digest signal does not overwrite it. */
export const RETIRED_KEY = "c8s:retired";

/** How long a record lasts after its handshake. */
export const RECORD_LIFETIME_SECONDS = 60 * 60;
/** The refresher runs a new handshake this long before the record expires. */
export const ROTATE_BEFORE_SECONDS = 12 * 60;
/** The most digests of each kind a record lists. */
export const MAX_DIGESTS = 8;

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
