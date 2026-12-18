// The KV values tunnel-worker.ts reads and refresh-session.ts writes. It
// imports nothing, so the Worker, the refresher and the tests share it.

/** Holds a {@link SessionRecord}: a secret that decrypts the session's traffic. */
export const SESSION_KEY = "c8s:session";
/** Holds a digest {@link Signal}, the Worker's note to the refresher. */
export const SIGNAL_KEY = "c8s:signal";
/** Holds a {@link Signal} that the session is retired: it ended or cannot be opened. A digest signal does not overwrite it. */
export const RETIRED_KEY = "c8s:retired";

/** The refresher runs a new handshake once this share of the maximum age has passed. */
export const ROTATE_AT = 0.8;
/** The router's default maximum age, for a shared session that states none. */
export const DEFAULT_MAX_AGE_SECONDS = 5 * 60 * 60;

/** A shared session, as `session.share()` returns it. */
export interface Shared {
  sessionId: string;
  establishedAt: number;
  maxAgeSeconds?: number;
  /** True for a following session; only such a session may name the record's digests. */
  followDigests?: boolean;
}

export interface SessionRecord {
  session: Shared;
  /** Digests, hex, the refresher verified since the handshake; requests of a following session may be routed under them. */
  expect?: { route?: string[]; router?: string[] };
}

/** What the Worker learned about the session in KV, for the refresher to act on. */
export interface Signal {
  sessionId: string;
  /** `session_ended` or `session_invalid` under {@link RETIRED_KEY}; `route_digest_changed` or `router_digest_changed` under {@link SIGNAL_KEY}. */
  code: string;
  /** The applied route digest, hex, with `route_digest_changed`. */
  routeDigest?: string;
  /** The router's mesh leaf and CA, with `router_digest_changed`. */
  taCertPem?: string;
}

/** Unix seconds from which the refresher replaces the record's session. */
export function rotateAt(session: Shared): number {
  return session.establishedAt + ROTATE_AT * (session.maxAgeSeconds ?? DEFAULT_MAX_AGE_SECONDS);
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function fromHex(hex: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})*$/.test(hex)) {
    throw new Error("digest is not lowercase hex");
  }
  return Uint8Array.from(hex.match(/../g) ?? [], (b) => parseInt(b, 16));
}

/** The record's digests as `holder.expect` takes them. */
export function expectOf(
  record: SessionRecord,
): { route?: Uint8Array[]; router?: Uint8Array[] } | undefined {
  const { route, router } = record.expect ?? {};
  if (route === undefined && router === undefined) {
    return undefined;
  }
  return {
    ...(route !== undefined && { route: route.map(fromHex) }),
    ...(router !== undefined && { router: router.map(fromHex) }),
  };
}
