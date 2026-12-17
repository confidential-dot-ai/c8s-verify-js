// The refresher's decisions, apart from its I/O so tests can drive them.
// refresh-session.ts wires them to Cloudflare KV, the network and the
// handshake.

import { RETIRED_KEY, SESSION_KEY, SIGNAL_KEY, rotateAt, type SessionRecord, type Signal } from "./session-record.js";

/** The most bytes of a route publication read, as the main entry point's MAX_ROUTE_PUBLICATION_BYTES. */
export const MAX_PUBLICATION_BYTES = 4 << 20;

export interface Refresher {
  /** The router's base URL. */
  upstream: string;
  fetch: typeof fetch;
  /** Read a KV value, undefined when absent. */
  get(key: string): Promise<string | undefined>;
  delete(key: string): Promise<void>;
  store(record: SessionRecord): Promise<void>;
  /** Run a verified handshake and store its session. */
  handshake(): Promise<void>;
  /** Verify a route publication under the operator keys and return its digest, hex. */
  verifyRoutes(publication: Uint8Array): Promise<{ routeDigest: string }>;
  /** The clock, in Unix seconds. */
  now(): number;
}

/** What one run did. */
export type Outcome = "handshake" | "updated" | "kept";

/** One run: rotate, retire or update the stored session, then drop the signals. */
export async function refresh(r: Refresher): Promise<Outcome> {
  const record = parseRecord(await r.get(SESSION_KEY));
  const rawRetired = await r.get(RETIRED_KEY);
  const rawSignal = await r.get(SIGNAL_KEY);
  const pending = aboutSession(record, parseSignal(rawSignal));
  let outcome: Outcome = "kept";
  const retired = aboutSession(record, parseSignal(rawRetired)) !== undefined;
  if (retired) {
    // INVARIANT: a retired session's secret leaves KV even when the handshake fails.
    await r.delete(SESSION_KEY);
  }
  if (record === undefined || r.now() >= rotateAt(record.session) || retired) {
    await r.handshake();
    outcome = "handshake";
  } else if (pending !== undefined) {
    const expect = await verified(r, record, pending);
    if (expect === undefined) {
      // The full policy decides about a digest this script cannot verify.
      await r.handshake();
      outcome = "handshake";
    } else {
      await r.store({ ...record, expect });
      outcome = "updated";
    }
  }
  if (rawRetired !== undefined) {
    await r.delete(RETIRED_KEY);
  }
  if (rawSignal !== undefined) {
    await r.delete(SIGNAL_KEY);
  }
  return outcome;
}

/** `signal` when it is about the record's session; a signal about an older session is stale. */
function aboutSession(record: SessionRecord | undefined, signal: Signal | undefined): Signal | undefined {
  return signal?.sessionId === record?.session.sessionId ? signal : undefined;
}

/**
 * The record's digests with the route digest `signal` names, once it is that
 * of the manifest the router publishes under your operator's keys. Undefined
 * for anything else: a new router digest must name the allowlist of the Trust
 * Authority's chain your operator signs, which only the handshake's policy
 * checks.
 */
async function verified(r: Refresher, record: SessionRecord, signal: Signal): Promise<SessionRecord["expect"]> {
  // INVARIANT: this session's router sent the digest; it refuses older revisions, and a restart ends the session.
  // A strict session cannot name digests, and its digest refusal ended it.
  if (
    record.session.followDigests !== true ||
    signal.code !== "route_digest_changed" ||
    signal.routeDigest === undefined
  ) {
    return undefined;
  }
  try {
    const res = await r.fetch(`${r.upstream.replace(/\/+$/, "")}/.well-known/c8s/routes`);
    const publication = res.ok ? await readCapped(res, MAX_PUBLICATION_BYTES) : undefined;
    if (publication === undefined) {
      return undefined;
    }
    const routes = await r.verifyRoutes(publication);
    return routes.routeDigest === signal.routeDigest ? { ...record.expect, route: [routes.routeDigest] } : undefined;
  } catch {
    // Unverifiable: the caller runs a new handshake.
    return undefined;
  }
}

/** A response body, or undefined once it exceeds `max` bytes. */
async function readCapped(res: Response, max: number): Promise<Uint8Array | undefined> {
  if (res.body === null) {
    return new Uint8Array(0);
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    length += value.length;
    if (length > max) {
      await reader.cancel();
      return undefined;
    }
    chunks.push(value);
  }
  const body = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.length;
  }
  return body;
}

/** A stored record, or undefined when the value is absent or not one: the run then replaces it. */
export function parseRecord(raw: string | undefined): SessionRecord | undefined {
  const value = parseJson(raw);
  const session = value?.session as Record<string, unknown> | undefined;
  if (
    session === null ||
    typeof session !== "object" ||
    typeof session.sessionId !== "string" ||
    !Number.isSafeInteger(session.establishedAt) ||
    (session.maxAgeSeconds !== undefined && !Number.isSafeInteger(session.maxAgeSeconds)) ||
    (session.followDigests !== undefined && typeof session.followDigests !== "boolean")
  ) {
    return undefined;
  }
  return value as unknown as SessionRecord;
}

/** A stored signal, or undefined when the value is absent or not one. */
export function parseSignal(raw: string | undefined): Signal | undefined {
  const value = parseJson(raw);
  if (typeof value?.sessionId !== "string" || typeof value.code !== "string") {
    return undefined;
  }
  return value as unknown as Signal;
}

function parseJson(raw: string | undefined): Record<string, unknown> | undefined {
  if (raw === undefined) {
    return undefined;
  }
  try {
    const value: unknown = JSON.parse(raw);
    return value !== null && typeof value === "object" ? (value as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}
