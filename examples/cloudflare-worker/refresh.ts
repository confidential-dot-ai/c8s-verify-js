// The refresher's decisions, apart from its I/O so tests can drive them.
// refresh-key.ts wires them to Cloudflare KV, the network and the handshake.

import { KEY_KEY, MAX_DIGESTS, RETIRED_KEY, SIGNAL_KEY, rotateAt, type KeyRecord, type Signal } from "./key-store.js";

/** The most bytes of a route publication read, as the main entry point's MAX_ROUTE_PUBLICATION_BYTES. */
export const MAX_PUBLICATION_BYTES = 4 << 20;

export interface Refresher {
  /** The router's base URL. */
  upstream: string;
  fetch: typeof fetch;
  /** Read a KV value, undefined when absent. */
  get(key: string): Promise<string | undefined>;
  delete(key: string): Promise<void>;
  store(record: KeyRecord): Promise<void>;
  /** Run a verified handshake and return its key record. */
  handshake(): Promise<KeyRecord>;
  /** Verify a route publication under the operator keys and return its digest, hex. */
  verifyRoutes(publication: Uint8Array): Promise<{ routeDigest: string }>;
  /** The clock, in Unix seconds. */
  now(): number;
}

/** What one run did. */
export type Outcome = "handshake" | "updated" | "kept";

/**
 * One run: replace or update the stored record, then drop the signals it
 * answered. The stored record is replaced only by one a handshake verified:
 * a failed handshake leaves it, and the signals, for the next run.
 */
export async function refresh(r: Refresher): Promise<Outcome> {
  const record = parseRecord(await r.get(KEY_KEY));
  const rawRetired = await r.get(RETIRED_KEY);
  const rawSignal = await r.get(SIGNAL_KEY);
  const retired = aboutRecord(record, parseSignal(rawRetired)) !== undefined;
  const pending = aboutRecord(record, parseSignal(rawSignal));
  let outcome: Outcome = "kept";
  if (record === undefined || r.now() >= rotateAt(record) || retired) {
    await r.store(await r.handshake());
    outcome = "handshake";
  } else if (pending !== undefined) {
    const routeDigests = await verified(r, record, pending);
    if (routeDigests === undefined) {
      // The full policy decides about a digest this script cannot verify.
      await r.store(await r.handshake());
      outcome = "handshake";
    } else {
      await r.store({ ...record, routeDigests });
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

/** `signal` when it is about the stored record; a signal about another record is stale. */
function aboutRecord(record: KeyRecord | undefined, signal: Signal | undefined): Signal | undefined {
  return record !== undefined && signal?.keyId === record.keyId && signal.expiresAt === record.expiresAt
    ? signal
    : undefined;
}

/**
 * The record's route digests with the one `signal` names, once it is that of
 * the manifest the router publishes under your operator's keys; the oldest
 * drop out past {@link MAX_DIGESTS}. Undefined for anything else: a new router
 * digest must name the allowlist of the Trust Authority's chain your operator
 * signs, which only the handshake's policy checks.
 */
async function verified(r: Refresher, record: KeyRecord, signal: Signal): Promise<string[] | undefined> {
  if (signal.code !== "route_digest_changed" || signal.routeDigest === undefined) {
    return undefined;
  }
  try {
    const res = await r.fetch(`${r.upstream.replace(/\/+$/, "")}/.well-known/c8s/routes`, {
      redirect: "manual",
      signal: AbortSignal.timeout(15_000),
    });
    const publication = res.ok ? await readCapped(res, MAX_PUBLICATION_BYTES) : undefined;
    if (publication === undefined) {
      return undefined;
    }
    const routes = await r.verifyRoutes(publication);
    if (routes.routeDigest !== signal.routeDigest) {
      return undefined;
    }
    const kept = record.routeDigests.filter((digest) => digest !== routes.routeDigest);
    return [...kept, routes.routeDigest].slice(-MAX_DIGESTS);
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
export function parseRecord(raw: string | undefined): KeyRecord | undefined {
  const value = parseJson(raw);
  if (
    typeof value?.keyId !== "string" ||
    !Number.isSafeInteger(value.expiresAt) ||
    !Array.isArray(value.routeDigests) ||
    !value.routeDigests.every((digest) => typeof digest === "string")
  ) {
    return undefined;
  }
  return value as unknown as KeyRecord;
}

/** A stored signal, or undefined when the value is absent or not one. */
export function parseSignal(raw: string | undefined): Signal | undefined {
  const value = parseJson(raw);
  if (typeof value?.keyId !== "string" || !Number.isSafeInteger(value.expiresAt) || typeof value.code !== "string") {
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
