// The refresher's decisions, apart from its I/O so tests can drive them.
// refresh-key.ts wires them to Cloudflare KV, the network and the handshake.

import { KEY_KEY, RETIRED_KEY, SIGNAL_KEY, rotateAt, type KeyRecord, type Signal } from "./key-store.js";

export interface Refresher {
  /** Read a KV value, undefined when absent. */
  get(key: string): Promise<string | undefined>;
  delete(key: string): Promise<void>;
  store(record: KeyRecord): Promise<void>;
  /** Run a verified handshake and return its key record, signed. */
  handshake(): Promise<KeyRecord>;
  /** Whether a stored record may stay in use: it parses, its lifetime is bounded, and its signature verifies. */
  valid(raw: string): Promise<boolean>;
  /** The clock, in Unix seconds. */
  now(): number;
}

/** What one run did. */
export type Outcome = "handshake" | "kept";

/**
 * One run: replace the stored record when absent, invalid, nearing expiry,
 * retired, or signalled for any digest change, then drop the signals it answered. The
 * stored record is replaced only by one a full attested handshake verified: a
 * failed handshake leaves it, and the signals, for the next run.
 */
export async function refresh(r: Refresher): Promise<Outcome> {
  const rawRecord = await r.get(KEY_KEY);
  const record = rawRecord !== undefined && (await r.valid(rawRecord)) ? parseRecord(rawRecord) : undefined;
  const rawRetired = await r.get(RETIRED_KEY);
  const rawSignal = await r.get(SIGNAL_KEY);
  const retired = aboutRecord(record, parseSignal(rawRetired)) !== undefined;
  const pending = aboutRecord(record, parseSignal(rawSignal)) !== undefined;
  let outcome: Outcome = "kept";
  if (record === undefined || r.now() >= rotateAt(record) || retired || pending) {
    const next = await r.handshake();
    // Re-read before writing so an overlapping run's newer record is not overwritten.
    if ((await r.get(KEY_KEY)) === rawRecord) {
      await r.store(next);
    }
    outcome = "handshake";
  }
  // Delete a signal only if its KV value is unchanged since it was read.
  if (rawRetired !== undefined && (await r.get(RETIRED_KEY)) === rawRetired) {
    await r.delete(RETIRED_KEY);
  }
  if (rawSignal !== undefined && (await r.get(SIGNAL_KEY)) === rawSignal) {
    await r.delete(SIGNAL_KEY);
  }
  return outcome;
}

/** The library's verifyKeyRecord, passed in so that this file imports only key-store.ts. */
type VerifyRecord = (record: unknown, options: { recordKey: string; now: () => number }) => Promise<unknown>;

/**
 * The refresher's record key from the PKCS8 bytes of RECORD_SIGNING_KEY: the key it signs with,
 * its public half as RECORD_PUBLIC_KEY takes it, and the {@link Refresher.valid} check of a stored record.
 */
export async function recordSigner(
  pkcs8: Uint8Array,
  verify: VerifyRecord,
  now: () => number,
): Promise<{ signingKey: CryptoKey; publicKey: string; valid: (raw: string) => Promise<boolean> }> {
  // Extractable only so its JWK yields the public half.
  const signingKey = await crypto.subtle.importKey("pkcs8", new Uint8Array(pkcs8), { name: "Ed25519" }, true, ["sign"]);
  const { x } = await crypto.subtle.exportKey("jwk", signingKey);
  if (x === undefined) {
    throw new Error("config_invalid: RECORD_SIGNING_KEY has no public key");
  }
  return {
    signingKey,
    publicKey: x,
    valid: async (raw) => {
      try {
        await verify(JSON.parse(raw), { recordKey: x, now });
        return true;
      } catch {
        return false;
      }
    },
  };
}

/** `signal` when it is about the stored record; a signal about another record is stale. */
function aboutRecord(record: KeyRecord | undefined, signal: Signal | undefined): Signal | undefined {
  return record !== undefined && signal?.keyId === record.keyId && signal.expiresAt === record.expiresAt
    ? signal
    : undefined;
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
