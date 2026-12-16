// Keeps a verified shared session in KV, where tunnel-worker.ts reads it. Run
// it once a minute from a scheduler, on Node 20.19 or later:
//
//   node --import tsx refresh-session.ts
//
// It runs the attest-pq handshake when KV holds no session, when the session
// reaches 0.8 of its maximum age, or when the Worker reports that the router
// retired it. When the Worker reports a digest refusal, it verifies the new
// digest and publishes it in the record, so the session carries on without a
// handshake. The handshake needs ML-KEM and the WASM verifier. mlkem-wasm
// compiles its embedded WASM at runtime, which Workers forbid, so this script
// runs outside them.

import { createHash } from "node:crypto";
import {
  createPublishedClient,
  decodePEM,
  encodePEM,
  routerDigest,
  verifyPublishedRoutes,
} from "@confidential.ai/c8s-verify";
import { fetchIntelTdxCollateral } from "./collateral";
import { OPERATOR_KEYS_PEM, TA_IMAGES_JSON } from "./pins";
import {
  DEFAULT_MAX_AGE_SECONDS,
  SESSION_KEY,
  SIGNAL_KEY,
  rotateAt,
  toHex,
  type SessionRecord,
  type Signal,
} from "./session-record";

function env(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`${name} is not set`);
  }
  return value;
}

const upstream = env("UPSTREAM_BASE_URL");
const kvUrl = (key: string) =>
  `https://api.cloudflare.com/client/v4/accounts/${env("CF_ACCOUNT_ID")}` +
  `/storage/kv/namespaces/${env("KV_NAMESPACE_ID")}/values/${encodeURIComponent(key)}`;
const auth = { authorization: `Bearer ${env("CF_API_TOKEN")}` };

async function kv(method: "GET" | "DELETE", key: string): Promise<string | undefined> {
  const res = await fetch(kvUrl(key), { method, headers: auth });
  if (res.status === 404) {
    return undefined;
  }
  if (!res.ok) {
    throw new Error(`KV ${method} ${key} failed: HTTP ${res.status}`);
  }
  return method === "GET" ? res.text() : undefined;
}

/** Store the record until its session's maximum age has passed. */
async function store(record: SessionRecord): Promise<void> {
  const { establishedAt, maxAgeSeconds = DEFAULT_MAX_AGE_SECONDS } = record.session;
  const res = await fetch(`${kvUrl(SESSION_KEY)}?expiration=${establishedAt + maxAgeSeconds}`, {
    method: "PUT",
    headers: auth,
    body: JSON.stringify(record),
  });
  if (!res.ok) {
    throw new Error(`KV write failed: HTTP ${res.status}`);
  }
}

/** Run the handshake and store a new session; it binds the digests the router applies now. */
async function handshake(): Promise<void> {
  const tdxCollateral = await fetchIntelTdxCollateral(env("FMSPC"), process.env.PCK_CA ?? "platform");
  const session = await createPublishedClient({
    baseUrl: upstream,
    taImages: TA_IMAGES_JSON,
    operatorKeys: OPERATOR_KEYS_PEM,
    tdxCollateral,
  }).connect({ shareable: true });
  let record: SessionRecord;
  try {
    record = { session: session.share(), meshCaSha256: session.attestation.cert.caSha256 };
  } finally {
    // Holders carry the session on; this process keeps nothing.
    session.close();
  }
  await store(record);
}

/**
 * The record's digests with the one `signal` names, once verified: a route
 * digest must be that of the manifest the router publishes under your
 * operator's keys, and a router digest must come from a mesh leaf issued by
 * the CA the handshake verified. Undefined when it does not verify.
 */
async function verified(record: SessionRecord, signal: Signal): Promise<SessionRecord["expect"]> {
  try {
    if (signal.code === "route_digest_changed" && signal.routeDigest !== undefined) {
      const res = await fetch(`${upstream}/.well-known/c8s/routes`);
      if (!res.ok) {
        return undefined;
      }
      const routes = await verifyPublishedRoutes(new Uint8Array(await res.arrayBuffer()), OPERATOR_KEYS_PEM);
      if (routes.routeDigest !== signal.routeDigest) {
        return undefined;
      }
      return { ...record.expect, route: [routes.routeDigest] };
    }
    if (signal.code === "router_digest_changed" && signal.taCertPem !== undefined) {
      const ca = decodePEM(signal.taCertPem, "CERTIFICATE")[1];
      if (ca === undefined || createHash("sha256").update(ca).digest("hex") !== record.meshCaSha256) {
        return undefined;
      }
      const digest = await routerDigest(signal.taCertPem, encodePEM(ca));
      return { ...record.expect, router: [toHex(digest)] };
    }
  } catch {
    // Unverifiable: the caller runs a new handshake.
  }
  return undefined;
}

const raw = await kv("GET", SESSION_KEY);
const record = raw === undefined ? undefined : (JSON.parse(raw) as SessionRecord);
const rawSignal = await kv("GET", SIGNAL_KEY);
const signal = rawSignal === undefined ? undefined : (JSON.parse(rawSignal) as Signal);
// A signal about an older session is stale.
const pending = signal?.sessionId === record?.session.sessionId ? signal : undefined;

if (record === undefined || Date.now() / 1000 >= rotateAt(record.session) || pending?.code === "session_ended") {
  await handshake();
} else if (pending !== undefined) {
  const expect = await verified(record, pending);
  if (expect === undefined) {
    // The full policy decides about a digest this script cannot verify.
    await handshake();
  } else {
    await store({ ...record, expect });
  }
}
if (signal !== undefined) {
  await kv("DELETE", SIGNAL_KEY);
}
