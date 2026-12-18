// Keeps a verified key record in KV, where tunnel-worker.ts reads it. Run it
// once a minute from a scheduler, on Node 20.19 or later:
//
//   node --import tsx refresh-key.ts
//
// It runs a full attested attest-pq handshake when KV holds no readable
// record, when the record nears its expiry, when the Worker reports that the
// router no longer knows the key or that it cannot open the record, and when
// the Worker reports any route or router digest change. Each verified
// handshake persists the Trust Authority chain checkpoint in KV (`c8s:chain-floor`)
// so subsequent runs refuse truncated or diverging chains, and replaces the
// record with the single active route and router digest verified under the
// chain's active operator keys. It signs each record with RECORD_SIGNING_KEY
// and replaces a stored record that is not one it signed.

import { createPublishedClient, decodeOnePEM, signKeyRecord, verifyKeyRecord } from "@confidential.ai/c8s-verify";
import { fetchIntelTdxCollateral } from "./collateral";
import {
  CHAIN_FLOOR_KEY,
  KEY_KEY,
  RECORD_LIFETIME_SECONDS,
  parseChainFloor,
  parseHttpsBaseUrl,
  type KeyRecord,
} from "./key-store";
import { OPERATOR_KEYS_PEM, TA_IMAGES_JSON } from "./pins";
import { refresh } from "./refresh";

/** How long any one request may take. */
const TIMEOUT_MS = 15_000;

function env(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`${name} is not set`);
  }
  return value;
}

function optionalEnv(name: string): string | undefined {
  const value = process.env[name];
  if (value === undefined) {
    return undefined;
  }
  const trimmed = value.trim();
  if (trimmed === "") {
    throw new Error(`config_invalid: ${name} must not be blank when set`);
  }
  return trimmed;
}

/** fetch that follows no redirect and gives up after TIMEOUT_MS unless the caller passes a signal. */
const fetchNoRedirect: typeof fetch = (input, init) =>
  fetch(input, { ...init, redirect: "error", signal: init?.signal ?? AbortSignal.timeout(TIMEOUT_MS) });

const upstreamUrl = parseHttpsBaseUrl(env("UPSTREAM_BASE_URL"));
if (upstreamUrl === undefined) {
  throw new Error("config_invalid: UPSTREAM_BASE_URL must be an https: URL");
}
const upstream = upstreamUrl.toString();
const workloadName = optionalEnv("ROUTER_WORKLOAD_NAME");
// Extractable only so its JWK yields the public key the stored record is checked with.
const signingKey = await crypto.subtle.importKey(
  "pkcs8",
  decodeOnePEM(env("RECORD_SIGNING_KEY"), "PRIVATE KEY"),
  { name: "Ed25519" },
  true,
  ["sign"],
);
const recordKey = (await crypto.subtle.exportKey("jwk", signingKey)).x!;
const accountId = encodeURIComponent(env("CF_ACCOUNT_ID"));
const namespaceId = encodeURIComponent(env("KV_NAMESPACE_ID"));
const kvUrl = (key: string) =>
  `https://api.cloudflare.com/client/v4/accounts/${accountId}` +
  `/storage/kv/namespaces/${namespaceId}/values/${encodeURIComponent(key)}`;
const auth = { authorization: `Bearer ${env("CF_API_TOKEN")}` };

async function kv(method: "GET" | "DELETE", key: string): Promise<string | undefined> {
  const res = await fetchNoRedirect(kvUrl(key), { method, headers: auth });
  if (res.status === 404) {
    return undefined;
  }
  if (!res.ok) {
    throw new Error(`KV ${method} ${key} failed: HTTP ${res.status}`);
  }
  return method === "GET" ? res.text() : undefined;
}

async function kvPut(key: string, body: string, expiration?: number): Promise<void> {
  const suffix = expiration !== undefined ? `?expiration=${expiration}` : "";
  const res = await fetchNoRedirect(`${kvUrl(key)}${suffix}`, {
    method: "PUT",
    headers: auth,
    body,
  });
  if (!res.ok) {
    throw new Error(`KV write ${key} failed: HTTP ${res.status}`);
  }
}

/** Store the record until it expires. */
async function store(record: KeyRecord): Promise<void> {
  await kvPut(KEY_KEY, JSON.stringify(record), record.expiresAt);
}

/** Run the handshake and return the key record it verified; it holds the digests the router applies now. */
async function handshake(): Promise<KeyRecord> {
  const tdxCollateral = await fetchIntelTdxCollateral(env("FMSPC"), process.env.PCK_CA ?? "platform");
  const chainFloor = parseChainFloor(await kv("GET", CHAIN_FLOOR_KEY));
  const client = createPublishedClient({
    baseUrl: upstream,
    taImages: TA_IMAGES_JSON,
    operatorKeys: OPERATOR_KEYS_PEM,
    tdxCollateral,
    ...(workloadName !== undefined && { workloadName }),
    ...(chainFloor !== undefined && { chainFloor }),
    fetch: fetchNoRedirect,
  });
  const session = await client.connect({ routerKey: true });
  try {
    const nextFloor = client.chainFloor;
    if (nextFloor !== undefined && (chainFloor === undefined || nextFloor.seq > chainFloor.seq)) {
      await kvPut(CHAIN_FLOOR_KEY, JSON.stringify(nextFloor));
    }
    return await signKeyRecord(session.keyRecord({ lifetimeSeconds: RECORD_LIFETIME_SECONDS }), signingKey);
  } finally {
    // Senders seal to the key; this process keeps no session.
    session.close();
  }
}

await refresh({
  get: (key) => kv("GET", key),
  delete: async (key) => {
    await kv("DELETE", key);
  },
  store,
  handshake,
  valid: async (raw) => {
    try {
      await verifyKeyRecord(JSON.parse(raw), { recordKey });
      return true;
    } catch {
      return false;
    }
  },
  now: () => Date.now() / 1000,
});
