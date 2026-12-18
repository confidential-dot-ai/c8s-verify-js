// Keeps a verified key record in KV, where tunnel-worker.ts reads it. Run it
// once a minute from a scheduler, on Node 20.19 or later:
//
//   node --import tsx refresh-key.ts
//
// It runs the attest-pq handshake when KV holds no readable record, when the
// record nears its expiry, when the Worker reports that the router no longer
// knows the key or that it cannot open the record, and when the Worker
// reports a router digest change. When the Worker reports a route digest
// change, it verifies the new digest and adds it to the record, without a
// handshake. It replaces the record only with one a handshake verified.

import { createPublishedClient, verifyPublishedRoutes } from "@confidential.ai/c8s-verify";
import { fetchIntelTdxCollateral } from "./collateral";
import { KEY_KEY, RECORD_LIFETIME_SECONDS, type KeyRecord } from "./key-store";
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

/** fetch that follows no redirect and gives up after TIMEOUT_MS unless the caller passes a signal. */
const fetchNoRedirect: typeof fetch = (input, init) =>
  fetch(input, { ...init, redirect: "error", signal: init?.signal ?? AbortSignal.timeout(TIMEOUT_MS) });

const upstream = env("UPSTREAM_BASE_URL");
const kvUrl = (key: string) =>
  `https://api.cloudflare.com/client/v4/accounts/${env("CF_ACCOUNT_ID")}` +
  `/storage/kv/namespaces/${env("KV_NAMESPACE_ID")}/values/${encodeURIComponent(key)}`;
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

/** Store the record until it expires. */
async function store(record: KeyRecord): Promise<void> {
  const res = await fetchNoRedirect(`${kvUrl(KEY_KEY)}?expiration=${record.expiresAt}`, {
    method: "PUT",
    headers: auth,
    body: JSON.stringify(record),
  });
  if (!res.ok) {
    throw new Error(`KV write failed: HTTP ${res.status}`);
  }
}

/** Run the handshake and return the key record it verified; it holds the digests the router applies now. */
async function handshake(): Promise<KeyRecord> {
  const tdxCollateral = await fetchIntelTdxCollateral(env("FMSPC"), process.env.PCK_CA ?? "platform");
  const session = await createPublishedClient({
    baseUrl: upstream,
    taImages: TA_IMAGES_JSON,
    operatorKeys: OPERATOR_KEYS_PEM,
    tdxCollateral,
    fetch: fetchNoRedirect,
  }).connect({ routerKey: true });
  try {
    return session.keyRecord({ lifetimeSeconds: RECORD_LIFETIME_SECONDS });
  } finally {
    // Senders seal to the key; this process keeps no session.
    session.close();
  }
}

await refresh({
  upstream,
  fetch: fetchNoRedirect,
  get: (key) => kv("GET", key),
  delete: async (key) => {
    await kv("DELETE", key);
  },
  store,
  handshake,
  verifyRoutes: (publication) => verifyPublishedRoutes(publication, OPERATOR_KEYS_PEM),
  now: () => Date.now() / 1000,
});
