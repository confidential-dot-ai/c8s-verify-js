// Keeps a verified shared session in KV, where tunnel-worker.ts reads it. Run
// it once a minute from a scheduler, on Node 20.19 or later:
//
//   node --import tsx refresh-session.ts
//
// It runs the attest-pq handshake when KV holds no readable session, when the
// session reaches 0.8 of its maximum age, when the Worker reports that the
// router retired it, and when the Worker reports a router digest change. When
// the Worker reports a route digest change, it verifies the new digest and
// publishes it in the record, so the session carries on without a handshake.
// The handshake needs ML-KEM and the WASM verifier. mlkem-wasm compiles its
// embedded WASM at runtime, which Workers forbid, so this script runs outside
// them.

import { createPublishedClient, verifyPublishedRoutes } from "@confidential.ai/c8s-verify";
import { fetchIntelTdxCollateral } from "./collateral";
import { OPERATOR_KEYS_PEM, TA_IMAGES_JSON } from "./pins";
import { refresh } from "./refresh";
import { DEFAULT_MAX_AGE_SECONDS, SESSION_KEY, type SessionRecord } from "./session-record";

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
    record = { session: session.share() };
  } finally {
    // Holders carry the session on; this process keeps nothing.
    session.close();
  }
  await store(record);
}

await refresh({
  upstream,
  fetch,
  get: (key) => kv("GET", key),
  delete: async (key) => {
    await kv("DELETE", key);
  },
  store,
  handshake,
  verifyRoutes: (publication) => verifyPublishedRoutes(publication, OPERATOR_KEYS_PEM),
  now: () => Date.now() / 1000,
});
