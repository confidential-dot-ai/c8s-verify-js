// Runs the attest-pq handshake and stores the shared session where
// tunnel-worker.ts reads it. Run it once a minute from a scheduler, on Node
// 20.19 or later:
//
//   node --import tsx refresh-session.ts
//
// The handshake needs ML-KEM and the WASM verifier. mlkem-wasm compiles its
// embedded WASM at runtime, which Workers forbid, so this step runs outside
// them.

import { createPublishedClient } from "@confidential.ai/c8s-verify";
import { fetchIntelTdxCollateral } from "./collateral";
import { OPERATOR_KEYS_PEM, TA_IMAGES_JSON } from "./pins";

const KV_KEY = "c8s:session";
// KV drops the value once the router's maximum age has passed.
const SESSION_MAX_AGE_SECONDS = 5 * 60 * 60;

function env(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`${name} is not set`);
  }
  return value;
}

const tdxCollateral = await fetchIntelTdxCollateral(env("FMSPC"), process.env.PCK_CA ?? "platform");
const session = await createPublishedClient({
  baseUrl: env("UPSTREAM_BASE_URL"),
  taImages: TA_IMAGES_JSON,
  operatorKeys: OPERATOR_KEYS_PEM,
  tdxCollateral,
}).connect({ shareable: true });

let shared: string;
try {
  shared = JSON.stringify(session.share());
} finally {
  // Holders carry the session on; this process keeps nothing.
  session.close();
}

const url =
  `https://api.cloudflare.com/client/v4/accounts/${env("CF_ACCOUNT_ID")}` +
  `/storage/kv/namespaces/${env("KV_NAMESPACE_ID")}/values/${encodeURIComponent(KV_KEY)}` +
  `?expiration_ttl=${SESSION_MAX_AGE_SECONDS}`;
const res = await fetch(url, {
  method: "PUT",
  headers: { authorization: `Bearer ${env("CF_API_TOKEN")}` },
  body: shared,
});
if (!res.ok) {
  throw new Error(`KV write failed: HTTP ${res.status}`);
}
