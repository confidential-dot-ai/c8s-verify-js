import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "c8s-attest-pq-example",
    compatibilityDate: "2025-12-01",
    // A client disconnect aborts the sealed request.
    compatibilityFlags: ["enable_request_signal"],
    entrypoint: "tunnel-worker.ts",
    env: {
      UPSTREAM_BASE_URL: bindings.text("https://api.confidential.ai"),
      // The public half of the refresher's RECORD_SIGNING_KEY: the Worker uses only records it signed.
      RECORD_PUBLIC_KEY: bindings.text("<base64url Ed25519 public key>"),
      // Holds the key record: no secret, but only the refresher may write it.
      KEYS: bindings.kv({
        id: "<your-kv-namespace-id>",
      }),
    },
  },
});
