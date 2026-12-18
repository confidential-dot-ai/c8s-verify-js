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
      // Holds the key record: no secret, but only the refresher may write it.
      KEYS: bindings.kv({
        id: "<your-kv-namespace-id>",
      }),
    },
  },
});
