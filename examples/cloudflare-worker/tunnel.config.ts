import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "c8s-attest-pq-example",
    compatibilityDate: "2025-12-01",
    entrypoint: "tunnel-worker.ts",
    env: {
      UPSTREAM_BASE_URL: bindings.text("https://api.confidential.ai"),
      // Holds a secret that decrypts the session's traffic: bind it to this Worker only.
      SESSIONS: bindings.kv({
        id: "<your-kv-namespace-id>",
      }),
    },
  },
});
