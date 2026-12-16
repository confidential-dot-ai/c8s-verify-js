import { bindings, defineConfig, triggers } from "cf/config";

export default defineConfig({
  worker: {
    name: "c8s-attest-pq-example",
    compatibilityDate: "2025-12-01",
    compatibilityFlags: ["nodejs_compat"],
    entrypoint: "tunnel-worker.ts",
    triggers: [
      triggers.scheduled({
        schedule: "* * * * *",
      }),
    ],
    env: {
      UPSTREAM_BASE_URL: bindings.text("https://api.confidential.ai"),
      FMSPC: bindings.text("70a06d070000"),
      PCK_CA: bindings.text("platform"),
      // Holds a secret that decrypts the session's traffic: bind it to this Worker only.
      SESSIONS: bindings.kv({
        id: "<your-kv-namespace-id>",
      }),
    },
  },
});
