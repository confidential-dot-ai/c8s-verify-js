import { bindings, defineConfig, triggers } from "cf/config";

export default defineConfig({
  worker: {
    name: "c8s-attest-lb-example",
    compatibilityDate: "2025-12-01",
    compatibilityFlags: ["nodejs_compat"],
    entrypoint: "worker.ts",
    triggers: [
      triggers.scheduled({
        schedule: "* * * * *",
      }),
    ],
    env: {
      UPSTREAM_BASE_URL: bindings.text("https://api.confidential.ai"),
      VERDICT_TTL_SECONDS: bindings.text("300"),
      FMSPC: bindings.text("70a06d070000"),
      PCK_CA: bindings.text("platform"),
      VERDICTS: bindings.kv({
        id: "<your-kv-namespace-id>",
      }),
    },
  },
});
