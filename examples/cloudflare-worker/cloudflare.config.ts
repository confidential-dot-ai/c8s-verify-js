import { bindings, defineConfig, triggers } from "cf/config";

export default defineConfig({
  worker: {
    name: "c8s-attest-lb-example",
    compatibilityDate: "2025-12-01",
    // enable_request_signal: a client disconnect aborts the upstream fetch.
    compatibilityFlags: ["nodejs_compat", "enable_request_signal"],
    entrypoint: "worker.ts",
    triggers: [
      triggers.scheduled({
        schedule: "* * * * *",
      }),
    ],
    env: {
      UPSTREAM_BASE_URL: bindings.text("https://api.confidential.ai"),
      VERDICT_TTL_SECONDS: bindings.text("300"),
      ROUTER_WORKLOAD_NAME: bindings.text("<router-workload-name>"),
      VERDICTS: bindings.kv({
        id: "<your-kv-namespace-id>",
      }),
    },
  },
});
