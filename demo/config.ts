// Shared demo configuration: the measurement the recorded genoa fixture actually
// reports. In production this allowlist is pinned out of band by the operator.
export const DEMO_MEASUREMENTS: string[] = [
  "d9912ba396ce409c2947841d93a5076b6839b898c22b4aae05edb3b2b058a99927f8cf9a4f8617ee695deb14795496c8",
];
export const DEMO_GENERATION = "genoa";
export const DEMO_PLATFORM = "snp";
// The recorded fixture's report_data is a fixed test string, so it cannot bind a
// live identity transcript. A real TEE LB binds the transcript hash; the demo
// therefore runs with freshness enforcement downgraded to a warning.
export const DEMO_REQUIRE_FRESHNESS = false;
// The route digest the mock LB commits. A real router commits SHA-256 of the
// route manifest it applied (`c8s routes digest`); the mock has none.
export const DEMO_ROUTE_DIGEST = "5a".repeat(32);
// Where the page fetches the AMD Genoa VCEK CRL the verifier checks the
// fixture's VEK against. The mock serves AMD KDS's current CRL, or offline
// the one recorded with attestation-rs's fixtures (current until 2026-11-16).
export const DEMO_SNP_CRL = "/demo/amd-crl-genoa.der";
// browser-check serves the recorded CRL and pins the page clock to a time it
// is current at.
export const DEMO_RECORDED_CRL =
  "vendor/attestation-rs/crates/attestation/test_data/collateral/2026-10-14/amd_crl_genoa.der";
export const DEMO_CLOCK = "2026-10-20T00:00:00Z";
