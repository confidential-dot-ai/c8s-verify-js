/** Bare SEV-SNP evidence: the shape the WASM verifier's `snp` platform consumes. */
export interface SnpEvidence {
  attestation_report: string
  cert_chain: { vcek: string }
}

/** Bare-metal Intel TDX (tdx) DCAP evidence: raw TD quote + optional CC event log. */
export interface TdxEvidence {
  quote: string
  cc_eventlog?: string
}

/** Any evidence shape the verifier layer can accept. */
export type Evidence = SnpEvidence | TdxEvidence
