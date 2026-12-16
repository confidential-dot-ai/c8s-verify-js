// Hardware evidence in the wire shapes c8s endpoints serve.

/** Bare SEV-SNP evidence: a raw attestation report and its VCEK. */
export interface SnpEvidence {
  attestation_report: string
  cert_chain: { vcek: string }
}

/** Azure HCL-wrapped (az-snp) evidence, as emitted by the c8s Go extractor. */
export interface AzSnpEvidence {
  version?: number
  tpm_quote?: unknown
  hcl_report?: string
  vcek?: string
}

/** Azure TDX (az-tdx) vTPM evidence: HCL-wrapped TD report + vTPM quote + TD quote. */
export interface AzTdxEvidence {
  version?: number
  tpm_quote?: unknown
  hcl_report?: string
  td_quote?: string
}

/** Bare-metal Intel TDX (tdx) DCAP evidence: raw TD quote + optional CC event log. */
export interface TdxEvidence {
  quote: string
  cc_eventlog?: string
}

/** Any evidence shape the verifier layer can accept. */
export type Evidence = SnpEvidence | AzSnpEvidence | AzTdxEvidence | TdxEvidence
