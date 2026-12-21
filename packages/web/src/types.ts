export interface CatalogItem {
  schema_version: string;
  id: string;
  kind: "registry" | "pack";
  track: "formal-spec" | "enterprise-sop" | "technical-verification";
  title: string;
  summary: string;
  languages: string[];
  version: string;
  author: {
    name: string;
    handle: string;
    orcid?: string;
    url?: string;
  };
  license: string;
  repository?: {
    url: string;
    commit_sha: string;
    tag?: string;
    statement_path?: string;
  };
  bundle_sha256: string;
  pricing: {
    mode: "free" | "external-paid" | "mor-paid";
    price_usd?: number;
    checkout_url?: string;
  };
  permissions: {
    network: "none" | "read-only-public-apis" | "declared-hosts";
    declared_hosts?: string[];
    shell: "none" | "sandboxed-verifier-only" | "general";
    filesystem: "read-only" | "workspace-scoped" | "explicit-paths";
    secrets_access: boolean;
  };
  targets: string[];
  verification: {
    tier_reached: number;
    verified_at: string;
    engine_version: string;
    toolchain?: string;
    checks: {
      safety_gate: string;
      schema_valid: string;
      citation_audit?: string;
      verifier_tests?: string;
      kernel_check?: string;
      oidc_attested?: boolean;
      semantic_audit?: string;
    };
    metrics?: Record<string, unknown>;
    receipt_path?: string;
    badge_path?: string;
  };
  public_spec: {
    problem: string;
    failure_modes_prevented: string[];
    sample_interface?: string;
    install_command: string;
  };
  payload: {
    gated: boolean;
    entrypoint: string;
    files?: string[];
    dependencies?: string[];
  };
  external_refs?: {
    zenodo_concept_doi?: string;
    zenodo_version_doi?: string;
    arxiv_ids?: string[];
    palomar_id?: string;
    palomar_url?: string;
  };
  tags: string[];
  install_snippets?: Record<string, string>;
  public_files?: string[];
  public_preview?: {
    skill_path?: string;
    skill_markdown?: string;
    has_verifier: boolean;
    example_files?: string[];
  };
}

export interface CatalogDoc {
  schema_version: string;
  generated_at: string;
  engine_version: string;
  base_url: string;
  gate_url?: string;
  counts: {
    total: number;
    registry: number;
    library: number;
    formal_spec: number;
    enterprise_sop: number;
    technical_verification: number;
  };
  items: CatalogItem[];
}

export interface WantedPack {
  slug: string;
  title: string;
  track: "enterprise-sop" | "technical-verification";
  languages: string[];
  problem: string;
  requiredChecks: string[];
  demandLevel: "High" | "Medium";
}

export interface LintFinding {
  severity: "error" | "warn";
  code: string;
  message: string;
  line: number;
}

export interface LintOptions {
  enforceProofFree?: boolean;
}
