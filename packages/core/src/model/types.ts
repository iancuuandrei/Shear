export type AssetLabel =
  | 'EntryPoint'
  | 'Workload'
  | 'Principal'
  | 'Role'
  | 'Secret'
  | 'Node'
  | 'CloudRole'
  | 'CrownJewel'
  // --- KubeCut v2 Plane-A Attack Labels (NEVER includes Package/CVE!) ---
  | 'ExposureGate'
  | 'RuntimeGate'
  | 'CodeRepo'
  | 'Pipeline'
  | 'RegistryImage'
  | 'GitOpsApp'
  | 'DataAsset'
  | 'ClusterPortal';

/** Plane-B content-addressed SBOM/vulnerability/call-graph inventory labels (NEVER carry :Asset or :ATTACK). */
export type SbomEntityLabel =
  | 'Image'
  | 'Package'
  | 'CVE'
  | 'VexStatement'
  | 'RuntimeProfile'
  // --- KubeCut v3 Plane-B 7-Layer Call-Graph Labels ---
  | 'CodeEntry'
  | 'CodeSymbol';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type AttackLayer =
  | 'exposure'
  | 'container-escape'
  | 'rbac'
  | 'workload'
  | 'credential'
  | 'cloud'
  // --- KubeCut v2 Layers ---
  | 'vulnerability'
  | 'supply-chain'
  | 'gitops'
  | 'federation'
  // --- KubeCut v3 Layers ---
  | 'mesh'
  | 'data'
  // --- KubeCut v3.1 Enterprise Identity Plane ---
  | 'identity';

export type CutCategory =
  | 'virtual-patch'
  | 'software-patch'
  | 'identity'
  | 'rbac'
  | 'workload'
  | 'cicd'
  | 'gitops'
  | 'cloud-iam'
  // --- KubeCut v3 Categories ---
  | 'mesh-policy'
  | 'code-refactor';

export type RemediationKind =
  | 'remove-binding'
  | 'narrow-role-rule'
  | 'harden-workload'
  | 'disable-automount'
  | 'restrict-ingress'
  | 'enforce-psa'
  | 'pin-irsa-trust'
  | 'least-privilege-cloud-iam'
  | 'isolate-node'
  // --- KubeCut v2 Remediation Kinds ---
  | 'apply-network-policy'
  | 'enforce-runtime-mac'
  | 'upgrade-package'
  | 'upgrade-base-image'
  | 'upgrade-node-runtime'
  | 'harden-cicd'
  | 'pin-cicd-oidc'
  | 'harden-gitops'
  // --- KubeCut v3 Remediation Kinds ---
  | 'apply-istio-authz'
  | 'enforce-istio-mtls'
  | 'apply-cilium-l7-policy'
  | 'code-refactor-vuln-call'
  | 'pin-wif-condition'
  | 'harden-cloud-data'
  // --- KubeCut v3.1 Enterprise IdP & Cloud Guardrail Remediation Kinds ---
  | 'enforce-idp-mfa'
  | 'restrict-cloud-scp-boundary';

export interface SourceProvenance {
  file: string;
  line: number;
  resourceRef: string;
}

export interface GraphNode {
  id: string;
  label: AssetLabel;
  kind: string;
  name: string;
  namespace: string;
  tierZero: boolean;
  isEntryPoint: boolean;
  internetExposed: boolean;
  /** Optional secondary :Portal tag for cross-cluster/cross-account federation. */
  isPortal?: boolean;
  riskScore: number;
  summary: string;
  sourceFile: string;
  sourceLine: number;
  metadata: Record<string, string | number | boolean>;
}

export type EdgeEvidenceState = 'PROVEN' | 'POSSIBLE' | 'BLOCKED' | 'UNKNOWN';

export type EvidenceProjectionMode = 'lower' | 'upper' | 'active';

export interface EdgeEvidenceProvenance {
  code: string;
  detail: string;
  supportingPolicies?: Array<{
    kind: string;
    name: string;
    sourceFile?: string;
    sourceLine?: number;
  }>;
  unmodeledFeatures?: string[];
  suppressedByGuardrail?: boolean;
}

export interface GraphEdge {
  id: string;
  from: string;
  to: string;
  kind: AttackEdgeKind;
  layer: AttackLayer;
  technique: string;
  mitreId: string;
  severity: Severity;
  weight: number;
  remediable: boolean;
  cutId: string;
  remediationKind: RemediationKind | 'none';
  remediationTitle: string;
  remediationSummary: string;
  remediationPatch: string;
  reason: string;
  sourceFile: string;
  sourceLine: number;
  resourceRef: string;
  // --- KubeCut v2 Optional Cost / Vulnerability Metadata ---
  remediationCost?: number;
  cutCategory?: CutCategory;
  patchAvailable?: boolean;
  isVirtualPatch?: boolean;
  cveId?: string;
  inKev?: boolean;
  epss?: number;
  cvss?: number;
  // --- KubeCut v3 Optional Runtime / Call-Graph / Temporal / Hierarchical Metadata ---
  observedRps?: number;
  activeAlerts?: number;
  codeReachable?: CodeReachabilityState;
  clusterMaskB64?: string;
  validFrom?: number;
  validTo?: number;
  // --- Shear Proof-Carrying 4-State Evidence Metadata (undefined => 'UNKNOWN' fail-closed) ---
  evidenceState?: EdgeEvidenceState;
  evidenceReason?: string;
  evidenceProvenance?: EdgeEvidenceProvenance;
}

export type AttackEdgeKindV3 =
  // Layer: mesh (6)
  | 'ISTIO_GATEWAY_EXPOSE'
  | 'ISTIO_AUTHZ_BYPASS'
  | 'ISTIO_SIDECAR_BYPASS'
  | 'CILIUM_L7_POLICY_BYPASS'
  | 'CILIUM_IMDS_EGRESS'
  | 'MESH_L7_EXPOSURE_GATE'
  // Layer: cloud (11) — Multi-Cloud GCP/GKE, Azure/AKS, Cross-Cloud WIF
  | 'GCP_GKE_CLUSTER_ADMIN'
  | 'GCP_SA_KEY_CREATE'
  | 'GKE_LEGACY_ABAC_BYPASS'
  | 'GKE_METADATA_CONCEALMENT_BYPASS'
  | 'AZURE_AKS_ADMIN_CRED_FETCH'
  | 'AZURE_AKS_RBAC_ADMIN'
  | 'AKS_RBAC_DISABLED'
  | 'AKS_IMDS_KUBELET_IDENTITY'
  | 'CROSS_CLOUD_WIF_ASSUME'
  | 'CROSS_CLOUD_WIF_WILDCARD'
  | 'EXPOSES_CONTROL_PLANE'
  // Layer: data (4) — Cloud Data Crown Jewels (tz:cloud-data)
  | 'CLOUD_DATA_PUBLIC_EXPOSURE'
  | 'CLOUD_DATA_ACCESS'
  | 'CLOUD_SECRET_READ'
  | 'CLOUD_DATA_EXFILTRATION'
  // Layer: vulnerability (1) — 7-Layer Call-Graph Code Gate
  | 'CVE_CODE_CALL_GATE'
  // Layer: federation (3) — 2-Level Hierarchical Federation
  | 'REGION_PORTAL_OUT'
  | 'REGION_PORTAL_IN'
  | 'REGION_PORTAL_BRIDGE';

export type AttackEdgeKindV31 =
  // Layer: identity (9) — Okta / Microsoft Entra ID SSO & PIM
  | 'IDP_NO_MFA_LOGIN'
  | 'IDP_GROUP_MEMBERSHIP'
  | 'IDP_APP_ASSIGNMENT'
  | 'IDP_SSO_ASSUME_CLOUD_ROLE'
  | 'IDP_SSO_GITHUB_ORG_ADMIN'
  | 'IDP_SSO_K8S_GROUP'
  | 'IDP_PIM_UNPROTECTED_ELEVATION'
  | 'IDP_API_TOKEN_LEAK'
  | 'IDP_SUPER_ADMIN_TAKEOVER'
  // Layer: cloud (1) — AWS SCP / Permission Boundary / GCP Deny Guardrail Audit
  | 'CLOUD_BOUNDARY_BYPASS';

export type AttackEdgeKindV2 =
  // Layer: vulnerability (7)
  | 'CVE_EXPLOIT_RCE'
  | 'CVE_EXPLOIT_AUTH_BYPASS'
  | 'CVE_CLUSTER_NETWORK_RCE'
  | 'CVE_EXPLOIT_SSRF_IMDS'
  | 'CVE_CONTAINER_ESCAPE'
  | 'RUNTIME_MAC_BYPASS'
  | 'IMAGE_SUPPLY_TO_WORKLOAD'
  // Layer: supply-chain (9)
  | 'GHA_PWN_REQUEST'
  | 'GHA_ARTIFACT_POISONING'
  | 'GHA_SCRIPT_INJECTION'
  | 'GHA_UNPINNED_ACTION'
  | 'GHA_OIDC_CLOUD_ROLE'
  | 'GHA_OIDC_WILDCARD_TRUST'
  | 'GHA_REPO_WRITE'
  | 'GHA_IMAGE_PUSH'
  | 'GHA_SELF_HOSTED_PR'
  // Layer: gitops (10)
  | 'GITOPS_SYNC_APP'
  | 'GITOPS_CLUSTER_SYNC_TAKEOVER'
  | 'GITOPS_NAMESPACE_SYNC'
  | 'ARGOCD_PR_GENERATOR'
  | 'ARGOCD_ANON_ADMIN'
  | 'FLUX_SOURCE_FETCH'
  | 'FLUX_RECONCILE'
  | 'FLUX_DEFAULT_CONTROLLER_ADMIN'
  | 'FLUX_IMPERSONATE_SA'
  | 'FLUX_CROSS_NS_REF'
  // Layer: federation (4)
  | 'PORTAL_OUT'
  | 'PORTAL_IN'
  | 'PORTAL_BRIDGE'
  | 'GLOBAL_TRUST';

export type AttackEdgeKind =
  // Layer 1: Exposure & Identity Attachment
  | 'EXPOSES_WORKLOAD'
  | 'UNAUTHENTICATED_BINDING'
  | 'AUTHENTICATED_GROUP_BINDING'
  | 'USES_SERVICE_ACCOUNT'
  | 'BOUND_TO_ROLE'
  | 'AGGREGATES_INTO'
  // Layer 2: Container Escapes -> Node Compromise
  | 'CE_PRIVILEGED'
  | 'CE_HOST_PATH_ROOT'
  | 'CE_RUNTIME_SOCKET'
  | 'CE_NSENTER_HOSTPID'
  | 'CE_HOST_IPC'
  | 'CE_DANGEROUS_CAPABILITY'
  | 'CE_HOST_NETWORK_IMDS'
  | 'CE_NET_MITM'
  | 'SHARE_PS_NAMESPACE'
  | 'NODE_IDENTITY_ASSUME'
  | 'NODE_TO_HOSTED_POD'
  | 'NODE_ROOT_TAKEOVER'
  | 'CONTROL_PLANE_TAKEOVER'
  // Layer 3: RBAC & Workload Pivots
  | 'DIRECT_CLUSTER_ADMIN'
  | 'RBAC_ESCALATE_ROLE'
  | 'RBAC_BIND_ROLE'
  | 'RBAC_BIND_NAMESPACE_ROLE'
  | 'RBAC_MUTATE_BINDING'
  | 'RBAC_AGGREGATION_HIJACK'
  | 'TOKEN_REQUEST_CREATE'
  | 'IMPERSONATE_PRINCIPAL'
  | 'IMPERSONATE_SYSTEM_MASTERS'
  | 'SECRET_READ_SA_TOKEN'
  | 'SECRET_READ_CLOUD_CREDS'
  | 'SECRET_EXFIL_CLUSTER'
  | 'POD_EXEC'
  | 'POD_PATCH'
  | 'POD_ATTACH_PORTFORWARD'
  | 'POD_EPHEMERAL_CONTAINERS'
  | 'POD_CREATE_SA_PIVOT'
  | 'POD_CREATE_PRIVILEGED_ESCAPE'
  | 'WORKLOAD_CONTROLLER_PATCH'
  | 'NODE_PROXY_RCE'
  | 'CSR_APPROVE_TAKEOVER'
  | 'WEBHOOK_HIJACK'
  | 'POD_MOUNT_SECRET'
  // Layer 4: Cloud Identity Breakout (AWS IRSA / GCP WI / Azure WI / AWS IAM)
  | 'IRSA_ASSUME_CLOUD_ROLE'
  | 'IRSA_WILDCARD_TRUST'
  | 'CLOUD_IAM_ASSUME_ROLE'
  | 'CLOUD_IAM_ESCALATE'
  | 'CLOUD_ADMIN_TAKEOVER'
  // Layer 5–8: KubeCut v2 (Vulnerability, CI/CD Supply Chain, GitOps, Federation)
  | AttackEdgeKindV2
  // Layer 9–12: KubeCut v3 (Service Mesh L7, Multi-Cloud GCP/Azure, Cloud Data, Call-Graph, L2 Federation)
  | AttackEdgeKindV3
  // Layer 13: KubeCut v3.1 (Enterprise Identity Plane — Okta / Entra ID SSO & Cloud Guardrails)
  | AttackEdgeKindV31;

export interface CompiledGraph {
  name: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  stats: {
    resourcesParsed: number;
    namespaces: number;
    workloads: number;
    principals: number;
    roles: number;
    secrets: number;
    cloudRoles: number;
    tierZeroCount: number;
    internetExposedCount: number;
    parseMs: number;
    compileMs: number;
  };
  warnings: string[];
  /** Optional Plane-B content-addressed SBOM/CVE inventory graph (empty/undefined on K8s-only scans). */
  sbomGraph?: SbomInventoryGraph;
  /** Optional workloadId -> raw container image references extracted during K8s compilation. */
  workloadImages?: Record<string, string[]>;
  /** Optional KubeCut v3 7-Layer Call-Graph summary. */
  callGraph?: ServiceCallGraphSummary;
  /** Optional KubeCut v3 Runtime eBPF telemetry summary (Hubble/Tetragon/Falco). */
  runtimeTelemetry?: RuntimeTelemetrySummary;
  /** Optional KubeCut v3 Service Mesh L7 posture map (workloadId -> WorkloadMeshPosture). */
  meshPostures?: Record<string, WorkloadMeshPosture>;
  /** Optional KubeCut v3.1 Enterprise IdP (Okta/Entra) + Cloud Guardrail (SCP/Boundary/Deny) summary. */
  idpGuardrailSummary?: IdpGuardrailSummary;
  /** Explicit parsing coverage summary (accepted, malformed, unsupported documents). */
  parseCoverage?: ParseCoverageSummary;
  /** Guardrail-suppressed edges preserved with `evidenceState: 'BLOCKED'` + provenance for G-/G+ audit replay. */
  blockedEdges?: GraphEdge[];
}

export interface AttackPathStep {
  edgeId: string;
  fromId: string;
  toId: string;
  kind: AttackEdgeKind;
  layer: AttackLayer;
  technique: string;
  mitreId: string;
  severity: Severity;
  cutId: string;
  remediable: boolean;
  remediationTitle: string;
  reason: string;
  sourceFile: string;
  sourceLine: number;
}

export interface AttackPath {
  id: string;
  entryId: string;
  entryName: string;
  entryKind: string;
  entryNamespace: string;
  internetExposed: boolean;
  targetId: string;
  targetName: string;
  targetKind: string;
  hops: number;
  severity: Severity;
  isToxicCombination: boolean;
  nodeIds: string[];
  nodes: GraphNode[];
  steps: AttackPathStep[];
}

export interface ChokePoint {
  cutId: string;
  remediationKind: RemediationKind;
  title: string;
  summary: string;
  patch: string;
  sourceFile: string;
  sourceLine: number;
  resourceRef: string;
  severity: Severity;
  edgeCount: number;
  pathsBroken: number;
  totalPathsBefore: number;
  pathsRemaining: number;
  toxicBroken: number;
  entriesProtected: number;
  riskReductionPct: number;
  affectedTechniques: string[];
}

export interface MinimalCutStep {
  step: number;
  cutId: string;
  title: string;
  remediationKind: RemediationKind;
  patch: string;
  sourceFile: string;
  sourceLine: number;
  pathsBrokenThisStep: number;
  pathsRemainingAfter: number;
  /** Precise count of unique reachable (entry -> tier-zero) pairs remaining after this cut. */
  reachablePairsAfter?: number;
  exposurePctAfter: number;
  availabilityStatus?: AvailabilityStatus;
}

export interface QueryTelemetry {
  name: string;
  cypher: string;
  elapsedMs: number;
  rowCount: number;
}

export interface ParseCoverageSummary {
  totalDocumentsSeen: number;
  acceptedDocuments: number;
  malformedDocuments: number;
  unsupportedDocuments: number;
  /** Distinct Kubernetes/config kinds that were unsupported or unknown. */
  unsupportedKinds?: string[];
  /** Subset of unsupportedKinds potentially relevant to security/policy claims. */
  securityRelevantUnsupportedKinds?: string[];
  /** Schema version of the durable store or compiler provenance metadata. */
  schemaVersion?: string;
  /** True when provenance metadata was missing (e.g. legacy store or unattested SDK graph). */
  legacyUnknownMetadata?: boolean;
  /** SHA-256 content digests of source inputs bound to this compiled graph. */
  sourceDigests?: Record<string, string>;
  /** Collection warnings / denied endpoints propagated from live collectors. */
  deniedEndpoints?: string[];
  complete: boolean;
  warnings: string[];
}

export interface AuditReport {
  clusterName: string;
  cutIdsApplied: string[];
  summary: {
    totalNodes: number;
    totalEdges: number;
    totalEntries: number;
    exposedEntries: number;
    compromisedEntries: number;
    tierZeroExposurePct: number;
    internetToTierZeroPaths: number;
    totalAttackPaths: number;
    /** Precise count of unique reachable (entry -> tier-zero) pairs (equals `totalAttackPaths` under ANY SHORTEST). */
    reachablePairs?: number;
    /** True when reachability was certified unbounded (arbitrary path length 1..infinity). */
    unboundedReachabilityCertified?: boolean;
    toxicCombinations: number;
    criticalPaths: number;
    highPaths: number;
    tierZeroTargetsReached: string[];
  };
  paths: AttackPath[];
  chokePoints: ChokePoint[];
  minimalCutPlan: MinimalCutStep[];
  /** Optional proof-carrying optimality & unbounded reachability certificate. */
  optimalityCertificate?: RemediationOptimalityCertificate;
  /** Optional counterfactual availability verification summary for the selected remediation plan. */
  availabilityVerification?: AvailabilityVerificationResult;
  /** Explicit input parsing/ingestion coverage summary so incomplete inputs never masquerade as grade A. */
  parseCoverage?: ParseCoverageSummary;
  /** Explicit post-plan residual feasibility and stop reason for formatters and gates. */
  planFeasibility?: {
    feasible: boolean;
    zeroResidualAchieved: boolean;
    residualReachablePairs: number;
    unremediablePairIds: string[];
    stopReason: 'zero-exposure' | 'remediated' | 'partial-unremediable' | 'infeasible-availability' | 'budget-limited';
  };
  telemetry: QueryTelemetry[];
  totalRelateMs: number;
}

export interface BlastRadiusReport {
  sourceNode: GraphNode;
  reachableCount: number;
  /** Number of witness rows returned after display pagination. */
  returnedCount?: number;
  /** Exact unbounded count of reachable assets computed before display limit. */
  totalCount?: number;
  /** True when the returned path list was truncated by a display limit. */
  truncated?: boolean;
  /** True when aggregates were computed with exact unbounded reachability. */
  unboundedCertified?: boolean;
  tierZeroReachable: GraphNode[];
  reachableWorkloads: GraphNode[];
  reachableSecrets: GraphNode[];
  reachableCloudRoles: GraphNode[];
  reachablePrincipals: GraphNode[];
  paths: AttackPath[];
  telemetry: QueryTelemetry;
}

export interface EscalatedPathDelta {
  pathId: string;
  basePath: AttackPath;
  headPath: AttackPath;
  reasons: string[];
}

export interface ManifestDiffReport {
  baseSummary: AuditReport['summary'];
  headSummary: AuditReport['summary'];
  introducedPaths: AttackPath[];
  /** Existing (entryId, targetId) pairs whose exposure, toxicity, or severity escalated in HEAD. */
  escalatedPaths?: EscalatedPathDelta[];
  resolvedPaths: AttackPath[];
  persistingPaths: number;
  verdict: 'FAIL' | 'PASS';
  riskDeltaPct: number;
  topNewChokePoints: ChokePoint[];
}

export type RiskGrade = 'A' | 'B' | 'C' | 'D' | 'F';

export interface FallbackDetour {
  pathId: string;
  entryName: string;
  targetName: string;
  isToxicCombination: boolean;
  beforeHops: number;
  afterHops: number;
  hopDelta: number;
  beforeChain: string[];
  afterChain: string[];
  detourTechniques: string[];
  companionCutIds: string[];
}

export interface ChokePointExplanation {
  cutId: string;
  title: string;
  summary: string;
  remediationKind: RemediationKind | 'none';
  patch: string;
  isAutomatedPatch: boolean;
  severity: Severity;
  sourceFile: string;
  sourceLine: number;
  resourceRef: string;
  edgeCount: number;
  mitreContext: Array<{
    mitreId: string;
    technique: string;
    layer: AttackLayer;
    description: string;
  }>;
  impact: {
    pathsBefore: number;
    pathsAfter: number;
    pathsEliminated: number;
    reroutedDetoursCount: number;
    unaffectedPathsCount: number;
    toxicBefore: number;
    toxicAfter: number;
    exposureBeforePct: number;
    exposureAfterPct: number;
  };
  eliminatedPaths: AttackPath[];
  fallbackDetours: FallbackDetour[];
  recommendedCompanionCutId: string | null;
  relateQueryMs: number;
}

export interface RelateQueryNotification {
  code: string;
  gql_status?: string;
  severity: string;
  category?: string;
  title: string;
  description: string;
  remedy?: string;
}

export interface RelateQueryResult {
  columns: string[];
  rows: Record<string, unknown>[];
  elapsedMs: number;
  error?: string | null;
  notifications?: RelateQueryNotification[];
  plan?: unknown;
  bookmark?: string | null;
}

export interface SimulatedCutHints {
  /** Unique source node IDs (e.from) of edges matching cutIds for O(1) indexed MVCC delete/toggle */
  fromIds?: string[];
}

export interface IngestOptions {
  /** Create FULLTEXT INDEX asset_search_idx (default: true; set false for ephemeral diff/bench runs) */
  includeFulltext?: boolean;
  /** Omit non-structural display strings when only graph traversal is needed (default: false) */
  slim?: boolean;
  /** Store verbose remediation fields on deduplicated :CutSpec side-nodes (default: false for v1 compat, true in v2) */
  deduplicateCutSpecs?: boolean;
  /** Adaptive batch chunk size for packed-blob ingestion (Native default 20000, WASM default 5000). */
  chunkSize?: number;
  /** Ingest Plane-B 7-Layer Call-Graph entities in the same transaction when compiled.callGraph is present. */
  includeCallGraph?: boolean;
}

export interface RelateDriver {
  /** Optional driver-optimal chunk size for packed-blob bulk ingestion (20000 Native, 5000 WASM). */
  readonly preferredChunkSize?: number;
  query(cypher: string, params?: Record<string, unknown>): Promise<RelateQueryResult>;
  executeBatch(statements: Array<{ cypher: string; params?: Record<string, unknown> }>): Promise<number>;
  withSimulatedCuts<T>(
    cutIds: string[],
    fn: (cutQuery: (cypher: string, params?: Record<string, unknown>) => Promise<RelateQueryResult>) => Promise<T>,
    hints?: SimulatedCutHints
  ): Promise<T>;
  /** Optional multi-connection parallel MVCC batch execution (native driver); falls back to sequential when absent */
  withParallelSimulatedCuts?<T>(
    tasks: Array<{
      cutIds: string[];
      hints?: SimulatedCutHints;
      cypher: string;
      params?: Record<string, unknown>;
      map?: (res: RelateQueryResult) => T;
    }>
  ): Promise<Array<{ result: RelateQueryResult; mapped?: T }>>;
  /**
   * Optional rollback-only MVCC speculative transaction on a dedicated connection
   * with optional statement timeout (native driver). Always rolls back in `finally`.
   */
  withSpeculativeTransaction?<T>(
    fn: (txQuery: (cypher: string, params?: Record<string, unknown>) => Promise<RelateQueryResult>) => Promise<T>,
    options?: { timeoutMs?: number }
  ): Promise<T>;
  close(): Promise<void>;
}

// ============================================================================
// KubeCut v2 Shared Contracts (Modules 1-5)
// ============================================================================

// --- Shared OCI / PURL Reference Contract ---

export interface CanonicalImageRef {
  raw: string;
  registry: string;
  repository: string;
  tag?: string;
  digest?: string;
  repoKey: string;
  canonicalTagKey?: string;
  canonicalDigestKey?: string;
  canonicalId: string;
}

// --- Module 1: Plane-B SBOM / CVE / VEX / Threat Intel Contracts ---

export type SupplyChainFormat =
  | 'epss-csv'
  | 'cyclonedx'
  | 'spdx'
  | 'openvex'
  | 'cisa-kev'
  | 'trivy-json'
  | 'trivy-k8s'
  | 'grype-json'
  | 'osv-json';

export type RuntimePackageScope = 'runtime' | 'optional' | 'dev' | 'build' | 'excluded';

export type VexStatus =
  | 'affected'
  | 'not_affected'
  | 'fixed'
  | 'false_positive'
  | 'under_investigation'
  | 'exploitable'
  | 'unknown';

export type CveExploitClass =
  | 'REMOTE_RCE'
  | 'AUTH_BYPASS'
  | 'CONTAINER_ESCAPE'
  | 'K8S_CLUSTER_NET_RCE'
  | 'SSRF_IMDS'
  | 'DOS_ONLY'
  | 'INFO_ONLY';

export type SbomEdgeType =
  | 'RUNS_IMAGE'
  | 'CONTAINS_PKG'
  | 'DEPENDS_ON'
  | 'AFFECTED_BY'
  // --- KubeCut v3 Plane-B Call-Graph Edges ---
  | 'EXPOSES_ROUTE'
  | 'HANDLES_VIA'
  | 'CALLS'
  | 'CALLS_VULN_API';

export interface SbomNode {
  id: string;
  label: SbomEntityLabel;
  name: string;
  version?: string;
  ecosystem?: string;
  purl?: string;
  digest?: string;
  cveId?: string;
  cvss?: number;
  epss?: number;
  inKev?: boolean;
  patchAvailable?: boolean;
  fixedVersion?: string;
  vexStatus?: VexStatus;
  exploitClass?: CveExploitClass;
  metadata?: Record<string, string | number | boolean>;
  // --- KubeCut v3 Plane-B Call-Graph & Runtime Loaded Fields ---
  method?: string;
  routePath?: string;
  handlerSymbol?: string;
  filePath?: string;
  line?: number;
  language?: SourceLanguage;
  workloadId?: string;
  isRouteHandler?: boolean;
  runtimeLoaded?: boolean;
}

export interface SbomEdge {
  type: SbomEdgeType;
  from: string;
  to: string;
  containerName?: string;
  matchTier?: number;
  direct?: boolean;
  depth?: number;
  runtimeScope?: RuntimePackageScope;
  cutId?: string;
  patchAvailable?: boolean;
  fixedVersion?: string;
  vexStatus?: VexStatus;
  vexJustification?: string;
  reachability?: 'RUNTIME_LOADED' | 'STATIC_CALLGRAPH' | 'IMPORT_REACHABLE' | 'PACKAGE_PRESENT' | 'UNREACHABLE';
  // --- KubeCut v3 Plane-B Call-Graph Edge Fields ---
  pkgId?: string;
  workloadId?: string;
  moduleName?: string;
  callExpr?: string;
  filePath?: string;
  line?: number;
  confidence?: 'HIGH' | 'MEDIUM';
  invocationModel?: VulnInvocationModel;
}

export interface SbomInventoryGraph {
  nodes: SbomNode[];
  edges: SbomEdge[];
  stats: {
    images: number;
    packages: number;
    cves: number;
    affectedEdges: number;
    vexSuppressed: number;
    devExcluded: number;
    dosFiltered: number;
  };
}

export interface NormalizedPackage {
  id: string;
  bomRef?: string;
  purl: string;
  name: string;
  version: string;
  ecosystem: string;
  runtimeScope: RuntimePackageScope;
  direct: boolean;
  dependencyDepth: number;
  filePath?: string;
  pkgClass?: 'os-pkgs' | 'lang-pkgs' | 'unknown';
}

export interface NormalizedVulnerability {
  id: string;
  aliases: string[];
  packageKey: string;
  packageName: string;
  installedVersion: string;
  fixedVersions: string[];
  vendorStatus: 'fixed' | 'affected' | 'will_not_fix' | 'end_of_life' | 'fix_deferred' | 'not_affected' | 'unknown';
  severity: Severity;
  cvssScore?: number;
  cvssVector?: string;
  cwes: string[];
  vexStatus: VexStatus;
  vexJustification?: string;
  inKev?: boolean;
  kevRansomware?: boolean;
  epssScore?: number;
  epssPercentile?: number;
  exploitClass?: CveExploitClass;
  reachability?: 'RUNTIME_LOADED' | 'STATIC_CALLGRAPH' | 'IMPORT_REACHABLE' | 'PACKAGE_PRESENT' | 'UNREACHABLE';
  sourceFile: string;
  summary?: string;
}

export interface VexProductScope {
  /** Immutable product identifier (OCI image PURL/digest, artifact IRI, or canonical ref). */
  productRef: string;
  /** Specific vulnerable component/subcomponent PURLs scoped strictly under this product. */
  subcomponentPurls?: string[];
}

export interface VexAssertion {
  vulnerabilityId: string;
  aliases: string[];
  productRefs: string[];
  subcomponentPurls: string[];
  /** Structured per-product -> subcomponent scope bindings preserving multi-product boundaries. */
  productScopes?: VexProductScope[];
  /** True when bound to an explicit product identifier; false/undefined on unscoped statements. */
  scopeBound?: boolean;
  /** Immutable artifact/image digest or PURL bound to this assertion. */
  artifactDigest?: string;
  /** Digest of the attested build/source inventory supporting an automated negative assertion. */
  inventoryDigest?: string;
  /** Workload ID that produced this assertion (when generated by call-graph analysis). */
  workloadId?: string;
  /** Declared/discovered entry-point set covered by the call-graph proof. */
  entryPointSet?: string[];
  /** Explicit analysis scope qualification (e.g. 'full-build-inventory+callgraph-bfs'). */
  analysisScope?: string;
  status: VexStatus;
  justification?: string;
  impactStatement?: string;
  sourceFile: string;
}

export interface NormalizedArtifactScan {
  format: SupplyChainFormat;
  sourceFile: string;
  imageRefs: CanonicalImageRef[];
  workloadHint?: { namespace: string; kind: string; name: string };
  packages: NormalizedPackage[];
  dependencies: Array<{ from: string; to: string }>;
  vulnerabilities: NormalizedVulnerability[];
  suppressedCount: number;
}

export interface SupplyChainBundle {
  scans: NormalizedArtifactScan[];
  vexOverlays: VexAssertion[];
  kevIds: Set<string>;
  kevRansomwareIds: Set<string>;
  kevCwes: Map<string, string[]>;
  epssMap: Map<string, { epss: number; percentile: number }>;
  osvAdvisories: Array<Record<string, unknown>>;
  warnings: string[];
}

export interface WorkloadCveContext {
  workloadId: string;
  namespace: string;
  kind: string;
  name: string;
  hasPublicIngress: boolean;
  webhookPort8443Isolated: boolean;
  hasSeccompRuntimeDefault: boolean;
  dropsAllCaps: boolean;
  runsAsNonRoot: boolean;
  imdsv2HopLimit1: boolean;
  nodeInstanceProfileArn?: string;
  sbomRefAnnotation?: string;
  images: string[];
}

export interface ToxicCveEntry {
  cveId: string;
  inKev: boolean;
  epss: number;
  cvss: number;
  exploitClass: CveExploitClass | string;
  patchAvailable: boolean;
  fixedVersion: string;
  vexStatus: string;
  reachability: string;
  purl: string;
  packageName: string;
  packageVersion: string;
  imageId: string;
  workloadId: string;
  workloadName: string;
  workloadNamespace: string;
  internetExposed: boolean;
  targetId: string;
  targetName: string;
  hopsToTierZero: number;
  escalationChain: string[];
}

export interface ToxicCveReport {
  totalRawFindings: number;
  vexSuppressedCount: number;
  reachableTierZeroCves: ToxicCveEntry[];
  uniqueActionableCves: number;
  alertReductionPct: number;
  relateQueryMs: number;
}

// --- Module 2: CI/CD & GitOps Supply-Chain Contracts ---

export interface CicdWorkflowStep {
  name?: string;
  uses?: string;
  run?: string;
  with?: Record<string, string>;
  env?: Record<string, string>;
  line: number;
}

export interface CicdWorkflowJob {
  id: string;
  name?: string;
  runsOn: string[];
  permissions: Record<string, string>;
  environment?: string;
  steps: CicdWorkflowStep[];
  line: number;
}

export interface CicdWorkflow {
  sourceFile: string;
  repoName?: string;
  triggers: string[];
  workflowPermissions: Record<string, string>;
  jobs: CicdWorkflowJob[];
}

export interface GithubOidcTrust {
  roleArn: string;
  roleName: string;
  subPatterns: string[];
  audValues: string[];
  conditionOperator: 'StringEquals' | 'StringLike' | 'Missing';
  isWildcard: boolean;
  isMainOrEnvPinned: boolean;
  sourceFile: string;
  sourceLine: number;
}

export interface ArgoCdApplication {
  kind: 'Application' | 'ApplicationSet';
  name: string;
  namespace: string;
  project: string;
  repoUrls: string[];
  destinationNamespace?: string;
  destinationServer?: string;
  automatedSync: boolean;
  hasPrGenerator: boolean;
  prGeneratorTrustedFilter: boolean;
  sourceFile: string;
  sourceLine: number;
}

export interface ArgoCdAppProject {
  name: string;
  namespace: string;
  sourceRepos: string[];
  destinations: Array<{ server?: string; name?: string; namespace?: string }>;
  clusterResourceWhitelist: Array<{ group: string; kind: string }>;
  clusterResourceBlacklist: Array<{ group: string; kind: string }>;
  sourceFile: string;
  sourceLine: number;
}

export interface ArgoCdConfig {
  anonymousEnabled: boolean;
  policyDefault: string;
  policyCsvLines: string[];
  sourceFile: string;
  sourceLine: number;
}

export interface FluxSource {
  kind: 'GitRepository' | 'OCIRepository';
  name: string;
  namespace: string;
  url: string;
  sourceFile: string;
  sourceLine: number;
}

export interface FluxReconciler {
  kind: 'Kustomization' | 'HelmRelease';
  name: string;
  namespace: string;
  sourceKind: string;
  sourceName: string;
  sourceNamespace: string;
  serviceAccountName?: string;
  targetNamespace?: string;
  sourceFile: string;
  sourceLine: number;
}

export interface CicdBundle {
  workflows: CicdWorkflow[];
  githubOidcTrusts: GithubOidcTrust[];
  argoApplications: ArgoCdApplication[];
  argoProjects: ArgoCdAppProject[];
  argoConfig?: ArgoCdConfig;
  fluxSources: FluxSource[];
  fluxReconcilers: FluxReconciler[];
  fluxNoCrossNamespaceRefs: boolean;
  warnings: string[];
}

// --- Module 3: Cost-Aware Minimal-Cut, Zero-Day Virtual Patching & Borrow-Checker Contracts ---

export interface CutCostSpec {
  cutId: string;
  remediationKind: RemediationKind | 'none';
  cutCategory: CutCategory;
  baseCost: number;
  blastRadiusCount: number;
  patchAvailable: boolean;
  isVirtualPatch: boolean;
  effectiveCost: number;
  // --- KubeCut v3 Runtime Traffic & Anytime Duration Metadata ---
  disruptedRps?: number;
  zeroDowntimeVerified?: boolean;
  durationHours?: number;
}

export interface AvailabilityRequirement {
  maxDisruptedRps: number;
  strictZeroDisruption: boolean;
  requireDeclaredDependencyVerification?: boolean;
  maxTelemetryAgeMs?: number;
}

export interface CostAwareAuditOptions {
  cutIds?: string[];
  computeMinimalCut?: boolean;
  maxChokeCandidates?: number;
  objective?: 'unweighted' | 'triage' | 'min-cost';
  virtualPatchOnly?: boolean;
  costOverrides?: Record<string, number>;
  riskWeights?: {
    internetKevToxic?: number;
    internetToxic?: number;
    cicdSupplyChain?: number;
    internalCritical?: number;
    internalHigh?: number;
  };
  pruneRedundantCuts?: boolean;
  // --- KubeCut v3 Runtime SLA, Dominator Pruning & Anytime Sequencing ---
  maxDisruptedRps?: number;
  /** Strict zero-disruption mode: excludes UNVERIFIED cuts and forbids missing telemetry from bypassing SLA. */
  strictZeroDisruption?: boolean;
  /** Unified typed availability requirement carried through planning, export, and verification. */
  availabilityRequirement?: AvailabilityRequirement;
  runtimeTelemetry?: RuntimeTelemetrySummary;
  useDominatorPruning?: boolean;
  sequenceObjective?: 'default' | 'anytime-risk-integral';
}

export interface CostAwareMinimalCutStep extends MinimalCutStep {
  effectiveCost: number;
  riskEliminatedThisStep: number;
  riskPerCostRatio: number;
  isVirtualPatch: boolean;
  phase: 'immediate-virtual-patch' | 'permanent-root-fix';
  mitigationConfidence: 'EXACT_GRAPH_CUT' | 'DEFENSE_IN_DEPTH_HOST';
}

export interface CostAwareMinimalCutResult {
  objective: 'unweighted' | 'triage' | 'min-cost';
  steps: CostAwareMinimalCutStep[];
  immediateVirtualPatches: CostAwareMinimalCutStep[];
  permanentMinimalCut: CostAwareMinimalCutStep[];
  totalCost: number;
  totalRiskBefore: number;
  totalRiskAfter: number;
  unremediablePairIds: string[];
  elapsedMs: number;
}

export interface ZeroDayVirtualPatchReport {
  cveId: string;
  purlPattern?: string;
  exploitClass: 'RCE' | 'CONTAINER_ESCAPE' | 'K8S_CLUSTER_NET_RCE';
  affectedWorkloadIds: string[];
  exposedPathsBefore: number;
  exposedPathsAfter: number;
  exposureBeforePct: number;
  exposureAfterPct: number;
  virtualPatchSteps: CostAwareMinimalCutStep[];
  unremediablePairIds: string[];
  mitigationConfidence: 'EXACT_GRAPH_CUT' | 'DEFENSE_IN_DEPTH_HOST';
  elapsedMs: number;
}

export interface GraphDelta {
  resourceKey: string;
  removeNodeIds: string[];
  removeEdges: Array<{ id: string; fromId: string }>;
  upsertNodes: GraphNode[];
  addEdges: GraphEdge[];
}

export interface BorrowCheckerVerdict {
  verdict: 'PASS' | 'FAIL' | 'INCOMPLETE_BASELINE';
  introducedPaths: AttackPath[];
  introducedToxicCount: number;
  escalatedPaths?: EscalatedPathDelta[];
  shortCircuited: boolean;
  baselineComplete?: boolean;
  incompleteReason?: string;
  suggestedImmediateFix: {
    cutId: string;
    title: string;
    patch: string;
  } | null;
  elapsedMs: number;
  statementTimeoutHit: boolean;
}

// --- Module 4: Multi-Cluster Federation Portal Super-Graph Contracts ---

export interface PortalNodeRef {
  id: string;
  label: AssetLabel;
  kind: string;
  name: string;
  portalKind: 'cloud-iam' | 'registry' | 'gitops-repo' | 'data-asset' | 'kubeconfig-secret' | 'cluster-portal';
}

export interface PortalSummaryEdge {
  id: string;
  shardId: string;
  kind: 'PORTAL_OUT' | 'PORTAL_IN' | 'PORTAL_BRIDGE' | 'GLOBAL_TRUST';
  fromId: string;
  toId: string;
  hopWeight: number;
  witnessEdgeIds: string[];
  pathCutIds: string[];
  /** Cuts proven via shard MVCC/in-memory single-cut verification to break this super-edge alone. */
  exactSingleCutIds: string[];
  minCutCost: number;
  /** Explicit qualification of minCutCost: exact optimum, verified feasible upper-bound, infeasible, or incomplete. */
  minCutBound?: 'exact' | 'upper-bound' | 'infeasible' | 'incomplete';
}

export interface ShardPortalSummary {
  shardId: string;
  storePath: string;
  effectiveNodes: number;
  effectiveEdges: number;
  entries: Array<{ id: string; internetExposed: boolean; namespace: string }>;
  portals: PortalNodeRef[];
  tierZeros: Array<{ id: string; name: string }>;
  summaryEdges: PortalSummaryEdge[];
  extractedMs: number;
}

export interface FederatedAttackPath {
  id: string;
  entryId: string;
  targetId: string;
  internetExposed: boolean;
  superHops: number;
  effectiveHops: number;
  shardsTraversed: string[];
  portalChain: string[];
  edgeIds: string[];
  minCutCost: number;
}

export interface FederatedChokePoint {
  cutId: string;
  scope: 'global' | 'shard';
  shardId?: string;
  pathsBroken: number;
  clustersProtected: number;
  verifiedOnShard: boolean;
}

export interface FederationReport {
  shardCount: number;
  totalEffectiveAssets: number;
  totalEffectiveEdges: number;
  superNodes: number;
  superEdges: number;
  compressionRatio: number;
  crossClusterPaths: FederatedAttackPath[];
  globalChokePoints: FederatedChokePoint[];
  relateQueryMs: number;
  dijkstraMs: number;
}

// ============================================================================
// KubeCut v3 Shared Contracts (Tracks 1-6)
// ============================================================================

// --- Track 1: Dominator Theory, Security Margin (M*) & Anytime Risk-Integral ---

export interface DominatorBridge {
  cutId: string;
  edgeIds: string[];
  targetIds: string[];
  dominatedEntryIds: string[];
  dominatedPairCount: number;
  guaranteedZeroDetour: boolean;
}

export interface DominatorAnalysis {
  /** Mapping nodeId -> immediate forward dominator from virtual super-entry. */
  immediateDominator: Record<string, string | null>;
  /** Mapping targetId -> (nodeId -> immediate post-dominator toward targetId). */
  postDominatorsByTarget: Record<string, Record<string, string | null>>;
  /** Mathematically certified 0-detour bridge cuts across active paths. */
  certifiedBridges: DominatorBridge[];
  /** Cut IDs strictly dominated by a cheaper or equal-cost serial cut in the same equivalence class. */
  dominatedCutIds: string[];
  /** Cut IDs whose exact broken-pair count is certified without needing an MVCC probe. */
  exactSingleCutPairCounts: Record<string, number>;
  elapsedMs: number;
}

export type LatentGuardKind =
  | 'PSA_RESTRICTED'
  | 'NETPOL_DEFAULT_DENY'
  | 'AUTOMOUNT_FALSE'
  | 'RBAC_SCOPED'
  | 'IRSA_SUB_PIN'
  | 'WIF_CONDITION_PIN'
  | 'ISTIO_STRICT_AUTHZ'
  | 'CILIUM_L7_DENY'
  | 'SECCOMP_RUNTIME_DEFAULT'
  | 'IMDSV2_HOP_1'
  | 'CLOUD_SCP_GUARDRAIL'
  | 'PERMISSION_BOUNDARY'
  | 'GCP_IAM_DENY'
  | 'IDP_FIDO2_MFA'
  | 'AZURE_PIM_APPROVAL';

export interface LatentGuardEdge {
  id: string;
  from: string;
  to: string;
  guardKind: LatentGuardKind;
  resourceRef: string;
  description: string;
  sourceFile?: string;
  sourceLine?: number;
}

export interface SecurityMarginReport {
  /** Cluster-wide minimum Security Margin M* (0 = live breach, 1 = 1-edge brittle, 2+ = defense-in-depth). */
  clusterMargin: number;
  /** Resilience sub-grade (e.g. 'A+', 'A', 'A-', 'B', 'F'). */
  resilienceGrade: string;
  /** Per-entry-workload minimum guard count required to reach any Tier Zero target. */
  marginByWorkload: Record<string, number>;
  /** All guards whose single regression immediately opens a live Tier Zero path (M* = 1). */
  fragileGuards: Array<{
    guard: LatentGuardEdge;
    unlockedTargetIds: string[];
    unlockedEntryIds: string[];
    blastRadiusCount: number;
    mvccVerified?: boolean;
  }>;
  latentFragilityCount: number;
  totalGuardsAudited: number;
  elapsedMs: number;
}

export interface CutDurationSpec {
  cutId: string;
  durationHours: number;
  remediationKind?: RemediationKind | 'none';
}

export interface AnytimeSequenceStep {
  order: number;
  cutId: string;
  title: string;
  durationHours: number;
  cumulativeHours: number;
  riskBefore: number;
  riskAfter: number;
  riskEliminated: number;
  smithRatio: number;
  exposureHoursSegment: number;
}

export interface AnytimeSequenceComparison {
  totalRiskBefore: number;
  totalDurationHours: number;
  optimalRiskHours: number;
  naiveCvssRiskHours: number;
  edgeGreedyRiskHours: number;
  riskHoursSavedVsCvssPct: number;
  riskHoursSavedVsGreedyPct: number;
  riskHoursSavedPct: number;
  algorithm: 'held-karp-exact' | 'smith-greedy';
  orderedSteps: AnytimeSequenceStep[];
  elapsedMs: number;
}

// --- Track 2: Bitemporal Attack-Graph Ledger, O(log T) Bisect, Service Mesh L7 & Runtime eBPF ---

export interface CommitDeltaRecord {
  seq: number;
  sha: string;
  resourceKey: string;
  action: 'ADD' | 'MODIFY' | 'DELETE';
  sourceFile: string;
  hunkSummary: string;
  addedCutIds: string[];
  removedCutIds: string[];
}

export interface CommitRecord {
  seq: number;
  sha: string;
  parentSha?: string;
  author: string;
  timestamp: string;
  message: string;
  tierZeroExposurePct: number;
  totalPaths: number;
  toxicCount: number;
  securityMargin: number;
  latentFragilityCount: number;
  changedResourceCount: number;
  deltas?: CommitDeltaRecord[];
}

export interface TemporalSnapshotInput {
  seq: number;
  sha: string;
  parentSha?: string;
  author: string;
  timestamp: string;
  message: string;
  /** Full snapshot manifests OR incremental delta manifests for this commit. */
  inputs: Array<{ filename: string; content: string }>;
  deletedResourceKeys?: string[];
  mode?: 'snapshot' | 'delta';
}

export interface TemporalLedgerSummary {
  clusterName: string;
  headSeq: number;
  headSha: string;
  commitCount: number;
  liveNodes: number;
  retiredNodes: number;
  liveEdges: number;
  historicalEdges: number;
  commits: CommitRecord[];
  regressionCommits: Array<{
    seq: number;
    sha: string;
    author: string;
    pathsDelta: number;
    exposureDeltaPct: number;
    marginDelta: number;
  }>;
  relateQueryMs: number;
}

export type BisectMode = 'exposure' | 'path' | 'margin';

export interface PrecursorDecayCommit {
  seq: number;
  sha: string;
  author: string;
  timestamp: string;
  message: string;
  decayKind: 'guard-removed' | 'stepping-stone-added' | 'exposure-opened' | 'margin-drop';
  edgeId?: string;
  cutId?: string;
  technique?: string;
  resourceRef?: string;
  explanation: string;
}

export interface SurgicalRevertStep {
  resourceKey: string;
  sourceFile: string;
  actionToUndo: 'ADD' | 'MODIFY' | 'DELETE';
  cutId: string;
  revertStrategy: 'delete-added-resource' | 'restore-parent-hunk' | 'apply-compensating-patch';
  gitCommand: string;
  kubectlOrYamlPatch: string;
  pathsEliminated: number;
  ambiguousAttribution?: boolean;
}

export interface SurgicalRevertPlan {
  guiltySeq: number;
  guiltySha: string;
  totalResourcesInCommit: number;
  resourcesToRevertCount: number;
  collateralResourcesPreservedPct: number;
  steps: SurgicalRevertStep[];
  survivingIntroducedPaths: number;
  verifiedViaRelateMvcc: boolean;
  ambiguousAttributionCount?: number;
  elapsedMs: number;
}

export interface BisectResult {
  mode: BisectMode;
  entryId?: string;
  targetId?: string;
  algorithm: 'witness-birth-jump' | 'binary-search' | 'hybrid' | 'indexed-intervals' | 'changepoint-scan';
  found: boolean;
  guiltyCommit: CommitRecord | null;
  cleanParentCommit: CommitRecord | null;
  /** Complete half-open exposure intervals `[startSeq, endSeq)` when indexed temporal reachability is available. */
  exposureIntervals?: TemporalExposureInterval[];
  /** True when the algorithm guaranteed exact attribution without assuming predicate monotonicity. */
  nonMonotonicSafe?: boolean;
  /** Number of distinct exposure episodes detected (values > 1 indicate flapping fix/regression history). */
  flappingEpisodes?: number;
  /** True when exposure was already active before the requested query window `[fromSeq, toSeq]`. */
  predatesWindow?: boolean;
  /** True introduction sequence of the episode even when it predates the requested window. */
  actualEpisodeStartSeq?: number | null;
  /** True when index digest or confirming witness failed verification and attribution could not be certified. */
  indeterminate?: boolean;
  indeterminateReason?: string;
  witnessPathAtGuilty: {
    hops: number;
    nodeIds: string[];
    edgeIds: string[];
    cutIds: string[];
    edgeBirths: number[];
  } | null;
  precursorDecayCommits: PrecursorDecayCommit[];
  marginDecayCommit: CommitRecord | null;
  surgicalRevert: SurgicalRevertPlan | null;
  relateQueriesExecuted: number;
  /** Full end-to-end driver query count including timeline, index load, witness, and surgical revert. */
  totalDriverQueriesExecuted?: number;
  elapsedMs: number;
}

export type MeshMtlsMode = 'STRICT' | 'PERMISSIVE' | 'DISABLE' | 'UNSET';

export interface WorkloadMeshPosture {
  workloadId: string;
  mtlsMode: MeshMtlsMode;
  istioAuthzEnforced: boolean;
  istioExternalDenied: boolean;
  istioWebhook8443Isolated: boolean;
  istioSidecarBypassed: boolean;
  istioAuthzPermissiveBypass: boolean;
  istioExposedVirtualServices: Array<{ vsRef: string; hosts: string[]; paths: string[] }>;
  ciliumIngressDefaultDeny: boolean;
  ciliumWorldDenied: boolean;
  ciliumWebhook8443Isolated: boolean;
  ciliumL7HttpRules: Array<{ method?: string; path?: string; policyRef: string }>;
  ciliumImdsEgressBlocked: boolean;
}

export interface HubbleFlowSummary {
  srcWorkloadId: string;
  dstWorkloadId: string;
  dstPort: number;
  protocol?: 'TCP' | 'UDP' | 'ICMP' | 'HTTP' | 'GRPC' | 'UNKNOWN';
  direction?: 'INGRESS' | 'EGRESS' | 'UNKNOWN';
  forwardedCount: number;
  droppedCount: number;
  observedRps: number;
  /** Distinct count of L4 network flow events vs measured L7 HTTP requests. */
  l4FlowEventCount?: number;
  httpRequestCount?: number;
  httpMethodsPaths: string[];
  /** Per-route observed counts and RPS (avoids equal-split distortion). */
  httpRouteCounts?: Record<string, number>;
  httpRouteRps?: Record<string, number>;
  /** Number of distinct routes omitted if a retention cap was hit (0 when complete). */
  omittedRouteCount?: number;
}

export interface WorkloadRuntimeProfile {
  workloadId: string;
  externalIngressRps: number;
  internalInboundRps: number;
  kubeApiRps: number;
  saTokenReadObserved: boolean;
  executedBinaries: string[];
  accessedSensitiveFiles: string[];
  runtimeLoadedLibraryHints: string[];
  activeAlertCount: number;
  maxAlertPriority: 'NONE' | 'NOTICE' | 'WARNING' | 'ERROR' | 'CRITICAL' | 'ALERT' | 'EMERGENCY';
  falcoRulesTriggered: string[];
  policyDroppedInboundCount: number;
}

export interface RuntimeTelemetrySummary {
  windowSeconds: number;
  hubbleEventsParsed: number;
  tetragonEventsParsed: number;
  falcoAlertsParsed: number;
  flows: HubbleFlowSummary[];
  byWorkload: Record<string, WorkloadRuntimeProfile>;
}

export interface ZeroDowntimePlanSummary {
  totalClusterLiveRps: number;
  disruptedRpsTotal: number;
  liveRpsPreservedPct: number | null;
  observedSubsetRpsPreservedPct?: number | null;
  zeroDowntimeCutsSelected: number;
  maintenanceWindowRequiredPairIds: string[];
  activeIncidentPathsPrioritized: number;
  /** Unified full-plan counterfactual availability status (kept strictly separate from measured RPS preservation). */
  availabilityStatus?: AvailabilityStatus;
  /** True ONLY when full counterfactual verification proves zero disruption AND zero unremediable pairs. */
  zeroDowntimeVerified?: boolean;
  /** Telemetry coverage classification for the evaluated plan. */
  telemetryCoverage?: 'COVERED' | 'PARTIAL' | 'UNOBSERVED';
  /** Number of declared required dependencies (including 0-RPS quiet dependencies) broken by this plan. */
  declaredDependencyBreakageCount?: number;
  /** Full list of broken dependencies from counterfactual availability verification. */
  affectedDependencies?: ServiceDependencyEdge[];
  /** Human-readable explanation from the unified counterfactual verifier. */
  reason?: string;
}

// --- Track 3: Pure-TS HCL2 Parser & Multi-Cloud AWS/GCP/Azure + Data Crown Jewels ---

export interface HclDiagnostic {
  severity: 'error' | 'warning';
  message: string;
  sourceFile: string;
  sourceLine: number;
}

export interface HclResourceBlock {
  blockType: 'resource' | 'data' | 'module' | 'locals' | 'variable' | 'provider' | 'output';
  resourceType: string;
  name: string;
  attributes: Record<string, unknown>;
  blocks: Record<string, Array<Record<string, unknown>>>;
  sourceFile: string;
  sourceLine: number;
  /** True if statically dropped because count = 0. */
  disabled?: boolean;
}

export interface HclEvaluationResult {
  resources: HclResourceBlock[];
  dataSources: HclResourceBlock[];
  locals: Record<string, unknown>;
  variables: Record<string, unknown>;
  diagnostics: HclDiagnostic[];
  parseMs: number;
}

export interface GcpIamBinding {
  scope: 'organization' | 'folder' | 'project' | 'service_account' | 'bucket' | 'dataset' | 'secret';
  scopeId: string;
  role: string;
  members: string[];
  conditionExpression?: string;
  sourceFile: string;
  sourceLine: number;
}

export interface GcpWifProvider {
  poolId: string;
  providerId: string;
  issuerKind: 'github-oidc' | 'aws' | 'generic-oidc';
  issuerUri?: string;
  awsAccountId?: string;
  attributeCondition?: string;
  attributeMapping?: Record<string, string>;
  allowedPrincipalSets: string[];
  targetServiceAccount?: string;
  isWildcard: boolean;
  isMainOrEnvPinned: boolean;
  sourceFile: string;
  sourceLine: number;
}

export interface GkeClusterSpec {
  name: string;
  project?: string;
  workloadIdentityEnabled: boolean;
  legacyAbacEnabled: boolean;
  metadataConcealmentEnabled: boolean;
  masterAuthorizedNetworksEnabled: boolean;
  defaultComputeSaUsed: boolean;
  nodeServiceAccount?: string;
  sourceFile: string;
  sourceLine: number;
}

export interface AzureRoleAssignment {
  scope: string;
  roleDefinitionName: string;
  principalId: string;
  principalRef?: string;
  customActions?: string[];
  sourceFile: string;
  sourceLine: number;
}

export interface AzureUamiSpec {
  id: string;
  name: string;
  clientId?: string;
  principalId?: string;
  resourceGroup?: string;
  sourceFile: string;
  sourceLine: number;
}

export interface AzureEntraFic {
  name: string;
  parentIdentityRef: string;
  issuer: string;
  subject?: string;
  claimsMatchingExpression?: string;
  audiences: string[];
  isWildcard: boolean;
  isMainOrEnvPinned: boolean;
  sourceFile: string;
  sourceLine: number;
}

export interface AksClusterSpec {
  name: string;
  resourceGroup?: string;
  rbacEnabled: boolean;
  localAccountDisabled: boolean;
  oidcIssuerEnabled: boolean;
  workloadIdentityEnabled: boolean;
  kubeletIdentityRef?: string;
  authorizedIpRangesConfigured: boolean;
  sourceFile: string;
  sourceLine: number;
}

export interface CloudDataAssetSpec {
  id: string;
  provider: 'aws' | 'gcp' | 'azure';
  assetType: 's3' | 'secretsmanager' | 'kms' | 'gcs' | 'bigquery' | 'gcp-secret' | 'keyvault' | 'azure-storage';
  name: string;
  publiclyAccessible: boolean;
  allowedPrincipals: string[];
  sensitiveDataHint: boolean;
  sourceFile: string;
  sourceLine: number;
}

export interface MultiCloudBundle {
  gcpBindings: GcpIamBinding[];
  gcpWifProviders: GcpWifProvider[];
  gkeClusters: GkeClusterSpec[];
  azureRoleAssignments: AzureRoleAssignment[];
  azureUamis: AzureUamiSpec[];
  azureFics: AzureEntraFic[];
  aksClusters: AksClusterSpec[];
  dataAssets: CloudDataAssetSpec[];
  awsExtraPolicies: Array<{
    roleArn: string;
    roleName: string;
    trustPolicyJson?: string;
    policyJsons: string[];
    managedPolicyArns: string[];
    sourceFile: string;
    sourceLine: number;
  }>;
  diagnostics: HclDiagnostic[];
}

// --- Track 4: 7-Layer Function-Level AST, Compiler SCIP, govulncheck & Runtime Reachability ---

export type SourceLanguage = 'javascript' | 'typescript' | 'python' | 'go' | 'java' | 'rust';

export type CodeReachabilityState =
  | 'CALL_GRAPH_PROVEN'
  | 'UNCERTAIN_DYNAMIC'
  | 'PACKAGE_IMPORTED'
  | 'UNREACHABLE_DEAD_CODE'
  | 'NO_SOURCE_SCANNED';

/** Evidence provenance quality (inspired by Fabric RI graph soundness). */
export type EvidenceQuality = 'OBSERVED' | 'DECLARED' | 'INFERRED';

/** Scope coverage soundness: empty reachability proves absence ONLY when COMPLETE. */
export type CoverageState = 'COMPLETE' | 'PARTIAL' | 'UNKNOWN';

export type ReachabilityEvidenceSource =
  | 'static-ast'
  | 'compiler-scip'
  | 'compiler-govulncheck'
  | 'runtime-symbol';

export interface DynamicBarrierFinding {
  kind:
    | 'js-eval'
    | 'js-dynamic-import'
    | 'py-reflection'
    | 'py-dynamic-import'
    | 'go-reflect'
    | 'java-reflection';
  expr: string;
  filePath: string;
  line: number;
  symbolName?: string;
}

export type VulnInvocationModel = 'DIRECT_SYMBOL' | 'BRIDGE_OR_FACADE' | 'FRAMEWORK_IMPLICIT';

export interface VulnSymbolRule {
  cveId: string;
  ecosystem: 'npm' | 'pypi' | 'golang' | 'maven';
  packageNames: string[];
  importModules: string[];
  vulnerableSymbols: string[];
  invocationModel: VulnInvocationModel;
  exploitClass: CveExploitClass;
  safeArgPatterns?: string[];
  codeRefactorTitle: string;
  codeRefactorPatch: string;
  summary: string;
}

export interface RouteEntrySite {
  id: string;
  workloadId: string;
  method: string;
  routePath: string;
  handlerSymbolId: string;
  handlerName: string;
  filePath: string;
  line: number;
  language: SourceLanguage;
}

export interface FunctionSymbolDef {
  id: string;
  workloadId: string;
  name: string;
  qualifiedName: string;
  filePath: string;
  line: number;
  language: SourceLanguage;
  isRouteHandler: boolean;
  exported?: boolean;
}

export interface CallSite {
  callerSymbolId: string;
  calleeName: string;
  resolvedCalleeId?: string;
  importedModule?: string;
  rawExpr: string;
  filePath: string;
  line: number;
  safeArgMatched?: boolean;
}

export interface SevenLayerReachabilityEntry {
  cveId: string;
  inKev: boolean;
  epss: number;
  cvss: number;
  purl: string;
  packageName: string;
  workloadId: string;
  targetId: string;
  codeReachable: CodeReachabilityState;
  evidenceQuality?: EvidenceQuality;
  coverageState?: CoverageState;
  evidenceSource?: ReachabilityEvidenceSource;
  routeMethod?: string;
  routePath?: string;
  routeFile?: string;
  routeLine?: number;
  callChain: string[];
  vulnCallExpr?: string;
  vulnCallFile?: string;
  vulnCallLine?: number;
  hopsToTierZero: number;
  codeRefactorCutId?: string;
  codeRefactorPatch?: string;
}

export interface SevenLayerReachabilityReport {
  totalRawFindings: number;
  clusterReachableCount: number;
  callGraphProvenCount: number;
  uncertainDynamicCount?: number;
  packageImportedOnlyCount: number;
  unreachableDeadCodeCount: number;
  autoVexSuppressedCount: number;
  autoVexBlockedByPartialCoverageCount?: number;
  alertReductionPct: number;
  entries: SevenLayerReachabilityEntry[];
  relateQueryMs: number;
}

export interface ServiceCallGraphSummary {
  workloadsScanned: string[];
  filesParsed: number;
  routesExtracted: number;
  symbolsExtracted: number;
  callEdgesExtracted: number;
  vulnApiEdgesExtracted: number;
  nodes: SbomNode[];
  edges: SbomEdge[];
  /** Provenance & coverage soundness summary across static AST, SCIP, govulncheck, and runtime traces. */
  evidenceSourcesUsed?: ReachabilityEvidenceSource[];
  coverageByWorkload?: Record<string, CoverageState>;
  dynamicBarriers?: DynamicBarrierFinding[];
  scipSymbolsIndexed?: number;
  govulncheckFindingsIndexed?: number;
  runtimeSymbolsIndexed?: number;
  vexSuppressionsBlockedByCoverage?: number;
  reachabilityByWorkloadCve: Record<string, {
    state: CodeReachabilityState;
    evidenceQuality?: EvidenceQuality;
    coverageState?: CoverageState;
    evidenceSource?: ReachabilityEvidenceSource;
    dynamicBarrierReason?: string;
    routeMethod?: string;
    routePath?: string;
    callChain: string[];
    vulnCallFile?: string;
    vulnCallLine?: number;
    codeRefactorTitle?: string;
    codeRefactorPatch?: string;
  }>;
  autoVexAssertions: VexAssertion[];
  parseMs: number;
}

// --- Track 6: 2-Level Hierarchical Federation (1,000 Clusters / 10M Assets) & Global Min-Cut ---

export interface ClusterRegistryEntry {
  clusterBitIndex: number;
  shardId: string;
  regionId: string;
  effectiveNodes: number;
  effectiveEdges: number;
}

export interface FoldedRegionEdge {
  id: string;
  regionId: string;
  kind: 'REGION_PORTAL_OUT' | 'REGION_PORTAL_IN' | 'REGION_PORTAL_BRIDGE';
  fromId: string;
  toId: string;
  minEffectiveHops: number;
  clusterMaskB64: string;
  affectedClusterCount: number;
  pathCutIds: string[];
  exactSingleCutIds: string[];
  minCutCost: number;
  minCutBound?: 'exact' | 'upper-bound' | 'infeasible' | 'incomplete';
}

export interface RegionSuperShard {
  regionId: string;
  clusterCount: number;
  totalEffectiveAssets: number;
  totalEffectiveEdges: number;
  globalPortalIds: string[];
  regionalTierZeroId: string;
  foldedEdges: FoldedRegionEdge[];
  foldedMs: number;
}

export interface FederatedMinCutStep {
  step: number;
  cutId: string;
  scope: 'global' | 'region' | 'shard';
  regionId?: string;
  shardId?: string;
  effectiveCost: number;
  clustersProtectedThisStep: number;
  clustersRemainingAfter: number;
  orgSinksProtectedThisStep: number;
  verifiedViaMvcc: boolean;
}

export interface FederatedMinCutPlan {
  totalClusters: number;
  compromisedClustersBefore: number;
  compromisedClustersAfter: number;
  orgSinksBefore: number;
  orgSinksAfter: number;
  totalCost: number;
  steps: FederatedMinCutStep[];
  verifiedViaRelateMvcc: boolean;
  elapsedMs: number;
}

export interface HierarchicalFederationReport {
  clusterCount: number;
  regionCount: number;
  totalEffectiveAssets: number;
  totalEffectiveEdges: number;
  globalSuperNodes: number;
  globalSuperEdges: number;
  compressionRatio: number;
  compromisedClusterCount: number;
  compromisedOrgSinks: string[];
  crossRegionPaths: Array<{
    entryId: string;
    targetId: string;
    superHops: number;
    effectiveHops: number;
    portalChain: string[];
    affectedClusterCount: number;
    clusterMaskB64: string;
  }>;
  minimalCutPlan?: FederatedMinCutPlan;
  relateQueryMs: number;
  foldingMs: number;
}

// ============================================================================
// KubeCut v3.1 — Enterprise Identity Plane (Okta / Entra ID SSO),
// Cloud Policy Guardrails (AWS SCP, Permission Boundaries, GCP Deny) &
// Production Live Collectors / Continuous Drift Watch
// ============================================================================

export type IdpProvider = 'okta' | 'entra-id';

export interface IdpUserRecord {
  id: string;
  provider: IdpProvider;
  tenantId?: string;
  email: string;
  displayName: string;
  status: 'ACTIVE' | 'SUSPENDED' | 'STAGED' | 'DEPROVISIONED';
  mfaEnrolled: boolean;
  phishingResistantMfa: boolean;
  isSuperAdmin: boolean;
  groupIds: string[];
  pimEligibleRoles?: Array<{
    roleName: string;
    scope: string;
    requiresMfa: boolean;
    requiresApproval: boolean;
  }>;
  hasStaticApiToken?: boolean;
  sourceFile: string;
  sourceLine: number;
}

export interface IdpGroupRecord {
  id: string;
  provider: IdpProvider;
  tenantId?: string;
  name: string;
  memberUserIds: string[];
  mappedK8sGroup?: string;
  mappedCloudRoles?: string[];
  mappedGithubOrgAdmin?: string;
  sourceFile: string;
  sourceLine: number;
}

export interface IdpAppMapping {
  id: string;
  provider: IdpProvider;
  tenantId?: string;
  appName: string;
  appKind: 'aws-sso' | 'gcp-sso' | 'azure-sso' | 'github-org' | 'k8s-oidc' | 'other';
  assignedGroupIds: string[];
  assignedUserIds: string[];
  targetRoles: string[];
  targetGithubOrg?: string;
  targetK8sGroup?: string;
  requiresMfa: boolean;
  requiresPhishingResistantMfa: boolean;
  sourceFile: string;
  sourceLine: number;
}

export interface AzureConditionalAccessPolicy {
  id: string;
  /** Issuing identity provider ('entra-id' | 'okta'); enforced for strict provider isolation. */
  provider?: IdpProvider;
  /** Optional tenant/issuer identifier for multi-tenant isolation. */
  tenantId?: string;
  displayName: string;
  state: 'enabled' | 'disabled' | 'enabledForReportingButNotEnforced';
  includeUsers: string[];
  excludeUsers: string[];
  includeGroups: string[];
  excludeGroups: string[];
  includeApplications: string[];
  excludeApplications?: string[];
  includeRoles?: string[];
  excludeRoles?: string[];
  grantOperator?: 'AND' | 'OR';
  hasConditionalScope?: boolean;
  unmodeledConditions?: string[];
  requiresMfa: boolean;
  requiresPhishingResistantMfa: boolean;
  sourceFile: string;
  sourceLine: number;
}

export interface AwsPolicyStatement {
  effect: 'Allow' | 'Deny';
  actions: string[];
  notActions?: string[];
  resources: string[];
  notResources?: string[];
  conditions?: Record<string, Record<string, string | string[]>>;
}

export interface AwsScpAttachment {
  targetId: string;
  targetType: 'ROOT' | 'OU' | 'ACCOUNT';
}

export interface AwsScpPolicy {
  id: string;
  name: string;
  targetAccounts: string[];
  /** Explicit AWS Organizations attachment targets (Root, OU, or Account) for hierarchical evaluation. */
  attachments?: AwsScpAttachment[];
  statements: AwsPolicyStatement[];
  sourceFile: string;
  sourceLine: number;
}

export interface AwsPermissionBoundary {
  roleNameOrArn: string;
  policyName: string;
  statements: AwsPolicyStatement[];
  sourceFile: string;
  sourceLine: number;
}

export interface GcpDenialCondition {
  expression: string;
  title?: string;
  description?: string;
}

export interface GcpDenyPolicy {
  id: string;
  displayName: string;
  targetResource: string;
  deniedPrincipals: string[];
  exceptionPrincipals: string[];
  deniedPermissions: string[];
  exceptionPermissions?: string[];
  denialCondition?: GcpDenialCondition;
  sourceFile: string;
  sourceLine: number;
}

export interface AwsOrgHierarchy {
  rootId: string;
  managementAccountId?: string;
  /** Ordered ancestor chain per AWS account ID: [rootId, ...ouIds, accountId]. */
  accountPaths: Record<string, string[]>;
  /** True when the SCP export includes all SCPs attached across the hierarchy (including FullAWSAccess). */
  completeScpExport?: boolean;
}

export interface AwsSsoPermissionSetBinding {
  permissionSetName: string;
  permissionSetArn?: string;
  accountId: string;
  principalType: 'GROUP' | 'USER';
  principalIdOrName: string;
  managedPolicyArns: string[];
  inlinePolicyStatements: AwsPolicyStatement[];
  sourceFile: string;
  sourceLine: number;
}

export interface IdpBundle {
  users: IdpUserRecord[];
  groups: IdpGroupRecord[];
  apps: IdpAppMapping[];
  conditionalAccessPolicies: AzureConditionalAccessPolicy[];
  awsSsoPermissionSets?: AwsSsoPermissionSetBinding[];
}

export interface CloudGuardrailBundle {
  awsScps: AwsScpPolicy[];
  awsPermissionBoundaries: AwsPermissionBoundary[];
  gcpDenyPolicies: GcpDenyPolicy[];
  /** Optional AWS Organizations tree for exact level-wise union & cross-level intersection. */
  awsOrgHierarchy?: AwsOrgHierarchy;
  /** Optional GCP resource ancestry map: e.g. 'projects/prod' -> ['organizations/123', 'folders/456', 'projects/prod']. */
  gcpResourceHierarchy?: Record<string, string[]>;
  /** Optional GCP resource tags map: resource -> { 'tagKey': 'tagValue' } for CEL resource.matchTag evaluation. */
  gcpResourceTags?: Record<string, Record<string, string>>;
  /** Optional GCP principal group membership map: principal -> group emails / principalSet URIs. */
  gcpPrincipalGroups?: Record<string, string[]>;
}

export interface IdpGuardrailSummary {
  idpUsersParsed: number;
  idpGroupsParsed: number;
  idpAppsParsed: number;
  conditionalAccessPolicies: number;
  awsScpsParsed: number;
  awsPermissionBoundariesParsed: number;
  gcpDenyPoliciesParsed: number;
  edgesSuppressedByGuardrails: number;
  suppressedEdgeReasons: Array<{
    edgeId: string;
    roleOrPrincipal: string;
    guardrailKind: 'CLOUD_SCP_GUARDRAIL' | 'PERMISSION_BOUNDARY' | 'GCP_IAM_DENY' | 'IDP_FIDO2_MFA' | 'AZURE_PIM_APPROVAL';
    policyName: string;
  }>;
  latentGuardsAdded: LatentGuardEdge[];
}

export type CollectorSourceKind = 'k8s' | 'aws' | 'gcp' | 'azure' | 'github' | 'okta';

export interface CollectorAccountStatus {
  provider: CollectorSourceKind;
  targetId: string;
  status: 'ok' | 'degraded-cached' | 'partial-truncated' | 'failed';
  documentsCollected: number;
  durationMs: number;
  retries: number;
  completionReason?: 'exhausted' | 'page-cap' | 'repeated-cursor' | 'denied' | 'timeout' | 'error' | 'cached';
  truncated?: boolean;
  capturedAt?: string;
  cacheAgeMs?: number;
  error?: string;
}

export interface CollectorRunReport {
  startedAt: string;
  completedAt: string;
  mode: 'live' | 'replay';
  providers: CollectorSourceKind[];
  totalDocuments: number;
  totalFilesEmitted: number;
  accountsOk: number;
  accountsDegradedCached: number;
  accountsFailed: number;
  elapsedMs: number;
  statuses: CollectorAccountStatus[];
}

export interface WatchEpochAlert {
  seq: number;
  timestamp: string;
  severity: Severity;
  kind: 'NEW_TIER_ZERO_PATH' | 'MARGIN_DECAY' | 'COLLECTOR_DEGRADED' | 'EXPOSURE_SPIKE';
  summary: string;
  exposureBeforePct: number;
  exposureAfterPct: number;
  marginBefore: number;
  marginAfter: number;
  newPathCount: number;
}

export interface WatchSummaryReport {
  ledgerPath: string;
  epochsRecorded: number;
  alertsFired: WatchEpochAlert[];
  latestExposurePct: number;
  latestSecurityMargin: number;
  latestResilienceGrade: string;
  totalElapsedMs: number;
}

// --- Proof-Carrying Remediation: Availability, Certifying Optimality & Indexed Temporal Intervals ---

export type AvailabilityStatus = 'VERIFIED' | 'OBSERVED_SAFE' | 'DISRUPTIVE' | 'UNVERIFIED';

export interface ServiceDependencyEdge {
  fromId: string;
  toId: string;
  protocol: 'TCP' | 'UDP' | 'HTTP' | 'GRPC' | 'KUBE_API' | 'CLOUD_API';
  port?: number;
  portName?: string;
  httpPath?: string;
  httpMethod?: string;
  direction?: 'ingress' | 'egress';
  /** Distinguishes required declared dependencies from observed-only or inferred edges. */
  requirement?: 'required' | 'observed' | 'inferred';
  source: 'declared-k8s' | 'declared-mesh' | 'hubble-observed' | 'tetragon-observed';
  observedRps: number;
  description: string;
}

export interface AvailabilityVerificationResult {
  cutIds: string[];
  status: AvailabilityStatus;
  telemetryCoverage: 'COVERED' | 'PARTIAL' | 'UNOBSERVED';
  disruptedRps: number;
  affectedDependencies: ServiceDependencyEdge[];
  zeroDowntimeCertified: boolean;
  unsupportedPolicyFeatures?: string[];
  reason: string;
}

export interface OptimalityDualWitness {
  entryId: string;
  targetId: string;
  nodeIds: string[];
  edgeIds: string[];
  cutIds: string[];
  dualWeight: number;
}

export interface SeparationPartitionCertificate {
  /** Vertex IDs on the attacker-reachable side S of (G_mode \ Cut(C)) such that Entries ⊆ S, Targets ⊆ T, and zero active edges cross S -> T. */
  sourceSideNodeIds: string[];
  /** When minimumAchievableResidual > 0, per-target partitions plus permanent-edge counterexample witnesses. */
  perTargetPartitions?: Array<{
    targetId: string;
    sourceSideNodeIds: string[];
    irremediableWitnesses: Array<{
      entryId: string;
      targetId: string;
      nodeIds: string[];
      edgeIds: string[];
    }>;
  }>;
  projectionMode: EvidenceProjectionMode;
}

export interface CertificateBindingMetadata {
  snapshotDigest: string;
  compilerVersion: string;
  modelVersion: string;
  threatModelVersion?: string;
  coverageComplete: boolean;
  malformedDocuments: number;
  unsupportedDocuments: number;
  evidenceCounts: {
    proven: number;
    possible: number;
    unknown: number;
    blocked: number;
  };
}

export interface RemediationOptimalityCertificate {
  certificateVersion?: string;
  graphDigest?: string;
  weightsDigest?: string;
  excludedCutIds?: string[];
  ineligibleCutIds?: string[];
  objective?: 'min-cost' | 'unweighted';
  costUnitScale?: number;
  projectionMode?: EvidenceProjectionMode;
  projectionGraphDigest?: string;
  separationCertificate?: SeparationPartitionCertificate;
  bindingMetadata?: CertificateBindingMetadata;
  verifiedCost: number;
  lowerBound: number;
  optimalityGap: number;
  optimalityGapPct: number;
  provenOptimal: boolean;
  /** True ONLY when every attack path is closed (residualReachablePairs === 0). */
  zeroResidualAchieved?: boolean;
  /** Minimum achievable residual pairs given permanent (unremediable) edges. */
  minimumAchievableResidual?: number;
  /** True ONLY when zeroResidualAchieved && provenOptimal && unboundedReachabilityCertified. */
  remediationComplete?: boolean;
  terminatedReason?: 'optimal' | 'timeout' | 'node-limit' | 'aborted' | 'invalid-domain';
  incumbentCompleted?: boolean;
  dualWitnesses?: OptimalityDualWitness[];
  /** Serialized branch-and-bound proof tree summary when root LP dual left a positive gap. */
  branchProofNodes?: Array<{
    fixedIn: string[];
    fixedOut: string[];
    status: 'fathomed-by-bound' | 'infeasible' | 'incumbent';
    dualLowerBound: number;
    dualWitnesses?: OptimalityDualWitness[];
  }>;
  residualReachablePairs: number;
  unboundedReachabilityCertified: boolean;
  lazyConstraintsAdded: number;
  branchNodesExplored: number;
  incumbentCost: number;
  costSavedVsGreedy: number;
  availabilityStatus: AvailabilityStatus;
  selectedCutIds: string[];
  elapsedMs: number;
}

/** Half-open temporal exposure interval `[startSeq, endSeq)` where `endSeq === null` means still exposed at HEAD. */
export type TemporalExposureInterval = [number, number | null];

export interface TemporalPairIntervalRecord {
  entryId: string;
  targetId: string;
  exposureIntervals: TemporalExposureInterval[];
  firstIntroducedSeq: number;
  latestRegressionSeq: number;
  flappingEpisodes: number;
  currentlyExposed: boolean;
}

export interface TemporalIntervalIndex {
  schemaVersion?: string;
  /** Canonical digest binding this index to a specific ledger's ordered commits and full per-snapshot directed topologies. */
  ledgerDigest?: string;
  /** Per-commit canonical topology digests (seq -> sha256) bound to nodes, roles, directed edges, and evidence states. */
  snapshotTopologyDigests?: Record<number, string>;
  /** Compiler/model version that produced this index. */
  compilerVersion?: string;
  minSeq: number;
  maxSeq: number;
  commitSeqs: number[];
  pairs: TemporalPairIntervalRecord[];
  /** Compressed bitmask per pair (base64 encoded bitset over commitSeqs) for O(1) snapshot membership. */
  compressedBitmaps: Record<string, string>;
  buildElapsedMs: number;
  indexSizeBytes: number;
}
