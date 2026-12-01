export type AssetLabel =
  | 'EntryPoint'
  | 'Workload'
  | 'Principal'
  | 'Role'
  | 'Secret'
  | 'Node'
  | 'CloudRole'
  | 'CrownJewel';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type AttackLayer =
  | 'exposure'
  | 'container-escape'
  | 'rbac'
  | 'workload'
  | 'credential'
  | 'cloud';

export type RemediationKind =
  | 'remove-binding'
  | 'narrow-role-rule'
  | 'harden-workload'
  | 'disable-automount'
  | 'restrict-ingress'
  | 'enforce-psa'
  | 'pin-irsa-trust'
  | 'least-privilege-cloud-iam'
  | 'isolate-node';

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
  riskScore: number;
  summary: string;
  sourceFile: string;
  sourceLine: number;
  metadata: Record<string, string | number | boolean>;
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
}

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
  | 'CLOUD_ADMIN_TAKEOVER';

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
  exposurePctAfter: number;
}

export interface QueryTelemetry {
  name: string;
  cypher: string;
  elapsedMs: number;
  rowCount: number;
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
    toxicCombinations: number;
    criticalPaths: number;
    highPaths: number;
    tierZeroTargetsReached: string[];
  };
  paths: AttackPath[];
  chokePoints: ChokePoint[];
  minimalCutPlan: MinimalCutStep[];
  telemetry: QueryTelemetry[];
  totalRelateMs: number;
}

export interface BlastRadiusReport {
  sourceNode: GraphNode;
  reachableCount: number;
  tierZeroReachable: GraphNode[];
  reachableWorkloads: GraphNode[];
  reachableSecrets: GraphNode[];
  reachableCloudRoles: GraphNode[];
  reachablePrincipals: GraphNode[];
  paths: AttackPath[];
  telemetry: QueryTelemetry;
}

export interface ManifestDiffReport {
  baseSummary: AuditReport['summary'];
  headSummary: AuditReport['summary'];
  introducedPaths: AttackPath[];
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

export interface RelateQueryResult {
  columns: string[];
  rows: Record<string, unknown>[];
  elapsedMs: number;
  error?: string | null;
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
}

export interface RelateDriver {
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
  close(): Promise<void>;
}
