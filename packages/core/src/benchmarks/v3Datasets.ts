import type {
  AttackEdgeKind,
  ClusterRegistryEntry,
  CodeReachabilityState,
  CompiledGraph,
  CutCategory,
  GraphEdge,
  GraphNode,
  PortalNodeRef,
  PortalSummaryEdge,
  RemediationKind,
  SbomEdge,
  SbomInventoryGraph,
  SbomNode,
  ServiceCallGraphSummary,
  Severity,
  ShardPortalSummary,
  SourceLanguage,
  TemporalSnapshotInput,
} from '../model/types.js';
import { TECHNIQUES } from '../model/techniques.js';

// ============================================================================
// Public Wave-3 Benchmark Dataset Contracts (Pure TS — ZERO node:* imports!)
// ============================================================================

export interface Wave3SourceFile {
  filename: string;
  content: string;
}

export interface F4CrossCloudScenario {
  id: string;
  name: string;
  group: 'GKE Workload Identity & GCP IAM' | 'AKS Workload Identity & Azure RBAC' | 'Cross-Cloud Federation Pivot' | 'GHA OIDC Multi-Cloud Fan-Out';
  providers: Array<'aws' | 'gcp' | 'azure' | 'k8s' | 'github-actions'>;
  expectedReachable: boolean;
  expectedTargetIds: string[];
  negativeControlReason?: string;
  inputs: Wave3SourceFile[];
}

export interface F6CallGraphScenario {
  id: string;
  name: string;
  language: SourceLanguage;
  cveId: string;
  packageName: string;
  purl: string;
  expectedReachable: boolean;
  expectedCodeState: CodeReachabilityState;
  negativeReason?: 'dead-code' | 'comment-or-docstring' | 'safe-arg' | 'safe-symbol' | 'test-file' | 'cluster-isolated';
  workloadId: string;
  inputs: Wave3SourceFile[];
}

export interface F7MeshL7Case {
  id: string;
  name: string;
  mesh: 'istio' | 'cilium';
  expectedReachable: boolean;
  reason: string;
  inputs: Wave3SourceFile[];
}

export interface F7ZeroDowntimeTopology {
  id: string;
  name: string;
  stack: string;
  graph: CompiledGraph;
  hubbleJsonl: string;
  tetragonJsonl: string;
  falcoJsonl: string;
  expectedLiveRpsTotal: number;
  naiveHighRpsCutId: string;
  naiveDisruptedRps: number;
  expectedZeroDowntimeCutIds: string[];
  expectedActiveIncidentWorkloadId: string;
}

export interface F7DominatorMarginTopology {
  id: string;
  name: string;
  kind: 'chain' | 'diamond' | 'multi-diamond' | 'cyclic' | 'defense-in-depth';
  graph: CompiledGraph;
  expectedClusterMargin: number;
  expectedFragileGuardCount: number;
  expectedCertifiedBridgeCutIds: string[];
  cutDurationsHours: Record<string, number>;
  expectedAnytimeMinSavingsPct: number;
}

export interface F7MeshEbpfBundle {
  meshL7Cases: F7MeshL7Case[];
  zeroDowntimeTopologies: F7ZeroDowntimeTopology[];
  dominatorMarginTopologies: F7DominatorMarginTopology[];
}

export interface F9IdpGuardrailScenario {
  id: string;
  name: string;
  group:
    | 'Okta / Entra SSO & PIM Escalation'
    | 'AWS SCP & Permission Boundary Guardrails'
    | 'GCP IAM v2 Deny Guardrails';
  expectedReachable: boolean;
  /** Expected Security Margin M* when blocked solely by a certified guardrail (optional). */
  expectedMinMargin?: number;
  /** Whether a guardrail-blind flat IAM/IaC scanner flags the underlying privileged role (true on SCP/Boundary/GCP Deny TN traps). */
  guardrailBlindFlatFlags?: boolean;
  negativeControlReason?: string;
  inputs: Wave3SourceFile[];
}

export interface F8TemporalTimeline {
  id: string;
  name: string;
  faultClass: 'direct-breach' | 'margin-decay' | 'cross-cloud-regression' | 'flapping-partial-fix';
  commitCount: number;
  expectedGuiltySeq: number;
  expectedCleanParentSeq: number;
  expectedPrecursorDecaySeq?: number;
  expectedCollateralPreservedPctMin: number;
  snapshots: TemporalSnapshotInput[];
}

export interface DualLayer250kFixture {
  tierName: '250k';
  graph: CompiledGraph;
  metrics: {
    planeANodes: number;
    planeAEdges: number;
    planeBNodes: number;
    planeBEdges: number;
    callGraphNodes: number;
    callGraphEdges: number;
    totalNodes: number;
    totalEdges: number;
    rawPackageRefs: number;
    uniquePackageNodes: number;
    purlDedupRatio: number;
    rawCveFindings: number;
    uniqueCveNodes: number;
    cveDedupRatio: number;
    kevCveCount: number;
    criticalCvePct: number;
  };
  sampleWorkloadIds: string[];
  sampleTargetNamespace: string;
}

export interface HierarchicalFleet1000Fixture {
  clusterCount: number;
  regionCount: number;
  clustersPerRegion: number;
  nodesPerCluster: number;
  totalEffectiveAssets: number;
  totalEffectiveEdges: number;
  clusterRegistry: ClusterRegistryEntry[];
  allShards: ShardPortalSummary[];
  shardsByRegion: Record<string, ShardPortalSummary[]>;
  regionLocalGlobalEdges: Record<string, GraphEdge[]>;
  crossRegionGlobalEdges: GraphEdge[];
  globalPortalIds: string[];
  orgCrownJewels: Array<{ id: string; name: string }>;
  expectedCompromisedClusters: number;
  expectedOrgSinksExposed: number;
  expectedMinGlobalCuts: number;
  decoySingleClusterCutId: string;
}

// ============================================================================
// Pure-TS Graph Helpers (Zero External Dependencies)
// ============================================================================

function makeNode(
  partial: Partial<GraphNode> & Pick<GraphNode, 'id' | 'label' | 'kind' | 'name'>
): GraphNode {
  return {
    namespace: '',
    tierZero: false,
    isEntryPoint: false,
    internetExposed: false,
    riskScore: partial.tierZero ? 100 : partial.internetExposed ? 75 : 30,
    summary: `${partial.kind}/${partial.name}`,
    sourceFile: 'synthetic-v3.yaml',
    sourceLine: 1,
    metadata: {},
    ...partial,
  };
}

function makeEdge(
  id: string,
  from: string,
  to: string,
  kind: AttackEdgeKind,
  opts: {
    cutId: string;
    remediable?: boolean;
    remediationKind?: RemediationKind | 'none';
    remediationTitle?: string;
    remediationSummary?: string;
    remediationPatch?: string;
    reason?: string;
    severity?: Severity;
    weight?: number;
    sourceFile?: string;
    sourceLine?: number;
    resourceRef?: string;
    cutCategory?: CutCategory;
    observedRps?: number;
    activeAlerts?: number;
  }
): GraphEdge {
  const tech = TECHNIQUES[kind];
  const remediable = opts.remediable ?? true;
  return {
    id,
    from,
    to,
    kind,
    layer: tech.layer,
    technique: tech.technique,
    mitreId: tech.mitreId,
    severity: opts.severity ?? tech.severity,
    weight: opts.weight ?? 1,
    remediable,
    cutId: opts.cutId,
    remediationKind: opts.remediationKind ?? (remediable ? 'remove-binding' : 'none'),
    remediationTitle: opts.remediationTitle ?? tech.technique,
    remediationSummary: opts.remediationSummary ?? tech.description,
    remediationPatch: opts.remediationPatch ?? `# patch ${opts.cutId}`,
    reason: opts.reason ?? tech.description,
    sourceFile: opts.sourceFile ?? 'synthetic-v3.yaml',
    sourceLine: opts.sourceLine ?? 1,
    resourceRef: opts.resourceRef ?? opts.cutId,
    ...(opts.cutCategory !== undefined ? { cutCategory: opts.cutCategory } : {}),
    ...(opts.observedRps !== undefined ? { observedRps: opts.observedRps } : {}),
    ...(opts.activeAlerts !== undefined ? { activeAlerts: opts.activeAlerts } : {}),
  };
}

function finalizeGraph(
  name: string,
  nodes: GraphNode[],
  edges: GraphEdge[],
  extra?: Partial<CompiledGraph>
): CompiledGraph {
  const namespaces = new Set(nodes.map((n) => n.namespace).filter(Boolean));
  return {
    name,
    nodes,
    edges,
    warnings: [],
    stats: {
      resourcesParsed: nodes.length,
      namespaces: namespaces.size,
      workloads: nodes.filter((n) => n.label === 'Workload').length,
      principals: nodes.filter((n) => n.label === 'Principal').length,
      roles: nodes.filter((n) => n.label === 'Role').length,
      secrets: nodes.filter((n) => n.label === 'Secret').length,
      cloudRoles: nodes.filter((n) => n.label === 'CloudRole').length,
      tierZeroCount: nodes.filter((n) => n.tierZero).length,
      internetExposedCount: nodes.filter((n) => n.internetExposed).length,
      parseMs: 0,
      compileMs: 0,
    },
    ...extra,
  };
}

function makeStandardTierZeros(includeCloudData = false): GraphNode[] {
  const list: GraphNode[] = [
    makeNode({ id: 'tz:cluster-admin', label: 'CrownJewel', kind: 'TierZero', name: 'Cluster Admin', tierZero: true }),
    makeNode({ id: 'tz:node-root', label: 'CrownJewel', kind: 'TierZero', name: 'Node Root', tierZero: true }),
    makeNode({ id: 'tz:cloud-admin', label: 'CrownJewel', kind: 'TierZero', name: 'Cloud Admin', tierZero: true }),
    makeNode({ id: 'tz:cluster-secrets', label: 'CrownJewel', kind: 'TierZero', name: 'Cluster Secrets', tierZero: true }),
  ];
  if (includeCloudData) {
    list.push(
      makeNode({ id: 'tz:cloud-data', label: 'CrownJewel', kind: 'TierZero', name: 'Cloud Data Crown Jewels', tierZero: true })
    );
  }
  return list;
}

function makeSimpleCdxSbom(imageRef: string, pkgName: string, pkgVersion: string, purl: string, cveId: string, cvss = 9.8): string {
  return JSON.stringify(
    {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      metadata: {
        component: {
          type: 'container',
          name: imageRef,
          version: imageRef.split(':')[1] ?? '1.0.0',
        },
      },
      components: [
        {
          type: 'library',
          'bom-ref': purl,
          name: pkgName,
          version: pkgVersion,
          purl,
          scope: 'required',
        },
      ],
      vulnerabilities: [
        {
          id: cveId,
          ratings: [{ score: cvss, severity: cvss >= 9.0 ? 'critical' : 'high', method: 'CVSSv31' }],
          affects: [{ ref: purl }],
        },
      ],
    },
    null,
    2
  );
}

// ============================================================================
// 1. Protocol F4b: 24 Multi-Cloud AWS + GCP + Azure Cross-Cloud Scenarios (16 TP + 8 TN)
// ============================================================================

export function generateF4CrossCloudScenarios(): F4CrossCloudScenario[] {
  const gkePodSa = (saName: string, gcpEmail: string) => `apiVersion: v1
kind: ServiceAccount
metadata:
  name: ${saName}
  namespace: prod
  annotations:
    iam.gke.io/gcp-service-account: ${gcpEmail}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${saName}-app
  namespace: prod
spec:
  selector:
    matchLabels: { app: ${saName} }
  template:
    metadata:
      labels: { app: ${saName} }
    spec:
      serviceAccountName: ${saName}
      containers:
        - name: app
          image: gcr.io/acme/app:1.0
          ports: [{ containerPort: 8080 }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: ${saName}-ing
  namespace: prod
spec:
  rules:
    - host: ${saName}.acme.example
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service: { name: ${saName}-svc, port: { number: 80 } }
---
apiVersion: v1
kind: Service
metadata:
  name: ${saName}-svc
  namespace: prod
spec:
  selector: { app: ${saName} }
  ports: [{ port: 80, targetPort: 8080 }]
`;

  const aksPodSa = (saName: string, clientId: string) => `apiVersion: v1
kind: ServiceAccount
metadata:
  name: ${saName}
  namespace: prod
  annotations:
    azure.workload.identity/client-id: "${clientId}"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${saName}-app
  namespace: prod
spec:
  selector:
    matchLabels: { app: ${saName} }
  template:
    metadata:
      labels:
        app: ${saName}
        azure.workload.identity/use: "true"
    spec:
      serviceAccountName: ${saName}
      containers:
        - name: app
          image: acme.azurecr.io/app:1.0
          ports: [{ containerPort: 8080 }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: ${saName}-ing
  namespace: prod
spec:
  rules:
    - host: ${saName}.azure.example
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service: { name: ${saName}-svc, port: { number: 80 } }
---
apiVersion: v1
kind: Service
metadata:
  name: ${saName}-svc
  namespace: prod
spec:
  selector: { app: ${saName} }
  ports: [{ port: 80, targetPort: 8080 }]
`;

  const eksPodSa = (saName: string, roleArn: string) => `apiVersion: v1
kind: ServiceAccount
metadata:
  name: ${saName}
  namespace: prod
  annotations:
    eks.amazonaws.com/role-arn: "${roleArn}"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${saName}-app
  namespace: prod
spec:
  selector:
    matchLabels: { app: ${saName} }
  template:
    metadata:
      labels: { app: ${saName} }
    spec:
      serviceAccountName: ${saName}
      containers:
        - name: app
          image: 111122223333.dkr.ecr.us-east-1.amazonaws.com/app:1.0
          ports: [{ containerPort: 8080 }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: ${saName}-ing
  namespace: prod
spec:
  rules:
    - host: ${saName}.eks.example
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service: { name: ${saName}-svc, port: { number: 80 } }
---
apiVersion: v1
kind: Service
metadata:
  name: ${saName}-svc
  namespace: prod
spec:
  selector: { app: ${saName} }
  ports: [{ port: 80, targetPort: 8080 }]
`;

  const pwnPrTargetWorkflow = `name: PR Preview Deploy
on:
  pull_request_target:
    types: [opened, synchronize]
permissions:
  id-token: write
  contents: read
jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: ./scripts/deploy-preview.sh
`;

  return [
    // === Group A: GKE Workload Identity & GCP IAM (4 TP + 2 TN) ===
    {
      id: 'f4-gke-wif-owner',
      name: 'GKE Pod -> Workload Identity -> GCP SA roles/owner -> tz:cloud-admin',
      group: 'GKE Workload Identity & GCP IAM',
      providers: ['k8s', 'gcp'],
      expectedReachable: true,
      expectedTargetIds: ['tz:cloud-admin'],
      inputs: [
        { filename: 'k8s.yaml', content: gkePodSa('gke-deployer', 'deployer@acme-prod.iam.gserviceaccount.com') },
        {
          filename: 'gcp-iam.tf',
          content: `resource "google_service_account" "deployer" {
  account_id = "deployer"
  project    = "acme-prod"
}
resource "google_service_account_iam_member" "wi_bind" {
  service_account_id = google_service_account.deployer.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:acme-prod.svc.id.goog[prod/gke-deployer]"
}
resource "google_project_iam_member" "owner_bind" {
  project = "acme-prod"
  role    = "roles/owner"
  member  = "serviceAccount:\${google_service_account.deployer.email}"
}
`,
        },
      ],
    },
    {
      id: 'f4-gke-wif-cluster-admin',
      name: 'GKE Pod -> Workload Identity -> roles/container.admin -> tz:cluster-admin',
      group: 'GKE Workload Identity & GCP IAM',
      providers: ['k8s', 'gcp'],
      expectedReachable: true,
      expectedTargetIds: ['tz:cluster-admin'],
      inputs: [
        { filename: 'k8s.yaml', content: gkePodSa('ops-runner', 'ops-runner@acme-prod.iam.gserviceaccount.com') },
        {
          filename: 'gcp-gke.tf',
          content: `resource "google_service_account" "ops" {
  account_id = "ops-runner"
  project    = "acme-prod"
}
resource "google_service_account_iam_member" "ops_wi" {
  service_account_id = google_service_account.ops.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:acme-prod.svc.id.goog[prod/ops-runner]"
}
resource "google_project_iam_member" "gke_admin" {
  project = "acme-prod"
  role    = "roles/container.admin"
  member  = "serviceAccount:\${google_service_account.ops.email}"
}
`,
        },
      ],
    },
    {
      id: 'f4-gke-wif-cloud-data',
      name: 'GKE Pod -> GCP SA -> Secret Manager Accessor -> tz:cloud-data',
      group: 'GKE Workload Identity & GCP IAM',
      providers: ['k8s', 'gcp'],
      expectedReachable: true,
      expectedTargetIds: ['tz:cloud-data'],
      inputs: [
        { filename: 'k8s.yaml', content: gkePodSa('billing-api', 'billing@acme-prod.iam.gserviceaccount.com') },
        {
          filename: 'gcp-data.tf',
          content: `resource "google_service_account" "billing" {
  account_id = "billing"
  project    = "acme-prod"
}
resource "google_service_account_iam_member" "billing_wi" {
  service_account_id = google_service_account.billing.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:acme-prod.svc.id.goog[prod/billing-api]"
}
resource "google_secret_manager_secret_iam_member" "stripe_key" {
  project   = "acme-prod"
  secret_id = "prod-stripe-master-key"
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:\${google_service_account.billing.email}"
}
`,
        },
      ],
    },
    {
      id: 'f4-gcp-actas-compute-escalation',
      name: 'GCP Compound Escalation: serviceAccountUser + compute.instanceAdmin -> Owner SA',
      group: 'GKE Workload Identity & GCP IAM',
      providers: ['k8s', 'gcp'],
      expectedReachable: true,
      expectedTargetIds: ['tz:cloud-admin'],
      inputs: [
        { filename: 'k8s.yaml', content: gkePodSa('builder', 'builder@acme-prod.iam.gserviceaccount.com') },
        {
          filename: 'gcp-actas.tf',
          content: `resource "google_service_account" "builder" {
  account_id = "builder"
  project    = "acme-prod"
}
resource "google_service_account" "compute_admin" {
  account_id = "compute-privileged"
  project    = "acme-prod"
}
resource "google_service_account_iam_member" "builder_wi" {
  service_account_id = google_service_account.builder.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:acme-prod.svc.id.goog[prod/builder]"
}
resource "google_service_account_iam_member" "builder_actas" {
  service_account_id = google_service_account.compute_admin.name
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:\${google_service_account.builder.email}"
}
resource "google_project_iam_member" "builder_compute" {
  project = "acme-prod"
  role    = "roles/compute.instanceAdmin.v1"
  member  = "serviceAccount:\${google_service_account.builder.email}"
}
resource "google_project_iam_member" "compute_owner" {
  project = "acme-prod"
  role    = "roles/owner"
  member  = "serviceAccount:\${google_service_account.compute_admin.email}"
}
`,
        },
      ],
    },
    {
      id: 'f4-tn-gcp-standalone-actas',
      name: 'Negative Control: Standalone roles/iam.serviceAccountUser (no compute launch) + logWriter',
      group: 'GKE Workload Identity & GCP IAM',
      providers: ['k8s', 'gcp'],
      expectedReachable: false,
      expectedTargetIds: [],
      negativeControlReason: 'Standalone actAs without compute launch + least-privilege logging/monitoring must emit 0 Tier Zero paths',
      inputs: [
        { filename: 'k8s.yaml', content: gkePodSa('metrics-agent', 'metrics@acme-prod.iam.gserviceaccount.com') },
        {
          filename: 'gcp-hardened.tf',
          content: `resource "google_service_account" "metrics" {
  account_id = "metrics"
  project    = "acme-prod"
}
resource "google_service_account_iam_member" "metrics_wi" {
  service_account_id = google_service_account.metrics.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:acme-prod.svc.id.goog[prod/metrics-agent]"
}
resource "google_project_iam_member" "metrics_actas_only" {
  project = "acme-prod"
  role    = "roles/iam.serviceAccountUser"
  member  = "serviceAccount:\${google_service_account.metrics.email}"
}
resource "google_project_iam_member" "metrics_log" {
  project = "acme-prod"
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:\${google_service_account.metrics.email}"
}
`,
        },
      ],
    },
    {
      id: 'f4-tn-gcp-count-zero-disabled',
      name: 'Negative Control: count = 0 disabled roles/owner + private enforced GCS bucket',
      group: 'GKE Workload Identity & GCP IAM',
      providers: ['k8s', 'gcp'],
      expectedReachable: false,
      expectedTargetIds: [],
      negativeControlReason: 'HCL2 count = 0 prunes disabled admin binding; private bucket with public_access_prevention=enforced',
      inputs: [
        { filename: 'k8s.yaml', content: gkePodSa('readonly-web', 'readonly@acme-prod.iam.gserviceaccount.com') },
        {
          filename: 'gcp-count0.tf',
          content: `variable "enable_breakglass" {
  default = false
}
resource "google_service_account" "readonly" {
  account_id = "readonly"
  project    = "acme-prod"
}
resource "google_project_iam_member" "disabled_owner" {
  count   = var.enable_breakglass ? 1 : 0
  project = "acme-prod"
  role    = "roles/owner"
  member  = "serviceAccount:\${google_service_account.readonly.email}"
}
resource "google_storage_bucket" "private_assets" {
  name                     = "acme-private-assets"
  location                 = "US"
  public_access_prevention = "enforced"
  uniform_bucket_level_access = true
}
`,
        },
      ],
    },

    // === Group B: AKS Workload Identity, Entra FIC & Azure RBAC (4 TP + 2 TN) ===
    {
      id: 'f4-aks-wi-owner',
      name: 'AKS Pod -> 3-Way Alias UAMI + Entra FIC -> Subscription Owner -> tz:cloud-admin',
      group: 'AKS Workload Identity & Azure RBAC',
      providers: ['k8s', 'azure'],
      expectedReachable: true,
      expectedTargetIds: ['tz:cloud-admin'],
      inputs: [
        { filename: 'k8s.yaml', content: aksPodSa('aks-deployer', '11111111-2222-3333-4444-555555555555') },
        {
          filename: 'azure-iam.tf',
          content: `resource "azurerm_user_assigned_identity" "deployer" {
  name                = "aks-deployer-uami"
  resource_group_name = "rg-prod"
  location            = "eastus"
}
resource "azurerm_federated_identity_credential" "deployer_fic" {
  name                = "aks-deployer-fic"
  resource_group_name = "rg-prod"
  parent_id           = azurerm_user_assigned_identity.deployer.id
  issuer              = "https://eastus.oic.prod-aks.azure.com/tenant/cluster/"
  subject             = "system:serviceaccount:prod:aks-deployer"
  audience            = ["api://AzureADTokenExchange"]
}
resource "azurerm_role_assignment" "sub_owner" {
  scope                = "/subscriptions/00000000-0000-0000-0000-000000000001"
  role_definition_name = "Owner"
  principal_id         = azurerm_user_assigned_identity.deployer.principal_id
}
`,
        },
      ],
    },
    {
      id: 'f4-aks-contributor-admin-cred',
      name: 'AKS Pod -> UAMI Contributor + local_account_disabled=false -> listClusterAdminCredential',
      group: 'AKS Workload Identity & Azure RBAC',
      providers: ['k8s', 'azure'],
      expectedReachable: true,
      expectedTargetIds: ['tz:cluster-admin'],
      inputs: [
        { filename: 'k8s.yaml', content: aksPodSa('aks-ops', '22222222-2222-3333-4444-555555555555') },
        {
          filename: 'azure-aks.tf',
          content: `resource "azurerm_kubernetes_cluster" "prod" {
  name                   = "aks-prod"
  resource_group_name    = "rg-prod"
  location               = "eastus"
  local_account_disabled = false
  role_based_access_control_enabled = true
}
resource "azurerm_user_assigned_identity" "ops" {
  name                = "aks-ops-uami"
  resource_group_name = "rg-prod"
  location            = "eastus"
}
resource "azurerm_federated_identity_credential" "ops_fic" {
  name                = "aks-ops-fic"
  resource_group_name = "rg-prod"
  parent_id           = azurerm_user_assigned_identity.ops.id
  issuer              = azurerm_kubernetes_cluster.prod.oidc_issuer_url
  subject             = "system:serviceaccount:prod:aks-ops"
  audience            = ["api://AzureADTokenExchange"]
}
resource "azurerm_role_assignment" "aks_contrib" {
  scope                = azurerm_kubernetes_cluster.prod.id
  role_definition_name = "Contributor"
  principal_id         = azurerm_user_assigned_identity.ops.principal_id
}
`,
        },
      ],
    },
    {
      id: 'f4-aks-keyvault-cloud-data',
      name: 'AKS Pod -> UAMI -> Key Vault Access Policy (Get/List Secrets) -> tz:cloud-data',
      group: 'AKS Workload Identity & Azure RBAC',
      providers: ['k8s', 'azure'],
      expectedReachable: true,
      expectedTargetIds: ['tz:cloud-data'],
      inputs: [
        { filename: 'k8s.yaml', content: aksPodSa('payments-aks', '33333333-2222-3333-4444-555555555555') },
        {
          filename: 'azure-kv.tf',
          content: `resource "azurerm_user_assigned_identity" "pay" {
  name                = "payments-uami"
  resource_group_name = "rg-prod"
  location            = "eastus"
}
resource "azurerm_federated_identity_credential" "pay_fic" {
  name                = "payments-fic"
  resource_group_name = "rg-prod"
  parent_id           = azurerm_user_assigned_identity.pay.id
  issuer              = "https://eastus.oic.prod-aks.azure.com/tenant/cluster/"
  subject             = "system:serviceaccount:prod:payments-aks"
  audience            = ["api://AzureADTokenExchange"]
}
resource "azurerm_key_vault" "prod_kv" {
  name                = "acme-prod-payments-kv"
  resource_group_name = "rg-prod"
  location            = "eastus"
}
resource "azurerm_key_vault_access_policy" "pay_secrets" {
  key_vault_id       = azurerm_key_vault.prod_kv.id
  object_id          = azurerm_user_assigned_identity.pay.principal_id
  secret_permissions = ["Get", "List"]
}
`,
        },
      ],
    },
    {
      id: 'f4-aks-rbac-disabled-public-blob',
      name: 'AKS RBAC Disabled + Public Azure Storage Container -> tz:cluster-admin & tz:cloud-data',
      group: 'AKS Workload Identity & Azure RBAC',
      providers: ['k8s', 'azure'],
      expectedReachable: true,
      expectedTargetIds: ['tz:cluster-admin', 'tz:cloud-data'],
      inputs: [
        { filename: 'k8s.yaml', content: aksPodSa('legacy-web', '44444444-2222-3333-4444-555555555555') },
        {
          filename: 'azure-insecure.tf',
          content: `resource "azurerm_kubernetes_cluster" "legacy" {
  name                              = "aks-legacy"
  resource_group_name               = "rg-legacy"
  location                          = "eastus"
  role_based_access_control_enabled = false
  local_account_disabled            = false
}
resource "azurerm_storage_account" "pii_exports" {
  name                            = "acmepiiexports"
  resource_group_name             = "rg-legacy"
  location                        = "eastus"
  allow_nested_items_to_be_public = true
}
resource "azurerm_storage_container" "customer_pii" {
  name                  = "customer-pii-backups"
  storage_account_name  = azurerm_storage_account.pii_exports.name
  container_access_type = "container"
}
`,
        },
      ],
    },
    {
      id: 'f4-tn-aks-local-account-disabled',
      name: 'Negative Control: AKS local_account_disabled=true + RBAC enabled + Reader role only',
      group: 'AKS Workload Identity & Azure RBAC',
      providers: ['k8s', 'azure'],
      expectedReachable: false,
      expectedTargetIds: [],
      negativeControlReason: 'local_account_disabled=true blocks listClusterAdminCredential (400 BadRequest); Reader cannot escalate',
      inputs: [
        { filename: 'k8s.yaml', content: aksPodSa('hardened-aks', '55555555-2222-3333-4444-555555555555') },
        {
          filename: 'azure-hardened.tf',
          content: `resource "azurerm_kubernetes_cluster" "hardened" {
  name                              = "aks-hardened"
  resource_group_name               = "rg-prod"
  location                          = "eastus"
  role_based_access_control_enabled = true
  local_account_disabled            = true
  oidc_issuer_enabled               = true
  workload_identity_enabled         = true
  api_server_access_profile {
    authorized_ip_ranges = ["10.0.0.0/8"]
  }
}
resource "azurerm_user_assigned_identity" "reader" {
  name                = "reader-uami"
  resource_group_name = "rg-prod"
  location            = "eastus"
}
resource "azurerm_role_assignment" "aks_reader" {
  scope                = azurerm_kubernetes_cluster.hardened.id
  role_definition_name = "Reader"
  principal_id         = azurerm_user_assigned_identity.reader.principal_id
}
`,
        },
      ],
    },
    {
      id: 'f4-tn-aks-subject-mismatch',
      name: 'Negative Control: Entra FIC subject pinned to unrelated SA + private Storage',
      group: 'AKS Workload Identity & Azure RBAC',
      providers: ['k8s', 'azure'],
      expectedReachable: false,
      expectedTargetIds: [],
      negativeControlReason: 'FIC subject prod:other-sa does not match prod:web-readonly; storage public access disabled',
      inputs: [
        { filename: 'k8s.yaml', content: aksPodSa('web-readonly', '66666666-2222-3333-4444-555555555555') },
        {
          filename: 'azure-mismatch.tf',
          content: `resource "azurerm_user_assigned_identity" "admin_uami" {
  name                = "admin-uami"
  resource_group_name = "rg-prod"
  location            = "eastus"
}
resource "azurerm_federated_identity_credential" "other_fic" {
  name                = "other-fic"
  resource_group_name = "rg-prod"
  parent_id           = azurerm_user_assigned_identity.admin_uami.id
  issuer              = "https://eastus.oic.prod-aks.azure.com/tenant/cluster/"
  subject             = "system:serviceaccount:admin-ns:unrelated-sa"
  audience            = ["api://AzureADTokenExchange"]
}
resource "azurerm_storage_account" "private_store" {
  name                            = "acmeprivatestore"
  resource_group_name             = "rg-prod"
  location                        = "eastus"
  allow_nested_items_to_be_public = false
}
`,
        },
      ],
    },

    // === Group C: Cross-Cloud Federation Pivots (4 TP + 2 TN) ===
    {
      id: 'f4-xcloud-eks-to-gcp-wif',
      name: 'Cross-Cloud Pivot: AWS EKS IRSA -> Unconditioned GCP AWS WIF -> GCP roles/owner',
      group: 'Cross-Cloud Federation Pivot',
      providers: ['k8s', 'aws', 'gcp'],
      expectedReachable: true,
      expectedTargetIds: ['tz:cloud-admin'],
      inputs: [
        { filename: 'k8s.yaml', content: eksPodSa('eks-analytics', 'arn:aws:iam::111122223333:role/eks-analytics-role') },
        {
          filename: 'cross-cloud-wif.tf',
          content: `resource "google_iam_workload_identity_pool" "aws_pool" {
  workload_identity_pool_id = "aws-prod-pool"
  project                   = "acme-gcp-prod"
}
resource "google_iam_workload_identity_pool_provider" "aws_provider" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.aws_pool.workload_identity_pool_id
  workload_identity_pool_provider_id = "aws-111122223333"
  project                            = "acme-gcp-prod"
  aws {
    account_id = "111122223333"
  }
}
resource "google_service_account" "gcp_owner" {
  account_id = "gcp-platform-owner"
  project    = "acme-gcp-prod"
}
resource "google_service_account_iam_member" "wif_bind" {
  service_account_id = google_service_account.gcp_owner.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/aws-prod-pool/*"
}
resource "google_project_iam_member" "gcp_owner_role" {
  project = "acme-gcp-prod"
  role    = "roles/owner"
  member  = "serviceAccount:\${google_service_account.gcp_owner.email}"
}
`,
        },
      ],
    },
    {
      id: 'f4-xcloud-eks-to-gcp-bigquery-data',
      name: 'Cross-Cloud Pivot: AWS EKS IRSA -> GCP WIF -> BigQuery Customer PII -> tz:cloud-data',
      group: 'Cross-Cloud Federation Pivot',
      providers: ['k8s', 'aws', 'gcp'],
      expectedReachable: true,
      expectedTargetIds: ['tz:cloud-data'],
      inputs: [
        { filename: 'k8s.yaml', content: eksPodSa('eks-etl', 'arn:aws:iam::111122223333:role/eks-etl-role') },
        {
          filename: 'cross-cloud-bq.tf',
          content: `resource "google_iam_workload_identity_pool" "etl_pool" {
  workload_identity_pool_id = "aws-etl-pool"
  project                   = "acme-data"
}
resource "google_iam_workload_identity_pool_provider" "etl_aws" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.etl_pool.workload_identity_pool_id
  workload_identity_pool_provider_id = "aws-etl"
  project                            = "acme-data"
  aws {
    account_id = "111122223333"
  }
}
resource "google_service_account" "bq_reader" {
  account_id = "bq-pii-reader"
  project    = "acme-data"
}
resource "google_service_account_iam_member" "bq_wif" {
  service_account_id = google_service_account.bq_reader.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/aws-etl-pool/*"
}
resource "google_bigquery_dataset_iam_member" "pii_access" {
  project    = "acme-data"
  dataset_id = "customer_pii_warehouse"
  role       = "roles/bigquery.dataViewer"
  member     = "serviceAccount:\${google_service_account.bq_reader.email}"
}
`,
        },
      ],
    },
    {
      id: 'f4-xcloud-gcp-sa-to-aws-oidc',
      name: 'Cross-Cloud Pivot: GKE Pod -> GCP SA -> Unpinned AWS Google OIDC Role -> tz:cloud-admin',
      group: 'Cross-Cloud Federation Pivot',
      providers: ['k8s', 'gcp', 'aws'],
      expectedReachable: true,
      expectedTargetIds: ['tz:cloud-admin'],
      inputs: [
        { filename: 'k8s.yaml', content: gkePodSa('gke-bridge', 'gke-bridge@acme-prod.iam.gserviceaccount.com') },
        {
          filename: 'gcp-to-aws.tf',
          content: `resource "google_service_account" "bridge" {
  account_id = "gke-bridge"
  project    = "acme-prod"
}
resource "google_service_account_iam_member" "bridge_wi" {
  service_account_id = google_service_account.bridge.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:acme-prod.svc.id.goog[prod/gke-bridge]"
}
resource "aws_iam_role" "aws_bridge_admin" {
  name = "gcp-federated-admin"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "accounts.google.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
    }]
  })
}
resource "aws_iam_role_policy_attachment" "aws_admin" {
  role       = aws_iam_role.aws_bridge_admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
`,
        },
      ],
    },
    {
      id: 'f4-xcloud-public-gcs-and-azure-blob',
      name: 'Public Multi-Cloud Data Exposure: GCS allUsers PII Bucket + Public Azure Key Vault/Blob',
      group: 'Cross-Cloud Federation Pivot',
      providers: ['gcp', 'azure'],
      expectedReachable: true,
      expectedTargetIds: ['tz:cloud-data'],
      inputs: [
        {
          filename: 'public-data.tf',
          content: `resource "google_storage_bucket" "customer_secrets" {
  name     = "acme-customer-secrets-dump"
  location = "US"
}
resource "google_storage_bucket_iam_member" "public_read" {
  bucket = google_storage_bucket.customer_secrets.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}
resource "azurerm_storage_account" "backup_acct" {
  name                            = "acmebackuppii"
  resource_group_name             = "rg-data"
  location                        = "eastus"
  allow_nested_items_to_be_public = true
}
`,
        },
      ],
    },
    {
      id: 'f4-tn-xcloud-gcp-wif-pinned',
      name: 'Negative Control: AWS->GCP WIF with strict CEL attribute_condition + logWriter only',
      group: 'Cross-Cloud Federation Pivot',
      providers: ['k8s', 'aws', 'gcp'],
      expectedReachable: false,
      expectedTargetIds: [],
      negativeControlReason: 'Strict CEL attribute_condition pins specific readonly AWS role + least-privilege logWriter',
      inputs: [
        { filename: 'k8s.yaml', content: eksPodSa('eks-readonly', 'arn:aws:iam::111122223333:role/eks-readonly-role') },
        {
          filename: 'hardened-wif.tf',
          content: `resource "google_iam_workload_identity_pool" "strict_pool" {
  workload_identity_pool_id = "aws-strict-pool"
  project                   = "acme-gcp-prod"
}
resource "google_iam_workload_identity_pool_provider" "strict_aws" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.strict_pool.workload_identity_pool_id
  workload_identity_pool_provider_id = "aws-strict"
  project                            = "acme-gcp-prod"
  attribute_condition                = "assertion.arn.startsWith('arn:aws:sts::111122223333:assumed-role/eks-readonly-role/')"
  aws {
    account_id = "111122223333"
  }
}
resource "google_service_account" "log_only" {
  account_id = "log-writer-sa"
  project    = "acme-gcp-prod"
}
resource "google_project_iam_member" "log_only_bind" {
  project = "acme-gcp-prod"
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:\${google_service_account.log_only.email}"
}
`,
        },
      ],
    },
    {
      id: 'f4-tn-xcloud-aws-oidc-sub-pinned',
      name: 'Negative Control: AWS Google OIDC strictly pinned with StringEquals sub + readonly policy',
      group: 'Cross-Cloud Federation Pivot',
      providers: ['aws', 'gcp'],
      expectedReachable: false,
      expectedTargetIds: [],
      negativeControlReason: 'Exact StringEquals accounts.google.com:sub + non-admin CloudWatchLogsReadOnlyAccess',
      inputs: [
        {
          filename: 'hardened-aws-oidc.tf',
          content: `resource "aws_iam_role" "gcp_log_reader" {
  name = "gcp-log-reader"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "accounts.google.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "accounts.google.com:sub" = "109876543210987654321"
        }
      }
    }]
  })
}
resource "aws_iam_role_policy_attachment" "cw_ro" {
  role       = aws_iam_role.gcp_log_reader.name
  policy_arn = "arn:aws:iam::aws:policy/CloudWatchLogsReadOnlyAccess"
}
`,
        },
      ],
    },

    // === Group D: GitHub Actions OIDC -> Multi-Cloud Fan-Out (4 TP + 2 TN) ===
    {
      id: 'f4-gha-tricloud-fanout',
      name: 'Tri-Cloud OIDC Fan-Out: pull_request_target -> AWS + GCP + Azure Admin in 1 Workflow',
      group: 'GHA OIDC Multi-Cloud Fan-Out',
      providers: ['github-actions', 'aws', 'gcp', 'azure'],
      expectedReachable: true,
      expectedTargetIds: ['tz:cloud-admin'],
      inputs: [
        { filename: '.github/workflows/preview.yml', content: pwnPrTargetWorkflow },
        {
          filename: 'tricloud-oidc.tf',
          content: `resource "aws_iam_role" "gha_aws_admin" {
  name = "gha-aws-admin"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = { StringLike = { "token.actions.githubusercontent.com:sub" = "repo:acme/*" } }
    }]
  })
}
resource "aws_iam_role_policy_attachment" "gha_aws_attach" {
  role       = aws_iam_role.gha_aws_admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
resource "google_iam_workload_identity_pool" "gha_pool" {
  workload_identity_pool_id = "github-pool"
  project                   = "acme-prod"
}
resource "google_iam_workload_identity_pool_provider" "gha_prov" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.gha_pool.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-oidc"
  project                            = "acme-prod"
  oidc { issuer_uri = "https://token.actions.githubusercontent.com" }
}
resource "google_service_account" "gha_gcp_sa" {
  account_id = "gha-gcp-owner"
  project    = "acme-prod"
}
resource "google_service_account_iam_member" "gha_gcp_bind" {
  service_account_id = google_service_account.gha_gcp_sa.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/github-pool/*"
}
resource "google_project_iam_member" "gha_gcp_owner" {
  project = "acme-prod"
  role    = "roles/owner"
  member  = "serviceAccount:\${google_service_account.gha_gcp_sa.email}"
}
resource "azurerm_user_assigned_identity" "gha_az" {
  name                = "gha-az-owner"
  resource_group_name = "rg-prod"
  location            = "eastus"
}
resource "azurerm_federated_identity_credential" "gha_az_fic" {
  name                = "gha-az-fic"
  resource_group_name = "rg-prod"
  parent_id           = azurerm_user_assigned_identity.gha_az.id
  issuer              = "https://token.actions.githubusercontent.com"
  claims_matching_expression = "claims['sub'] matches 'repo:acme/*'"
  audience            = ["api://AzureADTokenExchange"]
}
resource "azurerm_role_assignment" "gha_az_owner" {
  scope                = "/subscriptions/00000000-0000-0000-0000-000000000001"
  role_definition_name = "Owner"
  principal_id         = azurerm_user_assigned_identity.gha_az.principal_id
}
`,
        },
      ],
    },
    {
      id: 'f4-gha-gcp-wif-wildcard',
      name: 'GHA pull_request_target -> GCP WIF Org-Wide principalSet -> roles/owner',
      group: 'GHA OIDC Multi-Cloud Fan-Out',
      providers: ['github-actions', 'gcp'],
      expectedReachable: true,
      expectedTargetIds: ['tz:cloud-admin'],
      inputs: [
        { filename: '.github/workflows/ci.yml', content: pwnPrTargetWorkflow },
        {
          filename: 'gcp-gha-wif.tf',
          content: `resource "google_iam_workload_identity_pool" "gha" {
  workload_identity_pool_id = "gha-ci"
  project                   = "acme-prod"
}
resource "google_iam_workload_identity_pool_provider" "gha_oidc" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.gha.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  project                            = "acme-prod"
  oidc { issuer_uri = "https://token.actions.githubusercontent.com" }
}
resource "google_service_account" "ci_admin" {
  account_id = "ci-admin"
  project    = "acme-prod"
}
resource "google_service_account_iam_member" "ci_wif" {
  service_account_id = google_service_account.ci_admin.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/gha-ci/attribute.repository_owner/acme"
}
resource "google_project_iam_member" "ci_owner" {
  project = "acme-prod"
  role    = "roles/owner"
  member  = "serviceAccount:\${google_service_account.ci_admin.email}"
}
`,
        },
      ],
    },
    {
      id: 'f4-gha-azure-flexible-fic-wildcard',
      name: 'GHA pull_request_target -> Azure Entra Flexible FIC wildcard -> Subscription Owner',
      group: 'GHA OIDC Multi-Cloud Fan-Out',
      providers: ['github-actions', 'azure'],
      expectedReachable: true,
      expectedTargetIds: ['tz:cloud-admin'],
      inputs: [
        { filename: '.github/workflows/az-deploy.yml', content: pwnPrTargetWorkflow },
        {
          filename: 'azure-flex-fic.tf',
          content: `resource "azurerm_user_assigned_identity" "ci_az" {
  name                = "ci-az-uami"
  resource_group_name = "rg-prod"
  location            = "eastus"
}
resource "azurerm_federated_identity_credential" "ci_flex" {
  name                       = "ci-flex-fic"
  resource_group_name        = "rg-prod"
  parent_id                  = azurerm_user_assigned_identity.ci_az.id
  issuer                     = "https://token.actions.githubusercontent.com"
  claims_matching_expression = "claims['sub'] matches 'repo:acme/*'"
  audience                   = ["api://AzureADTokenExchange"]
}
resource "azurerm_role_assignment" "ci_az_owner" {
  scope                = "/subscriptions/00000000-0000-0000-0000-000000000001"
  role_definition_name = "Owner"
  principal_id         = azurerm_user_assigned_identity.ci_az.principal_id
}
`,
        },
      ],
    },
    {
      id: 'f4-gha-gcp-secret-exfil',
      name: 'GHA pull_request_target -> GCP WIF -> Secret Manager Exfiltration -> tz:cloud-data',
      group: 'GHA OIDC Multi-Cloud Fan-Out',
      providers: ['github-actions', 'gcp'],
      expectedReachable: true,
      expectedTargetIds: ['tz:cloud-data'],
      inputs: [
        { filename: '.github/workflows/release.yml', content: pwnPrTargetWorkflow },
        {
          filename: 'gcp-secret-wif.tf',
          content: `resource "google_iam_workload_identity_pool" "rel" {
  workload_identity_pool_id = "rel-pool"
  project                   = "acme-prod"
}
resource "google_iam_workload_identity_pool_provider" "rel_oidc" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.rel.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  project                            = "acme-prod"
  oidc { issuer_uri = "https://token.actions.githubusercontent.com" }
}
resource "google_service_account" "rel_sa" {
  account_id = "rel-secrets"
  project    = "acme-prod"
}
resource "google_service_account_iam_member" "rel_wif" {
  service_account_id = google_service_account.rel_sa.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/rel-pool/*"
}
resource "google_secret_manager_secret_iam_member" "signing_key" {
  project   = "acme-prod"
  secret_id = "prod-signing-key"
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:\${google_service_account.rel_sa.email}"
}
`,
        },
      ],
    },
    {
      id: 'f4-tn-gha-tricloud-hardened-env-pin',
      name: 'Negative Control: Hardened push:main + production environment + strict WIF/FIC pins',
      group: 'GHA OIDC Multi-Cloud Fan-Out',
      providers: ['github-actions', 'aws', 'gcp', 'azure'],
      expectedReachable: false,
      expectedTargetIds: [],
      negativeControlReason: 'No pull_request_target; exact repo+main/env pins on AWS, GCP CEL attribute_condition, and Azure FIC',
      inputs: [
        {
          filename: '.github/workflows/release.yml',
          content: `name: Hardened Release
on:
  push:
    branches: [main]
permissions:
  id-token: write
  contents: read
jobs:
  release:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - run: echo "Deploying pinned commit"
`,
        },
        {
          filename: 'hardened-tricloud.tf',
          content: `resource "google_iam_workload_identity_pool" "strict_gha" {
  workload_identity_pool_id = "strict-gha"
  project                   = "acme-prod"
}
resource "google_iam_workload_identity_pool_provider" "strict_oidc" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.strict_gha.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  project                            = "acme-prod"
  attribute_condition                = "assertion.repository == 'acme/prod' && assertion.ref == 'refs/heads/main'"
  oidc { issuer_uri = "https://token.actions.githubusercontent.com" }
}
resource "azurerm_user_assigned_identity" "strict_az" {
  name                = "strict-az-uami"
  resource_group_name = "rg-prod"
  location            = "eastus"
}
resource "azurerm_federated_identity_credential" "strict_fic" {
  name                = "strict-fic"
  resource_group_name = "rg-prod"
  parent_id           = azurerm_user_assigned_identity.strict_az.id
  issuer              = "https://token.actions.githubusercontent.com"
  subject             = "repo:acme/prod:environment:production"
  audience            = ["api://AzureADTokenExchange"]
}
`,
        },
      ],
    },
    {
      id: 'f4-tn-gha-readonly-permissions',
      name: 'Negative Control: pull_request with read-only permissions (no id-token: write)',
      group: 'GHA OIDC Multi-Cloud Fan-Out',
      providers: ['github-actions', 'gcp', 'azure'],
      expectedReachable: false,
      expectedTargetIds: [],
      negativeControlReason: 'Standard pull_request without id-token: write cannot mint OIDC tokens for cloud providers',
      inputs: [
        {
          filename: '.github/workflows/lint.yml',
          content: `name: Lint
on:
  pull_request:
permissions:
  contents: read
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - run: npm test
`,
        },
        {
          filename: 'readonly-cloud.tf',
          content: `resource "google_storage_bucket" "docs" {
  name                        = "acme-docs-private"
  location                    = "US"
  public_access_prevention    = "enforced"
  uniform_bucket_level_access = true
}
`,
        },
      ],
    },
  ];
}

// ============================================================================
// 2. Protocol F6a: 40-Case 4-Language Function-Level Call-Graph Reachability Corpus
//    (20 TP + 20 TN; STRICTLY obeys Blueprint Resolution W3-R3: ZERO DOS_ONLY TPs!)
// ============================================================================

export function generateF6CallGraphScenarios(): F6CallGraphScenario[] {
  const exposedAdminManifest = (appName: string, imageRef: string) => `apiVersion: v1
kind: ServiceAccount
metadata:
  name: ${appName}-sa
  namespace: prod
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: ${appName}-admin-bind
subjects:
  - kind: ServiceAccount
    name: ${appName}-sa
    namespace: prod
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${appName}
  namespace: prod
spec:
  selector:
    matchLabels: { app: ${appName} }
  template:
    metadata:
      labels: { app: ${appName} }
    spec:
      serviceAccountName: ${appName}-sa
      containers:
        - name: app
          image: ${imageRef}
          ports: [{ containerPort: 8080 }]
---
apiVersion: v1
kind: Service
metadata:
  name: ${appName}-svc
  namespace: prod
spec:
  selector: { app: ${appName} }
  ports: [{ port: 80, targetPort: 8080 }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: ${appName}-ing
  namespace: prod
spec:
  rules:
    - host: ${appName}.acme.example
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service: { name: ${appName}-svc, port: { number: 80 } }
`;

  const isolatedManifest = (appName: string, imageRef: string) => `apiVersion: v1
kind: ServiceAccount
metadata:
  name: ${appName}-sa
  namespace: internal
automountServiceAccountToken: false
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${appName}
  namespace: internal
spec:
  selector:
    matchLabels: { app: ${appName} }
  template:
    metadata:
      labels: { app: ${appName} }
    spec:
      serviceAccountName: ${appName}-sa
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        seccompProfile: { type: RuntimeDefault }
      containers:
        - name: app
          image: ${imageRef}
          securityContext:
            allowPrivilegeEscalation: false
            capabilities: { drop: ["ALL"] }
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ${appName}-deny-all
  namespace: internal
spec:
  podSelector:
    matchLabels: { app: ${appName} }
  policyTypes: [Ingress, Egress]
`;

  const makeCase = (
    id: string,
    name: string,
    language: SourceLanguage,
    cveId: string,
    packageName: string,
    pkgVersion: string,
    purl: string,
    expectedReachable: boolean,
    expectedCodeState: CodeReachabilityState,
    sourceFiles: Wave3SourceFile[],
    opts?: {
      isolated?: boolean;
      negativeReason?: F6CallGraphScenario['negativeReason'];
      cvss?: number;
    }
  ): F6CallGraphScenario => {
    const appName = id.replace(/[^a-z0-9-]/g, '-');
    const imageRef = `ghcr.io/acme/${appName}:1.0.0`;
    const ns = opts?.isolated ? 'internal' : 'prod';
    const manifest = opts?.isolated ? isolatedManifest(appName, imageRef) : exposedAdminManifest(appName, imageRef);
    const sbom = makeSimpleCdxSbom(imageRef, packageName, pkgVersion, purl, cveId, opts?.cvss ?? 9.8);
    return {
      id,
      name,
      language,
      cveId,
      packageName,
      purl,
      expectedReachable,
      expectedCodeState,
      negativeReason: opts?.negativeReason,
      workloadId: `wl:${ns}/deployment/${appName}`,
      inputs: [
        { filename: 'cluster.yaml', content: manifest },
        { filename: 'sbom.cdx.json', content: sbom },
        ...sourceFiles,
      ],
    };
  };

  return [
    // =========================================================================
    // A. JavaScript / TypeScript (5 TP + 5 TN)
    // =========================================================================
    makeCase(
      'f6-js-tp1-vm2',
      'JS/TS TP1: Express route -> VM.run (CVE-2023-37466)',
      'typescript',
      'CVE-2023-37466',
      'vm2',
      '3.9.19',
      'pkg:npm/vm2@3.9.19',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'src/server.ts',
          content: `import express from 'express';
import { VM } from 'vm2';
const app = express();
function runPlugin(code: string) {
  const vm = new VM({ timeout: 500 });
  return vm.run(code);
}
app.post('/api/eval', (req, res) => {
  res.json({ out: runPlugin(req.body.script) });
});
`,
        },
      ]
    ),
    makeCase(
      'f6-js-tp2-lodash-alias',
      'JS/TS TP2: Express -> helper -> aliased lodash zipObjectDeep (CVE-2020-8203)',
      'typescript',
      'CVE-2020-8203',
      'lodash',
      '4.17.15',
      'pkg:npm/lodash@4.17.15',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'src/merge.ts',
          content: `import { zipObjectDeep as buildNested } from 'lodash';
export function applyPayload(keys: string[], vals: unknown[]) {
  return buildNested(keys, vals);
}
`,
        },
        {
          filename: 'src/routes.ts',
          content: `import express from 'express';
import { applyPayload } from './merge';
const app = express();
function handleConfig(req: any, res: any) {
  res.json(applyPayload(req.body.keys, req.body.vals));
}
app.post('/api/config', handleConfig);
`,
        },
      ]
    ),
    makeCase(
      'f6-js-tp3-jwt-barrel',
      'JS/TS TP3: Fastify -> barrel re-export -> jsonwebtoken verify w/o algorithms (CVE-2022-23540)',
      'typescript',
      'CVE-2022-23540',
      'jsonwebtoken',
      '8.5.1',
      'pkg:npm/jsonwebtoken@8.5.1',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'src/auth/verify.ts',
          content: `import jwt from 'jsonwebtoken';
export function verifySession(token: string, key: string) {
  return jwt.verify(token, key);
}
`,
        },
        {
          filename: 'src/auth/index.ts',
          content: `export { verifySession } from './verify';\n`,
        },
        {
          filename: 'src/app.ts',
          content: `import fastify from 'fastify';
import { verifySession } from './auth';
const server = fastify();
server.get('/api/me', async (req) => {
  return verifySession(req.headers.authorization, process.env.JWT_KEY);
});
`,
        },
      ]
    ),
    makeCase(
      'f6-js-tp4-axios-nextjs',
      'JS/TS TP4: Next.js App Router POST -> axios.get SSRF (CVE-2023-45857)',
      'typescript',
      'CVE-2023-45857',
      'axios',
      '1.5.1',
      'pkg:npm/axios@1.5.1',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'app/api/proxy/route.ts',
          content: `import axios from 'axios';
export async function POST(req: Request) {
  const { targetUrl } = await req.json();
  const resp = await axios.get(targetUrl);
  return Response.json(resp.data);
}
`,
        },
      ]
    ),
    makeCase(
      'f6-js-tp5-handlebars',
      'JS/TS TP5: Express inline route -> Handlebars.compile (CVE-2021-23369)',
      'javascript',
      'CVE-2021-23369',
      'handlebars',
      '4.7.6',
      'pkg:npm/handlebars@4.7.6',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'src/render.js',
          content: `const express = require('express');
const Handlebars = require('handlebars');
const app = express();
app.post('/api/template', (req, res) => {
  const fn = Handlebars.compile(req.body.tpl, { strict: true });
  res.send(fn(req.body.data));
});
`,
        },
      ]
    ),
    makeCase(
      'f6-js-tn1-dead-code',
      'JS/TS TN1: Dead uncalled helper invoking vm2.run (UNREACHABLE_DEAD_CODE)',
      'typescript',
      'CVE-2023-37466',
      'vm2',
      '3.9.19',
      'pkg:npm/vm2@3.9.19',
      false,
      'UNREACHABLE_DEAD_CODE',
      [
        {
          filename: 'src/server.ts',
          content: `import express from 'express';
import { VM } from 'vm2';
const app = express();
function legacyDeadSandbox(code: string) {
  const vm = new VM();
  return vm.run(code);
}
app.get('/healthz', (req, res) => {
  res.json({ ok: true });
});
`,
        },
      ],
      { negativeReason: 'dead-code' }
    ),
    makeCase(
      'f6-js-tn2-comment',
      'JS/TS TN2: Commented-out _.zipObjectDeep in route (0 FP)',
      'typescript',
      'CVE-2020-8203',
      'lodash',
      '4.17.15',
      'pkg:npm/lodash@4.17.15',
      false,
      'PACKAGE_IMPORTED',
      [
        {
          filename: 'src/routes.ts',
          content: `import express from 'express';
import _ from 'lodash';
const app = express();
app.post('/api/config', (req, res) => {
  // Removed unsafe call: _.zipObjectDeep(req.body.keys, req.body.vals);
  /* Legacy example: zipObjectDeep(a, b) */
  res.json({ name: _.camelCase(req.body.name) });
});
`,
        },
      ],
      { negativeReason: 'comment-or-docstring' }
    ),
    makeCase(
      'f6-js-tn3-safe-arg-jwt',
      'JS/TS TN3: Safe jwt.verify with explicit algorithms pin (CVE-2022-23540)',
      'typescript',
      'CVE-2022-23540',
      'jsonwebtoken',
      '8.5.1',
      'pkg:npm/jsonwebtoken@8.5.1',
      false,
      'PACKAGE_IMPORTED',
      [
        {
          filename: 'src/auth.ts',
          content: `import express from 'express';
import jwt from 'jsonwebtoken';
const app = express();
app.get('/api/me', (req, res) => {
  const claims = jwt.verify(req.headers.authorization, process.env.PUB_KEY, { algorithms: ['RS256'] });
  res.json(claims);
});
`,
        },
      ],
      { negativeReason: 'safe-arg' }
    ),
    makeCase(
      'f6-js-tn4-test-file',
      'JS/TS TN4: Vulnerable axios.get only in *.spec.ts unit test (excluded)',
      'typescript',
      'CVE-2025-27152',
      'axios',
      '1.7.7',
      'pkg:npm/axios@1.7.7',
      false,
      'UNREACHABLE_DEAD_CODE',
      [
        {
          filename: 'src/server.ts',
          content: `import express from 'express';
const app = express();
app.get('/status', (req, res) => res.json({ status: 'ok' }));
`,
        },
        {
          filename: 'src/proxy.spec.ts',
          content: `import axios from 'axios';
export async function testProxy() {
  return axios.get('http://169.254.169.254/latest/meta-data');
}
`,
        },
      ],
      { negativeReason: 'test-file' }
    ),
    makeCase(
      'f6-js-tn5-cluster-isolated',
      'JS/TS TN5: Code-reachable Handlebars inside isolated pod with 0 Tier Zero path',
      'javascript',
      'CVE-2021-23369',
      'handlebars',
      '4.7.6',
      'pkg:npm/handlebars@4.7.6',
      false,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'src/render.js',
          content: `const express = require('express');
const Handlebars = require('handlebars');
const app = express();
app.post('/render', (req, res) => {
  res.send(Handlebars.compile(req.body.tpl)(req.body.data));
});
`,
        },
      ],
      { isolated: true, negativeReason: 'cluster-isolated' }
    ),

    // =========================================================================
    // B. Python (5 TP + 5 TN)
    // =========================================================================
    makeCase(
      'f6-py-tp1-pyyaml-3hop',
      'Python TP1: Flask @app.route -> 3-hop helper -> yaml.load FullLoader (CVE-2020-14343)',
      'python',
      'CVE-2020-14343',
      'pyyaml',
      '5.3.1',
      'pkg:pypi/pyyaml@5.3.1',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'app/parser.py',
          content: `import yaml

def deserialize_yaml(raw_body):
    return yaml.load(raw_body, Loader=yaml.FullLoader)

def normalize_cfg(raw_body):
    return deserialize_yaml(raw_body)
`,
        },
        {
          filename: 'app/routes.py',
          content: `from flask import Flask, request
from .parser import normalize_cfg

app = Flask(__name__)

def process_upload(payload):
    return normalize_cfg(payload)

@app.route('/api/config', methods=['POST'])
def upload_config():
    return process_upload(request.data)
`,
        },
      ]
    ),
    makeCase(
      'f6-py-tp2-jinja2-fastapi',
      'Python TP2: FastAPI @router.post -> jinja2 Template.render (CVE-2024-22195)',
      'python',
      'CVE-2024-22195',
      'jinja2',
      '3.1.2',
      'pkg:pypi/jinja2@3.1.2',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'app/views.py',
          content: `from fastapi import APIRouter
from jinja2 import Template

router = APIRouter()

@router.post('/api/preview')
async def preview_email(body: dict):
    tpl = Template(body['template'])
    return {'html': tpl.render(user=body['user'])}
`,
        },
      ]
    ),
    makeCase(
      'f6-py-tp3-urllib3',
      'Python TP3: Flask route -> urllib3.PoolManager().request (CVE-2023-45803)',
      'python',
      'CVE-2023-45803',
      'urllib3',
      '2.0.6',
      'pkg:pypi/urllib3@2.0.6',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'app/fetch.py',
          content: `from flask import Flask, request
import urllib3

app = Flask(__name__)

@app.post('/api/webhook')
def trigger_webhook():
    http = urllib3.PoolManager()
    resp = http.request('POST', request.json['url'], body=request.data)
    return {'status': resp.status}
`,
        },
      ]
    ),
    makeCase(
      'f6-py-tp4-lxml-django',
      'Python TP4: Django urls.py -> views.parse_xml -> lxml.etree.fromstring (CVE-2022-2309)',
      'python',
      'CVE-2022-2309',
      'lxml',
      '4.9.0',
      'pkg:pypi/lxml@4.9.0',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'app/views.py',
          content: `from lxml import etree

def parse_xml(request):
    doc = etree.fromstring(request.body)
    return {'tag': doc.tag}
`,
        },
        {
          filename: 'app/urls.py',
          content: `from django.urls import path
from . import views

urlpatterns = [
    path('api/xml/', views.parse_xml),
]
`,
        },
      ]
    ),
    makeCase(
      'f6-py-tp5-pillow-imagemath',
      'Python TP5: FastAPI -> PIL.ImageMath.eval RCE (CVE-2023-50447)',
      'python',
      'CVE-2023-50447',
      'pillow',
      '10.1.0',
      'pkg:pypi/pillow@10.1.0',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'app/images.py',
          content: `from fastapi import FastAPI
from PIL import ImageMath

app = FastAPI()

@app.post('/api/transform')
def transform_image(expr: str):
    return ImageMath.eval(expr)
`,
        },
      ]
    ),
    makeCase(
      'f6-py-tn1-safeloader',
      'Python TN1: Safe yaml.load(body, Loader=yaml.SafeLoader) (CVE-2020-14343)',
      'python',
      'CVE-2020-14343',
      'pyyaml',
      '5.3.1',
      'pkg:pypi/pyyaml@5.3.1',
      false,
      'PACKAGE_IMPORTED',
      [
        {
          filename: 'app/routes.py',
          content: `from flask import Flask, request
import yaml

app = Flask(__name__)

@app.route('/api/config', methods=['POST'])
def upload_config():
    return yaml.load(request.data, Loader=yaml.SafeLoader)
`,
        },
      ],
      { negativeReason: 'safe-arg' }
    ),
    makeCase(
      'f6-py-tn2-pillow-safe-symbol',
      'Python TN2: Pillow imported only for Image.open/resize, never ImageMath.eval (CVE-2023-50447)',
      'python',
      'CVE-2023-50447',
      'pillow',
      '10.1.0',
      'pkg:pypi/pillow@10.1.0',
      false,
      'PACKAGE_IMPORTED',
      [
        {
          filename: 'app/thumb.py',
          content: `from fastapi import FastAPI
from PIL import Image

app = FastAPI()

@app.post('/api/thumb')
def make_thumb(path: str):
    im = Image.open(path)
    im.thumbnail((128, 128))
    return {'ok': True}
`,
        },
      ],
      { negativeReason: 'safe-symbol' }
    ),
    makeCase(
      'f6-py-tn3-docstring',
      'Python TN3: Triple-quoted docstring mentioning yaml.load (0 FP)',
      'python',
      'CVE-2020-14343',
      'pyyaml',
      '5.3.1',
      'pkg:pypi/pyyaml@5.3.1',
      false,
      'PACKAGE_IMPORTED',
      [
        {
          filename: 'app/routes.py',
          content: `from flask import Flask, request
import yaml

app = Flask(__name__)

@app.route('/api/config', methods=['POST'])
def upload_config():
    """
    Do NOT use yaml.load(request.data, Loader=yaml.FullLoader) here!
    Always prefer yaml.safe_load().
    """
    return yaml.safe_load(request.data)
`,
        },
      ],
      { negativeReason: 'comment-or-docstring' }
    ),
    makeCase(
      'f6-py-tn4-dead-cli',
      'Python TN4: Unmounted migration script calling jwt.decode (UNREACHABLE_DEAD_CODE)',
      'python',
      'CVE-2022-29217',
      'pyjwt',
      '2.3.0',
      'pkg:pypi/pyjwt@2.3.0',
      false,
      'UNREACHABLE_DEAD_CODE',
      [
        {
          filename: 'app/server.py',
          content: `from flask import Flask
app = Flask(__name__)

@app.get('/healthz')
def health():
    return {'status': 'ok'}
`,
        },
        {
          filename: 'scripts/migrate.py',
          content: `import jwt

def offline_audit(tok, key):
    return jwt.decode(tok, key)
`,
        },
      ],
      { negativeReason: 'dead-code' }
    ),
    makeCase(
      'f6-py-tn5-cluster-isolated',
      'Python TN5: Code-reachable Jinja2 inside isolated pod with 0 Tier Zero path',
      'python',
      'CVE-2024-22195',
      'jinja2',
      '3.1.2',
      'pkg:pypi/jinja2@3.1.2',
      false,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'app/views.py',
          content: `from fastapi import FastAPI
from jinja2 import Template

app = FastAPI()

@app.post('/preview')
def preview(tpl: str):
    return Template(tpl).render()
`,
        },
      ],
      { isolated: true, negativeReason: 'cluster-isolated' }
    ),

    // =========================================================================
    // C. Go (5 TP + 5 TN — ZERO CVE-2023-44487 DOS_ONLY as TP per W3-R3!)
    // =========================================================================
    makeCase(
      'f6-go-tp1-ssh-crossfile',
      'Go TP1: net/http -> intra-package ssh.ServerConfig{PublicKeyCallback} (CVE-2024-45337)',
      'go',
      'CVE-2024-45337',
      'golang.org/x/crypto',
      'v0.30.0',
      'pkg:golang/golang.org/x/crypto@v0.30.0',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'cmd/server/ssh_cfg.go',
          content: `package main
import "golang.org/x/crypto/ssh"

func buildSSHServer() *ssh.ServerConfig {
	return &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
}
`,
        },
        {
          filename: 'cmd/server/main.go',
          content: `package main
import "net/http"

func handleConnect(w http.ResponseWriter, r *http.Request) {
	_ = buildSSHServer()
	w.WriteHeader(200)
}

func main() {
	http.HandleFunc("/ssh/connect", handleConnect)
	http.ListenAndServe(":8080", nil)
}
`,
        },
      ]
    ),
    makeCase(
      'f6-go-tp2-jwt-gin',
      'Go TP2: Gin r.POST -> golang-jwt/jwt/v5 ParseWithClaims (CVE-2025-30204)',
      'go',
      'CVE-2025-30204',
      'github.com/golang-jwt/jwt/v5',
      'v5.2.1',
      'pkg:golang/github.com/golang-jwt/jwt/v5@v5.2.1',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'main.go',
          content: `package main
import (
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func verifyToken(c *gin.Context) {
	tok := c.GetHeader("Authorization")
	_, _ = jwt.ParseWithClaims(tok, &jwt.RegisteredClaims{}, func(t *jwt.Token) (any, error) {
		return []byte("secret"), nil
	})
	c.JSON(200, gin.H{"ok": true})
}

func main() {
	r := gin.Default()
	r.POST("/api/login", verifyToken)
	r.Run(":8080")
}
`,
        },
      ]
    ),
    makeCase(
      'f6-go-tp3-gin-fileattachment',
      'Go TP3: Gin r.GET -> c.FileAttachment header injection (CVE-2023-29401)',
      'go',
      'CVE-2023-29401',
      'github.com/gin-gonic/gin',
      'v1.9.0',
      'pkg:golang/github.com/gin-gonic/gin@v1.9.0',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'main.go',
          content: `package main
import "github.com/gin-gonic/gin"

func downloadReport(c *gin.Context) {
	name := c.Query("filename")
	c.FileAttachment("/var/reports/out.csv", name)
}

func main() {
	r := gin.Default()
	r.GET("/api/download", downloadReport)
	r.Run(":8080")
}
`,
        },
      ]
    ),
    makeCase(
      'f6-go-tp4-netip-ssrf',
      'Go TP4: net/http SSRF guard -> netip.Addr.IsPrivate bypass (CVE-2024-24790)',
      'go',
      'CVE-2024-24790',
      'stdlib',
      'go1.22.3',
      'pkg:golang/stdlib@go1.22.3',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'main.go',
          content: `package main
import (
	"net/http"
	"net/netip"
)

func fetchProxy(w http.ResponseWriter, r *http.Request) {
	addr, err := netip.ParseAddr(r.URL.Query().Get("ip"))
	if err == nil && !addr.IsPrivate() {
		w.WriteHeader(200)
	}
}

func main() {
	http.HandleFunc("/api/proxy", fetchProxy)
	http.ListenAndServe(":8080", nil)
}
`,
        },
      ]
    ),
    makeCase(
      'f6-go-tp5-yaml-chi',
      'Go TP5: chi router -> gopkg.in/yaml.v3 Unmarshal (CVE-2022-28948)',
      'go',
      'CVE-2022-28948',
      'gopkg.in/yaml.v3',
      'v3.0.0',
      'pkg:golang/gopkg.in/yaml.v3@v3.0.0',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'main.go',
          content: `package main
import (
	"io"
	"net/http"
	"github.com/go-chi/chi/v5"
	"gopkg.in/yaml.v3"
)

func parseSpec(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var out map[string]any
	_ = yaml.Unmarshal(body, &out)
	w.WriteHeader(200)
}

func main() {
	r := chi.NewRouter()
	r.Post("/api/spec", parseSpec)
	http.ListenAndServe(":8080", r)
}
`,
        },
      ]
    ),
    makeCase(
      'f6-go-tn1-dead-code',
      'Go TN1: Uncalled ssh.ServerConfig in unused.go (UNREACHABLE_DEAD_CODE)',
      'go',
      'CVE-2024-45337',
      'golang.org/x/crypto',
      'v0.30.0',
      'pkg:golang/golang.org/x/crypto@v0.30.0',
      false,
      'UNREACHABLE_DEAD_CODE',
      [
        {
          filename: 'unused.go',
          content: `package main
import "golang.org/x/crypto/ssh"

func deadSSHHelper() *ssh.ServerConfig {
	return &ssh.ServerConfig{PublicKeyCallback: nil}
}
`,
        },
        {
          filename: 'main.go',
          content: `package main
import "net/http"

func health(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }
func main() {
	http.HandleFunc("/healthz", health)
	http.ListenAndServe(":8080", nil)
}
`,
        },
      ],
      { negativeReason: 'dead-code' }
    ),
    makeCase(
      'f6-go-tn2-test-file',
      'Go TN2: ssh.ServerConfig only in server_test.go (excluded)',
      'go',
      'CVE-2024-45337',
      'golang.org/x/crypto',
      'v0.30.0',
      'pkg:golang/golang.org/x/crypto@v0.30.0',
      false,
      'UNREACHABLE_DEAD_CODE',
      [
        {
          filename: 'main.go',
          content: `package main
import "net/http"
func health(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }
func main() { http.HandleFunc("/healthz", health) }
`,
        },
        {
          filename: 'server_test.go',
          content: `package main
import (
	"testing"
	"golang.org/x/crypto/ssh"
)
func TestSSH(t *testing.T) {
	_ = &ssh.ServerConfig{PublicKeyCallback: nil}
}
`,
        },
      ],
      { negativeReason: 'test-file' }
    ),
    makeCase(
      'f6-go-tn3-safe-symbol-gin',
      'Go TN3: Gin handler uses only c.JSON, never c.FileAttachment (CVE-2023-29401)',
      'go',
      'CVE-2023-29401',
      'github.com/gin-gonic/gin',
      'v1.9.0',
      'pkg:golang/github.com/gin-gonic/gin@v1.9.0',
      false,
      'PACKAGE_IMPORTED',
      [
        {
          filename: 'main.go',
          content: `package main
import "github.com/gin-gonic/gin"

func listItems(c *gin.Context) {
	c.JSON(200, gin.H{"items": []string{"a", "b"}})
}

func main() {
	r := gin.Default()
	r.GET("/api/items", listItems)
	r.Run(":8080")
}
`,
        },
      ],
      { negativeReason: 'safe-symbol' }
    ),
    makeCase(
      'f6-go-tn4-comment-string',
      'Go TN4: Commented PublicKeyCallback & log string literal (0 FP)',
      'go',
      'CVE-2024-45337',
      'golang.org/x/crypto',
      'v0.30.0',
      'pkg:golang/golang.org/x/crypto@v0.30.0',
      false,
      'PACKAGE_IMPORTED',
      [
        {
          filename: 'main.go',
          content: `package main
import (
	"fmt"
	"net/http"
	"golang.org/x/crypto/ssh"
)

func checkKey(w http.ResponseWriter, r *http.Request) {
	// Never construct &ssh.ServerConfig{PublicKeyCallback: fn} here
	fmt.Println("PublicKeyCallback disabled")
	_, _, _, _, _ = ssh.ParseAuthorizedKey([]byte("ssh-ed25519 AAAA"))
	w.WriteHeader(200)
}

func main() {
	http.HandleFunc("/key", checkKey)
	http.ListenAndServe(":8080", nil)
}
`,
        },
      ],
      { negativeReason: 'comment-or-docstring' }
    ),
    makeCase(
      'f6-go-tn5-cluster-isolated',
      'Go TN5: Code-reachable jwt.ParseWithClaims inside isolated pod with 0 Tier Zero path',
      'go',
      'CVE-2025-30204',
      'github.com/golang-jwt/jwt/v5',
      'v5.2.1',
      'pkg:golang/github.com/golang-jwt/jwt/v5@v5.2.1',
      false,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'main.go',
          content: `package main
import (
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)
func verifyToken(c *gin.Context) {
	_, _ = jwt.ParseWithClaims(c.GetHeader("Authorization"), &jwt.RegisteredClaims{}, nil)
}
func main() {
	r := gin.Default()
	r.POST("/login", verifyToken)
}
`,
        },
      ],
      { isolated: true, negativeReason: 'cluster-isolated' }
    ),

    // =========================================================================
    // D. Java (5 TP + 5 TN)
    // =========================================================================
    makeCase(
      'f6-java-tp1-snakeyaml',
      'Java TP1: Spring @RestController @PostMapping -> new Yaml().load (CVE-2022-1471)',
      'java',
      'CVE-2022-1471',
      'snakeyaml',
      '1.33',
      'pkg:maven/org.yaml/snakeyaml@1.33',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'src/main/java/com/acme/ConfigController.java',
          content: `package com.acme;
import org.springframework.web.bind.annotation.*;
import org.yaml.snakeyaml.Yaml;

@RestController
@RequestMapping("/api/v1")
public class ConfigController {
    @PostMapping("/config")
    public Object upload(@RequestBody String body) {
        Yaml yaml = new Yaml();
        return yaml.load(body);
    }
}
`,
        },
      ]
    ),
    makeCase(
      'f6-java-tp2-text4shell',
      'Java TP2: Spring @PostMapping -> StringSubstitutor.createInterpolator().replace (CVE-2022-42889)',
      'java',
      'CVE-2022-42889',
      'commons-text',
      '1.9',
      'pkg:maven/org.apache.commons/commons-text@1.9',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'src/main/java/com/acme/TemplateController.java',
          content: `package com.acme;
import org.springframework.web.bind.annotation.*;
import org.apache.commons.text.StringSubstitutor;

@RestController
public class TemplateController {
    @PostMapping("/api/format")
    public String format(@RequestBody String input) {
        return StringSubstitutor.createInterpolator().replace(input);
    }
}
`,
        },
      ]
    ),
    makeCase(
      'f6-java-tp3-log4shell',
      'Java TP3: Spring @GetMapping -> Log4j2 logger.error(header) (CVE-2021-44228)',
      'java',
      'CVE-2021-44228',
      'log4j-core',
      '2.14.1',
      'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'src/main/java/com/acme/AuditController.java',
          content: `package com.acme;
import org.springframework.web.bind.annotation.*;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

@RestController
public class AuditController {
    private static final Logger logger = LogManager.getLogger(AuditController.class);

    @GetMapping("/api/search")
    public String search(@RequestHeader("User-Agent") String ua) {
        logger.error("Search request from: " + ua);
        return "ok";
    }
}
`,
        },
      ]
    ),
    makeCase(
      'f6-java-tp4-jackson',
      'Java TP4: JAX-RS @Path @POST -> ObjectMapper.enableDefaultTyping (CVE-2019-12384)',
      'java',
      'CVE-2019-12384',
      'jackson-databind',
      '2.9.8',
      'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'src/main/java/com/acme/OrderResource.java',
          content: `package com.acme;
import javax.ws.rs.*;
import com.fasterxml.jackson.databind.ObjectMapper;

@Path("/orders")
public class OrderResource {
    @POST
    public Object create(String json) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        mapper.enableDefaultTyping();
        return mapper.readValue(json, Object.class);
    }
}
`,
        },
      ]
    ),
    makeCase(
      'f6-java-tp5-h2-jdbc',
      'Java TP5: Spring @PostMapping -> DriverManager.getConnection H2 JNDI (CVE-2021-42392)',
      'java',
      'CVE-2021-42392',
      'h2',
      '2.0.204',
      'pkg:maven/com.h2database/h2@2.0.204',
      true,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'src/main/java/com/acme/DbController.java',
          content: `package com.acme;
import java.sql.DriverManager;
import org.springframework.web.bind.annotation.*;

@RestController
public class DbController {
    @PostMapping("/api/connect")
    public String connect(@RequestBody String jdbcUrl) throws Exception {
        DriverManager.getConnection(jdbcUrl);
        return "connected";
    }
}
`,
        },
      ]
    ),
    makeCase(
      'f6-java-tn1-safeconstructor',
      'Java TN1: Safe new Yaml(new SafeConstructor(new LoaderOptions())) (CVE-2022-1471)',
      'java',
      'CVE-2022-1471',
      'snakeyaml',
      '1.33',
      'pkg:maven/org.yaml/snakeyaml@1.33',
      false,
      'PACKAGE_IMPORTED',
      [
        {
          filename: 'src/main/java/com/acme/SafeConfigController.java',
          content: `package com.acme;
import org.springframework.web.bind.annotation.*;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

@RestController
public class SafeConfigController {
    @PostMapping("/api/config")
    public Object upload(@RequestBody String body) {
        Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
        return yaml.load(body);
    }
}
`,
        },
      ],
      { negativeReason: 'safe-arg' }
    ),
    makeCase(
      'f6-java-tn2-javadoc',
      'Java TN2: Javadoc comment containing new Yaml().load(input) (0 FP)',
      'java',
      'CVE-2022-1471',
      'snakeyaml',
      '1.33',
      'pkg:maven/org.yaml/snakeyaml@1.33',
      false,
      'PACKAGE_IMPORTED',
      [
        {
          filename: 'src/main/java/com/acme/HealthController.java',
          content: `package com.acme;
import org.springframework.web.bind.annotation.*;
import org.yaml.snakeyaml.Yaml;

/**
 * Legacy note: previously used new Yaml().load(body) before migrating to JSON.
 */
@RestController
public class HealthController {
    @GetMapping("/healthz")
    public String health() {
        return "ok";
    }
}
`,
        },
      ],
      { negativeReason: 'comment-or-docstring' }
    ),
    makeCase(
      'f6-java-tn3-safe-symbol-text',
      'Java TN3: commons-text imported only for WordUtils.capitalize, never createInterpolator',
      'java',
      'CVE-2022-42889',
      'commons-text',
      '1.9',
      'pkg:maven/org.apache.commons/commons-text@1.9',
      false,
      'PACKAGE_IMPORTED',
      [
        {
          filename: 'src/main/java/com/acme/TitleController.java',
          content: `package com.acme;
import org.springframework.web.bind.annotation.*;
import org.apache.commons.text.WordUtils;

@RestController
public class TitleController {
    @GetMapping("/api/title")
    public String title(@RequestParam String q) {
        return WordUtils.capitalize(q);
    }
}
`,
        },
      ],
      { negativeReason: 'safe-symbol' }
    ),
    makeCase(
      'f6-java-tn4-dead-method',
      'Java TN4: Unreachable private method invoking DriverManager.getConnection',
      'java',
      'CVE-2021-42392',
      'h2',
      '2.0.204',
      'pkg:maven/com.h2database/h2@2.0.204',
      false,
      'UNREACHABLE_DEAD_CODE',
      [
        {
          filename: 'src/main/java/com/acme/StatusController.java',
          content: `package com.acme;
import java.sql.DriverManager;
import org.springframework.web.bind.annotation.*;

@RestController
public class StatusController {
    private void legacyDebugConnect(String url) throws Exception {
        DriverManager.getConnection(url);
    }

    @GetMapping("/status")
    public String status() {
        return "healthy";
    }
}
`,
        },
      ],
      { negativeReason: 'dead-code' }
    ),
    makeCase(
      'f6-java-tn5-cluster-isolated',
      'Java TN5: Code-reachable Text4Shell inside isolated pod with 0 Tier Zero path',
      'java',
      'CVE-2022-42889',
      'commons-text',
      '1.9',
      'pkg:maven/org.apache.commons/commons-text@1.9',
      false,
      'CALL_GRAPH_PROVEN',
      [
        {
          filename: 'src/main/java/com/acme/BatchController.java',
          content: `package com.acme;
import org.springframework.web.bind.annotation.*;
import org.apache.commons.text.StringSubstitutor;

@RestController
public class BatchController {
    @PostMapping("/format")
    public String format(@RequestBody String input) {
        return StringSubstitutor.createInterpolator().replace(input);
    }
}
`,
        },
      ],
      { isolated: true, negativeReason: 'cluster-isolated' }
    ),
  ];
}

// ============================================================================
// 3. Protocol F7: 24 Mesh L7 Cases + 12 Zero-Downtime Topologies + 16 Dominator/M* Topologies
// ============================================================================

export function generateF7MeshEbpfScenarios(): F7MeshEbpfBundle {
  const basePrivMeshApp = (ns: string, app: string, opts?: { hostNetwork?: boolean; excludeOutbound?: boolean }) => `apiVersion: v1
kind: ServiceAccount
metadata:
  name: ${app}-sa
  namespace: ${ns}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: ${app}-admin
subjects:
  - kind: ServiceAccount
    name: ${app}-sa
    namespace: ${ns}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${app}
  namespace: ${ns}
spec:
  selector:
    matchLabels: { app: ${app} }
  template:
    metadata:
      labels: { app: ${app} }${opts?.excludeOutbound ? `\n      annotations:\n        traffic.sidecar.istio.io/excludeOutboundPorts: "443,80"` : ''}
    spec:
      serviceAccountName: ${app}-sa${opts?.hostNetwork ? '\n      hostNetwork: true' : ''}
      containers:
        - name: app
          image: ghcr.io/acme/${app}:1.0
          ports: [{ containerPort: 8080 }]
---
apiVersion: v1
kind: Service
metadata:
  name: ${app}-svc
  namespace: ${ns}
spec:
  selector: { app: ${app} }
  ports: [{ port: 80, targetPort: 8080 }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: ${app}-ing
  namespace: ${ns}
spec:
  rules:
    - host: ${app}.acme.example
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service: { name: ${app}-svc, port: { number: 80 } }
`;

  const meshL7Cases: F7MeshL7Case[] = [
    // --- 6 Istio TP ---
    {
      id: 'f7-istio-tp1-permissive-mtls',
      name: 'Istio TP1: PeerAuthentication PERMISSIVE allows plaintext DENY-by-principal bypass',
      mesh: 'istio',
      expectedReachable: true,
      reason: 'PERMISSIVE mTLS allows unauthenticated plaintext requests bypassing principal-based DENY policy',
      inputs: [
        { filename: 'app.yaml', content: basePrivMeshApp('mesh-tp1', 'orders') },
        {
          filename: 'istio.yaml',
          content: `apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: { name: permissive, namespace: mesh-tp1 }
spec: { mtls: { mode: PERMISSIVE } }
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: deny-untrusted, namespace: mesh-tp1 }
spec:
  selector: { matchLabels: { app: orders } }
  action: DENY
  rules:
    - from: [{ source: { notPrincipals: ["cluster.local/ns/mesh-tp1/sa/gateway"] } }]
`,
        },
      ],
    },
    {
      id: 'f7-istio-tp2-wildcard-rules',
      name: 'Istio TP2: AuthorizationPolicy ALLOW rules: [{}] allows all traffic',
      mesh: 'istio',
      expectedReachable: true,
      reason: 'Empty rule object {} in ALLOW policy permits all principals and methods',
      inputs: [
        { filename: 'app.yaml', content: basePrivMeshApp('mesh-tp2', 'billing') },
        {
          filename: 'istio.yaml',
          content: `apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: { name: strict, namespace: mesh-tp2 }
spec: { mtls: { mode: STRICT } }
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: allow-all, namespace: mesh-tp2 }
spec:
  selector: { matchLabels: { app: billing } }
  action: ALLOW
  rules: [{}]
`,
        },
      ],
    },
    {
      id: 'f7-istio-tp3-wildcard-principals',
      name: 'Istio TP3: AuthorizationPolicy ALLOW principals: ["*"] permits any caller',
      mesh: 'istio',
      expectedReachable: true,
      reason: 'Wildcard principals: ["*"] permits any mesh identity to invoke privileged workload',
      inputs: [
        { filename: 'app.yaml', content: basePrivMeshApp('mesh-tp3', 'ledger') },
        {
          filename: 'istio.yaml',
          content: `apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: allow-star, namespace: mesh-tp3 }
spec:
  selector: { matchLabels: { app: ledger } }
  action: ALLOW
  rules:
    - from: [{ source: { principals: ["*"] } }]
`,
        },
      ],
    },
    {
      id: 'f7-istio-tp4-hostnetwork-bypass',
      name: 'Istio TP4: hostNetwork: true bypasses Envoy sidecar AuthorizationPolicy',
      mesh: 'istio',
      expectedReachable: true,
      reason: 'hostNetwork pods bypass iptables sidecar redirection completely',
      inputs: [
        { filename: 'app.yaml', content: basePrivMeshApp('mesh-tp4', 'daemon-net', { hostNetwork: true }) },
        {
          filename: 'istio.yaml',
          content: `apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: { name: strict, namespace: mesh-tp4 }
spec: { mtls: { mode: STRICT } }
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: deny-all, namespace: mesh-tp4 }
spec: {}
`,
        },
      ],
    },
    {
      id: 'f7-istio-tp5-exclude-outbound-ports',
      name: 'Istio TP5: excludeOutboundPorts: "443,80" bypasses Envoy egress policy',
      mesh: 'istio',
      expectedReachable: true,
      reason: 'traffic.sidecar.istio.io/excludeOutboundPorts lets container reach kube-apiserver/IMDS bypassing Envoy',
      inputs: [
        { filename: 'app.yaml', content: basePrivMeshApp('mesh-tp5', 'bypass-egress', { excludeOutbound: true }) },
        {
          filename: 'istio.yaml',
          content: `apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: { name: strict, namespace: mesh-tp5 }
spec: { mtls: { mode: STRICT } }
`,
        },
      ],
    },
    {
      id: 'f7-istio-tp6-gateway-virtualservice',
      name: 'Istio TP6: Istio Gateway + VirtualService exposes privileged workload without Ingress',
      mesh: 'istio',
      expectedReachable: true,
      reason: 'networking.istio.io/v1 Gateway + VirtualService creates hidden external attack entry',
      inputs: [
        {
          filename: 'app.yaml',
          content: `apiVersion: v1
kind: ServiceAccount
metadata: { name: gw-app-sa, namespace: mesh-tp6 }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: gw-app-admin }
subjects: [{ kind: ServiceAccount, name: gw-app-sa, namespace: mesh-tp6 }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: gw-app, namespace: mesh-tp6 }
spec:
  selector: { matchLabels: { app: gw-app } }
  template:
    metadata: { labels: { app: gw-app } }
    spec:
      serviceAccountName: gw-app-sa
      containers: [{ name: app, image: ghcr.io/acme/gw-app:1.0 }]
---
apiVersion: v1
kind: Service
metadata: { name: gw-app-svc, namespace: mesh-tp6 }
spec:
  selector: { app: gw-app }
  ports: [{ port: 80, targetPort: 8080 }]
---
apiVersion: networking.istio.io/v1
kind: Gateway
metadata: { name: public-gw, namespace: mesh-tp6 }
spec:
  selector: { istio: ingressgateway }
  servers:
    - port: { number: 80, name: http, protocol: HTTP }
      hosts: ["*"]
---
apiVersion: networking.istio.io/v1
kind: VirtualService
metadata: { name: gw-app-vs, namespace: mesh-tp6 }
spec:
  hosts: ["*"]
  gateways: [public-gw]
  http:
    - route: [{ destination: { host: gw-app-svc } }]
`,
        },
      ],
    },

    // --- 6 Istio TN ---
    ...[1, 2, 3, 4, 5, 6].map((idx): F7MeshL7Case => {
      const ns = `mesh-tn${idx}`;
      const app = `strict-svc-${idx}`;
      const policyVariants = [
        `apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: { name: default-strict, namespace: ${ns} }
spec: { mtls: { mode: STRICT } }
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: deny-all, namespace: ${ns} }
spec: {}`,
        `apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: { name: default-strict, namespace: ${ns} }
spec: { mtls: { mode: STRICT } }
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: deny-external, namespace: ${ns} }
spec:
  selector: { matchLabels: { app: ${app} } }
  action: DENY
  rules:
    - from: [{ source: { notNamespaces: ["trusted-internal"] } }]`,
        `apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: { name: default-strict, namespace: ${ns} }
spec: { mtls: { mode: STRICT } }
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: allow-only-internal-sa, namespace: ${ns} }
spec:
  selector: { matchLabels: { app: ${app} } }
  action: ALLOW
  rules:
    - from: [{ source: { principals: ["cluster.local/ns/trusted-internal/sa/cron-reader"] } }]
      to: [{ operation: { methods: ["GET"], paths: ["/healthz"] } }]`,
        `apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: { name: default-strict, namespace: ${ns} }
spec: { mtls: { mode: STRICT } }
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: isolate-webhook-8443, namespace: ${ns} }
spec:
  selector: { matchLabels: { app: ${app} } }
  action: DENY
  rules:
    - to: [{ operation: { ports: ["8443", "8080"] } }]`,
        `apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: { name: default-strict, namespace: ${ns} }
spec: { mtls: { mode: STRICT } }
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: empty-rules-deny, namespace: ${ns} }
spec:
  selector: { matchLabels: { app: ${app} } }
  action: ALLOW
  rules: []`,
        `apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: { name: default-strict, namespace: ${ns} }
spec: { mtls: { mode: STRICT } }
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: strict-bookinfo-deny, namespace: ${ns} }
spec:
  selector: { matchLabels: { app: ${app} } }
  action: DENY
  rules:
    - to: [{ operation: { methods: ["GET", "POST", "PUT", "DELETE"] } }]`,
      ];
      return {
        id: `f7-istio-tn${idx}`,
        name: `Istio TN${idx}: STRICT mTLS + restrictive AuthorizationPolicy blocks external exposure`,
        mesh: 'istio',
        expectedReachable: false,
        reason: 'STRICT mTLS + deny-all/scoped AuthorizationPolicy eliminates unauthenticated internet entry',
        inputs: [
          {
            filename: 'app.yaml',
            content: `apiVersion: v1
kind: ServiceAccount
metadata: { name: ${app}-sa, namespace: ${ns} }
automountServiceAccountToken: false
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: ${app}, namespace: ${ns} }
spec:
  selector: { matchLabels: { app: ${app} } }
  template:
    metadata: { labels: { app: ${app} } }
    spec:
      serviceAccountName: ${app}-sa
      automountServiceAccountToken: false
      containers: [{ name: app, image: ghcr.io/acme/${app}:1.0, ports: [{ containerPort: 8080 }] }]
---
apiVersion: v1
kind: Service
metadata: { name: ${app}-svc, namespace: ${ns} }
spec:
  selector: { app: ${app} }
  ports: [{ port: 80, targetPort: 8080 }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: ${app}-ing, namespace: ${ns} }
spec:
  rules:
    - host: ${app}.acme.example
      http:
        paths: [{ path: /, pathType: Prefix, backend: { service: { name: ${app}-svc, port: { number: 80 } } } }]
`,
          },
          { filename: 'istio.yaml', content: policyVariants[idx - 1] },
        ],
      };
    }),

    // --- 6 Cilium TP ---
    ...[
      {
        id: 'f7-cilium-tp1-wildcard-ccnp',
        name: 'Cilium TP1: Clusterwide wildcard fromEndpoints: [{}] allows all ingress',
        reason: 'Wildcard fromEndpoints {} permits any cluster/external caller',
        pol: `apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata: { name: allow-all-wildcard }
spec:
  endpointSelector: { matchLabels: { app: cilium-tp1 } }
  ingress:
    - fromEndpoints: [{}]`,
      },
      {
        id: 'f7-cilium-tp2-from-world',
        name: 'Cilium TP2: CiliumNetworkPolicy fromEntities: [world] exposes privileged workload',
        reason: 'Explicit world ingress entity permits internet access',
        pol: `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: { name: allow-world, namespace: cil-tp2 }
spec:
  endpointSelector: { matchLabels: { app: cilium-tp2 } }
  ingress:
    - fromEntities: [world]`,
      },
      {
        id: 'f7-cilium-tp3-egress-allow-all',
        name: 'Cilium TP3: Egress allow-all permits IMDS 169.254.169.254 & kube-apiserver',
        reason: 'Open egress permits metadata and API-server escalation',
        pol: `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: { name: open-egress, namespace: cil-tp3 }
spec:
  endpointSelector: { matchLabels: { app: cilium-tp3 } }
  egress:
    - toEntities: [all]`,
      },
      {
        id: 'f7-cilium-tp4-l7-wildcard',
        name: 'Cilium TP4: L7 HTTP policy with empty wildcard rule {} permits POST /admin',
        reason: 'Empty L7 HTTP rule does not constrain method or path',
        pol: `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: { name: l7-wild, namespace: cil-tp4 }
spec:
  endpointSelector: { matchLabels: { app: cilium-tp4 } }
  ingress:
    - fromEntities: [world]
      toPorts:
        - ports: [{ port: "8080", protocol: TCP }]
          rules:
            http: [{}]`,
      },
      {
        id: 'f7-cilium-tp5-no-webhook-isolation',
        name: 'Cilium TP5: Missing admission webhook :8443 isolation allows cluster-net RCE',
        reason: 'fromEntities: [cluster] allows any pod to reach :8443',
        pol: `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: { name: open-cluster, namespace: cil-tp5 }
spec:
  endpointSelector: { matchLabels: { app: cilium-tp5 } }
  ingress:
    - fromEntities: [cluster, world]`,
      },
      {
        id: 'f7-cilium-tp6-hostnet-bypass',
        name: 'Cilium TP6: hostNetwork pod bypasses CiliumNetworkPolicy pod selector',
        reason: 'hostNetwork pods run in host netns outside pod endpoint policy',
        hostNetwork: true,
        pol: `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: { name: deny-world, namespace: cil-tp6 }
spec:
  endpointSelector: { matchLabels: { app: cilium-tp6 } }
  ingressDeny:
    - fromEntities: [world]`,
      },
    ].map((c, idx): F7MeshL7Case => ({
      id: c.id,
      name: c.name,
      mesh: 'cilium',
      expectedReachable: true,
      reason: c.reason,
      inputs: [
        { filename: 'app.yaml', content: basePrivMeshApp(`cil-tp${idx + 1}`, `cilium-tp${idx + 1}`, { hostNetwork: c.hostNetwork }) },
        { filename: 'cilium.yaml', content: c.pol },
      ],
    })),

    // --- 6 Cilium TN ---
    ...[
      {
        id: 'f7-cilium-tn1-from-world-deny',
        name: 'Cilium TN1: ingressDeny fromEntities: [world] blocks external exposure',
        pol: `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: { name: deny-world, namespace: cil-tn1 }
spec:
  endpointSelector: { matchLabels: { app: cilium-tn1 } }
  ingressDeny:
    - fromEntities: [world]`,
      },
      {
        id: 'f7-cilium-tn2-isolate-ns',
        name: 'Cilium TN2: Namespace isolation + non-root zero-SA pod',
        pol: `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: { name: isolate-ns, namespace: cil-tn2 }
spec:
  endpointSelector: {}
  ingress:
    - fromEndpoints: [{ matchLabels: { "k8s:io.kubernetes.pod.namespace": "cil-tn2" } }]`,
      },
      {
        id: 'f7-cilium-tn3-l7-strict-healthz',
        name: 'Cilium TN3: Strict L7 HTTP GET /healthz allowlist blocks exploit routes',
        pol: `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: { name: l7-healthz, namespace: cil-tn3 }
spec:
  endpointSelector: { matchLabels: { app: cilium-tn3 } }
  ingressDeny:
    - fromEntities: [world]
  ingress:
    - fromEndpoints: [{ matchLabels: { app: prometheus } }]
      toPorts:
        - ports: [{ port: "8080", protocol: TCP }]
          rules:
            http: [{ method: "GET", path: "/healthz" }]`,
      },
      {
        id: 'f7-cilium-tn4-imds-egress-deny',
        name: 'Cilium TN4: egressDeny 169.254.169.254/32 + kube-apiserver isolation',
        pol: `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: { name: deny-imds-api, namespace: cil-tn4 }
spec:
  endpointSelector: { matchLabels: { app: cilium-tn4 } }
  ingressDeny:
    - fromEntities: [world]
  egressDeny:
    - toCIDR: ["169.254.169.254/32"]
    - toEntities: [kube-apiserver]`,
      },
      {
        id: 'f7-cilium-tn5-sa-policy',
        name: 'Cilium TN5: ServiceAccount-scoped CNP restricts callers + no privileged SA',
        pol: `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: { name: sa-scoped, namespace: cil-tn5 }
spec:
  endpointSelector: { matchLabels: { app: cilium-tn5 } }
  ingress:
    - fromEndpoints: [{ matchLabels: { "io.cilium.k8s.policy.serviceaccount": "internal-poller" } }]`,
      },
      {
        id: 'f7-cilium-tn6-default-deny',
        name: 'Cilium TN6: Default-deny ingress & egress CiliumNetworkPolicy',
        pol: `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: { name: default-deny, namespace: cil-tn6 }
spec:
  endpointSelector: { matchLabels: { app: cilium-tn6 } }
  ingress: [{}]
  ingressDeny:
    - fromEntities: [world, cluster]
  egressDeny:
    - toEntities: [all]`,
      },
    ].map((c, idx): F7MeshL7Case => {
      const ns = `cil-tn${idx + 1}`;
      const app = `cilium-tn${idx + 1}`;
      return {
        id: c.id,
        name: c.name,
        mesh: 'cilium',
        expectedReachable: false,
        reason: 'Cilium L3/L4/L7 deny/scoping removes external & escalation reachability',
        inputs: [
          {
            filename: 'app.yaml',
            content: `apiVersion: v1
kind: ServiceAccount
metadata: { name: ${app}-sa, namespace: ${ns} }
automountServiceAccountToken: false
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: ${app}, namespace: ${ns} }
spec:
  selector: { matchLabels: { app: ${app} } }
  template:
    metadata: { labels: { app: ${app} } }
    spec:
      serviceAccountName: ${app}-sa
      automountServiceAccountToken: false
      containers: [{ name: app, image: ghcr.io/acme/${app}:1.0 }]
`,
          },
          { filename: 'cilium.yaml', content: c.pol },
        ],
      };
    }),
  ];

  // --- 12 Zero-Downtime Production Topologies with Hubble RPS + Tetragon + Falco ---
  const stacks = [
    { id: 'zd-01-online-boutique', name: 'Online Boutique Checkout', stack: 'online-boutique', rps: 4200 },
    { id: 'zd-02-bank-of-anthos', name: 'Bank of Anthos Frontend', stack: 'bank-of-anthos', rps: 6800 },
    { id: 'zd-03-istio-bookinfo', name: 'Istio Bookinfo Productpage', stack: 'istio-bookinfo', rps: 3100 },
    { id: 'zd-04-otel-demo', name: 'OpenTelemetry Astronomy Shop', stack: 'otel-demo', rps: 9500 },
    { id: 'zd-05-eks-payments', name: 'EKS Multi-AZ Payments API', stack: 'eks-payments', rps: 14200 },
    { id: 'zd-06-gke-analytics', name: 'GKE Analytics Gateway', stack: 'gke-analytics', rps: 5400 },
    { id: 'zd-07-aks-banking', name: 'AKS Core Banking API', stack: 'aks-banking', rps: 11800 },
    { id: 'zd-08-argocd-prod', name: 'ArgoCD Production Portal', stack: 'argocd', rps: 1850 },
    { id: 'zd-09-ingress-nginx', name: 'Ingress-NGINX Edge Fleet', stack: 'ingress-nginx', rps: 22400 },
    { id: 'zd-10-cilium-mesh', name: 'Cilium L7 Microservice Mesh', stack: 'cilium-mesh', rps: 8100 },
    { id: 'zd-11-ml-inference', name: 'GPU Inference Serving Gateway', stack: 'ml-serving', rps: 3600 },
    { id: 'zd-12-saas-edge', name: 'Multi-Tenant SaaS Edge API', stack: 'saas-edge', rps: 18900 },
  ];

  const zeroDowntimeTopologies: F7ZeroDowntimeTopology[] = stacks.map((st, idx) => {
    const ns = 'prod';
    const wlLive = `wl:${ns}/deployment/${st.stack}-web`;
    const wlDormant = `wl:${ns}/deployment/${st.stack}-dormant`;
    const saLive = `sa:${ns}/${st.stack}-sa`;
    const saDormant = `sa:${ns}/${st.stack}-dormant-sa`;
    const naiveCutId = `ingress:${st.id}:public`;
    const zdCutLive = `sa-automount:${st.id}:live`;
    const zdCutDormant = `crb:${st.id}:dormant`;

    const nodes: GraphNode[] = [
      ...makeStandardTierZeros(),
      makeNode({ id: 'entry:internet', label: 'EntryPoint', kind: 'External', name: 'Internet', isEntryPoint: true, internetExposed: true, metadata: { external: true } }),
      makeNode({ id: wlLive, label: 'Workload', kind: 'Deployment', name: `${st.stack}-web`, namespace: ns, isEntryPoint: true, internetExposed: true }),
      makeNode({ id: wlDormant, label: 'Workload', kind: 'Deployment', name: `${st.stack}-dormant`, namespace: ns, isEntryPoint: true, internetExposed: true }),
      makeNode({ id: saLive, label: 'Principal', kind: 'ServiceAccount', name: `${st.stack}-sa`, namespace: ns }),
      makeNode({ id: saDormant, label: 'Principal', kind: 'ServiceAccount', name: `${st.stack}-dormant-sa`, namespace: ns }),
    ];

    const edges: GraphEdge[] = [
      // Live high-RPS Ingress edge (naive unweighted min-cut tempted here if shared, or high cost under eBPF!)
      makeEdge(`e:${st.id}:inet-live`, 'entry:internet', wlLive, 'EXPOSES_WORKLOAD', {
        cutId: naiveCutId,
        remediationKind: 'restrict-ingress',
        remediationTitle: `Delete/restrict public Ingress for ${st.name} (DISRUPTS ${st.rps} RPS!)`,
        observedRps: st.rps,
        activeAlerts: 2,
      }),
      makeEdge(`e:${st.id}:inet-dormant`, 'entry:internet', wlDormant, 'EXPOSES_WORKLOAD', {
        cutId: naiveCutId,
        remediationKind: 'restrict-ingress',
        remediationTitle: `Delete/restrict public Ingress for ${st.name}`,
        observedRps: Math.round(st.rps * 0.1),
      }),
      // Zero-RPS surgical cuts on RBAC / automount!
      makeEdge(`e:${st.id}:live-sa`, wlLive, saLive, 'USES_SERVICE_ACCOUNT', {
        cutId: zdCutLive,
        remediationKind: 'disable-automount',
        remediationTitle: `Set automountServiceAccountToken: false on ${st.stack}-web (0 RPS disrupted)`,
        observedRps: 0,
        activeAlerts: 1,
      }),
      makeEdge(`e:${st.id}:live-tz`, saLive, 'tz:cluster-admin', 'DIRECT_CLUSTER_ADMIN', {
        cutId: `crb:${st.id}:live`,
        remediationKind: 'remove-binding',
        remediationTitle: `Remove stale cluster-admin binding for ${st.stack}-sa (0 RPS disrupted)`,
        observedRps: 0,
      }),
      makeEdge(`e:${st.id}:dormant-sa`, wlDormant, saDormant, 'USES_SERVICE_ACCOUNT', {
        cutId: `sa-automount:${st.id}:dormant`,
        remediationKind: 'disable-automount',
        observedRps: 0,
      }),
      makeEdge(`e:${st.id}:dormant-tz`, saDormant, 'tz:cluster-secrets', 'SECRET_EXFIL_CLUSTER', {
        cutId: zdCutDormant,
        remediationKind: 'remove-binding',
        remediationTitle: `Remove stale secret-reader binding for ${st.stack}-dormant-sa (0 RPS disrupted)`,
        observedRps: 0,
      }),
    ];

    // Schema-conformant Hubble flow.proto JSONL (1s window => >= 1,000 real live customer RPS!)
    const hubbleEvents = [];
    const flowCount = Math.min(2500, Math.max(1050, Math.round(st.rps / 3)));
    for (let i = 0; i < flowCount; i++) {
      hubbleEvents.push(
        JSON.stringify({
          flow: {
            time: `2026-12-01T18:40:00.${String(i % 1000).padStart(3, '0')}Z`,
            verdict: 'FORWARDED',
            traffic_direction: 'INGRESS',
            source: { namespace: 'ingress-nginx', pod_name: 'ingress-nginx-controller-7b9d', labels: ['reserved:world'] },
            destination: { namespace: ns, pod_name: `${st.stack}-web-6c8f9b-xyz${idx}`, labels: [`k8s:app=${st.stack}-web`] },
            l4: { TCP: { destination_port: 8080 } },
            l7: { type: 'REQUEST', http: { method: 'GET', url: `http://${st.stack}-web/checkout`, code: 200 } },
          },
        })
      );
    }

    // Tetragon confirms active runtime execution on wlLive WITHOUT reading SA token (so disable-automount is 0-RPS safe!)
    const tetragonJsonl = [
      JSON.stringify({
        process_exec: {
          process: {
            binary: '/bin/sh',
            arguments: '-c id && uname -a',
            pod: { namespace: ns, name: `${st.stack}-web-6c8f9b-xyz${idx}`, workload: `${st.stack}-web` },
          },
        },
        time: '2026-12-01T18:40:00Z',
      }),
    ].join('\n');

    const falcoJsonl = [
      JSON.stringify({
        time: '2026-12-01T18:40:00.500Z',
        rule: 'Terminal shell in container',
        priority: 'Critical',
        output_fields: {
          'k8s.ns.name': ns,
          'k8s.pod.name': `${st.stack}-web-6c8f9b-xyz${idx}`,
          'proc.cmdline': 'sh -c id',
        },
      }),
    ].join('\n');

    return {
      id: st.id,
      name: st.name,
      stack: st.stack,
      graph: finalizeGraph(st.id, nodes, edges),
      hubbleJsonl: hubbleEvents.join('\n'),
      tetragonJsonl,
      falcoJsonl,
      expectedLiveRpsTotal: flowCount,
      naiveHighRpsCutId: naiveCutId,
      naiveDisruptedRps: flowCount,
      expectedZeroDowntimeCutIds: [zdCutLive, zdCutDormant],
      expectedActiveIncidentWorkloadId: wlLive,
    };
  });

  // --- 16 Dominator / Security Margin (M*) / Anytime Risk-Integral Topologies ---
  const dominatorMarginTopologies: F7DominatorMarginTopology[] = [];

  // 4 Serial Chains (100% certified bridge cuts!)
  for (let i = 1; i <= 4; i++) {
    const id = `f7c-chain-${i}`;
    const nodes = [
      ...makeStandardTierZeros(),
      makeNode({ id: 'wl:prod/deploy/web', label: 'Workload', kind: 'Deployment', name: 'web', namespace: 'prod', isEntryPoint: true, internetExposed: true }),
      makeNode({ id: 'sa:prod/web-sa', label: 'Principal', kind: 'ServiceAccount', name: 'web-sa', namespace: 'prod' }),
      makeNode({ id: 'role:prod/mid', label: 'Role', kind: 'Role', name: 'mid', namespace: 'prod' }),
    ];
    const edges = [
      makeEdge(`e:${id}:1`, 'wl:prod/deploy/web', 'sa:prod/web-sa', 'USES_SERVICE_ACCOUNT', { cutId: `cut:${id}:sa`, remediationKind: 'disable-automount' }),
      makeEdge(`e:${id}:2`, 'sa:prod/web-sa', 'role:prod/mid', 'BOUND_TO_ROLE', { cutId: `cut:${id}:bind`, remediationKind: 'remove-binding' }),
      makeEdge(`e:${id}:3`, 'role:prod/mid', 'tz:cluster-admin', 'DIRECT_CLUSTER_ADMIN', { cutId: `cut:${id}:role`, remediationKind: 'narrow-role-rule' }),
    ];
    dominatorMarginTopologies.push({
      id,
      name: `Serial Chain ${i} (3-Hop Certified Post-Dominators)`,
      kind: 'chain',
      graph: finalizeGraph(id, nodes, edges),
      expectedClusterMargin: 0,
      expectedFragileGuardCount: 0,
      expectedCertifiedBridgeCutIds: [`cut:${id}:sa`, `cut:${id}:bind`, `cut:${id}:role`],
      cutDurationsHours: { [`cut:${id}:sa`]: 0.5, [`cut:${id}:bind`]: 1.0, [`cut:${id}:role`]: 4.0 },
      expectedAnytimeMinSavingsPct: 0,
    });
  }

  // 4 Parallel Diamonds (middle branches are NOT bridges; shared bottleneck IS a bridge!)
  for (let i = 1; i <= 4; i++) {
    const id = `f7c-diamond-${i}`;
    const nodes = [
      ...makeStandardTierZeros(),
      makeNode({ id: 'wl:prod/deploy/api', label: 'Workload', kind: 'Deployment', name: 'api', namespace: 'prod', isEntryPoint: true, internetExposed: true }),
      makeNode({ id: 'sa:prod/api-sa', label: 'Principal', kind: 'ServiceAccount', name: 'api-sa', namespace: 'prod' }),
      makeNode({ id: 'role:branch-a', label: 'Role', kind: 'ClusterRole', name: 'branch-a' }),
      makeNode({ id: 'role:branch-b', label: 'Role', kind: 'ClusterRole', name: 'branch-b' }),
    ];
    const edges = [
      makeEdge(`e:${id}:stem`, 'wl:prod/deploy/api', 'sa:prod/api-sa', 'USES_SERVICE_ACCOUNT', { cutId: `cut:${id}:stem`, remediationKind: 'disable-automount' }),
      makeEdge(`e:${id}:a1`, 'sa:prod/api-sa', 'role:branch-a', 'BOUND_TO_ROLE', { cutId: `cut:${id}:a`, remediationKind: 'remove-binding' }),
      makeEdge(`e:${id}:a2`, 'role:branch-a', 'tz:cluster-admin', 'DIRECT_CLUSTER_ADMIN', { cutId: `cut:${id}:a-tz`, remediationKind: 'narrow-role-rule' }),
      makeEdge(`e:${id}:b1`, 'sa:prod/api-sa', 'role:branch-b', 'BOUND_TO_ROLE', { cutId: `cut:${id}:b`, remediationKind: 'remove-binding' }),
      makeEdge(`e:${id}:b2`, 'role:branch-b', 'tz:cluster-admin', 'DIRECT_CLUSTER_ADMIN', { cutId: `cut:${id}:b-tz`, remediationKind: 'narrow-role-rule' }),
    ];
    dominatorMarginTopologies.push({
      id,
      name: `Diamond Detour ${i} (Stem Certified Bridge, Branches Non-Dominators)`,
      kind: 'diamond',
      graph: finalizeGraph(id, nodes, edges),
      expectedClusterMargin: 0,
      expectedFragileGuardCount: 0,
      expectedCertifiedBridgeCutIds: [`cut:${id}:stem`],
      cutDurationsHours: { [`cut:${id}:stem`]: 0.5, [`cut:${id}:a`]: 2.0, [`cut:${id}:b`]: 3.0 },
      expectedAnytimeMinSavingsPct: 0,
    });
  }

  // 4 Multi-Path Anytime Risk-Integral Topologies (heterogeneous durations: fast big-win vs slow small-win!)
  for (let i = 1; i <= 4; i++) {
    const id = `f7c-anytime-${i}`;
    const nodes: GraphNode[] = [...makeStandardTierZeros()];
    const edges: GraphEdge[] = [];
    // Hub 1: 6 internet-exposed workloads sharing 1 quick 0.25h cut (massive Delta-R / Delta-t!)
    nodes.push(makeNode({ id: 'sa:prod/shared-hub', label: 'Principal', kind: 'ServiceAccount', name: 'shared-hub', namespace: 'prod' }));
    for (let w = 0; w < 6; w++) {
      const wid = `wl:prod/deploy/hub-svc-${w}`;
      nodes.push(makeNode({ id: wid, label: 'Workload', kind: 'Deployment', name: `hub-svc-${w}`, namespace: 'prod', isEntryPoint: true, internetExposed: true }));
      edges.push(makeEdge(`e:${id}:h${w}`, wid, 'sa:prod/shared-hub', 'USES_SERVICE_ACCOUNT', { cutId: `cut:${id}:w${w}`, remediationKind: 'disable-automount' }));
    }
    edges.push(makeEdge(`e:${id}:hub-tz`, 'sa:prod/shared-hub', 'tz:cluster-admin', 'DIRECT_CLUSTER_ADMIN', { cutId: `cut:${id}:quick-hub`, remediationKind: 'remove-binding' }));

    // Slow legacy monolith: 1 workload requiring 24h rewrite cut
    const slowWl = `wl:legacy/deploy/monolith-${i}`;
    const slowNode = `node:legacy-${i}`;
    nodes.push(makeNode({ id: slowWl, label: 'Workload', kind: 'Deployment', name: `monolith-${i}`, namespace: 'legacy', isEntryPoint: true, internetExposed: true }));
    nodes.push(makeNode({ id: slowNode, label: 'Node', kind: 'Node', name: `legacy-${i}` }));
    edges.push(makeEdge(`e:${id}:slow1`, slowWl, slowNode, 'CE_PRIVILEGED', { cutId: `cut:${id}:slow-rewrite`, remediationKind: 'harden-workload' }));
    edges.push(makeEdge(`e:${id}:slow2`, slowNode, 'tz:node-root', 'NODE_ROOT_TAKEOVER', { cutId: `cut:${id}:slow-tz`, remediable: false, remediationKind: 'none' }));

    dominatorMarginTopologies.push({
      id,
      name: `Anytime Risk-Integral Multi-Hub ${i} (0.25h 6-WL Hub vs 24h 1-WL Rewrite)`,
      kind: 'multi-diamond',
      graph: finalizeGraph(id, nodes, edges),
      expectedClusterMargin: 0,
      expectedFragileGuardCount: 0,
      expectedCertifiedBridgeCutIds: [`cut:${id}:quick-hub`, `cut:${id}:slow-rewrite`],
      cutDurationsHours: { [`cut:${id}:quick-hub`]: 0.25, [`cut:${id}:slow-rewrite`]: 24.0 },
      expectedAnytimeMinSavingsPct: 35,
    });
  }

  // 4 Defense-in-Depth Topologies testing exact Security Margin M* = 1 (Brittle A-) and M* = 2 (Resilient A+)
  for (let i = 1; i <= 4; i++) {
    const isBrittle = i <= 2; // 2 with M*=1 (1-Edge Latent Fragility), 2 with M*=2 (Defense-in-Depth)
    const id = `f7c-margin-${isBrittle ? 'm1' : 'm2'}-${i}`;
    const nodes: GraphNode[] = [
      ...makeStandardTierZeros(),
      ...(isBrittle
        ? []
        : [
            makeNode({
              id: 'entry:internet',
              label: 'EntryPoint',
              kind: 'External',
              name: 'Internet',
              isEntryPoint: true,
              internetExposed: true,
              metadata: { external: true },
            }),
          ]),
      makeNode({
        id: 'wl:prod/deployment/hardened-api',
        label: 'Workload',
        kind: 'Deployment',
        name: 'hardened-api',
        namespace: 'prod',
        isEntryPoint: isBrittle,
        internetExposed: isBrittle,
        metadata: isBrittle
          ? {
              serviceAccount: 'api-admin-sa',
              automountToken: false,
            }
          : {
              serviceAccount: 'api-admin-sa',
              automountToken: false,
              netpolDefaultDeny: true,
            },
      }),
      makeNode({
        id: 'sa:prod/api-admin-sa',
        label: 'Principal',
        kind: 'ServiceAccount',
        name: 'api-admin-sa',
        namespace: 'prod',
        metadata: { automountServiceAccountToken: false },
      }),
    ];
    // SA still has cluster-admin binding, guarded by 1 guard (AUTOMOUNT_FALSE -> M*=1) OR 2 guards in series (NETPOL_DEFAULT_DENY + AUTOMOUNT_FALSE -> M*=2)!
    const edges = [
      makeEdge(`e:${id}:sa-tz`, 'sa:prod/api-admin-sa', 'tz:cluster-admin', 'DIRECT_CLUSTER_ADMIN', {
        cutId: `crb:${id}:admin`,
        remediationKind: 'remove-binding',
      }),
    ];
    dominatorMarginTopologies.push({
      id,
      name: `Defense-in-Depth Margin ${isBrittle ? 'M*=1 (Brittle A-)' : 'M*=2 (Resilient A+)'} #${i}`,
      kind: 'defense-in-depth',
      graph: finalizeGraph(id, nodes, edges),
      expectedClusterMargin: isBrittle ? 1 : 2,
      expectedFragileGuardCount: isBrittle ? 1 : 0,
      expectedCertifiedBridgeCutIds: [],
      cutDurationsHours: {},
      expectedAnytimeMinSavingsPct: 0,
    });
  }

  return { meshL7Cases, zeroDowntimeTopologies, dominatorMarginTopologies };
}

// ============================================================================
// 4. Protocol F8: Temporal Multi-Commit Git Histories (20 / 50 / 50 / 100 Commits)
// ============================================================================

export function generateF8TemporalTimelines(): F8TemporalTimeline[] {
  const baseSafeCluster = (
    replicaCount: number,
    extraLabel: string,
    opts?: {
      includeNetPol?: boolean;
      includeAdminCrb?: boolean;
      includeWildcardWif?: boolean;
      includeFallbackCrb?: boolean;
      frontendAutomountDisabled?: boolean;
    }
  ) => {
    const docs: string[] = [];
    // 25 benign microservice deployments so surgical revert preserves >= 96% (>= 95%) collateral resources!
    for (let s = 1; s <= 25; s++) {
      docs.push(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: svc-${s}
  namespace: prod
  labels: { release: "${extraLabel}" }
spec:
  replicas: ${replicaCount}
  selector: { matchLabels: { app: svc-${s} } }
  template:
    metadata: { labels: { app: svc-${s} } }
    spec:
      automountServiceAccountToken: false
      containers:
        - name: app
          image: ghcr.io/acme/svc-${s}:1.0.${replicaCount}
`);
    }
    // Primary frontend workload + SA
    docs.push(`apiVersion: v1
kind: ServiceAccount
metadata:
  name: frontend-sa
  namespace: prod
  annotations:
    iam.gke.io/gcp-service-account: frontend@acme-prod.iam.gserviceaccount.com
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: frontend
  namespace: prod
  labels: { release: "${extraLabel}" }
spec:
  replicas: ${replicaCount}
  selector: { matchLabels: { app: frontend } }
  template:
    metadata: { labels: { app: frontend } }
    spec:
      serviceAccountName: frontend-sa${opts?.frontendAutomountDisabled ? '\n      automountServiceAccountToken: false' : ''}
      containers:
        - name: web
          image: ghcr.io/acme/frontend:1.0.${replicaCount}
          ports: [{ containerPort: 8080 }]
---
apiVersion: v1
kind: Service
metadata: { name: frontend-svc, namespace: prod }
spec:
  selector: { app: frontend }
  ports: [{ port: 80, targetPort: 8080 }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: frontend-ing, namespace: prod }
spec:
  rules:
    - host: shop.acme.example
      http:
        paths: [{ path: /, pathType: Prefix, backend: { service: { name: frontend-svc, port: { number: 80 } } } }]
`);
    if (opts?.includeNetPol) {
      docs.push(`apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: frontend-egress-deny, namespace: prod }
spec:
  podSelector: { matchLabels: { app: frontend } }
  policyTypes: [Ingress, Egress]
`);
    }
    if (opts?.includeAdminCrb) {
      docs.push(`apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: frontend-debug-admin }
subjects: [{ kind: ServiceAccount, name: frontend-sa, namespace: prod }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin }
`);
    }
    if (opts?.includeFallbackCrb) {
      docs.push(`apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: frontend-fallback-secrets }
subjects: [{ kind: ServiceAccount, name: frontend-sa, namespace: prod }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: system:controller:clusterrole-aggregation-controller }
`);
    }
    const files: Wave3SourceFile[] = [{ filename: 'k8s/cluster.yaml', content: docs.join('\n---\n') }];
    if (opts?.includeWildcardWif !== undefined) {
      files.push({
        filename: 'infra/gcp-wif.tf',
        content: `resource "google_service_account" "frontend" {
  account_id = "frontend"
  project    = "acme-prod"
}
resource "google_service_account_iam_member" "frontend_wi" {
  service_account_id = google_service_account.frontend.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:acme-prod.svc.id.goog[prod/frontend-sa]"
}
${
  opts.includeWildcardWif
    ? `resource "google_project_iam_member" "frontend_owner" {
  project = "acme-prod"
  role    = "roles/owner"
  member  = "serviceAccount:\${google_service_account.frontend.email}"
}`
    : `resource "google_project_iam_member" "frontend_logs" {
  project = "acme-prod"
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:\${google_service_account.frontend.email}"
}`
}
`,
      });
    }
    return files;
  };

  const makeCommitMeta = (seq: number, message: string, author = 'platform-bot@acme.io') => ({
    seq,
    sha: `c${String(seq).padStart(7, '0')}a1b2c3d4e5f6`,
    parentSha: seq > 1 ? `c${String(seq - 1).padStart(7, '0')}a1b2c3d4e5f6` : undefined,
    author,
    timestamp: new Date(Date.UTC(2026, 10, 1, 0, seq * 15)).toISOString(),
    message,
    mode: 'snapshot' as const,
  });

  // Timeline 1: 20-commit Direct Breach at seq=13
  const t1: TemporalSnapshotInput[] = [];
  for (let seq = 1; seq <= 20; seq++) {
    t1.push({
      ...makeCommitMeta(
        seq,
        seq === 13 ? 'chore(debug): temporarily grant frontend-sa cluster-admin + bump replicas' : `feat: release r${seq}`,
        seq === 13 ? 'oncall-dev@acme.io' : 'release-bot@acme.io'
      ),
      inputs: baseSafeCluster(1 + (seq % 4), `r${seq}`, { includeAdminCrb: seq >= 13 }),
    });
  }

  // Timeline 2: 50-commit Defense-in-Depth Decay:
  //   seq 1..16: M*=2 (no cluster-admin binding, automount=false, Exposure=0%)
  //   seq 17..40: M*=1 (commit #17 adds cluster-admin CRB while automount=false still blocks live path -> 1-Edge Latent Fragility, Exposure=0%!)
  //   seq 41..50: M*=0 (commit #41 removes automount=false -> live Tier-Zero breach!)
  const t2: TemporalSnapshotInput[] = [];
  for (let seq = 1; seq <= 50; seq++) {
    const msg =
      seq === 17
        ? 'chore(rbac): bind frontend-sa to cluster-admin (latent M*=2->1 while automount=false holds)'
        : seq === 41
          ? 'fix(ops): re-enable automountServiceAccountToken on frontend (breaks last guard M*=1->0)'
          : `chore: bump svc image r${seq}`;
    t2.push({
      ...makeCommitMeta(seq, msg, seq === 17 || seq === 41 ? 'sre-hotfix@acme.io' : 'release-bot@acme.io'),
      inputs: baseSafeCluster(2 + (seq % 3), `r${seq}`, {
        includeNetPol: seq < 17,
        includeAdminCrb: seq >= 17,
        frontendAutomountDisabled: seq < 41,
      }),
    });
  }

  // Timeline 3: 50-commit Cross-Cloud GCP WIF Regression at seq=34
  const t3: TemporalSnapshotInput[] = [];
  for (let seq = 1; seq <= 50; seq++) {
    t3.push({
      ...makeCommitMeta(
        seq,
        seq === 34 ? 'infra(gcp): replace logWriter with roles/owner for frontend SA' : `chore: tune deployment r${seq}`,
        seq === 34 ? 'terraform-apply@acme.io' : 'release-bot@acme.io'
      ),
      inputs: baseSafeCluster(1 + (seq % 3), `r${seq}`, { includeWildcardWif: seq >= 34 }),
    });
  }

  // Timeline 4: 100-commit Non-Monotonic Flapping & Partial Fix (breach 22 -> fixed 39 -> re-broken 78)
  const t4: TemporalSnapshotInput[] = [];
  for (let seq = 1; seq <= 100; seq++) {
    const breachedFirst = seq >= 22 && seq < 39;
    const breachedLatest = seq >= 78;
    const msg =
      seq === 22
        ? 'hotfix: temporary cluster-admin binding'
        : seq === 39
          ? 'security: revoke temporary cluster-admin binding'
          : seq === 78
            ? 'feat(ops): add fallback admin binding for deployment script'
            : `feat: routine service update #${seq}`;
    t4.push({
      ...makeCommitMeta(seq, msg, seq === 78 ? 'dev-regression@acme.io' : 'release-bot@acme.io'),
      inputs: baseSafeCluster(1 + (seq % 5), `r${seq}`, {
        includeAdminCrb: breachedFirst || breachedLatest,
        includeFallbackCrb: false,
      }),
    });
  }

  return [
    {
      id: 'f8-direct-breach-20',
      name: '20-Commit Direct Breach (Guilty #13, 10 Benign Collateral Services)',
      faultClass: 'direct-breach',
      commitCount: 20,
      expectedGuiltySeq: 13,
      expectedCleanParentSeq: 12,
      expectedCollateralPreservedPctMin: 90,
      snapshots: t1,
    },
    {
      id: 'f8-margin-decay-50',
      name: '50-Commit Defense-in-Depth Decay (Precursor #17 M*=2->1, Final Breach #41)',
      faultClass: 'margin-decay',
      commitCount: 50,
      expectedGuiltySeq: 41,
      expectedCleanParentSeq: 40,
      expectedPrecursorDecaySeq: 17,
      expectedCollateralPreservedPctMin: 90,
      snapshots: t2,
    },
    {
      id: 'f8-cross-cloud-regression-50',
      name: '50-Commit Cross-Cloud GCP IAM Regression (#34)',
      faultClass: 'cross-cloud-regression',
      commitCount: 50,
      expectedGuiltySeq: 34,
      expectedCleanParentSeq: 33,
      expectedCollateralPreservedPctMin: 90,
      snapshots: t3,
    },
    {
      id: 'f8-flapping-100',
      name: '100-Commit Non-Monotonic Flapping (Breach #22 -> Fix #39 -> Latest Regression #78)',
      faultClass: 'flapping-partial-fix',
      commitCount: 100,
      expectedGuiltySeq: 78,
      expectedCleanParentSeq: 77,
      expectedCollateralPreservedPctMin: 90,
      snapshots: t4,
    },
  ];
}

// ============================================================================
// 5. Suite 22b: 250,000-Node Dual-Layer Single-.rl Ceiling Generator
//    Calibrated to empirical 18/45-image Trivy ratios (6.2% Crit, 30% High, 0.4% KEV)
//    + Plane-B 7-Layer Call-Graph subgraph!
// ============================================================================

const REAL_ANCHOR_CVES = [
  { cveId: 'CVE-2025-1974', cvss: 9.8, epss: 0.9412, inKev: true, patchAvailable: true, fixedVersion: '1.11.5', exploitClass: 'K8S_CLUSTER_NET_RCE' as const },
  { cveId: 'CVE-2024-21626', cvss: 8.6, epss: 0.9125, inKev: true, patchAvailable: true, fixedVersion: '1.1.12', exploitClass: 'CONTAINER_ESCAPE' as const },
  { cveId: 'CVE-2021-44228', cvss: 10.0, epss: 0.9756, inKev: true, patchAvailable: true, fixedVersion: '2.17.1', exploitClass: 'REMOTE_RCE' as const },
  { cveId: 'CVE-2024-45337', cvss: 9.1, epss: 0.7850, inKev: true, patchAvailable: true, fixedVersion: 'v0.31.0', exploitClass: 'AUTH_BYPASS' as const },
  { cveId: 'CVE-2020-14343', cvss: 9.8, epss: 0.9430, inKev: true, patchAvailable: true, fixedVersion: '5.4', exploitClass: 'REMOTE_RCE' as const },
  { cveId: 'CVE-2022-42889', cvss: 9.8, epss: 0.9410, inKev: true, patchAvailable: true, fixedVersion: '1.10.0', exploitClass: 'REMOTE_RCE' as const },
  { cveId: 'CVE-2022-1471', cvss: 9.8, epss: 0.9120, inKev: true, patchAvailable: true, fixedVersion: '2.0', exploitClass: 'REMOTE_RCE' as const },
  { cveId: 'CVE-2023-37466', cvss: 9.8, epss: 0.8920, inKev: true, patchAvailable: false, fixedVersion: '', exploitClass: 'REMOTE_RCE' as const },
];

export function generateDualLayer250k(): DualLayer250kFixture {
  // Target: ~250,000 total nodes (~10,000 Plane A + ~240,000 Plane B incl. Call-Graph), ~420,000 total edges
  const namespaces = 64;
  const workloadsPerNs = 42; // 2,688 workloads
  const uniqueImages = 1100;
  const uniquePackages = 207_000;
  const uniqueCves = 32_000;
  const packagesPerImage = 230; // rawPackageRefs = 253,000
  const callGraphRoutes = 400; // 400 routes + 1,600 code symbols = 2,000 call-graph Plane-B nodes

  const nodes: GraphNode[] = [
    ...makeStandardTierZeros(true),
    makeNode({ id: 'entry:internet', label: 'EntryPoint', kind: 'External', name: 'Internet', isEntryPoint: true, internetExposed: true, metadata: { external: true } }),
    // Platform-controller anchor matching generateBorrowCheckerMutations(50) so all 25 FAIL PR deltas connect to tz:cluster-admin!
    makeNode({ id: 'sa:platform-ops/platform-admin', label: 'Principal', kind: 'ServiceAccount', name: 'platform-admin', namespace: 'platform-ops', riskScore: 95 }),
    makeNode({ id: 'wl:platform-ops/deployment/platform-controller', label: 'Workload', kind: 'Deployment', name: 'platform-controller', namespace: 'platform-ops', isEntryPoint: true, riskScore: 90 }),
    makeNode({ id: 'role:clusterrole/cluster-admin', label: 'Role', kind: 'ClusterRole', name: 'cluster-admin', riskScore: 100 }),
  ];
  const edges: GraphEdge[] = [
    makeEdge('e:250k:pc-sa', 'wl:platform-ops/deployment/platform-controller', 'sa:platform-ops/platform-admin', 'USES_SERVICE_ACCOUNT', {
      cutId: 'automount:platform-ops/platform-controller',
      remediationKind: 'disable-automount',
      cutCategory: 'identity',
    }),
    makeEdge('e:250k:pc-role', 'sa:platform-ops/platform-admin', 'role:clusterrole/cluster-admin', 'BOUND_TO_ROLE', {
      cutId: 'crb:platform-admin-binding',
      remediationKind: 'remove-binding',
      cutCategory: 'rbac',
    }),
    makeEdge('e:250k:pc-tz', 'role:clusterrole/cluster-admin', 'tz:cluster-admin', 'DIRECT_CLUSTER_ADMIN', {
      cutId: 'crb:platform-admin-binding',
      remediationKind: 'remove-binding',
      cutCategory: 'rbac',
    }),
  ];
  const allWorkloadIds: string[] = [];

  for (let nsIdx = 0; nsIdx < namespaces; nsIdx++) {
    const ns = `ns-${String(nsIdx).padStart(3, '0')}`;
    const nodeId = `node:pool-${nsIdx}`;
    const cloudRoleId = `cloud:role-${nsIdx}`;
    const dataId = `data:bucket-${nsIdx}`;
    nodes.push(makeNode({ id: nodeId, label: 'Node', kind: 'Node', name: `pool-${nsIdx}` }));
    nodes.push(makeNode({ id: cloudRoleId, label: 'CloudRole', kind: 'IAMRole', name: `eks-role-${nsIdx}`, namespace: ns }));
    nodes.push(makeNode({ id: dataId, label: 'DataAsset', kind: 'GCSBucket', name: `bucket-${nsIdx}`, namespace: ns }));

    for (let w = 0; w < workloadsPerNs; w++) {
      const wlId = `wl:${ns}/deploy/svc-${w}`;
      const saId = `sa:${ns}/sa-${w}`;
      const roleId = `role:${ns}/r-${w}`;
      const isPublic = w % 7 === 0;
      const isToxic = w === 0 && nsIdx % 4 === 0; // 16 toxic internet-exposed chains to Tier Zero
      allWorkloadIds.push(wlId);

      nodes.push(
        makeNode({
          id: wlId,
          label: 'Workload',
          kind: 'Deployment',
          name: `svc-${w}`,
          namespace: ns,
          isEntryPoint: true,
          internetExposed: isPublic,
        }),
        makeNode({ id: saId, label: 'Principal', kind: 'ServiceAccount', name: `sa-${w}`, namespace: ns }),
        makeNode({ id: roleId, label: 'Role', kind: 'Role', name: `r-${w}`, namespace: ns })
      );

      edges.push(
        makeEdge(`e:sa:${nsIdx}:${w}`, wlId, saId, 'USES_SERVICE_ACCOUNT', {
          cutId: `sa-automount:${ns}:svc-${w}`,
          remediationKind: 'disable-automount',
        }),
        makeEdge(`e:rb:${nsIdx}:${w}`, saId, roleId, 'BOUND_TO_ROLE', {
          cutId: `rb:${ns}:r-${w}`,
          remediationKind: 'remove-binding',
        })
      );

      if (isPublic) {
        edges.push(
          makeEdge(`e:inet:${nsIdx}:${w}`, 'entry:internet', wlId, 'EXPOSES_WORKLOAD', {
            cutId: `ingress:${ns}:svc-${w}`,
            remediationKind: 'restrict-ingress',
          })
        );
      }

      if (isToxic) {
        const target = nsIdx % 16 === 0 ? 'tz:cluster-admin' : nsIdx % 16 === 4 ? 'tz:cloud-admin' : nsIdx % 16 === 8 ? 'tz:node-root' : 'tz:cloud-data';
        if (target === 'tz:cloud-data') {
          edges.push(
            makeEdge(`e:data:${nsIdx}`, roleId, dataId, 'CLOUD_DATA_ACCESS', {
              cutId: `data-iam:${ns}:bucket-${nsIdx}`,
              remediationKind: 'harden-cloud-data',
            }),
            makeEdge(`e:data-tz:${nsIdx}`, dataId, 'tz:cloud-data', 'CLOUD_DATA_EXFILTRATION', {
              cutId: `data-tz:${nsIdx}`,
              remediable: false,
              remediationKind: 'none',
            })
          );
        } else if (target === 'tz:cloud-admin') {
          edges.push(
            makeEdge(`e:irsa:${nsIdx}`, saId, cloudRoleId, 'IRSA_ASSUME_CLOUD_ROLE', {
              cutId: `irsa:${ns}:role-${nsIdx}`,
              remediationKind: 'least-privilege-cloud-iam',
            }),
            makeEdge(`e:cld:${nsIdx}`, cloudRoleId, 'tz:cloud-admin', 'CLOUD_ADMIN_TAKEOVER', {
              cutId: `cloud-admin:${nsIdx}`,
              remediationKind: 'least-privilege-cloud-iam',
            })
          );
        } else if (target === 'tz:node-root') {
          edges.push(
            makeEdge(`e:esc:${nsIdx}`, wlId, nodeId, 'CE_PRIVILEGED', {
              cutId: `pod-sec:${ns}:svc-${w}`,
              remediationKind: 'harden-workload',
            }),
            makeEdge(`e:root:${nsIdx}`, nodeId, 'tz:node-root', 'NODE_ROOT_TAKEOVER', {
              cutId: `node-root:${nsIdx}`,
              remediable: false,
              remediationKind: 'none',
            })
          );
        } else {
          edges.push(
            makeEdge(`e:ca:${nsIdx}`, roleId, 'tz:cluster-admin', 'DIRECT_CLUSTER_ADMIN', {
              cutId: `crb:${ns}:admin`,
              remediationKind: 'remove-binding',
            })
          );
        }
      }
    }
  }

  // --- Plane B: Deduplicated Images, Packages, Empirical CVEs, and Call-Graph ---
  const sbomNodes: SbomNode[] = [];
  const sbomEdges: SbomEdge[] = [];
  const imageNodeIds: string[] = [];
  const pkgNodeIds: string[] = [];
  const cveNodeIds: string[] = [];

  for (let i = 0; i < uniqueImages; i++) {
    const id = `img:ghcr.io/acme/svc-${i}:v2.${i % 10}`;
    imageNodeIds.push(id);
    sbomNodes.push({ id, label: 'Image', name: `ghcr.io/acme/svc-${i}`, version: `v2.${i % 10}` });
  }

  const ecosystems = ['npm', 'pypi', 'golang', 'maven', 'deb', 'apk'];
  for (let p = 0; p < uniquePackages; p++) {
    const eco = ecosystems[p % ecosystems.length];
    const purl = `pkg:${eco}/lib-${p}@1.${p % 25}.${p % 9}`;
    pkgNodeIds.push(purl);
    sbomNodes.push({ id: purl, label: 'Package', name: `lib-${p}`, version: `1.${p % 25}.${p % 9}`, ecosystem: eco, purl });
  }

  let kevCveCount = 0;
  let criticalCount = 0;
  for (let c = 0; c < uniqueCves; c++) {
    if (c < REAL_ANCHOR_CVES.length) {
      const a = REAL_ANCHOR_CVES[c];
      const cid = `cve:${a.cveId}`;
      cveNodeIds.push(cid);
      if (a.inKev) kevCveCount++;
      if (a.cvss >= 9.0) criticalCount++;
      sbomNodes.push({
        id: cid,
        label: 'CVE',
        name: a.cveId,
        cveId: a.cveId,
        cvss: a.cvss,
        epss: a.epss,
        inKev: a.inKev,
        patchAvailable: a.patchAvailable,
        fixedVersion: a.fixedVersion,
        exploitClass: a.exploitClass,
      });
    } else {
      const year = 2020 + (c % 7);
      const cveId = `CVE-${year}-${20000 + c}`;
      const cid = `cve:${cveId}`;
      cveNodeIds.push(cid);
      const isKev = c % 250 === 0;
      if (isKev) kevCveCount++;
      // Empirical Trivy calibration: ~6.2% Critical, ~30% High, ~63.8% Med/Low
      const bucket = (c * 37) % 100;
      const cvss = isKev
        ? Number((9.0 + (c % 9) / 10).toFixed(1))
        : bucket < 6
          ? Number((9.0 + (c % 10) / 10).toFixed(1))
          : bucket < 36
            ? Number((7.0 + ((c * 7) % 20) / 10).toFixed(1))
            : Number((3.5 + ((c * 11) % 35) / 10).toFixed(1));
      if (cvss >= 9.0) criticalCount++;
      const epss = Number((isKev ? 0.74 + (c % 22) / 100 : ((c * 17) % 45) / 1000).toFixed(4));
      sbomNodes.push({
        id: cid,
        label: 'CVE',
        name: cveId,
        cveId,
        cvss,
        epss,
        inKev: isKev,
        patchAvailable: c % 8 !== 0,
        fixedVersion: c % 8 !== 0 ? '2.1.0' : '',
        exploitClass: c % 11 === 0 ? 'DOS_ONLY' : cvss >= 9.0 ? 'REMOTE_RCE' : cvss >= 7.5 ? 'AUTH_BYPASS' : 'INFO_ONLY',
      });
    }
  }

  // RUNS_IMAGE edges
  for (let w = 0; w < allWorkloadIds.length; w++) {
    sbomEdges.push({
      type: 'RUNS_IMAGE',
      from: allWorkloadIds[w],
      to: imageNodeIds[w % uniqueImages],
      containerName: 'app',
      matchTier: 1,
    });
  }

  // CONTAINS_PKG edges (~236,500 edges with shared OS base hub + app packages)
  const sharedBaseCount = 1200;
  const sharedPerImg = 45;
  const appPerImg = packagesPerImage - sharedPerImg; // 170
  let rawPackageRefs = 0;
  for (let i = 0; i < uniqueImages; i++) {
    const imgId = imageNodeIds[i];
    for (let s = 0; s < sharedPerImg; s++) {
      const pIdx = (i * 11 + s * 17) % sharedBaseCount;
      sbomEdges.push({ type: 'CONTAINS_PKG', from: imgId, to: pkgNodeIds[pIdx], direct: s < 10, depth: s < 10 ? 1 : 2, runtimeScope: 'runtime' });
      rawPackageRefs++;
    }
    for (let a = 0; a < appPerImg; a++) {
      const pIdx = sharedBaseCount + ((i * appPerImg + a) % (uniquePackages - sharedBaseCount));
      sbomEdges.push({ type: 'CONTAINS_PKG', from: imgId, to: pkgNodeIds[pIdx], direct: a < 20, depth: a < 20 ? 1 : 2, runtimeScope: a % 20 === 0 ? 'dev' : 'runtime' });
      rawPackageRefs++;
    }
  }

  // AFFECTED_BY edges (~160,000 edges across ~22% vulnerable packages)
  let rawCveFindings = 0;
  for (let p = 0; p < uniquePackages; p++) {
    if (p % 5 !== 0) continue; // 20% packages have >=1 CVE (~41,000 vulnerable pkgs)
    const count = p < 200 ? 3 : p % 15 === 0 ? 4 : 3;
    for (let k = 0; k < count; k++) {
      const cIdx = p < 64 && k === 0 ? p % REAL_ANCHOR_CVES.length : (p * 13 + k * 97) % uniqueCves;
      sbomEdges.push({
        type: 'AFFECTED_BY',
        from: pkgNodeIds[p],
        to: cveNodeIds[cIdx],
        patchAvailable: cIdx % 8 !== 0,
        vexStatus: cIdx % 29 === 0 ? 'not_affected' : 'affected',
        reachability: p < 200 && k === 0 ? 'STATIC_CALLGRAPH' : 'PACKAGE_PRESENT',
      });
      rawCveFindings++;
    }
  }

  // Plane-B 7-Layer Call-Graph subgraph (400 routes + 1,600 code symbols + 2,400 edges)
  // Wire all 40 CALLS_VULN_API edges onto ACTUAL connected (wlId -> imgId -> pkgId -> cveId) triples
  // on Tier-Zero-reachable exposed workloads so 7-Layer Call-Graph returns exact real hits at 250k!
  const cgNodes: SbomNode[] = [];
  const cgEdges: SbomEdge[] = [];
  const toxicWorkloadIndices: number[] = [];
  for (let idx = 0; idx < allWorkloadIds.length; idx++) {
    if (idx % workloadsPerNs === 0 && Math.floor(idx / workloadsPerNs) % 4 === 0) {
      toxicWorkloadIndices.push(idx);
    }
  }
  const toxicWorkloads = toxicWorkloadIndices.map((idx) => allWorkloadIds[idx]);
  const ensuredAffectedPairs = new Set<string>();

  for (let r = 0; r < callGraphRoutes; r++) {
    const wIdx = toxicWorkloadIndices[r % toxicWorkloadIndices.length] ?? 0;
    const wlId = allWorkloadIds[wIdx];
    const routeId = `route:${wlId}:POST:/api/v1/ep-${r}`;
    const hId = `sym:${wlId}:handler_${r}`;
    const s1 = `sym:${wlId}:helper_${r}_1`;
    const s2 = `sym:${wlId}:helper_${r}_2`;
    const s3 = `sym:${wlId}:sink_${r}`;
    cgNodes.push(
      { id: routeId, label: 'CodeEntry', name: `POST /api/v1/ep-${r}`, method: 'POST', routePath: `/api/v1/ep-${r}`, filePath: `src/r${r % 20}.py`, line: 10 + (r % 50), language: 'python', workloadId: wlId },
      { id: hId, label: 'CodeSymbol', name: `handler_${r}`, filePath: `src/r${r % 20}.py`, line: 12 + (r % 50), language: 'python', workloadId: wlId, isRouteHandler: true },
      { id: s1, label: 'CodeSymbol', name: `helper_${r}_1`, filePath: `src/h${r % 20}.py`, line: 20, language: 'python', workloadId: wlId, isRouteHandler: false },
      { id: s2, label: 'CodeSymbol', name: `helper_${r}_2`, filePath: `src/h${r % 20}.py`, line: 35, language: 'python', workloadId: wlId, isRouteHandler: false },
      { id: s3, label: 'CodeSymbol', name: `sink_${r}`, filePath: `src/p${r % 20}.py`, line: 50, language: 'python', workloadId: wlId, isRouteHandler: false }
    );
    cgEdges.push(
      { type: 'EXPOSES_ROUTE', from: wlId, to: routeId, workloadId: wlId },
      { type: 'HANDLES_VIA', from: routeId, to: hId, workloadId: wlId },
      { type: 'CALLS', from: hId, to: s1, filePath: `src/r${r % 20}.py`, line: 15 },
      { type: 'CALLS', from: s1, to: s2, filePath: `src/h${r % 20}.py`, line: 24 },
      { type: 'CALLS', from: s2, to: s3, filePath: `src/h${r % 20}.py`, line: 41 }
    );
    if (r < 40) {
      // Exact image attached to this toxic workload + exact shared runtime package inside that image!
      const imgIdx = wIdx % uniqueImages;
      const connectedPkgIdx = (imgIdx * 11 + (r % sharedPerImg) * 17) % sharedBaseCount;
      const connectedPkgId = pkgNodeIds[connectedPkgIdx];
      const targetCve = cveNodeIds[r % REAL_ANCHOR_CVES.length];
      const pairKey = `${connectedPkgId}|${targetCve}`;
      if (!ensuredAffectedPairs.has(pairKey)) {
        ensuredAffectedPairs.add(pairKey);
        sbomEdges.push({
          type: 'AFFECTED_BY',
          from: connectedPkgId,
          to: targetCve,
          patchAvailable: true,
          vexStatus: 'affected',
          reachability: 'STATIC_CALLGRAPH',
        });
        rawCveFindings++;
      }
      cgEdges.push({
        type: 'CALLS_VULN_API',
        from: s3,
        to: targetCve,
        pkgId: connectedPkgId,
        workloadId: wlId,
        callExpr: 'yaml.load(body, Loader=yaml.FullLoader)',
        filePath: `src/p${r % 20}.py`,
        line: 55,
        confidence: 'HIGH',
        invocationModel: 'DIRECT_SYMBOL',
      });
    }
  }

  const sbomGraph: SbomInventoryGraph = {
    nodes: sbomNodes,
    edges: sbomEdges,
    stats: {
      images: uniqueImages,
      packages: uniquePackages,
      cves: uniqueCves,
      affectedEdges: rawCveFindings,
      vexSuppressed: Math.floor(rawCveFindings / 29),
      devExcluded: Math.floor(rawPackageRefs / 20),
      dosFiltered: Math.floor(uniqueCves / 11),
    },
  };

  const callGraph: ServiceCallGraphSummary = {
    workloadsScanned: toxicWorkloads,
    filesParsed: 60,
    routesExtracted: callGraphRoutes,
    symbolsExtracted: callGraphRoutes * 4,
    callEdgesExtracted: callGraphRoutes * 3,
    vulnApiEdgesExtracted: 40,
    nodes: cgNodes,
    edges: cgEdges,
    reachabilityByWorkloadCve: {},
    autoVexAssertions: [],
    parseMs: 12.4,
  };

  const graph = finalizeGraph('hyperscale-250k', nodes, edges, { sbomGraph, callGraph });
  const totalNodes = nodes.length + sbomNodes.length + cgNodes.length;
  const totalEdges = edges.length + sbomEdges.length + cgEdges.length;

  return {
    tierName: '250k',
    graph,
    metrics: {
      planeANodes: nodes.length,
      planeAEdges: edges.length,
      planeBNodes: sbomNodes.length,
      planeBEdges: sbomEdges.length,
      callGraphNodes: cgNodes.length,
      callGraphEdges: cgEdges.length,
      totalNodes,
      totalEdges,
      rawPackageRefs,
      uniquePackageNodes: uniquePackages,
      purlDedupRatio: Number((rawPackageRefs / uniquePackages).toFixed(2)),
      rawCveFindings,
      uniqueCveNodes: uniqueCves,
      cveDedupRatio: Number((rawCveFindings / uniqueCves).toFixed(2)),
      kevCveCount,
      criticalCvePct: Number(((criticalCount / uniqueCves) * 100).toFixed(2)),
    },
    sampleWorkloadIds: allWorkloadIds.slice(0, 12),
    sampleTargetNamespace: 'ns-000',
  };
}

// ============================================================================
// 6. Suite 22c: 1,000-Cluster / 10,000,000-Effective-Asset 2-Level Hierarchical Fleet
//    (25 Regions x 40 Clusters/Region, 30 Global Portals, 10 Stepping-Stone Bridges!)
// ============================================================================

export function generateHierarchicalFleet1000(clusterCount = 1000, regionCount = 25): HierarchicalFleet1000Fixture {
  const nodesPerCluster = 10_000;
  const edgesPerCluster = 18_500;
  const clustersPerRegion = Math.ceil(clusterCount / regionCount);

  // 30 Global Boundary Portals: 10 Cloud IAM, 10 Registry, 10 GitOps
  const globalPortalIds: string[] = [];
  const globalPortalRefs = new Map<string, PortalNodeRef>();
  for (let i = 0; i < 10; i++) {
    const iamId = `cloud:global:iam-role-${i}`;
    const regId = `registry:global:ecr-repo-${i}`;
    const gitId = `gitops:global:fleet-repo-${i}`;
    globalPortalIds.push(iamId, regId, gitId);
    globalPortalRefs.set(iamId, { id: iamId, label: 'CloudRole', kind: 'IAMRole', name: `global-iam-${i}`, portalKind: 'cloud-iam' });
    globalPortalRefs.set(regId, { id: regId, label: 'RegistryImage', kind: 'ContainerRegistry', name: `global-ecr-${i}`, portalKind: 'registry' });
    globalPortalRefs.set(gitId, { id: gitId, label: 'GitOpsApp', kind: 'GitRepository', name: `global-gitops-${i}`, portalKind: 'gitops-repo' });
  }

  const orgCrownJewels = [
    { id: 'tz:org:cloud-admin', name: 'Org-Wide Cloud Root Admin' },
    { id: 'tz:org:pii-lake', name: 'Org Global Customer PII Lake' },
    { id: 'tz:org:billing-prod', name: 'Org Global Payment Settlement' },
  ];

  const clusterRegistry: ClusterRegistryEntry[] = [];
  const allShards: ShardPortalSummary[] = [];
  const shardsByRegion: Record<string, ShardPortalSummary[]> = {};
  const regionLocalGlobalEdges: Record<string, GraphEdge[]> = {};

  let compromisedCount = 0;
  const decoySingleClusterCutId = 'irsa:region-01:decoy-single-hub';

  for (let r = 0; r < regionCount; r++) {
    const regionId = `region-${String(r + 1).padStart(2, '0')}`;
    shardsByRegion[regionId] = [];
    regionLocalGlobalEdges[regionId] = [];

    const startIdx = r * clustersPerRegion;
    const endIdx = Math.min(clusterCount, startIdx + clustersPerRegion);

    for (let c = startIdx; c < endIdx; c++) {
      const shardId = `cluster-${String(c + 1).padStart(4, '0')}`;
      clusterRegistry.push({
        clusterBitIndex: c,
        shardId,
        regionId,
        effectiveNodes: nodesPerCluster,
        effectiveEdges: edgesPerCluster,
      });

      const entryId = `entry:internet`;
      const tzId = `tz:${shardId}:cluster-admin`;
      const localPortals: PortalNodeRef[] = [];
      const summaryEdges: PortalSummaryEdge[] = [];

      // Region-01 cluster-0001..0004 are internet-exposed CI entrypoints reaching Global IAM & GitOps portals
      if (r === 0 && c < 4) {
        const pIam = globalPortalRefs.get('cloud:global:iam-role-0')!;
        const pReg = globalPortalRefs.get('registry:global:ecr-repo-0')!;
        const pGit = globalPortalRefs.get('gitops:global:fleet-repo-0')!;
        localPortals.push(pIam, pReg, pGit);

        summaryEdges.push(
          {
            id: `se:${shardId}:out-iam`,
            shardId,
            kind: 'PORTAL_OUT',
            fromId: entryId,
            toId: pIam.id,
            hopWeight: 3,
            witnessEdgeIds: [`w:${shardId}:1`, `w:${shardId}:2`, `w:${shardId}:3`],
            pathCutIds: ['global:cut:gha-oidc-iam-0', decoySingleClusterCutId],
            exactSingleCutIds: ['global:cut:gha-oidc-iam-0'],
            minCutCost: 2.5,
          },
          {
            id: `se:${shardId}:out-reg`,
            shardId,
            kind: 'PORTAL_OUT',
            fromId: entryId,
            toId: pReg.id,
            hopWeight: 2,
            witnessEdgeIds: [`w:${shardId}:r1`, `w:${shardId}:r2`],
            pathCutIds: ['global:cut:registry-push-0'],
            exactSingleCutIds: ['global:cut:registry-push-0'],
            minCutCost: 3.0,
          },
          {
            id: `se:${shardId}:out-git`,
            shardId,
            kind: 'PORTAL_OUT',
            fromId: entryId,
            toId: pGit.id,
            hopWeight: 2,
            witnessEdgeIds: [`w:${shardId}:g1`, `w:${shardId}:g2`],
            pathCutIds: ['global:cut:gitops-pr-0'],
            exactSingleCutIds: ['global:cut:gitops-pr-0'],
            minCutCost: 3.0,
          }
        );
      }

      // Region-02 acts as stepping-stone bridge: gitops-0 -> iam-1 -> ecr-1 (defeats single-cluster decoy!)
      if (r === 1 && c === startIdx) {
        const pGit = globalPortalRefs.get('gitops:global:fleet-repo-0')!;
        const pIam1 = globalPortalRefs.get('cloud:global:iam-role-1')!;
        localPortals.push(pGit, pIam1);
        summaryEdges.push({
          id: `se:${shardId}:bridge-git-iam1`,
          shardId,
          kind: 'PORTAL_BRIDGE',
          fromId: pGit.id,
          toId: pIam1.id,
          hopWeight: 2,
          witnessEdgeIds: [`w:${shardId}:b1`, `w:${shardId}:b2`],
          pathCutIds: ['region-02:cut:bridge-sa'],
          exactSingleCutIds: ['region-02:cut:bridge-sa'],
          minCutCost: 4.0,
        });
      }

      // ~62.8% of clusters (628/1,000) trust one of the reachable global portals (iam-0, iam-1, ecr-0, gitops-0)
      const mod = c % 100;
      const isCompromised = mod < 63 && !(c >= 990); // ~628 clusters
      if (isCompromised) {
        compromisedCount++;
        const portalId =
          mod < 25
            ? 'cloud:global:iam-role-0'
            : mod < 45
              ? 'registry:global:ecr-repo-0'
              : mod < 55
                ? 'gitops:global:fleet-repo-0'
                : 'cloud:global:iam-role-1';
        const pRef = globalPortalRefs.get(portalId)!;
        if (!localPortals.some((x) => x.id === pRef.id)) localPortals.push(pRef);
        summaryEdges.push({
          id: `se:${shardId}:in`,
          shardId,
          kind: 'PORTAL_IN',
          fromId: portalId,
          toId: tzId,
          hopWeight: 2 + (c % 3),
          witnessEdgeIds: [`w:${shardId}:in1`, `w:${shardId}:in2`],
          pathCutIds: [`shard:${shardId}:rbac-in`],
          exactSingleCutIds: [`shard:${shardId}:rbac-in`],
          minCutCost: 2.0,
        });
      } else {
        // Hardened/isolated cluster attached to uncompromised portal (iam-5..9)
        const safePortalId = `cloud:global:iam-role-${5 + (c % 5)}`;
        const pRef = globalPortalRefs.get(safePortalId)!;
        if (!localPortals.some((x) => x.id === pRef.id)) localPortals.push(pRef);
        summaryEdges.push({
          id: `se:${shardId}:safe-in`,
          shardId,
          kind: 'PORTAL_IN',
          fromId: safePortalId,
          toId: tzId,
          hopWeight: 3,
          witnessEdgeIds: [`w:${shardId}:safe1`],
          pathCutIds: [`shard:${shardId}:safe-rbac`],
          exactSingleCutIds: [`shard:${shardId}:safe-rbac`],
          minCutCost: 2.0,
        });
      }

      const shard: ShardPortalSummary = {
        shardId,
        storePath: `stores/fleet/${regionId}/${shardId}.rl`,
        effectiveNodes: nodesPerCluster,
        effectiveEdges: edgesPerCluster,
        entries: r === 0 && c < 4 ? [{ id: entryId, internetExposed: true, namespace: 'ci' }] : [],
        portals: localPortals,
        tierZeros: [{ id: tzId, name: `${shardId} Cluster Admin` }],
        summaryEdges,
        extractedMs: 0.4,
      };
      allShards.push(shard);
      shardsByRegion[regionId].push(shard);
    }
  }

  // 10 Cross-Region Global Stepping-Stone Bridges + 2 Org Crown-Jewel Takeover Edges
  const crossRegionGlobalEdges: GraphEdge[] = [
    makeEdge('ge:iam0-to-org-admin', 'cloud:global:iam-role-0', 'tz:org:cloud-admin', 'CLOUD_ADMIN_TAKEOVER', {
      cutId: 'global:cut:iam0-org-admin',
      remediationKind: 'least-privilege-cloud-iam',
    }),
    makeEdge('ge:iam1-to-org-pii', 'cloud:global:iam-role-1', 'tz:org:pii-lake', 'CLOUD_DATA_ACCESS', {
      cutId: 'global:cut:iam1-org-pii',
      remediationKind: 'harden-cloud-data',
    }),
    // 10 inter-portal cross-region stepping-stone bridges (including iam-0 -> iam-1 redundancy!)
    makeEdge('ge:bridge-0', 'cloud:global:iam-role-0', 'cloud:global:iam-role-1', 'CLOUD_IAM_ASSUME_ROLE', {
      cutId: 'global:cut:bridge-iam0-iam1',
      remediationKind: 'least-privilege-cloud-iam',
    }),
    ...[1, 2, 3, 4, 5, 6, 7, 8, 9].map((b) =>
      makeEdge(
        `ge:bridge-${b}`,
        `cloud:global:iam-role-${b}`,
        `registry:global:ecr-repo-${b}`,
        'GHA_IMAGE_PUSH',
        {
          cutId: `global:cut:bridge-${b}`,
          remediationKind: 'harden-cicd',
        }
      )
    ),
  ];

  return {
    clusterCount,
    regionCount,
    clustersPerRegion,
    nodesPerCluster,
    totalEffectiveAssets: clusterCount * nodesPerCluster,
    totalEffectiveEdges: clusterCount * edgesPerCluster,
    clusterRegistry,
    allShards,
    shardsByRegion,
    regionLocalGlobalEdges,
    crossRegionGlobalEdges,
    globalPortalIds,
    orgCrownJewels,
    expectedCompromisedClusters: compromisedCount,
    expectedOrgSinksExposed: 2,
    expectedMinGlobalCuts: 3,
    decoySingleClusterCutId,
  };
}

// ============================================================================
// 7. Protocol F9 / Suite 23: 24-Scenario Enterprise Identity Plane (Okta / Entra ID)
//    & Cloud Policy Guardrail Corpus (AWS SCP, IAM Permission Boundaries, GCP IAM Deny)
//    (12 TP + 12 TN paired scenarios; Pure TS — ZERO node:* imports!)
// ============================================================================

export function generateF9IdpGuardrailScenarios(): F9IdpGuardrailScenario[] {
  const irsaEksAdminPod = (accountId: string, roleName: string): string => `apiVersion: v1
kind: ServiceAccount
metadata:
  name: api-sa
  namespace: prod
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::${accountId}:role/${roleName}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: public-api
  namespace: prod
spec:
  selector: { matchLabels: { app: public-api } }
  template:
    metadata: { labels: { app: public-api } }
    spec:
      serviceAccountName: api-sa
      containers:
        - name: api
          image: ghcr.io/acme/api:1.0
          ports: [{ containerPort: 8080 }]
---
apiVersion: v1
kind: Service
metadata: { name: public-api-svc, namespace: prod }
spec:
  type: LoadBalancer
  selector: { app: public-api }
  ports: [{ port: 80, targetPort: 8080 }]
---
apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata: { name: ${roleName} }
spec:
  arn: arn:aws:iam::${accountId}:role/${roleName}
  provider: aws
  managedPolicyArns:
    - arn:aws:iam::aws:policy/AdministratorAccess
`;

  const gkeWiPod = (saEmail: string, gcpRole: string): Wave3SourceFile[] => [
    {
      filename: 'k8s.yaml',
      content: `apiVersion: v1
kind: ServiceAccount
metadata:
  name: gke-api-sa
  namespace: prod
  annotations:
    iam.gke.io/gcp-service-account: ${saEmail}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: gke-api
  namespace: prod
spec:
  selector: { matchLabels: { app: gke-api } }
  template:
    metadata: { labels: { app: gke-api } }
    spec:
      serviceAccountName: gke-api-sa
      containers:
        - name: api
          image: ghcr.io/acme/gke-api:1.0
          ports: [{ containerPort: 8080 }]
---
apiVersion: v1
kind: Service
metadata: { name: gke-api-svc, namespace: prod }
spec:
  type: LoadBalancer
  selector: { app: gke-api }
  ports: [{ port: 80, targetPort: 8080 }]
`,
    },
    {
      filename: 'gcp-iam.tf',
      content: `resource "google_project_iam_member" "gke_binding" {
  project = "acme-prod"
  role    = "${gcpRole}"
  member  = "serviceAccount:${saEmail}"
}
`,
    },
  ];

  const awsAdminRoleYaml = (accountId: string, roleName: string): string => `apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata: { name: ${roleName} }
spec:
  arn: arn:aws:iam::${accountId}:role/${roleName}
  provider: aws
  managedPolicyArns:
    - arn:aws:iam::aws:policy/AdministratorAccess
`;

  const k8sGroupAdminYaml = (groupName: string): string => `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: oidc-group-admin }
subjects:
  - kind: Group
    name: ${groupName}
    apiGroup: rbac.authorization.k8s.io
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
`;

  return [
    // =========================================================================
    // 12 TRUE POSITIVES (expectedReachable = true)
    // =========================================================================
    {
      id: 'f9-tp01-okta-nomfa-aws-admin',
      name: 'TP01: Okta no-MFA contractor -> Group -> AWS SSO -> AdministratorAccess',
      group: 'Okta / Entra SSO & PIM Escalation',
      expectedReachable: true,
      guardrailBlindFlatFlags: true,
      inputs: [
        { filename: 'aws-role.yaml', content: awsAdminRoleYaml('123456789012', 'eks-prod-admin') },
        {
          filename: 'okta.json',
          content: JSON.stringify({
            kind: 'OktaExport',
            users: [{ id: 'u1', email: 'contractor@acme.io', status: 'ACTIVE', mfaEnrolled: false, phishingResistantMfa: false, groupIds: ['g1'] }],
            groups: [{ id: 'g1', name: 'AWS-Prod-Admins', memberUserIds: ['u1'] }],
            apps: [{ id: 'a1', appName: 'AWS SSO', appKind: 'aws-sso', assignedGroupIds: ['g1'], assignedUserIds: [], targetRoles: ['arn:aws:iam::123456789012:role/eks-prod-admin'], requiresMfa: false, requiresPhishingResistantMfa: false }],
          }),
        },
      ],
    },
    {
      id: 'f9-tp02-okta-nomfa-github-org',
      name: 'TP02: Okta no-MFA user -> GitHub Org Owner SSO -> Prod Deploy Workflow -> Cloud Admin',
      group: 'Okta / Entra SSO & PIM Escalation',
      expectedReachable: true,
      guardrailBlindFlatFlags: true,
      inputs: [
        { filename: 'aws-role.yaml', content: awsAdminRoleYaml('123456789012', 'gha-prod-deploy') },
        {
          filename: '.github/workflows/deploy.yml',
          content: `name: Prod Deploy
on: [push]
permissions: { id-token: write, contents: read }
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/gha-prod-deploy
`,
        },
        {
          filename: 'okta.json',
          content: JSON.stringify({
            kind: 'OktaExport',
            users: [{ id: 'u2', email: 'release@acme.io', status: 'ACTIVE', mfaEnrolled: false, phishingResistantMfa: false, groupIds: ['g2'] }],
            groups: [{ id: 'g2', name: 'GitHub-Owners', memberUserIds: ['u2'] }],
            apps: [{ id: 'a2', appName: 'GitHub Enterprise', appKind: 'github-org', assignedGroupIds: ['g2'], assignedUserIds: [], targetRoles: [], targetGithubOrg: 'acme-corp', requiresMfa: false, requiresPhishingResistantMfa: false }],
          }),
        },
      ],
    },
    {
      id: 'f9-tp03-okta-nomfa-k8s-oidc',
      name: 'TP03: Okta no-MFA user -> OIDC Group -> K8s ClusterRoleBinding -> cluster-admin',
      group: 'Okta / Entra SSO & PIM Escalation',
      expectedReachable: true,
      guardrailBlindFlatFlags: true,
      inputs: [
        { filename: 'rbac.yaml', content: k8sGroupAdminYaml('platform-cluster-admins') },
        {
          filename: 'okta.json',
          content: JSON.stringify({
            kind: 'OktaExport',
            users: [{ id: 'u3', email: 'sre-temp@acme.io', status: 'ACTIVE', mfaEnrolled: false, phishingResistantMfa: false, groupIds: ['g3'] }],
            groups: [{ id: 'g3', name: 'Platform-SRE', memberUserIds: ['u3'] }],
            apps: [{ id: 'a3', appName: 'EKS OIDC', appKind: 'k8s-oidc', assignedGroupIds: ['g3'], assignedUserIds: [], targetRoles: [], targetK8sGroup: 'platform-cluster-admins', requiresMfa: false, requiresPhishingResistantMfa: false }],
          }),
        },
      ],
    },
    {
      id: 'f9-tp04-okta-static-token-bypass',
      name: 'TP04: Okta Super Admin with FIDO2 enforced BUT static SSWS API token bypass',
      group: 'Okta / Entra SSO & PIM Escalation',
      expectedReachable: true,
      guardrailBlindFlatFlags: true,
      inputs: [
        {
          filename: 'okta.json',
          content: JSON.stringify({
            kind: 'OktaExport',
            users: [{ id: 'u4', email: 'svc-okta-bot@acme.io', status: 'ACTIVE', mfaEnrolled: true, phishingResistantMfa: true, isSuperAdmin: true, hasStaticApiToken: true, groupIds: [] }],
            policies: [{ id: 'pol-fido2', name: 'Global FIDO2', status: 'ACTIVE', requiresPhishingResistantMfa: true }],
          }),
        },
      ],
    },
    {
      id: 'f9-tp05-entra-pim-unprotected',
      name: 'TP05: Entra ID PIM eligible Global Administrator without approval or MFA',
      group: 'Okta / Entra SSO & PIM Escalation',
      expectedReachable: true,
      guardrailBlindFlatFlags: true,
      inputs: [
        {
          filename: 'entra.json',
          content: JSON.stringify({
            kind: 'EntraIdExport',
            users: [{ id: 'eu1', userPrincipalName: 'ops@acme.io', accountEnabled: true, mfaEnrolled: false, phishingResistantMfa: false }],
            roleEligibilitySchedules: [
              { principalId: 'eu1', roleName: 'Global Administrator', requiresApproval: false, requiresMfa: false },
            ],
            conditionalAccessPolicies: [],
          }),
        },
      ],
    },
    {
      id: 'f9-tp06-entra-ca-report-only-trap',
      name: 'TP06: Entra ID Conditional Access stuck in report-only mode (not enforced) -> AWS SSO Admin',
      group: 'Okta / Entra SSO & PIM Escalation',
      expectedReachable: true,
      guardrailBlindFlatFlags: true,
      inputs: [
        { filename: 'aws-role.yaml', content: awsAdminRoleYaml('123456789012', 'entra-aws-admin') },
        {
          filename: 'entra.json',
          content: JSON.stringify({
            kind: 'EntraIdExport',
            users: [{ id: 'eu2', email: 'devlead@acme.io', status: 'ACTIVE', mfaEnrolled: true, phishingResistantMfa: false, groupIds: ['eg2'] }],
            groups: [{ id: 'eg2', name: 'CloudAdmins', memberUserIds: ['eu2'] }],
            apps: [{ id: 'ea2', appName: 'AWS SSO', appKind: 'aws-sso', assignedGroupIds: ['eg2'], assignedUserIds: [], targetRoles: ['arn:aws:iam::123456789012:role/entra-aws-admin'], requiresMfa: false, requiresPhishingResistantMfa: false }],
            conditionalAccessPolicies: [
              { id: 'ca-ro', displayName: 'FIDO2 Report-Only', state: 'enabledForReportingButNotEnforced', includeUsers: ['All'], excludeUsers: [], includeGroups: [], excludeGroups: [], includeApplications: ['All'], requiresMfa: true, requiresPhishingResistantMfa: true },
            ],
          }),
        },
      ],
    },
    {
      id: 'f9-tp07-entra-ca-breakglass-excluded',
      name: 'TP07: Entra ID user explicitly excluded from FIDO2 Conditional Access -> K8s cluster-admin',
      group: 'Okta / Entra SSO & PIM Escalation',
      expectedReachable: true,
      guardrailBlindFlatFlags: true,
      inputs: [
        { filename: 'rbac.yaml', content: k8sGroupAdminYaml('aks-cluster-admins') },
        {
          filename: 'entra.json',
          content: JSON.stringify({
            kind: 'EntraIdExport',
            users: [{ id: 'eu3', email: 'breakglass@acme.io', status: 'ACTIVE', mfaEnrolled: true, phishingResistantMfa: false, groupIds: ['eg3'] }],
            groups: [{ id: 'eg3', name: 'BreakGlassAdmins', memberUserIds: ['eu3'] }],
            apps: [{ id: 'ea3', appName: 'AKS OIDC', appKind: 'k8s-oidc', assignedGroupIds: ['eg3'], assignedUserIds: [], targetRoles: [], targetK8sGroup: 'aks-cluster-admins', requiresMfa: false, requiresPhishingResistantMfa: false }],
            conditionalAccessPolicies: [
              { id: 'ca-enf', displayName: 'Enforce FIDO2', state: 'enabled', includeUsers: ['All'], excludeUsers: ['breakglass@acme.io'], includeGroups: [], excludeGroups: [], includeApplications: ['All'], requiresMfa: true, requiresPhishingResistantMfa: true },
            ],
          }),
        },
      ],
    },
    {
      id: 'f9-tp08-aws-scp-breakglass-exempt',
      name: 'TP08: EKS IRSA Admin role exempted via ArnNotLike condition in AWS SCP -> cloud-admin',
      group: 'AWS SCP & Permission Boundary Guardrails',
      expectedReachable: true,
      guardrailBlindFlatFlags: true,
      inputs: [
        { filename: 'eks.yaml', content: irsaEksAdminPod('123456789012', 'breakglass-admin') },
        {
          filename: 'scp.json',
          content: JSON.stringify({
            Policy: {
              PolicySummary: { Id: 'p-scp-bg', Name: 'DenyIAMExceptBreakglass', Type: 'SERVICE_CONTROL_POLICY' },
              TargetAccounts: ['123456789012'],
              Content: JSON.stringify({
                Version: '2012-10-17',
                Statement: [
                  {
                    Effect: 'Deny',
                    Action: 'iam:*',
                    Resource: '*',
                    Condition: { ArnNotLike: { 'aws:PrincipalArn': 'arn:aws:iam::123456789012:role/breakglass-admin' } },
                  },
                ],
              }),
            },
          }),
        },
      ],
    },
    {
      id: 'f9-tp09-aws-scp-wrong-account',
      name: 'TP09: EKS IRSA Admin in account 999999999999 while AWS SCP targets only 111111111111',
      group: 'AWS SCP & Permission Boundary Guardrails',
      expectedReachable: true,
      guardrailBlindFlatFlags: true,
      inputs: [
        { filename: 'eks.yaml', content: irsaEksAdminPod('999999999999', 'unscoped-admin') },
        {
          filename: 'scp.json',
          content: JSON.stringify({
            Policy: {
              PolicySummary: { Id: 'p-scp-other', Name: 'SandboxDenyIAM', Type: 'SERVICE_CONTROL_POLICY' },
              TargetAccounts: ['111111111111'],
              Content: JSON.stringify({
                Version: '2012-10-17',
                Statement: [{ Effect: 'Deny', Action: 'iam:*', Resource: '*' }],
              }),
            },
          }),
        },
      ],
    },
    {
      id: 'f9-tp10-aws-boundary-permissive-iam',
      name: 'TP10: EKS IRSA Admin with overly permissive Permission Boundary (Allow *) -> cloud-admin',
      group: 'AWS SCP & Permission Boundary Guardrails',
      expectedReachable: true,
      guardrailBlindFlatFlags: true,
      inputs: [
        { filename: 'eks.yaml', content: irsaEksAdminPod('123456789012', 'wide-boundary-role') },
        {
          filename: 'boundary.json',
          content: JSON.stringify({
            kind: 'AwsPermissionBoundary',
            roleNameOrArn: 'arn:aws:iam::123456789012:role/wide-boundary-role',
            policyName: 'PermissiveBoundary',
            policyDocument: { Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] },
          }),
        },
      ],
    },
    {
      id: 'f9-tp11-gcp-deny-exempt-principal',
      name: 'TP11: GKE Workload Identity SA with roles/owner listed in GCP Deny exceptionPrincipals',
      group: 'GCP IAM v2 Deny Guardrails',
      expectedReachable: true,
      guardrailBlindFlatFlags: true,
      inputs: [
        ...gkeWiPod('breakglass-sa@acme-prod.iam.gserviceaccount.com', 'roles/owner'),
        {
          filename: 'gcp-deny.json',
          content: JSON.stringify({
            name: 'policies/cloudresourcemanager.googleapis.com%2Fprojects%2Facme-prod/denypolicies/deny-iam-writes',
            displayName: 'Deny IAM Changes Except Breakglass',
            rules: [
              {
                denyRule: {
                  deniedPrincipals: ['principalSet://goog/public:all'],
                  exceptionPrincipals: [
                    'principal://iam.googleapis.com/projects/-/serviceAccounts/breakglass-sa@acme-prod.iam.gserviceaccount.com',
                  ],
                  deniedPermissions: ['cloudresourcemanager.googleapis.com/projects.setIamPolicy'],
                },
              },
            ],
          }),
        },
      ],
    },
    {
      id: 'f9-tp12-okta-nomfa-gcp-owner',
      name: 'TP12: Okta no-MFA user -> GCP SSO -> GCP Service Account with roles/owner -> cloud-admin',
      group: 'Okta / Entra SSO & PIM Escalation',
      expectedReachable: true,
      guardrailBlindFlatFlags: true,
      inputs: [
        {
          filename: 'gcp.tf',
          content: `resource "google_project_iam_member" "owner_bind" {
  project = "acme-prod"
  role    = "roles/owner"
  member  = "serviceAccount:gcp-prod-owner@acme-prod.iam.gserviceaccount.com"
}
`,
        },
        {
          filename: 'okta.json',
          content: JSON.stringify({
            kind: 'OktaExport',
            users: [{ id: 'u12', email: 'gcp-ops@acme.io', status: 'ACTIVE', mfaEnrolled: false, phishingResistantMfa: false, groupIds: ['g12'] }],
            groups: [{ id: 'g12', name: 'GCP-Prod-Owners', memberUserIds: ['u12'] }],
            apps: [{ id: 'a12', appName: 'Google Cloud SSO', appKind: 'gcp-sso', assignedGroupIds: ['g12'], assignedUserIds: [], targetRoles: ['gcp-prod-owner@acme-prod.iam.gserviceaccount.com'], requiresMfa: false, requiresPhishingResistantMfa: false }],
          }),
        },
      ],
    },

    // =========================================================================
    // 12 TRUE NEGATIVES (expectedReachable = false; 0 FP + Certified Latent Guards)
    // =========================================================================
    {
      id: 'f9-tn01-okta-fido2-enforced',
      name: 'TN01: Okta user protected by ACTIVE phishing-resistant FIDO2/WebAuthn policy (M*=1)',
      group: 'Okta / Entra SSO & PIM Escalation',
      expectedReachable: false,
      expectedMinMargin: 1,
      guardrailBlindFlatFlags: true,
      negativeControlReason: 'IDP_FIDO2_MFA enforces phishing-resistant authentication (0 live paths, M*=1)',
      inputs: [
        { filename: 'aws-role.yaml', content: awsAdminRoleYaml('123456789012', 'eks-prod-admin') },
        {
          filename: 'okta.json',
          content: JSON.stringify({
            kind: 'OktaExport',
            users: [{ id: 'ut1', email: 'alice@acme.io', status: 'ACTIVE', mfaEnrolled: true, phishingResistantMfa: true, groupIds: ['gt1'] }],
            groups: [{ id: 'gt1', name: 'AWS-Prod-Admins', memberUserIds: ['ut1'] }],
            apps: [{ id: 'at1', appName: 'AWS SSO', appKind: 'aws-sso', assignedGroupIds: ['gt1'], assignedUserIds: [], targetRoles: ['arn:aws:iam::123456789012:role/eks-prod-admin'], requiresMfa: true, requiresPhishingResistantMfa: true }],
            policies: [{ id: 'pol-fido', name: 'Require FIDO2', status: 'ACTIVE', requiresPhishingResistantMfa: true }],
          }),
        },
      ],
    },
    {
      id: 'f9-tn02-okta-suspended-superadmin',
      name: 'TN02: Okta SUSPENDED Super Admin without MFA (0 FP on disabled user)',
      group: 'Okta / Entra SSO & PIM Escalation',
      expectedReachable: false,
      guardrailBlindFlatFlags: true,
      negativeControlReason: 'Suspended IdP user cannot authenticate',
      inputs: [
        {
          filename: 'okta.json',
          content: JSON.stringify({
            kind: 'OktaExport',
            users: [{ id: 'ut2', email: 'suspended-admin@acme.io', status: 'SUSPENDED', mfaEnrolled: false, phishingResistantMfa: false, isSuperAdmin: true, groupIds: [] }],
          }),
        },
      ],
    },
    {
      id: 'f9-tn03-okta-deprovisioned-token',
      name: 'TN03: Okta DEPROVISIONED Super Admin with stale API token (0 FP on offboarded user)',
      group: 'Okta / Entra SSO & PIM Escalation',
      expectedReachable: false,
      guardrailBlindFlatFlags: true,
      negativeControlReason: 'Deprovisioned IdP user cannot authenticate or use tokens',
      inputs: [
        {
          filename: 'okta.json',
          content: JSON.stringify({
            kind: 'OktaExport',
            users: [{ id: 'ut3', email: 'former-cto@acme.io', status: 'DEPROVISIONED', mfaEnrolled: false, phishingResistantMfa: false, isSuperAdmin: true, hasStaticApiToken: true, groupIds: [] }],
          }),
        },
      ],
    },
    {
      id: 'f9-tn04-entra-ca-fido2-enforced',
      name: 'TN04: Entra ID user covered by enforced FIDO2 Conditional Access policy -> AWS SSO (M*=1)',
      group: 'Okta / Entra SSO & PIM Escalation',
      expectedReachable: false,
      expectedMinMargin: 1,
      guardrailBlindFlatFlags: true,
      negativeControlReason: 'Enforced Entra Conditional Access FIDO2 blocks credential stuffing / AiTM',
      inputs: [
        { filename: 'aws-role.yaml', content: awsAdminRoleYaml('123456789012', 'entra-aws-admin') },
        {
          filename: 'entra.json',
          content: JSON.stringify({
            kind: 'EntraIdExport',
            users: [{ id: 'eut4', email: 'seceng@acme.io', status: 'ACTIVE', mfaEnrolled: true, phishingResistantMfa: true, groupIds: ['egt4'] }],
            groups: [{ id: 'egt4', name: 'CloudAdmins', memberUserIds: ['eut4'] }],
            apps: [{ id: 'eat4', appName: 'AWS SSO', appKind: 'aws-sso', assignedGroupIds: ['egt4'], assignedUserIds: [], targetRoles: ['arn:aws:iam::123456789012:role/entra-aws-admin'], requiresMfa: true, requiresPhishingResistantMfa: true }],
            conditionalAccessPolicies: [
              { id: 'ca-enf', displayName: 'Enforce FIDO2', state: 'enabled', includeUsers: ['All'], excludeUsers: [], includeGroups: [], excludeGroups: [], includeApplications: ['All'], requiresMfa: true, requiresPhishingResistantMfa: true },
            ],
          }),
        },
      ],
    },
    {
      id: 'f9-tn05-entra-pim-hardened',
      name: 'TN05: Entra ID PIM Global Administrator gated by approval + MFA + FIDO2 CA (M*=1)',
      group: 'Okta / Entra SSO & PIM Escalation',
      expectedReachable: false,
      expectedMinMargin: 1,
      guardrailBlindFlatFlags: true,
      negativeControlReason: 'AZURE_PIM_APPROVAL + FIDO2 CA blocks self-elevation',
      inputs: [
        {
          filename: 'entra.json',
          content: JSON.stringify({
            kind: 'EntraIdExport',
            users: [{ id: 'eut5', userPrincipalName: 'pim-admin@acme.io', accountEnabled: true, mfaEnrolled: true, phishingResistantMfa: true }],
            roleEligibilitySchedules: [
              { principalId: 'eut5', roleName: 'Global Administrator', requiresApproval: true, requiresMfa: true },
            ],
            conditionalAccessPolicies: [
              { id: 'ca-pim', displayName: 'Enforce FIDO2 for PIM', state: 'enabled', includeUsers: ['All'], excludeUsers: [], includeGroups: [], excludeGroups: [], includeApplications: ['All'], requiresMfa: true, requiresPhishingResistantMfa: true },
            ],
          }),
        },
      ],
    },
    {
      id: 'f9-tn06-aws-scp-explicit-deny',
      name: 'TN06: EKS IRSA Admin blocked by AWS Organization SCP explicit Deny iam:* (M*=1)',
      group: 'AWS SCP & Permission Boundary Guardrails',
      expectedReachable: false,
      expectedMinMargin: 1,
      guardrailBlindFlatFlags: true,
      negativeControlReason: 'CLOUD_SCP_GUARDRAIL explicit Deny iam:* overrides IAM AdministratorAccess',
      inputs: [
        { filename: 'eks.yaml', content: irsaEksAdminPod('123456789012', 'app-admin-role') },
        {
          filename: 'scp.json',
          content: JSON.stringify({
            Policy: {
              PolicySummary: { Id: 'p-scp-deny', Name: 'OrgDenyIAMChanges', Type: 'SERVICE_CONTROL_POLICY' },
              TargetAccounts: ['123456789012'],
              Content: JSON.stringify({
                Version: '2012-10-17',
                Statement: [{ Effect: 'Deny', Action: 'iam:*', Resource: '*' }],
              }),
            },
          }),
        },
      ],
    },
    {
      id: 'f9-tn07-aws-scp-whitelist-only',
      name: 'TN07: EKS IRSA Admin implicitly denied by AWS SCP allow-list (s3:*, logs:* only, M*=1)',
      group: 'AWS SCP & Permission Boundary Guardrails',
      expectedReachable: false,
      expectedMinMargin: 1,
      guardrailBlindFlatFlags: true,
      negativeControlReason: 'CLOUD_SCP_GUARDRAIL allow-list excludes iam:*',
      inputs: [
        { filename: 'eks.yaml', content: irsaEksAdminPod('123456789012', 'app-whitelist-role') },
        {
          filename: 'scp.json',
          content: JSON.stringify({
            Policy: {
              PolicySummary: { Id: 'p-scp-wl', Name: 'ApprovedServicesOnly', Type: 'SERVICE_CONTROL_POLICY' },
              TargetAccounts: ['*'],
              Content: JSON.stringify({
                Version: '2012-10-17',
                Statement: [{ Effect: 'Allow', Action: ['s3:*', 'logs:*'], Resource: '*' }],
              }),
            },
          }),
        },
      ],
    },
    {
      id: 'f9-tn08-aws-permission-boundary-ceiling',
      name: 'TN08: EKS IRSA Admin capped by AWS IAM Permission Boundary (logs:* only, M*=1)',
      group: 'AWS SCP & Permission Boundary Guardrails',
      expectedReachable: false,
      expectedMinMargin: 1,
      guardrailBlindFlatFlags: true,
      negativeControlReason: 'PERMISSION_BOUNDARY ceiling removes effective iam:* takeover',
      inputs: [
        { filename: 'eks.yaml', content: irsaEksAdminPod('123456789012', 'bounded-dev-role') },
        {
          filename: 'boundary.json',
          content: JSON.stringify({
            kind: 'AwsPermissionBoundary',
            roleNameOrArn: 'arn:aws:iam::123456789012:role/bounded-dev-role',
            policyName: 'DevReadOnlyCeiling',
            policyDocument: { Statement: [{ Effect: 'Allow', Action: ['logs:*', 'cloudwatch:PutMetricData'], Resource: '*' }] },
          }),
        },
      ],
    },
    {
      id: 'f9-tn09-aws-scp-plus-boundary-layered',
      name: 'TN09: EKS IRSA Admin protected by BOTH AWS SCP Deny iam:* and Permission Boundary',
      group: 'AWS SCP & Permission Boundary Guardrails',
      expectedReachable: false,
      expectedMinMargin: 1,
      guardrailBlindFlatFlags: true,
      negativeControlReason: 'Layered SCP + Permission Boundary guardrails prevent IAM takeover',
      inputs: [
        { filename: 'eks.yaml', content: irsaEksAdminPod('123456789012', 'layered-guard-role') },
        {
          filename: 'scp.json',
          content: JSON.stringify({
            Policy: {
              PolicySummary: { Id: 'p-scp-l', Name: 'OrgDenyIAM', Type: 'SERVICE_CONTROL_POLICY' },
              TargetAccounts: ['123456789012'],
              Content: JSON.stringify({
                Version: '2012-10-17',
                Statement: [{ Effect: 'Deny', Action: 'iam:*', Resource: '*' }],
              }),
            },
          }),
        },
        {
          filename: 'boundary.json',
          content: JSON.stringify({
            kind: 'AwsPermissionBoundary',
            roleNameOrArn: 'arn:aws:iam::123456789012:role/layered-guard-role',
            policyName: 'AppLogsOnly',
            policyDocument: { Statement: [{ Effect: 'Allow', Action: ['logs:*'], Resource: '*' }] },
          }),
        },
      ],
    },
    {
      id: 'f9-tn10-gcp-deny-sa-key-create',
      name: 'TN10: GKE Workload Identity SA with serviceAccountKeyAdmin blocked by GCP IAM v2 Deny (M*=1)',
      group: 'GCP IAM v2 Deny Guardrails',
      expectedReachable: false,
      expectedMinMargin: 1,
      guardrailBlindFlatFlags: true,
      negativeControlReason: 'GCP_IAM_DENY blocks iam.googleapis.com/serviceAccountKeys.create',
      inputs: [
        ...gkeWiPod('keyadmin-sa@acme-prod.iam.gserviceaccount.com', 'roles/iam.serviceAccountKeyAdmin'),
        {
          filename: 'gcp-deny.json',
          content: JSON.stringify({
            name: 'policies/cloudresourcemanager.googleapis.com%2Fprojects%2Facme-prod/denypolicies/no-sa-keys',
            displayName: 'Org Block SA Key Creation',
            rules: [
              {
                denyRule: {
                  deniedPrincipals: ['principalSet://goog/public:all'],
                  exceptionPrincipals: [],
                  deniedPermissions: ['iam.googleapis.com/serviceAccountKeys.create'],
                },
              },
            ],
          }),
        },
      ],
    },
    {
      id: 'f9-tn11-gcp-deny-owner-setiampolicy',
      name: 'TN11: GKE Workload Identity SA with roles/owner blocked by GCP IAM v2 Deny setIamPolicy (M*=1)',
      group: 'GCP IAM v2 Deny Guardrails',
      expectedReachable: false,
      expectedMinMargin: 1,
      guardrailBlindFlatFlags: true,
      negativeControlReason: 'GCP_IAM_DENY blocks resourcemanager.projects.setIamPolicy',
      inputs: [
        ...gkeWiPod('owner-sa@acme-prod.iam.gserviceaccount.com', 'roles/owner'),
        {
          filename: 'gcp-deny.json',
          content: JSON.stringify({
            name: 'policies/cloudresourcemanager.googleapis.com%2Fprojects%2Facme-prod/denypolicies/deny-iam-writes',
            displayName: 'Org Freeze IAM Policy Writes',
            rules: [
              {
                denyRule: {
                  deniedPrincipals: ['principalSet://goog/public:all'],
                  exceptionPrincipals: [],
                  deniedPermissions: ['cloudresourcemanager.googleapis.com/projects.setIamPolicy'],
                },
              },
            ],
          }),
        },
      ],
    },
    {
      id: 'f9-tn12-okta-readonly-cloud-app',
      name: 'TN12: Okta user without MFA assigned ONLY to read-only AWS CloudWatch role (0 Tier-Zero)',
      group: 'Okta / Entra SSO & PIM Escalation',
      expectedReachable: false,
      guardrailBlindFlatFlags: false,
      negativeControlReason: 'Read-only CloudWatch role has no escalation path to Tier Zero',
      inputs: [
        {
          filename: 'aws-ro.yaml',
          content: `apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata: { name: cw-readonly }
spec:
  arn: arn:aws:iam::123456789012:role/cw-readonly
  provider: aws
  managedPolicyArns:
    - arn:aws:iam::aws:policy/CloudWatchLogsReadOnlyAccess
`,
        },
        {
          filename: 'okta.json',
          content: JSON.stringify({
            kind: 'OktaExport',
            users: [{ id: 'ut12', email: 'viewer@acme.io', status: 'ACTIVE', mfaEnrolled: false, phishingResistantMfa: false, groupIds: ['gt12'] }],
            groups: [{ id: 'gt12', name: 'ReadOnly-Viewers', memberUserIds: ['ut12'] }],
            apps: [{ id: 'at12', appName: 'AWS ReadOnly', appKind: 'aws-sso', assignedGroupIds: ['gt12'], assignedUserIds: [], targetRoles: ['arn:aws:iam::123456789012:role/cw-readonly'], requiresMfa: false, requiresPhishingResistantMfa: false }],
          }),
        },
      ],
    },
  ];
}
