import { RULE_VERSION, SCHEMA_VERSION, THREAT_MODEL_VERSION } from '../cypher/engine.js';
import { TEMPORAL_INDEX_SCHEMA_VERSION, TEMPORAL_COMPILER_VERSION } from '../temporal/temporalIntervalIndex.js';

export interface ConformanceCorpusRef {
  name: string;
  repo: string;
  license: string;
  commitSha: string;
  corpusPath: string;
  vectorsVerified: string;
}

export interface ProviderCapabilitySpec {
  id:
    | 'kubernetes'
    | 'aws'
    | 'gcp'
    | 'azure'
    | 'okta-entra'
    | 'github-actions'
    | 'mesh-ebpf'
    | 'supply-chain-vex';
  displayName: string;
  supportedInputs: string[];
  supportedSemantics: string[];
  supportedConditions: string[];
  explicitUnmodeledGaps: string[];
  failClosedBehavior: string;
  liveOracleCli?: string;
  externalConformance: ConformanceCorpusRef[];
}

export interface ShearCapabilityManifest {
  engineVersion: string;
  ruleVersion: string;
  schemaVersion: string;
  threatModelVersion: string;
  temporalIndexSchemaVersion: string;
  temporalCompilerVersion: string;
  lastVerifiedDate: string;
  epistemicModel: {
    edgeEvidenceStates: ['PROVEN', 'POSSIBLE', 'BLOCKED', 'UNKNOWN'];
    missingEdgeEvidenceDefault: 'UNKNOWN';
    missingParseCoverageDefault: 'incomplete (complete: false)';
    projections: {
      lowerBound: 'PROVEN only (G-)';
      upperBound: 'PROVEN | POSSIBLE | UNKNOWN excluding BLOCKED (G+)';
    };
  };
  providers: ProviderCapabilitySpec[];
}

/**
 * Returns Shear's machine-readable provider capability, unmodeled-gap, and third-party
 * conformance contract. Exposed via `shear capabilities --format json` and `@shear/core`.
 */
export function getProviderCapabilities(): ShearCapabilityManifest {
  return {
    engineVersion: '1.0.0',
    ruleVersion: RULE_VERSION,
    schemaVersion: SCHEMA_VERSION,
    threatModelVersion: THREAT_MODEL_VERSION,
    temporalIndexSchemaVersion: TEMPORAL_INDEX_SCHEMA_VERSION,
    temporalCompilerVersion: TEMPORAL_COMPILER_VERSION,
    lastVerifiedDate: '2026-12-03',
    epistemicModel: {
      edgeEvidenceStates: ['PROVEN', 'POSSIBLE', 'BLOCKED', 'UNKNOWN'],
      missingEdgeEvidenceDefault: 'UNKNOWN',
      missingParseCoverageDefault: 'incomplete (complete: false)',
      projections: {
        lowerBound: 'PROVEN only (G-)',
        upperBound: 'PROVEN | POSSIBLE | UNKNOWN excluding BLOCKED (G+)',
      },
    },
    providers: [
      {
        id: 'kubernetes',
        displayName: 'Kubernetes (RBAC, Workloads, NetworkPolicy, PSA, Admission)',
        supportedInputs: [
          'Kubernetes YAML/JSON manifests & *List resources',
          'Rendered Helm templates & Kustomize output',
          'Live read-only kube-apiserver discovery (Secret payloads redacted before recording)',
        ],
        supportedSemantics: [
          'RBAC Roles, ClusterRoles, RoleBindings, ClusterRoleBindings, Aggregated ClusterRoles',
          'Pod/Workload securityContext, hostPath, hostPID/IPC/Network, capabilities, PSA namespace labels',
          'NetworkPolicy ingress & egress additive union across distinct objects with canonical (apiGroup, kind, namespace, name) replacement/deletion',
          'matchLabels, matchExpressions (In/NotIn/Exists/DoesNotExist), namespaceSelector, podSelector, ipBlock/except, named & numeric ports',
        ],
        supportedConditions: [
          'Namespace-scoped vs cluster-scoped RBAC binding resolution',
          'resourceNames restrictions on Secrets/Roles',
          'automountServiceAccountToken pod/SA opt-out',
        ],
        explicitUnmodeledGaps: [
          'Custom Admission Webhooks / OPA Gatekeeper / Kyverno CEL policy bodies (surfaced as unsupportedKinds -> parseCoverage.complete = false)',
          'NetworkPolicy SCTP protocol & IPv6 CIDR matching (IPv4 CIDR + TCP/UDP modeled)',
          'Node-level AppArmor/SELinux custom profiles beyond seccomp RuntimeDefault',
        ],
        failClosedBehavior:
          'Unknown or unsupported CRDs set parseCoverage.complete = false and are listed in unsupportedKinds; strict verification rejects incomplete coverage.',
        liveOracleCli: 'kubectl auth can-i / cyclonus',
        externalConformance: [
          {
            name: 'Kubernetes SIG-Network Cyclonus NetworkPolicy Truth Table',
            repo: 'mattfenwick/cyclonus',
            license: 'MIT',
            commitSha: '12f646fbd7d35c4e2444d9d549d806438b47350e',
            corpusPath: 'benchmarks/corpora/external-conformance/cyclonus',
            vectorsVerified: '163/243 cells decided, 0 incorrect (81 Ingress + 81 Egress + 81 Combined; remaining 80 UNVERIFIED for lack of observed traffic) + 12 policy manifests parsed',
          },
          {
            name: 'Kubernetes Production Infrastructure (kubernetes/k8s.io)',
            repo: 'kubernetes/k8s.io',
            license: 'Apache-2.0',
            commitSha: '050adcd7cf57f1b61d14a09cb548c55065cc75b9',
            corpusPath: 'benchmarks/corpora/external-conformance/kubernetes-k8s-io',
            vectorsVerified: '57 real production AWS/GCP Terraform & K8s app manifests (0 crashes, honest CRD coverage reporting)',
          },
        ],
      },
      {
        id: 'aws',
        displayName: 'AWS (IAM, STS/IRSA, Organizations SCP, Permission Boundaries, Identity Center)',
        supportedInputs: [
          'Terraform HCL2 (.tf/.tfvars), terraform show -json Plan, terraform.tfstate v4',
          'CloudIAMRole YAML, AWS Organizations SCP JSON, IAM Permission Boundary JSON',
          'Live read-only IAM, Organizations, EKS, S3 & IAM Identity Center (AWS SSO) collectors',
        ],
        supportedSemantics: [
          '49/49 Datadog pathfinding.cloud AWS privilege-escalation vectors across IAM, STS, Lambda, EC2, ECS, CloudFormation & SSM',
          'Organizations SCP hierarchical per-level union & cross-level intersection (Root -> OUs -> Account)',
          'Management account and /aws-service-role/ service-linked role SCP exemptions',
          'IAM Permission Boundary intersection, NotAction / NotResource, and IRSA OIDC subject pinning',
        ],
        supportedConditions: [
          'StringEquals / StringLike / StringNotEquals on aud/sub/PrincipalArn/PrincipalOrgID',
          'ArnEquals / ArnLike and Bool conditions where static attributes are present',
        ],
        explicitUnmodeledGaps: [
          'Dynamic runtime IAM condition keys (aws:SourceIp, aws:SourceVpc, aws:CurrentTime, dynamic session tags)',
          'Resource-based policies on non-modeled AWS services beyond S3/SecretsManager/KMS/IAM trust',
          'Cross-account KMS key policy grant chains',
        ],
        failClosedBehavior:
          'Unmodeled IAM Condition operators evaluate to UNKNOWN (never falsely BLOCKED); HTTP 403 on Identity Center or Organizations surfaces deniedEndpoints + partial-denied coverage.',
        liveOracleCli: 'aws iam simulate-custom-policy',
        externalConformance: [
          {
            name: 'Datadog pathfinding.cloud AWS Escalation Catalog',
            repo: 'DataDog/pathfinding.cloud',
            license: 'Apache-2.0',
            commitSha: 'b3f449e50cb7e5f7c25847607b295e0b8b06a997',
            corpusPath: 'benchmarks/corpora/external-conformance/datadog-pathfinding-cloud/aws',
            vectorsVerified: '49/49 AWS privilege-escalation definitions produce a qualifying edge on constructed inputs (0 FP on read-only controls; development corpus)',
          },
          {
            name: 'AWS Organizations SCP Randomized Differential Suite',
            repo: 'internal-differential-oracle',
            license: 'MIT',
            commitSha: 'HEAD',
            corpusPath: 'packages/core/src/semanticDifferential.test.ts',
            vectorsVerified: '120 randomized multi-level Root/OU/Account SCP hierarchy trees',
          },
        ],
      },
      {
        id: 'gcp',
        displayName: 'Google Cloud (IAM, GKE Workload Identity, WIF, IAM Deny v2)',
        supportedInputs: [
          'Terraform HCL2 (.tf) & Plan/State JSON (google_project_iam_*, custom roles, GKE, WIF)',
          'GCP IAM v2 Deny Policy JSON (URL-encoded attachment points)',
          'Live read-only Cloud Asset Inventory / IAM / GKE collector',
        ],
        supportedSemantics: [
          '6/6 Datadog pathfinding.cloud GCP IAM/CloudFunctions/CloudRun escalation vectors including iam.serviceAccounts.setIamPolicy & actAs+compute',
          'IAM Deny v2 attachment ancestry (Organization -> Folder -> Project) with URL-decoded %2F paths',
          'exceptionPermissions, exceptionPrincipals, and principal group expansion',
          'Explicit target resource binding (never inferred from caller service-account email)',
        ],
        supportedConditions: [
          'CEL denialCondition resource.matchTag / !resource.matchTag when gcpResourceTags are supplied',
        ],
        explicitUnmodeledGaps: [
          'Arbitrary CEL expressions beyond matchTag (timestamp, IP, custom CEL functions -> UNKNOWN)',
          'VPC Service Controls (VPC-SC) perimeter egress/ingress rules',
          'Organization Policy constraints beyond IAM Deny v2',
        ],
        failClosedBehavior:
          'Missing target resource ancestry, missing resource tags, or unmodeled CEL expressions return UNKNOWN and preserve active edges in G+ (never silently BLOCKED).',
        liveOracleCli: 'gcloud policy-troubleshoot iam',
        externalConformance: [
          {
            name: 'Datadog pathfinding.cloud GCP Escalation Catalog',
            repo: 'DataDog/pathfinding.cloud',
            license: 'Apache-2.0',
            commitSha: 'b3f449e50cb7e5f7c25847607b295e0b8b06a997',
            corpusPath: 'benchmarks/corpora/external-conformance/datadog-pathfinding-cloud/gcp',
            vectorsVerified: '6/6 GCP privilege-escalation definitions produce a qualifying edge on constructed inputs (development corpus)',
          },
          {
            name: 'GCP IAM Deny v2 Randomized Differential Suite',
            repo: 'internal-differential-oracle',
            license: 'MIT',
            commitSha: 'HEAD',
            corpusPath: 'packages/core/src/semanticDifferential.test.ts',
            vectorsVerified: '80 randomized hierarchy, exceptionPermissions, exceptionPrincipals & CEL cases',
          },
        ],
      },
      {
        id: 'azure',
        displayName: 'Microsoft Azure (ARM RBAC, Managed Identities, AKS, Entra FIC)',
        supportedInputs: [
          'Terraform HCL2 (.tf) & Plan/State JSON (azurerm_role_assignment, AKS, Key Vault, UAMI, Entra FIC)',
          'Live read-only Azure ARM / Microsoft Graph collector',
        ],
        supportedSemantics: [
          'ARM scope hierarchy (Tenant -> Management Group -> Subscription -> Resource Group -> Resource)',
          'Strict scope containment: resource and resource-group Owner / User Access Administrator stay scoped and never escalate to subscription-wide tz:cloud-admin',
          'AKS Workload Identity & Entra Federated Identity Credential (FIC) subject/claims evaluation',
        ],
        supportedConditions: [
          'ARM scope prefix containment for Key Vault, Storage, and AKS assets',
          'Entra directory roles (Global Administrator, Privileged Role Administrator)',
        ],
        explicitUnmodeledGaps: [
          'Azure ABAC role assignment condition expressions (Microsoft.Storage/storageAccounts/blobServices/... conditions)',
          'Azure Policy Deny/Modify assignments and Blueprints',
          'Key Vault legacy Access Policies vs RBAC mode overrides when Vault properties omit enable_rbac_authorization',
        ],
        failClosedBehavior:
          'Unrecognized ARM scopes emit scoped non-TierZero assets with evidenceState = UNKNOWN rather than fabricating subscription-wide takeover.',
        liveOracleCli: 'az role assignment list',
        externalConformance: [
          {
            name: 'Azure ARM Scope & Multi-Cloud Release Gates',
            repo: 'iancuuandrei/Shear',
            license: 'MIT',
            commitSha: 'HEAD',
            corpusPath: 'packages/core/src/reassessmentReleaseGates.test.ts',
            vectorsVerified: 'Single-resource vs Resource-Group vs Subscription Owner scope separation + AzureGoat/CloudGoat-Azure corpora',
          },
        ],
      },
      {
        id: 'okta-entra',
        displayName: 'Enterprise IdP (Okta & Microsoft Entra ID SSO, CA, PIM)',
        supportedInputs: [
          'Okta Export JSON (users, groups, apps, Sign-On policies, factors)',
          'Entra ID Export JSON (users, groups, apps, Conditional Access policies, PIM eligible roles)',
          'Live read-only Okta & Microsoft Graph collectors (with SSRF-guarded nextLink pagination)',
        ],
        supportedSemantics: [
          'Strict (provider, tenantId) isolation: Entra policies never affect Okta users and cross-tenant policies never bleed without an explicit federation bridge',
          'Phishing-resistant MFA requires an ACTIVE ENFORCING policy scoped to principal + target app (enrollment alone yields POSSIBLE, never BLOCKED)',
          'excludeApplications, non-widened includeRoles, report-only state, and Okta universal quantification',
          'Entra PIM unprotected elevation vs approval/MFA-gated PIM latent guards',
        ],
        supportedConditions: [
          'includeUsers / excludeUsers, includeGroups / excludeGroups, includeApplications / excludeApplications',
          'grantOperator AND/OR, authenticationStrength phishing-resistant vs generic MFA',
        ],
        explicitUnmodeledGaps: [
          'Device compliance, named IP locations, risk-based sign-in policies (flagged in unmodeledConditions -> never falsely proves enforcement)',
          'Okta custom OGNL / expression-language policy conditions',
        ],
        failClosedBehavior:
          'Conditional or unmodeled CA/Sign-On policies downgrade to POSSIBLE/UNKNOWN (kept in G+ upper bound) instead of falsely blocking login edges.',
        externalConformance: [
          {
            name: 'Okta/Entra Provider & Tenant Isolation + Enrollment-vs-Enforcement Suite',
            repo: 'iancuuandrei/Shear',
            license: 'MIT',
            commitSha: 'HEAD',
            corpusPath: 'packages/core/src/reassessmentReleaseGates.test.ts',
            vectorsVerified: 'Cross-provider bleed control + enrollment-vs-enforcement + 24-case F9 guardrail matrix',
          },
        ],
      },
      {
        id: 'github-actions',
        displayName: 'CI/CD & GitOps (GitHub Actions OIDC, Argo CD, Flux)',
        supportedInputs: [
          '.github/workflows/*.yml',
          'Argo CD Application / ApplicationSet / AppProject & Flux GitRepository / Kustomization YAML',
        ],
        supportedSemantics: [
          'Per-context (event, ref, environment) OIDC evaluation: multi-trigger workflows (push + pull_request) preserve valid push OIDC edges while blocking only when every feasible context is excluded',
          'Missing cloud trust policies emit POSSIBLE edges (never silently dropped or falsely proven)',
          'pull_request_target pwn-request, script injection, unpinned actions, artifact poisoning, self-hosted PR runners',
        ],
        supportedConditions: [
          'AWS/GCP/Azure OIDC sub claim pinning (ref:refs/heads/<branch>, environment:<name>, pull_request, wildcard)',
        ],
        explicitUnmodeledGaps: [
          'Dynamic job-level `if:` runtime expressions & reusable workflow nested `workflow_call` input substitution',
          'GitHub Organization/Repository custom OIDC subject claim templates',
        ],
        failClosedBehavior:
          'When cloud trust policies are absent, OIDC edges are tagged POSSIBLE (included in G+, excluded from G-).',
        externalConformance: [
          {
            name: 'Multi-Trigger OIDC & Real GHA/GitOps Corpora',
            repo: 'iancuuandrei/Shear',
            license: 'MIT',
            commitSha: 'HEAD',
            corpusPath: 'packages/core/src/cicd.test.ts',
            vectorsVerified: 'zizmor-gha, github-actions-goat, poutine-gha, flux2-multi-tenancy + multi-trigger push+PR gates',
          },
        ],
      },
      {
        id: 'mesh-ebpf',
        displayName: 'Service Mesh L7 & Runtime eBPF Availability (Istio, Cilium, Hubble, Tetragon, Falco)',
        supportedInputs: [
          'Istio Gateway, VirtualService, AuthorizationPolicy, PeerAuthentication',
          'CiliumNetworkPolicy (CNP) & CiliumClusterwideNetworkPolicy (CCNP)',
          'Hubble flow NDJSON, Tetragon exec/syscall NDJSON, Falco alert NDJSON',
        ],
        supportedSemantics: [
          'Canonical (apiGroup, kind, namespace, name) policy replacement/deletion across K8s NetworkPolicy, Istio AuthorizationPolicy, and Cilium CNP/CCNP',
          'Unified full-plan counterfactual availability verification across CLI, MCP, UI, and reports',
          'Strict separation of measured traffic preservation (liveRpsPreservedPct) from declared dependency breakage (including 0-RPS quiet required routes)',
        ],
        supportedConditions: [
          'Istio ALLOW/DENY/CUSTOM actions, method/path/principal/namespace rules',
          'Cilium L3/L4/L7 HTTP rules, entities (world/cluster/kube-apiserver/host), CIDR/CIDRSet',
        ],
        explicitUnmodeledGaps: [
          'Cilium toFQDNs / toServices / toGroups / authentication rules (explicitly flagged in unsupportedPolicyFeatures -> UNVERIFIED)',
          'Istio CUSTOM external authorizer runtime decisions and CEL `when` conditions (flagged -> UNVERIFIED)',
          'EnvoyFilter raw Lua/WASM filters',
        ],
        failClosedBehavior:
          'Missing telemetry or unmodeled policy features return availabilityStatus = UNVERIFIED and zeroDowntimeVerified = false; broken quiet required dependencies return DISRUPTIVE.',
        liveOracleCli: 'istioctl x authz check / cilium policy validate',
        externalConformance: [
          {
            name: 'Official Cilium Upstream Example Policies',
            repo: 'cilium/cilium',
            license: 'Apache-2.0',
            commitSha: '28a6f5a5f41a2b1ef2b83e9f9d601e0f90de2e80',
            corpusPath: 'benchmarks/corpora/external-conformance/cilium-policies',
            vectorsVerified: '10 upstream L3/L4/L7/clusterwide policy files (11/11 docs parsed, 0 malformed)',
          },
          {
            name: 'Official Istio Upstream AuthorizationPolicy Builder Fixtures',
            repo: 'istio/istio',
            license: 'Apache-2.0',
            commitSha: '2131a0a6725e00a6173c85fd0af46727d079e6fe',
            corpusPath: 'benchmarks/corpora/external-conformance/istio-authz',
            vectorsVerified: '16 upstream AuthorizationPolicy test manifests (29/29 docs parsed, 0 malformed)',
          },
        ],
      },
      {
        id: 'supply-chain-vex',
        displayName: 'Supply Chain, 7-Layer Call-Graph Reachability & OpenVEX v0.2.0',
        supportedInputs: [
          'CycloneDX 1.4-1.6, SPDX 2.2-2.3, Trivy JSON/K8s, Grype JSON, OpenVEX v0.2.0, OSV JSON, CISA KEV, EPSS CSV',
          'JS/TS, Python, Go, Java, Rust source files + SCIP binary protobuf/JSON + Go govulncheck -json + runtime traces',
        ],
        supportedSemantics: [
          'Strict product + subcomponent OpenVEX v0.2.0 scope binding on both export (--vex-out) and import/matching',
          'Unbounded call-graph BFS traversal with explicit dynamic-barrier detection (eval/reflection/dynamic import)',
          'Automatic not_affected suppression & edge pruning strictly gated on explicit complete workload build/source inventory attestation',
        ],
        supportedConditions: [
          'PEP 440, SemVer, and dpkg version range ordering; explicit digest/tag OCI matching',
        ],
        explicitUnmodeledGaps: [
          'C/C++ native binary call graphs and unattested partial source drops',
          'OSV GIT commit-hash ranges without repo checkout (evaluated fail-closed as unknown/affected)',
        ],
        failClosedBehavior:
          'Unscoped negative VEX statements are rejected; partial/unattested source uploads stay PARTIAL with 0 auto-VEX not_affected suppressions and 0 pruned CVE edges.',
        externalConformance: [
          {
            name: 'steven1518/vex-bench & Real Multi-Language Call-Graph Corpora',
            repo: 'steven1518/vex-bench',
            license: 'MIT',
            commitSha: '80cddeac3132',
            corpusPath: 'benchmarks/corpora/SOURCES.json',
            vectorsVerified: '75/75 product-scoped VEX state propagation (labels supplied as VEX input) + 4-language call-graph matrix: 24/40 decided without inventory attestation, 40/40 with it + CLI two-product round-trip gate',
          },
        ],
      },
    ],
  };
}
