import type {
  AttackEdgeKind,
  CloudDataAssetSpec,
  CompiledGraph,
  CutCategory,
  EdgeEvidenceProvenance,
  EdgeEvidenceState,
  GraphEdge,
  GraphNode,
  MultiCloudBundle,
  RemediationKind,
  Severity,
} from '../model/types.js';
import { TECHNIQUES } from '../model/techniques.js';
import type { ParsedDocument } from '../parser/k8sParser.js';
import {
  analyzeAzureFicExpression,
  analyzeGcpWifCondition,
  type ParsedMultiCloudBundle,
} from '../parser/multiCloudParser.js';
import {
  evaluateWorkflowOidcContexts,
  type WorkflowOidcEvaluation,
  type WorkflowOidcTrustPolicy,
} from './cicdCompiler.js';

// ============================================================================
// Multi-Cloud (AWS + GCP/GKE + Azure/AKS) & Cross-Cloud Pivot Graph Compiler
// Pure TypeScript — ZERO node:* imports (identical Node CLI & Browser WASM)
// Obeys Law W3-3: |:TierZero| <= 5 (single canonical 5th sink `tz:cloud-data`)
// ============================================================================

const TZ_CLUSTER_ADMIN = 'tz:cluster-admin';
const TZ_CLOUD_ADMIN = 'tz:cloud-admin';
const TZ_CLOUD_DATA = 'tz:cloud-data';
const INTERNET_ID = 'entry:internet';
const FORK_PR_ENTRY_ID = 'entry:github-fork-pr';

// GCP IAM roles / permissions taxonomy (Rhino Security Labs & Stratus Red Team)
const GCP_DIRECT_CLOUD_ADMIN_ROLES = new Set([
  'roles/owner',
  'roles/resourcemanager.organizationadmin',
  'roles/resourcemanager.folderadmin',
]);

const GCP_ESCALATE_CLOUD_ADMIN_ROLES = new Set([
  'roles/editor',
  'roles/iam.securityadmin',
  'roles/iam.organizationroleadmin',
  'roles/iam.roleadmin',
  'roles/resourcemanager.projectiamadmin',
  'roles/resourcemanager.folderiamadmin',
]);

const GCP_GKE_ADMIN_ROLES = new Set([
  'roles/container.admin',
  'roles/container.clusteradmin',
]);

const GCP_SA_KEY_OR_TOKEN_ROLES = new Set([
  'roles/iam.serviceaccountkeyadmin',
  'roles/iam.serviceaccounttokencreator',
  'roles/iam.serviceaccountadmin',
]);

const GCP_COMPUTE_LAUNCH_ROLES = new Set([
  'roles/compute.instanceadmin',
  'roles/compute.instanceadmin.v1',
  'roles/compute.admin',
  'roles/cloudfunctions.developer',
  'roles/cloudfunctions.admin',
  'roles/run.admin',
  'roles/cloudbuild.builds.editor',
  'roles/deploymentmanager.editor',
  'roles/dataproc.editor',
  'roles/dataflow.developer',
]);

const GCP_COMPUTE_LAUNCH_PERMS = new Set([
  'compute.instances.create',
  'compute.instances.setmetadata',
  'cloudfunctions.functions.create',
  'cloudfunctions.functions.update',
  'run.services.create',
  'run.services.update',
  'cloudbuild.builds.create',
  'deploymentmanager.deployments.create',
]);

const GCP_SECRET_READ_ROLES = new Set([
  'roles/secretmanager.secretaccessor',
  'roles/secretmanager.admin',
]);

const GCP_DATA_READ_ROLES = new Set([
  'roles/bigquery.admin',
  'roles/bigquery.dataowner',
  'roles/bigquery.dataeditor',
  'roles/bigquery.dataviewer',
  'roles/storage.admin',
  'roles/storage.objectadmin',
  'roles/storage.objectviewer',
  'bigquery:owner',
  'bigquery:writer',
  'bigquery:reader',
]);

// Azure RBAC roles taxonomy
const AZURE_DIRECT_CLOUD_ADMIN_ROLES = new Set([
  'owner',
  'global administrator',
  'privileged role administrator',
]);

const AZURE_ESCALATE_RBAC_ROLES = new Set([
  'user access administrator',
  'role based access control administrator',
]);

const AZURE_AKS_RBAC_ADMIN_ROLES = new Set([
  'azure kubernetes service rbac cluster admin',
  'azure kubernetes service rbac admin',
]);

const AZURE_AKS_LOCAL_ADMIN_ROLES = new Set([
  'azure kubernetes service cluster admin role',
  'contributor',
]);

const AZURE_KV_READ_ROLES = new Set([
  'key vault administrator',
  'key vault secrets user',
  'key vault secrets officer',
  'key vault crypto officer',
  'key vault crypto user',
]);

const AZURE_STORAGE_DATA_ROLES = new Set([
  'storage blob data owner',
  'storage blob data contributor',
  'storage blob data reader',
]);

function slug(s: string): string {
  return s
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64) || 'item';
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v));
}

function asStrArray(v: unknown): string[] {
  if (Array.isArray(v)) return v.map((x) => String(x)).filter(Boolean);
  return typeof v === 'string' && v ? [v] : [];
}

function safeParseJson(raw?: string): Record<string, unknown> | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function matchesWildcard(pattern: string, target: string): boolean {
  if (pattern === '*') return true;
  if (!pattern.includes('*') && !pattern.includes('?')) {
    return pattern.toLowerCase() === target.toLowerCase();
  }
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i').test(target);
}

interface ParsedAzureScope {
  kind:
    | 'tenant'
    | 'management-group'
    | 'subscription'
    | 'resource-group'
    | 'resource'
    | 'hcl-resource'
    | 'unknown';
  subscriptionId?: string;
  resourceGroup?: string;
  provider?: string;
  resourceType?: string;
  resourceName?: string;
  subResourceType?: string;
  subResourceName?: string;
  hclResourceType?: string;
  hclLabel?: string;
  hclName?: string;
  rawLower: string;
}

function parseAzureArmScope(rawScope: string): ParsedAzureScope {
  const trimmed = rawScope.trim().replace(/\/+$/, '') || '/';
  const rawLower = trimmed.toLowerCase();

  if (rawLower === '/' || rawLower === '/tenant' || rawLower === 'tenant') {
    return { kind: 'tenant', rawLower };
  }

  if (/^\/providers\/microsoft\.management\/managementgroups\/[^/]+$/i.test(trimmed)) {
    return { kind: 'management-group', rawLower };
  }

  const hclMatch = /^hcl:(azurerm_[a-z0-9_]+):([^:]+):(.+)$/i.exec(trimmed);
  if (hclMatch) {
    return {
      kind: 'hcl-resource',
      hclResourceType: hclMatch[1].toLowerCase(),
      hclLabel: hclMatch[2].toLowerCase(),
      hclName: hclMatch[3].toLowerCase(),
      rawLower,
    };
  }

  const fullResMatch =
    /^\/subscriptions\/([^/]+)\/resourcegroups\/([^/]+)\/providers\/([^/]+)\/([^/]+)\/([^/]+)(?:\/(.*))?$/i.exec(
      trimmed
    );
  if (fullResMatch) {
    const tail = fullResMatch[6] ?? '';
    const contMatch = /(?:^|\/)blobservices\/default\/containers\/([^/]+)/i.exec(tail);
    return {
      kind: 'resource',
      subscriptionId: fullResMatch[1].toLowerCase(),
      resourceGroup: fullResMatch[2].toLowerCase(),
      provider: fullResMatch[3].toLowerCase(),
      resourceType: fullResMatch[4].toLowerCase(),
      resourceName: fullResMatch[5].toLowerCase(),
      ...(contMatch
        ? { subResourceType: 'containers', subResourceName: contMatch[1].toLowerCase() }
        : {}),
      rawLower,
    };
  }

  const subResMatch =
    /^\/subscriptions\/([^/]+)\/providers\/([^/]+)\/([^/]+)\/([^/]+)/i.exec(trimmed);
  if (subResMatch) {
    return {
      kind: 'resource',
      subscriptionId: subResMatch[1].toLowerCase(),
      provider: subResMatch[2].toLowerCase(),
      resourceType: subResMatch[3].toLowerCase(),
      resourceName: subResMatch[4].toLowerCase(),
      rawLower,
    };
  }

  const rgMatch = /^\/subscriptions\/([^/]+)\/resourcegroups\/([^/]+)$/i.exec(trimmed);
  if (rgMatch) {
    return {
      kind: 'resource-group',
      subscriptionId: rgMatch[1].toLowerCase(),
      resourceGroup: rgMatch[2].toLowerCase(),
      rawLower,
    };
  }

  const subMatch = /^\/subscriptions\/([^/]+)$/i.exec(trimmed);
  if (subMatch) {
    return {
      kind: 'subscription',
      subscriptionId: subMatch[1].toLowerCase(),
      rawLower,
    };
  }

  return { kind: 'unknown', rawLower };
}

function azureSubscriptionsCompatible(
  scopeSub: string | undefined,
  assetSub: string | undefined
): boolean {
  if (!scopeSub || !assetSub) return true;
  if (scopeSub === 'current' || assetSub === 'current') return true;
  return scopeSub === assetSub;
}

function extractAzureDataAssetAncestry(
  da: CloudDataAssetSpec,
  knownArmByVaultName: Map<string, { subscriptionId?: string; resourceGroup?: string }>
): {
  subscriptionId?: string;
  resourceGroup?: string;
  resourceName: string;
  containerName?: string;
} {
  const extra = da as unknown as Record<string, unknown>;
  const candidates = [
    typeof extra.resourceId === 'string' ? extra.resourceId : '',
    typeof extra.armId === 'string' ? extra.armId : '',
    typeof extra.scope === 'string' ? extra.scope : '',
    da.id,
    da.name,
  ].filter(Boolean);

  let subscriptionId =
    typeof extra.subscriptionId === 'string' && extra.subscriptionId.trim()
      ? extra.subscriptionId.trim().toLowerCase()
      : undefined;
  let resourceGroup =
    typeof extra.resourceGroup === 'string' && extra.resourceGroup.trim()
      ? extra.resourceGroup.trim().toLowerCase()
      : undefined;
  let resourceName =
    da.assetType === 'azure-storage'
      ? da.name.split('/')[0].toLowerCase()
      : da.name.toLowerCase();
  let containerName =
    da.assetType === 'azure-storage' && da.name.includes('/')
      ? da.name.split('/')[1]?.toLowerCase()
      : undefined;

  for (const cand of candidates) {
    const parsed = parseAzureArmScope(cand);
    if (parsed.subscriptionId && !subscriptionId) subscriptionId = parsed.subscriptionId;
    if (parsed.resourceGroup && !resourceGroup) resourceGroup = parsed.resourceGroup;
    if (parsed.kind === 'resource' && parsed.resourceName) {
      resourceName = parsed.resourceName;
      if (parsed.subResourceType === 'containers' && parsed.subResourceName && !containerName) {
        containerName = parsed.subResourceName;
      }
    }
  }

  if (da.assetType === 'keyvault' && (!subscriptionId || !resourceGroup)) {
    const hint = knownArmByVaultName.get(resourceName);
    if (hint) {
      if (!subscriptionId && hint.subscriptionId) subscriptionId = hint.subscriptionId;
      if (!resourceGroup && hint.resourceGroup) resourceGroup = hint.resourceGroup;
    }
  }

  return { subscriptionId, resourceGroup, resourceName, containerName };
}

function azureScopeMatchesDataAsset(
  raScope: string,
  da: CloudDataAssetSpec,
  expectedAssetType: 'keyvault' | 'azure-storage',
  knownArmByVaultName: Map<string, { subscriptionId?: string; resourceGroup?: string }>
): boolean {
  const scope = parseAzureArmScope(raScope);
  const asset = extractAzureDataAssetAncestry(da, knownArmByVaultName);

  if (scope.kind === 'tenant' || scope.kind === 'management-group') {
    return true;
  }

  if (scope.kind === 'subscription') {
    return azureSubscriptionsCompatible(scope.subscriptionId, asset.subscriptionId);
  }

  if (scope.kind === 'resource-group') {
    if (!azureSubscriptionsCompatible(scope.subscriptionId, asset.subscriptionId)) {
      return false;
    }
    // Require explicit resource group ancestry match
    if (!asset.resourceGroup) return false;
    return scope.resourceGroup === asset.resourceGroup;
  }

  if (scope.kind === 'resource') {
    if (!azureSubscriptionsCompatible(scope.subscriptionId, asset.subscriptionId)) {
      return false;
    }
    if (asset.resourceGroup && scope.resourceGroup && scope.resourceGroup !== asset.resourceGroup) {
      return false;
    }
    if (expectedAssetType === 'keyvault') {
      return (
        scope.provider === 'microsoft.keyvault' &&
        scope.resourceType === 'vaults' &&
        scope.resourceName === asset.resourceName
      );
    }
    const acctMatches =
      scope.provider === 'microsoft.storage' &&
      scope.resourceType === 'storageaccounts' &&
      scope.resourceName === asset.resourceName;
    if (!acctMatches) return false;
    if (scope.subResourceType === 'containers' && scope.subResourceName && asset.containerName) {
      return scope.subResourceName === asset.containerName;
    }
    return true;
  }

  if (scope.kind === 'hcl-resource') {
    const expectedHclType =
      expectedAssetType === 'keyvault' ? 'azurerm_key_vault' : 'azurerm_storage_account';
    return (
      scope.hclResourceType === expectedHclType &&
      (scope.hclName === asset.resourceName || scope.hclLabel === asset.resourceName)
    );
  }

  // Fallback for unknown non-ARM format: exact ID or exact resource name equality only
  return scope.rawLower === da.id.toLowerCase() || scope.rawLower === asset.resourceName;
}

/**
 * Compiles Multi-Cloud Terraform HCL2 (AWS + GCP/GKE + Azure/AKS + Cross-Cloud WIF + Cloud Data Crown Jewels)
 * onto an existing KubeCut `CompiledGraph`.
 *
 * - Strictly preserves `|:TierZero| <= 5` (single canonical 5th sink `tz:cloud-data`, lazily materialized).
 * - Snaps GCP SAs, Azure UAMIs (via 3-way alias resolver), and AWS roles onto existing `:CloudRole:Portal` nodes.
 * - Links GitHub Actions OIDC (`gha:wf:...` `:Pipeline`) across AWS, GCP, and Azure simultaneously.
 */
export function compileMultiCloudGraph(
  graph: CompiledGraph,
  bundle: MultiCloudBundle,
  _k8sDocs?: ParsedDocument[]
): CompiledGraph {
  const start = performance.now();
  const parsedBundle = bundle as ParsedMultiCloudBundle;

  const hasAnyWork =
    bundle.gcpBindings.length > 0 ||
    bundle.gcpWifProviders.length > 0 ||
    bundle.gkeClusters.length > 0 ||
    bundle.azureRoleAssignments.length > 0 ||
    bundle.azureUamis.length > 0 ||
    bundle.azureFics.length > 0 ||
    bundle.aksClusters.length > 0 ||
    bundle.dataAssets.length > 0 ||
    bundle.awsExtraPolicies.length > 0;

  if (!hasAnyWork) {
    return graph;
  }

  // Clone node & edge tables so we never mutate caller inputs
  const nodeMap = new Map<string, GraphNode>();
  for (const n of graph.nodes) {
    nodeMap.set(n.id, { ...n, metadata: { ...n.metadata } });
  }
  const edges: GraphEdge[] = [...graph.edges];
  const blockedEdges: GraphEdge[] = [...(graph.blockedEdges ?? [])];
  const edgeDedup = new Set<string>(edges.map((e) => `${e.from}|${e.to}|${e.kind}|${e.cutId}`));
  const blockedEdgeDedup = new Set<string>(
    blockedEdges.map((e) => `${e.from}|${e.to}|${e.kind}|${e.cutId}`)
  );
  let edgeSeq = edges.length + blockedEdges.length + 1;

  const ensureNode = (node: GraphNode): string => {
    const existing = nodeMap.get(node.id);
    if (existing) {
      if (node.isPortal) existing.isPortal = true;
      if (node.internetExposed) existing.internetExposed = true;
      if (node.isEntryPoint) existing.isEntryPoint = true;
      existing.metadata = { ...existing.metadata, ...node.metadata };
      return existing.id;
    }
    nodeMap.set(node.id, node);
    return node.id;
  };

  const addEdge = (params: {
    from: string;
    to: string;
    kind: AttackEdgeKind;
    cutId: string;
    remediable: boolean;
    remediationKind: RemediationKind | 'none';
    remediationTitle: string;
    remediationSummary: string;
    remediationPatch: string;
    reason: string;
    sourceFile: string;
    sourceLine: number;
    resourceRef: string;
    severityOverride?: Severity;
    cutCategory?: CutCategory;
    evidenceState?: EdgeEvidenceState;
    evidenceReason?: string;
    evidenceProvenance?: EdgeEvidenceProvenance;
  }): void => {
    if (params.from === params.to) return;
    const dedupKey = `${params.from}|${params.to}|${params.kind}|${params.cutId}`;
    if (edgeDedup.has(dedupKey)) return;
    edgeDedup.add(dedupKey);
    const meta = TECHNIQUES[params.kind];
    edges.push({
      id: `mc-e-${edgeSeq++}`,
      from: params.from,
      to: params.to,
      kind: params.kind,
      layer: meta.layer,
      technique: meta.technique,
      mitreId: meta.mitreId,
      severity: params.severityOverride ?? meta.severity,
      weight: meta.weight,
      remediable: params.remediable,
      cutId: params.cutId,
      remediationKind: params.remediationKind,
      remediationTitle: params.remediationTitle,
      remediationSummary: params.remediationSummary,
      remediationPatch: params.remediationPatch,
      reason: params.reason,
      sourceFile: params.sourceFile,
      sourceLine: params.sourceLine,
      resourceRef: params.resourceRef,
      ...(params.cutCategory ? { cutCategory: params.cutCategory } : {}),
      evidenceState: params.evidenceState ?? 'PROVEN',
      ...(params.evidenceReason ? { evidenceReason: params.evidenceReason } : {}),
      ...(params.evidenceProvenance ? { evidenceProvenance: params.evidenceProvenance } : {}),
    });
  };

  const moveOptimisticOidcEdgesToBlocked = (
    pipeId: string,
    targetRoleId: string,
    detail: string,
    supportingPolicy: { kind: string; name: string; sourceFile: string; sourceLine: number }
  ): void => {
    for (let ei = edges.length - 1; ei >= 0; ei--) {
      if (
        edges[ei].from === pipeId &&
        edges[ei].to === targetRoleId &&
        edges[ei].kind === 'GHA_OIDC_CLOUD_ROLE'
      ) {
        const [removed] = edges.splice(ei, 1);
        const dedupKey = `${removed.from}|${removed.to}|${removed.kind}|${removed.cutId}`;
        if (!blockedEdgeDedup.has(dedupKey)) {
          blockedEdgeDedup.add(dedupKey);
          blockedEdges.push({
            ...removed,
            evidenceState: 'BLOCKED',
            evidenceReason: 'oidc-trust-policy-main-or-env-pinned',
            evidenceProvenance: {
              code: 'oidc-trust-policy-main-or-env-pinned',
              detail,
              supportingPolicies: [supportingPolicy],
              suppressedByGuardrail: true,
            },
          });
        }
      }
    }
  };

  const upgradePossibleOidcEdgesToProven = (
    pipeId: string,
    targetRoleId: string,
    detail: string,
    supportingPolicy: { kind: string; name: string; sourceFile: string; sourceLine: number }
  ): void => {
    for (let ei = 0; ei < edges.length; ei++) {
      const e = edges[ei];
      if (
        e.from === pipeId &&
        e.to === targetRoleId &&
        e.kind === 'GHA_OIDC_CLOUD_ROLE' &&
        e.evidenceState === 'POSSIBLE'
      ) {
        edges[ei] = {
          ...e,
          evidenceState: 'PROVEN',
          evidenceReason: 'oidc-trust-policy-confirmed',
          evidenceProvenance: {
            code: 'oidc-trust-policy-confirmed',
            detail,
            supportingPolicies: [supportingPolicy],
          },
        };
      }
    }
  };

  const ensureInternetEntry = (sourceFile: string, sourceLine: number): string =>
    ensureNode({
      id: INTERNET_ID,
      label: 'EntryPoint',
      kind: 'Internet',
      name: 'Internet (0.0.0.0/0)',
      namespace: 'external',
      tierZero: false,
      isEntryPoint: true,
      internetExposed: true,
      riskScore: 80,
      summary: 'External untrusted internet entry point (0.0.0.0/0)',
      sourceFile,
      sourceLine,
      metadata: { external: true },
    });

  const ensureForkPrEntry = (sourceFile: string, sourceLine: number): string =>
    ensureNode({
      id: FORK_PR_ENTRY_ID,
      label: 'EntryPoint',
      kind: 'ExternalPullRequest',
      name: 'Untrusted External Fork PR',
      namespace: 'external',
      tierZero: false,
      isEntryPoint: true,
      internetExposed: true,
      riskScore: 85,
      summary: 'External untrusted GitHub fork pull request contributor',
      sourceFile,
      sourceLine,
      metadata: { external: true, entryType: 'github-fork-pr' },
    });

  const ensureTierZeroClusterAdmin = (): string =>
    ensureNode({
      id: TZ_CLUSTER_ADMIN,
      label: 'CrownJewel',
      kind: 'TierZeroTarget',
      name: 'Kubernetes cluster-admin',
      namespace: 'cluster',
      tierZero: true,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: 100,
      summary: 'Full administrative control over the Kubernetes cluster (Tier Zero)',
      sourceFile: 'kubecut-canonical',
      sourceLine: 0,
      metadata: { canonicalTarget: 'cluster-admin' },
    });

  const ensureTierZeroCloudAdmin = (): string =>
    ensureNode({
      id: TZ_CLOUD_ADMIN,
      label: 'CrownJewel',
      kind: 'TierZeroTarget',
      name: 'Cloud Account Admin',
      namespace: 'cloud',
      tierZero: true,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: 100,
      summary: 'Administrative takeover of the underlying AWS, GCP, or Azure cloud account (Tier Zero)',
      sourceFile: 'kubecut-canonical',
      sourceLine: 0,
      metadata: { canonicalTarget: 'cloud-admin' },
    });

  /** Law W3-3: Lazily materialize single canonical 5th sink `tz:cloud-data` (keeps |:TierZero| <= 5). */
  const ensureTierZeroCloudData = (): string =>
    ensureNode({
      id: TZ_CLOUD_DATA,
      label: 'CrownJewel',
      kind: 'TierZeroTarget',
      name: 'Cloud Sensitive Data Crown Jewels',
      namespace: 'cloud',
      tierZero: true,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: 100,
      summary: 'Exfiltration or takeover of production cloud databases, secrets vaults, or storage crown jewels (Tier Zero)',
      sourceFile: 'kubecut-canonical',
      sourceLine: 0,
      metadata: { canonicalTarget: 'cloud-data' },
    });

  // =========================================================================
  // IDENTITY ALIAS RESOLVERS (AWS + GCP + 3-Way Azure UAMI Resolver)
  // =========================================================================

  // Pre-index existing graph nodes by kind/provider
  const existingWorkloads: GraphNode[] = [];
  const existingServiceAccounts: GraphNode[] = [];
  const existingPipelines: GraphNode[] = [];
  const awsRoleByArnOrName = new Map<string, string>();
  const gcpSaByEmailOrName = new Map<string, string>();
  const azureIdentityByAlias = new Map<string, string>();
  const saToExistingAzureRole = new Map<string, string>();

  for (const n of nodeMap.values()) {
    if (n.label === 'Workload') existingWorkloads.push(n);
    if (n.label === 'Principal' && n.kind === 'ServiceAccount') existingServiceAccounts.push(n);
    if (n.label === 'Pipeline') existingPipelines.push(n);

    if (n.label === 'CloudRole') {
      const prov = String(n.metadata.provider ?? '').toLowerCase();
      if (prov === 'aws' || n.id.includes('arn:aws:iam::')) {
        const rawArn = n.id.startsWith('cloud:') ? n.id.slice('cloud:'.length) : n.id;
        awsRoleByArnOrName.set(rawArn.toLowerCase(), n.id);
        const shortName = rawArn.includes('/') ? rawArn.split('/').pop()! : n.name;
        awsRoleByArnOrName.set(shortName.toLowerCase(), n.id);
      } else if (prov === 'gcp' || n.id.includes('.gserviceaccount.com')) {
        const raw = n.id.startsWith('cloud:gcp:sa:')
          ? n.id.slice('cloud:gcp:sa:'.length)
          : n.id.startsWith('cloud:')
            ? n.id.slice('cloud:'.length)
            : n.name;
        gcpSaByEmailOrName.set(raw.toLowerCase(), n.id);
        const acct = raw.split('@')[0];
        if (acct) gcpSaByEmailOrName.set(acct.toLowerCase(), n.id);
      } else if (prov === 'azure' || n.id.startsWith('cloud:azure:')) {
        const raw = n.id.startsWith('cloud:azure:uami:')
          ? n.id.slice('cloud:azure:uami:'.length)
          : n.id.startsWith('cloud:')
            ? n.id.slice('cloud:'.length)
            : n.name;
        azureIdentityByAlias.set(raw.toLowerCase(), n.id);
        azureIdentityByAlias.set(n.id.toLowerCase(), n.id);
        azureIdentityByAlias.set(n.name.toLowerCase(), n.id);
      }
    }
  }

  // Record existing K8s SA -> Azure CloudRole links (from `azure.workload.identity/client-id`)
  for (const e of edges) {
    if (e.kind === 'IRSA_ASSUME_CLOUD_ROLE' && e.from.startsWith('sa:')) {
      const target = nodeMap.get(e.to);
      if (target && String(target.metadata.provider ?? '').toLowerCase() === 'azure') {
        saToExistingAzureRole.set(e.from, e.to);
      }
    }
  }

  const resolveAwsRoleNode = (arnOrName: string, sourceFile: string, sourceLine: number): string => {
    const clean = arnOrName.trim();
    const low = clean.toLowerCase();
    const short = clean.includes('/') ? clean.split('/').pop()! : clean;
    const existing = awsRoleByArnOrName.get(low) ?? awsRoleByArnOrName.get(short.toLowerCase());
    if (existing) {
      const node = nodeMap.get(existing);
      if (node) node.isPortal = true;
      return existing;
    }
    const arn = clean.startsWith('arn:') ? clean : `arn:aws:iam::000000000000:role/${short}`;
    const nodeId = `cloud:${arn}`;
    ensureNode({
      id: nodeId,
      label: 'CloudRole',
      kind: 'CloudIAMRole',
      name: short,
      namespace: 'cloud',
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      isPortal: true,
      riskScore: 70,
      summary: `AWS IAM Role ${arn}`,
      sourceFile,
      sourceLine,
      metadata: { provider: 'aws', arn, roleName: short },
    });
    awsRoleByArnOrName.set(arn.toLowerCase(), nodeId);
    awsRoleByArnOrName.set(short.toLowerCase(), nodeId);
    return nodeId;
  };

  const resolveGcpSaNode = (emailOrAccount: string, sourceFile: string, sourceLine: number): string => {
    const clean = emailOrAccount.trim().replace(/^serviceAccount:/i, '');
    const low = clean.toLowerCase();
    const acct = clean.split('@')[0].toLowerCase();
    const existing = gcpSaByEmailOrName.get(low) ?? (clean.includes('@') ? undefined : gcpSaByEmailOrName.get(acct));
    if (existing) {
      const node = nodeMap.get(existing);
      if (node) {
        node.isPortal = true;
        node.metadata.provider = 'gcp';
      }
      gcpSaByEmailOrName.set(low, existing);
      return existing;
    }
    const nodeId = `cloud:gcp:sa:${clean}`;
    ensureNode({
      id: nodeId,
      label: 'CloudRole',
      kind: 'GcpServiceAccount',
      name: clean,
      namespace: 'cloud',
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      isPortal: true,
      riskScore: 70,
      summary: `GCP Service Account ${clean}`,
      sourceFile,
      sourceLine,
      metadata: { provider: 'gcp', email: clean },
    });
    gcpSaByEmailOrName.set(low, nodeId);
    if (acct && !gcpSaByEmailOrName.has(acct)) gcpSaByEmailOrName.set(acct, nodeId);
    return nodeId;
  };

  // Pre-register declared GCP Service Accounts
  for (const sa of parsedBundle.gcpServiceAccounts ?? []) {
    resolveGcpSaNode(sa.email, sa.sourceFile, sa.sourceLine);
  }

  // Build 3-way Azure Identity Alias Table (client_id / principal_id / id / FIC K8s SA snap)
  for (const uami of bundle.azureUamis) {
    const candidateKeys = [uami.clientId, uami.principalId, uami.id, uami.name]
      .filter((x): x is string => Boolean(x))
      .map((x) => x.toLowerCase());

    let canonicalId: string | undefined;
    for (const k of candidateKeys) {
      const hit = azureIdentityByAlias.get(k);
      if (hit) {
        canonicalId = hit;
        break;
      }
    }

    // Smart K8s+TF Join: if a FIC binds a K8s SA to this UAMI and that SA already points to an Azure CloudRole via client-id, SNAP!
    if (!canonicalId) {
      for (const fic of bundle.azureFics) {
        const refLow = fic.parentIdentityRef.toLowerCase();
        if (candidateKeys.includes(refLow)) {
          const analysis = analyzeAzureFicExpression(fic.subject, fic.claimsMatchingExpression, fic.issuer);
          if (analysis.issuerKind === 'aks-oidc' && analysis.k8sNamespace && analysis.k8sServiceAccount) {
            const saId = `sa:${analysis.k8sNamespace}/${analysis.k8sServiceAccount}`;
            const snapped = saToExistingAzureRole.get(saId);
            if (snapped) {
              canonicalId = snapped;
              break;
            }
          }
        }
      }
    }

    if (!canonicalId) {
      canonicalId = `cloud:azure:uami:${uami.name}`;
      ensureNode({
        id: canonicalId,
        label: 'CloudRole',
        kind: 'AzureManagedIdentity',
        name: uami.name,
        namespace: 'cloud',
        tierZero: false,
        isEntryPoint: false,
        internetExposed: false,
        isPortal: true,
        riskScore: 70,
        summary: `Azure User-Assigned Managed Identity ${uami.name}`,
        sourceFile: uami.sourceFile,
        sourceLine: uami.sourceLine,
        metadata: {
          provider: 'azure',
          uamiName: uami.name,
          ...(uami.clientId ? { clientId: uami.clientId } : {}),
          ...(uami.principalId ? { principalId: uami.principalId } : {}),
        },
      });
    } else {
      const existing = nodeMap.get(canonicalId);
      if (existing) {
        existing.isPortal = true;
        existing.metadata.provider = 'azure';
        existing.metadata.uamiName = uami.name;
      }
    }

    for (const k of candidateKeys) {
      azureIdentityByAlias.set(k, canonicalId);
    }
    azureIdentityByAlias.set(canonicalId.toLowerCase(), canonicalId);
  }

  const resolveAzureIdentityNode = (ref: string, sourceFile: string, sourceLine: number): string => {
    const clean = ref.trim();
    const low = clean.toLowerCase();
    const hit = azureIdentityByAlias.get(low);
    if (hit) return hit;

    // Check Azure directory principal table (`azuread_application`, `azuread_service_principal`, `azuread_user`)
    const dirInfo = parsedBundle.azureDirectoryPrincipals?.[clean];
    const displayName = dirInfo?.displayName ?? (clean.startsWith('hcl:') ? clean.split(':')[2] || clean : clean);
    const nodeId = clean.includes('kubelet')
      ? `cloud:azure:aks-kubelet:${slug(displayName)}`
      : `cloud:azure:id:${slug(displayName)}`;
    ensureNode({
      id: nodeId,
      label: 'CloudRole',
      kind: dirInfo?.kind ?? 'AzureIdentity',
      name: displayName,
      namespace: 'cloud',
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      isPortal: true,
      riskScore: 65,
      summary: `Azure Entra Identity ${displayName}`,
      sourceFile,
      sourceLine,
      metadata: { provider: 'azure', ref: clean },
    });
    azureIdentityByAlias.set(low, nodeId);
    azureIdentityByAlias.set(displayName.toLowerCase(), nodeId);
    return nodeId;
  };

  // Helper to materialize a Cloud Data Crown Jewel (:DataAsset:Portal, tierZero: false) and wire CLOUD_DATA_EXFILTRATION -> tz:cloud-data
  const materializeDataAssetWithExfil = (asset: CloudDataAssetSpec): string => {
    ensureNode({
      id: asset.id,
      label: 'DataAsset',
      kind: `CloudData:${asset.assetType}`,
      name: asset.name,
      namespace: 'cloud',
      tierZero: false, // Law W3-3: NEVER tag individual data stores :TierZero!
      isEntryPoint: false,
      internetExposed: asset.publiclyAccessible,
      isPortal: true,
      riskScore: asset.publiclyAccessible ? 95 : 85,
      summary: `${asset.provider.toUpperCase()} ${asset.assetType} data crown jewel "${asset.name}"`,
      sourceFile: asset.sourceFile,
      sourceLine: asset.sourceLine,
      metadata: {
        provider: asset.provider,
        assetType: asset.assetType,
        publiclyAccessible: asset.publiclyAccessible,
        sensitiveDataHint: asset.sensitiveDataHint,
      },
    });
    const tzData = ensureTierZeroCloudData();
    addEdge({
      from: asset.id,
      to: tzData,
      kind: 'CLOUD_DATA_EXFILTRATION',
      cutId: 'none',
      remediable: false,
      remediationKind: 'none',
      remediationTitle: `Protect ${asset.provider.toUpperCase()} ${asset.assetType} "${asset.name}"`,
      remediationSummary: `Compromise of ${asset.name} constitutes Tier-Zero cloud data exfiltration.`,
      remediationPatch: '# Cut upstream identity or public-access edges reaching this DataAsset.',
      reason: `Sensitive/public ${asset.provider.toUpperCase()} ${asset.assetType} "${asset.name}" feeds canonical Tier-Zero data crown jewel tz:cloud-data.`,
      sourceFile: asset.sourceFile,
      sourceLine: asset.sourceLine,
      resourceRef: `${asset.provider}:${asset.assetType}/${asset.name}`,
    });
    return asset.id;
  };

  // Helper: evaluate ALL feasible GitHub Actions trigger contexts for a `:Pipeline` node against a cloud OIDC trust policy
  const evaluatePipelineOidcContexts = (
    pipe: GraphNode,
    trustPolicy: WorkflowOidcTrustPolicy
  ): WorkflowOidcEvaluation => {
    const triggers = String(pipe.metadata.triggers ?? '')
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);
    let triggerBranches: Record<string, string[]> | undefined;
    if (typeof pipe.metadata.triggerBranches === 'string' && pipe.metadata.triggerBranches.trim()) {
      try {
        const parsed = JSON.parse(pipe.metadata.triggerBranches) as unknown;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          triggerBranches = parsed as Record<string, string[]>;
        }
      } catch {
        // Ignore malformed branch metadata
      }
    }
    const environment =
      typeof pipe.metadata.environment === 'string' && pipe.metadata.environment.trim()
        ? pipe.metadata.environment.trim()
        : undefined;
    const repoSlug =
      typeof pipe.metadata.repoSlug === 'string' && pipe.metadata.repoSlug.trim()
        ? pipe.metadata.repoSlug.trim()
        : undefined;
    return evaluateWorkflowOidcContexts(
      triggers,
      triggerBranches,
      environment,
      trustPolicy,
      repoSlug
    );
  };

  const pipelineHasAnyAllowedOidcContext = (
    pipe: GraphNode,
    trustPolicy: WorkflowOidcTrustPolicy
  ): WorkflowOidcEvaluation => evaluatePipelineOidcContexts(pipe, trustPolicy);

  // =========================================================================
  // PHASE 1: AWS HCL2 Extra Policies (jsonencode / data.aws_iam_policy_document)
  // =========================================================================
  for (const awsRole of bundle.awsExtraPolicies) {
    const roleNodeId = resolveAwsRoleNode(awsRole.roleArn, awsRole.sourceFile, awsRole.sourceLine);

    // 1a. Evaluate Trust Policy (EKS IRSA wildcard, GitHub OIDC, cross-role AssumeRole)
    const trustDoc = safeParseJson(awsRole.trustPolicyJson);
    if (trustDoc && trustDoc.Statement) {
      const stmts = Array.isArray(trustDoc.Statement) ? trustDoc.Statement : [trustDoc.Statement];
      for (const st of stmts) {
        if (!isPlainObject(st) || String(st.Effect ?? '').toLowerCase() !== 'allow') continue;
        const principal = isPlainObject(st.Principal) ? st.Principal : {};
        const fedStr = asStrArray(principal.Federated).join(' ').toLowerCase();
        const awsPrincipals = asStrArray(principal.AWS);
        const cond = isPlainObject(st.Condition) ? st.Condition : {};

        // GitHub Actions OIDC trust
        if (fedStr.includes('token.actions.githubusercontent.com')) {
          const eqObj = isPlainObject(cond.StringEquals) ? cond.StringEquals : {};
          const likeObj = isPlainObject(cond.StringLike) ? cond.StringLike : {};
          const eqSubs = asStrArray(eqObj['token.actions.githubusercontent.com:sub']);
          const likeSubs = asStrArray(likeObj['token.actions.githubusercontent.com:sub']);
          const allSubs = [...eqSubs, ...likeSubs];

          const isMainOrEnvPinned =
            eqSubs.length > 0 &&
            likeSubs.length === 0 &&
            eqSubs.every(
              (s) =>
                !s.includes('*') &&
                (/:ref:refs\/heads\/(?:main|master)$/i.test(s) || /:environment:[^:*]+$/i.test(s))
            );
          const isWildcard =
            !isMainOrEnvPinned &&
            (allSubs.length === 0 || likeSubs.length > 0 || allSubs.some((s) => s.includes('*') || s.includes('?')));

          const trustSupport = {
            kind: 'AwsIamTrustPolicy',
            name: awsRole.roleName,
            sourceFile: awsRole.sourceFile,
            sourceLine: awsRole.sourceLine,
          };

          for (const pipe of existingPipelines) {
            if (!pipe.metadata.hasIdTokenWrite) continue;
            const oidcEval = pipelineHasAnyAllowedOidcContext(pipe, {
              isWildcard,
              isMainOrEnvPinned,
              subPatterns: allSubs,
            });
            if (oidcEval.allBlocked) {
              // Move optimistic GHA_OIDC_CLOUD_ROLE edge into blockedEdges ONLY when EVERY feasible context is excluded
              moveOptimisticOidcEdgesToBlocked(
                pipe.id,
                roleNodeId,
                `AWS IAM trust policy on ${awsRole.roleName} pins StringEquals token.actions.githubusercontent.com:sub (${eqSubs.join(', ')}), excluding all feasible trigger contexts of workflow job ${pipe.name} (${oidcEval.contexts.map((c) => c.label).join(', ')}).`,
                trustSupport
              );
              continue;
            }
            const matchedContextStr = oidcEval.matchedLabels.join(', ');
            // At least one feasible workflow trigger context satisfies trust policy -> upgrade POSSIBLE to PROVEN!
            upgradePossibleOidcEdgesToProven(
              pipe.id,
              roleNodeId,
              `AWS IAM trust policy on ${awsRole.roleName} confirms GitHub OIDC assumption for workflow job ${pipe.name} in context(s) [${matchedContextStr}].`,
              trustSupport
            );
            if (isWildcard) {
              addEdge({
                from: pipe.id,
                to: roleNodeId,
                kind: 'GHA_OIDC_WILDCARD_TRUST',
                cutId: `gha-oidc:${awsRole.roleName}`,
                remediable: true,
                remediationKind: 'pin-cicd-oidc',
                remediationTitle: `Pin GitHub OIDC sub claim with StringEquals on AWS IAM role ${awsRole.roleName}`,
                remediationSummary: `AWS IAM trust policy allows wildcard/missing token.actions.githubusercontent.com:sub (${allSubs.join(', ') || 'missing'}).`,
                remediationPatch: `# In ${awsRole.sourceFile}:${awsRole.sourceLine} — replace StringLike with StringEquals pinned to exact repo + main/environment`,
                reason: `AWS IAM role ${awsRole.roleName} trusts GitHub OIDC with wildcard/unpinned sub claim (${allSubs.join(', ') || 'missing'}) via [${matchedContextStr}].`,
                sourceFile: awsRole.sourceFile,
                sourceLine: awsRole.sourceLine,
                resourceRef: `aws_iam_role.${awsRole.roleName}`,
                cutCategory: 'identity',
                evidenceState: 'PROVEN',
                evidenceReason: 'oidc-trust-policy-wildcard-confirmed',
                evidenceProvenance: {
                  code: 'oidc-trust-policy-wildcard-confirmed',
                  detail: `AWS IAM trust policy on ${awsRole.roleName} allows wildcard/unpinned GitHub OIDC subject claims for contexts [${matchedContextStr}] (${allSubs.join(', ') || 'missing'}).`,
                  supportingPolicies: [trustSupport],
                },
              });
            } else {
              const alreadyLinked = edges.some(
                (e) =>
                  e.from === pipe.id &&
                  e.to === roleNodeId &&
                  (e.kind === 'GHA_OIDC_CLOUD_ROLE' || e.kind === 'GHA_OIDC_WILDCARD_TRUST')
              );
              if (!alreadyLinked) {
                addEdge({
                  from: pipe.id,
                  to: roleNodeId,
                  kind: 'GHA_OIDC_CLOUD_ROLE',
                  cutId: `gha-oidc:${awsRole.roleName}`,
                  remediable: true,
                  remediationKind: 'pin-cicd-oidc',
                  remediationTitle: `Scope GitHub OIDC trust on AWS IAM role ${awsRole.roleName}`,
                  remediationSummary: `Pipeline ${pipe.name} can exchange GitHub OIDC JWT for AWS IAM role ${awsRole.roleName} under context(s) [${matchedContextStr}].`,
                  remediationPatch: `# In ${awsRole.sourceFile}:${awsRole.sourceLine} — pin StringEquals token.actions.githubusercontent.com:sub to protected environment`,
                  reason: `Pipeline ${pipe.name} assumes AWS role ${awsRole.roleName} via GitHub OIDC under allowed trigger context(s) [${matchedContextStr}].`,
                  sourceFile: awsRole.sourceFile,
                  sourceLine: awsRole.sourceLine,
                  resourceRef: `aws_iam_role.${awsRole.roleName}`,
                  cutCategory: 'identity',
                  evidenceState: 'PROVEN',
                  evidenceReason: 'oidc-trust-policy-confirmed',
                  evidenceProvenance: {
                    code: 'oidc-trust-policy-confirmed',
                    detail: `AWS IAM trust policy on ${awsRole.roleName} confirms GitHub OIDC assumption for workflow job ${pipe.name} in context(s) [${matchedContextStr}].`,
                    supportingPolicies: [trustSupport],
                  },
                });
              }
            }
          }
        }

        // Cross-Cloud GCP Service Account -> AWS IAM Role OIDC Federation (`accounts.google.com`)
        if (fedStr.includes('accounts.google.com')) {
          const eqObj = isPlainObject(cond.StringEquals) ? cond.StringEquals : {};
          const likeObj = isPlainObject(cond.StringLike) ? cond.StringLike : {};
          const eqSubs = [
            ...asStrArray(eqObj['accounts.google.com:sub']),
            ...asStrArray(eqObj['accounts.google.com:oaud']),
          ];
          const likeSubs = [
            ...asStrArray(likeObj['accounts.google.com:sub']),
            ...asStrArray(likeObj['accounts.google.com:oaud']),
          ];
          const isStrictlyPinned =
            eqSubs.length > 0 && likeSubs.length === 0 && eqSubs.every((s) => !s.includes('*') && !s.includes('?'));
          if (!isStrictlyPinned) {
            const uniqueGcpSAs = new Set<string>(gcpSaByEmailOrName.values());
            for (const gcpSaId of uniqueGcpSAs) {
              addEdge({
                from: gcpSaId,
                to: roleNodeId,
                kind: 'CROSS_CLOUD_WIF_WILDCARD',
                cutId: `aws-trust:${awsRole.roleName}:pin-google-oidc`,
                remediable: true,
                remediationKind: 'pin-wif-condition',
                remediationTitle: `Pin accounts.google.com:sub via StringEquals on AWS IAM role ${awsRole.roleName}`,
                remediationSummary: `AWS IAM role ${awsRole.roleName} trusts accounts.google.com without a strict StringEquals :sub pin, allowing GCP Service Accounts to assume it.`,
                remediationPatch: `# In ${awsRole.sourceFile}:${awsRole.sourceLine} — add Condition { StringEquals = { "accounts.google.com:sub" = "<exact-gcp-sa-unique-id>" } }`,
                reason: `AWS IAM role ${awsRole.roleName} trusts Federated Principal "accounts.google.com" without a strict StringEquals :sub pin.`,
                sourceFile: awsRole.sourceFile,
                sourceLine: awsRole.sourceLine,
                resourceRef: `aws_iam_role.${awsRole.roleName}`,
                cutCategory: 'identity',
              });
            }
          }
        }

        // Cross-role AWS sts:AssumeRole trust
        for (const pArn of awsPrincipals) {
          if (pArn.includes(':role/')) {
            const srcId = resolveAwsRoleNode(pArn, awsRole.sourceFile, awsRole.sourceLine);
            addEdge({
              from: srcId,
              to: roleNodeId,
              kind: 'CLOUD_IAM_ASSUME_ROLE',
              cutId: `aws-trust:${awsRole.roleName}`,
              remediable: true,
              remediationKind: 'least-privilege-cloud-iam',
              remediationTitle: `Restrict sts:AssumeRole trust on AWS IAM role ${awsRole.roleName}`,
              remediationSummary: `AWS IAM role ${pArn} is trusted to assume ${awsRole.roleName}.`,
              remediationPatch: `# Remove ${pArn} from assume_role_policy of ${awsRole.roleName} (${awsRole.sourceFile}:${awsRole.sourceLine})`,
              reason: `AWS IAM role ${awsRole.roleName} trusts ${pArn} via assume_role_policy.`,
              sourceFile: awsRole.sourceFile,
              sourceLine: awsRole.sourceLine,
              resourceRef: `aws_iam_role.${awsRole.roleName}`,
              cutCategory: 'cloud-iam',
            });
          }
        }
      }
    }

    // 1b. Evaluate Managed Policies & Inline Policies
    let isAwsAdmin = false;
    let canAwsEscalate = false;
    let hasPassRole = false;
    let hasComputeLaunch = false;
    let canReadAwsSecrets = false;
    let canReadAwsS3 = false;
    let hasCfnCreateChangeSet = false;
    let hasCfnExecuteChangeSet = false;
    let hasEc2ModifyInstanceAttr = false;
    let hasEc2StartOrStop = false;
    let hasEc2CreateLtVersion = false;
    let hasEc2ModifyLt = false;

    for (const mArn of awsRole.managedPolicyArns) {
      if (/AdministratorAccess$/i.test(mArn)) isAwsAdmin = true;
      if (/IAMFullAccess$|PowerUserAccess$/i.test(mArn)) canAwsEscalate = true;
      if (/SecretsManagerReadWrite$/i.test(mArn)) canReadAwsSecrets = true;
      if (/AmazonS3FullAccess$/i.test(mArn)) canReadAwsS3 = true;
    }

    for (const pj of awsRole.policyJsons) {
      const doc = safeParseJson(pj);
      if (!doc || !doc.Statement) continue;
      const stmts = Array.isArray(doc.Statement) ? doc.Statement : [doc.Statement];
      for (const st of stmts) {
        if (!isPlainObject(st) || String(st.Effect ?? '').toLowerCase() !== 'allow') continue;
        const actions = asStrArray(st.Action).map((a) => a.toLowerCase());
        const resources = asStrArray(st.Resource);
        const starResource = resources.includes('*');

        for (const act of actions) {
          if ((act === '*' || act === '*:*') && starResource) isAwsAdmin = true;
          if (
            act === 'iam:*' ||
            act === 'iam:attachrolepolicy' ||
            act === 'iam:attachuserpolicy' ||
            act === 'iam:attachgrouppolicy' ||
            act === 'iam:putrolepolicy' ||
            act === 'iam:putuserpolicy' ||
            act === 'iam:putgrouppolicy' ||
            act === 'iam:createpolicyversion' ||
            act === 'iam:setdefaultpolicyversion' ||
            act === 'iam:addusertogroup' ||
            act === 'iam:updateassumerolepolicy' ||
            act === 'iam:createaccesskey' ||
            act === 'iam:createloginprofile' ||
            act === 'iam:updateloginprofile' ||
            act === 'iam:deleterolepermissionsboundary' ||
            act === 'iam:deleteuserpermissionsboundary' ||
            act === 'iam:putrolepermissionsboundary' ||
            act === 'iam:putuserpermissionsboundary' ||
            act === 'ecs:executecommand'
          ) {
            canAwsEscalate = true;
          }
          if (act === 'iam:passrole') hasPassRole = true;
          if (
            act === 'ec2:runinstances' ||
            act === 'ec2:requestspotinstances' ||
            act === 'lambda:createfunction' ||
            act === 'ecs:runtask' ||
            act === 'ecs:starttask' ||
            act === 'glue:createdevendpoint' ||
            act === 'cloudformation:createstack' ||
            act === 'cloudformation:updatestack' ||
            act === 'cloudformation:createstackset' ||
            act === 'cloudformation:updatestackset' ||
            act === 'ssm:startautomationexecution' ||
            act === 'codebuild:createproject' ||
            act === 'sagemaker:createnotebookinstance'
          ) {
            hasComputeLaunch = true;
          }
          if (act === 'cloudformation:createchangeset') hasCfnCreateChangeSet = true;
          if (act === 'cloudformation:executechangeset') hasCfnExecuteChangeSet = true;
          if (act === 'ec2:modifyinstanceattribute') hasEc2ModifyInstanceAttr = true;
          if (act === 'ec2:startinstances' || act === 'ec2:stopinstances') hasEc2StartOrStop = true;
          if (act === 'ec2:createlaunchtemplateversion') hasEc2CreateLtVersion = true;
          if (act === 'ec2:modifylaunchtemplate') hasEc2ModifyLt = true;
          if (act === 'sts:assumerole') {
            if (starResource) {
              canAwsEscalate = true;
            }
            for (const r of resources) {
              if (r.includes(':role/')) {
                const targetId = resolveAwsRoleNode(r, awsRole.sourceFile, awsRole.sourceLine);
                addEdge({
                  from: roleNodeId,
                  to: targetId,
                  kind: 'CLOUD_IAM_ASSUME_ROLE',
                  cutId: `aws-assume:${awsRole.roleName}`,
                  remediable: true,
                  remediationKind: 'least-privilege-cloud-iam',
                  remediationTitle: `Remove sts:AssumeRole privilege on ${awsRole.roleName}`,
                  remediationSummary: `AWS IAM role ${awsRole.roleName} can assume ${r}.`,
                  remediationPatch: `# Restrict sts:AssumeRole in ${awsRole.sourceFile}:${awsRole.sourceLine}`,
                  reason: `Policy on ${awsRole.roleName} grants sts:AssumeRole on ${r}.`,
                  sourceFile: awsRole.sourceFile,
                  sourceLine: awsRole.sourceLine,
                  resourceRef: `aws_iam_role.${awsRole.roleName}`,
                  cutCategory: 'cloud-iam',
                });
              }
            }
          }
          if (act === 'secretsmanager:getsecretvalue' || act === 'secretsmanager:*' || act === 'kms:decrypt') {
            canReadAwsSecrets = true;
          }
          if (act === 's3:getobject' || act === 's3:*') {
            canReadAwsS3 = true;
          }
        }
      }
    }

    if (
      (hasPassRole && hasComputeLaunch) ||
      (hasCfnCreateChangeSet && hasCfnExecuteChangeSet) ||
      (hasEc2ModifyInstanceAttr && hasEc2StartOrStop) ||
      (hasEc2CreateLtVersion && hasEc2ModifyLt)
    ) {
      canAwsEscalate = true;
    }

    if (isAwsAdmin) {
      const tzCloud = ensureTierZeroCloudAdmin();
      addEdge({
        from: roleNodeId,
        to: tzCloud,
        kind: 'CLOUD_ADMIN_TAKEOVER',
        cutId: `aws-iam:${awsRole.roleName}:admin`,
        remediable: true,
        remediationKind: 'least-privilege-cloud-iam',
        remediationTitle: `Remove AdministratorAccess from AWS IAM role ${awsRole.roleName}`,
        remediationSummary: `AWS IAM role ${awsRole.roleName} grants unrestricted AWS account administration.`,
        remediationPatch: `# Replace AdministratorAccess on ${awsRole.roleName} (${awsRole.sourceFile}:${awsRole.sourceLine}) with least-privilege permissions.`,
        reason: `AWS IAM role ${awsRole.roleName} holds AdministratorAccess or wildcard (*:*) policy.`,
        sourceFile: awsRole.sourceFile,
        sourceLine: awsRole.sourceLine,
        resourceRef: `aws_iam_role.${awsRole.roleName}`,
        cutCategory: 'cloud-iam',
      });
    } else if (canAwsEscalate) {
      const tzCloud = ensureTierZeroCloudAdmin();
      const alreadyHasSpecificEscalation = edges.some(
        (e) =>
          e.from === roleNodeId &&
          e.to === tzCloud &&
          (e.kind === 'CLOUD_IAM_ESCALATE' || e.kind === 'CLOUD_ADMIN_TAKEOVER')
      );
      if (!alreadyHasSpecificEscalation) {
        addEdge({
          from: roleNodeId,
          to: tzCloud,
          kind: 'CLOUD_IAM_ESCALATE',
          cutId: `aws-iam:${awsRole.roleName}:escalate`,
          remediable: true,
          remediationKind: 'least-privilege-cloud-iam',
          remediationTitle: `Remove IAM privilege escalation actions from AWS role ${awsRole.roleName}`,
          remediationSummary: `AWS IAM role ${awsRole.roleName} can escalate to full AWS Account Admin.`,
          remediationPatch: `# Remove iam:AttachRolePolicy/PutRolePolicy/PassRole+Compute from ${awsRole.roleName} (${awsRole.sourceFile}:${awsRole.sourceLine}).`,
          reason: `AWS IAM role ${awsRole.roleName} grants IAM policy mutation or PassRole + compute launch.`,
          sourceFile: awsRole.sourceFile,
          sourceLine: awsRole.sourceLine,
          resourceRef: `aws_iam_role.${awsRole.roleName}`,
          cutCategory: 'cloud-iam',
        });
      }
    }

    if (canReadAwsSecrets) {
      for (const da of bundle.dataAssets) {
        if (da.provider === 'aws' && (da.assetType === 'secretsmanager' || da.assetType === 'kms')) {
          const daId = materializeDataAssetWithExfil(da);
          addEdge({
            from: roleNodeId,
            to: daId,
            kind: 'CLOUD_SECRET_READ',
            cutId: `aws-iam:${awsRole.roleName}:secret-read`,
            remediable: true,
            remediationKind: 'harden-cloud-data',
            remediationTitle: `Restrict SecretsManager/KMS read permissions on ${awsRole.roleName}`,
            remediationSummary: `Role ${awsRole.roleName} can read AWS secret/key ${da.name}.`,
            remediationPatch: `# Scope secretsmanager:GetSecretValue / kms:Decrypt on ${awsRole.roleName} (${awsRole.sourceFile}:${awsRole.sourceLine}).`,
            reason: `AWS IAM role ${awsRole.roleName} grants secret read/decrypt access to ${da.name}.`,
            sourceFile: awsRole.sourceFile,
            sourceLine: awsRole.sourceLine,
            resourceRef: `aws_iam_role.${awsRole.roleName}`,
            cutCategory: 'cloud-iam',
          });
        }
      }
    }
    if (canReadAwsS3) {
      for (const da of bundle.dataAssets) {
        if (da.provider === 'aws' && da.assetType === 's3' && da.sensitiveDataHint) {
          const daId = materializeDataAssetWithExfil(da);
          addEdge({
            from: roleNodeId,
            to: daId,
            kind: 'CLOUD_DATA_ACCESS',
            cutId: `aws-iam:${awsRole.roleName}:s3-read`,
            remediable: true,
            remediationKind: 'harden-cloud-data',
            remediationTitle: `Restrict S3 data access on ${awsRole.roleName}`,
            remediationSummary: `Role ${awsRole.roleName} can read sensitive S3 bucket ${da.name}.`,
            remediationPatch: `# Restrict s3:GetObject on ${awsRole.roleName} (${awsRole.sourceFile}:${awsRole.sourceLine}).`,
            reason: `AWS IAM role ${awsRole.roleName} grants read access to sensitive S3 bucket ${da.name}.`,
            sourceFile: awsRole.sourceFile,
            sourceLine: awsRole.sourceLine,
            resourceRef: `aws_iam_role.${awsRole.roleName}`,
            cutCategory: 'cloud-iam',
          });
        }
      }
    }
  }

  // =========================================================================
  // PHASE 2: GCP IAM Privilege Escalation, WIF Cross-Cloud Pivots & GKE Security
  // =========================================================================

  // Helper to resolve a GCP IAM member string -> node ID (null for WIF principalSet:// handled separately)
  const resolveGcpMemberNode = (member: string, sourceFile: string, sourceLine: number): string | null => {
    const trimmed = member.trim();
    if (!trimmed) return null;
    if (trimmed === 'allUsers' || trimmed === 'allAuthenticatedUsers') {
      return ensureInternetEntry(sourceFile, sourceLine);
    }
    if (trimmed.startsWith('principalSet://') || trimmed.startsWith('principal://')) {
      return null; // Handled by WIF compiler in Phase 2b
    }
    // GKE Workload Identity direct K8s SA member: `serviceAccount:<proj>.svc.id.goog[<ns>/<sa>]`
    const wiMatch = /^serviceAccount:[^[\s]+\.svc\.id\.goog\[([^/\]]+)\/([^\]]+)\]$/i.exec(trimmed);
    if (wiMatch) {
      const saId = `sa:${wiMatch[1]}/${wiMatch[2]}`;
      ensureNode({
        id: saId,
        label: 'Principal',
        kind: 'ServiceAccount',
        name: wiMatch[2],
        namespace: wiMatch[1],
        tierZero: false,
        isEntryPoint: false,
        internetExposed: false,
        riskScore: 30,
        summary: `Kubernetes ServiceAccount ${wiMatch[1]}/${wiMatch[2]} (GKE Workload Identity)`,
        sourceFile,
        sourceLine,
        metadata: { gkeWorkloadIdentity: true },
      });
      return saId;
    }
    if (/^serviceAccount:/i.test(trimmed)) {
      return resolveGcpSaNode(trimmed.slice('serviceAccount:'.length), sourceFile, sourceLine);
    }
    if (/^(?:user|group):/i.test(trimmed)) {
      const [kindPart, email] = trimmed.split(':');
      const nodeId = `cloud:gcp:${kindPart.toLowerCase()}:${email}`;
      ensureNode({
        id: nodeId,
        label: 'Principal',
        kind: kindPart.toLowerCase() === 'group' ? 'GcpGroup' : 'GcpUser',
        name: email,
        namespace: 'cloud',
        tierZero: false,
        isEntryPoint: false,
        internetExposed: false,
        riskScore: 45,
        summary: `GCP ${kindPart} ${email}`,
        sourceFile,
        sourceLine,
        metadata: { provider: 'gcp', member: trimmed },
      });
      return nodeId;
    }
    return null;
  };

  // Track project/folder/org roles & custom permissions per resolved principal (for compound `actAs` check!)
  const gcpPrincipalProjectRoles = new Map<
    string,
    {
      roles: Set<string>;
      perms: Set<string>;
      hasServiceAccountUser: boolean;
      hasComputeLaunch: boolean;
      sampleFile: string;
      sampleLine: number;
    }
  >();

  const trackGcpRole = (nodeId: string, role: string, sourceFile: string, sourceLine: number) => {
    const rec = gcpPrincipalProjectRoles.get(nodeId) ?? {
      roles: new Set<string>(),
      perms: new Set<string>(),
      hasServiceAccountUser: false,
      hasComputeLaunch: false,
      sampleFile: sourceFile,
      sampleLine: sourceLine,
    };
    const rLow = role.toLowerCase();
    rec.roles.add(rLow);
    if (rLow === 'roles/iam.serviceaccountuser') rec.hasServiceAccountUser = true;
    if (GCP_COMPUTE_LAUNCH_ROLES.has(rLow)) rec.hasComputeLaunch = true;

    const customPerms = parsedBundle.gcpCustomRoles?.[role] ?? parsedBundle.gcpCustomRoles?.[rLow];
    if (customPerms) {
      for (const p of customPerms) {
        const pLow = p.toLowerCase();
        rec.perms.add(pLow);
        if (pLow === 'iam.serviceaccounts.actas') rec.hasServiceAccountUser = true;
        if (GCP_COMPUTE_LAUNCH_PERMS.has(pLow)) rec.hasComputeLaunch = true;
      }
    }
    gcpPrincipalProjectRoles.set(nodeId, rec);
  };

  // Index data assets by scope+name for direct GCP IAM binding linkage
  const dataAssetByKey = new Map<string, CloudDataAssetSpec>();
  for (const da of bundle.dataAssets) {
    dataAssetByKey.set(`${da.provider}:${da.assetType}:${da.name.toLowerCase()}`, da);
    dataAssetByKey.set(da.id.toLowerCase(), da);
  }

  for (const binding of bundle.gcpBindings) {
    const roleLow = binding.role.toLowerCase();
    const customPerms = (parsedBundle.gcpCustomRoles?.[binding.role] ?? []).map((p) => p.toLowerCase());
    const hasCustomPerm = (p: string) => customPerms.includes(p.toLowerCase());

    for (const member of binding.members) {
      const principalId = resolveGcpMemberNode(member, binding.sourceFile, binding.sourceLine);
      if (!principalId) continue;

      const pSlug = slug(principalId);
      const rSlug = slug(binding.role);

      // Track project/folder/org roles for compound actAs + compute escalation
      if (binding.scope === 'project' || binding.scope === 'folder' || binding.scope === 'organization') {
        trackGcpRole(principalId, binding.role, binding.sourceFile, binding.sourceLine);

        // 1. Direct Cloud Admin (`roles/owner`, `organizationAdmin`, `folderAdmin`)
        if (GCP_DIRECT_CLOUD_ADMIN_ROLES.has(roleLow)) {
          const tzCloud = ensureTierZeroCloudAdmin();
          addEdge({
            from: principalId,
            to: tzCloud,
            kind: 'CLOUD_ADMIN_TAKEOVER',
            cutId: `gcp-iam:${pSlug}:${rSlug}`,
            remediable: true,
            remediationKind: 'least-privilege-cloud-iam',
            remediationTitle: `Remove ${binding.role} from ${member} on ${binding.scope} ${binding.scopeId}`,
            remediationSummary: `${member} holds full GCP ${binding.role} control over ${binding.scope} ${binding.scopeId}.`,
            remediationPatch: `# In ${binding.sourceFile}:${binding.sourceLine} — replace ${binding.role} with a least-privilege predefined or custom GCP role.`,
            reason: `GCP IAM binding grants ${binding.role} to ${member} on ${binding.scope} ${binding.scopeId}.`,
            sourceFile: binding.sourceFile,
            sourceLine: binding.sourceLine,
            resourceRef: `gcp_iam/${binding.scope}/${binding.scopeId}`,
            cutCategory: 'cloud-iam',
          });
        }
        // 2. IAM Policy Mutation / Editor Escalation
        else if (
          GCP_ESCALATE_CLOUD_ADMIN_ROLES.has(roleLow) ||
          hasCustomPerm('resourcemanager.projects.setiampolicy') ||
          hasCustomPerm('resourcemanager.organizations.setiampolicy') ||
          hasCustomPerm('iam.roles.update')
        ) {
          const tzCloud = ensureTierZeroCloudAdmin();
          addEdge({
            from: principalId,
            to: tzCloud,
            kind: 'CLOUD_IAM_ESCALATE',
            cutId: `gcp-iam:${pSlug}:${rSlug}`,
            remediable: true,
            remediationKind: 'least-privilege-cloud-iam',
            remediationTitle: `Remove escalating GCP role ${binding.role} from ${member}`,
            remediationSummary: `${binding.role} permits IAM policy modification or broad project mutation escalating to GCP Cloud Admin.`,
            remediationPatch: `# In ${binding.sourceFile}:${binding.sourceLine} — remove ${binding.role} from ${member}.`,
            reason: `GCP ${binding.scope} IAM binding grants ${binding.role} to ${member}, enabling privilege escalation to Cloud Admin.`,
            sourceFile: binding.sourceFile,
            sourceLine: binding.sourceLine,
            resourceRef: `gcp_iam/${binding.scope}/${binding.scopeId}`,
            cutCategory: 'cloud-iam',
          });
        }

        // 3. GKE Cluster Admin (`roles/container.admin`, `roles/container.clusterAdmin`)
        if (
          GCP_GKE_ADMIN_ROLES.has(roleLow) ||
          hasCustomPerm('container.clusters.getcredentials')
        ) {
          const tzCluster = ensureTierZeroClusterAdmin();
          addEdge({
            from: principalId,
            to: tzCluster,
            kind: 'GCP_GKE_CLUSTER_ADMIN',
            cutId: `gcp-iam:${pSlug}:${rSlug}`,
            remediable: true,
            remediationKind: 'least-privilege-cloud-iam',
            remediationTitle: `Remove ${binding.role} from ${member}`,
            remediationSummary: `${member} can fetch GKE cluster-admin credentials via ${binding.role}.`,
            remediationPatch: `# In ${binding.sourceFile}:${binding.sourceLine} — replace ${binding.role} with roles/container.clusterViewer + Kubernetes RBAC.`,
            reason: `GCP IAM grants ${binding.role} to ${member}, yielding full GKE cluster-admin control.`,
            sourceFile: binding.sourceFile,
            sourceLine: binding.sourceLine,
            resourceRef: `gcp_iam/${binding.scope}/${binding.scopeId}`,
            cutCategory: 'cloud-iam',
          });
        }

        // 4. Project-Wide SA Key Creation / Token Minting / SA IAM Policy Mutation
        if (
          GCP_SA_KEY_OR_TOKEN_ROLES.has(roleLow) ||
          hasCustomPerm('iam.serviceaccountkeys.create') ||
          hasCustomPerm('iam.serviceaccounts.getaccesstoken') ||
          hasCustomPerm('iam.serviceaccounts.signjwt') ||
          hasCustomPerm('iam.serviceaccounts.setiampolicy')
        ) {
          // Link to every known GCP SA in the graph
          const targetGcpSAs = new Set<string>(gcpSaByEmailOrName.values());
          let linkedAny = false;
          for (const targetSaId of targetGcpSAs) {
            if (targetSaId === principalId) continue;
            linkedAny = true;
            addEdge({
              from: principalId,
              to: targetSaId,
              kind: 'GCP_SA_KEY_CREATE',
              cutId: `gcp-iam:${pSlug}:${rSlug}`,
              remediable: true,
              remediationKind: 'least-privilege-cloud-iam',
              remediationTitle: `Scope ${binding.role} on ${member} to specific ServiceAccount instead of ${binding.scope}`,
              remediationSummary: `${binding.role} at ${binding.scope} scope allows minting keys/tokens for any GCP ServiceAccount in ${binding.scopeId}.`,
              remediationPatch: `# In ${binding.sourceFile}:${binding.sourceLine} — remove project-wide ${binding.role} from ${member}.`,
              reason: `${member} holds project-wide ${binding.role}, enabling key creation / token impersonation of ${targetSaId}.`,
              sourceFile: binding.sourceFile,
              sourceLine: binding.sourceLine,
              resourceRef: `gcp_iam/${binding.scope}/${binding.scopeId}`,
              cutCategory: 'cloud-iam',
            });
          }
          if (!linkedAny) {
            const tzCloud = ensureTierZeroCloudAdmin();
            addEdge({
              from: principalId,
              to: tzCloud,
              kind: 'GCP_SA_KEY_CREATE',
              cutId: `gcp-iam:${pSlug}:${rSlug}`,
              remediable: true,
              remediationKind: 'least-privilege-cloud-iam',
              remediationTitle: `Remove project-wide ${binding.role} from ${member}`,
              remediationSummary: `Project-wide ${binding.role} enables impersonating privileged GCP ServiceAccounts (including default Editor SAs).`,
              remediationPatch: `# In ${binding.sourceFile}:${binding.sourceLine} — remove project-wide ${binding.role} from ${member}.`,
              reason: `${member} holds project-wide ${binding.role} on ${binding.scopeId}.`,
              sourceFile: binding.sourceFile,
              sourceLine: binding.sourceLine,
              resourceRef: `gcp_iam/${binding.scope}/${binding.scopeId}`,
              cutCategory: 'cloud-iam',
            });
          }
        }

        // 5. Project-Wide Secret Manager / BigQuery Admin
        if (GCP_SECRET_READ_ROLES.has(roleLow)) {
          for (const da of bundle.dataAssets) {
            if (da.provider === 'gcp' && da.assetType === 'gcp-secret') {
              const daId = materializeDataAssetWithExfil(da);
              addEdge({
                from: principalId,
                to: daId,
                kind: 'CLOUD_SECRET_READ',
                cutId: `gcp-iam:${pSlug}:${rSlug}`,
                remediable: true,
                remediationKind: 'harden-cloud-data',
                remediationTitle: `Scope ${binding.role} on ${member} to individual secrets`,
                remediationSummary: `${member} can read GCP Secret Manager secret "${da.name}" via ${binding.role}.`,
                remediationPatch: `# In ${binding.sourceFile}:${binding.sourceLine} — bind roles/secretmanager.secretAccessor per secret instead of project-wide.`,
                reason: `${member} holds ${binding.role} granting read access to GCP secret "${da.name}".`,
                sourceFile: binding.sourceFile,
                sourceLine: binding.sourceLine,
                resourceRef: `gcp_iam/${binding.scope}/${binding.scopeId}`,
                cutCategory: 'cloud-iam',
              });
            }
          }
        }
        if (roleLow === 'roles/bigquery.admin' || roleLow === 'roles/bigquery.dataowner' || roleLow === 'roles/bigquery.dataviewer') {
          for (const da of bundle.dataAssets) {
            if (da.provider === 'gcp' && da.assetType === 'bigquery' && da.sensitiveDataHint) {
              const daId = materializeDataAssetWithExfil(da);
              addEdge({
                from: principalId,
                to: daId,
                kind: 'CLOUD_DATA_ACCESS',
                cutId: `gcp-iam:${pSlug}:${rSlug}`,
                remediable: true,
                remediationKind: 'harden-cloud-data',
                remediationTitle: `Restrict BigQuery ${binding.role} on ${member}`,
                remediationSummary: `${member} can read sensitive BigQuery dataset "${da.name}" via ${binding.role}.`,
                remediationPatch: `# In ${binding.sourceFile}:${binding.sourceLine} — scope ${binding.role} on ${member}.`,
                reason: `${member} holds ${binding.role} with access to sensitive BigQuery dataset "${da.name}".`,
                sourceFile: binding.sourceFile,
                sourceLine: binding.sourceLine,
                resourceRef: `gcp_iam/${binding.scope}/${binding.scopeId}`,
                cutCategory: 'cloud-iam',
              });
            }
          }
        }
      }

      // 6. Service-Account-Scoped IAM (`google_service_account_iam_*`)
      if (binding.scope === 'service_account') {
        const targetSaId = resolveGcpSaNode(binding.scopeId, binding.sourceFile, binding.sourceLine);
        if (roleLow === 'roles/iam.workloadidentityuser' && principalId.startsWith('sa:')) {
          addEdge({
            from: principalId,
            to: targetSaId,
            kind: 'IRSA_ASSUME_CLOUD_ROLE',
            cutId: `wi-gcp:${slug(principalId)}`,
            remediable: true,
            remediationKind: 'pin-irsa-trust',
            remediationTitle: `Remove or narrow GKE Workload Identity binding for ${principalId}`,
            remediationSummary: `Kubernetes ServiceAccount ${principalId} is bound via roles/iam.workloadIdentityUser to GCP SA ${binding.scopeId}.`,
            remediationPatch: `# In ${binding.sourceFile}:${binding.sourceLine} — remove or scope google_service_account_iam binding for ${member}.`,
            reason: `GKE Workload Identity binding grants ${member} roles/iam.workloadIdentityUser on ${binding.scopeId}.`,
            sourceFile: binding.sourceFile,
            sourceLine: binding.sourceLine,
            resourceRef: `google_service_account_iam/${binding.scopeId}`,
            cutCategory: 'identity',
          });
        } else if (
          GCP_SA_KEY_OR_TOKEN_ROLES.has(roleLow) ||
          roleLow === 'roles/iam.workloadidentityuser' ||
          hasCustomPerm('iam.serviceaccountkeys.create') ||
          hasCustomPerm('iam.serviceaccounts.getaccesstoken') ||
          hasCustomPerm('iam.serviceaccounts.setiampolicy')
        ) {
          addEdge({
            from: principalId,
            to: targetSaId,
            kind: 'GCP_SA_KEY_CREATE',
            cutId: `gcp-sa-iam:${pSlug}:${slug(binding.scopeId)}`,
            remediable: true,
            remediationKind: 'least-privilege-cloud-iam',
            remediationTitle: `Remove ${binding.role} on GCP SA ${binding.scopeId} for ${member}`,
            remediationSummary: `${member} can impersonate or mint keys/tokens for GCP Service Account ${binding.scopeId}.`,
            remediationPatch: `# In ${binding.sourceFile}:${binding.sourceLine} — remove ${binding.role} binding for ${member} on ${binding.scopeId}.`,
            reason: `${member} holds ${binding.role} on GCP Service Account ${binding.scopeId}.`,
            sourceFile: binding.sourceFile,
            sourceLine: binding.sourceLine,
            resourceRef: `google_service_account_iam/${binding.scopeId}`,
            cutCategory: 'cloud-iam',
          });
        } else if (roleLow === 'roles/iam.serviceaccountuser') {
          // Compound actAs guard: record target SA for checking after full role collection!
          trackGcpRole(principalId, binding.role, binding.sourceFile, binding.sourceLine);
        }
      }

      // 7. Data-Scoped GCP IAM (`bucket`, `dataset`, `secret`)
      // Note: Public internet exposure (`allUsers` / `allAuthenticatedUsers`) is emitted once authoritatively in Phase 4.
      if (principalId === INTERNET_ID && (binding.scope === 'secret' || binding.scope === 'dataset' || binding.scope === 'bucket')) {
        continue;
      }
      if (binding.scope === 'secret') {
        const da = dataAssetByKey.get(`gcp:gcp-secret:${binding.scopeId.toLowerCase()}`);
        if (da && (GCP_SECRET_READ_ROLES.has(roleLow) || hasCustomPerm('secretmanager.versions.access'))) {
          const daId = materializeDataAssetWithExfil(da);
          addEdge({
            from: principalId,
            to: daId,
            kind: 'CLOUD_SECRET_READ',
            cutId: `gcp-secret:${slug(da.name)}:${pSlug}`,
            remediable: true,
            remediationKind: 'harden-cloud-data',
            remediationTitle: `Revoke ${binding.role} on GCP secret "${da.name}" for ${member}`,
            remediationSummary: `${member} can access secret payload of GCP Secret Manager "${da.name}".`,
            remediationPatch: `# In ${binding.sourceFile}:${binding.sourceLine} — revoke ${binding.role} for ${member} on secret ${da.name}.`,
            reason: `GCP Secret Manager IAM grants ${binding.role} to ${member} on "${da.name}".`,
            sourceFile: binding.sourceFile,
            sourceLine: binding.sourceLine,
            resourceRef: `google_secret_manager_secret/${da.name}`,
            cutCategory: 'cloud-iam',
          });
        }
      } else if (binding.scope === 'dataset') {
        const da = dataAssetByKey.get(`gcp:bigquery:${binding.scopeId.toLowerCase()}`);
        if (da && (da.sensitiveDataHint || da.publiclyAccessible) && GCP_DATA_READ_ROLES.has(roleLow)) {
          const daId = materializeDataAssetWithExfil(da);
          addEdge({
            from: principalId,
            to: daId,
            kind: 'CLOUD_DATA_ACCESS',
            cutId: `gcp-bq:${slug(da.name)}:${pSlug}`,
            remediable: true,
            remediationKind: 'harden-cloud-data',
            remediationTitle: `Restrict BigQuery dataset "${da.name}" IAM access for ${member}`,
            remediationSummary: `${member} can read BigQuery dataset "${da.name}" via ${binding.role}.`,
            remediationPatch: `# In ${binding.sourceFile}:${binding.sourceLine} — remove ${member} from BigQuery dataset ${da.name}.`,
            reason: `BigQuery IAM grants ${binding.role} to ${member} on dataset "${da.name}".`,
            sourceFile: binding.sourceFile,
            sourceLine: binding.sourceLine,
            resourceRef: `google_bigquery_dataset/${da.name}`,
            cutCategory: 'cloud-iam',
          });
        }
      } else if (binding.scope === 'bucket') {
        const da = dataAssetByKey.get(`gcp:gcs:${binding.scopeId.toLowerCase()}`);
        if (da) {
          const isAdminOrSetIam =
            roleLow === 'roles/storage.admin' || hasCustomPerm('storage.buckets.setiampolicy');
          if ((da.sensitiveDataHint || isAdminOrSetIam) && (GCP_DATA_READ_ROLES.has(roleLow) || isAdminOrSetIam)) {
            const daId = materializeDataAssetWithExfil(da);
            addEdge({
              from: principalId,
              to: daId,
              kind: 'CLOUD_DATA_ACCESS',
              cutId: `gcp-gcs:${slug(da.name)}:${pSlug}`,
              remediable: true,
              remediationKind: 'harden-cloud-data',
              remediationTitle: `Restrict ${binding.role} on sensitive GCS bucket "${da.name}" for ${member}`,
              remediationSummary: `${member} holds ${binding.role} on sensitive GCS bucket "${da.name}".`,
              remediationPatch: `# In ${binding.sourceFile}:${binding.sourceLine} — remove or narrow ${binding.role} on ${da.name}.`,
              reason: `GCP IAM grants ${binding.role} to ${member} on sensitive bucket "${da.name}".`,
              sourceFile: binding.sourceFile,
              sourceLine: binding.sourceLine,
              resourceRef: `google_storage_bucket/${da.name}`,
              cutCategory: 'cloud-iam',
            });
          }
          // NOTE: Non-sensitive GCS bucket + roles/storage.objectViewer + non-public -> 0 edges (NC-GCP-3 zero-FP!)
        }
      }
    }
  }

  // Compound `roles/iam.serviceAccountUser` (`actAs`) + Compute-Launch Escalation (0-FP on standalone actAs!)
  for (const [principalId, rec] of gcpPrincipalProjectRoles.entries()) {
    if (rec.hasServiceAccountUser && rec.hasComputeLaunch) {
      const tzCloud = ensureTierZeroCloudAdmin();
      addEdge({
        from: principalId,
        to: tzCloud,
        kind: 'CLOUD_IAM_ESCALATE',
        cutId: `gcp-iam:${slug(principalId)}:actas-compute`,
        remediable: true,
        remediationKind: 'least-privilege-cloud-iam',
        remediationTitle: `Separate iam.serviceAccounts.actAs from compute-launch permissions on ${principalId}`,
        remediationSummary: `Combining roles/iam.serviceAccountUser (actAs) with compute/function/run creation enables attaching a privileged GCP SA and escalating to Cloud Admin.`,
        remediationPatch: `# In ${rec.sampleFile}:${rec.sampleLine} — restrict iam.serviceAccounts.actAs to a dedicated low-privilege SA.`,
        reason: `Principal ${principalId} combines iam.serviceAccounts.actAs with compute-launch permissions (${[...rec.roles].join(', ')}).`,
        sourceFile: rec.sampleFile,
        sourceLine: rec.sampleLine,
        resourceRef: `gcp_iam/${principalId}`,
        cutCategory: 'cloud-iam',
      });
    }
  }

  // ---- Phase 2b: GCP Workload Identity Federation (AWS -> GCP & GitHub Actions -> GCP) ----
  for (const wif of bundle.gcpWifProviders) {
    const analysis = analyzeGcpWifCondition(
      wif.attributeCondition,
      wif.allowedPrincipalSets,
      wif.issuerKind
    );

    // Collect all target GCP SA nodes (or project-level targets) bound to this WIF pool
    const targetGcpSaIds = new Set<string>();
    if (wif.targetServiceAccount) {
      targetGcpSaIds.add(resolveGcpSaNode(wif.targetServiceAccount, wif.sourceFile, wif.sourceLine));
    }
    for (const b of bundle.gcpBindings) {
      if (b.scope === 'service_account' && b.members.some((m) => m.includes(`workloadIdentityPools/${wif.poolId}`))) {
        targetGcpSaIds.add(resolveGcpSaNode(b.scopeId, b.sourceFile, b.sourceLine));
      }
    }

    if (targetGcpSaIds.size === 0) {
      // Standalone wildcard WIF provider without a bound SA in this file: emit non-TierZero warning edge (0 fake TZ paths)
      if (analysis.isWildcard && wif.issuerKind === 'github-oidc') {
        const poolNodeId = `cloud:gcp:wif-pool:${slug(wif.poolId)}:${slug(wif.providerId)}`;
        ensureNode({
          id: poolNodeId,
          label: 'CloudRole',
          kind: 'GcpWifProvider',
          name: `${wif.poolId}/${wif.providerId}`,
          namespace: 'cloud',
          tierZero: false,
          isEntryPoint: false,
          internetExposed: false,
          isPortal: true,
          riskScore: 75,
          summary: `Unconditioned GCP WIF Provider ${wif.poolId}/${wif.providerId}`,
          sourceFile: wif.sourceFile,
          sourceLine: wif.sourceLine,
          metadata: { provider: 'gcp', poolId: wif.poolId, isWildcard: true },
        });
        const prEntry = ensureForkPrEntry(wif.sourceFile, wif.sourceLine);
        addEdge({
          from: prEntry,
          to: poolNodeId,
          kind: 'CROSS_CLOUD_WIF_WILDCARD',
          cutId: `gcp-wif:${slug(wif.poolId)}:${slug(wif.providerId)}`,
          remediable: true,
          remediationKind: 'pin-wif-condition',
          remediationTitle: `Add restrictive CEL attribute_condition on GCP WIF provider "${wif.providerId}"`,
          remediationSummary: `GCP WIF provider "${wif.providerId}" trusts ${wif.issuerUri ?? 'OIDC'} without an attribute_condition.`,
          remediationPatch: `# In ${wif.sourceFile}:${wif.sourceLine} — set attribute_condition = "assertion.repository == '<org>/<repo>' && assertion.ref == 'refs/heads/main'"`,
          reason: analysis.reason,
          sourceFile: wif.sourceFile,
          sourceLine: wif.sourceLine,
          resourceRef: `google_iam_workload_identity_pool_provider/${wif.providerId}`,
          cutCategory: 'identity',
        });
      }
      continue;
    }

    if (wif.issuerKind === 'aws') {
      // Cross-Cloud AWS -> GCP WIF Pivot!
      const matchingAwsRoles = new Set<string>();

      const uniqueAwsNodeIds = new Set<string>(awsRoleByArnOrName.values());
      for (const nodeId of uniqueAwsNodeIds) {
        const node = nodeMap.get(nodeId);
        if (!node) continue;
        const arn = String(
          node.metadata.arn ?? (node.id.startsWith('cloud:') ? node.id.slice('cloud:'.length) : node.id)
        );
        const roleName = String(
          node.metadata.roleName ?? (arn.includes('/') ? arn.split('/').pop()! : node.name)
        );

        // If WIF provider pins an AWS account ID, verify account matches (unless placeholder 000000000000)
        if (
          wif.awsAccountId &&
          arn.includes('arn:aws:iam::') &&
          !arn.includes(':000000000000:') &&
          !arn.includes(`:${wif.awsAccountId}:`)
        ) {
          continue;
        }
        if (analysis.isWildcard || analysis.scopedAwsRoles.length === 0) {
          matchingAwsRoles.add(nodeId);
        } else if (
          analysis.scopedAwsRoles.some(
            (r) => r.toLowerCase() === roleName.toLowerCase() || arn.toLowerCase().endsWith(`/${r.toLowerCase()}`)
          )
        ) {
          matchingAwsRoles.add(nodeId);
        }
      }

      // If explicit AWS role names are named in principalSet://.../attribute.aws_role/<role>, ensure they exist
      if (matchingAwsRoles.size === 0 && analysis.scopedAwsRoles.length > 0) {
        for (const rName of analysis.scopedAwsRoles) {
          const acct = wif.awsAccountId ?? '000000000000';
          matchingAwsRoles.add(
            resolveAwsRoleNode(`arn:aws:iam::${acct}:role/${rName}`, wif.sourceFile, wif.sourceLine)
          );
        }
      }

      for (const awsRoleId of matchingAwsRoles) {
        for (const gcpSaId of targetGcpSaIds) {
          const gcpSaNode = nodeMap.get(gcpSaId);
          addEdge({
            from: awsRoleId,
            to: gcpSaId,
            kind: analysis.isWildcard ? 'CROSS_CLOUD_WIF_WILDCARD' : 'CROSS_CLOUD_WIF_ASSUME',
            cutId: `gcp-wif:${slug(wif.poolId)}:${slug(gcpSaNode?.name ?? gcpSaId)}`,
            remediable: true,
            remediationKind: 'pin-wif-condition',
            remediationTitle: `Tighten or revoke AWS->GCP WIF trust on pool "${wif.poolId}" -> ${gcpSaNode?.name ?? gcpSaId}`,
            remediationSummary: `AWS IAM role ${awsRoleId} can exchange AWS STS credentials via GCP WIF pool "${wif.poolId}" to impersonate ${gcpSaNode?.name ?? gcpSaId}.`,
            remediationPatch: `# In ${wif.sourceFile}:${wif.sourceLine} — tighten google_iam_workload_identity_pool_provider "${wif.providerId}" attribute_condition or revoke roles/iam.workloadIdentityUser on ${gcpSaNode?.name ?? gcpSaId}.`,
            reason: `${analysis.reason} Cross-cloud federation links ${awsRoleId} -> ${gcpSaId}.`,
            sourceFile: wif.sourceFile,
            sourceLine: wif.sourceLine,
            resourceRef: `google_iam_workload_identity_pool_provider/${wif.providerId}`,
            cutCategory: 'identity',
          });
        }
      }
    } else if (wif.issuerKind === 'github-oidc') {
      // GitHub Actions -> GCP WIF Pivot!
      const idTokenPipelines = existingPipelines.filter((p) => p.metadata.hasIdTokenWrite === true);

      const wifSupport = {
        kind: 'GcpWifProvider',
        name: `${wif.poolId}/${wif.providerId}`,
        sourceFile: wif.sourceFile,
        sourceLine: wif.sourceLine,
      };
      for (const pipe of idTokenPipelines) {
        // Per-context multi-trigger OIDC evaluation (NC-GCP-1 + multi-trigger preservation):
        // Block ONLY when EVERY feasible (event, ref, environment) combination is excluded by GCP WIF!
        const oidcEval = pipelineHasAnyAllowedOidcContext(pipe, {
          isWildcard: analysis.isWildcard,
          isMainOrEnvPinned: analysis.isMainOrEnvPinned,
          scopedRefs: analysis.scopedRefs,
          scopedEnvironments: analysis.scopedEnvironments,
          scopedRepos: analysis.scopedRepos,
          requireAllScoped: true,
        });
        if (oidcEval.allBlocked) {
          for (const gcpSaId of targetGcpSaIds) {
            moveOptimisticOidcEdgesToBlocked(
              pipe.id,
              gcpSaId,
              `GCP WIF provider "${wif.providerId}" enforces main/environment pin (${analysis.reason}), excluding all feasible trigger contexts of workflow job ${pipe.name} (${oidcEval.contexts.map((c) => c.label).join(', ')}).`,
              wifSupport
            );
          }
          continue;
        }

        const matchedContextStr = oidcEval.matchedLabels.join(', ');
        for (const gcpSaId of targetGcpSaIds) {
          const gcpSaNode = nodeMap.get(gcpSaId);
          upgradePossibleOidcEdgesToProven(
            pipe.id,
            gcpSaId,
            `GCP WIF provider "${wif.providerId}" confirms GitHub OIDC federation for workflow job ${pipe.name} in context(s) [${matchedContextStr}].`,
            wifSupport
          );
          addEdge({
            from: pipe.id,
            to: gcpSaId,
            kind: analysis.isWildcard ? 'GHA_OIDC_WILDCARD_TRUST' : 'GHA_OIDC_CLOUD_ROLE',
            cutId: `gcp-wif:${slug(wif.poolId)}:${slug(wif.providerId)}`,
            remediable: true,
            remediationKind: 'pin-wif-condition',
            remediationTitle: `Pin GCP WIF attribute_condition on pool "${wif.poolId}" to exact repo & protected ref/env`,
            remediationSummary: `${analysis.reason} Pipeline ${pipe.name} can federate via GitHub OIDC into GCP SA ${gcpSaNode?.name ?? gcpSaId} under context(s) [${matchedContextStr}].`,
            remediationPatch: `# In ${wif.sourceFile}:${wif.sourceLine} — set attribute_condition = "assertion.repository == '<org>/<repo>' && assertion.ref == 'refs/heads/main'"`,
            reason: `GitHub Actions job ${pipe.name} (id-token: write) matches GCP WIF provider "${wif.providerId}" under allowed trigger context(s) [${matchedContextStr}] (${analysis.reason}).`,
            sourceFile: wif.sourceFile,
            sourceLine: wif.sourceLine,
            resourceRef: `google_iam_workload_identity_pool_provider/${wif.providerId}`,
            cutCategory: 'identity',
            evidenceState: 'PROVEN',
            evidenceReason: analysis.isWildcard
              ? 'oidc-trust-policy-wildcard-confirmed'
              : 'oidc-trust-policy-confirmed',
            evidenceProvenance: {
              code: analysis.isWildcard
                ? 'oidc-trust-policy-wildcard-confirmed'
                : 'oidc-trust-policy-confirmed',
              detail: `GCP WIF provider "${wif.providerId}" confirms GitHub OIDC federation for workflow job ${pipe.name} in context(s) [${matchedContextStr}] (${analysis.reason}).`,
              supportingPolicies: [wifSupport],
            },
          });
        }
      }

      // If wildcard GitHub WIF has NO workflow file in the scan, still anchor external untrusted GitHub fork PR -> GCP SA!
      if (analysis.isWildcard && idTokenPipelines.length === 0) {
        const prEntry = ensureForkPrEntry(wif.sourceFile, wif.sourceLine);
        for (const gcpSaId of targetGcpSaIds) {
          const gcpSaNode = nodeMap.get(gcpSaId);
          addEdge({
            from: prEntry,
            to: gcpSaId,
            kind: 'CROSS_CLOUD_WIF_WILDCARD',
            cutId: `gcp-wif:${slug(wif.poolId)}:${slug(wif.providerId)}`,
            remediable: true,
            remediationKind: 'pin-wif-condition',
            remediationTitle: `Add restrictive CEL attribute_condition on GCP WIF provider "${wif.providerId}"`,
            remediationSummary: `Unpinned GitHub OIDC WIF pool "${wif.poolId}" allows any GitHub repository to impersonate GCP SA ${gcpSaNode?.name ?? gcpSaId}.`,
            remediationPatch: `# In ${wif.sourceFile}:${wif.sourceLine} — set attribute_condition = "assertion.repository == '<org>/<repo>' && assertion.ref == 'refs/heads/main'"`,
            reason: analysis.reason,
            sourceFile: wif.sourceFile,
            sourceLine: wif.sourceLine,
            resourceRef: `google_iam_workload_identity_pool_provider/${wif.providerId}`,
            cutCategory: 'identity',
          });
        }
      }
    }
  }

  // ---- Phase 2c: GKE Cluster Security (GKE_METADATA, Legacy ABAC, Open Control Plane) ----
  for (const gke of bundle.gkeClusters) {
    const gkeSlug = slug(gke.name);
    const gkeClusterNodeId = `gke:${gkeSlug}`;

    // 1. Legacy ABAC Bypass (`enable_legacy_abac = true`)
    if (gke.legacyAbacEnabled) {
      const tzCluster = ensureTierZeroClusterAdmin();
      if (existingWorkloads.length > 0) {
        for (const wl of existingWorkloads) {
          addEdge({
            from: wl.id,
            to: tzCluster,
            kind: 'GKE_LEGACY_ABAC_BYPASS',
            cutId: `gke:${gkeSlug}:disable-legacy-abac`,
            remediable: true,
            remediationKind: 'harden-workload',
            remediationTitle: `Disable enable_legacy_abac on GKE cluster "${gke.name}"`,
            remediationSummary: `GKE cluster "${gke.name}" enables legacy ABAC, bypassing Kubernetes RBAC restrictions.`,
            remediationPatch: `# In ${gke.sourceFile}:${gke.sourceLine} — set enable_legacy_abac = false`,
            reason: `GKE cluster "${gke.name}" has enable_legacy_abac = true.`,
            sourceFile: gke.sourceFile,
            sourceLine: gke.sourceLine,
            resourceRef: `google_container_cluster/${gke.name}`,
            cutCategory: 'workload',
          });
        }
      } else {
        ensureNode({
          id: gkeClusterNodeId,
          label: 'ClusterPortal',
          kind: 'GkeCluster',
          name: gke.name,
          namespace: 'cloud',
          tierZero: false,
          isEntryPoint: false,
          internetExposed: !gke.masterAuthorizedNetworksEnabled,
          riskScore: 85,
          summary: `GKE Cluster ${gke.name}`,
          sourceFile: gke.sourceFile,
          sourceLine: gke.sourceLine,
          metadata: { provider: 'gcp', legacyAbacEnabled: true },
        });
        addEdge({
          from: gkeClusterNodeId,
          to: tzCluster,
          kind: 'GKE_LEGACY_ABAC_BYPASS',
          cutId: `gke:${gkeSlug}:disable-legacy-abac`,
          remediable: true,
          remediationKind: 'harden-workload',
          remediationTitle: `Disable enable_legacy_abac on GKE cluster "${gke.name}"`,
          remediationSummary: `GKE cluster "${gke.name}" enables legacy ABAC, bypassing Kubernetes RBAC restrictions.`,
          remediationPatch: `# In ${gke.sourceFile}:${gke.sourceLine} — set enable_legacy_abac = false`,
          reason: `GKE cluster "${gke.name}" has enable_legacy_abac = true.`,
          sourceFile: gke.sourceFile,
          sourceLine: gke.sourceLine,
          resourceRef: `google_container_cluster/${gke.name}`,
          cutCategory: 'workload',
        });
        if (!gke.masterAuthorizedNetworksEnabled) {
          const inet = ensureInternetEntry(gke.sourceFile, gke.sourceLine);
          addEdge({
            from: inet,
            to: gkeClusterNodeId,
            kind: 'EXPOSES_CONTROL_PLANE',
            cutId: `gke:${gkeSlug}:restrict-master-ip`,
            remediable: true,
            remediationKind: 'restrict-ingress',
            remediationTitle: `Configure restrictive master_authorized_networks_config on GKE cluster "${gke.name}"`,
            remediationSummary: `GKE control plane API for "${gke.name}" is exposed to 0.0.0.0/0.`,
            remediationPatch: `# In ${gke.sourceFile}:${gke.sourceLine} — restrict master_authorized_networks_config.cidr_blocks away from 0.0.0.0/0`,
            reason: `GKE cluster "${gke.name}" exposes its control plane to 0.0.0.0/0 without authorized IP restrictions.`,
            sourceFile: gke.sourceFile,
            sourceLine: gke.sourceLine,
            resourceRef: `google_container_cluster/${gke.name}`,
          });
        }
      }
    }

    // 2. Missing GKE_METADATA Concealment -> Node GCE ServiceAccount IMDS Theft (Chain 3!)
    if (!gke.metadataConcealmentEnabled) {
      // Find existing compute default SA if bound in gcpBindings, else construct canonical compute SA
      let nodeSaEmail = gke.nodeServiceAccount;
      if (!nodeSaEmail || nodeSaEmail === 'default') {
        const existingCompute = [...gcpSaByEmailOrName.keys()].find((k) =>
          k.endsWith('-compute@developer.gserviceaccount.com')
        );
        nodeSaEmail = existingCompute ?? '123456-compute@developer.gserviceaccount.com';
      }
      const nodeSaId = resolveGcpSaNode(nodeSaEmail, gke.sourceFile, gke.sourceLine);

      // Default GCE Compute Engine SA in GCP defaults to `roles/editor` unless explicitly stripped
      const nodeSaRec = gcpPrincipalProjectRoles.get(nodeSaId);
      if (
        gke.defaultComputeSaUsed &&
        (!nodeSaRec || nodeSaRec.roles.size === 0) &&
        nodeSaEmail.endsWith('-compute@developer.gserviceaccount.com')
      ) {
        const tzCloud = ensureTierZeroCloudAdmin();
        addEdge({
          from: nodeSaId,
          to: tzCloud,
          kind: 'CLOUD_IAM_ESCALATE',
          cutId: `gcp-iam:${slug(nodeSaEmail)}:default-editor`,
          remediable: true,
          remediationKind: 'least-privilege-cloud-iam',
          remediationTitle: `Replace default Compute Engine SA (roles/editor) on GKE cluster "${gke.name}"`,
          remediationSummary: `GKE nodes run with the default Compute Engine SA (${nodeSaEmail}) which holds broad project roles/editor by default.`,
          remediationPatch: `# In ${gke.sourceFile}:${gke.sourceLine} — assign a dedicated least-privilege node_config.service_account.`,
          reason: `GKE cluster "${gke.name}" uses default Compute Engine SA ${nodeSaEmail} (default roles/editor).`,
          sourceFile: gke.sourceFile,
          sourceLine: gke.sourceLine,
          resourceRef: `google_container_cluster/${gke.name}`,
          cutCategory: 'cloud-iam',
        });
      }

      for (const wl of existingWorkloads) {
        addEdge({
          from: wl.id,
          to: nodeSaId,
          kind: 'GKE_METADATA_CONCEALMENT_BYPASS',
          cutId: `gke:${gkeSlug}:enable-gke-metadata`,
          remediable: true,
          remediationKind: 'harden-workload',
          remediationTitle: `Enable workload_metadata_config { mode = "GKE_METADATA" } on GKE cluster "${gke.name}"`,
          remediationSummary: `Without GKE_METADATA concealment, any compromised pod on "${gke.name}" can query 169.254.169.254 to steal node GCE SA token (${nodeSaEmail}).`,
          remediationPatch: `# In ${gke.sourceFile}:${gke.sourceLine} — add node_config { workload_metadata_config { mode = "GKE_METADATA" } }`,
          reason: `GKE cluster "${gke.name}" lacks GKE_METADATA concealment, allowing pod ${wl.name} to steal node GCE SA ${nodeSaEmail} via IMDS.`,
          sourceFile: gke.sourceFile,
          sourceLine: gke.sourceLine,
          resourceRef: `google_container_cluster/${gke.name}`,
          cutCategory: 'workload',
        });
      }
    }
  }

  // =========================================================================
  // PHASE 3: Azure Entra FIC, Azure RBAC & AKS Security
  // =========================================================================

  // ---- Phase 3a: Azure Entra Federated Identity Credentials (AKS OIDC & GitHub OIDC) ----
  for (const fic of bundle.azureFics) {
    const analysis = analyzeAzureFicExpression(fic.subject, fic.claimsMatchingExpression, fic.issuer);
    const uamiNodeId = resolveAzureIdentityNode(fic.parentIdentityRef, fic.sourceFile, fic.sourceLine);
    const uamiNode = nodeMap.get(uamiNodeId);

    if (analysis.issuerKind === 'aks-oidc') {
      if (analysis.isWildcard) {
        const nsPat = analysis.k8sNamespace ?? '*';
        const saPat = analysis.k8sServiceAccount ?? '*';
        for (const saNode of existingServiceAccounts) {
          if (matchesWildcard(nsPat, saNode.namespace) && matchesWildcard(saPat, saNode.name)) {
            addEdge({
              from: saNode.id,
              to: uamiNodeId,
              kind: 'IRSA_WILDCARD_TRUST',
              cutId: `az-fic:${slug(fic.name)}:pin-subject`,
              remediable: true,
              remediationKind: 'pin-wif-condition',
              remediationTitle: `Pin Azure Entra FIC "${fic.name}" to an exact Kubernetes ServiceAccount`,
              remediationSummary: `Wildcard AKS FIC "${fic.name}" lets any matching ServiceAccount assume Azure identity ${uamiNode?.name ?? uamiNodeId}.`,
              remediationPatch: `# In ${fic.sourceFile}:${fic.sourceLine} — pin subject = "system:serviceaccount:<exact-ns>:<exact-sa>"`,
              reason: analysis.reason,
              sourceFile: fic.sourceFile,
              sourceLine: fic.sourceLine,
              resourceRef: `azurerm_federated_identity_credential/${fic.name}`,
              cutCategory: 'identity',
            });
          }
        }
      } else if (analysis.k8sNamespace && analysis.k8sServiceAccount) {
        const saId = `sa:${analysis.k8sNamespace}/${analysis.k8sServiceAccount}`;
        ensureNode({
          id: saId,
          label: 'Principal',
          kind: 'ServiceAccount',
          name: analysis.k8sServiceAccount,
          namespace: analysis.k8sNamespace,
          tierZero: false,
          isEntryPoint: false,
          internetExposed: false,
          riskScore: 30,
          summary: `Kubernetes ServiceAccount ${analysis.k8sNamespace}/${analysis.k8sServiceAccount} (Azure Workload Identity)`,
          sourceFile: fic.sourceFile,
          sourceLine: fic.sourceLine,
          metadata: { azureWorkloadIdentity: true },
        });
        // Avoid duplicating if K8s annotation already emitted exact edge to same canonical node
        const alreadyLinked = edges.some(
          (e) => e.from === saId && e.to === uamiNodeId && e.kind === 'IRSA_ASSUME_CLOUD_ROLE'
        );
        if (!alreadyLinked) {
          addEdge({
            from: saId,
            to: uamiNodeId,
            kind: 'IRSA_ASSUME_CLOUD_ROLE',
            cutId: `wi-azure:${analysis.k8sNamespace}/${analysis.k8sServiceAccount}`,
            remediable: true,
            remediationKind: 'pin-irsa-trust',
            remediationTitle: `Review or revoke Azure Workload Identity FIC "${fic.name}" on SA ${analysis.k8sNamespace}/${analysis.k8sServiceAccount}`,
            remediationSummary: `ServiceAccount ${analysis.k8sNamespace}/${analysis.k8sServiceAccount} can exchange its projected JWT for Azure Managed Identity ${uamiNode?.name ?? uamiNodeId}.`,
            remediationPatch: `# In ${fic.sourceFile}:${fic.sourceLine} — remove or scope azurerm_federated_identity_credential "${fic.name}".`,
            reason: `Azure Entra FIC "${fic.name}" binds SA ${analysis.k8sNamespace}/${analysis.k8sServiceAccount} -> ${uamiNode?.name ?? uamiNodeId}.`,
            sourceFile: fic.sourceFile,
            sourceLine: fic.sourceLine,
            resourceRef: `azurerm_federated_identity_credential/${fic.name}`,
            cutCategory: 'identity',
          });
        }
      }
    } else if (analysis.issuerKind === 'github-oidc') {
      const idTokenPipelines = existingPipelines.filter((p) => p.metadata.hasIdTokenWrite === true);

      const ficSupport = {
        kind: 'AzureEntraFic',
        name: fic.name,
        sourceFile: fic.sourceFile,
        sourceLine: fic.sourceLine,
      };
      for (const pipe of idTokenPipelines) {
        // Per-context multi-trigger OIDC evaluation (NC-AZ-2 + multi-trigger preservation):
        // Block ONLY when EVERY feasible (event, ref, environment) combination is excluded by Azure Entra FIC!
        const oidcEval = pipelineHasAnyAllowedOidcContext(pipe, {
          isWildcard: analysis.isWildcard,
          isMainOrEnvPinned: analysis.isMainOrEnvPinned,
          subPatterns: analysis.subPatterns,
          scopedEnvironments: analysis.scopedEnvironment ? [analysis.scopedEnvironment] : [],
          scopedRepos: analysis.scopedRepo ? [analysis.scopedRepo] : [],
        });
        if (oidcEval.allBlocked) {
          moveOptimisticOidcEdgesToBlocked(
            pipe.id,
            uamiNodeId,
            `Azure Entra FIC "${fic.name}" enforces main/environment pin (${analysis.reason}), excluding all feasible trigger contexts of workflow job ${pipe.name} (${oidcEval.contexts.map((c) => c.label).join(', ')}).`,
            ficSupport
          );
          continue;
        }

        const matchedContextStr = oidcEval.matchedLabels.join(', ');
        upgradePossibleOidcEdgesToProven(
          pipe.id,
          uamiNodeId,
          `Azure Entra FIC "${fic.name}" confirms GitHub OIDC federation for workflow job ${pipe.name} in context(s) [${matchedContextStr}].`,
          ficSupport
        );
        addEdge({
          from: pipe.id,
          to: uamiNodeId,
          kind: analysis.isWildcard ? 'GHA_OIDC_WILDCARD_TRUST' : 'GHA_OIDC_CLOUD_ROLE',
          cutId: `az-fic:${slug(fic.name)}:pin-fic`,
          remediable: true,
          remediationKind: 'pin-wif-condition',
          remediationTitle: `Pin Azure Entra FIC "${fic.name}" to exact GitHub repo & protected environment`,
          remediationSummary: `${analysis.reason} Pipeline ${pipe.name} can authenticate to Azure Managed Identity ${uamiNode?.name ?? uamiNodeId} under context(s) [${matchedContextStr}].`,
          remediationPatch: `# In ${fic.sourceFile}:${fic.sourceLine} — set subject = "repo:<org>/<repo>:environment:production"`,
          reason: `GitHub Actions job ${pipe.name} matches Azure Entra FIC "${fic.name}" under allowed trigger context(s) [${matchedContextStr}] (${analysis.reason}).`,
          sourceFile: fic.sourceFile,
          sourceLine: fic.sourceLine,
          resourceRef: `azurerm_federated_identity_credential/${fic.name}`,
          cutCategory: 'identity',
          evidenceState: 'PROVEN',
          evidenceReason: analysis.isWildcard
            ? 'oidc-trust-policy-wildcard-confirmed'
            : 'oidc-trust-policy-confirmed',
          evidenceProvenance: {
            code: analysis.isWildcard
              ? 'oidc-trust-policy-wildcard-confirmed'
              : 'oidc-trust-policy-confirmed',
            detail: `Azure Entra FIC "${fic.name}" confirms GitHub OIDC federation for workflow job ${pipe.name} in context(s) [${matchedContextStr}] (${analysis.reason}).`,
            supportingPolicies: [ficSupport],
          },
        });
      }

      // Standalone Terraform wildcard FIC (no workflow file supplied)
      if (analysis.isWildcard && idTokenPipelines.length === 0) {
        const prEntry = ensureForkPrEntry(fic.sourceFile, fic.sourceLine);
        addEdge({
          from: prEntry,
          to: uamiNodeId,
          kind: 'CROSS_CLOUD_WIF_WILDCARD',
          cutId: `az-fic:${slug(fic.name)}:pin-fic`,
          remediable: true,
          remediationKind: 'pin-wif-condition',
          remediationTitle: `Replace wildcard Azure Entra Flexible FIC "${fic.name}" with exact subject pin`,
          remediationSummary: `Wildcard Entra FIC "${fic.name}" allows untrusted repositories/branches to assume Azure identity ${uamiNode?.name ?? uamiNodeId}.`,
          remediationPatch: `# In ${fic.sourceFile}:${fic.sourceLine} — pin subject = "repo:<org>/<repo>:environment:production"`,
          reason: analysis.reason,
          sourceFile: fic.sourceFile,
          sourceLine: fic.sourceLine,
          resourceRef: `azurerm_federated_identity_credential/${fic.name}`,
          cutCategory: 'identity',
        });
      }
    }
  }

  // ---- Phase 3b: Azure RBAC Role Assignments (with strict `local_account_disabled` & ARM scope guards!) ----
  const knownArmByVaultName = new Map<string, { subscriptionId?: string; resourceGroup?: string }>();
  for (const kvKey of Object.keys(parsedBundle.azureKeyVaultRbacEnabled ?? {})) {
    const parsed = parseAzureArmScope(kvKey);
    if (
      parsed.kind === 'resource' &&
      parsed.provider === 'microsoft.keyvault' &&
      parsed.resourceType === 'vaults' &&
      parsed.resourceName
    ) {
      knownArmByVaultName.set(parsed.resourceName, {
        subscriptionId: parsed.subscriptionId,
        resourceGroup: parsed.resourceGroup,
      });
    }
  }

  const findAksInScope = (scope: string) => {
    const parsedScope = parseAzureArmScope(scope);
    return bundle.aksClusters.filter((aks) => {
      const aksNameLow = aks.name.toLowerCase();
      const aksRgLow = aks.resourceGroup?.toLowerCase();
      const aksExtra = aks as unknown as Record<string, unknown>;
      const aksSub =
        typeof aksExtra.subscriptionId === 'string' && aksExtra.subscriptionId.trim()
          ? aksExtra.subscriptionId.trim().toLowerCase()
          : undefined;
      if (parsedScope.kind === 'tenant' || parsedScope.kind === 'management-group') return true;
      if (parsedScope.kind === 'subscription') {
        return azureSubscriptionsCompatible(parsedScope.subscriptionId, aksSub);
      }
      if (parsedScope.kind === 'resource-group') {
        if (!azureSubscriptionsCompatible(parsedScope.subscriptionId, aksSub)) return false;
        return Boolean(aksRgLow && parsedScope.resourceGroup === aksRgLow);
      }
      if (parsedScope.kind === 'resource') {
        if (!azureSubscriptionsCompatible(parsedScope.subscriptionId, aksSub)) return false;
        if (aksRgLow && parsedScope.resourceGroup && parsedScope.resourceGroup !== aksRgLow) {
          return false;
        }
        return (
          parsedScope.provider === 'microsoft.containerservice' &&
          parsedScope.resourceType === 'managedclusters' &&
          parsedScope.resourceName === aksNameLow
        );
      }
      if (parsedScope.kind === 'hcl-resource') {
        return (
          parsedScope.hclResourceType === 'azurerm_kubernetes_cluster' &&
          (parsedScope.hclName === aksNameLow || parsedScope.hclLabel === aksNameLow)
        );
      }
      return parsedScope.rawLower === aksNameLow;
    });
  };

  for (const ra of bundle.azureRoleAssignments) {
    const principalNodeId = resolveAzureIdentityNode(ra.principalId, ra.sourceFile, ra.sourceLine);
    const pSlug = slug(principalNodeId);
    const roleLow = ra.roleDefinitionName.trim().toLowerCase();
    const rSlug = slug(roleLow);
    const customActions = (ra.customActions ?? []).map((a) => a.toLowerCase());
    const parsedScope = parseAzureArmScope(ra.scope);

    const hasWildcardAction = customActions.includes('*');
    const hasRoleAssignWrite = customActions.some(
      (a) =>
        a === 'microsoft.authorization/*' ||
        a === 'microsoft.authorization/roleassignments/write' ||
        a === 'microsoft.authorization/roleassignments/*'
    );
    const hasListAksAdminCred = customActions.some(
      (a) =>
        a === 'microsoft.containerservice/managedclusters/listclusteradmincredential/action' ||
        a === 'microsoft.containerservice/managedclusters/*'
    );

    const isEntraDirectoryAdminRole =
      roleLow === 'global administrator' || roleLow === 'privileged role administrator';
    const isBroadCloudTakeoverScope =
      parsedScope.kind === 'tenant' ||
      parsedScope.kind === 'management-group' ||
      parsedScope.kind === 'subscription';
    const isDirectCloudAdminRole = AZURE_DIRECT_CLOUD_ADMIN_ROLES.has(roleLow) || hasWildcardAction;
    const isEscalateRbacRole = AZURE_ESCALATE_RBAC_ROLES.has(roleLow) || hasRoleAssignWrite;

    // 1 & 2. Direct Cloud Admin (`Owner`, `Global Administrator`, custom `*`) and
    //        RBAC Privilege Escalation (`User Access Administrator`, `Role Based Access Control Administrator`, `roleAssignments/write`).
    //        Strictly scope-checked: ONLY tenant / management-group / subscription scopes (or Entra directory roles)
    //        confer `tz:cloud-admin` takeover. Narrow resource / resource-group scopes attach ONLY to matching
    //        in-scope AKS clusters, matching in-scope cloud data assets, or a scoped non-TierZero resource node!
    if (isDirectCloudAdminRole || isEscalateRbacRole) {
      if (isBroadCloudTakeoverScope || isEntraDirectoryAdminRole) {
        const tzCloud = ensureTierZeroCloudAdmin();
        if (isDirectCloudAdminRole) {
          addEdge({
            from: principalNodeId,
            to: tzCloud,
            kind: 'CLOUD_ADMIN_TAKEOVER',
            cutId: `az-rbac:${pSlug}:${rSlug}`,
            remediable: true,
            remediationKind: 'least-privilege-cloud-iam',
            remediationTitle: `Remove Azure ${ra.roleDefinitionName} assignment from ${principalNodeId}`,
            remediationSummary: `Azure identity holds ${ra.roleDefinitionName} on broad scope ${ra.scope}, granting full cloud account takeover.`,
            remediationPatch: `# In ${ra.sourceFile}:${ra.sourceLine} — replace ${ra.roleDefinitionName} with least-privilege RBAC role.`,
            reason: `Azure RBAC grants ${ra.roleDefinitionName} at broad scope ${ra.scope}.`,
            sourceFile: ra.sourceFile,
            sourceLine: ra.sourceLine,
            resourceRef: `azurerm_role_assignment/${ra.roleDefinitionName}`,
            cutCategory: 'cloud-iam',
            evidenceState: 'PROVEN',
          });
        } else {
          addEdge({
            from: principalNodeId,
            to: tzCloud,
            kind: 'CLOUD_IAM_ESCALATE',
            cutId: `az-rbac:${pSlug}:${rSlug}`,
            remediable: true,
            remediationKind: 'least-privilege-cloud-iam',
            remediationTitle: `Remove ${ra.roleDefinitionName} (roleAssignments/write) from ${principalNodeId}`,
            remediationSummary: `Identity can assign itself Owner on broad scope ${ra.scope} via Microsoft.Authorization/roleAssignments/write.`,
            remediationPatch: `# In ${ra.sourceFile}:${ra.sourceLine} — remove ${ra.roleDefinitionName} assignment.`,
            reason: `Azure RBAC grants ${ra.roleDefinitionName} (roleAssignments/write) at broad scope ${ra.scope}.`,
            sourceFile: ra.sourceFile,
            sourceLine: ra.sourceLine,
            resourceRef: `azurerm_role_assignment/${ra.roleDefinitionName}`,
            cutCategory: 'cloud-iam',
            evidenceState: 'PROVEN',
          });
        }
      } else {
        // Narrow scope (`resource`, `hcl-resource`, `resource-group`, or unresolved non-broad scope):
        // NEVER escalate to `tz:cloud-admin`! Attach scoped privileges only to matching in-scope assets.
        let attachedScopedTarget = false;

        const scopedAks = findAksInScope(ra.scope);
        for (const aks of scopedAks) {
          attachedScopedTarget = true;
          const tzCluster = ensureTierZeroClusterAdmin();
          addEdge({
            from: principalNodeId,
            to: tzCluster,
            kind: 'AZURE_AKS_RBAC_ADMIN',
            cutId: `az-rbac:${pSlug}:${rSlug}:aks-${slug(aks.name)}`,
            remediable: true,
            remediationKind: 'least-privilege-cloud-iam',
            remediationTitle: `Remove scoped ${ra.roleDefinitionName} covering AKS cluster "${aks.name}"`,
            remediationSummary: `${ra.roleDefinitionName} at scope ${ra.scope} covers AKS cluster "${aks.name}", allowing RBAC cluster-admin grant or admin credential access.`,
            remediationPatch: `# In ${ra.sourceFile}:${ra.sourceLine} — narrow ${ra.roleDefinitionName} on ${ra.scope} away from AKS cluster "${aks.name}".`,
            reason: `Azure RBAC grants ${ra.roleDefinitionName} on narrow scope ${ra.scope} matching AKS cluster "${aks.name}".`,
            sourceFile: ra.sourceFile,
            sourceLine: ra.sourceLine,
            resourceRef: `azurerm_kubernetes_cluster/${aks.name}`,
            cutCategory: 'cloud-iam',
            evidenceState: 'PROVEN',
          });
        }

        for (const da of bundle.dataAssets) {
          if (da.provider !== 'azure') continue;
          if (
            da.assetType === 'keyvault' &&
            azureScopeMatchesDataAsset(ra.scope, da, 'keyvault', knownArmByVaultName)
          ) {
            attachedScopedTarget = true;
            const daId = materializeDataAssetWithExfil(da);
            addEdge({
              from: principalNodeId,
              to: daId,
              kind: 'CLOUD_SECRET_READ',
              cutId: `az-rbac:${pSlug}:${rSlug}:kv-${slug(da.name)}`,
              remediable: true,
              remediationKind: 'harden-cloud-data',
              remediationTitle: `Restrict scoped ${ra.roleDefinitionName} on Key Vault "${da.name}"`,
              remediationSummary: `${ra.roleDefinitionName} at scope ${ra.scope} can grant data-plane access to Azure Key Vault "${da.name}".`,
              remediationPatch: `# In ${ra.sourceFile}:${ra.sourceLine} — remove or narrow ${ra.roleDefinitionName} on Key Vault "${da.name}".`,
              reason: `Azure RBAC grants ${ra.roleDefinitionName} on narrow scope ${ra.scope} matching Key Vault "${da.name}".`,
              sourceFile: ra.sourceFile,
              sourceLine: ra.sourceLine,
              resourceRef: `azurerm_role_assignment/${ra.roleDefinitionName}`,
              cutCategory: 'cloud-iam',
              evidenceState: 'PROVEN',
            });
          } else if (
            da.assetType === 'azure-storage' &&
            (da.sensitiveDataHint || da.publiclyAccessible) &&
            azureScopeMatchesDataAsset(ra.scope, da, 'azure-storage', knownArmByVaultName)
          ) {
            attachedScopedTarget = true;
            const daId = materializeDataAssetWithExfil(da);
            addEdge({
              from: principalNodeId,
              to: daId,
              kind: 'CLOUD_DATA_ACCESS',
              cutId: `az-rbac:${pSlug}:${rSlug}:blob-${slug(da.name)}`,
              remediable: true,
              remediationKind: 'harden-cloud-data',
              remediationTitle: `Restrict scoped ${ra.roleDefinitionName} on Azure Storage "${da.name}"`,
              remediationSummary: `${ra.roleDefinitionName} at scope ${ra.scope} can grant data-plane access to sensitive Azure Storage "${da.name}".`,
              remediationPatch: `# In ${ra.sourceFile}:${ra.sourceLine} — remove or narrow ${ra.roleDefinitionName} on Azure Storage "${da.name}".`,
              reason: `Azure RBAC grants ${ra.roleDefinitionName} on narrow scope ${ra.scope} matching sensitive Azure Storage "${da.name}".`,
              sourceFile: ra.sourceFile,
              sourceLine: ra.sourceLine,
              resourceRef: `azurerm_role_assignment/${ra.roleDefinitionName}`,
              cutCategory: 'cloud-iam',
              evidenceState: 'PROVEN',
            });
          }
        }

        if (!attachedScopedTarget) {
          const scopedNodeId = `az:scope:${slug(ra.scope)}`;
          ensureNode({
            id: scopedNodeId,
            label: 'Role',
            kind: parsedScope.kind === 'resource-group' ? 'AzureResourceGroup' : 'AzureResource',
            name: parsedScope.resourceName ?? parsedScope.resourceGroup ?? ra.scope,
            namespace: 'azure',
            tierZero: false,
            isEntryPoint: false,
            internetExposed: false,
            riskScore: 40,
            summary: `Scoped Azure ${parsedScope.kind} (${ra.scope}) — isolated from subscription/tenant tz:cloud-admin`,
            sourceFile: ra.sourceFile,
            sourceLine: ra.sourceLine,
            metadata: {
              provider: 'azure',
              scope: ra.scope,
              scopeKind: parsedScope.kind,
            },
          });
          addEdge({
            from: principalNodeId,
            to: scopedNodeId,
            kind: 'CLOUD_IAM_ESCALATE',
            cutId: `az-rbac:${pSlug}:${rSlug}:${slug(ra.scope)}`,
            remediable: true,
            remediationKind: 'least-privilege-cloud-iam',
            remediationTitle: `Review scoped ${ra.roleDefinitionName} assignment on ${ra.scope}`,
            remediationSummary: `Identity holds ${ra.roleDefinitionName} strictly scoped to ${ra.scope} (does not confer subscription/tenant cloud-admin).`,
            remediationPatch: `# In ${ra.sourceFile}:${ra.sourceLine} — apply least-privilege RBAC on ${ra.scope}.`,
            reason: `Azure RBAC grants ${ra.roleDefinitionName} strictly scoped to ${parsedScope.kind} "${ra.scope}".`,
            sourceFile: ra.sourceFile,
            sourceLine: ra.sourceLine,
            resourceRef: `azurerm_role_assignment/${ra.roleDefinitionName}`,
            cutCategory: 'cloud-iam',
            evidenceState: parsedScope.kind === 'unknown' ? 'UNKNOWN' : 'PROVEN',
          });
        }
      }
    }

    // 3. Azure RBAC for Kubernetes Cluster Admin (works even when local_account_disabled = true)
    //    Strictly scoped via `findAksInScope(ra.scope)`!
    if (AZURE_AKS_RBAC_ADMIN_ROLES.has(roleLow)) {
      if (bundle.aksClusters.length > 0) {
        const scopedAks = findAksInScope(ra.scope);
        for (const aks of scopedAks) {
          const tzCluster = ensureTierZeroClusterAdmin();
          addEdge({
            from: principalNodeId,
            to: tzCluster,
            kind: 'AZURE_AKS_RBAC_ADMIN',
            cutId: `az-rbac:${pSlug}:aks-rbac-admin:${slug(aks.name)}`,
            remediable: true,
            remediationKind: 'least-privilege-cloud-iam',
            remediationTitle: `Remove ${ra.roleDefinitionName} on AKS "${aks.name}" from ${principalNodeId}`,
            remediationSummary: `Identity holds Azure RBAC for Kubernetes Cluster Admin covering AKS "${aks.name}", directly granting cluster-admin.`,
            remediationPatch: `# In ${ra.sourceFile}:${ra.sourceLine} — replace with namespace-scoped Azure Kubernetes Service RBAC Reader/Writer.`,
            reason: `Azure RBAC grants ${ra.roleDefinitionName} at scope ${ra.scope} covering AKS cluster "${aks.name}".`,
            sourceFile: ra.sourceFile,
            sourceLine: ra.sourceLine,
            resourceRef: `azurerm_kubernetes_cluster/${aks.name}`,
            cutCategory: 'cloud-iam',
            evidenceState: 'PROVEN',
          });
        }
      } else {
        const explicitlyTargetsAks =
          isBroadCloudTakeoverScope ||
          (parsedScope.kind === 'resource' &&
            parsedScope.provider === 'microsoft.containerservice' &&
            parsedScope.resourceType === 'managedclusters') ||
          (parsedScope.kind === 'hcl-resource' &&
            parsedScope.hclResourceType === 'azurerm_kubernetes_cluster');
        if (explicitlyTargetsAks) {
          const tzCluster = ensureTierZeroClusterAdmin();
          addEdge({
            from: principalNodeId,
            to: tzCluster,
            kind: 'AZURE_AKS_RBAC_ADMIN',
            cutId: `az-rbac:${pSlug}:aks-rbac-admin`,
            remediable: true,
            remediationKind: 'least-privilege-cloud-iam',
            remediationTitle: `Remove ${ra.roleDefinitionName} from ${principalNodeId}`,
            remediationSummary: `Identity holds Azure RBAC for Kubernetes Cluster Admin directly granting cluster-admin on AKS.`,
            remediationPatch: `# In ${ra.sourceFile}:${ra.sourceLine} — replace with namespace-scoped Azure Kubernetes Service RBAC Reader/Writer.`,
            reason: `Azure RBAC grants ${ra.roleDefinitionName} at scope ${ra.scope}.`,
            sourceFile: ra.sourceFile,
            sourceLine: ra.sourceLine,
            resourceRef: `azurerm_role_assignment/${ra.roleDefinitionName}`,
            cutCategory: 'cloud-iam',
            evidenceState: 'PROVEN',
          });
        }
      }
    }

    // 4. `Contributor` / `AKS Cluster Admin Role` / `listClusterAdminCredential` — GATED BY `local_account_disabled`!
    if (AZURE_AKS_LOCAL_ADMIN_ROLES.has(roleLow) || hasListAksAdminCred) {
      const scopedAks = findAksInScope(ra.scope);
      for (const aks of scopedAks) {
        // ZERO-FP GUARD (NC-AZ-1): `local_account_disabled = true` returns 400 BadRequest on listClusterAdminCredential!
        if (aks.localAccountDisabled) continue;
        const tzCluster = ensureTierZeroClusterAdmin();
        addEdge({
          from: principalNodeId,
          to: tzCluster,
          kind: 'AZURE_AKS_ADMIN_CRED_FETCH',
          cutId: `aks:${slug(aks.name)}:disable-local-accounts`,
          remediable: true,
          remediationKind: 'harden-workload',
          remediationTitle: `Set local_account_disabled = true on AKS cluster "${aks.name}"`,
          remediationSummary: `${ra.roleDefinitionName} can call listClusterAdminCredential on AKS "${aks.name}" because local_account_disabled is false.`,
          remediationPatch: `# In ${aks.sourceFile}:${aks.sourceLine} — add local_account_disabled = true on azurerm_kubernetes_cluster "${aks.name}"`,
          reason: `Identity holding ${ra.roleDefinitionName} on scope ${ra.scope} can invoke listClusterAdminCredential on AKS "${aks.name}" (local_account_disabled = false).`,
          sourceFile: aks.sourceFile,
          sourceLine: aks.sourceLine,
          resourceRef: `azurerm_kubernetes_cluster/${aks.name}`,
          cutCategory: 'workload',
        });
      }
    }

    // 5. Key Vault RBAC Data Roles (strict subscription / resource-group / vault ancestry match)
    if (AZURE_KV_READ_ROLES.has(roleLow)) {
      for (const da of bundle.dataAssets) {
        if (da.provider !== 'azure' || da.assetType !== 'keyvault') continue;
        if (!azureScopeMatchesDataAsset(ra.scope, da, 'keyvault', knownArmByVaultName)) continue;
        const daId = materializeDataAssetWithExfil(da);
        addEdge({
          from: principalNodeId,
          to: daId,
          kind: 'CLOUD_SECRET_READ',
          cutId: `az-rbac:${pSlug}:kv-${slug(da.name)}`,
          remediable: true,
          remediationKind: 'harden-cloud-data',
          remediationTitle: `Revoke ${ra.roleDefinitionName} on Key Vault "${da.name}" for ${principalNodeId}`,
          remediationSummary: `Identity can read secrets/keys from Azure Key Vault "${da.name}" via ${ra.roleDefinitionName}.`,
          remediationPatch: `# In ${ra.sourceFile}:${ra.sourceLine} — remove or narrow ${ra.roleDefinitionName} on Key Vault "${da.name}".`,
          reason: `Azure RBAC grants ${ra.roleDefinitionName} giving secret read access to Key Vault "${da.name}".`,
          sourceFile: ra.sourceFile,
          sourceLine: ra.sourceLine,
          resourceRef: `azurerm_role_assignment/${ra.roleDefinitionName}`,
          cutCategory: 'cloud-iam',
        });
      }
    }

    // 6. Azure Storage RBAC Data Roles (only on sensitive/public storage assets with strict ARM scope ancestry match)
    if (AZURE_STORAGE_DATA_ROLES.has(roleLow)) {
      for (const da of bundle.dataAssets) {
        if (da.provider !== 'azure' || da.assetType !== 'azure-storage' || !da.sensitiveDataHint) continue;
        if (!azureScopeMatchesDataAsset(ra.scope, da, 'azure-storage', knownArmByVaultName)) continue;
        const daId = materializeDataAssetWithExfil(da);
        addEdge({
          from: principalNodeId,
          to: daId,
          kind: 'CLOUD_DATA_ACCESS',
          cutId: `az-rbac:${pSlug}:blob-${slug(da.name)}`,
          remediable: true,
          remediationKind: 'harden-cloud-data',
          remediationTitle: `Restrict ${ra.roleDefinitionName} on Azure Storage "${da.name}"`,
          remediationSummary: `Identity holds ${ra.roleDefinitionName} over sensitive Azure Storage "${da.name}".`,
          remediationPatch: `# In ${ra.sourceFile}:${ra.sourceLine} — narrow ${ra.roleDefinitionName} assignment.`,
          reason: `Azure RBAC grants ${ra.roleDefinitionName} on sensitive storage "${da.name}".`,
          sourceFile: ra.sourceFile,
          sourceLine: ra.sourceLine,
          resourceRef: `azurerm_role_assignment/${ra.roleDefinitionName}`,
          cutCategory: 'cloud-iam',
        });
      }
    }
  }

  // ---- Phase 3c: AKS Cluster Security (`rbacEnabled = false`, IMDS Kubelet Identity) ----
  for (const aks of bundle.aksClusters) {
    const aksSlug = slug(aks.name);
    const aksClusterNodeId = `aks:${aksSlug}`;

    if (!aks.rbacEnabled) {
      const tzCluster = ensureTierZeroClusterAdmin();
      if (existingWorkloads.length > 0) {
        for (const wl of existingWorkloads) {
          addEdge({
            from: wl.id,
            to: tzCluster,
            kind: 'AKS_RBAC_DISABLED',
            cutId: `aks:${aksSlug}:enable-rbac`,
            remediable: true,
            remediationKind: 'harden-workload',
            remediationTitle: `Enable role_based_access_control_enabled = true on AKS cluster "${aks.name}"`,
            remediationSummary: `AKS cluster "${aks.name}" has Kubernetes RBAC disabled, giving workloads unrestricted cluster-admin API access.`,
            remediationPatch: `# In ${aks.sourceFile}:${aks.sourceLine} — set role_based_access_control_enabled = true`,
            reason: `AKS cluster "${aks.name}" disables Kubernetes RBAC.`,
            sourceFile: aks.sourceFile,
            sourceLine: aks.sourceLine,
            resourceRef: `azurerm_kubernetes_cluster/${aks.name}`,
            cutCategory: 'workload',
          });
        }
      } else {
        ensureNode({
          id: aksClusterNodeId,
          label: 'ClusterPortal',
          kind: 'AksCluster',
          name: aks.name,
          namespace: 'cloud',
          tierZero: false,
          isEntryPoint: false,
          internetExposed: !aks.authorizedIpRangesConfigured,
          riskScore: 90,
          summary: `Azure AKS Cluster ${aks.name}`,
          sourceFile: aks.sourceFile,
          sourceLine: aks.sourceLine,
          metadata: { provider: 'azure', rbacEnabled: false },
        });
        addEdge({
          from: aksClusterNodeId,
          to: tzCluster,
          kind: 'AKS_RBAC_DISABLED',
          cutId: `aks:${aksSlug}:enable-rbac`,
          remediable: true,
          remediationKind: 'harden-workload',
          remediationTitle: `Enable role_based_access_control_enabled = true on AKS cluster "${aks.name}"`,
          remediationSummary: `AKS cluster "${aks.name}" disables Kubernetes RBAC.`,
          remediationPatch: `# In ${aks.sourceFile}:${aks.sourceLine} — set role_based_access_control_enabled = true`,
          reason: `AKS cluster "${aks.name}" has role_based_access_control_enabled = false.`,
          sourceFile: aks.sourceFile,
          sourceLine: aks.sourceLine,
          resourceRef: `azurerm_kubernetes_cluster/${aks.name}`,
          cutCategory: 'workload',
        });
        if (!aks.authorizedIpRangesConfigured) {
          const inet = ensureInternetEntry(aks.sourceFile, aks.sourceLine);
          addEdge({
            from: inet,
            to: aksClusterNodeId,
            kind: 'EXPOSES_CONTROL_PLANE',
            cutId: `aks:${aksSlug}:restrict-api-server-ip`,
            remediable: true,
            remediationKind: 'restrict-ingress',
            remediationTitle: `Restrict api_server_access_profile.authorized_ip_ranges on AKS "${aks.name}"`,
            remediationSummary: `AKS API server "${aks.name}" is exposed publicly without IP allowlist while RBAC is disabled.`,
            remediationPatch: `# In ${aks.sourceFile}:${aks.sourceLine} — set private_cluster_enabled = true or api_server_access_profile.authorized_ip_ranges`,
            reason: `AKS cluster "${aks.name}" exposes kube-apiserver publicly with RBAC disabled.`,
            sourceFile: aks.sourceFile,
            sourceLine: aks.sourceLine,
            resourceRef: `azurerm_kubernetes_cluster/${aks.name}`,
          });
        }
      }
    }

    // Missing Azure Workload Identity -> IMDS Kubelet Managed Identity Theft (0-FP when OIDC + WI enabled!)
    if ((!aks.oidcIssuerEnabled || !aks.workloadIdentityEnabled) && existingWorkloads.length > 0 && aks.kubeletIdentityRef) {
      const kubeletNodeId = resolveAzureIdentityNode(aks.kubeletIdentityRef, aks.sourceFile, aks.sourceLine);
      // Only link if kubelet identity has an outgoing cloud/data escalation edge OR explicitly bound in RBAC
      const kubeletHasOutgoing = edges.some((e) => e.from === kubeletNodeId);
      if (kubeletHasOutgoing) {
        for (const wl of existingWorkloads) {
          addEdge({
            from: wl.id,
            to: kubeletNodeId,
            kind: 'AKS_IMDS_KUBELET_IDENTITY',
            cutId: `aks:${aksSlug}:enable-workload-identity`,
            remediable: true,
            remediationKind: 'harden-workload',
            remediationTitle: `Enable oidc_issuer_enabled & workload_identity_enabled on AKS "${aks.name}" (and block IMDS egress)`,
            remediationSummary: `Without Workload Identity & IMDS isolation, pods on AKS "${aks.name}" can acquire the kubelet managed identity token from 169.254.169.254.`,
            remediationPatch: `# In ${aks.sourceFile}:${aks.sourceLine} — set oidc_issuer_enabled = true and workload_identity_enabled = true`,
            reason: `AKS cluster "${aks.name}" lacks Workload Identity isolation, exposing kubelet identity to pod ${wl.name}.`,
            sourceFile: aks.sourceFile,
            sourceLine: aks.sourceLine,
            resourceRef: `azurerm_kubernetes_cluster/${aks.name}`,
            cutCategory: 'workload',
          });
        }
      }
    }
  }

  // =========================================================================
  // PHASE 4: Cloud Data Crown Jewels (Public Exposure & Direct Access Policies)
  // =========================================================================
  for (const da of bundle.dataAssets) {
    // 4a. Public Exposure (AWS S3 / GCP GCS / BigQuery / Azure Blob)
    if (da.publiclyAccessible) {
      const daId = materializeDataAssetWithExfil(da);
      const inet = ensureInternetEntry(da.sourceFile, da.sourceLine);
      addEdge({
        from: inet,
        to: daId,
        kind: 'CLOUD_DATA_PUBLIC_EXPOSURE',
        cutId: `data:${da.provider}:${slug(da.name)}:block-public`,
        remediable: true,
        remediationKind: 'harden-cloud-data',
        remediationTitle: `Block public anonymous access on ${da.provider.toUpperCase()} ${da.assetType} "${da.name}"`,
        remediationSummary: `${da.provider.toUpperCase()} ${da.assetType} "${da.name}" is publicly accessible from the internet (0.0.0.0/0).`,
        remediationPatch:
          da.provider === 'azure'
            ? `# In ${da.sourceFile}:${da.sourceLine} — set allow_nested_items_to_be_public = false and container_access_type = "private"`
            : da.provider === 'gcp'
              ? `# In ${da.sourceFile}:${da.sourceLine} — set public_access_prevention = "enforced" and remove allUsers/allAuthenticatedUsers`
              : `# In ${da.sourceFile}:${da.sourceLine} — attach aws_s3_bucket_public_access_block with all 4 flags = true`,
        reason: `${da.provider.toUpperCase()} ${da.assetType} "${da.name}" allows anonymous public internet access.`,
        sourceFile: da.sourceFile,
        sourceLine: da.sourceLine,
        resourceRef: `${da.provider}:${da.assetType}/${da.name}`,
        cutCategory: 'cloud-iam',
      });
    }

    // 4b. Direct Access Policies (e.g. Azure Key Vault `access_policy`)
    if (da.provider === 'azure' && da.assetType === 'keyvault' && da.allowedPrincipals.length > 0) {
      const daId = materializeDataAssetWithExfil(da);
      for (const pRef of da.allowedPrincipals) {
        const pNodeId = resolveAzureIdentityNode(pRef, da.sourceFile, da.sourceLine);
        addEdge({
          from: pNodeId,
          to: daId,
          kind: 'CLOUD_SECRET_READ',
          cutId: `azkv:${slug(da.name)}:policy:${slug(pNodeId)}`,
          remediable: true,
          remediationKind: 'harden-cloud-data',
          remediationTitle: `Revoke Key Vault access policy on "${da.name}" for ${pNodeId}`,
          remediationSummary: `Azure Key Vault access policy grants ${pNodeId} secret/key read permissions on "${da.name}".`,
          remediationPatch: `# In ${da.sourceFile}:${da.sourceLine} — remove or narrow azurerm_key_vault_access_policy on "${da.name}".`,
          reason: `Azure Key Vault "${da.name}" access_policy grants Get/List secrets or key decrypt to ${pNodeId}.`,
          sourceFile: da.sourceFile,
          sourceLine: da.sourceLine,
          resourceRef: `azurerm_key_vault/${da.name}`,
          cutCategory: 'cloud-iam',
        });
      }
    }
  }

  // Recompute updated graph statistics and update `graph` in-place (compatible with both mutating and return-value callers)
  const finalNodes = [...nodeMap.values()];
  const cloudRolesCount = finalNodes.filter((n) => n.label === 'CloudRole').length;
  const tierZeroCount = finalNodes.filter((n) => n.tierZero).length;
  const internetExposedCount = finalNodes.filter((n) => n.internetExposed).length;

  graph.nodes = finalNodes;
  graph.edges = edges;
  if (blockedEdges.length > 0) {
    graph.blockedEdges = blockedEdges;
  }
  graph.stats = {
    ...graph.stats,
    cloudRoles: cloudRolesCount,
    tierZeroCount,
    internetExposedCount,
    compileMs: Number((graph.stats.compileMs + (performance.now() - start)).toFixed(2)),
  };

  return graph;
}
