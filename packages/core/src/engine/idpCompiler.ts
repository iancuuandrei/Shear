import type {
  AttackEdgeKind,
  AwsPolicyStatement,
  AwsSsoPermissionSetBinding,
  CloudGuardrailBundle,
  CompiledGraph,
  CutCategory,
  EdgeEvidenceProvenance,
  EdgeEvidenceState,
  GraphEdge,
  GraphNode,
  IdpAppMapping,
  IdpBundle,
  IdpGroupRecord,
  IdpGuardrailSummary,
  IdpProvider,
  IdpUserRecord,
  LatentGuardEdge,
  RemediationKind,
  Severity,
} from '../model/types.js';
import { TECHNIQUES } from '../model/techniques.js';
import {
  awsActionMatches,
  evaluateAwsGuardrailsV2,
  evaluateConditionalAccessEnforcement,
  evaluateGcpDenyGuardrailV2,
  inferConditionalAccessPolicyProvider,
  normalizeIdpTenantId,
  policyMatchesUserScope,
  type AwsGuardrailDecision,
  type GcpGuardrailDecision,
} from '../parser/idpParser.js';

// ============================================================================
// KubeCut v3.1 — Enterprise Identity Plane (Okta / Entra ID SSO & PIM) &
// Cloud Policy Guardrail Compiler (AWS SCP, Permission Boundaries, GCP Deny)
// Pure TypeScript — ZERO node:* imports (identical Node CLI & Browser WASM)
// Strictly preserves existing AssetLabel union & |:TierZero| <= 5!
// ============================================================================

const PHISHING_ENTRY_ID = 'entry:phishing-or-cred-stuffing';
const TZ_CLOUD_ADMIN = 'tz:cloud-admin';
const TZ_CLUSTER_ADMIN = 'tz:cluster-admin';
const TZ_CLOUD_DATA = 'tz:cloud-data';

const AWS_RESERVED_SSO_ROLE_RE = /^AWSReservedSSO_([^_]+)_[0-9a-f]+$/i;
const AWS_RESERVED_SSO_ROLE_FLEX_RE = /^AWSReservedSSO_(.+)_[0-9a-f]{4,}$/i;
const AWS_ACCOUNT_ID_RE = /arn:aws(?:-[a-z0-9-]+)?:iam::(\d{12}):/i;

const CANONICAL_AWS_IAM_ESCALATION_ACTIONS = [
  'iam:AttachRolePolicy',
  'iam:PutRolePolicy',
  'iam:CreatePolicyVersion',
  'iam:UpdateAssumeRolePolicy',
  'iam:CreateAccessKey',
] as const;

const CANONICAL_GCP_ADMIN_ESCALATION_PERMS = [
  'resourcemanager.projects.setIamPolicy',
  'iam.serviceAccountKeys.create',
  'iam.serviceAccounts.actAs',
] as const;

const AWS_SSO_ESCALATION_ACTIONS = [
  'iam:AttachRolePolicy',
  'iam:AttachUserPolicy',
  'iam:AttachGroupPolicy',
  'iam:PutRolePolicy',
  'iam:PutUserPolicy',
  'iam:PutGroupPolicy',
  'iam:CreatePolicyVersion',
  'iam:SetDefaultPolicyVersion',
  'iam:UpdateAssumeRolePolicy',
  'iam:CreateAccessKey',
  'iam:CreateLoginProfile',
  'iam:UpdateLoginProfile',
  'iam:AddUserToGroup',
  'iam:DeleteRolePermissionsBoundary',
  'iam:PutRolePermissionsBoundary',
] as const;

const AWS_SSO_PASSROLE_COMPUTE_ACTIONS = [
  'ec2:RunInstances',
  'lambda:CreateFunction',
  'ecs:RegisterTaskDefinition',
  'cloudformation:CreateStack',
  'glue:CreateDevEndpoint',
  'codebuild:CreateProject',
  'sagemaker:CreateNotebookInstance',
] as const;

const AWS_ACTION_TOKEN_RE = /\b([a-z0-9-]+:[a-zA-Z0-9*]+)\b/;

function extractAwsReservedSsoPermissionSetName(roleNameOrArn: string): string | null {
  const trimmed = roleNameOrArn.trim();
  const shortName = trimmed.includes('/') ? trimmed.split('/').pop()! : trimmed;
  const strict = AWS_RESERVED_SSO_ROLE_RE.exec(shortName);
  if (strict?.[1]) return strict[1];
  const flex = AWS_RESERVED_SSO_ROLE_FLEX_RE.exec(shortName);
  return flex?.[1] ?? null;
}

function extractAwsAccountIdFromArn(arnOrId: string): string | null {
  const m = AWS_ACCOUNT_ID_RE.exec(arnOrId);
  return m ? m[1] : null;
}

function deterministicHex16(seed: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < seed.length; i++) {
    const c = seed.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= c + i;
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  return (h1 >>> 0).toString(16).padStart(8, '0') + (h2 >>> 0).toString(16).padStart(8, '0');
}

function matchesWildcardArn(pattern: string, target: string): boolean {
  const pat = pattern.trim();
  const tgt = target.trim();
  if (!pat || !tgt) return false;
  if (pat === '*' || pat === '*:*') return true;
  if (!pat.includes('*') && !pat.includes('?')) {
    return pat.toLowerCase() === tgt.toLowerCase();
  }
  const escaped = pat
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i').test(tgt);
}

function statementCoversBroadAwsResource(stmt: AwsPolicyStatement): boolean {
  if (!stmt.resources || stmt.resources.length === 0) return true;
  return stmt.resources.some((r) => {
    const trimmed = r.trim();
    return (
      trimmed === '*' ||
      trimmed === '*:*' ||
      trimmed.endsWith(':*') ||
      trimmed.endsWith('/*')
    );
  });
}

function slug(raw: string): string {
  return (
    raw
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 72) || 'item'
  );
}

function normalizeOrgSlug(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^github\.com\//, '')
    .replace(/^\/+|\/+$/g, '');
}

function inferCloudProviderFromRole(
  roleRef: string,
  appKind?: IdpAppMapping['appKind']
): 'aws' | 'gcp' | 'azure' {
  if (appKind === 'aws-sso') return 'aws';
  if (appKind === 'gcp-sso') return 'gcp';
  if (appKind === 'azure-sso') return 'azure';
  const low = roleRef.toLowerCase();
  if (low.includes('arn:aws:')) return 'aws';
  if (low.includes('.gserviceaccount.com') || low.startsWith('serviceaccount:') || low.startsWith('roles/')) {
    return 'gcp';
  }
  if (low.includes('azure') || low.includes('/subscriptions/')) return 'azure';
  return 'aws';
}

function isStandaloneAdminRoleName(roleRef: string): boolean {
  const low = roleRef.toLowerCase();
  return (
    low.includes('administratoraccess') ||
    low.includes('organizationaccountaccessrole') ||
    low.includes('iamfullaccess') ||
    low === 'roles/owner' ||
    low.includes('global administrator') ||
    low.includes('global-admin')
  );
}

function isPrivilegedPimRole(roleName: string): {
  privileged: boolean;
  target: 'tz:cluster-admin' | 'tz:cloud-admin';
} {
  const low = roleName.toLowerCase();
  if (
    (low.includes('kubernetes') || low.includes('aks')) &&
    (low.includes('admin') || low.includes('owner'))
  ) {
    return { privileged: true, target: TZ_CLUSTER_ADMIN };
  }
  if (
    low.includes('global admin') ||
    low.includes('privileged role admin') ||
    low.includes('privileged authentication admin') ||
    low.includes('application admin') ||
    low.includes('cloud application admin') ||
    low.includes('security admin') ||
    low.includes('user access admin') ||
    low.includes('role based access control admin') ||
    low === 'owner' ||
    low === 'contributor' ||
    low.includes('subscription owner') ||
    low.includes('administrator')
  ) {
    return { privileged: true, target: TZ_CLOUD_ADMIN };
  }
  return { privileged: false, target: TZ_CLOUD_ADMIN };
}

function awsDataActionForAssetType(assetType: string, edgeKind: AttackEdgeKind): string {
  const t = assetType.toLowerCase();
  if (t === 'secretsmanager' || edgeKind === 'CLOUD_SECRET_READ') {
    return t === 'kms' ? 'kms:Decrypt' : 'secretsmanager:GetSecretValue';
  }
  if (t === 'kms') return 'kms:Decrypt';
  return 's3:GetObject';
}

function gcpDataPermForAssetType(assetType: string, edgeKind: AttackEdgeKind): string {
  const t = assetType.toLowerCase();
  if (t === 'gcp-secret' || edgeKind === 'CLOUD_SECRET_READ') {
    return 'secretmanager.versions.access';
  }
  if (t === 'bigquery') return 'bigquery.tables.getData';
  return 'storage.objects.get';
}

function extractGcpProjectFromEmailOrText(val: unknown): string | undefined {
  if (typeof val !== 'string' || !val.trim()) return undefined;
  const s = val.trim();
  const pathMatch = /(?:^|\/)(organizations|folders|projects)\/([^/?#\s]+)/i.exec(s);
  if (pathMatch) {
    return `${pathMatch[1].toLowerCase()}/${pathMatch[2].toLowerCase()}`;
  }
  const saMatch = /@([a-z0-9-]+)\.iam\.gserviceaccount\.com/i.exec(s);
  if (saMatch) {
    return `projects/${saMatch[1].toLowerCase()}`;
  }
  return undefined;
}

function extractGcpTargetResourceFromEdge(
  edge: GraphEdge,
  fromNode: GraphNode | undefined,
  toNode: GraphNode | undefined
): string | undefined {
  // 1. Prefer explicit target scope recorded on edge.resourceRef (`gcp_iam/project/<id>`,
  //    `gcp_iam/folder/<id>`, `gcp_iam/organization/<id>`, `google_service_account_iam/<target-sa>`,
  //    or explicit GCP resource path). NEVER infer target project from a caller principal reference.
  const ref = edge.resourceRef?.trim() ?? '';
  if (ref) {
    const refScopeMatch = /^gcp_iam\/(project|folder|organization)\/([^/\s]+)/i.exec(ref);
    if (refScopeMatch) {
      const plural =
        refScopeMatch[1].toLowerCase() === 'project'
          ? 'projects'
          : refScopeMatch[1].toLowerCase() === 'folder'
            ? 'folders'
            : 'organizations';
      return `${plural}/${refScopeMatch[2].toLowerCase()}`;
    }
    const targetSaRefMatch = /^(?:google_service_account_iam|gcp_iam\/service_account)\/(.+)$/i.exec(
      ref
    );
    if (targetSaRefMatch) {
      const saProj = extractGcpProjectFromEmailOrText(targetSaRefMatch[1]);
      if (saProj) return saProj;
    }
    const pathMatch = /(?:^|\/)(organizations|folders|projects)\/([^/?#\s]+)/i.exec(ref);
    if (pathMatch) {
      return `${pathMatch[1].toLowerCase()}/${pathMatch[2].toLowerCase()}`;
    }
  }

  // 2. Inspect target node metadata (`targetResource`, `project`, `email`)
  if (toNode) {
    const tr = extractGcpProjectFromEmailOrText(toNode.metadata.targetResource);
    if (tr) return tr;
    if (typeof toNode.metadata.project === 'string' && toNode.metadata.project.trim()) {
      const p = toNode.metadata.project.trim();
      return p.includes('/') ? p.toLowerCase() : `projects/${p.toLowerCase()}`;
    }
    const toEmail = extractGcpProjectFromEmailOrText(toNode.metadata.email ?? toNode.id);
    if (toEmail) return toEmail;
  }

  // 3. ONLY read from fromNode when fromNode IS the target DataAsset (e.g. CLOUD_DATA_EXFILTRATION).
  //    NEVER fall back to a caller principal node's own project!
  if (fromNode && fromNode.label === 'DataAsset') {
    const tr = extractGcpProjectFromEmailOrText(fromNode.metadata.targetResource);
    if (tr) return tr;
    if (typeof fromNode.metadata.project === 'string' && fromNode.metadata.project.trim()) {
      const p = fromNode.metadata.project.trim();
      return p.includes('/') ? p.toLowerCase() : `projects/${p.toLowerCase()}`;
    }
    const fromEmail = extractGcpProjectFromEmailOrText(
      fromNode.metadata.email ?? fromNode.metadata.member ?? fromNode.id
    );
    if (fromEmail) return fromEmail;
  }

  return undefined;
}

/**
 * Compiles Enterprise IdP (Okta / Microsoft Entra ID SSO & PIM) attack surfaces onto Plane A
 * and enforces Cloud Policy Guardrails (AWS SCP, AWS IAM Permission Boundaries, GCP IAM v2 Deny)
 * by pruning blocked `:ATTACK` edges and recording certified `LatentGuardEdge`s for Security Margin (`M*`).
 *
 * - Uses ONLY existing `AssetLabel` values (`EntryPoint`, `Principal`, `Role`, `CloudRole`, `CrownJewel`).
 * - Strictly preserves `|:TierZero| <= 5`.
 * - Zero mutations on caller `graph`.
 */
export function compileIdpAndGuardrails(
  graph: CompiledGraph,
  idp: IdpBundle,
  guardrails: CloudGuardrailBundle
): CompiledGraph {
  const hasIdpWork =
    idp.users.length > 0 ||
    idp.groups.length > 0 ||
    idp.apps.length > 0 ||
    idp.conditionalAccessPolicies.length > 0 ||
    (idp.awsSsoPermissionSets?.length ?? 0) > 0;
  const hasGuardrailWork =
    guardrails.awsScps.length > 0 ||
    guardrails.awsPermissionBoundaries.length > 0 ||
    guardrails.gcpDenyPolicies.length > 0;

  if (!hasIdpWork && !hasGuardrailWork) {
    return graph;
  }

  // Clone node & edge structures immutably
  const nodeMap = new Map<string, GraphNode>();
  for (const n of graph.nodes) {
    nodeMap.set(n.id, { ...n, metadata: { ...n.metadata } });
  }
  const edges: GraphEdge[] = [...graph.edges];
  const blockedEdges: GraphEdge[] = [...(graph.blockedEdges ?? [])];
  const edgeDedup = new Set<string>(
    edges.map((e) => `${e.from}|${e.to}|${e.kind}|${e.cutId}`)
  );
  const blockedEdgeDedup = new Set<string>(
    blockedEdges.map((e) => `${e.from}|${e.to}|${e.kind}|${e.cutId}`)
  );
  let edgeSeq = edges.length + blockedEdges.length + 1;

  const caPolicySourceByName = new Map<string, { file: string; line: number }>();
  for (const pol of idp.conditionalAccessPolicies) {
    const polProvider: IdpProvider = inferConditionalAccessPolicyProvider(pol);
    const polName = pol.displayName || pol.id;
    caPolicySourceByName.set(`${polProvider}:${polName}`, {
      file: pol.sourceFile,
      line: pol.sourceLine,
    });
  }

  const idpTenantsCompatible = (a: string | undefined, b: string | undefined): boolean => {
    const na = normalizeIdpTenantId(a);
    const nb = normalizeIdpTenantId(b);
    return !na || !nb || na === nb;
  };

  const ensureNode = (node: GraphNode): GraphNode => {
    const existing = nodeMap.get(node.id);
    if (existing) {
      if (existing.sourceFile === 'implicit' && node.sourceFile !== 'implicit') {
        existing.sourceFile = node.sourceFile;
        existing.sourceLine = node.sourceLine;
      }
      existing.tierZero = existing.tierZero || node.tierZero;
      existing.isEntryPoint = existing.isEntryPoint || node.isEntryPoint;
      existing.internetExposed = existing.internetExposed || node.internetExposed;
      existing.isPortal = existing.isPortal || node.isPortal;
      existing.riskScore = Math.max(existing.riskScore, node.riskScore);
      existing.metadata = { ...existing.metadata, ...node.metadata };
      if (node.summary && node.summary.length > existing.summary.length) {
        existing.summary = node.summary;
      }
      return existing;
    }
    nodeMap.set(node.id, node);
    return node;
  };

  type AddEdgeParams = {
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
  };

  const buildGraphEdge = (params: AddEdgeParams): GraphEdge => {
    const meta = TECHNIQUES[params.kind];
    return {
      id: `idp-e-${edgeSeq++}`,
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
      ...(params.evidenceState ? { evidenceState: params.evidenceState } : {}),
      ...(params.evidenceReason ? { evidenceReason: params.evidenceReason } : {}),
      ...(params.evidenceProvenance ? { evidenceProvenance: params.evidenceProvenance } : {}),
    };
  };

  const addEdge = (params: AddEdgeParams): void => {
    if (params.from === params.to) return;
    const dedupKey = `${params.from}|${params.to}|${params.kind}|${params.cutId}`;
    if (edgeDedup.has(dedupKey)) return;
    edgeDedup.add(dedupKey);
    edges.push(buildGraphEdge(params));
  };

  const addBlockedEdge = (params: AddEdgeParams): void => {
    if (params.from === params.to) return;
    const dedupKey = `${params.from}|${params.to}|${params.kind}|${params.cutId}`;
    if (blockedEdgeDedup.has(dedupKey)) return;
    blockedEdgeDedup.add(dedupKey);
    blockedEdges.push(buildGraphEdge({ ...params, evidenceState: 'BLOCKED' }));
  };

  const ensurePhishingEntry = (sourceFile: string, sourceLine: number): string => {
    ensureNode({
      id: PHISHING_ENTRY_ID,
      label: 'EntryPoint',
      kind: 'IdpPhishingEntry',
      name: 'Phishing / Credential Stuffing',
      namespace: 'external',
      tierZero: false,
      isEntryPoint: true,
      internetExposed: true,
      riskScore: 85,
      summary:
        'External attacker targeting enterprise IdP logins via phishing, AiTM, credential stuffing, or leaked API tokens',
      sourceFile,
      sourceLine,
      metadata: { external: true, entryType: 'idp-phishing' },
    });
    return PHISHING_ENTRY_ID;
  };

  const ensureTierZeroCloudAdmin = (): string => {
    ensureNode({
      id: TZ_CLOUD_ADMIN,
      label: 'CrownJewel',
      kind: 'CloudAdmin',
      name: 'cloud-admin',
      namespace: 'cloud',
      tierZero: true,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: 100,
      summary: 'Tier Zero: Full Cloud Account IAM Administrator Takeover',
      sourceFile: 'tier-zero',
      sourceLine: 0,
      metadata: { tierZeroType: 'cloud-control-plane' },
    });
    return TZ_CLOUD_ADMIN;
  };

  const ensureTierZeroClusterAdmin = (): string => {
    ensureNode({
      id: TZ_CLUSTER_ADMIN,
      label: 'CrownJewel',
      kind: 'ClusterAdmin',
      name: 'cluster-admin',
      namespace: 'cluster',
      tierZero: true,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: 100,
      summary: 'Tier Zero: Full Kubernetes API control plane administrative takeover',
      sourceFile: 'tier-zero',
      sourceLine: 0,
      metadata: { tierZeroType: 'control-plane' },
    });
    return TZ_CLUSTER_ADMIN;
  };

  const ensureTierZeroCloudData = (): string => {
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
      summary:
        'Exfiltration or takeover of production cloud databases, secrets vaults, or storage crown jewels (Tier Zero)',
      sourceFile: 'kubecut-canonical',
      sourceLine: 0,
      metadata: { canonicalTarget: 'cloud-data' },
    });
    return TZ_CLOUD_DATA;
  };

  // Pre-index existing CloudRole, AWSReservedSSO, DataAsset, CodeRepo, Pipeline, and K8s Group nodes
  const existingCloudRoleAlias = new Map<string, string>();
  const existingAwsSsoRoleByPermSet = new Map<string, string>();
  const existingAwsSsoRoleByAcctAndPermSet = new Map<string, string>();
  const existingK8sGroupsByName = new Map<string, string>();
  const existingCodeRepos: GraphNode[] = [];
  const existingPipelines: GraphNode[] = [];
  const existingAwsDataAssets: GraphNode[] = [];

  const registerAwsSsoRoleNode = (nodeId: string, roleNameOrArn: string, explicitAccountId?: string) => {
    const permSetName = extractAwsReservedSsoPermissionSetName(roleNameOrArn);
    if (!permSetName) return;
    const permLow = permSetName.toLowerCase();
    if (!existingAwsSsoRoleByPermSet.has(permLow)) {
      existingAwsSsoRoleByPermSet.set(permLow, nodeId);
    }
    if (!existingCloudRoleAlias.has(permLow)) {
      existingCloudRoleAlias.set(permLow, nodeId);
    }
    const acct = explicitAccountId || extractAwsAccountIdFromArn(roleNameOrArn);
    if (acct && acct !== '000000000000') {
      existingAwsSsoRoleByAcctAndPermSet.set(`${acct}|${permLow}`, nodeId);
    }
  };

  for (const n of nodeMap.values()) {
    if (n.label === 'CloudRole') {
      existingCloudRoleAlias.set(n.id.toLowerCase(), n.id);
      existingCloudRoleAlias.set(n.name.toLowerCase(), n.id);
      registerAwsSsoRoleNode(n.id, n.name);
      if (n.id.startsWith('cloud:')) {
        const raw = n.id.slice('cloud:'.length);
        existingCloudRoleAlias.set(raw.toLowerCase(), n.id);
        const shortSlash = raw.includes('/') ? raw.split('/').pop()! : raw;
        existingCloudRoleAlias.set(shortSlash.toLowerCase(), n.id);
        registerAwsSsoRoleNode(n.id, raw);
        if (raw.startsWith('gcp:sa:')) {
          const email = raw.slice('gcp:sa:'.length);
          existingCloudRoleAlias.set(email.toLowerCase(), n.id);
          existingCloudRoleAlias.set(email.split('@')[0].toLowerCase(), n.id);
        }
        if (raw.startsWith('azure:uami:')) {
          existingCloudRoleAlias.set(raw.slice('azure:uami:'.length).toLowerCase(), n.id);
        }
      }
      for (const mk of ['arn', 'roleName', 'email', 'uamiName', 'clientId', 'principalId'] as const) {
        const val = n.metadata[mk];
        if (typeof val === 'string' && val.trim()) {
          existingCloudRoleAlias.set(val.trim().toLowerCase(), n.id);
          registerAwsSsoRoleNode(n.id, val.trim());
          if (val.includes('/')) {
            existingCloudRoleAlias.set(val.split('/').pop()!.trim().toLowerCase(), n.id);
          }
        }
      }
    } else if (n.label === 'DataAsset' && String(n.metadata.provider ?? '').toLowerCase() === 'aws') {
      existingAwsDataAssets.push(n);
    } else if (n.label === 'Principal' && n.kind === 'Group') {
      existingK8sGroupsByName.set(n.name.toLowerCase(), n.id);
      if (n.id.startsWith('group:')) {
        existingK8sGroupsByName.set(n.id.slice('group:'.length).toLowerCase(), n.id);
      }
    } else if (n.label === 'CodeRepo') {
      existingCodeRepos.push(n);
    } else if (n.label === 'Pipeline') {
      existingPipelines.push(n);
    }
  }

  // Index supplied AWS SSO permission set bindings by permissionSetName so `aws-sso` apps can resolve cleanly
  const awsSsoBindings = idp.awsSsoPermissionSets ?? [];
  const awsSsoBindingByPermSetName = new Map<string, AwsSsoPermissionSetBinding>();
  for (const b of awsSsoBindings) {
    const key = b.permissionSetName.trim().toLowerCase();
    if (key && !awsSsoBindingByPermSetName.has(key)) {
      awsSsoBindingByPermSetName.set(key, b);
    }
  }

  const resolveOrCreateAwsSsoRole = (
    binding: AwsSsoPermissionSetBinding
  ): { nodeId: string; roleName: string; roleArn: string } => {
    const permName = binding.permissionSetName.trim();
    const permLow = permName.toLowerCase();
    const acct = binding.accountId.trim() || '000000000000';

    // 1. Prefer exact (accountId, permissionSetName) match against an existing AWSReservedSSO_* CloudRole
    let hit =
      acct !== '000000000000'
        ? existingAwsSsoRoleByAcctAndPermSet.get(`${acct}|${permLow}`)
        : undefined;

    // 2. Fallback to permissionSetName match when accounts are compatible (or placeholder)
    if (!hit) {
      const candidate = existingAwsSsoRoleByPermSet.get(permLow);
      if (candidate) {
        const candNode = nodeMap.get(candidate);
        const candArn = String(candNode?.metadata?.arn ?? candidate);
        const candAcct = extractAwsAccountIdFromArn(candArn);
        if (
          !candAcct ||
          candAcct === '000000000000' ||
          acct === '000000000000' ||
          candAcct === acct
        ) {
          hit = candidate;
        }
      }
    }

    if (hit) {
      const existing = nodeMap.get(hit)!;
      existing.isPortal = true;
      const roleArn = String(
        existing.metadata.arn ?? (hit.startsWith('cloud:') ? hit.slice('cloud:'.length) : existing.name)
      );
      return { nodeId: hit, roleName: existing.name, roleArn };
    }

    // 3. Synthesize canonical AWSReservedSSO_<PermissionSetName>_<hex> CloudRole node
    const safePerm = permName.replace(/[^a-zA-Z0-9+=,.@_-]+/g, '-');
    const hex = deterministicHex16(`${acct}:${permName}`);
    const roleName = `AWSReservedSSO_${safePerm}_${hex}`;
    const roleArn = `arn:aws:iam::${acct}:role/aws-reserved/sso.amazonaws.com/${roleName}`;
    const nodeId = `cloud:${roleArn}`;

    ensureNode({
      id: nodeId,
      label: 'CloudRole',
      kind: 'AWSRole',
      name: roleName,
      namespace: 'aws',
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      isPortal: true,
      riskScore: 80,
      summary: `AWS IAM Identity Center Permission Set role ${roleName} (PermissionSet: ${permName}, Account: ${acct})`,
      sourceFile: binding.sourceFile,
      sourceLine: binding.sourceLine,
      metadata: {
        provider: 'aws',
        arn: roleArn,
        roleName,
        permissionSetName: permName,
        accountId: acct,
        awsSsoReserved: true,
        ...(binding.permissionSetArn ? { permissionSetArn: binding.permissionSetArn } : {}),
      },
    });

    existingCloudRoleAlias.set(roleArn.toLowerCase(), nodeId);
    existingCloudRoleAlias.set(roleName.toLowerCase(), nodeId);
    registerAwsSsoRoleNode(nodeId, roleArn, acct);

    return { nodeId, roleName, roleArn };
  };

  const resolveOrCreateCloudRole = (
    roleRef: string,
    appKind: IdpAppMapping['appKind'] | undefined,
    sourceFile: string,
    sourceLine: number
  ): string => {
    const clean = roleRef.trim();
    const low = clean.toLowerCase();
    const shortSlash = clean.includes('/') ? clean.split('/').pop()! : clean;
    const shortAt = clean.includes('@') ? clean.split('@')[0] : shortSlash;

    let hit =
      existingCloudRoleAlias.get(low) ??
      existingCloudRoleAlias.get(`cloud:${low}`) ??
      existingCloudRoleAlias.get(shortSlash.toLowerCase()) ??
      existingCloudRoleAlias.get(shortAt.toLowerCase());

    // Match AWSReservedSSO_<PermissionSetName>_<hex> by PermissionSetName (case-insensitive)
    if (!hit) {
      const refPermName = extractAwsReservedSsoPermissionSetName(shortSlash);
      const refAcct = extractAwsAccountIdFromArn(clean);
      if (refPermName) {
        hit =
          (refAcct ? existingAwsSsoRoleByAcctAndPermSet.get(`${refAcct}|${refPermName.toLowerCase()}`) : undefined) ??
          existingAwsSsoRoleByPermSet.get(refPermName.toLowerCase());
      } else if (appKind === 'aws-sso') {
        hit =
          existingAwsSsoRoleByPermSet.get(low) ??
          existingAwsSsoRoleByPermSet.get(shortSlash.toLowerCase());
      }
    }

    if (hit) {
      const existing = nodeMap.get(hit);
      if (existing) existing.isPortal = true;
      return hit;
    }

    // If an `aws-sso` app references a Permission Set defined in `idp.awsSsoPermissionSets`,
    // synthesize its canonical `AWSReservedSSO_<PermissionSetName>_<hex>` role so both share one node.
    if (appKind === 'aws-sso') {
      const matchedBinding =
        awsSsoBindingByPermSetName.get(low) ??
        awsSsoBindingByPermSetName.get(shortSlash.toLowerCase());
      if (matchedBinding) {
        return resolveOrCreateAwsSsoRole(matchedBinding).nodeId;
      }
    }

    const provider = inferCloudProviderFromRole(clean, appKind);
    const shortName = shortSlash || clean;
    const nodeId =
      provider === 'gcp' && clean.includes('@')
        ? `cloud:gcp:sa:${clean.replace(/^serviceAccount:/i, '')}`
        : `cloud:${clean}`;

    ensureNode({
      id: nodeId,
      label: 'CloudRole',
      kind:
        provider === 'aws'
          ? 'AWSRole'
          : provider === 'gcp'
            ? 'GcpServiceAccount'
            : 'AzureIdentity',
      name: shortName,
      namespace: provider,
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      isPortal: true,
      riskScore: isStandaloneAdminRoleName(clean) ? 90 : 70,
      summary: `Federated ${provider.toUpperCase()} Cloud IAM role ${shortName} (${clean})`,
      sourceFile,
      sourceLine,
      metadata: {
        provider,
        arn: clean,
        roleName: shortName,
        ...(provider === 'gcp' && clean.includes('@') ? { email: clean } : {}),
      },
    });
    existingCloudRoleAlias.set(low, nodeId);
    existingCloudRoleAlias.set(shortName.toLowerCase(), nodeId);
    if (provider === 'aws') {
      registerAwsSsoRoleNode(nodeId, clean);
    }

    // On standalone IdP-only scans where the cloud IAM role manifest wasn't supplied separately,
    // wire canonical admin roles to tz:cloud-admin so guardrails (SCP/Boundary) can still evaluate/prune them.
    if (isStandaloneAdminRoleName(clean)) {
      const tzCloud = ensureTierZeroCloudAdmin();
      addEdge({
        from: nodeId,
        to: tzCloud,
        kind: 'CLOUD_ADMIN_TAKEOVER',
        cutId: `cloud-admin:${slug(shortName)}`,
        remediable: true,
        remediationKind: 'least-privilege-cloud-iam',
        remediationTitle: `Replace admin privileges on federated cloud role ${shortName}`,
        remediationSummary: `Federated cloud role ${shortName} holds full cloud administrator permissions.`,
        remediationPatch: `# Replace AdministratorAccess on ${clean} with a scoped least-privilege permission set.`,
        reason: `Federated cloud role ${clean} grants administrative access to the cloud account.`,
        sourceFile,
        sourceLine,
        resourceRef: `CloudIAMRole/${shortName}`,
        cutCategory: 'cloud-iam',
      });
    }

    return nodeId;
  };

  const resolveOrCreateK8sGroup = (
    k8sGroupName: string,
    sourceFile: string,
    sourceLine: number
  ): string => {
    const clean = k8sGroupName.trim();
    const low = clean.toLowerCase();
    const withoutOidc = low.startsWith('oidc:') ? low.slice('oidc:'.length) : low;
    const hit =
      existingK8sGroupsByName.get(low) ??
      existingK8sGroupsByName.get(`oidc:${low}`) ??
      existingK8sGroupsByName.get(withoutOidc);
    if (hit) return hit;

    const id = `group:${clean}`;
    ensureNode({
      id,
      label: 'Principal',
      kind: 'Group',
      name: clean,
      namespace: 'cluster',
      tierZero: clean === 'system:masters',
      isEntryPoint: false,
      internetExposed: false,
      riskScore: 45,
      summary: `Kubernetes OIDC RBAC Group "${clean}"`,
      sourceFile,
      sourceLine,
      metadata: { oidcGroup: true },
    });
    existingK8sGroupsByName.set(low, id);
    return id;
  };

  const linkGithubOrgAdmin = (
    fromId: string,
    orgName: string,
    cutId: string,
    sourceLabel: string,
    sourceFile: string,
    sourceLine: number,
    resourceRef: string
  ): void => {
    const normOrg = normalizeOrgSlug(orgName);
    const matchingTargets: string[] = [];

    for (const repo of existingCodeRepos) {
      const repoCanon = String(repo.metadata.canonicalRepo ?? repo.name ?? repo.id).toLowerCase();
      if (
        normOrg &&
        (repoCanon.includes(`/${normOrg}/`) ||
          repoCanon.startsWith(`${normOrg}/`) ||
          repoCanon.endsWith(`/${normOrg}`) ||
          repoCanon.includes(`github.com/${normOrg}/`))
      ) {
        matchingTargets.push(repo.id);
      }
    }

    // Also match pipelines in that GitHub org if no matching CodeRepo already feeds them
    if (matchingTargets.length === 0) {
      for (const pipe of existingPipelines) {
        const pipeRepo = String(
          pipe.metadata.canonicalRepo ?? pipe.metadata.repo ?? pipe.name ?? pipe.id
        ).toLowerCase();
        if (
          normOrg &&
          (pipeRepo.includes(`/${normOrg}/`) ||
            pipeRepo.startsWith(`${normOrg}/`) ||
            pipeRepo.includes(`github.com/${normOrg}/`) ||
            pipe.sourceFile.toLowerCase().includes(normOrg))
        ) {
          matchingTargets.push(pipe.id);
        }
      }
    }

    if (matchingTargets.length > 0) {
      for (const targetId of matchingTargets) {
        addEdge({
          from: fromId,
          to: targetId,
          kind: 'IDP_SSO_GITHUB_ORG_ADMIN',
          cutId,
          remediable: true,
          remediationKind: 'enforce-idp-mfa',
          remediationTitle: `Restrict GitHub Organization Owner SSO assignment on ${sourceLabel} (${orgName})`,
          remediationSummary: `GitHub Org Owner access via ${sourceLabel} grants full write & workflow control over ${targetId}.`,
          remediationPatch: `# Remove standing GitHub Org Owner mapping for "${orgName}" on ${sourceLabel} and enforce FIDO2 MFA + branch protection.`,
          reason: `${sourceLabel} grants GitHub Org Owner permissions on "${orgName}", yielding write access to ${targetId}.`,
          sourceFile,
          sourceLine,
          resourceRef,
          cutCategory: 'identity',
        });
      }
    } else {
      const tzCluster = ensureTierZeroClusterAdmin();
      addEdge({
        from: fromId,
        to: tzCluster,
        kind: 'IDP_SSO_GITHUB_ORG_ADMIN',
        cutId,
        remediable: true,
        remediationKind: 'enforce-idp-mfa',
        remediationTitle: `Restrict GitHub Organization Owner SSO assignment on ${sourceLabel} (${orgName})`,
        remediationSummary: `GitHub Org Owner access on "${orgName}" allows pushing unreviewed GitOps/CI changes to production clusters.`,
        remediationPatch: `# Remove standing GitHub Org Owner SSO assignment for "${orgName}" on ${sourceLabel} and require hardware MFA.`,
        reason: `${sourceLabel} grants GitHub Organization Owner rights over "${orgName}" without hardware MFA protection.`,
        sourceFile,
        sourceLine,
        resourceRef,
        cutCategory: 'identity',
      });
    }
  };

  // Summary tracking
  const latentGuardsAdded: LatentGuardEdge[] = [];
  const seenLatentGuardIds = new Set<string>();
  const suppressedEdgeReasons: IdpGuardrailSummary['suppressedEdgeReasons'] = [];

  const recordLatentGuard = (g: LatentGuardEdge): void => {
    if (seenLatentGuardIds.has(g.id)) return;
    seenLatentGuardIds.add(g.id);
    latentGuardsAdded.push(g);
  };

  // =========================================================================
  // PHASE 1: Enterprise IdP Users, Groups, SSO Apps, Conditional Access & PIM
  // =========================================================================
  const userNodeIdByKey = new Map<string, { nodeId: string; record: IdpUserRecord }>();
  const groupNodeIdByKey = new Map<string, { nodeId: string; record: IdpGroupRecord }>();

  // 1a. Materialize IdP Users & evaluate login MFA / Conditional Access / API Token / Super Admin / PIM
  for (const user of idp.users) {
    const userSlug = slug(user.email || user.id);
    const userNodeId = `idp:${user.provider}:user:${userSlug}`;

    ensureNode({
      id: userNodeId,
      label: 'Principal',
      kind: user.provider === 'okta' ? 'OktaUser' : 'EntraUser',
      name: user.displayName || user.email,
      namespace: user.provider,
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: user.isSuperAdmin ? 90 : user.hasStaticApiToken ? 85 : user.phishingResistantMfa ? 25 : 65,
      summary: `${user.provider === 'okta' ? 'Okta' : 'Entra ID'} user ${user.email} [${user.status}]${user.isSuperAdmin ? ' (Super Admin)' : ''}${user.phishingResistantMfa ? ' [FIDO2]' : ''}`,
      sourceFile: user.sourceFile,
      sourceLine: user.sourceLine,
      metadata: {
        provider: user.provider,
        ...(user.tenantId ? { tenantId: user.tenantId } : {}),
        userId: user.id,
        email: user.email,
        status: user.status,
        mfaEnrolled: user.mfaEnrolled,
        phishingResistantMfa: user.phishingResistantMfa,
        isSuperAdmin: user.isSuperAdmin,
        hasStaticApiToken: Boolean(user.hasStaticApiToken),
      },
    });

    userNodeIdByKey.set(`${user.provider}|${user.id.toLowerCase()}`, {
      nodeId: userNodeId,
      record: user,
    });
    userNodeIdByKey.set(`${user.provider}|${user.email.toLowerCase()}`, {
      nodeId: userNodeId,
      record: user,
    });

    // Skip inactive / deprovisioned / suspended users (0 FP!)
    if (user.status !== 'ACTIVE') continue;

    // Evaluate baseline Conditional Access / Sign-On Policy enforcement (strict provider + tenant isolation)
    const userScopedPolicies = idp.conditionalAccessPolicies.filter((pol) =>
      policyMatchesUserScope(pol, user)
    );
    const caResult = evaluateConditionalAccessEnforcement(
      user,
      '*',
      userScopedPolicies
    );
    const caSupportingPolicies = caResult.matchedPolicyNames.map((name) => {
      const src = caPolicySourceByName.get(`${user.provider}:${name}`);
      return {
        kind: user.provider === 'okta' ? 'OktaSignOnPolicy' : 'EntraConditionalAccess',
        name,
        sourceFile: src?.file ?? user.sourceFile,
        sourceLine: src?.line ?? user.sourceLine,
      };
    });
    const baseNoMfaEdgeParams: Omit<AddEdgeParams, 'from' | 'evidenceState' | 'evidenceReason' | 'evidenceProvenance'> = {
      to: userNodeId,
      kind: 'IDP_NO_MFA_LOGIN',
      cutId: `idp-mfa:${user.provider}:${userSlug}`,
      remediable: true,
      remediationKind: 'enforce-idp-mfa',
      remediationTitle: `Enforce phishing-resistant FIDO2/WebAuthn MFA for ${user.email}`,
      remediationSummary: `${user.provider === 'okta' ? 'Okta' : 'Microsoft Entra ID'} user ${user.email} lacks enforced phishing-resistant MFA, allowing phishing or credential-stuffing takeover.`,
      remediationPatch:
        user.provider === 'okta'
          ? `# Okta Authentication Policy: require phishing-resistant WebAuthn/FIDO2 factor across all active ALLOW rules for ${user.email}`
          : `# Entra ID Conditional Access: enable Authentication Strength "Phishing-resistant MFA" unconditionally covering ${user.email} (remove from excludeUsers)`,
      reason: `Active ${user.provider} user ${user.email} is not protected by an enabled unconditional phishing-resistant MFA policy (mfaEnrolled=${user.mfaEnrolled}, phishingResistantMfa=${user.phishingResistantMfa}, caStatus=${caResult.status}).`,
      sourceFile: user.sourceFile,
      sourceLine: user.sourceLine,
      resourceRef: `${user.provider === 'okta' ? 'OktaUser' : 'EntraUser'}/${user.email}`,
      cutCategory: 'identity',
    };

    const isInteractiveFido2Enforced =
      caResult.status === 'ENFORCED_PHISHING_RESISTANT' && user.phishingResistantMfa === true;

    if (isInteractiveFido2Enforced) {
      // Interactive login IS blocked by active phishing-resistant CA + enrolled FIDO2/WebAuthn factor
      const policyLabel =
        caResult.matchedPolicyNames[0] ??
        (user.provider === 'okta' ? 'Okta-FIDO2-WebAuthn' : 'Entra-CA-FIDO2');
      addBlockedEdge({
        ...baseNoMfaEdgeParams,
        from: PHISHING_ENTRY_ID,
        evidenceState: 'BLOCKED',
        evidenceReason: 'enforced-phishing-resistant-mfa',
        evidenceProvenance: {
          code: 'idp-fido2-mfa-enforced',
          detail: `Active ${user.provider} policy "${policyLabel}" unconditionally enforces phishing-resistant MFA for enrolled user ${user.email}.`,
          supportingPolicies: caSupportingPolicies,
          suppressedByGuardrail: true,
        },
      });
      if (!user.hasStaticApiToken) {
        recordLatentGuard({
          id: `guard:idp-fido2-mfa:${user.provider}:${userSlug}`,
          from: PHISHING_ENTRY_ID,
          to: userNodeId,
          guardKind: 'IDP_FIDO2_MFA',
          resourceRef: `${user.provider === 'okta' ? 'OktaMfaPolicy' : 'EntraConditionalAccess'}/${policyLabel}`,
          description: `Phishing-resistant FIDO2/WebAuthn MFA enforced by "${policyLabel}" protects ${user.email} from credential phishing`,
          sourceFile: user.sourceFile,
          sourceLine: user.sourceLine,
        });
        suppressedEdgeReasons.push({
          edgeId: `suppressed:idp-no-mfa:${user.provider}:${userSlug}`,
          roleOrPrincipal: user.email,
          guardrailKind: 'IDP_FIDO2_MFA',
          policyName: policyLabel,
        });
      }
    } else if (caResult.status === 'UNKNOWN_CONDITIONAL_SCOPE') {
      const entryId = ensurePhishingEntry(user.sourceFile, user.sourceLine);
      addEdge({
        ...baseNoMfaEdgeParams,
        from: entryId,
        evidenceState: 'UNKNOWN',
        evidenceReason: 'conditional-access-unmodeled-scope',
        evidenceProvenance: {
          code: 'conditional-access-unmodeled-scope',
          detail: `Enabled policy (${caResult.matchedPolicyNames.join(', ')}) has unmodeled conditional scope (${caResult.unmodeledConditions.join(', ')}) and cannot prove universal MFA enforcement for ${user.email}.`,
          supportingPolicies: caSupportingPolicies,
          unmodeledFeatures: caResult.unmodeledConditions,
        },
      });
    } else if (caResult.status === 'ENFORCED_PHISHING_RESISTANT' && !user.phishingResistantMfa) {
      const entryId = ensurePhishingEntry(user.sourceFile, user.sourceLine);
      addEdge({
        ...baseNoMfaEdgeParams,
        from: entryId,
        evidenceState: 'UNKNOWN',
        evidenceReason: 'phishing-resistant-policy-without-user-enrollment',
        evidenceProvenance: {
          code: 'phishing-resistant-policy-without-user-enrollment',
          detail: `Conditional Access (${caResult.matchedPolicyNames.join(', ')}) requires phishing-resistant MFA, but ${user.email} has no phishing-resistant factor enrolled.`,
          supportingPolicies: caSupportingPolicies,
        },
      });
    } else if (caResult.status === 'ENFORCED_GENERIC_MFA') {
      // Phishable generic MFA (SMS/TOTP/Push) is NOT phishing-resistant -> NEVER emit IDP_FIDO2_MFA!
      const entryId = ensurePhishingEntry(user.sourceFile, user.sourceLine);
      const reasonCode = user.phishingResistantMfa
        ? 'phishable-mfa-only-policy-allows-downgrade'
        : 'phishable-mfa-only-enforced';
      addEdge({
        ...baseNoMfaEdgeParams,
        from: entryId,
        evidenceState: 'PROVEN',
        evidenceReason: reasonCode,
        evidenceProvenance: {
          code: reasonCode,
          detail: `Policy (${caResult.matchedPolicyNames.join(', ')}) enforces generic phishable MFA only (no phishing-resistant Authentication Strength), leaving ${user.email} vulnerable to AiTM phishing / factor downgrade.`,
          supportingPolicies: caSupportingPolicies,
        },
      });
    } else {
      // UNENFORCED: mere enrollment WITHOUT an active enforcing CA/Sign-On policy MUST NOT suppress IDP_NO_MFA_LOGIN!
      const entryId = ensurePhishingEntry(user.sourceFile, user.sourceLine);
      if (user.phishingResistantMfa) {
        const evidenceState: EdgeEvidenceState =
          userScopedPolicies.length > 0 ? 'PROVEN' : 'POSSIBLE';
        addEdge({
          ...baseNoMfaEdgeParams,
          from: entryId,
          evidenceState,
          evidenceReason: 'phishing-resistant-mfa-enrolled-not-enforced',
          evidenceProvenance: {
            code: 'phishing-resistant-mfa-enrolled-not-enforced',
            detail:
              userScopedPolicies.length > 0
                ? `${user.email} has a phishing-resistant factor enrolled, but no enabled ${user.provider} Conditional Access / Sign-On policy enforces phishing-resistant MFA for this user.`
                : `${user.email} has a phishing-resistant factor enrolled, but no ${user.provider} Conditional Access / Sign-On policies were supplied to verify enforcement.`,
          },
        });
      } else {
        addEdge({
          ...baseNoMfaEdgeParams,
          from: entryId,
          evidenceState: 'PROVEN',
        });
      }
    }

    // Static API Token Leak bypasses interactive MFA completely!
    if (user.hasStaticApiToken) {
      const entryId = ensurePhishingEntry(user.sourceFile, user.sourceLine);
      addEdge({
        from: entryId,
        to: userNodeId,
        kind: 'IDP_API_TOKEN_LEAK',
        cutId: `idp-token:${user.provider}:${userSlug}`,
        remediable: true,
        remediationKind: 'enforce-idp-mfa',
        remediationTitle: `Revoke static IdP API token for ${user.email}`,
        remediationSummary: `Static ${user.provider === 'okta' ? 'Okta SSWS' : 'Entra'} API token for ${user.email} bypasses interactive FIDO2/WebAuthn MFA and Conditional Access.`,
        remediationPatch: `# Revoke static API token owned by ${user.email} and migrate automation to scoped short-lived OAuth 2.0 / workload identity.`,
        reason: `Active ${user.provider} user ${user.email} holds a static unrotated API token that bypasses interactive MFA.`,
        sourceFile: user.sourceFile,
        sourceLine: user.sourceLine,
        resourceRef: `${user.provider === 'okta' ? 'OktaApiToken' : 'EntraApiToken'}/${user.email}`,
        cutCategory: 'identity',
      });
    }

    // Super Admin / Global Administrator takeover -> tz:cloud-admin
    if (user.isSuperAdmin) {
      const tzCloud = ensureTierZeroCloudAdmin();
      addEdge({
        from: userNodeId,
        to: tzCloud,
        kind: 'IDP_SUPER_ADMIN_TAKEOVER',
        cutId: `idp-superadmin:${user.provider}:${userSlug}`,
        remediable: true,
        remediationKind: 'enforce-idp-mfa',
        remediationTitle: `Remove standing Super Admin / Global Admin role from ${user.email}`,
        remediationSummary: `Compromising IdP Super Admin ${user.email} yields full administrative control over all federated AWS, GCP, Azure, and Kubernetes identities.`,
        remediationPatch: `# Remove standing Super Admin / Global Administrator assignment from ${user.email} and require JIT approval + hardware FIDO2.`,
        reason: `${user.provider === 'okta' ? 'Okta Super Admin' : 'Microsoft Entra Global Administrator'} ${user.email} has standing tenant-wide administrative privileges.`,
        sourceFile: user.sourceFile,
        sourceLine: user.sourceLine,
        resourceRef: `${user.provider === 'okta' ? 'OktaSuperAdmin' : 'EntraGlobalAdmin'}/${user.email}`,
        cutCategory: 'identity',
      });
    }

    // Entra ID PIM Eligible Roles
    if (user.pimEligibleRoles && user.pimEligibleRoles.length > 0) {
      for (const pim of user.pimEligibleRoles) {
        const priv = isPrivilegedPimRole(pim.roleName);
        if (!priv.privileged) continue;

        const targetId =
          priv.target === TZ_CLUSTER_ADMIN
            ? ensureTierZeroClusterAdmin()
            : ensureTierZeroCloudAdmin();
        const pimSlug = slug(`${userSlug}-${pim.roleName}`);

        if (pim.requiresMfa && pim.requiresApproval) {
          // 0 FP: Hardened PIM requiring BOTH MFA and approver sign-off -> preserve blocked edge + AZURE_PIM_APPROVAL latent guard!
          addBlockedEdge({
            from: userNodeId,
            to: targetId,
            kind: 'IDP_PIM_UNPROTECTED_ELEVATION',
            cutId: `idp-pim:${pimSlug}`,
            remediable: true,
            remediationKind: 'enforce-idp-mfa',
            remediationTitle: `Entra PIM activation policy protects "${pim.roleName}" for ${user.email}`,
            remediationSummary: `PIM eligible role "${pim.roleName}" enforces both MFA and approver review.`,
            remediationPatch: `# Keep requiresMfa=true and requiresApproval=true on Entra PIM role "${pim.roleName}".`,
            reason: `Entra PIM role "${pim.roleName}" requires MFA and approver review for ${user.email}.`,
            sourceFile: user.sourceFile,
            sourceLine: user.sourceLine,
            resourceRef: `EntraPIM/${pim.roleName}`,
            cutCategory: 'identity',
            evidenceState: 'BLOCKED',
            evidenceReason: 'azure-pim-mfa-and-approval-enforced',
            evidenceProvenance: {
              code: 'azure-pim-mfa-and-approval-enforced',
              detail: `Entra ID PIM activation policy on "${pim.roleName}" enforces MFA + approver review for ${user.email}.`,
              supportingPolicies: [
                {
                  kind: 'EntraPimPolicy',
                  name: `PIM:${pim.roleName}`,
                  sourceFile: user.sourceFile,
                  sourceLine: user.sourceLine,
                },
              ],
              suppressedByGuardrail: true,
            },
          });
          recordLatentGuard({
            id: `guard:azure-pim:${pimSlug}`,
            from: userNodeId,
            to: targetId,
            guardKind: 'AZURE_PIM_APPROVAL',
            resourceRef: `EntraPIM/${pim.roleName}@${pim.scope || '/'}`,
            description: `Entra ID PIM activation policy on "${pim.roleName}" enforces MFA + approver review for ${user.email}`,
            sourceFile: user.sourceFile,
            sourceLine: user.sourceLine,
          });
          suppressedEdgeReasons.push({
            edgeId: `suppressed:pim:${pimSlug}`,
            roleOrPrincipal: user.email,
            guardrailKind: 'AZURE_PIM_APPROVAL',
            policyName: `PIM:${pim.roleName}`,
          });
        } else {
          // Unprotected PIM self-activation!
          const pimNodeId = `idp:entra-id:pim:${slug(pim.roleName)}:${slug(pim.scope || 'root')}`;
          ensureNode({
            id: pimNodeId,
            label: 'Role',
            kind: 'EntraPimRole',
            name: pim.roleName,
            namespace: 'entra-id',
            tierZero: false,
            isEntryPoint: false,
            internetExposed: false,
            riskScore: 90,
            summary: `Microsoft Entra ID PIM Eligible Role "${pim.roleName}" (scope: ${pim.scope || '/'})`,
            sourceFile: user.sourceFile,
            sourceLine: user.sourceLine,
            metadata: {
              provider: 'entra-id',
              scope: pim.scope || '/',
              requiresMfa: pim.requiresMfa,
              requiresApproval: pim.requiresApproval,
            },
          });

          const missingControls = [
            !pim.requiresMfa ? 'MFA' : '',
            !pim.requiresApproval ? 'approver review' : '',
          ]
            .filter(Boolean)
            .join(' & ');

          addEdge({
            from: userNodeId,
            to: pimNodeId,
            kind: 'IDP_PIM_UNPROTECTED_ELEVATION',
            cutId: `idp-pim:${pimSlug}`,
            remediable: true,
            remediationKind: 'enforce-idp-mfa',
            remediationTitle: `Require MFA & approver review on Entra PIM role "${pim.roleName}" for ${user.email}`,
            remediationSummary: `PIM eligible role "${pim.roleName}" permits self-activation without ${missingControls}.`,
            remediationPatch: `# Entra PIM Role Management Policy for "${pim.roleName}": set requiresMfa=true and requiresApproval=true`,
            reason: `User ${user.email} can self-activate Entra PIM role "${pim.roleName}" without ${missingControls}.`,
            sourceFile: user.sourceFile,
            sourceLine: user.sourceLine,
            resourceRef: `EntraPIM/${pim.roleName}`,
            cutCategory: 'identity',
          });

          addEdge({
            from: pimNodeId,
            to: targetId,
            kind:
              priv.target === TZ_CLUSTER_ADMIN
                ? 'AZURE_AKS_RBAC_ADMIN'
                : 'IDP_SUPER_ADMIN_TAKEOVER',
            cutId: `idp-pim-entitlement:${slug(pim.roleName)}`,
            remediable: false,
            remediationKind: 'none',
            remediationTitle: `Entra PIM Role Entitlement (${pim.roleName})`,
            remediationSummary: `Activated Entra PIM role "${pim.roleName}" directly grants ${priv.target}.`,
            remediationPatch: `# Enforce PIM MFA + approval gate upstream before "${pim.roleName}" can be activated.`,
            reason: `Activated Entra PIM role "${pim.roleName}" grants privileged control over ${priv.target}.`,
            sourceFile: user.sourceFile,
            sourceLine: user.sourceLine,
            resourceRef: `EntraPIM/${pim.roleName}`,
            cutCategory: 'identity',
          });
        }
      }
    }
  }

  // 1b. Materialize IdP Groups, link active member users -> group, and wire direct group mappings
  for (const group of idp.groups) {
    const groupSlug = slug(group.name || group.id);
    const groupNodeId = `idp:${group.provider}:group:${groupSlug}`;

    ensureNode({
      id: groupNodeId,
      label: 'Principal',
      kind: group.provider === 'okta' ? 'OktaGroup' : 'EntraGroup',
      name: group.name,
      namespace: group.provider,
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: 55,
      summary: `${group.provider === 'okta' ? 'Okta' : 'Entra ID'} Group "${group.name}"`,
      sourceFile: group.sourceFile,
      sourceLine: group.sourceLine,
      metadata: {
        provider: group.provider,
        ...(group.tenantId ? { tenantId: group.tenantId } : {}),
        groupId: group.id,
      },
    });

    groupNodeIdByKey.set(`${group.provider}|${group.id.toLowerCase()}`, {
      nodeId: groupNodeId,
      record: group,
    });
    groupNodeIdByKey.set(`${group.provider}|${group.name.toLowerCase()}`, {
      nodeId: groupNodeId,
      record: group,
    });

    // Link all active member users -> group
    const memberSet = new Set<string>(group.memberUserIds.map((m) => m.toLowerCase()));
    for (const user of idp.users) {
      if (
        user.provider !== group.provider ||
        user.status !== 'ACTIVE' ||
        !idpTenantsCompatible(user.tenantId, group.tenantId)
      ) {
        continue;
      }
      const inUserGroups = user.groupIds.some(
        (gid) =>
          gid.toLowerCase() === group.id.toLowerCase() ||
          gid.toLowerCase() === group.name.toLowerCase()
      );
      const inGroupMembers =
        memberSet.has(user.id.toLowerCase()) || memberSet.has(user.email.toLowerCase());
      if (!inUserGroups && !inGroupMembers) continue;

      const uEntry = userNodeIdByKey.get(`${user.provider}|${user.id.toLowerCase()}`);
      if (!uEntry) continue;

      addEdge({
        from: uEntry.nodeId,
        to: groupNodeId,
        kind: 'IDP_GROUP_MEMBERSHIP',
        cutId: `idp-group:${group.provider}:${groupSlug}:${slug(user.email || user.id)}`,
        remediable: true,
        remediationKind: 'remove-binding',
        remediationTitle: `Remove ${user.email} from ${group.provider} group "${group.name}"`,
        remediationSummary: `User ${user.email} inherits federated privileges via group "${group.name}".`,
        remediationPatch: `# Remove ${user.email} from ${group.provider} group "${group.name}" (${group.sourceFile}:${group.sourceLine}).`,
        reason: `Active ${group.provider} user ${user.email} is a member of group "${group.name}".`,
        sourceFile: group.sourceFile,
        sourceLine: group.sourceLine,
        resourceRef: `${group.provider === 'okta' ? 'OktaGroup' : 'EntraGroup'}/${group.name}`,
        cutCategory: 'identity',
      });
    }

    // Direct group -> mapped CloudRoles
    if (group.mappedCloudRoles && group.mappedCloudRoles.length > 0) {
      for (const roleRef of group.mappedCloudRoles) {
        const cloudNodeId = resolveOrCreateCloudRole(
          roleRef,
          undefined,
          group.sourceFile,
          group.sourceLine
        );
        addEdge({
          from: groupNodeId,
          to: cloudNodeId,
          kind: 'IDP_SSO_ASSUME_CLOUD_ROLE',
          cutId: `idp-sso:${group.provider}:${groupSlug}:${slug(roleRef)}`,
          remediable: true,
          remediationKind: 'enforce-idp-mfa',
          remediationTitle: `Scope or require FIDO2 MFA for ${group.provider} group "${group.name}" -> ${roleRef}`,
          remediationSummary: `Group "${group.name}" maps directly to federated cloud role ${roleRef}.`,
          remediationPatch: `# Scope federated role mapping ${roleRef} on group "${group.name}" to least-privilege and require FIDO2 MFA.`,
          reason: `${group.provider} group "${group.name}" maps directly to cloud IAM role ${roleRef}.`,
          sourceFile: group.sourceFile,
          sourceLine: group.sourceLine,
          resourceRef: `${group.provider === 'okta' ? 'OktaGroup' : 'EntraGroup'}/${group.name}`,
          cutCategory: 'identity',
        });
      }
    }

    // Direct group -> mapped GitHub Org Admin
    if (group.mappedGithubOrgAdmin) {
      linkGithubOrgAdmin(
        groupNodeId,
        group.mappedGithubOrgAdmin,
        `idp-gh:${group.provider}:${groupSlug}:${slug(group.mappedGithubOrgAdmin)}`,
        `${group.provider} group "${group.name}"`,
        group.sourceFile,
        group.sourceLine,
        `${group.provider === 'okta' ? 'OktaGroup' : 'EntraGroup'}/${group.name}`
      );
    }

    // Direct group -> mapped K8s OIDC Group
    if (group.mappedK8sGroup) {
      const k8sGroupId = resolveOrCreateK8sGroup(
        group.mappedK8sGroup,
        group.sourceFile,
        group.sourceLine
      );
      addEdge({
        from: groupNodeId,
        to: k8sGroupId,
        kind: 'IDP_SSO_K8S_GROUP',
        cutId: `idp-k8s-group:${group.provider}:${groupSlug}:${slug(group.mappedK8sGroup)}`,
        remediable: true,
        remediationKind: 'remove-binding',
        remediationTitle: `Remove or narrow K8s OIDC group mapping "${group.name}" -> "${group.mappedK8sGroup}"`,
        remediationSummary: `${group.provider} group "${group.name}" issues OIDC group claim "${group.mappedK8sGroup}" bound in Kubernetes RBAC.`,
        remediationPatch: `# Narrow Kubernetes RBAC binding for Group "${group.mappedK8sGroup}" or restrict OIDC claim on "${group.name}".`,
        reason: `${group.provider} group "${group.name}" maps via OIDC claim to Kubernetes RBAC group "${group.mappedK8sGroup}".`,
        sourceFile: group.sourceFile,
        sourceLine: group.sourceLine,
        resourceRef: `${group.provider === 'okta' ? 'OktaGroup' : 'EntraGroup'}/${group.name}`,
        cutCategory: 'identity',
      });
    }
  }

  // 1c. Materialize IdP SSO Apps, link assigned groups/users -> app, and app -> targets
  for (const app of idp.apps) {
    const appSlug = slug(app.appName || app.id);
    const appNodeId = `idp:${app.provider}:app:${appSlug}`;

    ensureNode({
      id: appNodeId,
      label: 'Role',
      kind: app.provider === 'okta' ? 'OktaSsoApp' : 'EntraSsoApp',
      name: app.appName,
      namespace: app.provider,
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: 65,
      summary: `${app.provider === 'okta' ? 'Okta' : 'Entra ID'} SSO Application "${app.appName}" (${app.appKind})`,
      sourceFile: app.sourceFile,
      sourceLine: app.sourceLine,
      metadata: {
        provider: app.provider,
        ...(app.tenantId ? { tenantId: app.tenantId } : {}),
        appId: app.id,
        appKind: app.appKind,
        requiresMfa: app.requiresMfa,
        requiresPhishingResistantMfa: app.requiresPhishingResistantMfa,
      },
    });

    // Assigned Groups -> App
    for (const gid of app.assignedGroupIds) {
      const gEntry = groupNodeIdByKey.get(`${app.provider}|${gid.toLowerCase()}`);
      if (!gEntry || !idpTenantsCompatible(gEntry.record.tenantId, app.tenantId)) continue;
      addEdge({
        from: gEntry.nodeId,
        to: appNodeId,
        kind: 'IDP_APP_ASSIGNMENT',
        cutId: `idp-app:${app.provider}:${appSlug}:${slug(gEntry.record.name)}`,
        remediable: true,
        remediationKind: 'remove-binding',
        remediationTitle: `Remove ${app.provider} group "${gEntry.record.name}" assignment from SSO app "${app.appName}"`,
        remediationSummary: `Group "${gEntry.record.name}" is assigned federated SSO application "${app.appName}".`,
        remediationPatch: `# Unassign group "${gEntry.record.name}" from "${app.appName}" or require hardware FIDO2 app sign-on policy.`,
        reason: `${app.provider} group "${gEntry.record.name}" is assigned SSO application "${app.appName}".`,
        sourceFile: app.sourceFile,
        sourceLine: app.sourceLine,
        resourceRef: `${app.provider === 'okta' ? 'OktaApp' : 'EntraApp'}/${app.appName}`,
        cutCategory: 'identity',
      });
    }

    // Directly Assigned Active Users -> App
    for (const uid of app.assignedUserIds) {
      const uEntry = userNodeIdByKey.get(`${app.provider}|${uid.toLowerCase()}`);
      if (
        !uEntry ||
        uEntry.record.status !== 'ACTIVE' ||
        !idpTenantsCompatible(uEntry.record.tenantId, app.tenantId)
      ) {
        continue;
      }

      const userScopedPolicies = idp.conditionalAccessPolicies.filter((pol) =>
        policyMatchesUserScope(pol, uEntry.record)
      );

      const baselineCa = evaluateConditionalAccessEnforcement(
        uEntry.record,
        '*',
        userScopedPolicies
      );
      const baselineEnforced =
        baselineCa.status === 'ENFORCED_PHISHING_RESISTANT' && uEntry.record.phishingResistantMfa;

      const appCa = evaluateConditionalAccessEnforcement(
        uEntry.record,
        app.id,
        userScopedPolicies
      );
      const appEnforced =
        (app.requiresPhishingResistantMfa || appCa.status === 'ENFORCED_PHISHING_RESISTANT') &&
        uEntry.record.phishingResistantMfa;

      const appEdgeBase: Omit<AddEdgeParams, 'evidenceState' | 'evidenceReason' | 'evidenceProvenance'> = {
        from: uEntry.nodeId,
        to: appNodeId,
        kind: 'IDP_APP_ASSIGNMENT',
        cutId: `idp-app:${app.provider}:${appSlug}:${slug(uEntry.record.email)}`,
        remediable: true,
        remediationKind: 'remove-binding',
        remediationTitle: `Remove ${uEntry.record.email} assignment from SSO app "${app.appName}"`,
        remediationSummary: `User ${uEntry.record.email} is directly assigned SSO application "${app.appName}".`,
        remediationPatch: `# Remove direct SSO assignment for ${uEntry.record.email} on "${app.appName}".`,
        reason: `Active ${app.provider} user ${uEntry.record.email} is directly assigned SSO application "${app.appName}".`,
        sourceFile: app.sourceFile,
        sourceLine: app.sourceLine,
        resourceRef: `${app.provider === 'okta' ? 'OktaApp' : 'EntraApp'}/${app.appName}`,
        cutCategory: 'identity',
      };

      if (!baselineEnforced && appEnforced && !uEntry.record.hasStaticApiToken) {
        const policyLabel = appCa.matchedPolicyNames[0] ?? app.appName;
        const src = caPolicySourceByName.get(`${uEntry.record.provider}:${policyLabel}`);
        addBlockedEdge({
          ...appEdgeBase,
          evidenceState: 'BLOCKED',
          evidenceReason: 'app-level-phishing-resistant-mfa-enforced',
          evidenceProvenance: {
            code: 'idp-fido2-app-enforced',
            detail: `App-level phishing-resistant MFA policy "${policyLabel}" on "${app.appName}" blocks unauthenticated SSO launch for ${uEntry.record.email}.`,
            supportingPolicies: [
              {
                kind: app.provider === 'okta' ? 'OktaAppPolicy' : 'EntraConditionalAccess',
                name: policyLabel,
                sourceFile: src?.file ?? app.sourceFile,
                sourceLine: src?.line ?? app.sourceLine,
              },
            ],
            suppressedByGuardrail: true,
          },
        });
        recordLatentGuard({
          id: `guard:idp-fido2-app:${app.provider}:${appSlug}:${slug(uEntry.record.email)}`,
          from: uEntry.nodeId,
          to: appNodeId,
          guardKind: 'IDP_FIDO2_MFA',
          resourceRef: `${app.provider === 'okta' ? 'OktaAppPolicy' : 'EntraConditionalAccess'}/${policyLabel}`,
          description: `App-level phishing-resistant MFA on "${app.appName}" protects SSO launch for ${uEntry.record.email}`,
          sourceFile: src?.file ?? app.sourceFile,
          sourceLine: src?.line ?? app.sourceLine,
        });
        suppressedEdgeReasons.push({
          edgeId: `suppressed:idp-app:${app.provider}:${appSlug}:${slug(uEntry.record.email)}`,
          roleOrPrincipal: uEntry.record.email,
          guardrailKind: 'IDP_FIDO2_MFA',
          policyName: policyLabel,
        });
        continue;
      }

      if (!baselineEnforced && !appEnforced && appCa.status === 'UNKNOWN_CONDITIONAL_SCOPE') {
        addEdge({
          ...appEdgeBase,
          evidenceState: 'UNKNOWN',
          evidenceReason: 'app-conditional-access-unmodeled-scope',
          evidenceProvenance: {
            code: 'app-conditional-access-unmodeled-scope',
            detail: `App-scoped Conditional Access policy (${appCa.matchedPolicyNames.join(', ')}) for "${app.appName}" depends on unmodeled conditions (${appCa.unmodeledConditions.join(', ')}).`,
            supportingPolicies: appCa.matchedPolicyNames.map((name) => {
              const src = caPolicySourceByName.get(`${uEntry.record.provider}:${name}`);
              return {
                kind: app.provider === 'okta' ? 'OktaAppPolicy' : 'EntraConditionalAccess',
                name,
                sourceFile: src?.file ?? app.sourceFile,
                sourceLine: src?.line ?? app.sourceLine,
              };
            }),
            unmodeledFeatures: appCa.unmodeledConditions,
          },
        });
        continue;
      }

      addEdge(appEdgeBase);
    }

    // App -> CloudRole targets
    for (const roleRef of app.targetRoles) {
      const cloudNodeId = resolveOrCreateCloudRole(
        roleRef,
        app.appKind,
        app.sourceFile,
        app.sourceLine
      );
      addEdge({
        from: appNodeId,
        to: cloudNodeId,
        kind: 'IDP_SSO_ASSUME_CLOUD_ROLE',
        cutId: `idp-sso:${app.provider}:${appSlug}:${slug(roleRef)}`,
        remediable: true,
        remediationKind: 'enforce-idp-mfa',
        remediationTitle: `Enforce FIDO2 MFA & least-privilege on SSO app "${app.appName}" -> ${roleRef}`,
        remediationSummary: `SSO application "${app.appName}" federates directly into CloudRole ${roleRef}.`,
        remediationPatch: `# Require phishing-resistant MFA on "${app.appName}" and narrow federated permission set for ${roleRef}.`,
        reason: `${app.provider} SSO application "${app.appName}" federates into cloud IAM role ${roleRef}.`,
        sourceFile: app.sourceFile,
        sourceLine: app.sourceLine,
        resourceRef: `${app.provider === 'okta' ? 'OktaApp' : 'EntraApp'}/${app.appName}`,
        cutCategory: 'identity',
      });
    }

    // App -> GitHub Org Owner
    if (app.targetGithubOrg || app.appKind === 'github-org') {
      const org = app.targetGithubOrg ?? app.appName;
      linkGithubOrgAdmin(
        appNodeId,
        org,
        `idp-gh:${app.provider}:${appSlug}:${slug(org)}`,
        `${app.provider} SSO app "${app.appName}"`,
        app.sourceFile,
        app.sourceLine,
        `${app.provider === 'okta' ? 'OktaApp' : 'EntraApp'}/${app.appName}`
      );
    }

    // App -> Kubernetes OIDC Group
    if (app.targetK8sGroup) {
      const k8sGroupId = resolveOrCreateK8sGroup(
        app.targetK8sGroup,
        app.sourceFile,
        app.sourceLine
      );
      addEdge({
        from: appNodeId,
        to: k8sGroupId,
        kind: 'IDP_SSO_K8S_GROUP',
        cutId: `idp-k8s-group:${app.provider}:${appSlug}:${slug(app.targetK8sGroup)}`,
        remediable: true,
        remediationKind: 'remove-binding',
        remediationTitle: `Restrict K8s OIDC claim "${app.targetK8sGroup}" issued by "${app.appName}"`,
        remediationSummary: `SSO app "${app.appName}" issues Kubernetes OIDC group claim "${app.targetK8sGroup}".`,
        remediationPatch: `# Restrict OIDC group claim "${app.targetK8sGroup}" on "${app.appName}" or remove privileged ClusterRoleBinding.`,
        reason: `${app.provider} OIDC application "${app.appName}" maps users into Kubernetes RBAC group "${app.targetK8sGroup}".`,
        sourceFile: app.sourceFile,
        sourceLine: app.sourceLine,
        resourceRef: `${app.provider === 'okta' ? 'OktaApp' : 'EntraApp'}/${app.appName}`,
        cutCategory: 'identity',
      });
    }
  }

  // 1d. Materialize AWS IAM Identity Center (AWSReservedSSO_<PermissionSetName>_<hex>) bindings
  const wiredAwsSsoRoleEntitlements = new Set<string>();
  const wireAwsSsoRoleEntitlements = (
    roleNodeId: string,
    roleName: string,
    roleArn: string,
    binding: AwsSsoPermissionSetBinding
  ): void => {
    const entKey = `${roleNodeId}|${binding.managedPolicyArns.join(',')}|${binding.inlinePolicyStatements.length}`;
    if (wiredAwsSsoRoleEntitlements.has(entKey)) return;
    wiredAwsSsoRoleEntitlements.add(entKey);

    const managed = binding.managedPolicyArns ?? [];
    const statements = binding.inlinePolicyStatements ?? [];
    const unconditionalDenies = statements.filter(
      (s) => s.effect === 'Deny' && (!s.conditions || Object.keys(s.conditions).length === 0)
    );
    const isInlineDenied = (action: string): boolean =>
      unconditionalDenies.some(
        (d) =>
          statementCoversBroadAwsResource(d) &&
          d.actions.some((pat) => awsActionMatches(pat, action))
      );

    // 1. Cloud Admin via managed policies or wildcard inline IAM/Admin Allow
    const adminManagedArn = managed.find((a) => {
      const low = a.toLowerCase();
      return low.endsWith('/administratoraccess') || low.endsWith('/iamfullaccess');
    });
    const inlineAdminStmt = statements.find(
      (s) =>
        s.effect === 'Allow' &&
        statementCoversBroadAwsResource(s) &&
        s.actions.some((act) => {
          const al = act.trim().toLowerCase();
          return (al === '*' || al === '*:*' || al === 'iam:*') && !isInlineDenied('iam:AttachRolePolicy');
        })
    );
    const hasExistingCloudAdminEdge = edges.some(
      (e) => e.from === roleNodeId && e.to === TZ_CLOUD_ADMIN && e.kind === 'CLOUD_ADMIN_TAKEOVER'
    );

    if ((adminManagedArn || inlineAdminStmt) && !hasExistingCloudAdminEdge) {
      const tzCloud = ensureTierZeroCloudAdmin();
      const reason = adminManagedArn
        ? `AWS IAM Identity Center Permission Set "${binding.permissionSetName}" (${roleName}) attaches managed policy ${adminManagedArn}.`
        : `AWS IAM Identity Center Permission Set "${binding.permissionSetName}" (${roleName}) inline policy allows wildcard administrative actions.`;
      addEdge({
        from: roleNodeId,
        to: tzCloud,
        kind: 'CLOUD_ADMIN_TAKEOVER',
        cutId: `cloud-admin:${slug(roleName)}`,
        remediable: true,
        remediationKind: 'least-privilege-cloud-iam',
        remediationTitle: `Replace admin privileges on AWS SSO Permission Set "${binding.permissionSetName}" (${roleName})`,
        remediationSummary: `AWS IAM Identity Center Permission Set "${binding.permissionSetName}" grants full AWS account administrator access.`,
        remediationPatch: `# Detach AdministratorAccess/IAMFullAccess from AWS SSO Permission Set "${binding.permissionSetName}" and scope down to least-privilege actions.`,
        reason,
        sourceFile: binding.sourceFile,
        sourceLine: binding.sourceLine,
        resourceRef: `AwsSsoPermissionSet/${binding.permissionSetName}`,
        cutCategory: 'cloud-iam',
      });
    }

    // 2. Inline IAM privilege-escalation actions & compound iam:PassRole + compute launch
    let hasPassRole = false;
    let hasComputeLaunch = false;
    for (const stmt of statements) {
      if (stmt.effect !== 'Allow') continue;
      for (const act of stmt.actions) {
        if (awsActionMatches(act, 'iam:PassRole') && !isInlineDenied('iam:PassRole')) {
          hasPassRole = true;
        }
        if (
          AWS_SSO_PASSROLE_COMPUTE_ACTIONS.some(
            (cAct) => awsActionMatches(act, cAct) && !isInlineDenied(cAct)
          )
        ) {
          hasComputeLaunch = true;
        }

        // Direct IAM escalation actions (when not already covered by wildcard admin)
        const al = act.trim().toLowerCase();
        if (al !== '*' && al !== '*:*' && al !== 'iam:*') {
          for (const escAct of AWS_SSO_ESCALATION_ACTIONS) {
            if (awsActionMatches(act, escAct) && !isInlineDenied(escAct)) {
              const tzCloud = ensureTierZeroCloudAdmin();
              addEdge({
                from: roleNodeId,
                to: tzCloud,
                kind: 'CLOUD_IAM_ESCALATE',
                cutId: `cloud-esc:${slug(roleName)}:${escAct.toLowerCase()}`,
                remediable: true,
                remediationKind: 'least-privilege-cloud-iam',
                remediationTitle: `Strip ${escAct} from AWS SSO Permission Set "${binding.permissionSetName}"`,
                remediationSummary: `Inline policy on AWS SSO Permission Set "${binding.permissionSetName}" grants ${escAct}, enabling IAM privilege escalation.`,
                remediationPatch: `# Remove ${escAct} from inline policy on AWS SSO Permission Set "${binding.permissionSetName}".`,
                reason: `AWS SSO Permission Set "${binding.permissionSetName}" (${roleName}) grants ${escAct}.`,
                sourceFile: binding.sourceFile,
                sourceLine: binding.sourceLine,
                resourceRef: `AwsSsoPermissionSet/${binding.permissionSetName}`,
                cutCategory: 'cloud-iam',
              });
            }
          }
        }

        // 3. sts:AssumeRole chaining to other AWS CloudRoles
        if (awsActionMatches(act, 'sts:AssumeRole') && !isInlineDenied('sts:AssumeRole')) {
          for (const targetNode of nodeMap.values()) {
            if (targetNode.label !== 'CloudRole' || targetNode.id === roleNodeId) continue;
            const targetProv = String(targetNode.metadata.provider ?? '').toLowerCase();
            if (targetProv && targetProv !== 'aws') continue;
            const targetArn = String(
              targetNode.metadata.arn ??
                (targetNode.id.startsWith('cloud:')
                  ? targetNode.id.slice('cloud:'.length)
                  : targetNode.name)
            );
            const matchesRes = stmt.resources.some(
              (res) => res === '*' || matchesWildcardArn(res, targetArn)
            );
            if (!matchesRes) continue;
            addEdge({
              from: roleNodeId,
              to: targetNode.id,
              kind: 'CLOUD_IAM_ASSUME_ROLE',
              cutId: `cloud-assume:${slug(roleName)}->${slug(targetNode.name)}`,
              remediable: true,
              remediationKind: 'least-privilege-cloud-iam',
              remediationTitle: `Remove sts:AssumeRole from AWS SSO Permission Set "${binding.permissionSetName}" to ${targetNode.name}`,
              remediationSummary: `Permission Set "${binding.permissionSetName}" allows sts:AssumeRole into ${targetArn}.`,
              remediationPatch: `# Remove sts:AssumeRole targeting ${targetArn} from AWS SSO Permission Set "${binding.permissionSetName}".`,
              reason: `AWS SSO Permission Set "${binding.permissionSetName}" (${roleName}) grants sts:AssumeRole on ${targetArn}.`,
              sourceFile: binding.sourceFile,
              sourceLine: binding.sourceLine,
              resourceRef: `AwsSsoPermissionSet/${binding.permissionSetName}`,
              cutCategory: 'cloud-iam',
            });
          }
        }
      }
    }

    if (hasPassRole && hasComputeLaunch && !adminManagedArn && !inlineAdminStmt) {
      const tzCloud = ensureTierZeroCloudAdmin();
      addEdge({
        from: roleNodeId,
        to: tzCloud,
        kind: 'CLOUD_IAM_ESCALATE',
        cutId: `cloud-esc:${slug(roleName)}:iam:passrole`,
        remediable: true,
        remediationKind: 'least-privilege-cloud-iam',
        remediationTitle: `Restrict iam:PassRole + compute launch on AWS SSO Permission Set "${binding.permissionSetName}"`,
        remediationSummary: `Combining iam:PassRole with compute creation on "${binding.permissionSetName}" permits escalating to higher-privileged IAM roles.`,
        remediationPatch: `# Scope iam:PassRole Resource on AWS SSO Permission Set "${binding.permissionSetName}".`,
        reason: `AWS SSO Permission Set "${binding.permissionSetName}" (${roleName}) combines iam:PassRole with compute launch actions.`,
        sourceFile: binding.sourceFile,
        sourceLine: binding.sourceLine,
        resourceRef: `AwsSsoPermissionSet/${binding.permissionSetName}`,
        cutCategory: 'cloud-iam',
      });
    }

    // 4. Cloud Data / Secrets access (S3, Secrets Manager, KMS -> AWS DataAssets or tz:cloud-data)
    const grantsS3 =
      managed.some((a) =>
        /\/(?:AmazonS3FullAccess|AmazonS3ReadOnlyAccess|PowerUserAccess|ReadOnlyAccess)$/i.test(a)
      ) ||
      statements.some(
        (s) =>
          s.effect === 'Allow' &&
          s.actions.some((act) => awsActionMatches(act, 's3:GetObject')) &&
          !isInlineDenied('s3:GetObject')
      );

    const grantsSecrets =
      managed.some((a) =>
        /\/(?:SecretsManagerReadWrite|AWSSecretsManagerClientReadOnlyAccess|PowerUserAccess)$/i.test(a)
      ) ||
      statements.some(
        (s) =>
          s.effect === 'Allow' &&
          s.actions.some((act) => awsActionMatches(act, 'secretsmanager:GetSecretValue')) &&
          !isInlineDenied('secretsmanager:GetSecretValue')
      );

    const grantsKms =
      managed.some((a) => /\/(?:AWSKeyManagementServicePowerUser|PowerUserAccess)$/i.test(a)) ||
      statements.some(
        (s) =>
          s.effect === 'Allow' &&
          s.actions.some((act) => awsActionMatches(act, 'kms:Decrypt')) &&
          !isInlineDenied('kms:Decrypt')
      );

    if (grantsS3 || grantsSecrets || grantsKms) {
      const matchedAssets = existingAwsDataAssets.filter((da) => {
        const at = String(da.metadata.assetType ?? '').toLowerCase();
        return (
          (grantsS3 && at === 's3') ||
          (grantsSecrets && at === 'secretsmanager') ||
          (grantsKms && at === 'kms')
        );
      });

      if (matchedAssets.length > 0) {
        for (const da of matchedAssets) {
          const at = String(da.metadata.assetType ?? 's3').toLowerCase();
          const edgeKind: AttackEdgeKind =
            at === 'secretsmanager' || at === 'kms' ? 'CLOUD_SECRET_READ' : 'CLOUD_DATA_ACCESS';
          const actLabel =
            at === 'kms'
              ? 'kms:Decrypt'
              : at === 'secretsmanager'
                ? 'secretsmanager:GetSecretValue'
                : 's3:GetObject';
          addEdge({
            from: roleNodeId,
            to: da.id,
            kind: edgeKind,
            cutId: `cloud-data:${slug(roleName)}:${slug(da.name)}`,
            remediable: true,
            remediationKind: 'least-privilege-cloud-iam',
            remediationTitle: `Scope ${actLabel} on AWS SSO Permission Set "${binding.permissionSetName}" for ${da.name}`,
            remediationSummary: `AWS SSO Permission Set "${binding.permissionSetName}" can access AWS data asset ${da.name} via ${actLabel}.`,
            remediationPatch: `# Restrict ${actLabel} resource scope on AWS SSO Permission Set "${binding.permissionSetName}".`,
            reason: `AWS SSO Permission Set "${binding.permissionSetName}" (${roleArn}) grants ${actLabel} on ${da.name}.`,
            sourceFile: binding.sourceFile,
            sourceLine: binding.sourceLine,
            resourceRef: `AwsSsoPermissionSet/${binding.permissionSetName}`,
            cutCategory: 'cloud-iam',
          });
        }
      } else {
        const tzData = ensureTierZeroCloudData();
        const edgeKind: AttackEdgeKind =
          grantsSecrets || (grantsKms && !grantsS3) ? 'CLOUD_SECRET_READ' : 'CLOUD_DATA_ACCESS';
        const actLabel = grantsS3
          ? 's3:GetObject'
          : grantsSecrets
            ? 'secretsmanager:GetSecretValue'
            : 'kms:Decrypt';
        addEdge({
          from: roleNodeId,
          to: tzData,
          kind: edgeKind,
          cutId: `cloud-data:${slug(roleName)}:${slug(actLabel)}`,
          remediable: true,
          remediationKind: 'least-privilege-cloud-iam',
          remediationTitle: `Restrict broad ${actLabel} access on AWS SSO Permission Set "${binding.permissionSetName}"`,
          remediationSummary: `AWS SSO Permission Set "${binding.permissionSetName}" grants broad ${actLabel} permissions reaching Tier-Zero cloud data.`,
          remediationPatch: `# Scope ${actLabel} to explicit non-sensitive bucket/secret ARNs on AWS SSO Permission Set "${binding.permissionSetName}".`,
          reason: `AWS SSO Permission Set "${binding.permissionSetName}" (${roleArn}) grants broad ${actLabel} access.`,
          sourceFile: binding.sourceFile,
          sourceLine: binding.sourceLine,
          resourceRef: `AwsSsoPermissionSet/${binding.permissionSetName}`,
          cutCategory: 'cloud-iam',
        });
      }
    }
  };

  for (const binding of awsSsoBindings) {
    const { nodeId: ssoRoleNodeId, roleName, roleArn } = resolveOrCreateAwsSsoRole(binding);
    const principalKey = binding.principalIdOrName.trim().toLowerCase();
    const matchedSourceIds: Array<{ nodeId: string; label: string; providerTag: string }> = [];
    let matchedInactiveUser = false;

    if (binding.principalType === 'GROUP') {
      for (const prov of ['okta', 'entra-id'] as const) {
        const gEntry = groupNodeIdByKey.get(`${prov}|${principalKey}`);
        if (gEntry) {
          matchedSourceIds.push({
            nodeId: gEntry.nodeId,
            label: `${prov} group "${gEntry.record.name}"`,
            providerTag: prov,
          });
        }
      }
    } else {
      for (const prov of ['okta', 'entra-id'] as const) {
        const uEntry = userNodeIdByKey.get(`${prov}|${principalKey}`);
        if (uEntry) {
          if (uEntry.record.status !== 'ACTIVE') {
            matchedInactiveUser = true;
            continue;
          }
          matchedSourceIds.push({
            nodeId: uEntry.nodeId,
            label: `${prov} user ${uEntry.record.email}`,
            providerTag: prov,
          });
        }
      }
    }

    if (matchedSourceIds.length === 0 && !matchedInactiveUser) {
      // Standalone AWS Identity Center principal (no matching Okta/Entra record supplied)
      const pKindLow = binding.principalType === 'USER' ? 'user' : 'group';
      const pSlug = slug(binding.principalIdOrName);
      const synthId = `idp:aws-sso:${pKindLow}:${pSlug}`;
      ensureNode({
        id: synthId,
        label: 'Principal',
        kind: binding.principalType === 'USER' ? 'AwsIdentityCenterUser' : 'AwsIdentityCenterGroup',
        name: binding.principalIdOrName,
        namespace: 'aws-sso',
        tierZero: false,
        isEntryPoint: false,
        internetExposed: false,
        riskScore: 60,
        summary: `AWS IAM Identity Center ${binding.principalType === 'USER' ? 'User' : 'Group'} "${binding.principalIdOrName}"`,
        sourceFile: binding.sourceFile,
        sourceLine: binding.sourceLine,
        metadata: {
          provider: 'aws-sso',
          principalType: binding.principalType,
          principalIdOrName: binding.principalIdOrName,
        },
      });
      matchedSourceIds.push({
        nodeId: synthId,
        label: `AWS Identity Center ${pKindLow} "${binding.principalIdOrName}"`,
        providerTag: 'aws-sso',
      });
    }

    for (const src of matchedSourceIds) {
      addEdge({
        from: src.nodeId,
        to: ssoRoleNodeId,
        kind: 'IDP_SSO_ASSUME_CLOUD_ROLE',
        cutId: `idp-aws-sso:${src.providerTag}:${slug(binding.principalIdOrName)}:${slug(binding.permissionSetName)}:${slug(binding.accountId)}`,
        remediable: true,
        remediationKind: 'enforce-idp-mfa',
        remediationTitle: `Scope or remove AWS Identity Center assignment ${binding.principalIdOrName} -> ${binding.permissionSetName} (${binding.accountId})`,
        remediationSummary: `${src.label} can assume AWS IAM Identity Center role ${roleName} in account ${binding.accountId}.`,
        remediationPatch: `# Narrow or remove AWS SSO account assignment for "${binding.principalIdOrName}" -> PermissionSet "${binding.permissionSetName}" in account ${binding.accountId}.`,
        reason: `${src.label} is assigned AWS IAM Identity Center Permission Set "${binding.permissionSetName}" (${roleName}) in account ${binding.accountId}.`,
        sourceFile: binding.sourceFile,
        sourceLine: binding.sourceLine,
        resourceRef: `AwsSsoAssignment/${binding.permissionSetName}/${binding.accountId}`,
        cutCategory: 'identity',
      });
    }

    wireAwsSsoRoleEntitlements(ssoRoleNodeId, roleName, roleArn, binding);
  }

  // =========================================================================
  // PHASE 2: Cloud Policy Guardrail Pruning (AWS SCP, Permission Boundaries, GCP Deny)
  // =========================================================================
  const hasAwsGuardrails =
    guardrails.awsScps.length > 0 || guardrails.awsPermissionBoundaries.length > 0;
  const hasGcpGuardrails = guardrails.gcpDenyPolicies.length > 0;

  const scpSourceByName = new Map<string, { file: string; line: number }>();
  for (const scp of guardrails.awsScps) {
    scpSourceByName.set(scp.name || scp.id, { file: scp.sourceFile, line: scp.sourceLine });
  }
  const boundarySourceByName = new Map<string, { file: string; line: number }>();
  for (const b of guardrails.awsPermissionBoundaries) {
    boundarySourceByName.set(b.policyName, { file: b.sourceFile, line: b.sourceLine });
  }
  const gcpDenySourceByName = new Map<string, { file: string; line: number }>();
  for (const d of guardrails.gcpDenyPolicies) {
    gcpDenySourceByName.set(d.displayName || d.id, { file: d.sourceFile, line: d.sourceLine });
  }

  const finalEdges: GraphEdge[] = [];

  type BlockedGuardrailInfo = {
    kind: 'CLOUD_SCP_GUARDRAIL' | 'PERMISSION_BOUNDARY' | 'GCP_IAM_DENY';
    policyName: string;
    roleOrPrincipal: string;
    actionDesc: string;
    reason?: string;
    sourceFile: string;
    sourceLine: number;
  };

  type UnknownGuardrailInfo = {
    kind: 'CLOUD_SCP_GUARDRAIL' | 'PERMISSION_BOUNDARY' | 'GCP_IAM_DENY';
    policyName: string;
    roleOrPrincipal: string;
    actionDesc: string;
    reason?: string;
    unmodeledFeatures?: string[];
    sourceFile: string;
    sourceLine: number;
  };

  const resolveAwsSource = (
    kind: 'CLOUD_SCP_GUARDRAIL' | 'PERMISSION_BOUNDARY' | undefined,
    policyName: string | undefined,
    fallbackEdge: GraphEdge
  ): { file: string; line: number } => {
    if (!policyName) return { file: fallbackEdge.sourceFile, line: fallbackEdge.sourceLine };
    const hit =
      kind === 'PERMISSION_BOUNDARY'
        ? boundarySourceByName.get(policyName)
        : scpSourceByName.get(policyName);
    return hit ?? { file: fallbackEdge.sourceFile, line: fallbackEdge.sourceLine };
  };

  const resolveGcpSource = (
    policyName: string | undefined,
    fallbackEdge: GraphEdge
  ): { file: string; line: number } => {
    if (!policyName) return { file: fallbackEdge.sourceFile, line: fallbackEdge.sourceLine };
    return (
      gcpDenySourceByName.get(policyName) ?? {
        file: fallbackEdge.sourceFile,
        line: fallbackEdge.sourceLine,
      }
    );
  };

  const applyAwsSingleDecision = (
    res: AwsGuardrailDecision,
    roleOrPrincipal: string,
    actionDesc: string,
    edge: GraphEdge
  ): { blocked?: BlockedGuardrailInfo; unknown?: UnknownGuardrailInfo } => {
    if (res.verdict === 'BLOCKED' && res.guardrailKind && res.policyName) {
      const src = resolveAwsSource(res.guardrailKind, res.policyName, edge);
      return {
        blocked: {
          kind: res.guardrailKind,
          policyName: res.policyName,
          roleOrPrincipal,
          actionDesc,
          reason: res.reason,
          sourceFile: src.file,
          sourceLine: src.line,
        },
      };
    }
    if (res.verdict === 'UNKNOWN') {
      const kind = res.guardrailKind ?? 'CLOUD_SCP_GUARDRAIL';
      const policyName = res.policyName ?? 'AwsGuardrail';
      const src = resolveAwsSource(kind, policyName, edge);
      return {
        unknown: {
          kind,
          policyName,
          roleOrPrincipal,
          actionDesc,
          reason: res.reason,
          unmodeledFeatures: res.unmodeledFeatures,
          sourceFile: src.file,
          sourceLine: src.line,
        },
      };
    }
    return {};
  };

  const applyAwsMultiDecision = (
    evals: AwsGuardrailDecision[],
    roleOrPrincipal: string,
    actionDesc: string,
    edge: GraphEdge
  ): { blocked?: BlockedGuardrailInfo; unknown?: UnknownGuardrailInfo } => {
    if (evals.every((r) => r.verdict === 'BLOCKED' && Boolean(r.guardrailKind) && Boolean(r.policyName))) {
      const first = evals[0];
      const src = resolveAwsSource(first.guardrailKind, first.policyName, edge);
      return {
        blocked: {
          kind: first.guardrailKind!,
          policyName: first.policyName!,
          roleOrPrincipal,
          actionDesc,
          reason: first.reason,
          sourceFile: src.file,
          sourceLine: src.line,
        },
      };
    }
    if (
      evals.every((r) => r.verdict !== 'ALLOWED') &&
      evals.some((r) => r.verdict === 'UNKNOWN')
    ) {
      const firstUnk = evals.find((r) => r.verdict === 'UNKNOWN')!;
      const kind = firstUnk.guardrailKind ?? 'CLOUD_SCP_GUARDRAIL';
      const policyName = firstUnk.policyName ?? 'AwsGuardrail';
      const src = resolveAwsSource(kind, policyName, edge);
      const mergedFeatures = [
        ...new Set(evals.flatMap((r) => r.unmodeledFeatures ?? [])),
      ];
      return {
        unknown: {
          kind,
          policyName,
          roleOrPrincipal,
          actionDesc,
          reason: firstUnk.reason,
          unmodeledFeatures: mergedFeatures.length > 0 ? mergedFeatures : undefined,
          sourceFile: src.file,
          sourceLine: src.line,
        },
      };
    }
    return {};
  };

  const applyGcpSingleDecision = (
    res: GcpGuardrailDecision,
    roleOrPrincipal: string,
    actionDesc: string,
    edge: GraphEdge
  ): { blocked?: BlockedGuardrailInfo; unknown?: UnknownGuardrailInfo } => {
    if (res.verdict === 'BLOCKED' && res.policyName) {
      const src = resolveGcpSource(res.policyName, edge);
      return {
        blocked: {
          kind: 'GCP_IAM_DENY',
          policyName: res.policyName,
          roleOrPrincipal,
          actionDesc,
          reason: res.reason,
          sourceFile: src.file,
          sourceLine: src.line,
        },
      };
    }
    if (res.verdict === 'UNKNOWN') {
      const policyName = res.policyName ?? 'GcpDenyPolicy';
      const src = resolveGcpSource(policyName, edge);
      return {
        unknown: {
          kind: 'GCP_IAM_DENY',
          policyName,
          roleOrPrincipal,
          actionDesc,
          reason: res.reason,
          unmodeledFeatures: res.unmodeledFeatures,
          sourceFile: src.file,
          sourceLine: src.line,
        },
      };
    }
    return {};
  };

  const applyGcpMultiDecision = (
    evals: GcpGuardrailDecision[],
    roleOrPrincipal: string,
    actionDesc: string,
    edge: GraphEdge
  ): { blocked?: BlockedGuardrailInfo; unknown?: UnknownGuardrailInfo } => {
    if (evals.every((r) => r.verdict === 'BLOCKED' && Boolean(r.policyName))) {
      const first = evals[0];
      const src = resolveGcpSource(first.policyName, edge);
      return {
        blocked: {
          kind: 'GCP_IAM_DENY',
          policyName: first.policyName!,
          roleOrPrincipal,
          actionDesc,
          reason: first.reason,
          sourceFile: src.file,
          sourceLine: src.line,
        },
      };
    }
    if (
      evals.every((r) => r.verdict !== 'ALLOWED') &&
      evals.some((r) => r.verdict === 'UNKNOWN')
    ) {
      const firstUnk = evals.find((r) => r.verdict === 'UNKNOWN')!;
      const policyName = firstUnk.policyName ?? 'GcpDenyPolicy';
      const src = resolveGcpSource(policyName, edge);
      const mergedFeatures = [
        ...new Set(evals.flatMap((r) => r.unmodeledFeatures ?? [])),
      ];
      return {
        unknown: {
          kind: 'GCP_IAM_DENY',
          policyName,
          roleOrPrincipal,
          actionDesc,
          reason: firstUnk.reason,
          unmodeledFeatures: mergedFeatures.length > 0 ? mergedFeatures : undefined,
          sourceFile: src.file,
          sourceLine: src.line,
        },
      };
    }
    return {};
  };

  for (const edge of edges) {
    if (!hasAwsGuardrails && !hasGcpGuardrails) {
      finalEdges.push(edge);
      continue;
    }

    const fromNode = nodeMap.get(edge.from);
    const toNode = nodeMap.get(edge.to);
    const fromProvider = String(fromNode?.metadata?.provider ?? '').toLowerCase();
    const isAwsCloudRole =
      fromNode?.label === 'CloudRole' &&
      (fromProvider === 'aws' ||
        edge.from.includes('arn:aws:iam::') ||
        (!fromProvider &&
          !edge.from.includes(':gcp:') &&
          !edge.from.includes(':azure:') &&
          !edge.from.includes('.gserviceaccount.com')));

    const isGcpPrincipal =
      fromProvider === 'gcp' ||
      edge.from.includes(':gcp:') ||
      edge.from.includes('.gserviceaccount.com') ||
      edge.kind === 'GCP_SA_KEY_CREATE' ||
      edge.kind === 'GCP_GKE_CLUSTER_ADMIN';

    let blocked: BlockedGuardrailInfo | undefined;
    let unknown: UnknownGuardrailInfo | undefined;

    const recordOutcome = (out: {
      blocked?: BlockedGuardrailInfo;
      unknown?: UnknownGuardrailInfo;
    }) => {
      if (out.blocked) {
        blocked = out.blocked;
        unknown = undefined;
      } else if (!blocked && out.unknown && !unknown) {
        unknown = out.unknown;
      }
    };

    // --- A. AWS Guardrails (SCP + IAM Permission Boundary) ---
    if (hasAwsGuardrails && isAwsCloudRole && fromNode) {
      const roleNameOrArn = String(
        fromNode.metadata.arn ??
          (edge.from.startsWith('cloud:') ? edge.from.slice('cloud:'.length) : fromNode.name)
      );
      const targetResourceArn =
        typeof toNode?.metadata?.arn === 'string' && toNode.metadata.arn.trim()
          ? toNode.metadata.arn.trim()
          : undefined;

      if (edge.kind === 'CLOUD_IAM_ASSUME_ROLE') {
        const res = evaluateAwsGuardrailsV2(
          'sts:AssumeRole',
          roleNameOrArn,
          guardrails,
          targetResourceArn
        );
        recordOutcome(applyAwsSingleDecision(res, roleNameOrArn, 'sts:AssumeRole', edge));
      } else if (edge.kind === 'CLOUD_IAM_ESCALATE') {
        // Extract explicit AWS action from cutId (`cloud-esc:<role>:<service>:<act>`) or reason
        const cutParts = edge.cutId.startsWith('cloud-esc:') ? edge.cutId.split(':') : [];
        const cutAction =
          cutParts.length >= 4
            ? `${cutParts[cutParts.length - 2]}:${cutParts[cutParts.length - 1]}`
            : undefined;
        const reasonMatch = AWS_ACTION_TOKEN_RE.exec(edge.reason);
        const extractedAction = cutAction ?? reasonMatch?.[1];

        if (extractedAction) {
          const res = evaluateAwsGuardrailsV2(
            extractedAction,
            roleNameOrArn,
            guardrails,
            targetResourceArn
          );
          recordOutcome(applyAwsSingleDecision(res, roleNameOrArn, extractedAction, edge));
        } else {
          // Generic CLOUD_IAM_ESCALATE (e.g. Terraform multiCloudCompiler): blocked if ALL canonical escalation actions are denied
          const evals = CANONICAL_AWS_IAM_ESCALATION_ACTIONS.map((act) =>
            evaluateAwsGuardrailsV2(act, roleNameOrArn, guardrails, targetResourceArn)
          );
          recordOutcome(applyAwsMultiDecision(evals, roleNameOrArn, 'iam:* escalation', edge));
        }
      } else if (edge.kind === 'CLOUD_ADMIN_TAKEOVER') {
        // Blocked when AWS SCP (e.g. Deny iam:*) or Permission Boundary ceiling denies all IAM admin takeover actions
        const evals = CANONICAL_AWS_IAM_ESCALATION_ACTIONS.map((act) =>
          evaluateAwsGuardrailsV2(act, roleNameOrArn, guardrails, targetResourceArn)
        );
        recordOutcome(
          applyAwsMultiDecision(evals, roleNameOrArn, 'IAM administrative takeover (iam:*)', edge)
        );
      } else if (
        (edge.kind === 'CLOUD_DATA_ACCESS' || edge.kind === 'CLOUD_SECRET_READ') &&
        ((toNode?.label === 'DataAsset' &&
          String(toNode.metadata.provider ?? '').toLowerCase() === 'aws') ||
          edge.to === TZ_CLOUD_DATA)
      ) {
        const inferredAssetType =
          toNode?.label === 'DataAsset'
            ? String(toNode.metadata.assetType ?? 's3')
            : /\bkms:/i.test(edge.reason) || edge.cutId.includes('kms')
              ? 'kms'
              : edge.kind === 'CLOUD_SECRET_READ' || /\bsecretsmanager:/i.test(edge.reason)
                ? 'secretsmanager'
                : 's3';
        const dataAction = awsDataActionForAssetType(inferredAssetType, edge.kind);
        const res = evaluateAwsGuardrailsV2(
          dataAction,
          roleNameOrArn,
          guardrails,
          targetResourceArn
        );
        recordOutcome(applyAwsSingleDecision(res, roleNameOrArn, dataAction, edge));
      }
    }

    // Account-wide AWS SCP blocking CLOUD_DATA_EXFILTRATION directly on AWS DataAsset
    // Pass `undefined` (NEVER `'*'`) so PrincipalArn exemptions never falsely match or bypass!
    if (
      !blocked &&
      guardrails.awsScps.length > 0 &&
      edge.kind === 'CLOUD_DATA_EXFILTRATION' &&
      fromNode?.label === 'DataAsset' &&
      String(fromNode.metadata.provider ?? '').toLowerCase() === 'aws'
    ) {
      const dataAction = awsDataActionForAssetType(
        String(fromNode.metadata.assetType ?? 's3'),
        edge.kind
      );
      const dataResourceArn =
        typeof fromNode.metadata.arn === 'string' && fromNode.metadata.arn.trim()
          ? fromNode.metadata.arn.trim()
          : undefined;
      const dataAccountId =
        typeof fromNode.metadata.accountId === 'string' &&
        /^\d{12}$/.test(fromNode.metadata.accountId.trim())
          ? fromNode.metadata.accountId.trim()
          : undefined;
      const res = evaluateAwsGuardrailsV2(
        dataAction,
        undefined,
        {
          awsScps: guardrails.awsScps,
          awsPermissionBoundaries: [],
          gcpDenyPolicies: [],
          ...(guardrails.awsOrgHierarchy
            ? { awsOrgHierarchy: guardrails.awsOrgHierarchy }
            : {}),
        },
        dataResourceArn,
        dataAccountId
      );
      recordOutcome(applyAwsSingleDecision(res, fromNode.name, dataAction, edge));
    }

    // --- B. GCP IAM v2 Deny Policies ---
    if (!blocked && hasGcpGuardrails && isGcpPrincipal) {
      const principal = String(
        fromNode?.metadata?.email ??
          fromNode?.metadata?.arn ??
          fromNode?.metadata?.member ??
          (edge.from.startsWith('cloud:gcp:sa:')
            ? edge.from.slice('cloud:gcp:sa:'.length)
            : edge.from.startsWith('cloud:')
              ? edge.from.slice('cloud:'.length)
              : fromNode?.name ?? edge.from)
      );
      const targetResource = extractGcpTargetResourceFromEdge(edge, fromNode, toNode);

      if (edge.kind === 'GCP_SA_KEY_CREATE') {
        const hint = `${edge.reason} ${edge.cutId}`.toLowerCase();
        const perm =
          (hint.includes('serviceaccounttokencreator') || hint.includes('getaccesstoken')) &&
          !hint.includes('keyadmin') &&
          !hint.includes('serviceaccountkeys.create')
            ? 'iam.serviceAccounts.getAccessToken'
            : hint.includes('signjwt')
              ? 'iam.serviceAccounts.signJwt'
              : 'iam.serviceAccountKeys.create';
        const res = evaluateGcpDenyGuardrailV2(perm, principal, guardrails, targetResource);
        recordOutcome(applyGcpSingleDecision(res, principal, perm, edge));
      } else if (edge.kind === 'GCP_GKE_CLUSTER_ADMIN') {
        const res = evaluateGcpDenyGuardrailV2(
          'container.clusters.getCredentials',
          principal,
          guardrails,
          targetResource
        );
        recordOutcome(
          applyGcpSingleDecision(res, principal, 'container.clusters.getCredentials', edge)
        );
      } else if (edge.kind === 'CLOUD_ADMIN_TAKEOVER') {
        // Broad GCP admin roles (e.g. roles/owner) require ALL canonical escalation permissions to be denied
        const evals = CANONICAL_GCP_ADMIN_ESCALATION_PERMS.map((perm) =>
          evaluateGcpDenyGuardrailV2(perm, principal, guardrails, targetResource)
        );
        recordOutcome(
          applyGcpMultiDecision(evals, principal, 'GCP admin escalation permissions', edge)
        );
      } else if (edge.kind === 'CLOUD_IAM_ESCALATE') {
        const hint = `${edge.reason} ${edge.cutId}`.toLowerCase();
        if (hint.includes('actas')) {
          const perm = 'iam.serviceAccounts.actAs';
          const res = evaluateGcpDenyGuardrailV2(perm, principal, guardrails, targetResource);
          recordOutcome(applyGcpSingleDecision(res, principal, perm, edge));
        } else if (hint.includes('iam.roles.update') || hint.includes('roleadmin')) {
          const perm = 'iam.roles.update';
          const res = evaluateGcpDenyGuardrailV2(perm, principal, guardrails, targetResource);
          recordOutcome(applyGcpSingleDecision(res, principal, perm, edge));
        } else if (
          hint.includes('setiampolicy') ||
          hint.includes('projectiamadmin') ||
          hint.includes('folderiamadmin') ||
          hint.includes('securityadmin')
        ) {
          const perm = 'resourcemanager.projects.setIamPolicy';
          const res = evaluateGcpDenyGuardrailV2(perm, principal, guardrails, targetResource);
          recordOutcome(applyGcpSingleDecision(res, principal, perm, edge));
        } else {
          // Broad escalation role (e.g. roles/editor) — require all canonical escalation perms blocked
          const evals = CANONICAL_GCP_ADMIN_ESCALATION_PERMS.map((perm) =>
            evaluateGcpDenyGuardrailV2(perm, principal, guardrails, targetResource)
          );
          recordOutcome(
            applyGcpMultiDecision(evals, principal, 'GCP escalation permissions', edge)
          );
        }
      } else if (
        (edge.kind === 'CLOUD_DATA_ACCESS' || edge.kind === 'CLOUD_SECRET_READ') &&
        toNode?.label === 'DataAsset' &&
        String(toNode.metadata.provider ?? '').toLowerCase() === 'gcp'
      ) {
        const perm = gcpDataPermForAssetType(
          String(toNode.metadata.assetType ?? 'gcs'),
          edge.kind
        );
        const res = evaluateGcpDenyGuardrailV2(perm, principal, guardrails, targetResource);
        recordOutcome(applyGcpSingleDecision(res, principal, perm, edge));
      }
    }

    // Organization-wide GCP IAM Deny Policy (with no exceptionPrincipals) blocking CLOUD_DATA_EXFILTRATION
    if (
      !blocked &&
      hasGcpGuardrails &&
      edge.kind === 'CLOUD_DATA_EXFILTRATION' &&
      fromNode?.label === 'DataAsset' &&
      String(fromNode.metadata.provider ?? '').toLowerCase() === 'gcp'
    ) {
      const perm = gcpDataPermForAssetType(
        String(fromNode.metadata.assetType ?? 'gcs'),
        edge.kind
      );
      const universalDenies = guardrails.gcpDenyPolicies.filter(
        (p) => p.exceptionPrincipals.length === 0
      );
      if (universalDenies.length > 0) {
        const targetResource = extractGcpTargetResourceFromEdge(edge, fromNode, toNode);
        const res = evaluateGcpDenyGuardrailV2(
          perm,
          'principalSet://goog/public:all',
          {
            awsScps: [],
            awsPermissionBoundaries: [],
            gcpDenyPolicies: universalDenies,
            ...(guardrails.gcpResourceHierarchy
              ? { gcpResourceHierarchy: guardrails.gcpResourceHierarchy }
              : {}),
            ...(guardrails.gcpResourceTags
              ? { gcpResourceTags: guardrails.gcpResourceTags }
              : {}),
            ...(guardrails.gcpPrincipalGroups
              ? { gcpPrincipalGroups: guardrails.gcpPrincipalGroups }
              : {}),
          },
          targetResource
        );
        recordOutcome(applyGcpSingleDecision(res, fromNode.name, perm, edge));
      }
    }

    if (blocked) {
      // Preserve guardrail-suppressed edge in `blockedEdges` with full provenance and record certified LatentGuardEdge!
      const refPrefix =
        blocked.kind === 'CLOUD_SCP_GUARDRAIL'
          ? 'AwsScpPolicy'
          : blocked.kind === 'PERMISSION_BOUNDARY'
            ? 'AwsPermissionBoundary'
            : 'GcpDenyPolicy';
      const evidenceCode =
        blocked.kind === 'CLOUD_SCP_GUARDRAIL'
          ? 'aws-scp-blocked'
          : blocked.kind === 'PERMISSION_BOUNDARY'
            ? 'aws-permission-boundary-blocked'
            : 'gcp-iam-deny-blocked';

      const dedupKey = `${edge.from}|${edge.to}|${edge.kind}|${edge.cutId}`;
      if (!blockedEdgeDedup.has(dedupKey)) {
        blockedEdgeDedup.add(dedupKey);
        blockedEdges.push({
          ...edge,
          evidenceState: 'BLOCKED',
          evidenceReason: evidenceCode,
          evidenceProvenance: {
            code: evidenceCode,
            detail:
              blocked.reason ??
              `${refPrefix} "${blocked.policyName}" blocks ${blocked.actionDesc} on ${blocked.roleOrPrincipal}.`,
            supportingPolicies: [
              {
                kind: refPrefix,
                name: blocked.policyName,
                sourceFile: blocked.sourceFile,
                sourceLine: blocked.sourceLine,
              },
            ],
            suppressedByGuardrail: true,
          },
        });
      }

      suppressedEdgeReasons.push({
        edgeId: edge.id,
        roleOrPrincipal: blocked.roleOrPrincipal,
        guardrailKind: blocked.kind,
        policyName: blocked.policyName,
      });

      recordLatentGuard({
        id: `guard:${blocked.kind.toLowerCase()}:${slug(edge.from)}:${slug(edge.to)}:${slug(blocked.policyName)}`,
        from: edge.from,
        to: edge.to,
        guardKind: blocked.kind,
        resourceRef: `${refPrefix}/${blocked.policyName}`,
        description: `${refPrefix} "${blocked.policyName}" blocks ${blocked.actionDesc} on ${blocked.roleOrPrincipal}`,
        sourceFile: blocked.sourceFile,
        sourceLine: blocked.sourceLine,
      });
      continue;
    }

    if (unknown) {
      const refPrefix =
        unknown.kind === 'CLOUD_SCP_GUARDRAIL'
          ? 'AwsScpPolicy'
          : unknown.kind === 'PERMISSION_BOUNDARY'
            ? 'AwsPermissionBoundary'
            : 'GcpDenyPolicy';
      const evidenceCode =
        unknown.kind === 'CLOUD_SCP_GUARDRAIL'
          ? 'aws-scp-unknown'
          : unknown.kind === 'PERMISSION_BOUNDARY'
            ? 'aws-permission-boundary-unknown'
            : 'gcp-iam-deny-unknown';
      finalEdges.push({
        ...edge,
        evidenceState: 'UNKNOWN',
        evidenceReason: evidenceCode,
        evidenceProvenance: {
          code: evidenceCode,
          detail:
            unknown.reason ??
            `${refPrefix} "${unknown.policyName}" evaluation for ${unknown.actionDesc} on ${unknown.roleOrPrincipal} is indeterminate.`,
          supportingPolicies: [
            {
              kind: refPrefix,
              name: unknown.policyName,
              sourceFile: unknown.sourceFile,
              sourceLine: unknown.sourceLine,
            },
          ],
          ...(unknown.unmodeledFeatures && unknown.unmodeledFeatures.length > 0
            ? { unmodeledFeatures: unknown.unmodeledFeatures }
            : {}),
        },
      });
      continue;
    }

    finalEdges.push(edge);
  }

  const finalNodes = [...nodeMap.values()];

  const idpGuardrailSummary: IdpGuardrailSummary = {
    idpUsersParsed: idp.users.length,
    idpGroupsParsed: idp.groups.length,
    idpAppsParsed: idp.apps.length,
    conditionalAccessPolicies: idp.conditionalAccessPolicies.length,
    awsScpsParsed: guardrails.awsScps.length,
    awsPermissionBoundariesParsed: guardrails.awsPermissionBoundaries.length,
    gcpDenyPoliciesParsed: guardrails.gcpDenyPolicies.length,
    edgesSuppressedByGuardrails: suppressedEdgeReasons.length,
    suppressedEdgeReasons,
    latentGuardsAdded,
  };

  return {
    ...graph,
    nodes: finalNodes,
    edges: finalEdges,
    ...(blockedEdges.length > 0 ? { blockedEdges } : {}),
    stats: {
      ...graph.stats,
      principals: finalNodes.filter((n) => n.label === 'Principal').length,
      roles: finalNodes.filter((n) => n.label === 'Role').length,
      cloudRoles: finalNodes.filter((n) => n.label === 'CloudRole').length,
      tierZeroCount: finalNodes.filter((n) => n.tierZero).length,
      internetExposedCount: finalNodes.filter(
        (n) => n.internetExposed && n.label === 'Workload'
      ).length,
    },
    idpGuardrailSummary,
  };
}
