import type {
  AksClusterSpec,
  AzureEntraFic,
  AzureRoleAssignment,
  AzureUamiSpec,
  CloudDataAssetSpec,
  GcpIamBinding,
  GcpWifProvider,
  GkeClusterSpec,
  HclDiagnostic,
  HclResourceBlock,
  MultiCloudBundle,
} from '../model/types.js';
import type { ParsedDocument } from './k8sParser.js';
import { evaluateHclWorkspace } from './hclParser.js';

// ============================================================================
// Multi-Cloud Terraform HCL2 Semantic Extractor (AWS + GCP/GKE + Azure/AKS)
// Pure TypeScript — ZERO node:* imports (Node CLI + Browser WASM identical)
// ============================================================================

export interface GcpWifConditionAnalysis {
  isWildcard: boolean;
  isMainOrEnvPinned: boolean;
  scopedOrg?: string;
  scopedRepos: string[];
  scopedAwsRoles: string[];
  scopedRefs: string[];
  scopedEnvironments: string[];
  reason: string;
}

export interface AzureFicAnalysis {
  issuerKind: 'github-oidc' | 'aks-oidc' | 'generic-oidc';
  isWildcard: boolean;
  isMainOrEnvPinned: boolean;
  subPatterns: string[];
  k8sNamespace?: string;
  k8sServiceAccount?: string;
  scopedRepo?: string;
  scopedEnvironment?: string;
  reason: string;
}

export interface ParsedMultiCloudBundle extends MultiCloudBundle {
  /** Custom GCP IAM role permissions keyed by role full name or role_id. */
  gcpCustomRoles?: Record<string, string[]>;
  /** Declared GCP Service Accounts for canonical email & alias resolution. */
  gcpServiceAccounts?: Array<{
    label: string;
    email: string;
    accountId: string;
    project: string;
    sourceFile: string;
    sourceLine: number;
  }>;
  /** Azure AD / Entra objects (applications, service principals, users) for principal_id resolution. */
  azureDirectoryPrincipals?: Record<string, { displayName: string; kind: string }>;
  /** Azure Key Vault RBAC-enabled flag by vault id/name. */
  azureKeyVaultRbacEnabled?: Record<string, boolean>;
}

const SENSITIVE_DATA_NAME_RE =
  /\b(?:pii|prod|production|customer|customers|billing|finance|financial|payment|payments|secret|secrets|cred|creds|credential|backup|backups|database|db|payroll|hipaa|pci|vault|token|flag|keys|sensitive|confidential|user-data|userdata)\b/i;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v));
}

function asStr(v: unknown): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return '';
}

function asStrArray(v: unknown): string[] {
  if (Array.isArray(v)) {
    return v.map((x) => asStr(x).trim()).filter(Boolean);
  }
  const s = asStr(v).trim();
  return s ? [s] : [];
}

function hasSensitiveNameHint(name: string, tagsOrLabels?: unknown): boolean {
  const cleanName = name.replace(/[_./-]+/g, ' ');
  if (SENSITIVE_DATA_NAME_RE.test(cleanName)) return true;
  if (isPlainObject(tagsOrLabels)) {
    for (const [k, v] of Object.entries(tagsOrLabels)) {
      const combined = `${k} ${asStr(v)}`.replace(/[_./-]+/g, ' ');
      if (/\b(?:pii|confidential|restricted|sensitive|pci|hipaa|secret|crown)\b/i.test(combined)) {
        return true;
      }
      if (/^(?:env|environment)$/i.test(k) && /^(?:prod|production)$/i.test(asStr(v).trim())) {
        return true;
      }
    }
  }
  return false;
}

function safeJsonParse(raw: unknown): Record<string, unknown> | null {
  if (isPlainObject(raw)) return raw;
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return null;
  try {
    const parsed = JSON.parse(trimmed);
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function extractBaseResourceLabel(name: string): string {
  const bracketIdx = name.indexOf('[');
  return bracketIdx >= 0 ? name.slice(0, bracketIdx) : name;
}

// ============================================================================
// 1. GCP Workload Identity Federation CEL + principalSet:// Analyzer
// ============================================================================

export function analyzeGcpWifCondition(
  attributeCondition?: string,
  allowedPrincipalSets: string[] = [],
  issuerKind: 'github-oidc' | 'aws' | 'generic-oidc' = 'github-oidc'
): GcpWifConditionAnalysis {
  const cond = (attributeCondition ?? '').trim();
  const scopedRepos = new Set<string>();
  const scopedAwsRoles = new Set<string>();
  const scopedRefs = new Set<string>();
  const scopedEnvironments = new Set<string>();
  let scopedOrg: string | undefined;

  const isTrivialCondition =
    !cond ||
    /^(?:true|1\s*==\s*1|['"][^'"]*['"]\s*==\s*['"][^'"]*['"])$/i.test(cond) ||
    /\.startsWith\(\s*['"]['"]\s*\)/i.test(cond);

  // Inspect CEL attribute_condition
  if (cond && !isTrivialCondition) {
    // assertion.repository == 'org/repo' or attribute.repository == "org/repo"
    for (const m of cond.matchAll(/\b(?:assertion|attribute)\.repository\s*==\s*['"]([^'"]+)['"]/gi)) {
      const val = m[1].trim();
      if (val && !val.includes('*')) scopedRepos.add(val);
    }
    // assertion.repository in ['org/a', 'org/b']
    for (const m of cond.matchAll(/\b(?:assertion|attribute)\.repository\s+in\s*\[([^\]]+)\]/gi)) {
      for (const item of m[1].matchAll(/['"]([^'"]+)['"]/g)) {
        if (item[1] && !item[1].includes('*')) scopedRepos.add(item[1].trim());
      }
    }
    // assertion.repository_owner == 'org' or repository_owner_id == '12345'
    const orgMatch =
      /\b(?:assertion|attribute)\.repository_owner(?:_id)?\s*==\s*['"]([^'"]+)['"]/i.exec(cond) ??
      /\b(?:assertion|attribute)\.repository\.startsWith\(\s*['"]([^'"/]+)\/['"]\s*\)/i.exec(cond);
    if (orgMatch && orgMatch[1] && !orgMatch[1].includes('*')) {
      scopedOrg = orgMatch[1].trim();
    }
    // assertion.ref == 'refs/heads/main' or assertion.ref.startsWith('refs/tags/')
    for (const m of cond.matchAll(/\b(?:assertion|attribute)\.ref\s*==\s*['"]([^'"]+)['"]/gi)) {
      if (m[1] && !m[1].includes('*')) scopedRefs.add(m[1].trim());
    }
    if (/\b(?:assertion|attribute)\.ref\.startsWith\(\s*['"]refs\/tags\/['"]\s*\)/i.test(cond)) {
      scopedRefs.add('refs/tags/*');
    }
    // assertion.environment == 'production'
    for (const m of cond.matchAll(/\b(?:assertion|attribute)\.environment\s*==\s*['"]([^'"]+)['"]/gi)) {
      if (m[1] && !m[1].includes('*')) scopedEnvironments.add(m[1].trim());
    }
    // assertion.sub == 'repo:org/repo:ref:refs/heads/main' or ':environment:prod'
    for (const m of cond.matchAll(/\b(?:assertion|attribute|google)\.sub(?:ject)?\s*==\s*['"]([^'"]+)['"]/gi)) {
      const sub = m[1].trim();
      const repoRef = /^repo:([^:*]+):ref:([^:*]+)$/i.exec(sub);
      if (repoRef) {
        scopedRepos.add(repoRef[1]);
        scopedRefs.add(repoRef[2]);
      }
      const repoEnv = /^repo:([^:*]+):environment:([^:*]+)$/i.exec(sub);
      if (repoEnv) {
        scopedRepos.add(repoEnv[1]);
        scopedEnvironments.add(repoEnv[2]);
      }
    }
    // assertion.sub.startsWith('repo:org/repo:')
    for (const m of cond.matchAll(/\b(?:assertion|attribute|google)\.sub(?:ject)?\.startsWith\(\s*['"]repo:([^:*'"/]+\/[^:*'"]+):/gi)) {
      scopedRepos.add(m[1].trim());
    }
    // AWS ARN / role CEL filters
    for (const m of cond.matchAll(/assumed-role\/([A-Za-z0-9+=,.@_-]+)/gi)) {
      if (m[1] && !m[1].includes('*')) scopedAwsRoles.add(m[1].trim());
    }
    for (const m of cond.matchAll(/\battribute\.aws_role\s*==\s*['"]([^'"]+)['"]/gi)) {
      const raw = m[1].trim();
      const roleMatch = /assumed-role\/([A-Za-z0-9+=,.@_-]+)/i.exec(raw);
      if (roleMatch) scopedAwsRoles.add(roleMatch[1]);
      else if (raw && !raw.includes('*')) scopedAwsRoles.add(raw);
    }
  }

  // Inspect principalSet:// and principal:// URIs bound to this pool
  let hasWildcardPrincipalSet = false;
  for (const ps of allowedPrincipalSets) {
    const trimmed = ps.trim();
    if (/\/\*$/.test(trimmed) || trimmed.endsWith('/*')) {
      hasWildcardPrincipalSet = true;
    }
    const repoAttr = /\/attribute\.repository\/([^/\s*]+\/[^/\s*]+)$/i.exec(trimmed);
    if (repoAttr) scopedRepos.add(repoAttr[1]);
    const ownerAttr = /\/attribute\.repository_owner\/([^/\s*]+)$/i.exec(trimmed);
    if (ownerAttr && !scopedOrg) scopedOrg = ownerAttr[1];
    const awsRoleAttr = /\/attribute\.aws_role\/(.+)$/i.exec(trimmed);
    if (awsRoleAttr && !awsRoleAttr[1].includes('*')) {
      const raw = awsRoleAttr[1].trim();
      const roleMatch = /assumed-role\/([A-Za-z0-9+=,.@_-]+)/i.exec(raw);
      scopedAwsRoles.add(roleMatch ? roleMatch[1] : raw);
    }
    const subjAttr = /\/subject\/(repo:[^\s*]+)$/i.exec(trimmed);
    if (subjAttr) {
      const sub = subjAttr[1];
      const repoRef = /^repo:([^:*]+):ref:([^:*]+)$/i.exec(sub);
      if (repoRef) {
        scopedRepos.add(repoRef[1]);
        scopedRefs.add(repoRef[2]);
      }
      const repoEnv = /^repo:([^:*]+):environment:([^:*]+)$/i.exec(sub);
      if (repoEnv) {
        scopedRepos.add(repoEnv[1]);
        scopedEnvironments.add(repoEnv[2]);
      }
    }
  }

  const hasProtectedRef = [...scopedRefs].some((r) =>
    /^(?:refs\/heads\/(?:main|master|release\/.*)|refs\/tags\/.*)$/i.test(r)
  );
  const hasProtectedEnv = scopedEnvironments.size > 0;
  // Detect `|| true` or unrestricted OR branch that weakens an && condition
  const hasOrBypass = /\|\|\s*(?:true|1\s*==\s*1)/i.test(cond);

  if (issuerKind === 'aws') {
    const isWildcard = scopedAwsRoles.size === 0 && (isTrivialCondition || hasWildcardPrincipalSet || hasOrBypass);
    return {
      isWildcard,
      isMainOrEnvPinned: false,
      scopedOrg,
      scopedRepos: [...scopedRepos],
      scopedAwsRoles: [...scopedAwsRoles],
      scopedRefs: [...scopedRefs],
      scopedEnvironments: [...scopedEnvironments],
      reason: isWildcard
        ? 'GCP AWS WIF provider trusts any IAM role in the AWS account without role-level attribute_condition or principalSet filter.'
        : `GCP AWS WIF provider restricted to AWS role(s): ${[...scopedAwsRoles].join(', ') || 'CEL-filtered'}.`,
    };
  }

  const isMainOrEnvPinned =
    !hasOrBypass && scopedRepos.size > 0 && (hasProtectedRef || hasProtectedEnv);

  const hasRepoOrOrgScope = !hasOrBypass && (scopedRepos.size > 0 || Boolean(scopedOrg));
  const isWildcard = !isMainOrEnvPinned && (!hasRepoOrOrgScope || (isTrivialCondition && scopedRepos.size === 0));

  return {
    isWildcard,
    isMainOrEnvPinned,
    scopedOrg,
    scopedRepos: [...scopedRepos],
    scopedAwsRoles: [...scopedAwsRoles],
    scopedRefs: [...scopedRefs],
    scopedEnvironments: [...scopedEnvironments],
    reason: isMainOrEnvPinned
      ? `GCP WIF strictly pinned to repo (${[...scopedRepos].join(', ')}) and protected ref/env (${[...scopedRefs, ...scopedEnvironments].join(', ')}).`
      : isWildcard
        ? 'GCP WIF provider lacks a restrictive attribute_condition and repo-pinned principalSet, permitting untrusted OIDC federation.'
        : `GCP WIF scoped to ${scopedRepos.size > 0 ? [...scopedRepos].join(', ') : `org ${scopedOrg}`} without protected branch/environment pin.`,
  };
}

// ============================================================================
// 2. Azure Entra Federated Identity Credential (Classic + Flexible FIC) Analyzer
// ============================================================================

export function analyzeAzureFicExpression(
  subject?: string,
  claimsMatchingExpression?: string,
  issuer?: string
): AzureFicAnalysis {
  const iss = (issuer ?? '').trim();
  const sub = (subject ?? '').trim();
  const expr = (claimsMatchingExpression ?? '').trim();

  const issuerKind: 'github-oidc' | 'aks-oidc' | 'generic-oidc' =
    /token\.actions\.githubusercontent\.com/i.test(iss)
      ? 'github-oidc'
      : /oic\.prod-aks\.azure\.com|^hcl:aks:/i.test(iss) || /^system:serviceaccount:/i.test(sub) || /system:serviceaccount:/i.test(expr)
        ? 'aks-oidc'
        : 'generic-oidc';

  // Case 1: Classic explicit `subject`
  if (sub && !expr) {
    if (issuerKind === 'aks-oidc') {
      const m = /^system:serviceaccount:([^:]+):([^:]+)$/i.exec(sub);
      if (m) {
        const isWild = m[1].includes('*') || m[2].includes('*');
        return {
          issuerKind,
          isWildcard: isWild,
          isMainOrEnvPinned: false,
          subPatterns: [sub],
          k8sNamespace: m[1],
          k8sServiceAccount: m[2],
          reason: isWild
            ? `AKS FIC subject "${sub}" uses wildcard ServiceAccount matching.`
            : `AKS FIC pinned to ServiceAccount ${m[1]}/${m[2]}.`,
        };
      }
      return {
        issuerKind,
        isWildcard: sub.includes('*'),
        isMainOrEnvPinned: false,
        subPatterns: [sub],
        reason: `AKS FIC subject "${sub}".`,
      };
    }

    if (issuerKind === 'github-oidc') {
      if (sub.includes('*') || sub.includes('?')) {
        return {
          issuerKind,
          isWildcard: true,
          isMainOrEnvPinned: false,
          subPatterns: [sub],
          reason: `Azure Entra FIC subject "${sub}" uses wildcard pattern.`,
        };
      }
      const envMatch = /^repo:([^:*]+):environment:([^:*]+)$/i.exec(sub);
      if (envMatch) {
        return {
          issuerKind,
          isWildcard: false,
          isMainOrEnvPinned: true,
          subPatterns: [sub],
          scopedRepo: envMatch[1],
          scopedEnvironment: envMatch[2],
          reason: `Azure Entra FIC strictly pinned to repo ${envMatch[1]} environment "${envMatch[2]}".`,
        };
      }
      const refMatch = /^repo:([^:*]+):ref:(refs\/heads\/(?:main|master)|refs\/tags\/[^*]+)$/i.exec(sub);
      if (refMatch) {
        return {
          issuerKind,
          isWildcard: false,
          isMainOrEnvPinned: true,
          subPatterns: [sub],
          scopedRepo: refMatch[1],
          reason: `Azure Entra FIC strictly pinned to repo ${refMatch[1]} ref ${refMatch[2]}.`,
        };
      }
      const prOrBranchMatch = /^repo:([^:*]+):(.+)$/i.exec(sub);
      return {
        issuerKind,
        isWildcard: false,
        isMainOrEnvPinned: false,
        subPatterns: [sub],
        scopedRepo: prOrBranchMatch?.[1],
        reason: `Azure Entra FIC trusts subject "${sub}" (not restricted to main/environment).`,
      };
    }

    return {
      issuerKind,
      isWildcard: sub.includes('*'),
      isMainOrEnvPinned: false,
      subPatterns: [sub],
      reason: `Azure Entra FIC subject "${sub}".`,
    };
  }

  // Case 2: Microsoft Entra Flexible FIC (`claimsMatchingExpression`)
  if (expr) {
    const subPatterns: string[] = [];
    for (const m of expr.matchAll(/claims\[['"]sub['"]\]\s+(?:matches|eq)\s+['"]([^'"]+)['"]/gi)) {
      subPatterns.push(m[1].trim());
    }

    // Check AKS wildcard in Flexible FIC
    if (issuerKind === 'aks-oidc') {
      const saMatch = /system:serviceaccount:([^:'"]+):([^:'"]+)/i.exec(expr);
      const isWild = expr.includes('*') || !saMatch || saMatch[1].includes('*') || saMatch[2].includes('*');
      return {
        issuerKind,
        isWildcard: isWild,
        isMainOrEnvPinned: false,
        subPatterns: subPatterns.length > 0 ? subPatterns : [expr],
        k8sNamespace: saMatch?.[1],
        k8sServiceAccount: saMatch?.[2],
        reason: isWild
          ? `Azure Entra Flexible FIC AKS expression "${expr}" allows wildcard ServiceAccounts.`
          : `Azure Entra Flexible FIC pinned to ServiceAccount ${saMatch![1]}/${saMatch![2]}.`,
      };
    }

    // Check GitHub OIDC Flexible FIC
    const hasWildcardPattern = subPatterns.some((p) => p.includes('*') || p.includes('?')) || /\bmatches\s+['"][^'"]*\*[^'"]*['"]/i.test(expr);
    if (hasWildcardPattern) {
      const repoPat = subPatterns.find((p) => p.startsWith('repo:'));
      return {
        issuerKind,
        isWildcard: true,
        isMainOrEnvPinned: false,
        subPatterns: subPatterns.length > 0 ? subPatterns : [expr],
        scopedRepo: repoPat ? repoPat.slice('repo:'.length).split(':')[0] : undefined,
        reason: `Azure Entra Flexible FIC claimsMatchingExpression "${expr}" contains wildcard match.`,
      };
    }

    // Check strict repo + protected ref/environment Flexible FIC
    const exactRepo = /claims\[['"]repository['"]\]\s+eq\s+['"]([^'"*]+)['"]/i.exec(expr)?.[1];
    const exactEnv = /claims\[['"]environment['"]\]\s+eq\s+['"]([^'"*]+)['"]/i.exec(expr)?.[1];
    const exactRef = /claims\[['"]ref['"]\]\s+eq\s+['"](refs\/heads\/(?:main|master))['"]/i.exec(expr)?.[1];
    const exactSubEnv = subPatterns.map((p) => /^repo:([^:*]+):environment:([^:*]+)$/i.exec(p)).find(Boolean);
    const exactSubMain = subPatterns.map((p) => /^repo:([^:*]+):ref:(refs\/heads\/(?:main|master))$/i.exec(p)).find(Boolean);

    if (exactSubEnv) {
      return {
        issuerKind,
        isWildcard: false,
        isMainOrEnvPinned: true,
        subPatterns,
        scopedRepo: exactSubEnv[1],
        scopedEnvironment: exactSubEnv[2],
        reason: `Azure Entra Flexible FIC strictly pinned to ${exactSubEnv[1]} environment "${exactSubEnv[2]}".`,
      };
    }
    if (exactSubMain) {
      return {
        issuerKind,
        isWildcard: false,
        isMainOrEnvPinned: true,
        subPatterns,
        scopedRepo: exactSubMain[1],
        reason: `Azure Entra Flexible FIC strictly pinned to ${exactSubMain[1]} ${exactSubMain[2]}.`,
      };
    }
    if (exactRepo && (exactEnv || exactRef)) {
      return {
        issuerKind,
        isWildcard: false,
        isMainOrEnvPinned: true,
        subPatterns: [`repo:${exactRepo}:${exactEnv ? `environment:${exactEnv}` : `ref:${exactRef}`}`],
        scopedRepo: exactRepo,
        scopedEnvironment: exactEnv,
        reason: `Azure Entra Flexible FIC strictly pinned to ${exactRepo} (${exactEnv ?? exactRef}).`,
      };
    }

    return {
      issuerKind,
      isWildcard: subPatterns.length === 0 && !exactRepo,
      isMainOrEnvPinned: false,
      subPatterns: subPatterns.length > 0 ? subPatterns : [expr],
      scopedRepo: exactRepo,
      reason: `Azure Entra Flexible FIC expression "${expr}" is not pinned to protected branch/environment.`,
    };
  }

  // Neither subject nor claimsMatchingExpression -> open wildcard
  return {
    issuerKind,
    isWildcard: true,
    isMainOrEnvPinned: false,
    subPatterns: ['*'],
    reason: 'Azure Entra FIC omits both subject and claimsMatchingExpression.',
  };
}

// ============================================================================
// 3. Main Multi-Cloud Terraform Extractor (`parseMultiCloudTerraform` &
//    `parseMultiCloudFromBlocks`)
// ============================================================================

export function parseMultiCloudTerraform(
  inputs: Array<{ filename: string; content: string }>,
  _k8sDocs?: ParsedDocument[],
  extraBlocks?: HclResourceBlock[]
): ParsedMultiCloudBundle {
  const tfInputs = inputs.filter((i) => {
    const low = i.filename.toLowerCase();
    if (low.endsWith('.tf') || low.endsWith('.tfvars') || low.endsWith('.hcl')) return true;
    // Also accept inline unlabeled snippets that clearly contain HCL resource/data/locals blocks
    if (!low.endsWith('.yaml') && !low.endsWith('.yml') && !low.endsWith('.json')) {
      return /\b(?:resource|data|variable|locals|provider|terraform)\s+(?:"[^"]+"|[a-z_][a-z0-9_-]*)/i.test(i.content);
    }
    return false;
  });

  const extra = extraBlocks ?? [];
  if (tfInputs.length === 0 && extra.length === 0) {
    return {
      gcpBindings: [],
      gcpWifProviders: [],
      gkeClusters: [],
      azureRoleAssignments: [],
      azureUamis: [],
      azureFics: [],
      aksClusters: [],
      dataAssets: [],
      awsExtraPolicies: [],
      diagnostics: [],
    };
  }

  const evalResult = tfInputs.length > 0 ? evaluateHclWorkspace(tfInputs) : null;
  const diagnostics: HclDiagnostic[] = evalResult ? [...evalResult.diagnostics] : [];
  const combinedBlocks: HclResourceBlock[] = [
    ...(evalResult ? evalResult.resources : []),
    ...extra,
  ];

  return parseMultiCloudFromBlocks(combinedBlocks, _k8sDocs, diagnostics);
}

/**
 * Extracts Multi-Cloud (AWS + GCP/GKE + Azure/AKS + Cloud Data Crown Jewels)
 * semantics directly from pre-evaluated `HclResourceBlock[]` (either from HCL2
 * source files or resolved Terraform Plan JSON / `.tfstate` v4).
 */
export function parseMultiCloudFromBlocks(
  blocks: HclResourceBlock[],
  _k8sDocs?: ParsedDocument[],
  initialDiagnostics: HclDiagnostic[] = []
): ParsedMultiCloudBundle {
  const diagnostics: HclDiagnostic[] = [...initialDiagnostics];
  const resources = blocks.filter((r) => !r.disabled && r.blockType === 'resource');

  if (resources.length === 0) {
    return {
      gcpBindings: [],
      gcpWifProviders: [],
      gkeClusters: [],
      azureRoleAssignments: [],
      azureUamis: [],
      azureFics: [],
      aksClusters: [],
      dataAssets: [],
      awsExtraPolicies: [],
      diagnostics,
    };
  }

  const gcpBindings: GcpIamBinding[] = [];
  const gcpWifProviders: GcpWifProvider[] = [];
  const gkeClusters: GkeClusterSpec[] = [];
  const azureRoleAssignments: AzureRoleAssignment[] = [];
  const azureUamis: AzureUamiSpec[] = [];
  const azureFics: AzureEntraFic[] = [];
  const aksClusters: AksClusterSpec[] = [];
  const dataAssets: CloudDataAssetSpec[] = [];
  const awsExtraPolicies: MultiCloudBundle['awsExtraPolicies'] = [];

  const gcpCustomRoles: Record<string, string[]> = {};
  const gcpServiceAccounts: NonNullable<ParsedMultiCloudBundle['gcpServiceAccounts']> = [];
  const azureDirectoryPrincipals: Record<string, { displayName: string; kind: string }> = {};
  const azureKeyVaultRbacEnabled: Record<string, boolean> = {};

  // ---- Auxiliary Resource Lookup Maps ----
  const gcpSaByRef = new Map<string, string>(); // ref/label/name -> canonical email
  const gcpBucketPublicPrevention = new Map<string, boolean>();
  const gcpBucketAssets = new Map<string, CloudDataAssetSpec>();
  const gcpDatasetAssets = new Map<string, CloudDataAssetSpec>();
  const gcpSecretAssets = new Map<string, CloudDataAssetSpec>();
  const gcpWifPoolIdByRef = new Map<string, string>();

  const azureRoleDefs = new Map<string, { name: string; actions: string[]; notActions: string[] }>();
  const azureDirRoles = new Map<string, string>(); // id/ref -> display_name
  const azureKeyVaults = new Map<string, CloudDataAssetSpec>();
  const azureStorageAccounts = new Map<
    string,
    {
      name: string;
      label: string;
      allowPublicExplicitTrue: boolean;
      allowPublicExplicitFalse: boolean;
      publicNetworkDisabled: boolean;
      networkDefaultDeny: boolean;
      sensitiveHint: boolean;
      sourceFile: string;
      sourceLine: number;
      containers: Array<{ name: string; accessType: string; sourceFile: string; sourceLine: number }>;
    }
  >();

  const awsRolesByLabel = new Map<
    string,
    {
      roleArn: string;
      roleName: string;
      trustPolicyJson?: string;
      policyJsons: string[];
      managedPolicyArns: string[];
      sourceFile: string;
      sourceLine: number;
    }
  >();
  const awsPolicyDocByArnOrLabel = new Map<string, string>();
  const awsS3Buckets = new Map<
    string,
    {
      name: string;
      label: string;
      acl?: string;
      policyJson?: string;
      publicBlockAll: boolean;
      sensitiveHint: boolean;
      sourceFile: string;
      sourceLine: number;
    }
  >();

  // Helper to resolve GCP SA email from `projects/.../serviceAccounts/<email>` or bare email
  const normalizeGcpSaScopeId = (raw: string): string => {
    const trimmed = raw.trim();
    if (gcpSaByRef.has(trimmed)) return gcpSaByRef.get(trimmed)!;
    const saPathMatch = /serviceAccounts\/([^/\s]+)$/i.exec(trimmed);
    if (saPathMatch) return saPathMatch[1];
    return trimmed;
  };

  // =========================================================================
  // PASS A: Pre-index Declarations (SAs, Custom Roles, Pools, Buckets, Vaults, AWS Roles)
  // =========================================================================
  for (const res of resources) {
    const baseLabel = extractBaseResourceLabel(res.name);
    const attrs = res.attributes;

    if (res.resourceType === 'google_service_account') {
      const accountId = asStr(attrs.account_id) || baseLabel;
      const projRaw = asStr(attrs.project);
      const project = projRaw && !projRaw.startsWith('${') ? projRaw : 'gcp-project';
      const email = asStr(attrs.email) || `${accountId}@${project}.iam.gserviceaccount.com`;
      gcpServiceAccounts.push({
        label: baseLabel,
        email,
        accountId,
        project,
        sourceFile: res.sourceFile,
        sourceLine: res.sourceLine,
      });
      gcpSaByRef.set(`projects/${project}/serviceAccounts/${email}`, email);
      gcpSaByRef.set(email, email);
      gcpSaByRef.set(baseLabel, email);
      if (asStr(attrs.name)) gcpSaByRef.set(asStr(attrs.name), email);
      if (asStr(attrs.id)) gcpSaByRef.set(asStr(attrs.id), email);
    } else if (
      res.resourceType === 'google_project_iam_custom_role' ||
      res.resourceType === 'google_organization_iam_custom_role'
    ) {
      const roleId = asStr(attrs.role_id) || baseLabel;
      const projRaw = asStr(attrs.project);
      const project = projRaw && !projRaw.startsWith('${') ? projRaw : 'gcp-project';
      const perms = asStrArray(attrs.permissions);
      gcpCustomRoles[roleId] = perms;
      gcpCustomRoles[`projects/${project}/roles/${roleId}`] = perms;
      gcpCustomRoles[`organizations/${project}/roles/${roleId}`] = perms;
      if (asStr(attrs.name)) gcpCustomRoles[asStr(attrs.name)] = perms;
      if (asStr(attrs.id)) gcpCustomRoles[asStr(attrs.id)] = perms;
    } else if (res.resourceType === 'google_iam_workload_identity_pool') {
      const poolId = asStr(attrs.workload_identity_pool_id) || baseLabel;
      gcpWifPoolIdByRef.set(baseLabel, poolId);
      gcpWifPoolIdByRef.set(poolId, poolId);
      if (asStr(attrs.name)) gcpWifPoolIdByRef.set(asStr(attrs.name), poolId);
      if (asStr(attrs.id)) gcpWifPoolIdByRef.set(asStr(attrs.id), poolId);
    } else if (res.resourceType === 'google_storage_bucket') {
      const name = asStr(attrs.name) || baseLabel;
      const pap = asStr(attrs.public_access_prevention).toLowerCase();
      gcpBucketPublicPrevention.set(name, pap === 'enforced');
      gcpBucketPublicPrevention.set(baseLabel, pap === 'enforced');
      const asset: CloudDataAssetSpec = {
        id: `data:gcs:${name}`,
        provider: 'gcp',
        assetType: 'gcs',
        name,
        publiclyAccessible: false,
        allowedPrincipals: [],
        sensitiveDataHint: hasSensitiveNameHint(name, attrs.labels),
        sourceFile: res.sourceFile,
        sourceLine: res.sourceLine,
      };
      gcpBucketAssets.set(name, asset);
      gcpBucketAssets.set(baseLabel, asset);
    } else if (res.resourceType === 'google_bigquery_dataset') {
      const dsId = asStr(attrs.dataset_id) || baseLabel;
      const existingSameId = gcpDatasetAssets.has(dsId);
      const asset: CloudDataAssetSpec = {
        id: existingSameId ? `data:bq:${dsId}:${baseLabel}` : `data:bq:${dsId}`,
        provider: 'gcp',
        assetType: 'bigquery',
        name: existingSameId ? `${dsId} (${baseLabel})` : dsId,
        publiclyAccessible: false,
        allowedPrincipals: [],
        // BigQuery analytics datasets default to sensitive unless explicitly named test/public/sandbox
        sensitiveDataHint: hasSensitiveNameHint(dsId, attrs.labels) || !/\b(?:test|public|sample|demo|sandbox)\b/i.test(dsId),
        sourceFile: res.sourceFile,
        sourceLine: res.sourceLine,
      };
      // Inspect inline `access { role, special_group, iam_member, user_by_email, group_by_email }` blocks
      for (const acc of res.blocks.access ?? []) {
        const sg = asStr(acc.special_group).toLowerCase();
        const iamMember = asStr(acc.iam_member).toLowerCase();
        const role = asStr(acc.role) || 'READER';
        const hasKnownEntity = Boolean(
          sg ||
            iamMember ||
            asStr(acc.user_by_email) ||
            asStr(acc.group_by_email) ||
            asStr(acc.domain) ||
            acc.view ||
            acc.routine ||
            acc.dataset
        );
        if (
          sg === 'allauthenticatedusers' ||
          sg === 'allusers' ||
          iamMember === 'allusers' ||
          iamMember === 'allauthenticatedusers' ||
          (asStr(acc.role) && !hasKnownEntity)
        ) {
          asset.publiclyAccessible = true;
          gcpBindings.push({
            scope: 'dataset',
            scopeId: dsId,
            role: `bigquery:${role}`,
            members: [sg === 'allusers' || iamMember === 'allusers' ? 'allUsers' : 'allAuthenticatedUsers'],
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          });
        }
        const userEmail = asStr(acc.user_by_email);
        if (userEmail) {
          const member = userEmail.endsWith('.gserviceaccount.com')
            ? `serviceAccount:${userEmail}`
            : `user:${userEmail}`;
          asset.allowedPrincipals.push(member);
          gcpBindings.push({
            scope: 'dataset',
            scopeId: dsId,
            role: `bigquery:${role}`,
            members: [member],
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          });
        }
      }
      if (!existingSameId) gcpDatasetAssets.set(dsId, asset);
      gcpDatasetAssets.set(baseLabel, asset);
    } else if (res.resourceType === 'google_secret_manager_secret') {
      const secretId = asStr(attrs.secret_id) || baseLabel;
      const asset: CloudDataAssetSpec = {
        id: `data:gcp-secret:${secretId}`,
        provider: 'gcp',
        assetType: 'gcp-secret',
        name: secretId,
        publiclyAccessible: false,
        allowedPrincipals: [],
        sensitiveDataHint: true,
        sourceFile: res.sourceFile,
        sourceLine: res.sourceLine,
      };
      gcpSecretAssets.set(secretId, asset);
      gcpSecretAssets.set(`projects/gcp-project/secrets/${secretId}`, asset);
      gcpSecretAssets.set(baseLabel, asset);
    } else if (res.resourceType === 'azurerm_user_assigned_identity') {
      const name = asStr(attrs.name) || baseLabel;
      const uami: AzureUamiSpec = {
        id: asStr(attrs.id) || `hcl:uami:${baseLabel}:id`,
        name,
        clientId: asStr(attrs.client_id) || `hcl:uami:${baseLabel}:client_id`,
        principalId: asStr(attrs.principal_id) || `hcl:uami:${baseLabel}:principal_id`,
        resourceGroup: asStr(attrs.resource_group_name) || undefined,
        sourceFile: res.sourceFile,
        sourceLine: res.sourceLine,
      };
      azureUamis.push(uami);
    } else if (
      res.resourceType === 'azuread_application' ||
      res.resourceType === 'azuread_service_principal' ||
      res.resourceType === 'azuread_user'
    ) {
      const displayName =
        asStr(attrs.display_name) || asStr(attrs.user_principal_name) || baseLabel;
      const info = { displayName, kind: res.resourceType };
      azureDirectoryPrincipals[`hcl:${res.resourceType}:${baseLabel}:object_id`] = info;
      azureDirectoryPrincipals[`hcl:${res.resourceType}:${baseLabel}:client_id`] = info;
      azureDirectoryPrincipals[`hcl:${res.resourceType}:${baseLabel}:id`] = info;
      azureDirectoryPrincipals[baseLabel] = info;
      for (const k of ['object_id', 'client_id', 'application_id', 'id'] as const) {
        const val = asStr(attrs[k]);
        if (val) azureDirectoryPrincipals[val] = info;
      }
    } else if (res.resourceType === 'azurerm_role_definition') {
      const name = asStr(attrs.name) || baseLabel;
      const actions: string[] = [];
      const notActions: string[] = [];
      for (const perm of res.blocks.permissions ?? []) {
        actions.push(...asStrArray(perm.actions), ...asStrArray(perm.data_actions));
        notActions.push(...asStrArray(perm.not_actions), ...asStrArray(perm.not_data_actions));
      }
      const def = { name, actions, notActions };
      azureRoleDefs.set(name.toLowerCase(), def);
      azureRoleDefs.set(`hcl:azrole:${baseLabel}`, def);
      azureRoleDefs.set(baseLabel.toLowerCase(), def);
      for (const k of ['role_definition_resource_id', 'role_definition_id', 'id'] as const) {
        const val = asStr(attrs[k]);
        if (val) {
          azureRoleDefs.set(val, def);
          azureRoleDefs.set(val.toLowerCase(), def);
        }
      }
    } else if (res.resourceType === 'azuread_directory_role') {
      const dn = asStr(attrs.display_name) || baseLabel;
      azureDirRoles.set(`hcl:azuread_directory_role:${baseLabel}:id`, dn);
      azureDirRoles.set(`\${tfref:azuread_directory_role.${baseLabel}.template_id}`, dn);
      azureDirRoles.set(baseLabel, dn);
      for (const k of ['object_id', 'template_id', 'id'] as const) {
        const val = asStr(attrs[k]);
        if (val) azureDirRoles.set(val, dn);
      }
    } else if (res.resourceType === 'azurerm_key_vault') {
      const name = asStr(attrs.name) || baseLabel;
      const kvRef = `hcl:azurerm_key_vault:${baseLabel}:${name}`;
      const kvRealId = asStr(attrs.id);
      const rbacEnabled = attrs.enable_rbac_authorization === true;
      azureKeyVaultRbacEnabled[name] = rbacEnabled;
      azureKeyVaultRbacEnabled[kvRef] = rbacEnabled;
      if (kvRealId) azureKeyVaultRbacEnabled[kvRealId] = rbacEnabled;
      const asset: CloudDataAssetSpec = {
        id: `data:azkv:${name}`,
        provider: 'azure',
        assetType: 'keyvault',
        name,
        publiclyAccessible: false,
        allowedPrincipals: [],
        sensitiveDataHint: true,
        sourceFile: res.sourceFile,
        sourceLine: res.sourceLine,
      };
      if (!rbacEnabled) {
        for (const ap of res.blocks.access_policy ?? []) {
          const objId = asStr(ap.object_id);
          const secPerms = asStrArray(ap.secret_permissions).map((p) => p.toLowerCase());
          const keyPerms = asStrArray(ap.key_permissions).map((p) => p.toLowerCase());
          const certPerms = asStrArray(ap.certificate_permissions).map((p) => p.toLowerCase());
          const canRead =
            secPerms.some((p) => p === 'get' || p === 'list' || p === 'all') ||
            keyPerms.some((p) => p === 'decrypt' || p === 'sign' || p === 'unwrapkey' || p === 'all') ||
            certPerms.some((p) => p === 'get' || p === 'list' || p === 'all');
          if (objId && canRead) {
            asset.allowedPrincipals.push(objId);
          }
        }
      }
      azureKeyVaults.set(name, asset);
      azureKeyVaults.set(kvRef, asset);
      azureKeyVaults.set(baseLabel, asset);
      if (kvRealId) azureKeyVaults.set(kvRealId, asset);
    } else if (res.resourceType === 'azurerm_storage_account') {
      const name = asStr(attrs.name) || baseLabel;
      const allowNested = attrs.allow_nested_items_to_be_public;
      const allowLegacy = attrs.allow_blob_public_access;
      const entry = {
        name,
        label: baseLabel,
        allowPublicExplicitTrue: allowNested === true || allowLegacy === true,
        allowPublicExplicitFalse: allowNested === false || allowLegacy === false,
        publicNetworkDisabled: attrs.public_network_access_enabled === false,
        networkDefaultDeny: (res.blocks.network_rules ?? []).some(
          (nr) => asStr(nr.default_action).toLowerCase() === 'deny'
        ),
        sensitiveHint: hasSensitiveNameHint(name, attrs.tags),
        sourceFile: res.sourceFile,
        sourceLine: res.sourceLine,
        containers: [],
      };
      azureStorageAccounts.set(name, entry);
      azureStorageAccounts.set(`hcl:azurerm_storage_account:${baseLabel}:${name}`, entry);
      azureStorageAccounts.set(baseLabel, entry);
      if (asStr(attrs.id)) azureStorageAccounts.set(asStr(attrs.id), entry);
    } else if (res.resourceType === 'aws_iam_role') {
      const roleName = asStr(attrs.name) || baseLabel;
      const roleArn = asStr(attrs.arn) || `arn:aws:iam::000000000000:role/${roleName}`;
      const trustJson = asStr(attrs.assume_role_policy) || undefined;
      const managedArns = asStrArray(attrs.managed_policy_arns);
      const inlineJsons: string[] = [];
      for (const ip of res.blocks.inline_policy ?? []) {
        const pj = asStr(ip.policy);
        if (pj) inlineJsons.push(pj);
      }
      const entry = {
        roleArn,
        roleName,
        trustPolicyJson: trustJson,
        policyJsons: inlineJsons,
        managedPolicyArns: managedArns,
        sourceFile: res.sourceFile,
        sourceLine: res.sourceLine,
      };
      awsRolesByLabel.set(baseLabel, entry);
      awsRolesByLabel.set(roleName, entry);
      awsRolesByLabel.set(roleArn, entry);
      if (asStr(attrs.id)) awsRolesByLabel.set(asStr(attrs.id), entry);
    } else if (res.resourceType === 'aws_iam_policy') {
      const name = asStr(attrs.name) || baseLabel;
      const syntheticArn = `arn:aws:iam::000000000000:policy/${name}`;
      const realArn = asStr(attrs.arn);
      const realId = asStr(attrs.id);
      const pj = asStr(attrs.policy);
      if (pj) {
        awsPolicyDocByArnOrLabel.set(syntheticArn, pj);
        if (realArn) awsPolicyDocByArnOrLabel.set(realArn, pj);
        if (realId) awsPolicyDocByArnOrLabel.set(realId, pj);
        awsPolicyDocByArnOrLabel.set(baseLabel, pj);
        awsPolicyDocByArnOrLabel.set(name, pj);
      }
    } else if (res.resourceType === 'aws_s3_bucket') {
      const name = asStr(attrs.bucket) || asStr(attrs.bucket_prefix) || baseLabel;
      const entry = {
        name,
        label: baseLabel,
        acl: asStr(attrs.acl) || undefined,
        policyJson: asStr(attrs.policy) || undefined,
        publicBlockAll: false,
        sensitiveHint: hasSensitiveNameHint(name, attrs.tags),
        sourceFile: res.sourceFile,
        sourceLine: res.sourceLine,
      };
      awsS3Buckets.set(name, entry);
      awsS3Buckets.set(baseLabel, entry);
      awsS3Buckets.set(`hcl:aws_s3_bucket:${baseLabel}:id`, entry);
      if (asStr(attrs.id)) awsS3Buckets.set(asStr(attrs.id), entry);
      if (asStr(attrs.arn)) awsS3Buckets.set(asStr(attrs.arn), entry);
    } else if (res.resourceType === 'aws_secretsmanager_secret') {
      const name = asStr(attrs.name) || asStr(attrs.name_prefix) || baseLabel;
      dataAssets.push({
        id: `data:aws-sm:${name}`,
        provider: 'aws',
        assetType: 'secretsmanager',
        name,
        publiclyAccessible: false,
        allowedPrincipals: [],
        sensitiveDataHint: true,
        sourceFile: res.sourceFile,
        sourceLine: res.sourceLine,
      });
    } else if (res.resourceType === 'aws_kms_key') {
      const name = asStr(attrs.description) || baseLabel;
      dataAssets.push({
        id: `data:aws-kms:${baseLabel}`,
        provider: 'aws',
        assetType: 'kms',
        name,
        publiclyAccessible: false,
        allowedPrincipals: [],
        sensitiveDataHint: true,
        sourceFile: res.sourceFile,
        sourceLine: res.sourceLine,
      });
    }
  }

  // =========================================================================
  // PASS B: Extract IAM Bindings, WIF Providers, GKE/AKS Clusters, Access Policies, AWS Attachments
  // =========================================================================

  // Helper to unpack `policy_data` JSON from `google_*_iam_policy`
  const pushGcpPolicyDataBindings = (
    scope: GcpIamBinding['scope'],
    scopeId: string,
    policyDataRaw: unknown,
    sourceFile: string,
    sourceLine: number
  ) => {
    const parsed = safeJsonParse(policyDataRaw);
    if (!parsed || !Array.isArray(parsed.bindings)) return;
    for (const b of parsed.bindings) {
      if (!isPlainObject(b)) continue;
      const role = asStr(b.role);
      const members = asStrArray(b.members);
      const condExpr = isPlainObject(b.condition) ? asStr(b.condition.expression) || undefined : undefined;
      if (role && members.length > 0) {
        gcpBindings.push({
          scope,
          scopeId,
          role,
          members,
          conditionExpression: condExpr,
          sourceFile,
          sourceLine,
        });
      }
    }
  };

  // Collect GKE node pools so we can merge node_config metadata/SA onto parent clusters
  const gkeNodePoolsByCluster = new Map<string, HclResourceBlock[]>();
  for (const res of resources) {
    if (res.resourceType === 'google_container_node_pool') {
      const clusterRef = asStr(res.attributes.cluster) || 'default';
      const list = gkeNodePoolsByCluster.get(clusterRef) ?? [];
      list.push(res);
      gkeNodePoolsByCluster.set(clusterRef, list);
    }
  }

  for (const res of resources) {
    const baseLabel = extractBaseResourceLabel(res.name);
    const attrs = res.attributes;
    const condExpr = asStr(res.blocks.condition?.[0]?.expression) || undefined;

    // ---- GCP Project / Folder / Org / SA / Bucket / Dataset / Secret IAM ----
    switch (res.resourceType) {
      case 'google_project_iam_member':
      case 'google_project_iam_binding': {
        const role = asStr(attrs.role);
        const members =
          res.resourceType === 'google_project_iam_member'
            ? asStrArray(attrs.member)
            : asStrArray(attrs.members);
        const scopeId = asStr(attrs.project) || 'gcp-project';
        if (role && members.length > 0) {
          gcpBindings.push({
            scope: 'project',
            scopeId,
            role,
            members,
            conditionExpression: condExpr,
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          });
        }
        break;
      }
      case 'google_project_iam_policy': {
        pushGcpPolicyDataBindings(
          'project',
          asStr(attrs.project) || 'gcp-project',
          attrs.policy_data,
          res.sourceFile,
          res.sourceLine
        );
        break;
      }
      case 'google_folder_iam_member':
      case 'google_folder_iam_binding': {
        const role = asStr(attrs.role);
        const members =
          res.resourceType === 'google_folder_iam_member'
            ? asStrArray(attrs.member)
            : asStrArray(attrs.members);
        if (role && members.length > 0) {
          gcpBindings.push({
            scope: 'folder',
            scopeId: asStr(attrs.folder) || 'folder',
            role,
            members,
            conditionExpression: condExpr,
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          });
        }
        break;
      }
      case 'google_folder_iam_policy': {
        pushGcpPolicyDataBindings(
          'folder',
          asStr(attrs.folder) || 'folder',
          attrs.policy_data,
          res.sourceFile,
          res.sourceLine
        );
        break;
      }
      case 'google_organization_iam_member':
      case 'google_organization_iam_binding': {
        const role = asStr(attrs.role);
        const members =
          res.resourceType === 'google_organization_iam_member'
            ? asStrArray(attrs.member)
            : asStrArray(attrs.members);
        if (role && members.length > 0) {
          gcpBindings.push({
            scope: 'organization',
            scopeId: asStr(attrs.org_id) || 'org',
            role,
            members,
            conditionExpression: condExpr,
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          });
        }
        break;
      }
      case 'google_organization_iam_policy': {
        pushGcpPolicyDataBindings(
          'organization',
          asStr(attrs.org_id) || 'org',
          attrs.policy_data,
          res.sourceFile,
          res.sourceLine
        );
        break;
      }
      case 'google_service_account_iam_member':
      case 'google_service_account_iam_binding': {
        const role = asStr(attrs.role);
        const members =
          res.resourceType === 'google_service_account_iam_member'
            ? asStrArray(attrs.member)
            : asStrArray(attrs.members);
        const scopeId = normalizeGcpSaScopeId(asStr(attrs.service_account_id));
        if (role && members.length > 0 && scopeId) {
          gcpBindings.push({
            scope: 'service_account',
            scopeId,
            role,
            members,
            conditionExpression: condExpr,
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          });
        }
        break;
      }
      case 'google_service_account_iam_policy': {
        const scopeId = normalizeGcpSaScopeId(asStr(attrs.service_account_id));
        if (scopeId) {
          pushGcpPolicyDataBindings(
            'service_account',
            scopeId,
            attrs.policy_data,
            res.sourceFile,
            res.sourceLine
          );
        }
        break;
      }
      case 'google_storage_bucket_iam_member':
      case 'google_storage_bucket_iam_binding': {
        const role = asStr(attrs.role);
        const members =
          res.resourceType === 'google_storage_bucket_iam_member'
            ? asStrArray(attrs.member)
            : asStrArray(attrs.members);
        const bucket = asStr(attrs.bucket) || baseLabel;
        if (role && members.length > 0) {
          gcpBindings.push({
            scope: 'bucket',
            scopeId: bucket,
            role,
            members,
            conditionExpression: condExpr,
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          });
          let asset = gcpBucketAssets.get(bucket);
          if (!asset) {
            asset = {
              id: `data:gcs:${bucket}`,
              provider: 'gcp',
              assetType: 'gcs',
              name: bucket,
              publiclyAccessible: false,
              allowedPrincipals: [],
              sensitiveDataHint: hasSensitiveNameHint(bucket),
              sourceFile: res.sourceFile,
              sourceLine: res.sourceLine,
            };
            gcpBucketAssets.set(bucket, asset);
          }
          const papEnforced = gcpBucketPublicPrevention.get(bucket) === true;
          for (const m of members) {
            if ((m === 'allUsers' || m === 'allAuthenticatedUsers') && !papEnforced) {
              asset.publiclyAccessible = true;
            } else if (m !== 'allUsers' && m !== 'allAuthenticatedUsers') {
              if (!asset.allowedPrincipals.includes(m)) asset.allowedPrincipals.push(m);
            }
          }
        }
        break;
      }
      case 'google_storage_bucket_iam_policy': {
        const bucket = asStr(attrs.bucket) || baseLabel;
        const beforeLen = gcpBindings.length;
        pushGcpPolicyDataBindings('bucket', bucket, attrs.policy_data, res.sourceFile, res.sourceLine);
        const papEnforced = gcpBucketPublicPrevention.get(bucket) === true;
        let asset = gcpBucketAssets.get(bucket);
        if (!asset) {
          asset = {
            id: `data:gcs:${bucket}`,
            provider: 'gcp',
            assetType: 'gcs',
            name: bucket,
            publiclyAccessible: false,
            allowedPrincipals: [],
            sensitiveDataHint: hasSensitiveNameHint(bucket),
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          };
          gcpBucketAssets.set(bucket, asset);
        }
        for (let i = beforeLen; i < gcpBindings.length; i++) {
          for (const m of gcpBindings[i].members) {
            if ((m === 'allUsers' || m === 'allAuthenticatedUsers') && !papEnforced) {
              asset.publiclyAccessible = true;
            } else if (!asset.allowedPrincipals.includes(m)) {
              asset.allowedPrincipals.push(m);
            }
          }
        }
        break;
      }
      case 'google_bigquery_dataset_iam_member':
      case 'google_bigquery_dataset_iam_binding':
      case 'google_bigquery_table_iam_member':
      case 'google_bigquery_table_iam_binding': {
        const role = asStr(attrs.role);
        const members = res.resourceType.endsWith('_member')
          ? asStrArray(attrs.member)
          : asStrArray(attrs.members);
        const dsId =
          asStr(attrs.dataset_id) ||
          asStr(attrs.table_id) ||
          asStr(attrs.cluster) ||
          `${res.resourceType}:${baseLabel}`;
        if (role && members.length > 0) {
          gcpBindings.push({
            scope: 'dataset',
            scopeId: dsId,
            role,
            members,
            conditionExpression: condExpr,
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          });
          let asset = gcpDatasetAssets.get(dsId);
          if (!asset) {
            asset = {
              id: `data:bq:${dsId}`,
              provider: 'gcp',
              assetType: 'bigquery',
              name: dsId,
              publiclyAccessible: false,
              allowedPrincipals: [],
              sensitiveDataHint: true,
              sourceFile: res.sourceFile,
              sourceLine: res.sourceLine,
            };
            gcpDatasetAssets.set(dsId, asset);
          }
          for (const m of members) {
            if (m === 'allUsers' || m === 'allAuthenticatedUsers') {
              asset.publiclyAccessible = true;
            } else if (!asset.allowedPrincipals.includes(m)) {
              asset.allowedPrincipals.push(m);
            }
          }
        }
        break;
      }
      case 'google_secret_manager_secret_iam_member':
      case 'google_secret_manager_secret_iam_binding': {
        const role = asStr(attrs.role);
        const members = res.resourceType.endsWith('_member')
          ? asStrArray(attrs.member)
          : asStrArray(attrs.members);
        const rawSecret = asStr(attrs.secret_id) || baseLabel;
        const secretName = rawSecret.includes('/secrets/') ? rawSecret.split('/secrets/').pop()! : rawSecret;
        if (role && members.length > 0) {
          gcpBindings.push({
            scope: 'secret',
            scopeId: secretName,
            role,
            members,
            conditionExpression: condExpr,
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          });
          let asset = gcpSecretAssets.get(secretName) ?? gcpSecretAssets.get(rawSecret);
          if (!asset) {
            asset = {
              id: `data:gcp-secret:${secretName}`,
              provider: 'gcp',
              assetType: 'gcp-secret',
              name: secretName,
              publiclyAccessible: false,
              allowedPrincipals: [],
              sensitiveDataHint: true,
              sourceFile: res.sourceFile,
              sourceLine: res.sourceLine,
            };
            gcpSecretAssets.set(secretName, asset);
          }
          for (const m of members) {
            if (m === 'allUsers' || m === 'allAuthenticatedUsers') {
              asset.publiclyAccessible = true;
            } else if (!asset.allowedPrincipals.includes(m)) {
              asset.allowedPrincipals.push(m);
            }
          }
        }
        break;
      }

      // ---- GCP Workload Identity Federation Provider ----
      case 'google_iam_workload_identity_pool_provider': {
        const rawPool = asStr(attrs.workload_identity_pool_id);
        const poolId =
          gcpWifPoolIdByRef.get(rawPool) ||
          (rawPool.includes('workloadIdentityPools/') ? rawPool.split('workloadIdentityPools/').pop()! : rawPool) ||
          baseLabel;
        const providerId = asStr(attrs.workload_identity_pool_provider_id) || baseLabel;
        const awsBlock = res.blocks.aws?.[0];
        const oidcBlock = res.blocks.oidc?.[0];
        const issuerUri = oidcBlock ? asStr(oidcBlock.issuer_uri) || undefined : undefined;
        const awsAccountId = awsBlock ? asStr(awsBlock.account_id) || undefined : undefined;
        const issuerKind: GcpWifProvider['issuerKind'] = awsBlock
          ? 'aws'
          : issuerUri && /token\.actions\.githubusercontent\.com/i.test(issuerUri)
            ? 'github-oidc'
            : 'generic-oidc';
        const attrCond = asStr(attrs.attribute_condition) || undefined;
        const attrMap: Record<string, string> | undefined = isPlainObject(attrs.attribute_mapping)
          ? Object.fromEntries(Object.entries(attrs.attribute_mapping).map(([k, v]) => [k, asStr(v)]))
          : undefined;

        const initialAnalysis = analyzeGcpWifCondition(attrCond, [], issuerKind);
        gcpWifProviders.push({
          poolId,
          providerId,
          issuerKind,
          issuerUri,
          awsAccountId,
          attributeCondition: attrCond,
          attributeMapping: attrMap,
          allowedPrincipalSets: [],
          isWildcard: initialAnalysis.isWildcard,
          isMainOrEnvPinned: initialAnalysis.isMainOrEnvPinned,
          sourceFile: res.sourceFile,
          sourceLine: res.sourceLine,
        });
        break;
      }

      // ---- GKE Cluster ----
      case 'google_container_cluster': {
        const name = asStr(attrs.name) || baseLabel;
        const project = asStr(attrs.project) || undefined;
        const wiBlock = res.blocks.workload_identity_config?.[0];
        const workloadIdentityEnabled = Boolean(
          wiBlock && (asStr(wiBlock.workload_pool) || asStr(wiBlock.identity_namespace))
        );
        const legacyAbacEnabled = attrs.enable_legacy_abac === true;

        const manBlock = res.blocks.master_authorized_networks_config?.[0];
        const privateBlock = res.blocks.private_cluster_config?.[0];
        let masterAuthorizedNetworksEnabled = false;
        if (privateBlock && privateBlock.enable_private_endpoint === true) {
          masterAuthorizedNetworksEnabled = true;
        } else if (manBlock) {
          const cidrs: string[] = [];
          const cidrBlocks = Array.isArray(manBlock.cidr_blocks)
            ? manBlock.cidr_blocks
            : isPlainObject(manBlock.__blocks) && Array.isArray(manBlock.__blocks.cidr_blocks)
              ? manBlock.__blocks.cidr_blocks
              : [];
          for (const cb of cidrBlocks) {
            if (isPlainObject(cb)) {
              const c = asStr(cb.cidr_block);
              if (c) cidrs.push(c);
            }
          }
          masterAuthorizedNetworksEnabled =
            cidrs.length > 0 && !cidrs.some((c) => c === '0.0.0.0/0' || c === '::/0');
        }

        // Gather all effective node_config blocks from cluster (unless remove_default_node_pool) & attached node pools
        const attachedPools = gkeNodePoolsByCluster.get(name) ?? gkeNodePoolsByCluster.get(baseLabel) ?? [];
        const removeDefaultPool = attrs.remove_default_node_pool === true;
        const effectiveNodeConfigs: Array<Record<string, unknown>> = [];
        if (!removeDefaultPool || attachedPools.length === 0) {
          effectiveNodeConfigs.push(...(res.blocks.node_config ?? []));
        }
        for (const np of attachedPools) {
          effectiveNodeConfigs.push(...(np.blocks.node_config ?? []));
        }

        let metadataConcealmentEnabled = false;
        let nodeServiceAccount: string | undefined;
        let defaultComputeSaUsed = true;

        if (effectiveNodeConfigs.length > 0) {
          // Concealment is enabled only if EVERY active node_config sets workload_metadata_config.mode = GKE_METADATA
          const allConcealed = effectiveNodeConfigs.every((nc) => {
            const wmcList = Array.isArray(nc.workload_metadata_config)
              ? nc.workload_metadata_config
              : isPlainObject(nc.__blocks) && Array.isArray(nc.__blocks.workload_metadata_config)
                ? nc.__blocks.workload_metadata_config
                : [];
            return wmcList.some(
              (wmc) =>
                isPlainObject(wmc) &&
                (asStr(wmc.mode).toUpperCase() === 'GKE_METADATA' ||
                  asStr(wmc.node_metadata).toUpperCase() === 'GKE_METADATA_SERVER')
            );
          });
          metadataConcealmentEnabled = allConcealed;

          const customSAs = effectiveNodeConfigs
            .map((nc) => asStr(nc.service_account).trim())
            .filter(Boolean);
          if (
            customSAs.length === effectiveNodeConfigs.length &&
            customSAs.every((sa) => sa !== 'default' && !sa.endsWith('-compute@developer.gserviceaccount.com'))
          ) {
            defaultComputeSaUsed = false;
            nodeServiceAccount = customSAs[0];
          } else if (customSAs.length > 0) {
            nodeServiceAccount = customSAs[0];
          }
        }

        // Autopilot GKE clusters always enforce GKE_METADATA
        if (attrs.enable_autopilot === true) {
          metadataConcealmentEnabled = true;
          defaultComputeSaUsed = false;
        }

        gkeClusters.push({
          name,
          project,
          workloadIdentityEnabled,
          legacyAbacEnabled,
          metadataConcealmentEnabled,
          masterAuthorizedNetworksEnabled,
          defaultComputeSaUsed,
          nodeServiceAccount,
          sourceFile: res.sourceFile,
          sourceLine: res.sourceLine,
        });
        break;
      }

      // ---- Azure RBAC Role Assignment ----
      case 'azurerm_role_assignment': {
        const scope = asStr(attrs.scope) || '/subscriptions/current';
        const principalId = asStr(attrs.principal_id);
        let roleName = asStr(attrs.role_definition_name);
        const roleDefId = asStr(attrs.role_definition_id);
        let customActions: string[] | undefined;

        const customDef =
          (roleDefId ? azureRoleDefs.get(roleDefId) ?? azureRoleDefs.get(roleDefId.toLowerCase()) : undefined) ??
          (roleName ? azureRoleDefs.get(roleName.toLowerCase()) : undefined);
        if (customDef) {
          if (!roleName) roleName = customDef.name;
          customActions = customDef.actions;
        }

        if (principalId && (roleName || customActions)) {
          azureRoleAssignments.push({
            scope,
            roleDefinitionName: roleName || roleDefId || 'CustomRole',
            principalId,
            principalRef: principalId,
            customActions,
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          });
        }
        break;
      }

      case 'azuread_directory_role_assignment': {
        const principalId = asStr(attrs.principal_object_id);
        const roleIdRef = asStr(attrs.role_id);
        const roleName = azureDirRoles.get(roleIdRef) || roleIdRef || 'DirectoryRole';
        if (principalId && roleName) {
          azureRoleAssignments.push({
            scope: '/tenant',
            roleDefinitionName: roleName,
            principalId,
            principalRef: principalId,
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          });
        }
        break;
      }

      // ---- Azure Entra Federated Identity Credentials (Classic + Flexible FIC) ----
      case 'azurerm_federated_identity_credential':
      case 'azuread_application_federated_identity_credential': {
        const name = asStr(attrs.name) || asStr(attrs.display_name) || baseLabel;
        const parentIdentityRef =
          asStr(attrs.parent_id) ||
          asStr(attrs.application_id) ||
          asStr(attrs.application_object_id) ||
          baseLabel;
        const issuer = asStr(attrs.issuer);
        const subject = asStr(attrs.subject) || undefined;
        const flexBlock = res.blocks.claims_matching_expression?.[0];
        const claimsExpr =
          asStr(attrs.claims_matching_expression) ||
          (flexBlock ? asStr(flexBlock.value) : '') ||
          undefined;
        const audiences = asStrArray(attrs.audience ?? attrs.audiences);
        const analysis = analyzeAzureFicExpression(subject, claimsExpr, issuer);

        azureFics.push({
          name,
          parentIdentityRef,
          issuer,
          subject,
          claimsMatchingExpression: claimsExpr,
          audiences: audiences.length > 0 ? audiences : ['api://AzureADTokenExchange'],
          isWildcard: analysis.isWildcard,
          isMainOrEnvPinned: analysis.isMainOrEnvPinned,
          sourceFile: res.sourceFile,
          sourceLine: res.sourceLine,
        });
        break;
      }

      case 'azapi_resource': {
        const typeStr = asStr(attrs.type).toLowerCase();
        if (typeStr.includes('federatedidentitycredentials')) {
          const bodyObj = safeJsonParse(attrs.body);
          const props = bodyObj && isPlainObject(bodyObj.properties) ? bodyObj.properties : bodyObj;
          if (props) {
            const issuer = asStr(props.issuer);
            const subject = asStr(props.subject) || undefined;
            const cme = isPlainObject(props.claimsMatchingExpression)
              ? asStr(props.claimsMatchingExpression.value) || undefined
              : asStr(props.claimsMatchingExpression) || undefined;
            const audiences = asStrArray(props.audiences);
            const analysis = analyzeAzureFicExpression(subject, cme, issuer);
            azureFics.push({
              name: asStr(attrs.name) || baseLabel,
              parentIdentityRef: asStr(attrs.parent_id) || baseLabel,
              issuer,
              subject,
              claimsMatchingExpression: cme,
              audiences: audiences.length > 0 ? audiences : ['api://AzureADTokenExchange'],
              isWildcard: analysis.isWildcard,
              isMainOrEnvPinned: analysis.isMainOrEnvPinned,
              sourceFile: res.sourceFile,
              sourceLine: res.sourceLine,
            });
          }
        }
        break;
      }

      // ---- Azure AKS Cluster ----
      case 'azurerm_kubernetes_cluster': {
        const name = asStr(attrs.name) || baseLabel;
        // Support BOTH AzureRM v3+ (`role_based_access_control_enabled`) AND AzureRM v2 (`role_based_access_control { enabled = false }`)
        const v2RbacBlock = res.blocks.role_based_access_control?.[0];
        const rbacEnabled =
          attrs.role_based_access_control_enabled === false
            ? false
            : v2RbacBlock && v2RbacBlock.enabled === false
              ? false
              : true;

        const localAccountDisabled = attrs.local_account_disabled === true;
        const oidcIssuerEnabled = attrs.oidc_issuer_enabled === true;
        const workloadIdentityEnabled = attrs.workload_identity_enabled === true;

        const apiProfile = res.blocks.api_server_access_profile?.[0];
        const ipRanges = asStrArray(
          apiProfile?.authorized_ip_ranges ?? attrs.api_server_authorized_ip_ranges
        );
        const authorizedIpRangesConfigured =
          attrs.private_cluster_enabled === true ||
          (ipRanges.length > 0 && !ipRanges.some((c) => c === '0.0.0.0/0' || c === '::/0'));

        const kubeletBlock = res.blocks.kubelet_identity?.[0];
        const kubeletIdentityRef =
          asStr(kubeletBlock?.user_assigned_identity_id) ||
          asStr(kubeletBlock?.object_id) ||
          `hcl:aks:${baseLabel}:kubelet_oid`;

        aksClusters.push({
          name,
          resourceGroup: asStr(attrs.resource_group_name) || undefined,
          rbacEnabled,
          localAccountDisabled,
          oidcIssuerEnabled,
          workloadIdentityEnabled,
          kubeletIdentityRef,
          authorizedIpRangesConfigured,
          sourceFile: res.sourceFile,
          sourceLine: res.sourceLine,
        });
        break;
      }

      // ---- Azure Key Vault Standalone Access Policy ----
      case 'azurerm_key_vault_access_policy': {
        const kvId = asStr(attrs.key_vault_id);
        const objId = asStr(attrs.object_id);
        const secPerms = asStrArray(attrs.secret_permissions).map((p) => p.toLowerCase());
        const keyPerms = asStrArray(attrs.key_permissions).map((p) => p.toLowerCase());
        const certPerms = asStrArray(attrs.certificate_permissions).map((p) => p.toLowerCase());
        const canRead =
          secPerms.some((p) => p === 'get' || p === 'list' || p === 'all') ||
          keyPerms.some((p) => p === 'decrypt' || p === 'sign' || p === 'unwrapkey' || p === 'all') ||
          certPerms.some((p) => p === 'get' || p === 'list' || p === 'all');
        if (kvId && objId && canRead) {
          const kv = azureKeyVaults.get(kvId);
          if (kv && !azureKeyVaultRbacEnabled[kv.name]) {
            if (!kv.allowedPrincipals.includes(objId)) {
              kv.allowedPrincipals.push(objId);
            }
          } else if (!kv) {
            const shortName = kvId.split(':').pop() || baseLabel;
            const created: CloudDataAssetSpec = {
              id: `data:azkv:${shortName}`,
              provider: 'azure',
              assetType: 'keyvault',
              name: shortName,
              publiclyAccessible: false,
              allowedPrincipals: [objId],
              sensitiveDataHint: true,
              sourceFile: res.sourceFile,
              sourceLine: res.sourceLine,
            };
            azureKeyVaults.set(kvId, created);
          }
        }
        break;
      }

      // ---- Azure Storage Container & Network Rules ----
      case 'azurerm_storage_container': {
        const acctRef = asStr(attrs.storage_account_name) || asStr(attrs.storage_account_id);
        const cName = asStr(attrs.name) || baseLabel;
        const accessType = asStr(attrs.container_access_type).toLowerCase() || 'private';
        const acct = azureStorageAccounts.get(acctRef);
        if (acct) {
          acct.containers.push({
            name: cName,
            accessType,
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          });
        } else if (accessType === 'blob' || accessType === 'container') {
          dataAssets.push({
            id: `data:azblob:${acctRef || 'storage'}/${cName}`,
            provider: 'azure',
            assetType: 'azure-storage',
            name: `${acctRef || 'storage'}/${cName}`,
            publiclyAccessible: true,
            allowedPrincipals: [],
            sensitiveDataHint: true,
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          });
        }
        break;
      }

      case 'azurerm_storage_account_network_rules': {
        const acctRef = asStr(attrs.storage_account_name) || asStr(attrs.storage_account_id);
        const acct = azureStorageAccounts.get(acctRef);
        if (acct && asStr(attrs.default_action).toLowerCase() === 'deny') {
          acct.networkDefaultDeny = true;
        }
        break;
      }

      // ---- AWS IAM Role Policies / Attachments ----
      case 'aws_iam_role_policy': {
        const roleRef = asStr(attrs.role);
        const pj = asStr(attrs.policy);
        if (roleRef && pj) {
          let roleEntry = awsRolesByLabel.get(roleRef);
          if (!roleEntry) {
            const roleName = roleRef.includes('/') ? roleRef.split('/').pop()! : roleRef;
            roleEntry = {
              roleArn: roleRef.startsWith('arn:') ? roleRef : `arn:aws:iam::000000000000:role/${roleName}`,
              roleName,
              policyJsons: [],
              managedPolicyArns: [],
              sourceFile: res.sourceFile,
              sourceLine: res.sourceLine,
            };
            awsRolesByLabel.set(roleRef, roleEntry);
          }
          roleEntry.policyJsons.push(pj);
        }
        break;
      }

      case 'aws_iam_role_policy_attachment': {
        const roleRef = asStr(attrs.role);
        const policyArn = asStr(attrs.policy_arn);
        if (roleRef && policyArn) {
          let roleEntry = awsRolesByLabel.get(roleRef);
          if (!roleEntry) {
            const roleName = roleRef.includes('/') ? roleRef.split('/').pop()! : roleRef;
            roleEntry = {
              roleArn: roleRef.startsWith('arn:') ? roleRef : `arn:aws:iam::000000000000:role/${roleName}`,
              roleName,
              policyJsons: [],
              managedPolicyArns: [],
              sourceFile: res.sourceFile,
              sourceLine: res.sourceLine,
            };
            awsRolesByLabel.set(roleRef, roleEntry);
          }
          const resolvedDoc = awsPolicyDocByArnOrLabel.get(policyArn);
          if (resolvedDoc) {
            roleEntry.policyJsons.push(resolvedDoc);
          } else {
            roleEntry.managedPolicyArns.push(policyArn);
          }
        }
        break;
      }

      // ---- AWS S3 Public Access Block, ACL, Bucket Policy ----
      case 'aws_s3_bucket_public_access_block': {
        const bRef = asStr(attrs.bucket) || baseLabel;
        const allTrue =
          attrs.block_public_acls === true &&
          attrs.block_public_policy === true &&
          attrs.ignore_public_acls === true &&
          attrs.restrict_public_buckets === true;
        const anyExplicitFalse =
          attrs.block_public_acls === false ||
          attrs.block_public_policy === false ||
          attrs.ignore_public_acls === false ||
          attrs.restrict_public_buckets === false;
        let bucket = awsS3Buckets.get(bRef);
        if (bucket) {
          if (allTrue) bucket.publicBlockAll = true;
          else if (anyExplicitFalse && !bucket.acl) bucket.acl = 'public-read';
        } else if (anyExplicitFalse) {
          bucket = {
            name: bRef,
            label: baseLabel,
            acl: 'public-read',
            publicBlockAll: false,
            sensitiveHint: hasSensitiveNameHint(bRef) || true,
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          };
          awsS3Buckets.set(bRef, bucket);
        }
        break;
      }
      case 'aws_s3_bucket_acl': {
        const bRef = asStr(attrs.bucket);
        const bucket = awsS3Buckets.get(bRef);
        if (bucket) bucket.acl = asStr(attrs.acl);
        break;
      }
      case 'aws_s3_bucket_policy': {
        const bRef = asStr(attrs.bucket);
        const bucket = awsS3Buckets.get(bRef);
        if (bucket) bucket.policyJson = asStr(attrs.policy);
        break;
      }
    }
  }

  // =========================================================================
  // PASS C: Post-Link GCP WIF Pools with `principalSet://` Bindings & Finalize Data Assets
  // =========================================================================

  // Link `principalSet://.../workloadIdentityPools/<poolId>/...` bindings onto matching GcpWifProviders
  for (const b of gcpBindings) {
    for (const member of b.members) {
      const poolMatch = /workloadIdentityPools\/([^/\s]+)/i.exec(member);
      if (!poolMatch) continue;
      const poolId = poolMatch[1];
      for (const provider of gcpWifProviders) {
        if (provider.poolId === poolId) {
          if (!provider.allowedPrincipalSets.includes(member)) {
            provider.allowedPrincipalSets.push(member);
          }
          if (b.scope === 'service_account' && !provider.targetServiceAccount) {
            provider.targetServiceAccount = b.scopeId;
          }
        }
      }
    }
  }

  // Re-run joint CEL + principalSet:// analysis now that allowedPrincipalSets are populated!
  for (const provider of gcpWifProviders) {
    const analysis = analyzeGcpWifCondition(
      provider.attributeCondition,
      provider.allowedPrincipalSets,
      provider.issuerKind
    );
    provider.isWildcard = analysis.isWildcard;
    provider.isMainOrEnvPinned = analysis.isMainOrEnvPinned;
  }

  // Deduplicate & push GCP data assets
  const pushedDataIds = new Set<string>(dataAssets.map((d) => d.id));
  const pushUniqueAsset = (asset: CloudDataAssetSpec) => {
    if (pushedDataIds.has(asset.id)) return;
    pushedDataIds.add(asset.id);
    dataAssets.push(asset);
  };

  for (const asset of gcpBucketAssets.values()) pushUniqueAsset(asset);
  for (const asset of gcpDatasetAssets.values()) pushUniqueAsset(asset);
  for (const asset of gcpSecretAssets.values()) pushUniqueAsset(asset);
  for (const asset of azureKeyVaults.values()) pushUniqueAsset(asset);

  // Finalize Azure Storage Accounts + Containers
  const seenAzAccounts = new Set<object>();
  for (const acct of azureStorageAccounts.values()) {
    if (seenAzAccounts.has(acct)) continue;
    seenAzAccounts.add(acct);

    const publicAllowedByAccount =
      !acct.allowPublicExplicitFalse && !acct.publicNetworkDisabled && !acct.networkDefaultDeny;

    if (acct.containers.length > 0) {
      for (const cont of acct.containers) {
        const contPublic =
          publicAllowedByAccount && (cont.accessType === 'blob' || cont.accessType === 'container');
        pushUniqueAsset({
          id: `data:azblob:${acct.name}/${cont.name}`,
          provider: 'azure',
          assetType: 'azure-storage',
          name: `${acct.name}/${cont.name}`,
          publiclyAccessible: contPublic,
          allowedPrincipals: [],
          sensitiveDataHint: acct.sensitiveHint || contPublic || hasSensitiveNameHint(cont.name),
          sourceFile: cont.sourceFile,
          sourceLine: cont.sourceLine,
        });
      }
    } else {
      const acctPublic = acct.allowPublicExplicitTrue && publicAllowedByAccount;
      pushUniqueAsset({
        id: `data:azblob:${acct.name}`,
        provider: 'azure',
        assetType: 'azure-storage',
        name: acct.name,
        publiclyAccessible: acctPublic,
        allowedPrincipals: [],
        sensitiveDataHint: acct.sensitiveHint || acctPublic,
        sourceFile: acct.sourceFile,
        sourceLine: acct.sourceLine,
      });
    }
  }

  // Finalize AWS S3 Buckets
  const seenS3 = new Set<object>();
  for (const b of awsS3Buckets.values()) {
    if (seenS3.has(b)) continue;
    seenS3.add(b);
    let isPublic = false;
    if (!b.publicBlockAll) {
      if (b.acl && /^(?:public-read|public-read-write|authenticated-read)$/i.test(b.acl)) {
        isPublic = true;
      }
      if (!isPublic && b.policyJson) {
        const doc = safeJsonParse(b.policyJson);
        const stmts = doc?.Statement ? (Array.isArray(doc.Statement) ? doc.Statement : [doc.Statement]) : [];
        for (const st of stmts) {
          if (!isPlainObject(st)) continue;
          if (asStr(st.Effect).toLowerCase() !== 'allow') continue;
          const p = st.Principal;
          const isStarPrincipal =
            p === '*' ||
            (isPlainObject(p) && (p.AWS === '*' || (Array.isArray(p.AWS) && p.AWS.includes('*'))));
          if (isStarPrincipal && !st.Condition) {
            isPublic = true;
          }
        }
      }
    }
    pushUniqueAsset({
      id: `data:s3:${b.name}`,
      provider: 'aws',
      assetType: 's3',
      name: b.name,
      publiclyAccessible: isPublic,
      allowedPrincipals: [],
      sensitiveDataHint: b.sensitiveHint || isPublic,
      sourceFile: b.sourceFile,
      sourceLine: b.sourceLine,
    });
  }

  // Deduplicate AWS Extra Policies
  const seenAwsRoles = new Set<string>();
  for (const entry of awsRolesByLabel.values()) {
    if (seenAwsRoles.has(entry.roleArn)) continue;
    seenAwsRoles.add(entry.roleArn);
    awsExtraPolicies.push(entry);
  }

  return {
    gcpBindings,
    gcpWifProviders,
    gkeClusters,
    azureRoleAssignments,
    azureUamis,
    azureFics,
    aksClusters,
    dataAssets,
    awsExtraPolicies,
    diagnostics,
    gcpCustomRoles,
    gcpServiceAccounts,
    azureDirectoryPrincipals,
    azureKeyVaultRbacEnabled,
  };
}
