import type {
  AwsPermissionBoundary,
  AwsPolicyStatement,
  AwsScpPolicy,
  AzureConditionalAccessPolicy,
  CollectorSourceKind,
  GcpDenyPolicy,
  IdpAppMapping,
  IdpGroupRecord,
  IdpUserRecord,
  SourceInput,
} from '@shear/core';
import {
  CollectorTransport,
  CollectorTransportError,
  loadKubeClientConfig,
  paginateWithRetry,
  resolveGcpAccessToken,
  sanitizeFixtureSegment,
  sanitizePayloadForPersistence,
  signAwsV4,
  type AwsCredentials,
  type KubeClientConfig,
  type PaginationCompletionReason,
} from './transport.js';

// ============================================================================
// Shared Types & Helpers
// ============================================================================

export type ProviderCompletionReason =
  | PaginationCompletionReason
  | 'denied'
  | 'timeout';

export interface ProviderTargetResult {
  provider: CollectorSourceKind;
  targetId: string;
  inputs: SourceInput[];
  documentsCollected: number;
  retries: number;
  truncated?: boolean;
  completionReason?: ProviderCompletionReason;
  warnings?: string[];
  deniedEndpoints?: string[];
}

export interface KubernetesCollectOptions {
  contexts?: string[];
  kubeconfigPath?: string;
  inCluster?: boolean;
  namespaces?: string[];
  includeMesh?: boolean;
  includeGitOps?: boolean;
  maxPages?: number;
  signal?: AbortSignal;
}

export interface AwsAccountTarget {
  accountId: string;
  roleArn?: string;
  externalId?: string;
  region?: string;
}

export interface AwsCollectOptions {
  accounts?: AwsAccountTarget[];
  region?: string;
  credentials?: AwsCredentials;
  /** Collect AWS IAM Identity Center (AWS SSO) permission sets when available (default: true). */
  includeIdentityCenter?: boolean;
  maxPages?: number;
  signal?: AbortSignal;
}

export interface AwsIdentityCenterPermissionSetBinding {
  permissionSetName: string;
  permissionSetArn?: string;
  accountId: string;
  principalType: 'GROUP' | 'USER';
  principalIdOrName: string;
  principalId?: string;
  reservedRolePrefix?: string;
  roleArnPattern?: string;
  managedPolicyArns: string[];
  inlinePolicyStatements: AwsPolicyStatement[];
  sourceFile: string;
  sourceLine: number;
}

export interface AwsIdentityCenterOptions {
  accountId: string;
  region: string;
  credentials: AwsCredentials;
  filename?: string;
  maxPages?: number;
  signal?: AbortSignal;
}

export interface AwsIdentityCenterCollectResult {
  inputs: SourceInput[];
  bindings: AwsIdentityCenterPermissionSetBinding[];
  documentsCollected: number;
  retries: number;
  truncated?: boolean;
  completionReason?: ProviderCompletionReason;
  warnings: string[];
  deniedEndpoints: string[];
  coverageStatus: 'complete' | 'complete-empty' | 'partial-denied' | 'error';
}

export interface GcpCollectOptions {
  projects?: string[];
  serviceAccountKeyPath?: string;
  accessToken?: string;
  organizationId?: string;
  maxPages?: number;
  signal?: AbortSignal;
}

export interface AzureCollectOptions {
  subscriptions?: string[];
  tenantId?: string;
  clientId?: string;
  clientSecret?: string;
  armAccessToken?: string;
  graphAccessToken?: string;
  graphBaseUrl?: string;
  maxPages?: number;
  signal?: AbortSignal;
}

export interface GithubCollectOptions {
  org?: string;
  orgs?: string[];
  repos?: string[];
  token?: string;
  apiBaseUrl?: string;
  maxPages?: number;
  signal?: AbortSignal;
}

export interface OktaCollectOptions {
  domain?: string;
  domains?: string[];
  apiToken?: string;
  maxPages?: number;
  signal?: AbortSignal;
}

interface TruncationTracker {
  truncated: boolean;
  completionReason: ProviderCompletionReason;
  warnings: string[];
}

function createTruncationTracker(): TruncationTracker {
  return { truncated: false, completionReason: 'exhausted', warnings: [] };
}

function recordPaginationOutcome(
  tracker: TruncationTracker,
  endpointName: string,
  paged: { truncated: boolean; completionReason: PaginationCompletionReason; pagesFetched: number }
): void {
  if (!paged.truncated) return;
  tracker.truncated = true;
  if (tracker.completionReason === 'exhausted') {
    tracker.completionReason = paged.completionReason;
  }
  tracker.warnings.push(
    `Pagination truncated on ${endpointName} after ${paged.pagesFetched} page(s) (${paged.completionReason}).`
  );
}

const AWS_ACCESS_DENIED_RE =
  /\b(?:AccessDenied(?:Exception)?|UnauthorizedOperation)\b|not authorized to perform/i;

function isAwsAccessDeniedResponse(resp: {
  status: number;
  ok: boolean;
  text?: string;
  data?: Record<string, unknown> | null;
}): boolean {
  if (resp.ok) return false;
  if (resp.status === 403) return true;
  const errFields = [
    resp.text ?? '',
    asStr(resp.data?.__type),
    asStr(resp.data?.Code),
    asStr(resp.data?.code),
    asStr(resp.data?.message),
    asStr(resp.data?.Message),
  ].join(' ');
  return AWS_ACCESS_DENIED_RE.test(errFields);
}

function isAwsAccessDeniedError(err: unknown): err is CollectorTransportError {
  if (!(err instanceof CollectorTransportError)) return false;
  return err.status === 403 || AWS_ACCESS_DENIED_RE.test(err.message);
}

function recordDeniedEndpoint(tracker: TruncationTracker, endpointName: string, remediationHint?: string): void {
  tracker.truncated = true;
  if (tracker.completionReason === 'exhausted' || tracker.completionReason === 'denied') {
    tracker.completionReason = 'denied';
  }
  const msg = remediationHint
    ? `Access denied (HTTP 403 / AccessDenied) collecting ${endpointName}. ${remediationHint}`
    : `Access denied (HTTP 403) collecting ${endpointName}.`;
  if (!tracker.warnings.includes(msg)) {
    tracker.warnings.push(msg);
  }
}

function validateSameOriginPaginationUrl(
  rawNextUrl: string,
  expectedOrigin: string,
  meta: {
    provider: CollectorSourceKind;
    targetId: string;
    endpointKey: string;
    retries: number;
  }
): string {
  let parsed: URL;
  try {
    parsed = new URL(rawNextUrl);
  } catch (err) {
    throw new CollectorTransportError(
      `Invalid pagination next URL returned for ${meta.provider}/${meta.targetId}/${meta.endpointKey}`,
      {
        provider: meta.provider,
        targetId: meta.targetId,
        endpointKey: meta.endpointKey,
        retries: meta.retries,
        code: 'NETWORK_ERROR',
        cause: err,
      }
    );
  }
  if ((parsed.protocol !== 'https:' && parsed.protocol !== 'http:') || parsed.origin !== expectedOrigin) {
    throw new CollectorTransportError(
      `Refusing cross-origin pagination URL (${parsed.origin} !== ${expectedOrigin}) for ${meta.provider}/${meta.targetId}/${meta.endpointKey}`,
      {
        provider: meta.provider,
        targetId: meta.targetId,
        endpointKey: meta.endpointKey,
        retries: meta.retries,
        code: 'NETWORK_ERROR',
      }
    );
  }
  return parsed.toString();
}

function asRec(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
}

function asArr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

function asStr(v: unknown): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return '';
}

function asStrArr(v: unknown): string[] {
  if (Array.isArray(v)) return v.map((x) => asStr(x).trim()).filter(Boolean);
  const s = asStr(v).trim();
  return s ? [s] : [];
}

function tfIdent(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, '_')
    .replace(/^_+|_+$/g, '');
  if (!cleaned) return 'res';
  return /^[0-9]/.test(cleaned) ? `r_${cleaned}` : cleaned;
}

function tfStr(raw: string): string {
  return JSON.stringify(raw);
}

function tfStrList(items: string[]): string {
  return `[${items.map((x) => tfStr(x)).join(', ')}]`;
}

function decodeUriMaybe(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (trimmed.startsWith('%7B') || trimmed.startsWith('%7b') || trimmed.startsWith('%5B')) {
    try {
      return decodeURIComponent(trimmed);
    } catch {
      return trimmed;
    }
  }
  return trimmed;
}

function parseJsonSafe(raw: unknown): unknown {
  if (raw && typeof raw === 'object') return raw;
  if (typeof raw !== 'string') return null;
  const decoded = decodeUriMaybe(raw);
  try {
    return JSON.parse(decoded);
  } catch {
    return null;
  }
}

function extractXmlTag(xml: string, tag: string): string | undefined {
  const re = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, 'i');
  const m = re.exec(xml);
  return m ? decodeXmlEntities(m[1].trim()) : undefined;
}

function extractAllXmlBlocks(xml: string, tag: string): string[] {
  const out: string[] = [];
  const re = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, 'gi');
  let m: RegExpExecArray | null;
  while ((m = re.exec(xml)) !== null) {
    out.push(m[1]);
  }
  return out;
}

function decodeXmlEntities(s: string): string {
  return s
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}

function normalizeAwsPolicyStatements(docRaw: unknown): AwsPolicyStatement[] {
  const doc = asRec(parseJsonSafe(docRaw));
  if (!doc) return [];
  const stmts = Array.isArray(doc.Statement) ? doc.Statement : doc.Statement ? [doc.Statement] : [];
  const out: AwsPolicyStatement[] = [];
  for (const s of stmts) {
    const sr = asRec(s);
    if (!sr) continue;
    const effect: 'Allow' | 'Deny' = String(sr.Effect ?? 'Allow').toLowerCase() === 'deny' ? 'Deny' : 'Allow';
    const actions = asStrArr(sr.Action ?? sr.NotAction);
    const resources = asStrArr(sr.Resource ?? sr.NotResource ?? '*');
    let conditions: Record<string, Record<string, string | string[]>> | undefined;
    const condRec = asRec(sr.Condition);
    if (condRec) {
      conditions = {};
      for (const [op, opVal] of Object.entries(condRec)) {
        const inner = asRec(opVal);
        if (!inner) continue;
        conditions[op] = {};
        for (const [ck, cv] of Object.entries(inner)) {
          conditions[op][ck] = Array.isArray(cv) ? cv.map(String) : String(cv);
        }
      }
    }
    if (actions.length > 0) {
      out.push({
        effect,
        actions,
        resources: resources.length > 0 ? resources : ['*'],
        ...(conditions ? { conditions } : {}),
      });
    }
  }
  return out;
}

// ============================================================================
// 1. Kubernetes Live Collector (Core + RBAC + Networking + Istio + Cilium + GitOps)
// ============================================================================

interface K8sEndpointSpec {
  endpointKey: string;
  apiPath: string;
  apiVersion: string;
  kind: string;
  optional: boolean;
  isSingleObject?: boolean;
  redactSecretData?: boolean;
  category: 'core' | 'mesh' | 'gitops';
}

const K8S_ENDPOINTS: readonly K8sEndpointSpec[] = [
  // Core & workloads & RBAC & networking
  { endpointKey: 'namespaces', apiPath: '/api/v1/namespaces', apiVersion: 'v1', kind: 'Namespace', optional: false, category: 'core' },
  { endpointKey: 'serviceaccounts', apiPath: '/api/v1/serviceaccounts', apiVersion: 'v1', kind: 'ServiceAccount', optional: true, category: 'core' },
  { endpointKey: 'pods', apiPath: '/api/v1/pods', apiVersion: 'v1', kind: 'Pod', optional: true, category: 'core' },
  { endpointKey: 'services', apiPath: '/api/v1/services', apiVersion: 'v1', kind: 'Service', optional: true, category: 'core' },
  { endpointKey: 'secrets', apiPath: '/api/v1/secrets', apiVersion: 'v1', kind: 'Secret', optional: true, redactSecretData: true, category: 'core' },
  { endpointKey: 'nodes', apiPath: '/api/v1/nodes', apiVersion: 'v1', kind: 'Node', optional: true, category: 'core' },
  { endpointKey: 'deployments', apiPath: '/apis/apps/v1/deployments', apiVersion: 'apps/v1', kind: 'Deployment', optional: true, category: 'core' },
  { endpointKey: 'daemonsets', apiPath: '/apis/apps/v1/daemonsets', apiVersion: 'apps/v1', kind: 'DaemonSet', optional: true, category: 'core' },
  { endpointKey: 'statefulsets', apiPath: '/apis/apps/v1/statefulsets', apiVersion: 'apps/v1', kind: 'StatefulSet', optional: true, category: 'core' },
  { endpointKey: 'jobs', apiPath: '/apis/batch/v1/jobs', apiVersion: 'batch/v1', kind: 'Job', optional: true, category: 'core' },
  { endpointKey: 'cronjobs', apiPath: '/apis/batch/v1/cronjobs', apiVersion: 'batch/v1', kind: 'CronJob', optional: true, category: 'core' },
  { endpointKey: 'roles', apiPath: '/apis/rbac.authorization.k8s.io/v1/roles', apiVersion: 'rbac.authorization.k8s.io/v1', kind: 'Role', optional: true, category: 'core' },
  { endpointKey: 'rolebindings', apiPath: '/apis/rbac.authorization.k8s.io/v1/rolebindings', apiVersion: 'rbac.authorization.k8s.io/v1', kind: 'RoleBinding', optional: true, category: 'core' },
  { endpointKey: 'clusterroles', apiPath: '/apis/rbac.authorization.k8s.io/v1/clusterroles', apiVersion: 'rbac.authorization.k8s.io/v1', kind: 'ClusterRole', optional: true, category: 'core' },
  { endpointKey: 'clusterrolebindings', apiPath: '/apis/rbac.authorization.k8s.io/v1/clusterrolebindings', apiVersion: 'rbac.authorization.k8s.io/v1', kind: 'ClusterRoleBinding', optional: true, category: 'core' },
  { endpointKey: 'ingresses', apiPath: '/apis/networking.k8s.io/v1/ingresses', apiVersion: 'networking.k8s.io/v1', kind: 'Ingress', optional: true, category: 'core' },
  { endpointKey: 'networkpolicies', apiPath: '/apis/networking.k8s.io/v1/networkpolicies', apiVersion: 'networking.k8s.io/v1', kind: 'NetworkPolicy', optional: true, category: 'core' },
  { endpointKey: 'gateways', apiPath: '/apis/gateway.networking.k8s.io/v1/gateways', apiVersion: 'gateway.networking.k8s.io/v1', kind: 'Gateway', optional: true, category: 'core' },
  { endpointKey: 'httproutes', apiPath: '/apis/gateway.networking.k8s.io/v1/httproutes', apiVersion: 'gateway.networking.k8s.io/v1', kind: 'HTTPRoute', optional: true, category: 'core' },
  // Service Mesh (Istio & Cilium)
  { endpointKey: 'istio-gateways', apiPath: '/apis/networking.istio.io/v1beta1/gateways', apiVersion: 'networking.istio.io/v1beta1', kind: 'Gateway', optional: true, category: 'mesh' },
  { endpointKey: 'istio-virtualservices', apiPath: '/apis/networking.istio.io/v1beta1/virtualservices', apiVersion: 'networking.istio.io/v1beta1', kind: 'VirtualService', optional: true, category: 'mesh' },
  { endpointKey: 'istio-authorizationpolicies', apiPath: '/apis/security.istio.io/v1beta1/authorizationpolicies', apiVersion: 'security.istio.io/v1beta1', kind: 'AuthorizationPolicy', optional: true, category: 'mesh' },
  { endpointKey: 'istio-peerauthentications', apiPath: '/apis/security.istio.io/v1beta1/peerauthentications', apiVersion: 'security.istio.io/v1beta1', kind: 'PeerAuthentication', optional: true, category: 'mesh' },
  { endpointKey: 'cilium-networkpolicies', apiPath: '/apis/cilium.io/v2/ciliumnetworkpolicies', apiVersion: 'cilium.io/v2', kind: 'CiliumNetworkPolicy', optional: true, category: 'mesh' },
  { endpointKey: 'cilium-clusterwide-networkpolicies', apiPath: '/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies', apiVersion: 'cilium.io/v2', kind: 'CiliumClusterwideNetworkPolicy', optional: true, category: 'mesh' },
  // GitOps (Argo CD & Flux)
  { endpointKey: 'argocd-applications', apiPath: '/apis/argoproj.io/v1alpha1/applications', apiVersion: 'argoproj.io/v1alpha1', kind: 'Application', optional: true, category: 'gitops' },
  { endpointKey: 'argocd-applicationsets', apiPath: '/apis/argoproj.io/v1alpha1/applicationsets', apiVersion: 'argoproj.io/v1alpha1', kind: 'ApplicationSet', optional: true, category: 'gitops' },
  { endpointKey: 'argocd-appprojects', apiPath: '/apis/argoproj.io/v1alpha1/appprojects', apiVersion: 'argoproj.io/v1alpha1', kind: 'AppProject', optional: true, category: 'gitops' },
  { endpointKey: 'argocd-cm', apiPath: '/api/v1/namespaces/argocd/configmaps/argocd-cm', apiVersion: 'v1', kind: 'ConfigMap', optional: true, isSingleObject: true, category: 'gitops' },
  { endpointKey: 'argocd-rbac-cm', apiPath: '/api/v1/namespaces/argocd/configmaps/argocd-rbac-cm', apiVersion: 'v1', kind: 'ConfigMap', optional: true, isSingleObject: true, category: 'gitops' },
  { endpointKey: 'flux-gitrepositories', apiPath: '/apis/source.toolkit.fluxcd.io/v1/gitrepositories', apiVersion: 'source.toolkit.fluxcd.io/v1', kind: 'GitRepository', optional: true, category: 'gitops' },
  { endpointKey: 'flux-ocirepositories', apiPath: '/apis/source.toolkit.fluxcd.io/v1beta2/ocirepositories', apiVersion: 'source.toolkit.fluxcd.io/v1beta2', kind: 'OCIRepository', optional: true, category: 'gitops' },
  { endpointKey: 'flux-kustomizations', apiPath: '/apis/kustomize.toolkit.fluxcd.io/v1/kustomizations', apiVersion: 'kustomize.toolkit.fluxcd.io/v1', kind: 'Kustomization', optional: true, category: 'gitops' },
  { endpointKey: 'flux-helmreleases', apiPath: '/apis/helm.toolkit.fluxcd.io/v2/helmreleases', apiVersion: 'helm.toolkit.fluxcd.io/v2', kind: 'HelmRelease', optional: true, category: 'gitops' },
];

function redactSecretItem(item: Record<string, unknown>): Record<string, unknown> {
  const sanitized = sanitizePayloadForPersistence(item, {
    provider: 'k8s',
    endpointKey: 'secrets',
    apiPath: '/api/v1/secrets',
    sensitiveMetadataOnly: true,
  });
  return asRec(sanitized) ?? { apiVersion: 'v1', kind: 'Secret' };
}

export async function collectKubernetesContext(
  transport: CollectorTransport,
  contextName: string,
  opts: KubernetesCollectOptions = {}
): Promise<ProviderTargetResult> {
  let kubeConfig: KubeClientConfig | undefined;
  if (transport.mode === 'live') {
    kubeConfig = loadKubeClientConfig({
      kubeconfigPath: opts.kubeconfigPath,
      context: contextName === 'default' ? undefined : contextName,
      inCluster: opts.inCluster,
    });
  }

  const resolvedContext = kubeConfig?.contextName ?? contextName;
  const includeMesh = opts.includeMesh !== false;
  const includeGitOps = opts.includeGitOps !== false;
  const nsFilter =
    opts.namespaces && opts.namespaces.length > 0 ? new Set(opts.namespaces) : null;

  const items: Array<Record<string, unknown>> = [];
  const tracker = createTruncationTracker();
  let retries = 0;

  for (const ep of K8S_ENDPOINTS) {
    if (ep.category === 'mesh' && !includeMesh) continue;
    if (ep.category === 'gitops' && !includeGitOps) continue;

    const paged = await paginateWithRetry<Record<string, unknown>, string>({
      baseEndpointKey: ep.endpointKey,
      maxPages: ep.isSingleObject ? 1 : (opts.maxPages ?? 50),
      signal: opts.signal,
      fetchPage: async ({ cursor, endpointKey }) => {
        const sep = ep.apiPath.includes('?') ? '&' : '?';
        const pagedPath = ep.isSingleObject
          ? ep.apiPath
          : `${ep.apiPath}${sep}limit=500${cursor ? `&continue=${encodeURIComponent(cursor)}` : ''}`;

        const resp = await transport.requestK8s<Record<string, unknown>>({
          targetId: contextName,
          endpointKey,
          apiPath: pagedPath,
          kubeConfig,
          optional: ep.optional,
          sensitiveMetadataOnly: ep.redactSecretData === true,
          signal: opts.signal,
          responseFormat: 'json',
        });

        if (!resp.ok || !resp.data) {
          return { items: [], nextCursor: null, retries: resp.retries };
        }
        const body = resp.data;

        if (ep.isSingleObject) {
          const normalized: Record<string, unknown> = {
            apiVersion: asStr(body.apiVersion) || ep.apiVersion,
            kind: asStr(body.kind) || ep.kind,
            ...body,
          };
          return { items: [normalized], nextCursor: null, retries: resp.retries };
        }

        const pageItems: Array<Record<string, unknown>> = [];
        for (const raw of asArr(body.items)) {
          const rec = asRec(raw);
          if (!rec) continue;
          const meta = asRec(rec.metadata);
          const itemNs = asStr(meta?.namespace);
          if (nsFilter && itemNs && !nsFilter.has(itemNs)) continue;
          const base: Record<string, unknown> = {
            apiVersion: asStr(rec.apiVersion) || ep.apiVersion,
            kind: asStr(rec.kind) || ep.kind,
            ...rec,
          };
          pageItems.push(ep.redactSecretData ? redactSecretItem(base) : base);
        }

        const listMeta = asRec(body.metadata);
        const nextContinue = asStr(listMeta?.continue);
        return {
          items: pageItems,
          nextCursor: nextContinue || null,
          retries: resp.retries,
        };
      },
    });

    retries += paged.retries;
    recordPaginationOutcome(tracker, `k8s/${ep.endpointKey}`, paged);
    items.push(...paged.items);
  }

  const safeCtx = sanitizeFixtureSegment(resolvedContext);
  const input: SourceInput = {
    filename: `k8s-${safeCtx}.json`,
    content: JSON.stringify(
      {
        apiVersion: 'v1',
        kind: 'List',
        metadata: { annotations: { 'kubecut.io/context': resolvedContext } },
        items,
      },
      null,
      2
    ),
  };

  return {
    provider: 'k8s',
    targetId: contextName,
    inputs: [input],
    documentsCollected: items.length,
    retries,
    truncated: tracker.truncated,
    completionReason: tracker.completionReason,
    ...(tracker.warnings.length > 0 ? { warnings: tracker.warnings } : {}),
  };
}

export async function collectKubernetesLive(
  transport: CollectorTransport,
  opts: KubernetesCollectOptions = {}
): Promise<SourceInput[]> {
  const contexts = opts.contexts && opts.contexts.length > 0 ? opts.contexts : ['default'];
  const allInputs: SourceInput[] = [];
  for (const ctx of contexts) {
    const res = await collectKubernetesContext(transport, ctx, opts);
    allInputs.push(...res.inputs);
  }
  return allInputs;
}

// ============================================================================
// 2. AWS Live Collector (SigV4 + Multi-Account STS + IAM + SCP + EKS + S3)
// ============================================================================

function resolveBaseAwsCredentials(transport: CollectorTransport, opts: AwsCollectOptions): AwsCredentials {
  if (opts.credentials) return opts.credentials;
  const envKey = process.env.AWS_ACCESS_KEY_ID;
  const envSec = process.env.AWS_SECRET_ACCESS_KEY;
  if (envKey && envSec) {
    return {
      accessKeyId: envKey,
      secretAccessKey: envSec,
      sessionToken: process.env.AWS_SESSION_TOKEN,
    };
  }
  if (transport.mode === 'replay') {
    return {
      accessKeyId: 'REPLAY_PLACEHOLDER_KEY_ID',
      secretAccessKey: 'replay-placeholder-not-used-on-network',
    };
  }
  throw new Error(
    'AWS credentials not found. Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (or provide replay fixtures).'
  );
}

function parseAwsAuthDetailsXml(xml: string): {
  RoleDetailList: Array<Record<string, unknown>>;
  Policies: Array<Record<string, unknown>>;
  IsTruncated: boolean;
  Marker?: string;
} {
  const RoleDetailList: Array<Record<string, unknown>> = [];
  const Policies: Array<Record<string, unknown>> = [];

  const roleSection = extractXmlTag(xml, 'RoleDetailList') ?? '';
  for (const member of extractAllXmlBlocks(roleSection, 'member')) {
    const RoleName = extractXmlTag(member, 'RoleName');
    if (!RoleName) continue;
    const Arn = extractXmlTag(member, 'Arn');
    const AssumeRolePolicyDocument = decodeUriMaybe(extractXmlTag(member, 'AssumeRolePolicyDocument') ?? '');

    const RolePolicyList: Array<Record<string, unknown>> = [];
    const inlineSec = extractXmlTag(member, 'RolePolicyList') ?? '';
    for (const ip of extractAllXmlBlocks(inlineSec, 'member')) {
      const PolicyName = extractXmlTag(ip, 'PolicyName');
      const PolicyDocument = decodeUriMaybe(extractXmlTag(ip, 'PolicyDocument') ?? '');
      if (PolicyName && PolicyDocument) {
        RolePolicyList.push({ PolicyName, PolicyDocument });
      }
    }

    const AttachedManagedPolicies: Array<Record<string, unknown>> = [];
    const attSec = extractXmlTag(member, 'AttachedManagedPolicies') ?? '';
    for (const ap of extractAllXmlBlocks(attSec, 'member')) {
      const PolicyArn = extractXmlTag(ap, 'PolicyArn');
      const PolicyName = extractXmlTag(ap, 'PolicyName');
      if (PolicyArn) AttachedManagedPolicies.push({ PolicyArn, PolicyName });
    }

    const pbBlock = extractXmlTag(member, 'PermissionsBoundary');
    const pbArn = pbBlock ? extractXmlTag(pbBlock, 'PermissionsBoundaryArn') : undefined;
    const pbType = pbBlock ? extractXmlTag(pbBlock, 'PermissionsBoundaryType') : undefined;

    RoleDetailList.push({
      RoleName,
      ...(Arn ? { Arn } : {}),
      ...(AssumeRolePolicyDocument ? { AssumeRolePolicyDocument } : {}),
      RolePolicyList,
      AttachedManagedPolicies,
      ...(pbArn
        ? {
            PermissionsBoundary: {
              PermissionsBoundaryType: pbType || 'Policy',
              PermissionsBoundaryArn: pbArn,
            },
          }
        : {}),
    });
  }

  const polSection = extractXmlTag(xml, 'Policies') ?? '';
  for (const pm of extractAllXmlBlocks(polSection, 'member')) {
    const Arn = extractXmlTag(pm, 'Arn');
    const PolicyName = extractXmlTag(pm, 'PolicyName');
    if (!Arn) continue;
    const PolicyVersionList: Array<Record<string, unknown>> = [];
    const pvSec = extractXmlTag(pm, 'PolicyVersionList') ?? '';
    for (const pv of extractAllXmlBlocks(pvSec, 'member')) {
      const Document = decodeUriMaybe(extractXmlTag(pv, 'Document') ?? '');
      const IsDefaultVersion = extractXmlTag(pv, 'IsDefaultVersion') === 'true';
      const VersionId = extractXmlTag(pv, 'VersionId');
      if (Document) {
        PolicyVersionList.push({ Document, IsDefaultVersion, VersionId });
      }
    }
    Policies.push({ PolicyName, Arn, PolicyVersionList });
  }

  return {
    RoleDetailList,
    Policies,
    IsTruncated: extractXmlTag(xml, 'IsTruncated') === 'true',
    Marker: extractXmlTag(xml, 'Marker'),
  };
}

function parseS3ListBucketsXml(xml: string): string[] {
  const names: string[] = [];
  for (const b of extractAllXmlBlocks(xml, 'Bucket')) {
    const name = extractXmlTag(b, 'Name');
    if (name) names.push(name);
  }
  return names;
}

/**
 * Read-only AWS IAM Identity Center (AWS SSO) collector.
 * Lists SSO instances (`sso-admin:ListInstances`), permission sets (`ListPermissionSets`,
 * `DescribePermissionSet`, `ListManagedPoliciesInPermissionSet`, `GetInlinePolicyForPermissionSet`),
 * and account assignments (`ListAccountAssignments`), emitting canonical
 * `aws-sso-permission-sets.json` (`kind: 'AWSIdentityCenterPermissionSets'`) so `@shear/core`'s
 * `idpParser` + `idpCompiler` bridge Okta/Entra SSO groups to `AWSReservedSSO_*` IAM roles.
 * Gracefully returns empty results if the target account does not use IAM Identity Center.
 */
export async function collectAwsIdentityCenter(
  transport: CollectorTransport,
  opts: AwsIdentityCenterOptions
): Promise<AwsIdentityCenterCollectResult> {
  const region = opts.region || 'us-east-1';
  const targetId = opts.accountId;
  const filename = opts.filename || 'aws-sso-permission-sets.json';
  const ssoUrl = `https://sso.${region}.amazonaws.com/`;
  const tracker = createTruncationTracker();
  const deniedEndpoints: string[] = [];
  let retries = 0;

  const markSsoDenied = (action: string): void => {
    const operation = `sso:${action}`;
    if (!deniedEndpoints.includes(operation)) {
      deniedEndpoints.push(operation);
    }
    recordDeniedEndpoint(
      tracker,
      operation,
      `Grant read-only IAM permission "${operation}" on AWS account ${targetId} (see examples/readonly-collectors/aws/main.tf).`
    );
  };

  const callSsoAdmin = async (
    action: string,
    endpointKey: string,
    payload: Record<string, unknown>,
    optional = true
  ) => {
    const body = JSON.stringify(payload);
    const signed = signAwsV4({
      method: 'POST',
      url: ssoUrl,
      region,
      service: 'sso',
      credentials: opts.credentials,
      headers: {
        'Content-Type': 'application/x-amz-json-1.1',
        'X-Amz-Target': `SWBExternalService.${action}`,
      },
      body,
    });
    try {
      const resp = await transport.request<Record<string, unknown>>({
        provider: 'aws',
        targetId,
        endpointKey,
        url: ssoUrl,
        method: 'POST',
        headers: signed.headers,
        body,
        optional,
        signal: opts.signal,
        responseFormat: 'json',
      });
      if (!resp.ok && isAwsAccessDeniedResponse(resp)) {
        markSsoDenied(action);
      }
      return resp;
    } catch (err) {
      if (isAwsAccessDeniedError(err)) {
        markSsoDenied(action);
        return {
          status: err.status ?? 403,
          ok: false,
          headers: {},
          text: err.message,
          data: null,
          retries: err.retries,
          fromReplay: false,
        };
      }
      throw err;
    }
  };

  interface SsoInstanceSummary {
    instanceArn: string;
    identityStoreId?: string;
    name?: string;
  }

  let instances: SsoInstanceSummary[] = [];
  try {
    const instPaged = await paginateWithRetry<SsoInstanceSummary, string>({
      baseEndpointKey: 'sso-list-instances',
      maxPages: opts.maxPages ?? 20,
      signal: opts.signal,
      fetchPage: async ({ cursor, endpointKey }) => {
        const resp = await callSsoAdmin(
          'ListInstances',
          endpointKey,
          cursor ? { MaxResults: 100, NextToken: cursor } : { MaxResults: 100 },
          true
        );
        if (!resp.ok || !resp.data) {
          return { items: [], nextCursor: null, retries: resp.retries };
        }
        const pageItems: SsoInstanceSummary[] = [];
        for (const raw of asArr(resp.data.Instances)) {
          const rec = asRec(raw);
          const instanceArn = asStr(rec?.InstanceArn);
          if (!instanceArn) continue;
          const identityStoreId = asStr(rec?.IdentityStoreId) || undefined;
          const name = asStr(rec?.Name) || undefined;
          pageItems.push({
            instanceArn,
            ...(identityStoreId ? { identityStoreId } : {}),
            ...(name ? { name } : {}),
          });
        }
        return {
          items: pageItems,
          nextCursor: asStr(resp.data.NextToken) || null,
          retries: resp.retries,
        };
      },
    });
    retries += instPaged.retries;
    recordPaginationOutcome(tracker, 'aws/sso-list-instances', instPaged);
    instances = instPaged.items;
  } catch (err) {
    if (isAwsAccessDeniedError(err)) {
      markSsoDenied('ListInstances');
      return {
        inputs: [],
        bindings: [],
        documentsCollected: 0,
        retries: retries + err.retries,
        truncated: true,
        completionReason: 'denied',
        warnings: [...tracker.warnings],
        deniedEndpoints: [...deniedEndpoints],
        coverageStatus: 'partial-denied',
      };
    }
    // Gracefully treat non-AccessDenied ValidationException / 404 as Identity Center not enabled
    if (err instanceof CollectorTransportError && (err.status === 400 || err.status === 404)) {
      return {
        inputs: [],
        bindings: [],
        documentsCollected: 0,
        retries: retries + err.retries,
        truncated: false,
        completionReason: 'exhausted',
        warnings: [...tracker.warnings],
        deniedEndpoints: [],
        coverageStatus: 'complete-empty',
      };
    }
    throw err;
  }

  if (instances.length === 0) {
    const coverageStatus = deniedEndpoints.length > 0 ? 'partial-denied' : 'complete-empty';
    return {
      inputs: [],
      bindings: [],
      documentsCollected: 0,
      retries,
      truncated: tracker.truncated,
      completionReason: tracker.completionReason,
      warnings: [...tracker.warnings],
      deniedEndpoints: [...deniedEndpoints],
      coverageStatus,
    };
  }

  const bindings: AwsIdentityCenterPermissionSetBinding[] = [];

  for (let instIdx = 0; instIdx < instances.length; instIdx++) {
    const instance = instances[instIdx];
    const instKeyPrefix = instances.length > 1 ? `sso-i${instIdx}` : 'sso';

    const psPaged = await paginateWithRetry<string, string>({
      baseEndpointKey: `${instKeyPrefix}-list-permission-sets`,
      maxPages: opts.maxPages ?? 50,
      signal: opts.signal,
      fetchPage: async ({ cursor, endpointKey }) => {
        const resp = await callSsoAdmin(
          'ListPermissionSets',
          endpointKey,
          {
            InstanceArn: instance.instanceArn,
            MaxResults: 100,
            ...(cursor ? { NextToken: cursor } : {}),
          },
          true
        );
        if (!resp.ok || !resp.data) {
          return { items: [], nextCursor: null, retries: resp.retries };
        }
        const arns = asStrArr(resp.data.PermissionSets);
        return {
          items: arns,
          nextCursor: asStr(resp.data.NextToken) || null,
          retries: resp.retries,
        };
      },
    });
    retries += psPaged.retries;
    recordPaginationOutcome(tracker, 'aws/sso-list-permission-sets', psPaged);

    for (const psArn of psPaged.items) {
      const psShortId = sanitizeFixtureSegment(psArn.split('/').pop() || psArn);

      // 1. DescribePermissionSet
      const descResp = await callSsoAdmin(
        'DescribePermissionSet',
        `${instKeyPrefix}-describe-ps-${psShortId}`,
        {
          InstanceArn: instance.instanceArn,
          PermissionSetArn: psArn,
        },
        true
      );
      retries += descResp.retries;
      const psObj = asRec(descResp.data?.PermissionSet);
      const permissionSetName = asStr(psObj?.Name) || psShortId;

      // 2. ListManagedPoliciesInPermissionSet (paginated)
      const managedPaged = await paginateWithRetry<string, string>({
        baseEndpointKey: `${instKeyPrefix}-ps-managed-${psShortId}`,
        maxPages: opts.maxPages ?? 20,
        signal: opts.signal,
        fetchPage: async ({ cursor, endpointKey }) => {
          const resp = await callSsoAdmin(
            'ListManagedPoliciesInPermissionSet',
            endpointKey,
            {
              InstanceArn: instance.instanceArn,
              PermissionSetArn: psArn,
              MaxResults: 100,
              ...(cursor ? { NextToken: cursor } : {}),
            },
            true
          );
          if (!resp.ok || !resp.data) {
            return { items: [], nextCursor: null, retries: resp.retries };
          }
          const pageArns = asArr(resp.data.AttachedManagedPolicies)
            .map((p) => (typeof p === 'string' ? p : asStr(asRec(p)?.Arn)))
            .filter(Boolean);
          return {
            items: pageArns,
            nextCursor: asStr(resp.data.NextToken) || null,
            retries: resp.retries,
          };
        },
      });
      retries += managedPaged.retries;
      recordPaginationOutcome(tracker, `aws/sso-ps-managed-${psShortId}`, managedPaged);
      const managedPolicyArns = [...new Set(managedPaged.items)];

      // 3. GetInlinePolicyForPermissionSet
      const inlineResp = await callSsoAdmin(
        'GetInlinePolicyForPermissionSet',
        `${instKeyPrefix}-ps-inline-${psShortId}`,
        {
          InstanceArn: instance.instanceArn,
          PermissionSetArn: psArn,
        },
        true
      );
      retries += inlineResp.retries;
      const inlinePolicyStatements =
        inlineResp.ok && inlineResp.data?.InlinePolicy
          ? normalizeAwsPolicyStatements(inlineResp.data.InlinePolicy)
          : [];

      // 4. ListAccountAssignments (paginated)
      const assignPaged = await paginateWithRetry<Record<string, unknown>, string>({
        baseEndpointKey: `${instKeyPrefix}-ps-assignments-${psShortId}`,
        maxPages: opts.maxPages ?? 50,
        signal: opts.signal,
        fetchPage: async ({ cursor, endpointKey }) => {
          const resp = await callSsoAdmin(
            'ListAccountAssignments',
            endpointKey,
            {
              InstanceArn: instance.instanceArn,
              AccountId: targetId,
              PermissionSetArn: psArn,
              MaxResults: 100,
              ...(cursor ? { NextToken: cursor } : {}),
            },
            true
          );
          if (!resp.ok || !resp.data) {
            return { items: [], nextCursor: null, retries: resp.retries };
          }
          const pageItems = asArr(resp.data.AccountAssignments)
            .map((a) => asRec(a))
            .filter((a): a is Record<string, unknown> => Boolean(a));
          return {
            items: pageItems,
            nextCursor: asStr(resp.data.NextToken) || null,
            retries: resp.retries,
          };
        },
      });
      retries += assignPaged.retries;
      recordPaginationOutcome(tracker, `aws/sso-ps-assignments-${psShortId}`, assignPaged);

      for (const assignment of assignPaged.items) {
        const principalId = asStr(assignment.PrincipalId);
        const principalDisplayName = asStr(assignment.PrincipalDisplayName ?? assignment.PrincipalName);
        const principalIdOrName = principalDisplayName || principalId;
        if (!principalIdOrName) continue;
        const assignmentAccountId = asStr(assignment.AccountId) || targetId;
        const rawType = asStr(assignment.PrincipalType).toUpperCase();
        const principalType: 'GROUP' | 'USER' = rawType === 'USER' ? 'USER' : 'GROUP';

        bindings.push({
          permissionSetName,
          permissionSetArn: psArn,
          accountId: assignmentAccountId,
          principalType,
          principalIdOrName,
          ...(principalId ? { principalId } : {}),
          reservedRolePrefix: `AWSReservedSSO_${permissionSetName}_`,
          roleArnPattern: `arn:aws:iam::${assignmentAccountId}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_${permissionSetName}_*`,
          managedPolicyArns,
          inlinePolicyStatements,
          sourceFile: filename,
          sourceLine: 1,
        });
      }
    }
  }

  if (bindings.length === 0) {
    const coverageStatus = deniedEndpoints.length > 0 ? 'partial-denied' : 'complete-empty';
    return {
      inputs: [],
      bindings: [],
      documentsCollected: 0,
      retries,
      truncated: tracker.truncated,
      completionReason: tracker.completionReason,
      warnings: [...tracker.warnings],
      deniedEndpoints: [...deniedEndpoints],
      coverageStatus,
    };
  }

  const input: SourceInput = {
    filename,
    content: JSON.stringify(
      {
        kind: 'AWSIdentityCenterPermissionSets',
        accountId: targetId,
        region,
        instances,
        permissionSets: bindings,
        awsSsoPermissionSets: bindings,
      },
      null,
      2
    ),
  };

  return {
    inputs: [input],
    bindings,
    documentsCollected: bindings.length,
    retries,
    truncated: tracker.truncated,
    completionReason: tracker.completionReason,
    warnings: [...tracker.warnings],
    deniedEndpoints: [...deniedEndpoints],
    coverageStatus: deniedEndpoints.length > 0 ? 'partial-denied' : 'complete',
  };
}

export async function collectAwsAccount(
  transport: CollectorTransport,
  account: AwsAccountTarget,
  opts: AwsCollectOptions = {}
): Promise<ProviderTargetResult> {
  const region = account.region ?? opts.region ?? process.env.AWS_REGION ?? 'us-east-1';
  const targetId = account.accountId;
  const safeAcc = sanitizeFixtureSegment(targetId);
  let creds = resolveBaseAwsCredentials(transport, opts);
  const tracker = createTruncationTracker();
  const deniedEndpoints: string[] = [];
  let retries = 0;

  const markAwsDenied = (operation: string): void => {
    if (!deniedEndpoints.includes(operation)) {
      deniedEndpoints.push(operation);
    }
    recordDeniedEndpoint(
      tracker,
      operation,
      `Grant read-only IAM permission "${operation}" on AWS account ${targetId} (see examples/readonly-collectors/aws/main.tf).`
    );
  };

  // Step 1: Optional STS AssumeRole with ExternalId for multi-account fan-out
  if (account.roleArn) {
    const stsParams = new URLSearchParams({
      Action: 'AssumeRole',
      Version: '2011-06-15',
      RoleArn: account.roleArn,
      RoleSessionName: `kubecut-readonly-${safeAcc.slice(0, 24)}`,
    });
    if (account.externalId) {
      stsParams.set('ExternalId', account.externalId);
    }
    const stsUrl = `https://sts.${region}.amazonaws.com/`;
    const stsBody = stsParams.toString();
    const signedSts = signAwsV4({
      method: 'POST',
      url: stsUrl,
      region,
      service: 'sts',
      credentials: creds,
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8',
        Accept: 'application/json',
      },
      body: stsBody,
    });
    const stsResp = await transport.request<Record<string, unknown>>({
      provider: 'aws',
      targetId,
      endpointKey: 'sts-assume-role',
      url: stsUrl,
      method: 'POST',
      headers: signedSts.headers,
      body: stsBody,
      signal: opts.signal,
    });
    retries += stsResp.retries;
    const jsonCreds = asRec(
      asRec(asRec(stsResp.data?.AssumeRoleResponse)?.AssumeRoleResult)?.Credentials ??
        stsResp.data?.Credentials
    );
    const accessKeyId = asStr(jsonCreds?.AccessKeyId) || extractXmlTag(stsResp.text, 'AccessKeyId') || '';
    const secretAccessKey =
      asStr(jsonCreds?.SecretAccessKey) || extractXmlTag(stsResp.text, 'SecretAccessKey') || '';
    const sessionToken = asStr(jsonCreds?.SessionToken) || extractXmlTag(stsResp.text, 'SessionToken');
    if (accessKeyId && secretAccessKey) {
      creds = { accessKeyId, secretAccessKey, sessionToken };
    }
  }

  const inputs: SourceInput[] = [];
  let documentsCollected = 0;

  // Step 2: iam:GetAccountAuthorizationDetails (mid-pagination retry-safe; captures Roles + Policies + PermissionsBoundary)
  interface AwsIamPageChunk {
    roles: Array<Record<string, unknown>>;
    policies: Array<Record<string, unknown>>;
  }
  const iamPaged = await paginateWithRetry<AwsIamPageChunk, string>({
    baseEndpointKey: 'iam-auth-details',
    maxPages: opts.maxPages ?? 50,
    signal: opts.signal,
    fetchPage: async ({ cursor, endpointKey }) => {
      const bodyParams = new URLSearchParams({
        Action: 'GetAccountAuthorizationDetails',
        Version: '2010-05-08',
        MaxItems: '100',
      });
      if (cursor) bodyParams.set('Marker', cursor);
      const body = bodyParams.toString();
      const iamUrl = 'https://iam.amazonaws.com/';
      const signed = signAwsV4({
        method: 'POST',
        url: iamUrl,
        region: 'us-east-1',
        service: 'iam',
        credentials: creds,
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8',
        },
        body,
      });
      const resp = await transport.request<Record<string, unknown>>({
        provider: 'aws',
        targetId,
        endpointKey,
        url: iamUrl,
        method: 'POST',
        headers: signed.headers,
        body,
        signal: opts.signal,
      });

      const pageRoles: Array<Record<string, unknown>> = [];
      const pagePolicies: Array<Record<string, unknown>> = [];
      let nextMarker = '';

      if (resp.data && (Array.isArray(resp.data.RoleDetailList) || Array.isArray(resp.data.Policies))) {
        for (const r of asArr(resp.data.RoleDetailList)) {
          const rr = asRec(r);
          if (rr) pageRoles.push(rr);
        }
        for (const p of asArr(resp.data.Policies)) {
          const pr = asRec(p);
          if (pr) pagePolicies.push(pr);
        }
        nextMarker = resp.data.IsTruncated === true ? asStr(resp.data.Marker) : '';
      } else if (resp.text.includes('<GetAccountAuthorizationDetailsResponse')) {
        const parsedXml = parseAwsAuthDetailsXml(resp.text);
        pageRoles.push(...parsedXml.RoleDetailList);
        pagePolicies.push(...parsedXml.Policies);
        nextMarker = parsedXml.IsTruncated ? parsedXml.Marker ?? '' : '';
      } else {
        throw new CollectorTransportError(
          `Unexpected IAM GetAccountAuthorizationDetails payload for aws/${targetId}/${endpointKey}`,
          {
            provider: 'aws',
            targetId,
            endpointKey,
            retries: resp.retries,
            status: resp.status,
            code: 'INVALID_JSON',
          }
        );
      }

      return {
        items: [{ roles: pageRoles, policies: pagePolicies }],
        nextCursor: nextMarker || null,
        retries: resp.retries,
      };
    },
  });
  retries += iamPaged.retries;
  recordPaginationOutcome(tracker, 'aws/iam-auth-details', iamPaged);

  const allRoles: Array<Record<string, unknown>> = [];
  const allPolicies: Array<Record<string, unknown>> = [];
  for (const chunk of iamPaged.items) {
    allRoles.push(...chunk.roles);
    allPolicies.push(...chunk.policies);
  }

  const policyDocByArn = new Map<string, { name: string; document: unknown }>();
  for (const pol of allPolicies) {
    const arn = asStr(pol.Arn);
    const name = asStr(pol.PolicyName) || arn.split('/').pop() || 'policy';
    const versions = asArr(pol.PolicyVersionList);
    const defVer = versions.find((v) => asRec(v)?.IsDefaultVersion === true) ?? versions[0];
    const doc = asRec(defVer)?.Document ?? pol.Document;
    if (arn && doc) {
      policyDocByArn.set(arn, { name, document: doc });
    }
  }

  const iamFilename = `aws-iam-${safeAcc}.json`;
  const scpFilename = `aws-scp-${safeAcc}.json`;

  // Resolve attached PermissionsBoundary policies on IAM roles into AwsPermissionBoundary[]
  const permissionBoundaries: AwsPermissionBoundary[] = [];
  for (const role of allRoles) {
    const roleName = asStr(role.RoleName);
    const roleArn = asStr(role.Arn) || `arn:aws:iam::${targetId}:role/${roleName}`;
    const pb = asRec(role.PermissionsBoundary);
    const pbArn = asStr(pb?.PermissionsBoundaryArn);
    if (!pbArn) continue;
    const inlineDoc = pb?.PolicyDocument;
    const resolved = policyDocByArn.get(pbArn);
    const statements = normalizeAwsPolicyStatements(inlineDoc ?? resolved?.document);
    if (statements.length > 0) {
      permissionBoundaries.push({
        roleNameOrArn: roleArn,
        policyName: resolved?.name ?? pbArn.split('/').pop() ?? pbArn,
        statements,
        sourceFile: scpFilename,
        sourceLine: 1,
      });
    }
  }

  inputs.push({
    filename: iamFilename,
    content: JSON.stringify(
      {
        accountId: targetId,
        RoleDetailList: allRoles,
        Policies: allPolicies,
      },
      null,
      2
    ),
  });
  documentsCollected += allRoles.length + allPolicies.length;

  // Step 3: organizations:ListPolicies (SERVICE_CONTROL_POLICY, paginated) -> AwsScpPolicy[]
  const awsScps: AwsScpPolicy[] = [];
  const orgUrl = 'https://organizations.us-east-1.amazonaws.com/';
  const orgSummariesPaged = await paginateWithRetry<Record<string, unknown>, string>({
    baseEndpointKey: 'org-list-scps',
    maxPages: opts.maxPages ?? 25,
    signal: opts.signal,
    fetchPage: async ({ cursor, endpointKey }) => {
      const orgListBody = JSON.stringify({
        Filter: 'SERVICE_CONTROL_POLICY',
        ...(cursor ? { NextToken: cursor } : {}),
      });
      const signedOrgList = signAwsV4({
        method: 'POST',
        url: orgUrl,
        region: 'us-east-1',
        service: 'organizations',
        credentials: creds,
        headers: {
          'Content-Type': 'application/x-amz-json-1.1',
          'X-Amz-Target': 'AWSOrganizationsV20161128.ListPolicies',
        },
        body: orgListBody,
      });
      let orgListResp;
      try {
        orgListResp = await transport.request<Record<string, unknown>>({
          provider: 'aws',
          targetId,
          endpointKey,
          url: orgUrl,
          method: 'POST',
          headers: signedOrgList.headers,
          body: orgListBody,
          optional: true,
          signal: opts.signal,
          responseFormat: 'json',
        });
      } catch (err) {
        if (isAwsAccessDeniedError(err)) {
          markAwsDenied('organizations:ListPolicies');
          return { items: [], nextCursor: null, retries: err.retries };
        }
        if (err instanceof CollectorTransportError && err.status === 400 && /AWSOrganizationsNotInUseException/i.test(err.message)) {
          return { items: [], nextCursor: null, retries: err.retries };
        }
        throw err;
      }
      if (!orgListResp.ok || !orgListResp.data) {
        if (isAwsAccessDeniedResponse(orgListResp)) {
          markAwsDenied('organizations:ListPolicies');
        }
        return { items: [], nextCursor: null, retries: orgListResp.retries };
      }
      const pageItems = asArr(orgListResp.data.Policies)
        .map((p) => asRec(p))
        .filter((p): p is Record<string, unknown> => Boolean(p));
      return {
        items: pageItems,
        nextCursor: asStr(orgListResp.data.NextToken) || null,
        retries: orgListResp.retries,
      };
    },
  });
  retries += orgSummariesPaged.retries;
  recordPaginationOutcome(tracker, 'aws/org-list-scps', orgSummariesPaged);

  for (const sum of orgSummariesPaged.items) {
    const policyId = asStr(sum.Id);
    const policyName = asStr(sum.Name) || policyId;
    if (!policyId) continue;

    let contentRaw: unknown = sum.Content;
    if (!contentRaw) {
      const descBody = JSON.stringify({ PolicyId: policyId });
      const signedDesc = signAwsV4({
        method: 'POST',
        url: orgUrl,
        region: 'us-east-1',
        service: 'organizations',
        credentials: creds,
        headers: {
          'Content-Type': 'application/x-amz-json-1.1',
          'X-Amz-Target': 'AWSOrganizationsV20161128.DescribePolicy',
        },
        body: descBody,
      });
      let descResp;
      try {
        descResp = await transport.request<Record<string, unknown>>({
          provider: 'aws',
          targetId,
          endpointKey: `org-scp-${sanitizeFixtureSegment(policyId)}`,
          url: orgUrl,
          method: 'POST',
          headers: signedDesc.headers,
          body: descBody,
          optional: true,
          signal: opts.signal,
          responseFormat: 'json',
        });
      } catch (err) {
        if (isAwsAccessDeniedError(err)) {
          markAwsDenied('organizations:DescribePolicy');
          retries += err.retries;
          descResp = { status: err.status ?? 403, ok: false, headers: {}, text: err.message, data: null, retries: 0, fromReplay: false };
        } else {
          throw err;
        }
      }
      retries += descResp.retries;
      if (!descResp.ok && isAwsAccessDeniedResponse(descResp)) {
        markAwsDenied('organizations:DescribePolicy');
      }
      contentRaw = asRec(descResp.data?.Policy)?.Content;
    }

    let targetAccounts = asStrArr(sum.TargetAccounts);
    if (targetAccounts.length === 0) {
      const tgtBody = JSON.stringify({ PolicyId: policyId });
      const signedTgt = signAwsV4({
        method: 'POST',
        url: orgUrl,
        region: 'us-east-1',
        service: 'organizations',
        credentials: creds,
        headers: {
          'Content-Type': 'application/x-amz-json-1.1',
          'X-Amz-Target': 'AWSOrganizationsV20161128.ListTargetsForPolicy',
        },
        body: tgtBody,
      });
      let tgtResp;
      try {
        tgtResp = await transport.request<Record<string, unknown>>({
          provider: 'aws',
          targetId,
          endpointKey: `org-scp-targets-${sanitizeFixtureSegment(policyId)}`,
          url: orgUrl,
          method: 'POST',
          headers: signedTgt.headers,
          body: tgtBody,
          optional: true,
          signal: opts.signal,
          responseFormat: 'json',
        });
      } catch (err) {
        if (isAwsAccessDeniedError(err)) {
          markAwsDenied('organizations:ListTargetsForPolicy');
          retries += err.retries;
          tgtResp = { status: err.status ?? 403, ok: false, headers: {}, text: err.message, data: null, retries: 0, fromReplay: false };
        } else {
          throw err;
        }
      }
      retries += tgtResp.retries;
      if (!tgtResp.ok && isAwsAccessDeniedResponse(tgtResp)) {
        markAwsDenied('organizations:ListTargetsForPolicy');
      }
      if (tgtResp.ok && tgtResp.data) {
        targetAccounts = asArr(tgtResp.data.Targets)
          .map((t) => asStr(asRec(t)?.TargetId))
          .filter(Boolean);
      }
    }

    const statements = normalizeAwsPolicyStatements(contentRaw);
    if (statements.length > 0) {
      awsScps.push({
        id: policyId,
        name: policyName,
        targetAccounts: targetAccounts.length > 0 ? targetAccounts : [targetId],
        statements,
        sourceFile: scpFilename,
        sourceLine: 1,
      });
    }
  }

  if (awsScps.length > 0 || permissionBoundaries.length > 0) {
    inputs.push({
      filename: scpFilename,
      content: JSON.stringify(
        {
          kind: 'AwsScpPolicy',
          accountId: targetId,
          scps: awsScps,
          awsScps,
          awsPermissionBoundaries: permissionBoundaries,
        },
        null,
        2
      ),
    });
    documentsCollected += awsScps.length + permissionBoundaries.length;
  }

  // Step 4: eks:ListClusters / DescribeCluster
  const eksUrl = `https://eks.${region}.amazonaws.com/clusters`;
  const signedEksList = signAwsV4({
    method: 'GET',
    url: eksUrl,
    region,
    service: 'eks',
    credentials: creds,
  });
  const eksListResp = await transport.request<Record<string, unknown>>({
    provider: 'aws',
    targetId,
    endpointKey: 'eks-list-clusters',
    url: eksUrl,
    method: 'GET',
    headers: signedEksList.headers,
    optional: true,
    signal: opts.signal,
  });
  retries += eksListResp.retries;
  const eksClusters: Array<Record<string, unknown>> = [];
  if (eksListResp.ok && eksListResp.data) {
    for (const cName of asStrArr(eksListResp.data.clusters)) {
      const descUrl = `https://eks.${region}.amazonaws.com/clusters/${encodeURIComponent(cName)}`;
      const signedDesc = signAwsV4({
        method: 'GET',
        url: descUrl,
        region,
        service: 'eks',
        credentials: creds,
      });
      const descResp = await transport.request<Record<string, unknown>>({
        provider: 'aws',
        targetId,
        endpointKey: `eks-cluster-${sanitizeFixtureSegment(cName)}`,
        url: descUrl,
        method: 'GET',
        headers: signedDesc.headers,
        optional: true,
        signal: opts.signal,
      });
      retries += descResp.retries;
      const clusterObj = asRec(descResp.data?.cluster);
      if (clusterObj) eksClusters.push(clusterObj);
    }
  }
  if (eksClusters.length > 0) {
    inputs.push({
      filename: `aws-eks-${safeAcc}.json`,
      content: JSON.stringify({ kind: 'AwsEksExport', accountId: targetId, region, clusters: eksClusters }, null, 2),
    });
    documentsCollected += eksClusters.length;
  }

  // Step 5: s3:ListBuckets + GetPublicAccessBlock + GetBucketPolicy -> Terraform HCL for multiCloudParser
  const s3ListUrl = 'https://s3.amazonaws.com/';
  const signedS3List = signAwsV4({
    method: 'GET',
    url: s3ListUrl,
    region: 'us-east-1',
    service: 's3',
    credentials: creds,
  });
  const s3ListResp = await transport.request<Record<string, unknown>>({
    provider: 'aws',
    targetId,
    endpointKey: 's3-list-buckets',
    url: s3ListUrl,
    method: 'GET',
    headers: signedS3List.headers,
    optional: true,
    signal: opts.signal,
  });
  retries += s3ListResp.retries;

  const bucketNames: string[] = [];
  if (s3ListResp.ok) {
    if (s3ListResp.data && Array.isArray(s3ListResp.data.Buckets)) {
      for (const b of s3ListResp.data.Buckets) {
        const name = asStr(asRec(b)?.Name);
        if (name) bucketNames.push(name);
      }
    } else if (s3ListResp.text.includes('<ListAllMyBucketsResult')) {
      bucketNames.push(...parseS3ListBucketsXml(s3ListResp.text));
    }
  }

  const s3TfBlocks: string[] = [];
  for (const bName of bucketNames) {
    const label = tfIdent(bName);
    s3TfBlocks.push(`resource "aws_s3_bucket" "${label}" {\n  bucket = ${tfStr(bName)}\n}`);
    documentsCollected++;

    const pabUrl = `https://${bName}.s3.${region}.amazonaws.com/?publicAccessBlock`;
    const signedPab = signAwsV4({
      method: 'GET',
      url: pabUrl,
      region,
      service: 's3',
      credentials: creds,
    });
    const pabResp = await transport.request<Record<string, unknown>>({
      provider: 'aws',
      targetId,
      endpointKey: `s3-pab-${sanitizeFixtureSegment(bName)}`,
      url: pabUrl,
      method: 'GET',
      headers: signedPab.headers,
      optional: true,
      signal: opts.signal,
    });
    retries += pabResp.retries;

    if (pabResp.ok) {
      const cfg = asRec(pabResp.data?.PublicAccessBlockConfiguration ?? pabResp.data);
      const blockAcls = cfg
        ? cfg.BlockPublicAcls === true
        : extractXmlTag(pabResp.text, 'BlockPublicAcls') === 'true';
      const ignoreAcls = cfg
        ? cfg.IgnorePublicAcls === true
        : extractXmlTag(pabResp.text, 'IgnorePublicAcls') === 'true';
      const blockPol = cfg
        ? cfg.BlockPublicPolicy === true
        : extractXmlTag(pabResp.text, 'BlockPublicPolicy') === 'true';
      const restrictPub = cfg
        ? cfg.RestrictPublicBuckets === true
        : extractXmlTag(pabResp.text, 'RestrictPublicBuckets') === 'true';
      s3TfBlocks.push(
        `resource "aws_s3_bucket_public_access_block" "${label}" {\n` +
          `  bucket                  = ${tfStr(bName)}\n` +
          `  block_public_acls       = ${blockAcls}\n` +
          `  ignore_public_acls      = ${ignoreAcls}\n` +
          `  block_public_policy     = ${blockPol}\n` +
          `  restrict_public_buckets = ${restrictPub}\n` +
          `}`
      );
    }

    const polUrl = `https://${bName}.s3.${region}.amazonaws.com/?policy`;
    const signedPol = signAwsV4({
      method: 'GET',
      url: polUrl,
      region,
      service: 's3',
      credentials: creds,
    });
    const polResp = await transport.request<Record<string, unknown>>({
      provider: 'aws',
      targetId,
      endpointKey: `s3-policy-${sanitizeFixtureSegment(bName)}`,
      url: polUrl,
      method: 'GET',
      headers: signedPol.headers,
      optional: true,
      signal: opts.signal,
    });
    retries += polResp.retries;

    if (polResp.ok && (polResp.data || polResp.text.trim().startsWith('{'))) {
      const rawPolStr =
        typeof polResp.data?.Policy === 'string'
          ? polResp.data.Policy
          : polResp.data
            ? JSON.stringify(polResp.data)
            : polResp.text;
      s3TfBlocks.push(
        `resource "aws_s3_bucket_policy" "${label}" {\n` +
          `  bucket = ${tfStr(bName)}\n` +
          `  policy = ${tfStr(rawPolStr)}\n` +
          `}`
      );
    }
  }

  if (s3TfBlocks.length > 0) {
    inputs.push({
      filename: `aws-s3-${safeAcc}.tf`,
      content: `# Auto-generated by KubeCut AWS read-only collector for account ${targetId}\n\n${s3TfBlocks.join('\n\n')}\n`,
    });
  }

  // Step 6: AWS IAM Identity Center (AWS SSO) permission sets & assignments
  if (opts.includeIdentityCenter !== false) {
    const ssoRes = await collectAwsIdentityCenter(transport, {
      accountId: targetId,
      region,
      credentials: creds,
      maxPages: opts.maxPages,
      signal: opts.signal,
    });
    retries += ssoRes.retries;
    inputs.push(...ssoRes.inputs);
    documentsCollected += ssoRes.documentsCollected;
    for (const w of ssoRes.warnings) {
      if (!tracker.warnings.includes(w)) {
        tracker.warnings.push(w);
      }
    }
    if (ssoRes.deniedEndpoints.length > 0) {
      for (const ep of ssoRes.deniedEndpoints) {
        if (!deniedEndpoints.includes(ep)) {
          deniedEndpoints.push(ep);
        }
      }
      tracker.truncated = true;
      tracker.completionReason = 'denied';
    } else if (ssoRes.truncated) {
      tracker.truncated = true;
      if (tracker.completionReason === 'exhausted') {
        tracker.completionReason = ssoRes.completionReason ?? 'page-cap';
      }
      tracker.warnings.push(`AWS Identity Center pagination truncated (${ssoRes.completionReason ?? 'page-cap'}).`);
    }
  }

  return {
    provider: 'aws',
    targetId,
    inputs,
    documentsCollected,
    retries,
    truncated: tracker.truncated,
    completionReason: tracker.completionReason,
    ...(tracker.warnings.length > 0 ? { warnings: tracker.warnings } : {}),
    ...(deniedEndpoints.length > 0 ? { deniedEndpoints } : {}),
  };
}

export async function collectAwsLive(
  transport: CollectorTransport,
  opts: AwsCollectOptions = {}
): Promise<SourceInput[]> {
  const accounts: AwsAccountTarget[] =
    opts.accounts && opts.accounts.length > 0
      ? opts.accounts
      : [{ accountId: 'default', region: opts.region }];
  const allInputs: SourceInput[] = [];
  for (const acc of accounts) {
    const res = await collectAwsAccount(transport, acc, opts);
    allInputs.push(...res.inputs);
  }
  return allInputs;
}

// ============================================================================
// 3. GCP Live Collector (Cloud Asset Inventory + IAM v2 Deny Policies)
// ============================================================================

export async function collectGcpProject(
  transport: CollectorTransport,
  projectId: string,
  opts: GcpCollectOptions = {}
): Promise<ProviderTargetResult> {
  const token = await resolveGcpAccessToken(transport, {
    accessToken: opts.accessToken,
    serviceAccountKeyPath: opts.serviceAccountKeyPath,
    signal: opts.signal,
  });
  const authHeaders = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/json',
  };

  const safeProj = sanitizeFixtureSegment(projectId);
  const maxPages = opts.maxPages ?? 50;
  const tracker = createTruncationTracker();
  const tfBlocks: string[] = [];
  const inputs: SourceInput[] = [];
  let documentsCollected = 0;
  let retries = 0;
  let bindingIdx = 0;

  // Step 1: Cloud Asset Inventory searchAllIamPolicies (mid-pagination retry-safe)
  const gcpIamPaged = await paginateWithRetry<Record<string, unknown>, string>({
    baseEndpointKey: 'cai-iam-policies',
    maxPages,
    signal: opts.signal,
    fetchPage: async ({ cursor, endpointKey }) => {
      const qs = new URLSearchParams({ pageSize: '500' });
      if (cursor) qs.set('pageToken', cursor);
      const url = `https://cloudasset.googleapis.com/v1/projects/${encodeURIComponent(projectId)}:searchAllIamPolicies?${qs.toString()}`;
      const resp = await transport.request<Record<string, unknown>>({
        provider: 'gcp',
        targetId: projectId,
        endpointKey,
        url,
        headers: authHeaders,
        responseFormat: 'json',
        signal: opts.signal,
      });
      const pageItems = asArr(resp.data?.results)
        .map((r) => asRec(r))
        .filter((r): r is Record<string, unknown> => Boolean(r));
      return {
        items: pageItems,
        nextCursor: asStr(resp.data?.nextPageToken) || null,
        retries: resp.retries,
      };
    },
  });
  retries += gcpIamPaged.retries;
  recordPaginationOutcome(tracker, 'gcp/cai-iam-policies', gcpIamPaged);

  for (const rec of gcpIamPaged.items) {
    const resource = asStr(rec.resource);
    const policy = asRec(rec.policy);
    for (const rawBinding of asArr(policy?.bindings)) {
      const b = asRec(rawBinding);
      if (!b) continue;
      const role = asStr(b.role);
      const members = asStrArr(b.members);
      if (!role || members.length === 0) continue;
      bindingIdx++;
      documentsCollected++;
      const condExpr = asStr(asRec(b.condition)?.expression);
      const condBlock = condExpr
        ? `\n  condition {\n    title      = "cai-condition"\n    expression = ${tfStr(condExpr)}\n  }`
        : '';

      if (resource.includes('/serviceAccounts/')) {
        const saEmail = resource.split('/serviceAccounts/').pop()!;
        tfBlocks.push(
          `resource "google_service_account_iam_binding" "cai_sa_${bindingIdx}" {\n` +
            `  service_account_id = ${tfStr(`projects/${projectId}/serviceAccounts/${saEmail}`)}\n` +
            `  role               = ${tfStr(role)}\n` +
            `  members            = ${tfStrList(members)}${condBlock}\n` +
            `}`
        );
      } else if (resource.includes('storage.googleapis.com/')) {
        const bucket = resource.split('storage.googleapis.com/').pop()!.replace(/^projects\/_\/buckets\//, '');
        tfBlocks.push(
          `resource "google_storage_bucket_iam_binding" "cai_gcs_${bindingIdx}" {\n` +
            `  bucket  = ${tfStr(bucket)}\n` +
            `  role    = ${tfStr(role)}\n` +
            `  members = ${tfStrList(members)}${condBlock}\n` +
            `}`
        );
      } else if (resource.includes('/datasets/')) {
        const dsId = resource.split('/datasets/').pop()!;
        tfBlocks.push(
          `resource "google_bigquery_dataset_iam_binding" "cai_bq_${bindingIdx}" {\n` +
            `  dataset_id = ${tfStr(dsId)}\n` +
            `  role       = ${tfStr(role)}\n` +
            `  members    = ${tfStrList(members)}${condBlock}\n` +
            `}`
        );
      } else if (resource.includes('/secrets/')) {
        const secId = resource.split('/secrets/').pop()!;
        tfBlocks.push(
          `resource "google_secret_manager_secret_iam_binding" "cai_sec_${bindingIdx}" {\n` +
            `  secret_id = ${tfStr(secId)}\n` +
            `  role      = ${tfStr(role)}\n` +
            `  members   = ${tfStrList(members)}${condBlock}\n` +
            `}`
        );
      } else {
        tfBlocks.push(
          `resource "google_project_iam_binding" "cai_proj_${bindingIdx}" {\n` +
            `  project = ${tfStr(projectId)}\n` +
            `  role    = ${tfStr(role)}\n` +
            `  members = ${tfStrList(members)}${condBlock}\n` +
            `}`
        );
      }
    }
  }

  // Step 2: Cloud Asset Inventory searchAllResources (mid-pagination retry-safe)
  const gcpResPaged = await paginateWithRetry<Record<string, unknown>, string>({
    baseEndpointKey: 'cai-resources',
    maxPages,
    signal: opts.signal,
    fetchPage: async ({ cursor, endpointKey }) => {
      const qs = new URLSearchParams({ pageSize: '500' });
      if (cursor) qs.set('pageToken', cursor);
      const url = `https://cloudasset.googleapis.com/v1/projects/${encodeURIComponent(projectId)}:searchAllResources?${qs.toString()}`;
      const resp = await transport.request<Record<string, unknown>>({
        provider: 'gcp',
        targetId: projectId,
        endpointKey,
        url,
        headers: authHeaders,
        optional: true,
        responseFormat: 'json',
        signal: opts.signal,
      });
      if (resp.status === 403) {
        recordDeniedEndpoint(tracker, 'gcp/cai-resources');
        return { items: [], nextCursor: null, retries: resp.retries };
      }
      if (!resp.ok || !resp.data) {
        return { items: [], nextCursor: null, retries: resp.retries };
      }
      const pageItems = asArr(resp.data.results)
        .map((r) => asRec(r))
        .filter((r): r is Record<string, unknown> => Boolean(r));
      return {
        items: pageItems,
        nextCursor: asStr(resp.data.nextPageToken) || null,
        retries: resp.retries,
      };
    },
  });
  retries += gcpResPaged.retries;
  recordPaginationOutcome(tracker, 'gcp/cai-resources', gcpResPaged);

  for (const asset of gcpResPaged.items) {
    const assetType = asStr(asset.assetType);
    const displayName = asStr(asset.displayName) || asStr(asset.name).split('/').pop() || 'asset';
    const extra = asRec(asset.additionalAttributes) ?? {};
    const label = tfIdent(`${displayName}_${documentsCollected + 1}`);
    documentsCollected++;

    if (assetType === 'container.googleapis.com/Cluster') {
      const wiPool = asStr(asRec(extra.workloadIdentityConfig)?.workloadPool ?? extra.workloadPool);
      const legacyAbac = extra.legacyAbac === true || asRec(extra.legacyAbac)?.enabled === true;
      const manEnabled =
        extra.masterAuthorizedNetworksEnabled === true ||
        asRec(extra.masterAuthorizedNetworksConfig)?.enabled === true;
      const metadataMode = asStr(extra.workloadMetadataMode) || 'GCE_METADATA';
      const nodeSa = asStr(extra.nodeServiceAccount) || 'default';
      tfBlocks.push(
        `resource "google_container_cluster" "${label}" {\n` +
          `  name               = ${tfStr(displayName)}\n` +
          `  project            = ${tfStr(projectId)}\n` +
          `  enable_legacy_abac = ${legacyAbac}\n` +
          (wiPool
            ? `  workload_identity_config {\n    workload_pool = ${tfStr(wiPool)}\n  }\n`
            : '') +
          (manEnabled
            ? `  master_authorized_networks_config {\n    cidr_blocks {\n      cidr_block = "10.0.0.0/8"\n    }\n  }\n`
            : '') +
          `  node_config {\n` +
          `    service_account = ${tfStr(nodeSa)}\n` +
          `    workload_metadata_config {\n` +
          `      mode = ${tfStr(metadataMode)}\n` +
          `    }\n` +
          `  }\n` +
          `}`
      );
    } else if (assetType === 'iam.googleapis.com/WorkloadIdentityPool') {
      const poolId = asStr(extra.workloadIdentityPoolId) || displayName;
      tfBlocks.push(
        `resource "google_iam_workload_identity_pool" "${tfIdent(poolId)}" {\n` +
          `  workload_identity_pool_id = ${tfStr(poolId)}\n` +
          `  project                   = ${tfStr(projectId)}\n` +
          `}`
      );
    } else if (assetType === 'iam.googleapis.com/WorkloadIdentityPoolProvider') {
      const fullName = asStr(asset.name);
      const poolMatch = /workloadIdentityPools\/([^/]+)/.exec(fullName);
      const poolId = asStr(extra.workloadIdentityPoolId) || poolMatch?.[1] || 'wif-pool';
      const providerId = asStr(extra.workloadIdentityPoolProviderId) || displayName;
      const attrCond = asStr(extra.attributeCondition);
      const issuerUri = asStr(asRec(extra.oidc)?.issuerUri ?? extra.issuerUri);
      const awsAcc = asStr(asRec(extra.aws)?.accountId ?? extra.awsAccountId);
      tfBlocks.push(
        `resource "google_iam_workload_identity_pool_provider" "${label}" {\n` +
          `  workload_identity_pool_id          = ${tfStr(poolId)}\n` +
          `  workload_identity_pool_provider_id = ${tfStr(providerId)}\n` +
          (attrCond ? `  attribute_condition                = ${tfStr(attrCond)}\n` : '') +
          (issuerUri ? `  oidc {\n    issuer_uri = ${tfStr(issuerUri)}\n  }\n` : '') +
          (awsAcc ? `  aws {\n    account_id = ${tfStr(awsAcc)}\n  }\n` : '') +
          `}`
      );
    } else if (assetType === 'iam.googleapis.com/ServiceAccount') {
      const email = asStr(extra.email) || displayName;
      const accountId = email.split('@')[0] || displayName;
      tfBlocks.push(
        `resource "google_service_account" "${tfIdent(accountId)}" {\n` +
          `  account_id = ${tfStr(accountId)}\n` +
          `  project    = ${tfStr(projectId)}\n` +
          `  email      = ${tfStr(email)}\n` +
          `}`
      );
    } else if (assetType === 'storage.googleapis.com/Bucket') {
      const pap = asStr(extra.publicAccessPrevention) || 'inherited';
      tfBlocks.push(
        `resource "google_storage_bucket" "${label}" {\n` +
          `  name                     = ${tfStr(displayName)}\n` +
          `  project                  = ${tfStr(projectId)}\n` +
          `  public_access_prevention = ${tfStr(pap)}\n` +
          `}`
      );
    } else if (assetType === 'bigquery.googleapis.com/Dataset') {
      const dsId = asStr(extra.datasetId) || displayName;
      tfBlocks.push(
        `resource "google_bigquery_dataset" "${label}" {\n` +
          `  dataset_id = ${tfStr(dsId)}\n` +
          `  project    = ${tfStr(projectId)}\n` +
          `}`
      );
    } else if (assetType === 'secretmanager.googleapis.com/Secret') {
      tfBlocks.push(
        `resource "google_secret_manager_secret" "${label}" {\n` +
          `  secret_id = ${tfStr(displayName)}\n` +
          `  project   = ${tfStr(projectId)}\n` +
          `}`
      );
    }
  }

  if (tfBlocks.length > 0) {
    inputs.push({
      filename: `gcp-assets-${safeProj}.tf`,
      content: `# Auto-generated by KubeCut GCP Cloud Asset Inventory read-only collector (${projectId})\n\n${tfBlocks.join('\n\n')}\n`,
    });
  }

  // Step 3: GCP IAM v2 Deny Policies
  const attachmentPoint = encodeURIComponent(`cloudresourcemanager.googleapis.com/projects/${projectId}`);
  const denyUrl = `https://iam.googleapis.com/v2/policies/${attachmentPoint}/denypolicies`;
  const denyResp = await transport.request<Record<string, unknown>>({
    provider: 'gcp',
    targetId: projectId,
    endpointKey: 'iam-deny-policies',
    url: denyUrl,
    headers: authHeaders,
    optional: true,
    signal: opts.signal,
  });
  retries += denyResp.retries;
  if (denyResp.status === 403) {
    recordDeniedEndpoint(tracker, 'gcp/iam-deny-policies');
  }

  const denyFilename = `gcp-deny-${safeProj}.json`;
  const gcpDenyPolicies: GcpDenyPolicy[] = [];
  if (denyResp.ok && denyResp.data) {
    for (const rawPol of asArr(denyResp.data.policies)) {
      const pol = asRec(rawPol);
      if (!pol) continue;
      const id = asStr(pol.uid) || asStr(pol.name) || `deny-${gcpDenyPolicies.length + 1}`;
      const displayName = asStr(pol.displayName) || id;
      const deniedPrincipals: string[] = [];
      const exceptionPrincipals: string[] = [];
      const deniedPermissions: string[] = [];
      for (const rawRule of asArr(pol.rules)) {
        const dr = asRec(asRec(rawRule)?.denyRule ?? rawRule);
        if (!dr) continue;
        deniedPrincipals.push(...asStrArr(dr.deniedPrincipals));
        exceptionPrincipals.push(...asStrArr(dr.exceptionPrincipals));
        deniedPermissions.push(...asStrArr(dr.deniedPermissions));
      }
      if (deniedPermissions.length > 0 || deniedPrincipals.length > 0) {
        gcpDenyPolicies.push({
          id,
          displayName,
          targetResource: `projects/${projectId}`,
          deniedPrincipals: [...new Set(deniedPrincipals)],
          exceptionPrincipals: [...new Set(exceptionPrincipals)],
          deniedPermissions: [...new Set(deniedPermissions)],
          sourceFile: denyFilename,
          sourceLine: 1,
        });
      }
    }
  }

  if (gcpDenyPolicies.length > 0) {
    inputs.push({
      filename: denyFilename,
      content: JSON.stringify(
        {
          kind: 'GcpDenyPolicy',
          project: projectId,
          denyPolicies: gcpDenyPolicies,
          gcpDenyPolicies,
        },
        null,
        2
      ),
    });
    documentsCollected += gcpDenyPolicies.length;
  }

  return {
    provider: 'gcp',
    targetId: projectId,
    inputs,
    documentsCollected,
    retries,
    truncated: tracker.truncated,
    completionReason: tracker.completionReason,
    ...(tracker.warnings.length > 0 ? { warnings: tracker.warnings } : {}),
  };
}

export async function collectGcpLive(
  transport: CollectorTransport,
  opts: GcpCollectOptions = {}
): Promise<SourceInput[]> {
  const projects = opts.projects && opts.projects.length > 0 ? opts.projects : ['default'];
  const allInputs: SourceInput[] = [];
  for (const project of projects) {
    const res = await collectGcpProject(transport, project, opts);
    allInputs.push(...res.inputs);
  }
  return allInputs;
}

// ============================================================================
// 4. Azure Live Collector (Azure Resource Graph KQL + Microsoft Graph Entra ID)
// ============================================================================

async function resolveAzureToken(
  transport: CollectorTransport,
  scope: string,
  explicitToken: string | undefined,
  envVar: string,
  opts: AzureCollectOptions
): Promise<string> {
  if (transport.mode === 'replay') return 'replay-azure-token';
  const direct = explicitToken ?? process.env[envVar];
  if (direct && direct.trim()) return direct.trim();

  const tenantId = opts.tenantId ?? process.env.AZURE_TENANT_ID;
  const clientId = opts.clientId ?? process.env.AZURE_CLIENT_ID;
  const clientSecret = opts.clientSecret ?? process.env.AZURE_CLIENT_SECRET;
  if (!tenantId || !clientId || !clientSecret) {
    throw new Error(
      `Azure credentials missing for scope ${scope}. Set ${envVar} or AZURE_TENANT_ID/AZURE_CLIENT_ID/AZURE_CLIENT_SECRET.`
    );
  }

  const tokenUrl = `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`;
  const body = new URLSearchParams({
    grant_type: 'client_credentials',
    client_id: clientId,
    client_secret: clientSecret,
    scope,
  }).toString();

  const resp = await transport.request<{ access_token?: string }>({
    provider: 'azure',
    targetId: tenantId,
    endpointKey: 'aad-oauth2-token',
    url: tokenUrl,
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
    skipRecordReplay: true,
    signal: opts.signal,
  });
  if (!resp.data?.access_token) {
    throw new Error(`Azure AD OAuth2 token exchange failed for scope ${scope}.`);
  }
  return resp.data.access_token;
}

const AZURE_RESOURCE_GRAPH_KQL = [
  'Resources',
  '| where type in~ (',
  "  'microsoft.containerservice/managedclusters',",
  "  'microsoft.managedidentity/userassignedidentities',",
  "  'microsoft.keyvault/vaults',",
  "  'microsoft.storage/storageaccounts'",
  ')',
  '| project id, name, type, resourceGroup, subscriptionId, properties, tags',
].join(' ');

const ENTRA_PRIVILEGED_ADMIN_ROLE_IDS = new Set([
  '62e90394-69f5-4237-9190-012177145e10', // Global Administrator
  'e8611ab8-c189-46e8-94e1-60213ab1f814', // Privileged Role Administrator
]);

export async function collectAzureSubscription(
  transport: CollectorTransport,
  subscriptionId: string,
  opts: AzureCollectOptions = {}
): Promise<ProviderTargetResult> {
  const armToken = await resolveAzureToken(
    transport,
    'https://management.azure.com/.default',
    opts.armAccessToken,
    'AZURE_ACCESS_TOKEN',
    opts
  );
  const graphToken = await resolveAzureToken(
    transport,
    'https://graph.microsoft.com/.default',
    opts.graphAccessToken,
    'MSGRAPH_ACCESS_TOKEN',
    opts
  );

  const safeSub = sanitizeFixtureSegment(subscriptionId);
  const tenantId = opts.tenantId ?? process.env.AZURE_TENANT_ID ?? subscriptionId;
  const safeTenant = sanitizeFixtureSegment(tenantId);
  const maxPages = opts.maxPages ?? 50;
  const tracker = createTruncationTracker();
  const tfBlocks: string[] = [];
  const inputs: SourceInput[] = [];
  let documentsCollected = 0;
  let retries = 0;

  // Step 1: Azure Resource Graph bulk KQL query (mid-pagination retry-safe via $skipToken)
  const argPaged = await paginateWithRetry<Record<string, unknown>, string>({
    baseEndpointKey: 'resource-graph',
    maxPages,
    signal: opts.signal,
    fetchPage: async ({ cursor, endpointKey }) => {
      const argBody: Record<string, unknown> = {
        subscriptions: [subscriptionId],
        query: AZURE_RESOURCE_GRAPH_KQL,
        options: {
          resultFormat: 'objectArray',
          ...(cursor ? { $skipToken: cursor } : {}),
        },
      };
      const resp = await transport.request<Record<string, unknown>>({
        provider: 'azure',
        targetId: subscriptionId,
        endpointKey,
        url: 'https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01',
        method: 'POST',
        headers: {
          Authorization: `Bearer ${armToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(argBody),
        responseFormat: 'json',
        signal: opts.signal,
      });
      const pageItems = asArr(resp.data?.data)
        .map((r) => asRec(r))
        .filter((r): r is Record<string, unknown> => Boolean(r));
      return {
        items: pageItems,
        nextCursor: asStr(resp.data?.$skipToken) || null,
        retries: resp.retries,
      };
    },
  });
  retries += argPaged.retries;
  recordPaginationOutcome(tracker, 'azure/resource-graph', argPaged);

  for (const row of argPaged.items) {
    const rType = asStr(row.type).toLowerCase();
    const name = asStr(row.name) || `az_${documentsCollected + 1}`;
    const rg = asStr(row.resourceGroup) || 'default-rg';
    const props = asRec(row.properties) ?? {};
    const label = tfIdent(`${name}_${documentsCollected + 1}`);
    documentsCollected++;

    if (rType === 'microsoft.containerservice/managedclusters') {
      const rbacEnabled = props.enableRBAC !== false;
      const localDisabled = props.disableLocalAccounts === true;
      const oidcEnabled = asRec(props.oidcIssuerProfile)?.enabled === true;
      const wiEnabled =
        asRec(asRec(props.securityProfile)?.workloadIdentity)?.enabled === true;
      const apiProfile = asRec(props.apiServerAccessProfile);
      const privateCluster = apiProfile?.enablePrivateCluster === true;
      const ipRanges = asStrArr(apiProfile?.authorizedIPRanges);
      const kubeletOid = asStr(asRec(asRec(props.identityProfile)?.kubeletidentity)?.objectId);
      tfBlocks.push(
        `resource "azurerm_kubernetes_cluster" "${label}" {\n` +
          `  name                              = ${tfStr(name)}\n` +
          `  resource_group_name               = ${tfStr(rg)}\n` +
          `  role_based_access_control_enabled = ${rbacEnabled}\n` +
          `  local_account_disabled            = ${localDisabled}\n` +
          `  oidc_issuer_enabled               = ${oidcEnabled}\n` +
          `  workload_identity_enabled         = ${wiEnabled}\n` +
          `  private_cluster_enabled           = ${privateCluster}\n` +
          (ipRanges.length > 0
            ? `  api_server_access_profile {\n    authorized_ip_ranges = ${tfStrList(ipRanges)}\n  }\n`
            : '') +
          (kubeletOid
            ? `  kubelet_identity {\n    object_id = ${tfStr(kubeletOid)}\n  }\n`
            : '') +
          `}`
      );
    } else if (rType === 'microsoft.managedidentity/userassignedidentities') {
      const clientId = asStr(props.clientId);
      const principalId = asStr(props.principalId);
      tfBlocks.push(
        `resource "azurerm_user_assigned_identity" "${tfIdent(name)}" {\n` +
          `  name                = ${tfStr(name)}\n` +
          `  resource_group_name = ${tfStr(rg)}\n` +
          (clientId ? `  client_id           = ${tfStr(clientId)}\n` : '') +
          (principalId ? `  principal_id        = ${tfStr(principalId)}\n` : '') +
          `}`
      );
    } else if (rType === 'microsoft.keyvault/vaults') {
      const rbacAuth = props.enableRbacAuthorization === true;
      const apBlocks: string[] = [];
      for (const rawAp of asArr(props.accessPolicies)) {
        const ap = asRec(rawAp);
        const oid = asStr(ap?.objectId);
        const perms = asRec(ap?.permissions);
        if (!oid) continue;
        const secPerms = asStrArr(perms?.secrets);
        const keyPerms = asStrArr(perms?.keys);
        apBlocks.push(
          `  access_policy {\n` +
            `    object_id          = ${tfStr(oid)}\n` +
            `    secret_permissions = ${tfStrList(secPerms)}\n` +
            `    key_permissions    = ${tfStrList(keyPerms)}\n` +
            `  }`
        );
      }
      tfBlocks.push(
        `resource "azurerm_key_vault" "${label}" {\n` +
          `  name                      = ${tfStr(name)}\n` +
          `  resource_group_name       = ${tfStr(rg)}\n` +
          `  enable_rbac_authorization = ${rbacAuth}\n` +
          (apBlocks.length > 0 ? `${apBlocks.join('\n')}\n` : '') +
          `}`
      );
    } else if (rType === 'microsoft.storage/storageaccounts') {
      const allowBlobPublic = props.allowBlobPublicAccess === true;
      const pubNetEnabled = String(props.publicNetworkAccess ?? 'Enabled').toLowerCase() !== 'disabled';
      const defaultAction = asStr(asRec(props.networkAcls)?.defaultAction) || 'Allow';
      tfBlocks.push(
        `resource "azurerm_storage_account" "${label}" {\n` +
          `  name                            = ${tfStr(name)}\n` +
          `  resource_group_name             = ${tfStr(rg)}\n` +
          `  allow_nested_items_to_be_public = ${allowBlobPublic}\n` +
          `  public_network_access_enabled   = ${pubNetEnabled}\n` +
          `  network_rules {\n` +
          `    default_action = ${tfStr(defaultAction)}\n` +
          `  }\n` +
          `}`
      );
    } else if (rType === 'microsoft.authorization/roleassignments') {
      const scope = asStr(props.scope) || `/subscriptions/${subscriptionId}`;
      const principalId = asStr(props.principalId);
      const roleName = asStr(props.roleDefinitionName) || asStr(props.roleDefinitionId);
      if (principalId && roleName) {
        tfBlocks.push(
          `resource "azurerm_role_assignment" "${label}" {\n` +
            `  scope                = ${tfStr(scope)}\n` +
            `  role_definition_name = ${tfStr(roleName)}\n` +
            `  principal_id         = ${tfStr(principalId)}\n` +
            `}`
        );
      }
    }
  }

  // Step 2: Azure RBAC Role Assignments (dedicated AuthorizationResources query)
  const raResp = await transport.request<Record<string, unknown>>({
    provider: 'azure',
    targetId: subscriptionId,
    endpointKey: 'role-assignments',
    url: 'https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01',
    method: 'POST',
    headers: {
      Authorization: `Bearer ${armToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      subscriptions: [subscriptionId],
      query:
        "AuthorizationResources | where type =~ 'microsoft.authorization/roleassignments' | project id, name, properties",
      options: { resultFormat: 'objectArray' },
    }),
    optional: true,
    signal: opts.signal,
  });
  retries += raResp.retries;
  if (raResp.status === 403) {
    recordDeniedEndpoint(tracker, 'azure/role-assignments');
  }
  if (raResp.ok && raResp.data) {
    const rows = asArr(raResp.data.data ?? raResp.data.value);
    for (const rawRa of rows) {
      const ra = asRec(rawRa);
      const props = asRec(ra?.properties ?? ra);
      const principalId = asStr(props?.principalId);
      const roleName = asStr(props?.roleDefinitionName) || asStr(props?.roleDefinitionId);
      const scope = asStr(props?.scope) || `/subscriptions/${subscriptionId}`;
      if (principalId && roleName) {
        documentsCollected++;
        tfBlocks.push(
          `resource "azurerm_role_assignment" "ra_${documentsCollected}" {\n` +
            `  scope                = ${tfStr(scope)}\n` +
            `  role_definition_name = ${tfStr(roleName)}\n` +
            `  principal_id         = ${tfStr(principalId)}\n` +
            `}`
        );
      }
    }
  }

  // Step 3: Microsoft Graph (Users, Groups, ServicePrincipals, FICs, Conditional Access, Role Assignments, PIM)
  // Follows `@odata.nextLink` across EVERY Graph collection with strict Graph-origin validation,
  // page cap + repeated-cursor detection, and explicit HTTP 403 access-denied vs empty `[]` tracking.
  const graphBaseUrl = (opts.graphBaseUrl ?? 'https://graph.microsoft.com').replace(/\/+$/, '');
  const expectedGraphOrigin = new URL(graphBaseUrl).origin;
  const graphHeaders = { Authorization: `Bearer ${graphToken}`, Accept: 'application/json' };
  const entraFilename = `entra-id-${safeTenant}.json`;

  interface MsGraphCollectionResult {
    items: Array<Record<string, unknown>>;
    denied: boolean;
    absent: boolean;
    truncated: boolean;
    completionReason: ProviderCompletionReason;
    retries: number;
  }

  const fetchMsGraphCollection = async (
    baseEndpointKey: string,
    initialPath: string
  ): Promise<MsGraphCollectionResult> => {
    let denied = false;
    let absent = false;
    const paged = await paginateWithRetry<Record<string, unknown>, string>({
      baseEndpointKey,
      maxPages,
      initialCursor: `${graphBaseUrl}${initialPath}`,
      signal: opts.signal,
      fetchPage: async ({ cursor, endpointKey }) => {
        const resp = await transport.request<Record<string, unknown>>({
          provider: 'azure',
          targetId: subscriptionId,
          endpointKey,
          url: cursor!,
          headers: graphHeaders,
          optional: true,
          responseFormat: 'json',
          signal: opts.signal,
        });
        if (resp.status === 403) {
          denied = true;
          recordDeniedEndpoint(tracker, `azure/${baseEndpointKey}`);
          return { items: [], nextCursor: null, retries: resp.retries };
        }
        if (!resp.ok || !resp.data) {
          absent = true;
          return { items: [], nextCursor: null, retries: resp.retries };
        }
        const pageItems = asArr(resp.data.value)
          .map((item) => asRec(item))
          .filter((rec): rec is Record<string, unknown> => Boolean(rec));
        const rawNextLink = asStr(resp.data['@odata.nextLink']).trim();
        let nextCursor: string | null = null;
        if (rawNextLink) {
          nextCursor = validateSameOriginPaginationUrl(rawNextLink, expectedGraphOrigin, {
            provider: 'azure',
            targetId: subscriptionId,
            endpointKey,
            retries: resp.retries,
          });
        }
        return {
          items: pageItems,
          nextCursor,
          retries: resp.retries,
        };
      },
    });
    recordPaginationOutcome(tracker, `azure/${baseEndpointKey}`, paged);
    return {
      items: paged.items,
      denied,
      absent,
      truncated: paged.truncated || denied,
      completionReason: denied ? 'denied' : paged.completionReason,
      retries: paged.retries,
    };
  };

  const [usersCol, groupsCol, spCol, ficCol, caCol, roleAssignCol, pimCol] = await Promise.all([
    fetchMsGraphCollection(
      'msgraph-users',
      '/v1.0/users?$select=id,displayName,userPrincipalName,mail,accountEnabled'
    ),
    fetchMsGraphCollection('msgraph-groups', '/v1.0/groups?$expand=members'),
    fetchMsGraphCollection(
      'msgraph-service-principals',
      '/v1.0/servicePrincipals?$select=id,appId,displayName'
    ),
    fetchMsGraphCollection(
      'msgraph-fics',
      '/v1.0/applications?$expand=federatedIdentityCredentials'
    ),
    fetchMsGraphCollection('msgraph-conditional-access', '/v1.0/identity/conditionalAccess/policies'),
    fetchMsGraphCollection(
      'msgraph-role-assignments',
      '/v1.0/roleManagement/directory/roleAssignments'
    ),
    fetchMsGraphCollection(
      'msgraph-pim-eligibility',
      '/v1.0/roleManagement/directory/roleEligibilitySchedules'
    ),
  ]);
  retries +=
    usersCol.retries +
    groupsCol.retries +
    spCol.retries +
    ficCol.retries +
    caCol.retries +
    roleAssignCol.retries +
    pimCol.retries;

  // Emit Federated Identity Credentials into azure-graph-<subId>.tf
  for (const app of ficCol.items) {
    const appId = asStr(app.id) || asStr(app.appId) || 'app';
    const appName = asStr(app.displayName) || appId;
    for (const rawFic of asArr(app.federatedIdentityCredentials)) {
      const fic = asRec(rawFic);
      if (!fic) continue;
      documentsCollected++;
      const ficName = asStr(fic.name) || `fic_${documentsCollected}`;
      const issuer = asStr(fic.issuer);
      const subject = asStr(fic.subject);
      const cme = asStr(asRec(fic.claimsMatchingExpression)?.value ?? fic.claimsMatchingExpression);
      const audiences = asStrArr(fic.audiences);
      tfBlocks.push(
        `resource "azuread_application_federated_identity_credential" "${tfIdent(`${appName}_${ficName}_${documentsCollected}`)}" {\n` +
          `  display_name   = ${tfStr(ficName)}\n` +
          `  application_id = ${tfStr(appId)}\n` +
          `  issuer         = ${tfStr(issuer)}\n` +
          (subject ? `  subject        = ${tfStr(subject)}\n` : '') +
          (cme ? `  claims_matching_expression = ${tfStr(cme)}\n` : '') +
          `  audiences      = ${tfStrList(audiences.length > 0 ? audiences : ['api://AzureADTokenExchange'])}\n` +
          `}`
      );
    }
  }

  if (tfBlocks.length > 0) {
    inputs.push({
      filename: `azure-graph-${safeSub}.tf`,
      content: `# Auto-generated by KubeCut Azure Resource Graph read-only collector (${subscriptionId})\n\n${tfBlocks.join('\n\n')}\n`,
    });
  }

  // Normalize Microsoft Graph Directory Role Assignments -> super-admin attribution + diagnostics
  const superAdminPrincipalIds = new Set<string>();
  const directoryRoleAssignments: Array<{
    id: string;
    principalId: string;
    roleDefinitionId: string;
    roleName?: string;
    directoryScopeId: string;
  }> = [];
  for (const ra of roleAssignCol.items) {
    const principalId = asStr(ra.principalId);
    const roleDefinitionId = asStr(ra.roleDefinitionId);
    const roleName = asStr(asRec(ra.roleDefinition)?.displayName ?? ra.roleDefinitionName);
    if (!principalId || (!roleDefinitionId && !roleName)) continue;
    directoryRoleAssignments.push({
      id: asStr(ra.id) || `dir-ra-${directoryRoleAssignments.length + 1}`,
      principalId,
      roleDefinitionId,
      ...(roleName ? { roleName } : {}),
      directoryScopeId: asStr(ra.directoryScopeId) || '/',
    });
    if (
      ENTRA_PRIVILEGED_ADMIN_ROLE_IDS.has(roleDefinitionId.toLowerCase()) ||
      /global\s+admin|privileged\s+role\s+admin|company\s+admin/i.test(roleName)
    ) {
      superAdminPrincipalIds.add(principalId);
    }
  }

  // Normalize Microsoft Graph Entra ID records -> IdpBundle schema
  const pimByPrincipal = new Map<
    string,
    Array<{ roleName: string; scope: string; requiresMfa: boolean; requiresApproval: boolean }>
  >();
  for (const p of pimCol.items) {
    const pid = asStr(p.principalId);
    if (!pid) continue;
    const entry = {
      roleName:
        asStr(asRec(p.roleDefinition)?.displayName ?? p.roleDefinitionName ?? p.roleDefinitionId) ||
        'Global Administrator',
      scope: asStr(p.directoryScopeId) || '/',
      requiresMfa: p.requiresMfa === true,
      requiresApproval: p.requiresApproval === true,
    };
    const list = pimByPrincipal.get(pid) ?? [];
    list.push(entry);
    pimByPrincipal.set(pid, list);
  }

  const groupIdsByUser = new Map<string, string[]>();
  const groups: IdpGroupRecord[] = [];
  for (const g of groupsCol.items) {
    const gid = asStr(g.id);
    if (!gid) continue;
    const memberIds = asArr(g.members)
      .map((m) => (typeof m === 'string' ? m : asStr(asRec(m)?.id)))
      .filter(Boolean);
    for (const uid of memberIds) {
      const list = groupIdsByUser.get(uid) ?? [];
      if (!list.includes(gid)) list.push(gid);
      groupIdsByUser.set(uid, list);
    }
    groups.push({
      id: gid,
      provider: 'entra-id',
      name: asStr(g.displayName) || gid,
      memberUserIds: memberIds,
      mappedK8sGroup: asStr(g.mappedK8sGroup) || undefined,
      mappedCloudRoles: asStrArr(g.mappedCloudRoles).length > 0 ? asStrArr(g.mappedCloudRoles) : undefined,
      mappedGithubOrgAdmin: asStr(g.mappedGithubOrgAdmin) || undefined,
      sourceFile: entraFilename,
      sourceLine: 1,
    });
  }

  const users: IdpUserRecord[] = [];
  for (const u of usersCol.items) {
    const uid = asStr(u.id);
    if (!uid) continue;
    const email = asStr(u.mail) || asStr(u.userPrincipalName) || uid;
    const pimRoles = pimByPrincipal.get(uid);
    users.push({
      id: uid,
      provider: 'entra-id',
      email,
      displayName: asStr(u.displayName) || email,
      status: u.accountEnabled === false ? 'SUSPENDED' : 'ACTIVE',
      mfaEnrolled: u.mfaEnrolled === true,
      phishingResistantMfa: u.phishingResistantMfa === true,
      isSuperAdmin: u.isSuperAdmin === true || superAdminPrincipalIds.has(uid),
      groupIds: groupIdsByUser.get(uid) ?? [],
      ...(pimRoles && pimRoles.length > 0 ? { pimEligibleRoles: pimRoles } : {}),
      sourceFile: entraFilename,
      sourceLine: 1,
    });
  }

  const apps: IdpAppMapping[] = [];
  for (const sp of spCol.items) {
    const spId = asStr(sp.id);
    if (!spId) continue;
    const appName = asStr(sp.displayName) || spId;
    const appKindRaw = asStr(sp.appKind);
    const appKind: IdpAppMapping['appKind'] =
      appKindRaw === 'aws-sso' ||
      appKindRaw === 'gcp-sso' ||
      appKindRaw === 'azure-sso' ||
      appKindRaw === 'github-org' ||
      appKindRaw === 'k8s-oidc'
        ? appKindRaw
        : /github/i.test(appName)
          ? 'github-org'
          : /aws/i.test(appName)
            ? 'aws-sso'
            : /kubernetes|aks|eks|gke/i.test(appName)
              ? 'k8s-oidc'
              : 'azure-sso';
    apps.push({
      id: spId,
      provider: 'entra-id',
      appName,
      appKind,
      assignedGroupIds: asStrArr(sp.assignedGroupIds),
      assignedUserIds: asStrArr(sp.assignedUserIds),
      targetRoles: asStrArr(sp.targetRoles),
      targetGithubOrg: asStr(sp.targetGithubOrg) || undefined,
      targetK8sGroup: asStr(sp.targetK8sGroup) || undefined,
      requiresMfa: sp.requiresMfa === true,
      requiresPhishingResistantMfa: sp.requiresPhishingResistantMfa === true,
      sourceFile: entraFilename,
      sourceLine: 1,
    });
  }

  const conditionalAccessPolicies: AzureConditionalAccessPolicy[] = [];
  for (const ca of caCol.items) {
    const condUsers = asRec(asRec(ca.conditions)?.users);
    const condApps = asRec(asRec(ca.conditions)?.applications);
    const grant = asRec(ca.grantControls);
    const builtIn = asStrArr(grant?.builtInControls).map((c) => c.toLowerCase());
    const authStrength = asStr(asRec(grant?.authenticationStrength)?.displayName).toLowerCase();
    const rawState = asStr(ca.state);
    const state: AzureConditionalAccessPolicy['state'] =
      rawState === 'enabled'
        ? 'enabled'
        : rawState === 'enabledForReportingButNotEnforced'
          ? 'enabledForReportingButNotEnforced'
          : 'disabled';
    conditionalAccessPolicies.push({
      id: asStr(ca.id) || `ca-${conditionalAccessPolicies.length + 1}`,
      displayName: asStr(ca.displayName) || 'Conditional Access Policy',
      state,
      includeUsers: asStrArr(condUsers?.includeUsers),
      excludeUsers: asStrArr(condUsers?.excludeUsers),
      includeGroups: asStrArr(condUsers?.includeGroups),
      excludeGroups: asStrArr(condUsers?.excludeGroups),
      includeApplications: asStrArr(condApps?.includeApplications),
      requiresMfa: builtIn.includes('mfa') || authStrength.includes('mfa') || authStrength.includes('phishing'),
      requiresPhishingResistantMfa: authStrength.includes('phishing') || authStrength.includes('fido'),
      sourceFile: entraFilename,
      sourceLine: 1,
    });
  }

  const deniedGraphCollections = [
    usersCol.denied ? 'users' : null,
    groupsCol.denied ? 'groups' : null,
    spCol.denied ? 'servicePrincipals' : null,
    ficCol.denied ? 'applications' : null,
    caCol.denied ? 'conditionalAccessPolicies' : null,
    roleAssignCol.denied ? 'roleAssignments' : null,
    pimCol.denied ? 'roleEligibilitySchedules' : null,
  ].filter((x): x is string => Boolean(x));

  if (
    users.length > 0 ||
    groups.length > 0 ||
    apps.length > 0 ||
    conditionalAccessPolicies.length > 0 ||
    directoryRoleAssignments.length > 0
  ) {
    inputs.push({
      filename: entraFilename,
      content: JSON.stringify(
        {
          kind: 'EntraIdExport',
          provider: 'entra-id',
          tenantId,
          subscriptionId,
          users,
          groups,
          apps,
          conditionalAccessPolicies,
          ...(directoryRoleAssignments.length > 0 ? { directoryRoleAssignments } : {}),
          ...(deniedGraphCollections.length > 0 || tracker.truncated
            ? {
                collectionDiagnostics: {
                  truncated: tracker.truncated,
                  completionReason: tracker.completionReason,
                  deniedCollections: deniedGraphCollections,
                },
              }
            : {}),
        },
        null,
        2
      ),
    });
    documentsCollected +=
      users.length +
      groups.length +
      apps.length +
      conditionalAccessPolicies.length +
      directoryRoleAssignments.length;
  }

  return {
    provider: 'azure',
    targetId: subscriptionId,
    inputs,
    documentsCollected,
    retries,
    truncated: tracker.truncated,
    completionReason: tracker.completionReason,
    ...(tracker.warnings.length > 0 ? { warnings: tracker.warnings } : {}),
  };
}

export async function collectAzureLive(
  transport: CollectorTransport,
  opts: AzureCollectOptions = {}
): Promise<SourceInput[]> {
  const subs = opts.subscriptions && opts.subscriptions.length > 0 ? opts.subscriptions : ['default'];
  const allInputs: SourceInput[] = [];
  for (const sub of subs) {
    const res = await collectAzureSubscription(transport, sub, opts);
    allInputs.push(...res.inputs);
  }
  return allInputs;
}

// ============================================================================
// 5. GitHub Live Collector (Org Repos, Workflows, Branch Protection, Envs, OIDC)
// ============================================================================

export async function collectGithubOrg(
  transport: CollectorTransport,
  org: string,
  opts: GithubCollectOptions = {}
): Promise<ProviderTargetResult> {
  const apiBase = (opts.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
  const expectedApiOrigin = new URL(apiBase).origin;
  const maxPages = opts.maxPages ?? 50;
  const tracker = createTruncationTracker();
  const token = opts.token ?? process.env.GITHUB_TOKEN ?? (transport.mode === 'replay' ? 'replay-gh-token' : '');
  if (!token) {
    throw new Error('GitHub token missing. Set GITHUB_TOKEN or pass opts.token.');
  }
  const headers: Record<string, string> = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'kubecut-readonly-collector/3.1',
  };

  const inputs: SourceInput[] = [];
  let documentsCollected = 0;
  let retries = 0;

  interface RepoSummary {
    name: string;
    defaultBranch: string;
    visibility: string;
    private: boolean;
  }
  const repoSummaries: RepoSummary[] = [];

  if (opts.repos && opts.repos.length > 0) {
    for (const r of opts.repos) {
      repoSummaries.push({ name: r, defaultBranch: 'main', visibility: 'private', private: true });
    }
  } else {
    const reposPaged = await paginateWithRetry<RepoSummary, string>({
      baseEndpointKey: 'org-repos',
      maxPages,
      initialCursor: `${apiBase}/orgs/${encodeURIComponent(org)}/repos?per_page=100&type=all`,
      signal: opts.signal,
      fetchPage: async ({ cursor, endpointKey }) => {
        const resp = await transport.request<unknown[]>({
          provider: 'github',
          targetId: org,
          endpointKey,
          url: cursor!,
          headers,
          responseFormat: 'json',
          signal: opts.signal,
        });
        const pageRepos: RepoSummary[] = [];
        for (const rawRepo of asArr(resp.data)) {
          const rr = asRec(rawRepo);
          const name = asStr(rr?.name);
          if (!name) continue;
          pageRepos.push({
            name,
            defaultBranch: asStr(rr?.default_branch) || 'main',
            visibility: asStr(rr?.visibility) || (rr?.private === true ? 'private' : 'public'),
            private: rr?.private === true,
          });
        }
        const rawNext = parseNextLinkHeader(resp.headers.link);
        const nextCursor = rawNext
          ? validateSameOriginPaginationUrl(rawNext, expectedApiOrigin, {
              provider: 'github',
              targetId: org,
              endpointKey,
              retries: resp.retries,
            })
          : null;
        return {
          items: pageRepos,
          nextCursor,
          retries: resp.retries,
        };
      },
    });
    retries += reposPaged.retries;
    recordPaginationOutcome(tracker, 'github/org-repos', reposPaged);
    repoSummaries.push(...reposPaged.items);
  }

  const orgRepoDetails: Array<Record<string, unknown>> = [];

  for (const repo of repoSummaries) {
    const safeRepo = sanitizeFixtureSegment(repo.name);
    documentsCollected++;

    // List .github/workflows/*.yml
    const wfListResp = await transport.request<unknown[]>({
      provider: 'github',
      targetId: org,
      endpointKey: `repo-${safeRepo}-workflows`,
      url: `${apiBase}/repos/${encodeURIComponent(org)}/${encodeURIComponent(repo.name)}/contents/.github/workflows`,
      headers,
      optional: true,
      signal: opts.signal,
    });
    retries += wfListResp.retries;
    if (wfListResp.status === 403) {
      recordDeniedEndpoint(tracker, `github/repo-${safeRepo}-workflows`);
    }

    const workflowFiles: string[] = [];
    if (wfListResp.ok && Array.isArray(wfListResp.data)) {
      for (const rawEntry of wfListResp.data) {
        const entry = asRec(rawEntry);
        const wfName = asStr(entry?.name);
        if (!wfName || !/\.ya?ml$/i.test(wfName)) continue;

        let yamlContent = '';
        if (typeof entry?.content === 'string') {
          yamlContent =
            asStr(entry.encoding).toLowerCase() === 'base64'
              ? Buffer.from(entry.content.replace(/\s+/g, ''), 'base64').toString('utf8')
              : entry.content;
        } else {
          const wfFileResp = await transport.request<Record<string, unknown>>({
            provider: 'github',
            targetId: org,
            endpointKey: `repo-${safeRepo}-wf-${sanitizeFixtureSegment(wfName)}`,
            url: `${apiBase}/repos/${encodeURIComponent(org)}/${encodeURIComponent(repo.name)}/contents/.github/workflows/${encodeURIComponent(wfName)}`,
            headers,
            optional: true,
            signal: opts.signal,
          });
          retries += wfFileResp.retries;
          if (wfFileResp.ok && wfFileResp.data) {
            const rawB64 = asStr(wfFileResp.data.content);
            yamlContent =
              asStr(wfFileResp.data.encoding).toLowerCase() === 'base64'
                ? Buffer.from(rawB64.replace(/\s+/g, ''), 'base64').toString('utf8')
                : rawB64;
          }
        }

        if (yamlContent.trim()) {
          const hasRepoHint = /#\s*(?:kubecut\.io\/repo|repo)\s*:/i.test(yamlContent);
          const finalYaml = hasRepoHint ? yamlContent : `# kubecut.io/repo: ${org}/${repo.name}\n${yamlContent}`;
          const emittedName = `.github/workflows/${safeRepo}-${wfName}`;
          inputs.push({ filename: emittedName, content: finalYaml });
          workflowFiles.push(emittedName);
          documentsCollected++;
        }
      }
    }

    // Branch protection, deployment environments, and Actions OIDC subject customization
    const [bpResp, envResp, oidcResp] = await Promise.all([
      transport.request<Record<string, unknown>>({
        provider: 'github',
        targetId: org,
        endpointKey: `repo-${safeRepo}-branch-protection`,
        url: `${apiBase}/repos/${encodeURIComponent(org)}/${encodeURIComponent(repo.name)}/branches/${encodeURIComponent(repo.defaultBranch)}/protection`,
        headers,
        optional: true,
        signal: opts.signal,
      }),
      transport.request<Record<string, unknown>>({
        provider: 'github',
        targetId: org,
        endpointKey: `repo-${safeRepo}-environments`,
        url: `${apiBase}/repos/${encodeURIComponent(org)}/${encodeURIComponent(repo.name)}/environments`,
        headers,
        optional: true,
        signal: opts.signal,
      }),
      transport.request<Record<string, unknown>>({
        provider: 'github',
        targetId: org,
        endpointKey: `repo-${safeRepo}-oidc-sub`,
        url: `${apiBase}/repos/${encodeURIComponent(org)}/${encodeURIComponent(repo.name)}/actions/oidc/customization/sub`,
        headers,
        optional: true,
        signal: opts.signal,
      }),
    ]);
    retries += bpResp.retries + envResp.retries + oidcResp.retries;
    if (bpResp.status === 403) recordDeniedEndpoint(tracker, `github/repo-${safeRepo}-branch-protection`);
    if (envResp.status === 403) recordDeniedEndpoint(tracker, `github/repo-${safeRepo}-environments`);
    if (oidcResp.status === 403) recordDeniedEndpoint(tracker, `github/repo-${safeRepo}-oidc-sub`);

    orgRepoDetails.push({
      fullName: `${org}/${repo.name}`,
      name: repo.name,
      defaultBranch: repo.defaultBranch,
      visibility: repo.visibility,
      workflows: workflowFiles,
      branchProtection: bpResp.ok ? bpResp.data : null,
      environments: envResp.ok ? asArr(envResp.data?.environments) : [],
      oidcSubjectCustomization: oidcResp.ok ? oidcResp.data : null,
    });
  }

  inputs.push({
    filename: `github-org-${sanitizeFixtureSegment(org)}.json`,
    content: JSON.stringify(
      {
        kind: 'GithubOrgExport',
        org,
        repositories: orgRepoDetails,
      },
      null,
      2
    ),
  });

  return {
    provider: 'github',
    targetId: org,
    inputs,
    documentsCollected,
    retries,
    truncated: tracker.truncated,
    completionReason: tracker.completionReason,
    ...(tracker.warnings.length > 0 ? { warnings: tracker.warnings } : {}),
  };
}

export async function collectGithubLive(
  transport: CollectorTransport,
  opts: GithubCollectOptions = {}
): Promise<SourceInput[]> {
  const orgs =
    opts.orgs && opts.orgs.length > 0
      ? opts.orgs
      : opts.org
        ? [opts.org]
        : ['default'];
  const allInputs: SourceInput[] = [];
  for (const org of orgs) {
    const res = await collectGithubOrg(transport, org, opts);
    allInputs.push(...res.inputs);
  }
  return allInputs;
}

// ============================================================================
// 6. Okta Live Collector (Users, Groups, Apps, Sign-On / Access Policies)
// ============================================================================

function parseNextLinkHeader(linkHeader: string | undefined): string | null {
  if (!linkHeader) return null;
  for (const part of linkHeader.split(',')) {
    const m = /<([^>]+)>;\s*rel="next"/i.exec(part);
    if (m) return m[1];
  }
  return null;
}

export async function collectOktaTenant(
  transport: CollectorTransport,
  domain: string,
  opts: OktaCollectOptions = {}
): Promise<ProviderTargetResult> {
  const cleanDomain = domain.replace(/^https?:\/\//i, '').replace(/\/+$/, '');
  const expectedOktaOrigin = new URL(`https://${cleanDomain}`).origin;
  const maxPages = opts.maxPages ?? 50;
  const tracker = createTruncationTracker();
  const apiToken = opts.apiToken ?? process.env.OKTA_API_TOKEN ?? (transport.mode === 'replay' ? 'replay-okta-token' : '');
  if (!apiToken) {
    throw new Error('Okta API token missing. Set OKTA_API_TOKEN or pass opts.apiToken.');
  }

  const headers: Record<string, string> = {
    Authorization: `SSWS ${apiToken}`,
    Accept: 'application/json',
  };

  let retries = 0;
  const fetchOktaCollection = async (
    baseEndpointKey: string,
    initialPath: string,
    optional = false
  ): Promise<Array<Record<string, unknown>>> => {
    const paged = await paginateWithRetry<Record<string, unknown>, string>({
      baseEndpointKey,
      maxPages,
      initialCursor: `https://${cleanDomain}${initialPath}`,
      signal: opts.signal,
      fetchPage: async ({ cursor, endpointKey }) => {
        const resp = await transport.request<unknown[]>({
          provider: 'okta',
          targetId: cleanDomain,
          endpointKey,
          url: cursor!,
          headers,
          optional,
          responseFormat: 'json',
          signal: opts.signal,
        });
        if (resp.status === 403) {
          recordDeniedEndpoint(tracker, `okta/${baseEndpointKey}`);
          return { items: [], nextCursor: null, retries: resp.retries };
        }
        if (!resp.ok || !Array.isArray(resp.data)) {
          return { items: [], nextCursor: null, retries: resp.retries };
        }
        const pageItems = resp.data
          .map((item) => asRec(item))
          .filter((rec): rec is Record<string, unknown> => Boolean(rec));
        const rawNext = parseNextLinkHeader(resp.headers.link);
        const nextCursor = rawNext
          ? validateSameOriginPaginationUrl(rawNext, expectedOktaOrigin, {
              provider: 'okta',
              targetId: cleanDomain,
              endpointKey,
              retries: resp.retries,
            })
          : null;
        return {
          items: pageItems,
          nextCursor,
          retries: resp.retries,
        };
      },
    });
    retries += paged.retries;
    recordPaginationOutcome(tracker, `okta/${baseEndpointKey}`, paged);
    return paged.items;
  };

  const [rawUsers, rawGroups, rawApps, rawPolicies] = await Promise.all([
    fetchOktaCollection('okta-users', '/api/v1/users?limit=200', false),
    fetchOktaCollection('okta-groups', '/api/v1/groups?limit=200', true),
    fetchOktaCollection('okta-apps', '/api/v1/apps?limit=200', true),
    fetchOktaCollection('okta-policies', '/api/v1/policies?type=OKTA_SIGN_ON', true),
  ]);

  const oktaFilename = `okta-${sanitizeFixtureSegment(cleanDomain)}.json`;

  // Evaluate sign-on policy defaults
  let policyRequiresMfa = false;
  let policyRequiresPhishingResistant = false;
  for (const pol of rawPolicies) {
    if (asStr(pol.status).toUpperCase() !== 'ACTIVE') continue;
    const cond = asRec(pol.conditions);
    const rules = asArr(pol.rules ?? asRec(pol._embedded)?.rules);
    if (pol.requiresMfa === true) policyRequiresMfa = true;
    if (pol.requiresPhishingResistantMfa === true) policyRequiresPhishingResistant = true;
    for (const rawR of rules) {
      const r = asRec(rawR);
      const signon = asRec(asRec(r?.actions)?.signon);
      if (signon?.requireFactor === true) policyRequiresMfa = true;
      const factorMode = asStr(signon?.factorPromptMode).toUpperCase();
      if (factorMode === 'ALWAYS' || factorMode === 'SESSION') policyRequiresMfa = true;
      const methods = asStrArr(asRec(r?.actions)?.appSignOn && asRec(asRec(r?.actions)?.appSignOn)?.verificationMethod);
      if (methods.some((m) => /webauthn|fido/i.test(m))) policyRequiresPhishingResistant = true;
    }
    void cond;
  }

  // Normalize Groups + collect member user IDs
  const groupIdsByUser = new Map<string, string[]>();
  const groups: IdpGroupRecord[] = [];
  for (const g of rawGroups) {
    const gid = asStr(g.id);
    if (!gid) continue;
    const profile = asRec(g.profile);
    const name = asStr(profile?.name) || asStr(g.name) || gid;
    const embeddedUsers = asArr(asRec(g._embedded)?.users).map((u) => asStr(asRec(u)?.id)).filter(Boolean);
    const directMemberIds = asStrArr(g.memberUserIds);
    const memberUserIds = [...new Set([...embeddedUsers, ...directMemberIds])];
    for (const uid of memberUserIds) {
      const list = groupIdsByUser.get(uid) ?? [];
      if (!list.includes(gid)) list.push(gid);
      groupIdsByUser.set(uid, list);
    }
    groups.push({
      id: gid,
      provider: 'okta',
      name,
      memberUserIds,
      mappedK8sGroup: asStr(profile?.mappedK8sGroup ?? g.mappedK8sGroup) || undefined,
      mappedCloudRoles: asStrArr(profile?.mappedCloudRoles ?? g.mappedCloudRoles).length > 0
        ? asStrArr(profile?.mappedCloudRoles ?? g.mappedCloudRoles)
        : undefined,
      mappedGithubOrgAdmin: asStr(profile?.mappedGithubOrgAdmin ?? g.mappedGithubOrgAdmin) || undefined,
      sourceFile: oktaFilename,
      sourceLine: 1,
    });
  }

  // Normalize Users
  const users: IdpUserRecord[] = [];
  for (const u of rawUsers) {
    const uid = asStr(u.id);
    if (!uid) continue;
    const profile = asRec(u.profile);
    const email = asStr(profile?.email) || asStr(profile?.login) || uid;
    const first = asStr(profile?.firstName);
    const last = asStr(profile?.lastName);
    const displayName = `${first} ${last}`.trim() || asStr(u.displayName) || email;
    const rawStatus = asStr(u.status).toUpperCase();
    const status: IdpUserRecord['status'] =
      rawStatus === 'SUSPENDED'
        ? 'SUSPENDED'
        : rawStatus === 'STAGED'
          ? 'STAGED'
          : rawStatus === 'DEPROVISIONED'
            ? 'DEPROVISIONED'
            : 'ACTIVE';
    const factors = asArr(u.factors ?? asRec(u._embedded)?.factors);
    const mfaEnrolled =
      u.mfaEnrolled === true ||
      factors.some((f) => asStr(asRec(f)?.status).toUpperCase() === 'ACTIVE');
    const phishingResistantMfa =
      u.phishingResistantMfa === true ||
      factors.some((f) => {
        const fr = asRec(f);
        const ft = asStr(fr?.factorType).toLowerCase();
        return (ft === 'webauthn' || ft === 'u2f' || ft === 'fido2') && asStr(fr?.status).toUpperCase() === 'ACTIVE';
      });
    const isSuperAdmin =
      u.isSuperAdmin === true ||
      asArr(u.roles).some((r) => /SUPER_ADMIN/i.test(asStr(asRec(r)?.type ?? r)));

    const groupIds = [...new Set([...(groupIdsByUser.get(uid) ?? []), ...asStrArr(u.groupIds)])];
    users.push({
      id: uid,
      provider: 'okta',
      email,
      displayName,
      status,
      mfaEnrolled,
      phishingResistantMfa,
      isSuperAdmin,
      groupIds,
      ...(u.hasStaticApiToken === true ? { hasStaticApiToken: true } : {}),
      sourceFile: oktaFilename,
      sourceLine: 1,
    });
  }

  // Normalize Apps
  const apps: IdpAppMapping[] = [];
  for (const a of rawApps) {
    const aid = asStr(a.id);
    if (!aid) continue;
    const appName = asStr(a.label) || asStr(a.name) || aid;
    const settings = asRec(asRec(a.settings)?.app) ?? asRec(a.settings) ?? {};
    const rawKind = asStr(a.appKind);
    const appKind: IdpAppMapping['appKind'] =
      rawKind === 'aws-sso' ||
      rawKind === 'gcp-sso' ||
      rawKind === 'azure-sso' ||
      rawKind === 'github-org' ||
      rawKind === 'k8s-oidc'
        ? rawKind
        : /amazon|aws/i.test(appName)
          ? 'aws-sso'
          : /google|gcp/i.test(appName)
            ? 'gcp-sso'
            : /azure|microsoft/i.test(appName)
              ? 'azure-sso'
              : /github/i.test(appName)
                ? 'github-org'
                : /kubernetes|k8s|eks|gke|aks/i.test(appName)
                  ? 'k8s-oidc'
                  : 'other';

    const targetRoles = asStrArr(a.targetRoles ?? settings.targetRoles ?? settings.awsRoleArn);
    const assignedGroupIds = [
      ...new Set([
        ...asStrArr(a.assignedGroupIds),
        ...asArr(asRec(a._embedded)?.groups).map((g) => asStr(asRec(g)?.id)).filter(Boolean),
      ]),
    ];
    const assignedUserIds = [
      ...new Set([
        ...asStrArr(a.assignedUserIds),
        ...asArr(asRec(a._embedded)?.users).map((u) => asStr(asRec(u)?.id)).filter(Boolean),
      ]),
    ];

    apps.push({
      id: aid,
      provider: 'okta',
      appName,
      appKind,
      assignedGroupIds,
      assignedUserIds,
      targetRoles,
      targetGithubOrg: asStr(a.targetGithubOrg ?? settings.githubOrg) || undefined,
      targetK8sGroup: asStr(a.targetK8sGroup ?? settings.k8sGroup) || undefined,
      requiresMfa: a.requiresMfa === true || (a.requiresMfa !== false && policyRequiresMfa),
      requiresPhishingResistantMfa:
        a.requiresPhishingResistantMfa === true ||
        (a.requiresPhishingResistantMfa !== false && policyRequiresPhishingResistant),
      sourceFile: oktaFilename,
      sourceLine: 1,
    });
  }

  const input: SourceInput = {
    filename: oktaFilename,
    content: JSON.stringify(
      {
        kind: 'OktaExport',
        provider: 'okta',
        domain: cleanDomain,
        users,
        groups,
        apps,
        policies: rawPolicies,
      },
      null,
      2
    ),
  };

  return {
    provider: 'okta',
    targetId: cleanDomain,
    inputs: [input],
    documentsCollected: users.length + groups.length + apps.length + rawPolicies.length,
    retries,
    truncated: tracker.truncated,
    completionReason: tracker.completionReason,
    ...(tracker.warnings.length > 0 ? { warnings: tracker.warnings } : {}),
  };
}

export async function collectOktaLive(
  transport: CollectorTransport,
  opts: OktaCollectOptions = {}
): Promise<SourceInput[]> {
  const domains =
    opts.domains && opts.domains.length > 0
      ? opts.domains
      : opts.domain
        ? [opts.domain]
        : ['default.okta.com'];
  const allInputs: SourceInput[] = [];
  for (const dom of domains) {
    const res = await collectOktaTenant(transport, dom, opts);
    allInputs.push(...res.inputs);
  }
  return allInputs;
}
