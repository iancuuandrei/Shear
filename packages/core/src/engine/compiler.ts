import type {
  AttackEdgeKind,
  CompiledGraph,
  EdgeEvidenceState,
  GraphEdge,
  GraphNode,
  RemediationKind,
  RuntimeTelemetrySummary,
  Severity,
  WorkloadCveContext,
} from '../model/types.js';
import { TECHNIQUES } from '../model/techniques.js';
import type { ParsedDocument, PolicyRule, SourceInput } from '../parser/k8sParser.js';
import { parseManifests } from '../parser/k8sParser.js';
import { parseSupplyChainInputs } from '../parser/sbomParser.js';
import { enrichAndClassifyVulnerabilities } from '../intel/threatIntel.js';
import { attachSupplyChainAndCves } from './cveCompiler.js';
import { parseCicdInputs } from '../parser/cicdParser.js';
import { compileCicdAndGitOps } from './cicdCompiler.js';
import { parseMultiCloudTerraform } from '../parser/multiCloudParser.js';
import { isTerraformPlanOrStateJson, parseTerraformPlanOrStateInputs } from '../parser/terraformPlanParser.js';
import { compileMultiCloudGraph } from './multiCloudCompiler.js';
import { parseRuntimeTelemetry } from '../parser/ebpfParser.js';
import { compileMeshPolicies } from './meshCompiler.js';
import { fuseRuntimeTelemetry } from './ebpfFusion.js';
import {
  detectSourceLanguage,
  evaluateCodeReachability,
  type EvaluateCodeReachabilityOptions,
} from '../reachability/callGraph.js';
import { isExternalReachabilityInput } from '../reachability/externalReachability.js';
import { parseIdpAndGuardrails } from '../parser/idpParser.js';
import { compileIdpAndGuardrails } from './idpCompiler.js';

export interface CompileOptions {
  /** Exposure policy when SBOM/scanner inputs match a workload (default: 'cve-gated'). */
  exposureModel?: 'cve-gated' | 'assumed-breach';
  /** Optional default repository name (`owner/repo`) for local GitHub Actions workflow files. */
  repoName?: string;
  /** Optional pre-parsed eBPF runtime telemetry (Hubble/Tetragon/Falco). */
  runtimeTelemetry?: RuntimeTelemetrySummary;
  /** Optional observation window in seconds when parsing inline eBPF telemetry inputs. */
  windowSeconds?: number;
  /** Optional application source files for 7-Layer Call-Graph CVE Reachability. */
  sourceFiles?: SourceInput[];
  /** Optional explicit workloadId -> source files mapping for multi-service repos. */
  workloadSourceMap?: Map<string, SourceInput[]>;
  /** Optional 7-Layer Call-Graph reachability options (sourceInventoryComplete, buildManifest, SCIP/govulncheck/runtimeTrace, etc.). */
  callGraphOptions?: EvaluateCodeReachabilityOptions;
}

const WORKLOAD_KINDS = new Set([
  'Pod',
  'Deployment',
  'DaemonSet',
  'StatefulSet',
  'ReplicaSet',
  'ReplicationController',
  'Job',
  'CronJob',
]);

const RUNTIME_SOCKET_PATTERNS = [
  'docker.sock',
  'containerd.sock',
  'crio.sock',
  'dockershim.sock',
  'cri-dockerd.sock',
];

const RUNTIME_SOCKET_DIRS = [
  '/var/run/docker',
  '/run/docker',
  '/var/run/containerd',
  '/run/containerd',
  '/var/run/crio',
  '/run/crio',
  '/var/run/cri-dockerd',
  '/run/cri-dockerd',
];

const PREFIX_SENSITIVE_HOST_PATHS = [
  '/etc',
  '/proc',
  '/sys',
  '/root',
  '/dev',
  '/lib/modules',
  '/var/log',
  '/var/lib/kubelet',
  '/var/lib/etcd',
  '/var/lib/docker',
  '/var/lib/containerd',
  '/var/run/secrets',
];

const EXACT_SENSITIVE_HOST_PATHS = new Set(['/', '/var/run', '/run']);

const GATEWAY_ROUTE_KINDS = new Set([
  'HTTPRoute',
  'GRPCRoute',
  'TLSRoute',
  'TCPRoute',
  'UDPRoute',
]);

// Linux kernel container-escape capabilities (normalized without optional CAP_ prefix)
const DANGEROUS_CAPS = new Set([
  'SYS_ADMIN',
  'SYS_MODULE',
  'SYS_PTRACE',
  'DAC_READ_SEARCH',
  'DAC_OVERRIDE',
  'SYS_RAWIO',
  'SYS_CHROOT',
  'MAC_ADMIN',
  'MAC_OVERRIDE',
  'SETPCAP',
  'SYS_BOOT',
  'BPF',
  'ALL',
]);

const BUILTIN_CLUSTER_ROLES: Record<string, PolicyRule[]> = {
  'cluster-admin': [{ apiGroups: ['*'], resources: ['*'], verbs: ['*'] }],
  admin: [
    { apiGroups: [''], resources: ['pods', 'pods/exec', 'pods/attach', 'secrets', 'serviceaccounts', 'serviceaccounts/token'], verbs: ['*'] },
    { apiGroups: ['apps'], resources: ['deployments', 'daemonsets', 'statefulsets', 'replicasets'], verbs: ['*'] },
    { apiGroups: ['rbac.authorization.k8s.io'], resources: ['roles', 'rolebindings'], verbs: ['*'] },
  ],
  edit: [
    { apiGroups: [''], resources: ['pods', 'pods/exec', 'pods/attach', 'secrets', 'serviceaccounts', 'serviceaccounts/token'], verbs: ['create', 'delete', 'get', 'list', 'patch', 'update', 'watch'] },
    { apiGroups: ['apps'], resources: ['deployments', 'daemonsets', 'statefulsets', 'replicasets'], verbs: ['create', 'delete', 'get', 'list', 'patch', 'update', 'watch'] },
  ],
  view: [
    { apiGroups: [''], resources: ['pods', 'services', 'configmaps'], verbs: ['get', 'list', 'watch'] },
  ],
};

function asRec(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
}

function asArr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

function matchesSelector(
  labels: Record<string, string> | undefined,
  selector: Record<string, string> | undefined
): boolean {
  if (!selector || Object.keys(selector).length === 0) return false;
  if (!labels) return false;
  for (const [k, v] of Object.entries(selector)) {
    if (labels[k] === undefined || String(labels[k]) !== String(v)) return false;
  }
  return true;
}

const WILDCARD_RE_CACHE = new Map<string, RegExp>();

function matchesWildcard(pattern: string, target: string): boolean {
  if (pattern === '*') return true;
  if (!pattern.includes('*')) return pattern.toLowerCase() === target.toLowerCase();
  let re = WILDCARD_RE_CACHE.get(pattern);
  if (!re) {
    const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
    re = new RegExp(`^${escaped}$`, 'i');
    WILDCARD_RE_CACHE.set(pattern, re);
  }
  return re.test(target);
}

function ruleMatches(
  rule: PolicyRule,
  apiGroup: string,
  resource: string,
  verbs: string[],
  targetName?: string
): boolean {
  const groups = rule.apiGroups ?? [''];
  const resources = rule.resources ?? [];
  const ruleVerbs = rule.verbs ?? [];

  const groupOk = groups.some((g) => g === '*' || g === apiGroup);
  if (!groupOk) return false;

  const slashIdx = resource.indexOf('/');
  const subWildcard = slashIdx >= 0 ? `*/${resource.slice(slashIdx + 1)}` : null;
  const resourceOk = resources.some(
    (r) => r === '*' || r === resource || (subWildcard !== null && r === subWildcard)
  );
  if (!resourceOk) return false;

  const verbOk = ruleVerbs.some((v) => v === '*' || verbs.includes(v));
  if (!verbOk) return false;

  // Respect Kubernetes resourceNames scoping (eliminates false positives!)
  if (rule.resourceNames && rule.resourceNames.length > 0) {
    if (!targetName) return false;
    if (!rule.resourceNames.includes(targetName)) return false;
  }

  return true;
}

function isSensitiveHostPath(path: string): 'socket' | 'root' | null {
  const normalized = path.replace(/\/+$/, '') || '/';
  if (
    RUNTIME_SOCKET_PATTERNS.some((p) => normalized.includes(p)) ||
    RUNTIME_SOCKET_DIRS.some((d) => normalized === d || normalized.startsWith(`${d}/`))
  ) {
    return 'socket';
  }
  if (EXACT_SENSITIVE_HOST_PATHS.has(normalized)) {
    return 'root';
  }
  if (
    PREFIX_SENSITIVE_HOST_PATHS.some(
      (sp) => normalized === sp || normalized.startsWith(`${sp}/`)
    )
  ) {
    return 'root';
  }
  return null;
}

function toleratesControlPlane(podSpec: Record<string, unknown>): boolean {
  for (const raw of asArr(podSpec.tolerations)) {
    const t = asRec(raw);
    if (!t) continue;
    const key = t.key ? String(t.key) : '';
    const op = String(t.operator ?? 'Equal');
    if (
      key === 'node-role.kubernetes.io/control-plane' ||
      key === 'node-role.kubernetes.io/master' ||
      (!key && op === 'Exists')
    ) {
      return true;
    }
  }
  return false;
}

function extractPodSpec(doc: ParsedDocument): {
  podSpec: Record<string, unknown> | undefined;
  podLabels: Record<string, string>;
} {
  const spec = asRec(doc.spec);
  if (!spec) return { podSpec: undefined, podLabels: doc.metadata.labels ?? {} };

  if (doc.kind === 'Pod') {
    return { podSpec: spec, podLabels: doc.metadata.labels ?? {} };
  }
  if (doc.kind === 'CronJob') {
    const jt = asRec(spec.jobTemplate);
    const jSpec = asRec(jt?.spec);
    const tmpl = asRec(jSpec?.template);
    const tmplMeta = asRec(tmpl?.metadata);
    return {
      podSpec: asRec(tmpl?.spec),
      podLabels: {
        ...(doc.metadata.labels ?? {}),
        ...((asRec(tmplMeta?.labels) as Record<string, string>) ?? {}),
      },
    };
  }
  const tmpl = asRec(spec.template);
  const tmplMeta = asRec(tmpl?.metadata);
  return {
    podSpec: asRec(tmpl?.spec),
    podLabels: {
      ...(doc.metadata.labels ?? {}),
      ...((asRec(tmplMeta?.labels) as Record<string, string>) ?? {}),
    },
  };
}

function isCloudAdminAction(action: string, resource: string): boolean {
  const a = action.toLowerCase();
  const r = resource.trim();
  if ((a === '*' || a === '*:*') && (r === '*' || r.endsWith(':*'))) return true;
  if (a === 'iam:*' && r === '*') return true;
  return false;
}

const CLOUD_ESCALATION_TARGETS = [
  'iam:attachuserpolicy',
  'iam:attachgrouppolicy',
  'iam:attachrolepolicy',
  'iam:putuserpolicy',
  'iam:putgrouppolicy',
  'iam:putrolepolicy',
  'iam:createpolicyversion',
  'iam:setdefaultpolicyversion',
  'iam:updateassumerolepolicy',
  'iam:createaccesskey',
  'iam:createloginprofile',
  'iam:updateloginprofile',
  'iam:addusertogroup',
  'lambda:updatefunctioncode',
  'ec2-instance-connect:sendsshpublickey',
  'ssm:sendcommand',
  'ssm:startsession',
  'sagemaker:createpresignednotebookinstanceurl',
  'cloudformation:updatestack',
  'glue:updatedevendpoint',
  'sts:assumerole',
  // GCP & Azure privilege-escalation actions
  'iam.serviceaccounts.actas',
  'iam.serviceaccounts.getaccesstoken',
  'iam.roles.update',
  'resourcemanager.projects.setiampolicy',
  'microsoft.authorization/roleassignments/write',
];

const PASSROLE_COMPUTE_ACTIONS = [
  'ec2:runinstances',
  'lambda:createfunction',
  'ecs:runtask',
  'ecs:registertaskdefinition',
  'glue:createdevendpoint',
  'glue:createjob',
  'cloudformation:createstack',
  'codebuild:createproject',
  'sagemaker:createnotebookinstance',
  'sagemaker:createtrainingjob',
  'sagemaker:createprocessingjob',
  'datapipeline:createpipeline',
];

function isCloudEscalationAction(action: string): boolean {
  const a = action.toLowerCase();
  return CLOUD_ESCALATION_TARGETS.some((target) => matchesWildcard(a, target));
}

function isExplicitlyDenied(
  action: string,
  resource: string,
  denies: Array<{ actions: string[]; resources: string[] }>
): boolean {
  const a = action.toLowerCase();
  for (const d of denies) {
    const actHit = d.actions.some((da) => matchesWildcard(da.toLowerCase(), a));
    if (!actHit) continue;
    const resHit = d.resources.some((dr) => dr === '*' || matchesWildcard(dr, resource));
    if (resHit) return true;
  }
  return false;
}

export function compileClusterGraph(
  clusterName: string,
  inputs: SourceInput[],
  options?: CompileOptions
): CompiledGraph {
  const tfPlanInputs = inputs.filter((inp) => isTerraformPlanOrStateJson(inp.filename, inp.content));
  const tfPlanResult = tfPlanInputs.length > 0 ? parseTerraformPlanOrStateInputs(tfPlanInputs) : undefined;
  const parsed = parseManifests(inputs);
  if (tfPlanResult) {
    const addedFromPlan = tfPlanResult.k8sDocuments.length + tfPlanResult.awsIamDocuments.length;
    if (tfPlanResult.k8sDocuments.length > 0) parsed.documents.push(...tfPlanResult.k8sDocuments);
    if (tfPlanResult.awsIamDocuments.length > 0) parsed.documents.push(...tfPlanResult.awsIamDocuments);
    if (addedFromPlan > 0) {
      parsed.coverage.totalDocumentsSeen += addedFromPlan;
      parsed.coverage.acceptedDocuments += addedFromPlan;
      parsed.coverage.complete =
        parsed.coverage.malformedDocuments === 0 &&
        parsed.coverage.unsupportedDocuments === 0 &&
        parsed.coverage.acceptedDocuments > 0;
    }
    for (const { sourceFile, address, paths } of tfPlanResult.unknownValues) {
      const locations = paths.map((pointer) => pointer || '(entire resource)').join(', ');
      const warning = `${sourceFile}: unresolved Terraform plan values for ${address}: ${locations}`;
      parsed.coverage.complete = false;
      parsed.coverage.warnings.push(warning);
      parsed.warnings.push(warning);
    }
  }
  const compileStart = performance.now();

  const nodeMap = new Map<string, GraphNode>();
  const edgeMap = new Map<string, GraphEdge>();

  const ensureNode = (node: GraphNode): GraphNode => {
    const existing = nodeMap.get(node.id);
    if (existing) {
      // Merge higher-priority flags & provenance when an implicit ref gets materialized
      if (existing.sourceFile === 'implicit' && node.sourceFile !== 'implicit') {
        existing.sourceFile = node.sourceFile;
        existing.sourceLine = node.sourceLine;
      }
      existing.tierZero = existing.tierZero || node.tierZero;
      existing.isEntryPoint = existing.isEntryPoint || node.isEntryPoint;
      existing.internetExposed = existing.internetExposed || node.internetExposed;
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

  let edgeSeq = 0;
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
    evidenceState?: EdgeEvidenceState;
  }): void => {
    if (params.from === params.to) return;
    // Deduplicate identical semantic edges
    const dedupKey = `${params.from}|${params.to}|${params.kind}|${params.cutId}`;
    if (edgeMap.has(dedupKey)) return;

    const meta = TECHNIQUES[params.kind];
    edgeMap.set(dedupKey, {
      id: `e${++edgeSeq}`,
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
      evidenceState: params.evidenceState ?? 'PROVEN',
    });
  };

  // Canonical Tier Zero Crown Jewels
  const TZ_CLUSTER_ADMIN = 'tz:cluster-admin';
  const TZ_NODE_ROOT = 'tz:node-root';
  const TZ_CLOUD_ADMIN = 'tz:cloud-admin';
  const TZ_CLUSTER_SECRETS = 'tz:cluster-secrets';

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

  ensureNode({
    id: TZ_NODE_ROOT,
    label: 'CrownJewel',
    kind: 'NodeRoot',
    name: 'node-root',
    namespace: 'cluster',
    tierZero: true,
    isEntryPoint: false,
    internetExposed: false,
    riskScore: 95,
    summary: 'Tier Zero: Root host execution on Kubernetes cluster nodes',
    sourceFile: 'tier-zero',
    sourceLine: 0,
    metadata: { tierZeroType: 'host-root' },
  });

  ensureNode({
    id: TZ_CLUSTER_SECRETS,
    label: 'CrownJewel',
    kind: 'ClusterSecrets',
    name: 'cluster-secrets',
    namespace: 'cluster',
    tierZero: true,
    isEntryPoint: false,
    internetExposed: false,
    riskScore: 92,
    summary: 'Tier Zero: Unrestricted read access to all Kubernetes Secrets cluster-wide',
    sourceFile: 'tier-zero',
    sourceLine: 0,
    metadata: { tierZeroType: 'credential-store' },
  });

  const INTERNET_ID = 'entry:internet';

  // Index parsed documents by category
  const namespaces = new Map<string, { psaEnforce: string; doc?: ParsedDocument }>();
  const serviceAccounts = new Map<string, ParsedDocument>(); // key: ns/name
  const roles = new Map<string, ParsedDocument>(); // key: ns/name
  const rolesByNs = new Map<string, ParsedDocument[]>();
  const clusterRoles = new Map<string, ParsedDocument>(); // key: name
  const roleBindings: ParsedDocument[] = [];
  const clusterRoleBindings: ParsedDocument[] = [];
  type WorkloadRecord = {
    doc: ParsedDocument;
    id: string;
    ns: string;
    podSpec: Record<string, unknown>;
    podLabels: Record<string, string>;
    saName: string;
    nodeName?: string;
    images: string[];
  };
  const workloadDocs: WorkloadRecord[] = [];
  const workloadsByNs = new Map<string, WorkloadRecord[]>();
  const workloadImages: Record<string, string[]> = {};
  const workloadContexts = new Map<string, WorkloadCveContext>();
  const secrets = new Map<string, ParsedDocument>(); // key: ns/name
  const services = new Map<string, ParsedDocument>(); // key: ns/name
  const ingresses: ParsedDocument[] = [];
  const gatewayRoutes: ParsedDocument[] = [];
  const nodes = new Map<string, { doc?: ParsedDocument; isControlPlane: boolean; cloudProfileArn?: string }>();
  const cloudRoles = new Map<string, ParsedDocument>(); // key: arn or name
  const networkPolicies: ParsedDocument[] = [];

  const trackNs = (ns?: string): string => {
    const clean = ns || 'default';
    if (!namespaces.has(clean)) {
      namespaces.set(clean, { psaEnforce: 'privileged' });
    }
    return clean;
  };

  // Pass 1: Collect & normalize all Kubernetes and Cloud IAM resources
  for (const doc of parsed.documents) {
    const ns = doc.metadata.namespace ? trackNs(doc.metadata.namespace) : undefined;
    switch (doc.kind) {
      case 'Namespace': {
        const psa = doc.metadata.labels?.['pod-security.kubernetes.io/enforce'] ?? 'privileged';
        namespaces.set(doc.metadata.name, { psaEnforce: psa, doc });
        break;
      }
      case 'ServiceAccount': {
        const safeNs = trackNs(ns);
        serviceAccounts.set(`${safeNs}/${doc.metadata.name}`, doc);
        break;
      }
      case 'Role': {
        const safeNs = trackNs(ns);
        roles.set(`${safeNs}/${doc.metadata.name}`, doc);
        let list = rolesByNs.get(safeNs);
        if (!list) {
          list = [];
          rolesByNs.set(safeNs, list);
        }
        list.push(doc);
        break;
      }
      case 'ClusterRole': {
        clusterRoles.set(doc.metadata.name, doc);
        break;
      }
      case 'RoleBinding': {
        trackNs(ns);
        roleBindings.push(doc);
        break;
      }
      case 'ClusterRoleBinding': {
        clusterRoleBindings.push(doc);
        break;
      }
      case 'Secret': {
        const safeNs = trackNs(ns);
        secrets.set(`${safeNs}/${doc.metadata.name}`, doc);
        break;
      }
      case 'Service': {
        const safeNs = trackNs(ns);
        services.set(`${safeNs}/${doc.metadata.name}`, doc);
        break;
      }
      case 'Ingress': {
        trackNs(ns);
        ingresses.push(doc);
        break;
      }
      case 'Node': {
        const labels = doc.metadata.labels ?? {};
        const isCp =
          'node-role.kubernetes.io/control-plane' in labels ||
          'node-role.kubernetes.io/master' in labels ||
          doc.metadata.name.includes('control-plane') ||
          doc.metadata.name.includes('master');
        const cloudProfileArn = doc.metadata.annotations?.['kubecut.io/instance-profile-arn'];
        nodes.set(doc.metadata.name, { doc, isControlPlane: isCp, cloudProfileArn });
        break;
      }
      case 'CloudIAMRole': {
        const key = doc.arn ?? doc.metadata.name;
        cloudRoles.set(key, doc);
        break;
      }
      case 'NetworkPolicy': {
        trackNs(ns);
        networkPolicies.push(doc);
        break;
      }
      default: {
        if (GATEWAY_ROUTE_KINDS.has(doc.kind) && !doc.apiVersion.startsWith('networking.istio.io/')) {
          trackNs(ns);
          gatewayRoutes.push(doc);
        } else if (WORKLOAD_KINDS.has(doc.kind)) {
          const safeNs = trackNs(ns);
          const { podSpec, podLabels } = extractPodSpec(doc);
          if (podSpec) {
            const saName = String(
              podSpec.serviceAccountName ?? podSpec.serviceAccount ?? 'default'
            );
            const nodeName = podSpec.nodeName ? String(podSpec.nodeName) : undefined;
            if (nodeName && !nodes.has(nodeName)) {
              nodes.set(nodeName, {
                isControlPlane: nodeName.includes('control-plane') || nodeName.includes('master'),
              });
            }
            const rec: WorkloadRecord = {
              doc,
              id: `wl:${safeNs}/${doc.kind.toLowerCase()}/${doc.metadata.name}`,
              ns: safeNs,
              podSpec,
              podLabels,
              saName,
              nodeName,
              images: [],
            };
            workloadDocs.push(rec);
            let wList = workloadsByNs.get(safeNs);
            if (!wList) {
              wList = [];
              workloadsByNs.set(safeNs, wList);
            }
            wList.push(rec);
          }
        }
      }
    }
  }

  // Ensure at least one worker Node exists if workloads are present
  if (nodes.size === 0 && workloadDocs.length > 0) {
    nodes.set('worker-node-1', { isControlPlane: false });
  }

  // Materialize Nodes
  for (const [nodeName, info] of nodes.entries()) {
    const nodeId = `node:${nodeName}`;
    ensureNode({
      id: nodeId,
      label: 'Node',
      kind: info.isControlPlane ? 'ControlPlaneNode' : 'WorkerNode',
      name: nodeName,
      namespace: 'cluster',
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: info.isControlPlane ? 98 : 85,
      summary: info.isControlPlane
        ? `Control-plane node ${nodeName} hosting kube-apiserver and etcd`
        : `Worker node ${nodeName} hosting scheduled workloads`,
      sourceFile: info.doc?.__sourceFile ?? 'implicit',
      sourceLine: info.doc?.__sourceLine ?? 0,
      metadata: { isControlPlane: info.isControlPlane },
    });

    addEdge({
      from: nodeId,
      to: TZ_NODE_ROOT,
      kind: 'NODE_ROOT_TAKEOVER',
      cutId: `node-iso:${nodeName}`,
      remediable: false,
      remediationKind: 'none',
      remediationTitle: 'Host Compromise Impact',
      remediationSummary: `Root execution on ${nodeName} constitutes Tier Zero node compromise.`,
      remediationPatch: '# Prevent container escape upstream before node compromise occurs.',
      reason: `Compromising ${nodeName} gives full root control over the host OS and kubelet.`,
      sourceFile: info.doc?.__sourceFile ?? 'implicit',
      sourceLine: info.doc?.__sourceLine ?? 0,
      resourceRef: `Node/${nodeName}`,
    });

    if (info.isControlPlane) {
      addEdge({
        from: nodeId,
        to: TZ_CLUSTER_ADMIN,
        kind: 'CONTROL_PLANE_TAKEOVER',
        cutId: `node-cp:${nodeName}`,
        remediable: false,
        remediationKind: 'none',
        remediationTitle: 'Control-Plane Node Exposure',
        remediationSummary: `Do not schedule untrusted or privileged workloads on control-plane node ${nodeName}.`,
        remediationPatch: `kubectl taint nodes ${nodeName} node-role.kubernetes.io/control-plane:NoSchedule`,
        reason: `Root access on control-plane node ${nodeName} exposes etcd and kube-apiserver PKI keys.`,
        sourceFile: info.doc?.__sourceFile ?? 'implicit',
        sourceLine: info.doc?.__sourceLine ?? 0,
        resourceRef: `Node/${nodeName}`,
      });
    }
  }

  // O(1) indexed ServiceAccount registries (eliminates full nodeMap scans in RBAC compilation)
  const allServiceAccounts: GraphNode[] = [];
  const serviceAccountsByNs = new Map<string, GraphNode[]>();
  const indexedSaIds = new Set<string>();

  // Helper to ensure ServiceAccount node exists
  const ensureSA = (ns: string, name: string): string => {
    const key = `${ns}/${name}`;
    const doc = serviceAccounts.get(key);
    const id = `sa:${key}`;
    const annotations = doc?.metadata.annotations ?? {};
    const irsaArn = annotations['eks.amazonaws.com/role-arn'] ?? '';
    const gcpSa = annotations['iam.gke.io/gcp-service-account'] ?? '';
    const azureClientId = annotations['azure.workload.identity/client-id'] ?? '';
    const automount = doc?.automountServiceAccountToken !== false;

    const node = ensureNode({
      id,
      label: 'Principal',
      kind: 'ServiceAccount',
      name,
      namespace: ns,
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: irsaArn || gcpSa || azureClientId ? 55 : 25,
      summary: `ServiceAccount ${ns}/${name}${irsaArn ? ` (IRSA: ${irsaArn.split('/').pop()})` : ''}${!automount ? ' [automount disabled]' : ''}`,
      sourceFile: doc?.__sourceFile ?? 'implicit',
      sourceLine: doc?.__sourceLine ?? 0,
      metadata: {
        automountServiceAccountToken: automount,
        irsaArn,
        gcpSa,
        azureClientId,
      },
    });
    if (!indexedSaIds.has(id)) {
      indexedSaIds.add(id);
      allServiceAccounts.push(node);
      let nsList = serviceAccountsByNs.get(ns);
      if (!nsList) {
        nsList = [];
        serviceAccountsByNs.set(ns, nsList);
      }
      nsList.push(node);
    }
    return id;
  };

  // Materialize all declared ServiceAccounts
  for (const [, saDoc] of serviceAccounts.entries()) {
    ensureSA(saDoc.metadata.namespace || 'default', saDoc.metadata.name);
  }

  // Materialize Secrets
  type SecretMeta = {
    id: string;
    ns: string;
    name: string;
    saTarget?: string;
    cloudRoleArn?: string;
    doc: ParsedDocument;
  };
  const secretMetadataMap = new Map<string, SecretMeta>();
  const allSecretsList: SecretMeta[] = [];
  const secretsByNs = new Map<string, SecretMeta[]>();
  for (const [key, sDoc] of secrets.entries()) {
    const ns = sDoc.metadata.namespace || 'default';
    const id = `secret:${key}`;
    const saAnno = sDoc.metadata.annotations?.['kubernetes.io/service-account.name'];
    const isSaToken =
      sDoc.type === 'kubernetes.io/service-account-token' || Boolean(saAnno);
    const cloudRoleAnno = sDoc.metadata.annotations?.['kubecut.io/cloud-role-arn'];
    const keys = [...Object.keys(sDoc.data ?? {}), ...Object.keys(sDoc.stringData ?? {})];
    const looksLikeCloudCred =
      Boolean(cloudRoleAnno) ||
      keys.some((k) =>
        /aws_access_key|aws_secret|gcp_key|google_application_credentials|azure_client_secret|kubeconfig/i.test(
          k
        )
      );

    ensureNode({
      id,
      label: 'Secret',
      kind: 'Secret',
      name: sDoc.metadata.name,
      namespace: ns,
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: isSaToken || looksLikeCloudCred ? 75 : 40,
      summary: `Secret ${ns}/${sDoc.metadata.name}${isSaToken ? ` (SA token for ${saAnno ?? 'unknown'})` : looksLikeCloudCred ? ' (cloud credentials)' : ''}`,
      sourceFile: sDoc.__sourceFile,
      sourceLine: sDoc.__sourceLine,
      metadata: {
        secretType: sDoc.type ?? 'Opaque',
        isSaToken,
        looksLikeCloudCred,
      },
    });

    const secMeta: SecretMeta = {
      id,
      ns,
      name: sDoc.metadata.name,
      saTarget: saAnno,
      cloudRoleArn: cloudRoleAnno,
      doc: sDoc,
    };
    secretMetadataMap.set(key, secMeta);
    allSecretsList.push(secMeta);
    let secNsList = secretsByNs.get(ns);
    if (!secNsList) {
      secNsList = [];
      secretsByNs.set(ns, secNsList);
    }
    secNsList.push(secMeta);

    if (isSaToken && saAnno) {
      const saId = ensureSA(ns, saAnno);
      addEdge({
        from: id,
        to: saId,
        kind: 'SECRET_READ_SA_TOKEN',
        cutId: `secret-sa-token:${ns}/${sDoc.metadata.name}`,
        remediable: true,
        remediationKind: 'narrow-role-rule',
        remediationTitle: `Delete static SA token Secret ${ns}/${sDoc.metadata.name}`,
        remediationSummary: `Static ServiceAccount token Secret grants permanent credentials for ${ns}/${saAnno}. Migrate to bound projected tokens.`,
        remediationPatch: `kubectl delete secret ${sDoc.metadata.name} -n ${ns}`,
        reason: `Secret ${ns}/${sDoc.metadata.name} stores a bearer JWT for ServiceAccount ${ns}/${saAnno}.`,
        sourceFile: sDoc.__sourceFile,
        sourceLine: sDoc.__sourceLine,
        resourceRef: `Secret/${ns}/${sDoc.metadata.name}`,
      });
    }
  }

  // Materialize Cloud IAM Roles (from explicit CloudIAMRole docs OR SA IRSA/WI annotations)
  const ensureCloudRole = (
    arnOrName: string,
    provider: 'aws' | 'gcp' | 'azure',
    sourceFile: string,
    sourceLine: number
  ): string => {
    const shortName = arnOrName.includes('/')
      ? arnOrName.split('/').pop()!
      : arnOrName.split('@')[0];
    const id = `cloud:${arnOrName}`;
    ensureNode({
      id,
      label: 'CloudRole',
      kind: provider === 'aws' ? 'AWSRole' : provider === 'gcp' ? 'GCPServiceAccount' : 'AzureIdentity',
      name: shortName,
      namespace: provider,
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: 70,
      summary: `Cloud IAM ${provider.toUpperCase()} role ${shortName} (${arnOrName})`,
      sourceFile,
      sourceLine,
      metadata: { arn: arnOrName, provider },
    });
    return id;
  };

  let hasCloudSurface = cloudRoles.size > 0;

  // Wire CloudIAMRole policies -> CloudAdmin / AssumeRole / Escalation
  for (const [key, crDoc] of cloudRoles.entries()) {
    const arn = crDoc.arn ?? key;
    const provider = crDoc.provider ?? 'aws';
    const crId = ensureCloudRole(arn, provider, crDoc.__sourceFile, crDoc.__sourceLine);
    hasCloudSurface = true;

    const managed = crDoc.managedPolicyArns ?? [];
    const statements = crDoc.policies ?? [];

    const hasAdminManaged = managed.some((a) => {
      const low = a.toLowerCase();
      return (
        a.endsWith('/AdministratorAccess') ||
        a.endsWith('/IAMFullAccess') ||
        low === 'roles/owner' ||
        low === 'roles/editor' ||
        low === 'roles/iam.securityadmin' ||
        low === 'roles/iam.serviceaccounttokencreator' ||
        low === 'owner' ||
        low === 'user access administrator' ||
        low === 'role based access control administrator' ||
        low.includes('/owner')
      );
    });

    const unconditionalDenies = statements
      .filter((s) => s.effect === 'Deny' && !s.hasCondition)
      .map((s) => ({ actions: s.actions, resources: s.resources }));

    const allowRoleHasPassRole = statements.some(
      (s) =>
        s.effect === 'Allow' &&
        s.actions.some((act) => matchesWildcard(act.toLowerCase(), 'iam:passrole')) &&
        s.resources.some((res) => !isExplicitlyDenied('iam:passrole', res, unconditionalDenies))
    );
    const allowRoleHasPassRoleCompute =
      allowRoleHasPassRole &&
      statements.some(
        (s) =>
          s.effect === 'Allow' &&
          s.actions.some((act) => {
            const al = act.toLowerCase();
            return PASSROLE_COMPUTE_ACTIONS.some(
              (target) =>
                matchesWildcard(al, target) &&
                s.resources.some((res) => !isExplicitlyDenied(target, res, unconditionalDenies))
            );
          })
      );

    let reachesCloudAdmin = hasAdminManaged;
    let adminReason = hasAdminManaged
      ? `Role ${crDoc.metadata.name} has privileged managed policy ${managed.find((a) => a.endsWith('/AdministratorAccess') || a.endsWith('/IAMFullAccess') || a.toLowerCase().includes('owner') || a.toLowerCase().includes('admin'))}.`
      : '';

    const ensureCloudAdminTarget = () =>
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

    for (const stmt of statements) {
      if (stmt.effect !== 'Allow') continue;
      for (const action of stmt.actions) {
        for (const res of stmt.resources) {
          if (isExplicitlyDenied(action, res, unconditionalDenies)) continue;
          if (isCloudAdminAction(action, res)) {
            reachesCloudAdmin = true;
            adminReason = `Inline cloud policy allows ${action} on ${res}.`;
          } else if (matchesWildcard(action.toLowerCase(), 'sts:assumerole')) {
            // Link to target CloudRole(s)
            for (const [targetKey, targetDoc] of cloudRoles.entries()) {
              const targetArn = targetDoc.arn ?? targetKey;
              if (targetArn === arn) continue;
              if (
                (res === '*' || matchesWildcard(res, targetArn)) &&
                !isExplicitlyDenied('sts:assumerole', targetArn, unconditionalDenies)
              ) {
                const targetId = ensureCloudRole(
                  targetArn,
                  targetDoc.provider ?? 'aws',
                  targetDoc.__sourceFile,
                  targetDoc.__sourceLine
                );
                addEdge({
                  from: crId,
                  to: targetId,
                  kind: 'CLOUD_IAM_ASSUME_ROLE',
                  cutId: `cloud-assume:${crDoc.metadata.name}->${targetDoc.metadata.name}`,
                  remediable: true,
                  remediationKind: 'least-privilege-cloud-iam',
                  remediationTitle: `Remove sts:AssumeRole from ${crDoc.metadata.name} to ${targetDoc.metadata.name}`,
                  remediationSummary: `Prevents cross-role chaining from ${crDoc.metadata.name} into privileged role ${targetDoc.metadata.name}.`,
                  remediationPatch: `# Remove sts:AssumeRole permission targeting ${targetArn} from IAM role ${crDoc.metadata.name}`,
                  reason: `Cloud role ${crDoc.metadata.name} is allowed to call sts:AssumeRole on ${targetArn}.`,
                  sourceFile: crDoc.__sourceFile,
                  sourceLine: crDoc.__sourceLine,
                  resourceRef: `CloudIAMRole/${crDoc.metadata.name}`,
                });
              }
            }
          } else if (isCloudEscalationAction(action)) {
            ensureCloudAdminTarget();
            addEdge({
              from: crId,
              to: TZ_CLOUD_ADMIN,
              kind: 'CLOUD_IAM_ESCALATE',
              cutId: `cloud-esc:${crDoc.metadata.name}:${action.toLowerCase()}`,
              remediable: true,
              remediationKind: 'least-privilege-cloud-iam',
              remediationTitle: `Strip ${action} from Cloud IAM role ${crDoc.metadata.name}`,
              remediationSummary: `${action} on ${res} allows self-escalating to full cloud account administrator.`,
              remediationPatch: `# Restrict ${action} on ${crDoc.metadata.name} to scoped non-privileged resources or remove it entirely.`,
              reason: `Cloud role ${crDoc.metadata.name} grants ${action} on ${res}, enabling IAM privilege escalation.`,
              sourceFile: crDoc.__sourceFile,
              sourceLine: crDoc.__sourceLine,
              resourceRef: `CloudIAMRole/${crDoc.metadata.name}`,
            });
          }
        }
      }
    }

    // Compound iam:PassRole + compute-launch privilege escalation (0-FP on standalone PassRole)
    if (allowRoleHasPassRoleCompute) {
      ensureCloudAdminTarget();
      addEdge({
        from: crId,
        to: TZ_CLOUD_ADMIN,
        kind: 'CLOUD_IAM_ESCALATE',
        cutId: `cloud-esc:${crDoc.metadata.name}:iam:passrole`,
        remediable: true,
        remediationKind: 'least-privilege-cloud-iam',
        remediationTitle: `Restrict iam:PassRole + compute launch on Cloud IAM role ${crDoc.metadata.name}`,
        remediationSummary: `Combining iam:PassRole with compute creation (EC2/Lambda/ECS/Glue/CFN/SageMaker/CodeBuild) lets an attacker launch a workload with a higher-privileged role.`,
        remediationPatch: `# Scope iam:PassRole Resource on ${crDoc.metadata.name} to specific least-privilege execution role ARNs.`,
        reason: `Cloud role ${crDoc.metadata.name} combines iam:PassRole with a compute creation action, enabling privilege escalation.`,
        sourceFile: crDoc.__sourceFile,
        sourceLine: crDoc.__sourceLine,
        resourceRef: `CloudIAMRole/${crDoc.metadata.name}`,
      });
    }

    if (reachesCloudAdmin) {
      ensureCloudAdminTarget();
      const cloudPatch =
        provider === 'aws' && managed.some((a) => a.endsWith('/AdministratorAccess'))
          ? `aws iam detach-role-policy --role-name ${crDoc.metadata.name} --policy-arn arn:aws:iam::aws:policy/AdministratorAccess`
          : `# Replace overly broad ${provider.toUpperCase()} admin privileges on ${crDoc.metadata.name} (${crDoc.__sourceFile}:${crDoc.__sourceLine}) with a least-privilege policy`;
      addEdge({
        from: crId,
        to: TZ_CLOUD_ADMIN,
        kind: 'CLOUD_ADMIN_TAKEOVER',
        cutId: `cloud-admin:${crDoc.metadata.name}`,
        remediable: true,
        remediationKind: 'least-privilege-cloud-iam',
        remediationTitle: `Replace admin privileges on ${crDoc.metadata.name} with scoped policy`,
        remediationSummary: `Cloud role ${crDoc.metadata.name} has full cloud admin rights; scope it down to required API actions.`,
        remediationPatch: cloudPatch,
        reason: adminReason,
        sourceFile: crDoc.__sourceFile,
        sourceLine: crDoc.__sourceLine,
        resourceRef: `CloudIAMRole/${crDoc.metadata.name}`,
      });
    }
  }

  // Link Secrets containing cloud creds -> CloudRole
  for (const sm of secretMetadataMap.values()) {
    if (sm.cloudRoleArn) {
      hasCloudSurface = true;
      const crId = ensureCloudRole(
        sm.cloudRoleArn,
        'aws',
        sm.doc.__sourceFile,
        sm.doc.__sourceLine
      );
      addEdge({
        from: sm.id,
        to: crId,
        kind: 'SECRET_READ_CLOUD_CREDS',
        cutId: `secret-cloud:${sm.ns}/${sm.name}`,
        remediable: true,
        remediationKind: 'pin-irsa-trust',
        remediationTitle: `Rotate & remove static cloud credentials in Secret ${sm.ns}/${sm.name}`,
        remediationSummary: `Secret stores long-lived credentials for ${sm.cloudRoleArn}. Migrate to scoped Workload Identity.`,
        remediationPatch: `kubectl delete secret ${sm.name} -n ${sm.ns}`,
        reason: `Secret ${sm.ns}/${sm.name} embeds static credentials for cloud role ${sm.cloudRoleArn}.`,
        sourceFile: sm.doc.__sourceFile,
        sourceLine: sm.doc.__sourceLine,
        resourceRef: `Secret/${sm.ns}/${sm.name}`,
      });
    }
  }

  // Pass 2: Materialize Workloads, Container Escapes, Secret Mounts, SA Attachment
  const defaultNodeName = [...nodes.keys()].find((n) => !nodes.get(n)?.isControlPlane) ?? [...nodes.keys()][0];

  for (const w of workloadDocs) {
    const containers = [
      ...asArr(w.podSpec.containers),
      ...asArr(w.podSpec.initContainers),
      ...asArr(w.podSpec.ephemeralContainers),
    ].map((c) => asRec(c)).filter((c): c is Record<string, unknown> => Boolean(c));

    const volumes = asArr(w.podSpec.volumes)
      .map((v) => asRec(v))
      .filter((v): v is Record<string, unknown> => Boolean(v));

    const hostPID = w.podSpec.hostPID === true;
    const hostNetwork = w.podSpec.hostNetwork === true;
    const hostIPC = w.podSpec.hostIPC === true;

    let isPrivileged = false;
    let hasUnmaskedProcMount = false;
    const addedCaps = new Set<string>();
    const mountedSecrets = new Set<string>();
    const mountedVolumeNames = new Set<string>();
    let hasAnyVolumeMounts = false;
    const imageSet = new Set<string>();
    const podSC = asRec(w.podSpec.securityContext);
    const podSeccompType = String(asRec(podSC?.seccompProfile)?.type ?? '');
    let allSeccompHardened = containers.length > 0;
    let allDropsAllCaps = containers.length > 0;
    let allRunAsNonRoot = containers.length > 0;

    for (const c of containers) {
      if (typeof c.image === 'string' && c.image.trim()) {
        imageSet.add(c.image.trim());
      }
      const sc = asRec(c.securityContext);
      if (sc?.privileged === true) isPrivileged = true;
      if (typeof sc?.procMount === 'string' && sc.procMount.toLowerCase() === 'unmasked') {
        hasUnmaskedProcMount = true;
      }
      const cSeccompType = String(asRec(sc?.seccompProfile)?.type ?? '') || podSeccompType;
      if (cSeccompType !== 'RuntimeDefault' && cSeccompType !== 'Localhost') {
        allSeccompHardened = false;
      }
      const caps = asRec(sc?.capabilities);
      const dropCaps = asArr(caps?.drop).map((d) => String(d).toUpperCase().replace(/^CAP_/, ''));
      if (!dropCaps.includes('ALL')) {
        allDropsAllCaps = false;
      }
      const effNonRoot = sc?.runAsNonRoot ?? podSC?.runAsNonRoot;
      const effUid = sc?.runAsUser ?? podSC?.runAsUser;
      if (!(effNonRoot === true || (typeof effUid === 'number' && effUid > 0))) {
        allRunAsNonRoot = false;
      }
      for (const cap of asArr(caps?.add)) {
        addedCaps.add(String(cap).toUpperCase().replace(/^CAP_/, ''));
      }
      for (const vm of asArr(c.volumeMounts)) {
        const vmr = asRec(vm);
        if (vmr?.name) {
          hasAnyVolumeMounts = true;
          mountedVolumeNames.add(String(vmr.name));
        }
      }
      for (const env of asArr(c.env)) {
        const vf = asRec(asRec(env)?.valueFrom);
        const sk = asRec(vf?.secretKeyRef);
        if (sk?.name) mountedSecrets.add(String(sk.name));
      }
      for (const ef of asArr(c.envFrom)) {
        const sr = asRec(asRec(ef)?.secretRef);
        if (sr?.name) mountedSecrets.add(String(sr.name));
      }
    }

    // Also harvest live runtime imageIDs (e.g. docker-pullable://...@sha256:...) from Pod status when present
    const docStatus = asRec(w.doc.status);
    if (docStatus) {
      for (const csRaw of [
        ...asArr(docStatus.containerStatuses),
        ...asArr(docStatus.initContainerStatuses),
        ...asArr(docStatus.ephemeralContainerStatuses),
      ]) {
        const cs = asRec(csRaw);
        if (!cs) continue;
        if (typeof cs.imageID === 'string' && cs.imageID.trim()) imageSet.add(cs.imageID.trim());
        if (typeof cs.image === 'string' && cs.image.trim()) imageSet.add(cs.image.trim());
      }
    }
    w.images = [...imageSet];
    if (w.images.length > 0) {
      workloadImages[w.id] = w.images;
    }

    const sensitiveHostPaths: Array<{ path: string; kind: 'socket' | 'root' }> = [];
    let hasProjectedK8sToken = false;
    for (const v of volumes) {
      const volName = v.name ? String(v.name) : '';
      const isMounted = !hasAnyVolumeMounts || !volName || mountedVolumeNames.has(volName);
      const hp = asRec(v.hostPath);
      if (hp?.path && isMounted) {
        const p = String(hp.path);
        const kind = isSensitiveHostPath(p);
        if (kind) sensitiveHostPaths.push({ path: p, kind });
      }
      const sec = asRec(v.secret);
      if (sec?.secretName) mountedSecrets.add(String(sec.secretName));

      // Modern projected volumes (bound SA tokens & projected Secrets — e.g. Kyverno, SPIRE, Envoy Gateway)
      const projected = asRec(v.projected);
      if (projected) {
        for (const rawSrc of asArr(projected.sources)) {
          const src = asRec(rawSrc);
          if (!src) continue;
          const pSec = asRec(src.secret);
          if (pSec?.name) mountedSecrets.add(String(pSec.name));
          const sat = asRec(src.serviceAccountToken);
          if (sat) {
            const aud = String(sat.audience ?? '').trim();
            if (!aud || aud === 'kubernetes.default.svc' || aud.startsWith('https://kubernetes.default.svc')) {
              hasProjectedK8sToken = true;
            }
          }
        }
      }
    }

    const saDoc = serviceAccounts.get(`${w.ns}/${w.saName}`);
    const podAutomount = w.podSpec.automountServiceAccountToken;
    const saAutomount = saDoc?.automountServiceAccountToken;
    const mountsToken =
      hasProjectedK8sToken ||
      (podAutomount === false
        ? false
        : podAutomount === true
          ? true
          : saAutomount !== false);

    const cpAllowed = w.doc.kind === 'DaemonSet' && toleratesControlPlane(w.podSpec);
    const targetNodes =
      w.doc.kind === 'DaemonSet'
        ? [...nodes.entries()]
            .filter(([, info]) => !info.isControlPlane || cpAllowed)
            .map(([name]) => name)
        : [w.nodeName ?? defaultNodeName].filter((x): x is string => Boolean(x));
    if (targetNodes.length === 0 && defaultNodeName) {
      targetNodes.push(defaultNodeName);
    }

    const riskHints: string[] = [];
    if (isPrivileged) riskHints.push('privileged');
    if (hostPID) riskHints.push('hostPID');
    if (hostNetwork) riskHints.push('hostNetwork');
    if (sensitiveHostPaths.length > 0) riskHints.push(`hostPath(${sensitiveHostPaths[0].path})`);

    const primaryNodeInfo = targetNodes.length > 0 ? nodes.get(targetNodes[0]) : undefined;
    const imdsv2HopLimit1 =
      w.doc.metadata.annotations?.['kubecut.io/imdsv2-hop-limit-1'] === 'true' ||
      primaryNodeInfo?.doc?.metadata.annotations?.['kubecut.io/imdsv2-hop-limit-1'] === 'true';

    workloadContexts.set(w.id, {
      workloadId: w.id,
      namespace: w.ns,
      kind: w.doc.kind,
      name: w.doc.metadata.name,
      hasPublicIngress: false,
      webhookPort8443Isolated: false,
      hasSeccompRuntimeDefault: allSeccompHardened && !isPrivileged,
      dropsAllCaps: allDropsAllCaps && addedCaps.size === 0 && !isPrivileged,
      runsAsNonRoot: allRunAsNonRoot && !isPrivileged,
      imdsv2HopLimit1,
      nodeInstanceProfileArn: primaryNodeInfo?.cloudProfileArn,
      sbomRefAnnotation: w.doc.metadata.annotations?.['kubecut.io/sbom-ref'],
      images: w.images,
    });

    ensureNode({
      id: w.id,
      label: 'Workload',
      kind: w.doc.kind,
      name: w.doc.metadata.name,
      namespace: w.ns,
      tierZero: false,
      isEntryPoint: true,
      internetExposed: false,
      riskScore: isPrivileged || sensitiveHostPaths.length > 0 ? 75 : 35,
      summary: `${w.doc.kind} ${w.ns}/${w.doc.metadata.name} (SA: ${w.saName}${riskHints.length ? `, ${riskHints.join(', ')}` : ''})`,
      sourceFile: w.doc.__sourceFile,
      sourceLine: w.doc.__sourceLine,
      metadata: {
        serviceAccount: w.saName,
        privileged: isPrivileged,
        hostPID,
        hostIPC,
        hostNetwork,
        automountToken: mountsToken,
        ...(w.images.length > 0 ? { image: w.images[0] } : {}),
      },
    });

    // Workload -> ServiceAccount (respecting automountServiceAccountToken: false!)
    const saId = ensureSA(w.ns, w.saName);
    if (mountsToken) {
      addEdge({
        from: w.id,
        to: saId,
        kind: 'USES_SERVICE_ACCOUNT',
        cutId: `automount:${w.ns}/${w.doc.kind.toLowerCase()}/${w.doc.metadata.name}`,
        remediable: true,
        remediationKind: 'disable-automount',
        remediationTitle: `Disable automountServiceAccountToken on ${w.ns}/${w.doc.metadata.name}`,
        remediationSummary: `Prevents a compromised container in ${w.doc.metadata.name} from reading ${w.ns}/${w.saName}'s projected JWT.`,
        remediationPatch: `# In ${w.doc.__sourceFile}:${w.doc.__sourceLine} (${w.doc.kind}/${w.doc.metadata.name})\nspec:\n  template:\n    spec:\n      automountServiceAccountToken: false`,
        reason: `${w.doc.kind} ${w.ns}/${w.doc.metadata.name} mounts projected JWT token for ServiceAccount ${w.ns}/${w.saName}.`,
        sourceFile: w.doc.__sourceFile,
        sourceLine: w.doc.__sourceLine,
        resourceRef: `${w.doc.kind}/${w.ns}/${w.doc.metadata.name}`,
      });
    }

    // Workload -> Mounted Secrets
    for (const secName of mountedSecrets) {
      const secKey = `${w.ns}/${secName}`;
      const secInfo = secretMetadataMap.get(secKey);
      const secId = secInfo
        ? secInfo.id
        : ensureNode({
            id: `secret:${secKey}`,
            label: 'Secret',
            kind: 'Secret',
            name: secName,
            namespace: w.ns,
            tierZero: false,
            isEntryPoint: false,
            internetExposed: false,
            riskScore: 40,
            summary: `Secret ${secKey} mounted by ${w.doc.metadata.name}`,
            sourceFile: w.doc.__sourceFile,
            sourceLine: w.doc.__sourceLine,
            metadata: {},
          }).id;

      addEdge({
        from: w.id,
        to: secId,
        kind: 'POD_MOUNT_SECRET',
        cutId: `mount-secret:${w.ns}/${w.doc.metadata.name}:${secName}`,
        remediable: true,
        remediationKind: 'harden-workload',
        remediationTitle: `Remove unnecessary Secret mount ${secName} from ${w.ns}/${w.doc.metadata.name}`,
        remediationSummary: `Compromising ${w.doc.metadata.name} immediately exposes Secret ${w.ns}/${secName}.`,
        remediationPatch: `# Remove volume/env secret reference "${secName}" from ${w.doc.kind}/${w.doc.metadata.name}`,
        reason: `${w.doc.kind} ${w.ns}/${w.doc.metadata.name} mounts Secret ${w.ns}/${secName}.`,
        sourceFile: w.doc.__sourceFile,
        sourceLine: w.doc.__sourceLine,
        resourceRef: `${w.doc.kind}/${w.ns}/${w.doc.metadata.name}`,
      });
    }

    // Container Escapes -> Scheduled Node(s) + Node -> Hosted Workload
    for (const targetNode of targetNodes) {
      const nodeId = `node:${targetNode}`;

      // Node compromise compromises every hosted workload on it
      addEdge({
        from: nodeId,
        to: w.id,
        kind: 'NODE_TO_HOSTED_POD',
        cutId: `node-pod:${targetNode}:${w.id}`,
        remediable: false,
        remediationKind: 'none',
        remediationTitle: `Co-located workload on ${targetNode}`,
        remediationSummary: `Workloads sharing node ${targetNode} are compromised once host root is achieved.`,
        remediationPatch: `# Isolate sensitive workloads on dedicated node pools with taints/tolerations.`,
        reason: `${w.doc.kind} ${w.ns}/${w.doc.metadata.name} runs on node ${targetNode}; host root can inspect its memory and tokens.`,
        sourceFile: w.doc.__sourceFile,
        sourceLine: w.doc.__sourceLine,
        resourceRef: `${w.doc.kind}/${w.ns}/${w.doc.metadata.name}`,
      });

      if (isPrivileged) {
        addEdge({
          from: w.id,
          to: nodeId,
          kind: 'CE_PRIVILEGED',
          cutId: `harden:${w.ns}/${w.doc.metadata.name}:privileged`,
          remediable: true,
          remediationKind: 'harden-workload',
          remediationTitle: `Disable privileged: true on ${w.ns}/${w.doc.metadata.name}`,
          remediationSummary: `Setting privileged: false and enforcing PodSecurity restricted closes the direct container-to-node breakout.`,
          remediationPatch: `# In ${w.doc.__sourceFile}:${w.doc.__sourceLine}\nsecurityContext:\n  privileged: false\n  allowPrivilegeEscalation: false\n  capabilities:\n    drop: ["ALL"]`,
          reason: `${w.doc.kind} ${w.ns}/${w.doc.metadata.name} runs with securityContext.privileged=true, allowing immediate root escape to ${targetNode}.`,
          sourceFile: w.doc.__sourceFile,
          sourceLine: w.doc.__sourceLine,
          resourceRef: `${w.doc.kind}/${w.ns}/${w.doc.metadata.name}`,
        });
      }

      for (const hp of sensitiveHostPaths) {
        addEdge({
          from: w.id,
          to: nodeId,
          kind: hp.kind === 'socket' ? 'CE_RUNTIME_SOCKET' : 'CE_HOST_PATH_ROOT',
          cutId: `harden:${w.ns}/${w.doc.metadata.name}:hostPath:${hp.path}`,
          remediable: true,
          remediationKind: 'harden-workload',
          remediationTitle: `Remove hostPath mount "${hp.path}" from ${w.ns}/${w.doc.metadata.name}`,
          remediationSummary: `Mounting host path ${hp.path} gives the container host filesystem or container runtime socket access on ${targetNode}.`,
          remediationPatch: `# Remove volumes[].hostPath.path="${hp.path}" from ${w.doc.kind}/${w.doc.metadata.name} in ${w.doc.__sourceFile}:${w.doc.__sourceLine}`,
          reason: `${w.doc.kind} ${w.ns}/${w.doc.metadata.name} mounts sensitive hostPath "${hp.path}" from ${targetNode}.`,
          sourceFile: w.doc.__sourceFile,
          sourceLine: w.doc.__sourceLine,
          resourceRef: `${w.doc.kind}/${w.ns}/${w.doc.metadata.name}`,
        });
      }

      const hasDangerousCap = [...addedCaps].some((c) => DANGEROUS_CAPS.has(c));
      if (hostPID) {
        // hostPID alone with root container allows nsenter /proc/1/root if privileged or SYS_PTRACE/SYS_ADMIN
        // Respect both pod-level and container-level runAsNonRoot / runAsUser > 0 (0-FP on hardened prod pods!)
        const podSC = asRec(w.podSpec.securityContext);
        const rootBlocked =
          containers.length > 0 &&
          containers.every((c) => {
            const cSC = asRec(c.securityContext);
            const effNonRoot = cSC?.runAsNonRoot ?? podSC?.runAsNonRoot;
            const effUid = cSC?.runAsUser ?? podSC?.runAsUser;
            return effNonRoot === true || (typeof effUid === 'number' && effUid > 0);
          });
        if (!rootBlocked || hasDangerousCap || isPrivileged) {
          addEdge({
            from: w.id,
            to: nodeId,
            kind: 'CE_NSENTER_HOSTPID',
            cutId: `harden:${w.ns}/${w.doc.metadata.name}:hostPID`,
            remediable: true,
            remediationKind: 'harden-workload',
            remediationTitle: `Disable hostPID: true on ${w.ns}/${w.doc.metadata.name}`,
            remediationSummary: `Sharing the host PID namespace lets an attacker inspect host processes and escape via nsenter.`,
            remediationPatch: `# Set hostPID: false on ${w.doc.kind}/${w.doc.metadata.name} in ${w.doc.__sourceFile}:${w.doc.__sourceLine}`,
            reason: `${w.doc.kind} ${w.ns}/${w.doc.metadata.name} sets hostPID: true, allowing host process namespace breakout on ${targetNode}.`,
            sourceFile: w.doc.__sourceFile,
            sourceLine: w.doc.__sourceLine,
            resourceRef: `${w.doc.kind}/${w.ns}/${w.doc.metadata.name}`,
          });
        }
      }

      if (hasDangerousCap && !isPrivileged) {
        const capList = [...addedCaps].filter((c) => DANGEROUS_CAPS.has(c)).join(', ');
        addEdge({
          from: w.id,
          to: nodeId,
          kind: 'CE_DANGEROUS_CAPABILITY',
          cutId: `harden:${w.ns}/${w.doc.metadata.name}:caps`,
          remediable: true,
          remediationKind: 'harden-workload',
          remediationTitle: `Drop dangerous Linux capabilities (${capList}) on ${w.ns}/${w.doc.metadata.name}`,
          remediationSummary: `Capabilities [${capList}] permit container escape to node ${targetNode}.`,
          remediationPatch: `# In ${w.doc.kind}/${w.doc.metadata.name}\nsecurityContext:\n  capabilities:\n    drop: ["ALL"]`,
          reason: `${w.doc.kind} ${w.ns}/${w.doc.metadata.name} adds dangerous capabilities: ${capList}.`,
          sourceFile: w.doc.__sourceFile,
          sourceLine: w.doc.__sourceLine,
          resourceRef: `${w.doc.kind}/${w.ns}/${w.doc.metadata.name}`,
        });
      }

      if (hasUnmaskedProcMount && !isPrivileged) {
        addEdge({
          from: w.id,
          to: nodeId,
          kind: 'CE_DANGEROUS_CAPABILITY',
          cutId: `harden:${w.ns}/${w.doc.metadata.name}:procMount`,
          remediable: true,
          remediationKind: 'harden-workload',
          remediationTitle: `Set procMount: Default on ${w.ns}/${w.doc.metadata.name}`,
          remediationSummary: `procMount: Unmasked exposes sensitive /proc kernel entries (/proc/kcore, /proc/sysrq-trigger) on ${targetNode}.`,
          remediationPatch: `# Remove procMount: Unmasked from ${w.doc.kind}/${w.doc.metadata.name} in ${w.doc.__sourceFile}:${w.doc.__sourceLine}`,
          reason: `${w.doc.kind} ${w.ns}/${w.doc.metadata.name} configures securityContext.procMount: Unmasked, exposing host /proc kernel interfaces on ${targetNode}.`,
          sourceFile: w.doc.__sourceFile,
          sourceLine: w.doc.__sourceLine,
          resourceRef: `${w.doc.kind}/${w.ns}/${w.doc.metadata.name}`,
        });
      }

      if (hostIPC) {
        addEdge({
          from: w.id,
          to: nodeId,
          kind: 'CE_HOST_IPC',
          cutId: `harden:${w.ns}/${w.doc.metadata.name}:hostIPC`,
          remediable: true,
          remediationKind: 'harden-workload',
          remediationTitle: `Disable hostIPC: true on ${w.ns}/${w.doc.metadata.name}`,
          remediationSummary: `Sharing the host IPC namespace exposes host shared-memory segments (/dev/shm) and IPC queues on ${targetNode}.`,
          remediationPatch: `# Set hostIPC: false on ${w.doc.kind}/${w.doc.metadata.name} in ${w.doc.__sourceFile}:${w.doc.__sourceLine}`,
          reason: `${w.doc.kind} ${w.ns}/${w.doc.metadata.name} sets hostIPC: true, exposing host IPC shared memory on ${targetNode}.`,
          sourceFile: w.doc.__sourceFile,
          sourceLine: w.doc.__sourceLine,
          resourceRef: `${w.doc.kind}/${w.ns}/${w.doc.metadata.name}`,
        });
      }

      if (hostNetwork) {
        const hasNetMitmCap =
          addedCaps.has('NET_ADMIN') ||
          addedCaps.has('CAP_NET_ADMIN') ||
          addedCaps.has('NET_RAW') ||
          addedCaps.has('CAP_NET_RAW');
        addEdge({
          from: w.id,
          to: nodeId,
          kind: hasNetMitmCap ? 'CE_NET_MITM' : 'CE_HOST_NETWORK_IMDS',
          cutId: `harden:${w.ns}/${w.doc.metadata.name}:hostNetwork`,
          remediable: true,
          remediationKind: 'harden-workload',
          remediationTitle: `Disable hostNetwork: true on ${w.ns}/${w.doc.metadata.name}`,
          remediationSummary: hasNetMitmCap
            ? `hostNetwork combined with NET_ADMIN/NET_RAW allows sniffing and hijacking node-level traffic on ${targetNode}.`
            : `hostNetwork exposes node loopback services, kubelet endpoints, and cloud metadata (IMDS) on ${targetNode}.`,
          remediationPatch: `# Set hostNetwork: false on ${w.doc.kind}/${w.doc.metadata.name} in ${w.doc.__sourceFile}:${w.doc.__sourceLine}`,
          reason: `${w.doc.kind} ${w.ns}/${w.doc.metadata.name} sets hostNetwork: true${hasNetMitmCap ? ' with NET_ADMIN/NET_RAW' : ''}, exposing ${targetNode} network stack and IMDS.`,
          sourceFile: w.doc.__sourceFile,
          sourceLine: w.doc.__sourceLine,
          resourceRef: `${w.doc.kind}/${w.ns}/${w.doc.metadata.name}`,
        });

        const nodeInfo = nodes.get(targetNode);
        if (nodeInfo?.cloudProfileArn) {
          hasCloudSurface = true;
          const crId = ensureCloudRole(
            nodeInfo.cloudProfileArn,
            'aws',
            nodeInfo.doc?.__sourceFile ?? w.doc.__sourceFile,
            nodeInfo.doc?.__sourceLine ?? w.doc.__sourceLine
          );
          addEdge({
            from: w.id,
            to: crId,
            kind: 'CE_HOST_NETWORK_IMDS',
            cutId: `harden:${w.ns}/${w.doc.metadata.name}:hostNetwork`,
            remediable: true,
            remediationKind: 'harden-workload',
            remediationTitle: `Disable hostNetwork: true on ${w.ns}/${w.doc.metadata.name} (and enforce IMDSv2 hop-limit=1)`,
            remediationSummary: `hostNetwork bypasses pod network isolation and allows querying node IMDS for ${nodeInfo.cloudProfileArn}.`,
            remediationPatch: `# Set hostNetwork: false on ${w.doc.kind}/${w.doc.metadata.name} and require IMDSv2 with HttpPutResponseHopLimit=1`,
            reason: `${w.doc.kind} ${w.ns}/${w.doc.metadata.name} uses hostNetwork: true, exposing node IMDS credentials for ${nodeInfo.cloudProfileArn}.`,
            sourceFile: w.doc.__sourceFile,
            sourceLine: w.doc.__sourceLine,
            resourceRef: `${w.doc.kind}/${w.ns}/${w.doc.metadata.name}`,
          });
        }
      }
    }
  }

  // Pass 3: Internet Exposure (Ingress, Gateway API, LoadBalancer/NodePort/externalIPs, hostPort)
  // Model Kubernetes additive NetworkPolicy union semantics:
  // A workload is default-denied only if selected by an empty-ingress policy AND NOT explicitly allowed by another NetworkPolicy.
  const deniedExternalWorkloads = new Set<string>();
  const allowedExternalWorkloads = new Set<string>();
  const matchesNpSelector = (w: WorkloadRecord, podSelObj: Record<string, unknown> | undefined): boolean => {
    if (!podSelObj || Object.keys(podSelObj).length === 0) return true;
    const ml = asRec(podSelObj.matchLabels) as Record<string, string> | undefined;
    const me = asArr(podSelObj.matchExpressions);
    if (ml && Object.keys(ml).length > 0 && !matchesSelector(w.podLabels, ml)) return false;
    if (me.length > 0) {
      for (const rawExpr of me) {
        const expr = asRec(rawExpr);
        if (!expr?.key) continue;
        const key = String(expr.key);
        const op = String(expr.operator ?? '');
        const vals = asArr(expr.values).map(String);
        const actual = w.podLabels[key];
        if (op === 'In' && (actual === undefined || !vals.includes(String(actual)))) return false;
        if (op === 'NotIn' && actual !== undefined && vals.includes(String(actual))) return false;
        if (op === 'Exists' && actual === undefined) return false;
        if (op === 'DoesNotExist' && actual !== undefined) return false;
      }
    }
    return true;
  };
  for (const np of networkPolicies) {
    const ns = np.metadata.namespace || 'default';
    const spec = asRec(np.spec);
    const podSelObj = asRec(spec?.podSelector);
    const policyTypes = asArr(spec?.policyTypes).map(String);
    const hasIngressField = spec !== undefined && 'ingress' in spec;
    const ingressRules = asArr(spec?.ingress);
    const governsIngress =
      policyTypes.includes('Ingress') || (policyTypes.length === 0 && (hasIngressField || !('egress' in (spec ?? {}))));
    if (!governsIngress) continue;
    const nsWorkloads = workloadsByNs.get(ns) ?? [];
    for (const w of nsWorkloads) {
      if (!matchesNpSelector(w, podSelObj)) continue;
      const ctx = workloadContexts.get(w.id);
      if (ingressRules.length === 0) {
        deniedExternalWorkloads.add(w.id);
        if (ctx) ctx.webhookPort8443Isolated = true;
      } else {
        allowedExternalWorkloads.add(w.id);
        // If an ingress NetworkPolicy selects this workload and EVERY rule targeting port 8443
        // (or all rules) restricts `from` peers (never open `{}` / 0.0.0.0/0), treat :8443 as isolated.
        const restricts8443 = ingressRules.every((rawRule) => {
          const r = asRec(rawRule);
          const ports = asArr(r?.ports).map((p) => asRec(p)?.port);
          const covers8443 = ports.length === 0 || ports.some((pt) => Number(pt) === 8443 || String(pt) === 'webhook');
          if (!covers8443) return true;
          const fromList = asArr(r?.from);
          if (fromList.length === 0) return false;
          return fromList.every((rawPeer) => {
            const peer = asRec(rawPeer);
            if (!peer) return false;
            const cidr = String(asRec(peer.ipBlock)?.cidr ?? '');
            if (cidr === '0.0.0.0/0' || cidr === '::/0') return false;
            const nsSel = asRec(peer.namespaceSelector);
            const podSel = asRec(peer.podSelector);
            const emptyNs = nsSel && Object.keys(nsSel).length === 0 && !podSel;
            return !emptyNs;
          });
        });
        if (ctx && restricts8443) ctx.webhookPort8443Isolated = true;
      }
    }
  }
  for (const allowedId of allowedExternalWorkloads) {
    deniedExternalWorkloads.delete(allowedId);
  }

  const exposeWorkload = (
    w: WorkloadRecord,
    viaLabel: string,
    cutId: string,
    sourceFile: string,
    sourceLine: number,
    resourceRef: string
  ) => {
    if (deniedExternalWorkloads.has(w.id)) return;
    const ctx = workloadContexts.get(w.id);
    if (ctx) ctx.hasPublicIngress = true;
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
    const wNode = nodeMap.get(w.id);
    if (wNode) {
      wNode.internetExposed = true;
      wNode.riskScore = Math.max(wNode.riskScore, 80);
    }
    addEdge({
      from: INTERNET_ID,
      to: w.id,
      kind: 'EXPOSES_WORKLOAD',
      cutId,
      remediable: true,
      remediationKind: 'restrict-ingress',
      remediationTitle: `Restrict public exposure on ${viaLabel}`,
      remediationSummary: `Removing public 0.0.0.0/0 exposure or isolating ${w.ns}/${w.doc.metadata.name} cuts the internet-facing entry leg of this toxic combination.`,
      remediationPatch: `# Restrict Ingress/Service ${viaLabel} to internal CIDR / ClusterIP or attach a default-deny NetworkPolicy`,
      reason: `${viaLabel} exposes ${w.doc.kind} ${w.ns}/${w.doc.metadata.name} directly to external internet traffic.`,
      sourceFile,
      sourceLine,
      resourceRef,
    });
  };

  for (const [, svc] of services.entries()) {
    const ns = svc.metadata.namespace || 'default';
    const spec = asRec(svc.spec);
    const svcType = String(spec?.type ?? 'ClusterIP');
    const hasExternalIp = asArr(spec?.externalIPs).some(
      (ip) => !/^(127\.|::1|localhost)/i.test(String(ip).trim())
    );
    if (svcType === 'LoadBalancer' || svcType === 'NodePort' || hasExternalIp) {
      const selector = asRec(spec?.selector) as Record<string, string> | undefined;
      const nsWorkloads = workloadsByNs.get(ns) ?? [];
      const exposeReason = hasExternalIp && svcType === 'ClusterIP' ? 'externalIPs' : svcType;
      for (const w of nsWorkloads) {
        if (matchesSelector(w.podLabels, selector)) {
          exposeWorkload(
            w,
            `Service/${ns}/${svc.metadata.name} (${exposeReason})`,
            `expose:svc/${ns}/${svc.metadata.name}`,
            svc.__sourceFile,
            svc.__sourceLine,
            `Service/${ns}/${svc.metadata.name}`
          );
        }
      }
    }
  }

  for (const ing of ingresses) {
    const ns = ing.metadata.namespace || 'default';
    const spec = asRec(ing.spec);
    const backendSvcNames = new Set<string>();
    const defBackend = asRec(asRec(spec?.defaultBackend)?.service);
    if (defBackend?.name) backendSvcNames.add(String(defBackend.name));
    for (const rule of asArr(spec?.rules)) {
      const http = asRec(asRec(rule)?.http);
      for (const p of asArr(http?.paths)) {
        const backend = asRec(asRec(p)?.backend);
        const svcName = asRec(backend?.service)?.name ?? backend?.serviceName;
        if (svcName) backendSvcNames.add(String(svcName));
      }
    }

    const nsWorkloads = workloadsByNs.get(ns) ?? [];
    for (const svcName of backendSvcNames) {
      const svc = services.get(`${ns}/${svcName}`);
      const selector = asRec(asRec(svc?.spec)?.selector) as Record<string, string> | undefined;
      for (const w of nsWorkloads) {
        if (
          matchesSelector(w.podLabels, selector) ||
          (!svc && w.doc.metadata.name.includes(svcName))
        ) {
          exposeWorkload(
            w,
            `Ingress/${ns}/${ing.metadata.name} -> Service/${svcName}`,
            `expose:ing/${ns}/${ing.metadata.name}`,
            ing.__sourceFile,
            ing.__sourceLine,
            `Ingress/${ns}/${ing.metadata.name}`
          );
        }
      }
    }
  }

  // Modern Kubernetes Gateway API routes (HTTPRoute / GRPCRoute / TLSRoute / TCPRoute / UDPRoute)
  for (const route of gatewayRoutes) {
    const routeNs = route.metadata.namespace || 'default';
    const spec = asRec(route.spec);
    for (const rule of asArr(spec?.rules)) {
      for (const br of asArr(asRec(rule)?.backendRefs)) {
        const ref = asRec(br);
        if (!ref?.name) continue;
        const refKind = String(ref.kind ?? 'Service');
        if (refKind !== 'Service') continue;
        const targetNs = ref.namespace ? String(ref.namespace) : routeNs;
        const svcName = String(ref.name);
        const svc = services.get(`${targetNs}/${svcName}`);
        const selector = asRec(asRec(svc?.spec)?.selector) as Record<string, string> | undefined;
        const nsWorkloads = workloadsByNs.get(targetNs) ?? [];
        for (const w of nsWorkloads) {
          if (
            matchesSelector(w.podLabels, selector) ||
            (!svc && w.doc.metadata.name.includes(svcName))
          ) {
            exposeWorkload(
              w,
              `${route.kind}/${routeNs}/${route.metadata.name} -> Service/${targetNs}/${svcName}`,
              `expose:gw/${routeNs}/${route.metadata.name}`,
              route.__sourceFile,
              route.__sourceLine,
              `${route.kind}/${routeNs}/${route.metadata.name}`
            );
          }
        }
      }
    }
  }

  // Non-loopback container hostPort exposure (e.g., Contour Envoy DaemonSet, KubeHound ENDPOINT_EXPLOIT)
  for (const w of workloadDocs) {
    let exposedPort: number | null = null;
    for (const cRaw of [...asArr(w.podSpec.containers), ...asArr(w.podSpec.initContainers)]) {
      const c = asRec(cRaw);
      for (const pRaw of asArr(c?.ports)) {
        const p = asRec(pRaw);
        const hp = Number(p?.hostPort ?? 0);
        const hostIp = String(p?.hostIP ?? '').trim();
        if (hp > 0 && hostIp !== '127.0.0.1' && hostIp !== '::1' && hostIp !== 'localhost') {
          exposedPort = hp;
          break;
        }
      }
      if (exposedPort !== null) break;
    }
    if (exposedPort !== null) {
      exposeWorkload(
        w,
        `hostPort:${exposedPort} on ${w.doc.kind}/${w.ns}/${w.doc.metadata.name}`,
        `expose:hostport/${w.ns}/${w.doc.metadata.name}`,
        w.doc.__sourceFile,
        w.doc.__sourceLine,
        `${w.doc.kind}/${w.ns}/${w.doc.metadata.name}`
      );
    }
  }

  // Pre-register all ServiceAccount subjects referenced in RoleBindings / ClusterRoleBindings
  // before Pass 4 (wildcard OIDC) and Pass 6 (RBAC evaluation) so binding order never drops SAs!
  for (const rb of roleBindings) {
    const bNs = rb.metadata.namespace || 'default';
    for (const subj of rb.subjects ?? []) {
      if (subj.kind === 'ServiceAccount' && subj.name) {
        const sNs = subj.namespace || bNs;
        trackNs(sNs);
        ensureSA(sNs, subj.name);
      }
    }
  }
  for (const crb of clusterRoleBindings) {
    for (const subj of crb.subjects ?? []) {
      if (subj.kind === 'ServiceAccount' && subj.name) {
        const sNs = subj.namespace || 'default';
        trackNs(sNs);
        ensureSA(sNs, subj.name);
      }
    }
  }

  // Pass 4: ServiceAccount -> CloudRole (AWS IRSA / GCP WI / Azure WI + Wildcard OIDC Trust)
  for (const [, saDoc] of serviceAccounts.entries()) {
    const ns = saDoc.metadata.namespace || 'default';
    const saId = ensureSA(ns, saDoc.metadata.name);
    const annos = saDoc.metadata.annotations ?? {};
    const irsaArn = annos['eks.amazonaws.com/role-arn'];
    const gcpSa = annos['iam.gke.io/gcp-service-account'];
    const azureId = annos['azure.workload.identity/client-id'];

    if (irsaArn) {
      hasCloudSurface = true;
      const crId = ensureCloudRole(irsaArn, 'aws', saDoc.__sourceFile, saDoc.__sourceLine);
      addEdge({
        from: saId,
        to: crId,
        kind: 'IRSA_ASSUME_CLOUD_ROLE',
        cutId: `irsa:${ns}/${saDoc.metadata.name}`,
        remediable: true,
        remediationKind: 'pin-irsa-trust',
        remediationTitle: `Remove or scope IRSA annotation on SA ${ns}/${saDoc.metadata.name}`,
        remediationSummary: `ServiceAccount ${ns}/${saDoc.metadata.name} can exchange its OIDC token for AWS role ${irsaArn}.`,
        remediationPatch: `kubectl annotate sa ${saDoc.metadata.name} -n ${ns} eks.amazonaws.com/role-arn-`,
        reason: `ServiceAccount ${ns}/${saDoc.metadata.name} carries eks.amazonaws.com/role-arn=${irsaArn}.`,
        sourceFile: saDoc.__sourceFile,
        sourceLine: saDoc.__sourceLine,
        resourceRef: `ServiceAccount/${ns}/${saDoc.metadata.name}`,
      });
    }
    if (gcpSa) {
      hasCloudSurface = true;
      const crId = ensureCloudRole(gcpSa, 'gcp', saDoc.__sourceFile, saDoc.__sourceLine);
      addEdge({
        from: saId,
        to: crId,
        kind: 'IRSA_ASSUME_CLOUD_ROLE',
        cutId: `wi-gcp:${ns}/${saDoc.metadata.name}`,
        remediable: true,
        remediationKind: 'pin-irsa-trust',
        remediationTitle: `Remove or scope GKE Workload Identity on SA ${ns}/${saDoc.metadata.name}`,
        remediationSummary: `ServiceAccount ${ns}/${saDoc.metadata.name} maps to GCP SA ${gcpSa}.`,
        remediationPatch: `kubectl annotate sa ${saDoc.metadata.name} -n ${ns} iam.gke.io/gcp-service-account-`,
        reason: `ServiceAccount ${ns}/${saDoc.metadata.name} carries iam.gke.io/gcp-service-account=${gcpSa}.`,
        sourceFile: saDoc.__sourceFile,
        sourceLine: saDoc.__sourceLine,
        resourceRef: `ServiceAccount/${ns}/${saDoc.metadata.name}`,
      });
    }
    if (azureId) {
      hasCloudSurface = true;
      const crId = ensureCloudRole(azureId, 'azure', saDoc.__sourceFile, saDoc.__sourceLine);
      addEdge({
        from: saId,
        to: crId,
        kind: 'IRSA_ASSUME_CLOUD_ROLE',
        cutId: `wi-azure:${ns}/${saDoc.metadata.name}`,
        remediable: true,
        remediationKind: 'pin-irsa-trust',
        remediationTitle: `Remove or scope Azure Workload Identity on SA ${ns}/${saDoc.metadata.name}`,
        remediationSummary: `ServiceAccount ${ns}/${saDoc.metadata.name} maps to Azure Managed Identity ${azureId}.`,
        remediationPatch: `kubectl annotate sa ${saDoc.metadata.name} -n ${ns} azure.workload.identity/client-id-`,
        reason: `ServiceAccount ${ns}/${saDoc.metadata.name} carries azure.workload.identity/client-id=${azureId}.`,
        sourceFile: saDoc.__sourceFile,
        sourceLine: saDoc.__sourceLine,
        resourceRef: `ServiceAccount/${ns}/${saDoc.metadata.name}`,
      });
    }
  }

  // Wildcard OIDC Trust Policies on CloudIAMRoles (any SA matching wildcard ns/name can assume!)
  for (const [key, crDoc] of cloudRoles.entries()) {
    const tp = crDoc.trustPolicy;
    if (!tp?.wildcardSub) continue;
    const arn = crDoc.arn ?? key;
    const crId = ensureCloudRole(arn, crDoc.provider ?? 'aws', crDoc.__sourceFile, crDoc.__sourceLine);
    const nsPat = tp.oidcNamespace ?? '*';
    const saPat = tp.oidcServiceAccount ?? '*';

    // Connect all matching ServiceAccounts via O(1) indexed array
    for (const node of allServiceAccounts) {
      if (matchesWildcard(nsPat, node.namespace) && matchesWildcard(saPat, node.name)) {
        addEdge({
          from: node.id,
          to: crId,
          kind: 'IRSA_WILDCARD_TRUST',
          cutId: `irsa-wildcard:${crDoc.metadata.name}`,
          remediable: true,
          remediationKind: 'pin-irsa-trust',
          remediationTitle: `Pin OIDC sub condition on Cloud IAM role ${crDoc.metadata.name}`,
          remediationSummary: `Trust policy allows "${tp.oidcSubPattern ?? '*'}", letting ANY matching ServiceAccount assume ${crDoc.metadata.name}.`,
          remediationPatch: `# Tighten AWS IAM trust policy Condition on ${crDoc.metadata.name}:\n"StringEquals": { "<oidc>:sub": "system:serviceaccount:<exact-ns>:<exact-sa>" }`,
          reason: `Cloud IAM role ${crDoc.metadata.name} has an unpinned OIDC trust condition (${tp.oidcSubPattern ?? 'missing :sub'}).`,
          sourceFile: crDoc.__sourceFile,
          sourceLine: crDoc.__sourceLine,
          resourceRef: `CloudIAMRole/${crDoc.metadata.name}`,
        });
      }
    }
  }

  // Pass 5: Resolve ClusterRole aggregationRules
  const aggregatedChildren = new Map<string, ParsedDocument[]>();
  const hasAnyAggregatedClusterRole = new Set<string>();
  for (const [crName, crDoc] of clusterRoles.entries()) {
    const selectors = crDoc.aggregationRule?.clusterRoleSelectors;
    if (!selectors || selectors.length === 0) continue;
    hasAnyAggregatedClusterRole.add(crName);
    const children: ParsedDocument[] = [];
    for (const [otherName, otherDoc] of clusterRoles.entries()) {
      if (otherName === crName) continue;
      const otherLabels = otherDoc.metadata.labels ?? {};
      const matched = selectors.some((sel) => {
        if (sel.matchLabels && !matchesSelector(otherLabels, sel.matchLabels)) return false;
        if (sel.matchExpressions) {
          for (const expr of sel.matchExpressions) {
            const val = otherLabels[expr.key];
            if (expr.operator === 'In' && (!val || !(expr.values ?? []).includes(val))) return false;
            if (expr.operator === 'Exists' && !(expr.key in otherLabels)) return false;
          }
        }
        return Boolean(sel.matchLabels || sel.matchExpressions);
      });
      if (matched) children.push(otherDoc);
    }
    aggregatedChildren.set(crName, children);
  }

  // Pass 6: Evaluate Scoped Roles (RoleBinding -> Role/ClusterRole scoped to ns; ClusterRoleBinding -> ClusterRole cluster-wide)
  const materializedRoleScopes = new Set<string>();

  const materializeRoleAndEdges = (
    roleKind: 'Role' | 'ClusterRole',
    roleName: string,
    scopeNs: string | '*'
  ): string => {
    const scopeKey = `${roleKind.toLowerCase()}:${roleName}@${scopeNs}`;
    if (materializedRoleScopes.has(scopeKey)) return scopeKey;
    materializedRoleScopes.add(scopeKey);

    let roleDoc: ParsedDocument | undefined;
    let roleRules: PolicyRule[] = [];

    if (roleKind === 'ClusterRole') {
      roleDoc = clusterRoles.get(roleName);
      roleRules = roleDoc?.rules ?? BUILTIN_CLUSTER_ROLES[roleName] ?? [];
    } else {
      roleDoc = roles.get(`${scopeNs}/${roleName}`);
      roleRules = roleDoc?.rules ?? [];
    }

    const srcFile = roleDoc?.__sourceFile ?? 'k8s-builtin';
    const srcLine = roleDoc?.__sourceLine ?? 0;
    const roleRef = roleKind === 'ClusterRole' ? `ClusterRole/${roleName}` : `Role/${scopeNs}/${roleName}`;

    ensureNode({
      id: scopeKey,
      label: 'Role',
      kind: roleKind,
      name: scopeNs === '*' || roleKind === 'Role' ? roleName : `${roleName} (${scopeNs})`,
      namespace: scopeNs === '*' ? 'cluster' : scopeNs,
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: roleName === 'cluster-admin' ? 95 : 40,
      summary: `${roleRef} evaluated in ${scopeNs === '*' ? 'cluster-wide' : `namespace ${scopeNs}`} scope (${roleRules.length} rules)`,
      sourceFile: srcFile,
      sourceLine: srcLine,
      metadata: {
        roleKind,
        roleName,
        scope: scopeNs,
        ruleCount: roleRules.length,
      },
    });

    // If this ClusterRole aggregates child ClusterRoles, wire AGGREGATES_INTO edges!
    if (roleKind === 'ClusterRole' && aggregatedChildren.has(roleName)) {
      for (const childDoc of aggregatedChildren.get(roleName)!) {
        const childId = materializeRoleAndEdges('ClusterRole', childDoc.metadata.name, scopeNs);
        addEdge({
          from: scopeKey,
          to: childId,
          kind: 'AGGREGATES_INTO',
          cutId: `agg:${childDoc.metadata.name}->${roleName}`,
          remediable: true,
          remediationKind: 'narrow-role-rule',
          remediationTitle: `Remove aggregation label from ClusterRole/${childDoc.metadata.name}`,
          remediationSummary: `ClusterRole/${childDoc.metadata.name} is automatically aggregated into ${roleName}, silently expanding its privileges.`,
          remediationPatch: `# Remove aggregation labels on ClusterRole/${childDoc.metadata.name} in ${childDoc.__sourceFile}:${childDoc.__sourceLine}`,
          reason: `ClusterRole/${roleName} aggregates ClusterRole/${childDoc.metadata.name} via aggregationRule label selector.`,
          sourceFile: childDoc.__sourceFile,
          sourceLine: childDoc.__sourceLine,
          resourceRef: `ClusterRole/${childDoc.metadata.name}`,
        });
      }
    }

    const isClusterScope = scopeNs === '*';
    const inScopeWorkloads = isClusterScope ? workloadDocs : (workloadsByNs.get(scopeNs) ?? []);
    const inScopeSAs = isClusterScope ? allServiceAccounts : (serviceAccountsByNs.get(scopeNs) ?? []);
    const inScopeSecrets = isClusterScope ? allSecretsList : (secretsByNs.get(scopeNs) ?? []);

    // Detect cluster-admin / full wildcard roles upfront so we don't emit duplicate parallel CSR edges
    const isWildcardAdminRole =
      isClusterScope &&
      (roleName === 'cluster-admin' ||
        roleRules.some(
          (r) =>
            (r.apiGroups ?? ['']).includes('*') &&
            (r.resources ?? []).includes('*') &&
            (r.verbs ?? []).includes('*') &&
            (!r.resourceNames || r.resourceNames.length === 0)
        ));

    // Check multi-rule combinations:
    // (a) CSR create + CSR/approval update/patch, OR
    // (b) K8s v1 CSR/approval update/patch + signers approve (allows approving cluster-admin client certs)
    const canCreateCsr =
      !isWildcardAdminRole &&
      roleRules.some((r) =>
        ruleMatches(r, 'certificates.k8s.io', 'certificatesigningrequests', ['create'])
      );
    const canApproveSigners =
      !isWildcardAdminRole &&
      roleRules.some((r) =>
        ruleMatches(r, 'certificates.k8s.io', 'signers', ['approve'])
      );
    const canUpdateCsrApproval =
      !isWildcardAdminRole &&
      (canCreateCsr || canApproveSigners) &&
      roleRules.some((r) =>
        ruleMatches(r, 'certificates.k8s.io', 'certificatesigningrequests/approval', ['update', 'patch'])
      );
    if (isClusterScope && canUpdateCsrApproval) {
      addEdge({
        from: scopeKey,
        to: TZ_CLUSTER_ADMIN,
        kind: 'CSR_APPROVE_TAKEOVER',
        cutId: `rule:${roleRef}:csr-approval`,
        remediable: true,
        remediationKind: 'narrow-role-rule',
        remediationTitle: `Remove CSR approval / signer permissions on ${roleRef}`,
        remediationSummary: `Approving CertificateSigningRequests (with create or signers/approve) allows minting a system:masters admin certificate.`,
        remediationPatch: `# Remove certificatesigningrequests/approval update/patch and signers approve from ${roleRef} in ${srcFile}:${srcLine}`,
        reason: `${roleRef} can approve CertificateSigningRequests (${canApproveSigners ? 'certificatesigningrequests/approval + signers:approve' : 'create + approval'}), forging a cluster-admin client certificate.`,
        sourceFile: srcFile,
        sourceLine: srcLine,
        resourceRef: roleRef,
      });
    }

    for (const rule of roleRules) {
      const ruleGroups = rule.apiGroups ?? [''];
      const ruleRes = rule.resources ?? [];
      const ruleVerbs = rule.verbs ?? [];

      // 1. Direct cluster-admin / wildcard *
      const isWildcardAdmin =
        isClusterScope &&
        ruleGroups.includes('*') &&
        ruleRes.includes('*') &&
        ruleVerbs.includes('*') &&
        (!rule.resourceNames || rule.resourceNames.length === 0);

      if (isWildcardAdmin || (isClusterScope && roleName === 'cluster-admin')) {
        addEdge({
          from: scopeKey,
          to: TZ_CLUSTER_ADMIN,
          kind: 'DIRECT_CLUSTER_ADMIN',
          cutId: `rule:${roleRef}:wildcard-admin`,
          remediable: true,
          remediationKind: 'narrow-role-rule',
          remediationTitle: `Replace wildcard cluster-admin permissions on ${roleRef}`,
          remediationSummary: `${roleRef} grants unrestricted (*/*/*) access across the entire Kubernetes API.`,
          remediationPatch: `# Replace binding to ${roleRef} with a least-privilege namespace-scoped Role.`,
          reason: `${roleRef} grants full wildcard (*/*/*) cluster-admin permissions.`,
          sourceFile: srcFile,
          sourceLine: srcLine,
          resourceRef: roleRef,
        });
        continue; // Wildcard already reaches cluster-admin directly; no need to spam 50 redundant sub-edges from cluster-admin itself
      }

      // 2. RBAC escalate verb
      if (
        isClusterScope &&
        ruleMatches(rule, 'rbac.authorization.k8s.io', 'clusterroles', ['escalate'])
      ) {
        addEdge({
          from: scopeKey,
          to: TZ_CLUSTER_ADMIN,
          kind: 'RBAC_ESCALATE_ROLE',
          cutId: `rule:${roleRef}:rbac-escalate`,
          remediable: true,
          remediationKind: 'narrow-role-rule',
          remediationTitle: `Remove "escalate" verb from ${roleRef}`,
          remediationSummary: `The RBAC escalate verb bypasses Kubernetes privilege-escalation protection on ClusterRoles.`,
          remediationPatch: `# Remove verb "escalate" on clusterroles from ${roleRef} in ${srcFile}:${srcLine}`,
          reason: `${roleRef} grants "escalate" on ClusterRoles, enabling arbitrary privilege forgery to cluster-admin.`,
          sourceFile: srcFile,
          sourceLine: srcLine,
          resourceRef: roleRef,
        });
      }

      // 3. RBAC bind verb on clusterroles (or clusterrolebindings mutate)
      if (
        isClusterScope &&
        (ruleMatches(rule, 'rbac.authorization.k8s.io', 'clusterroles', ['bind']) ||
          ruleMatches(rule, 'rbac.authorization.k8s.io', 'clusterrolebindings', ['create', 'update', 'patch']))
      ) {
        const isBindVerb = ruleMatches(rule, 'rbac.authorization.k8s.io', 'clusterroles', ['bind']);
        addEdge({
          from: scopeKey,
          to: TZ_CLUSTER_ADMIN,
          kind: isBindVerb ? 'RBAC_BIND_ROLE' : 'RBAC_MUTATE_BINDING',
          cutId: `rule:${roleRef}:${isBindVerb ? 'rbac-bind' : 'crb-mutate'}`,
          remediable: true,
          remediationKind: 'narrow-role-rule',
          remediationTitle: `Remove ${isBindVerb ? 'bind on clusterroles' : 'write access to clusterrolebindings'} from ${roleRef}`,
          remediationSummary: `Allows binding cluster-admin to an attacker-controlled principal.`,
          remediationPatch: `# Remove ${isBindVerb ? 'bind on clusterroles' : 'create/patch/update on clusterrolebindings'} from ${roleRef} in ${srcFile}:${srcLine}`,
          reason: `${roleRef} grants ${isBindVerb ? 'bind on ClusterRoles' : 'create/update/patch on ClusterRoleBindings'}, permitting self-assignment of cluster-admin.`,
          sourceFile: srcFile,
          sourceLine: srcLine,
          resourceRef: roleRef,
        });
      }

      // 3b. RoleBinding / Role bind & escalate (both namespace-scoped AND cluster-scoped ClusterRoles!)
      if (
        ruleMatches(rule, 'rbac.authorization.k8s.io', 'rolebindings', ['create', 'update', 'patch']) ||
        ruleMatches(rule, 'rbac.authorization.k8s.io', 'roles', ['bind', 'escalate'])
      ) {
        const targetRoles = isClusterScope ? [...roles.values()] : (rolesByNs.get(scopeNs) ?? []);
        for (const rDoc of targetRoles) {
          const rNs = rDoc.metadata.namespace || 'default';
          if (rDoc.metadata.name === roleName && roleKind === 'Role' && rNs === scopeNs) continue;
          const targetRoleId = materializeRoleAndEdges('Role', rDoc.metadata.name, rNs);
          addEdge({
            from: scopeKey,
            to: targetRoleId,
            kind: 'RBAC_BIND_NAMESPACE_ROLE',
            cutId: `rule:${roleRef}:rb-mutate`,
            remediable: true,
            remediationKind: 'narrow-role-rule',
            remediationTitle: `Remove rolebindings/roles bind write access from ${roleRef}`,
            remediationSummary: `Allows binding or escalating into Role/${rNs}/${rDoc.metadata.name} within namespace ${rNs}.`,
            remediationPatch: `# Remove create/patch/update on rolebindings or bind/escalate on roles from ${roleRef} (${srcFile}:${srcLine})`,
            reason: `${roleRef} can create/patch RoleBindings or bind Roles in namespace ${rNs}, escalating into Role/${rNs}/${rDoc.metadata.name}.`,
            sourceFile: srcFile,
            sourceLine: srcLine,
            resourceRef: roleRef,
          });
        }
        // Namespace-scoped roles/escalate + role creation or rolebinding creation allows forging a
        // privileged pods/create Role in an unhardened namespace and escalating to node-root!
        const roleCanEscalateNs =
          roleRules.some((r) => ruleMatches(r, 'rbac.authorization.k8s.io', 'roles', ['escalate'])) &&
          (roleRules.some((r) =>
            ruleMatches(r, 'rbac.authorization.k8s.io', 'roles', ['create', 'update', 'patch'])
          ) ||
            roleRules.some((r) =>
              ruleMatches(r, 'rbac.authorization.k8s.io', 'rolebindings', ['create', 'update', 'patch'])
            ));
        if (!isClusterScope && roleCanEscalateNs) {
          const nsPsa = namespaces.get(scopeNs)?.psaEnforce ?? 'privileged';
          if (nsPsa !== 'restricted' && nsPsa !== 'baseline' && defaultNodeName) {
            addEdge({
              from: scopeKey,
              to: `node:${defaultNodeName}`,
              kind: 'RBAC_ESCALATE_ROLE',
              cutId: `rule:${roleRef}:ns-role-escalate`,
              remediable: true,
              remediationKind: 'narrow-role-rule',
              remediationTitle: `Remove "escalate" on roles from ${roleRef}`,
              remediationSummary: `Combining roles/escalate with Role or RoleBinding writes in unhardened namespace ${scopeNs} lets an attacker forge a pods/create Role and escape to ${defaultNodeName}.`,
              remediationPatch: `# Remove verb "escalate" on roles from ${roleRef} in ${srcFile}:${srcLine}`,
              reason: `${roleRef} can escalate and bind arbitrary Roles in unhardened namespace "${scopeNs}", reaching node ${defaultNodeName}.`,
              sourceFile: srcFile,
              sourceLine: srcLine,
              resourceRef: roleRef,
            });
          }
        }
        // Cluster-scoped roles/escalate or rolebindings write can escalate to any ClusterRole in any namespace
        if (
          isClusterScope &&
          ruleMatches(rule, 'rbac.authorization.k8s.io', 'roles', ['escalate'])
        ) {
          addEdge({
            from: scopeKey,
            to: TZ_CLUSTER_ADMIN,
            kind: 'RBAC_ESCALATE_ROLE',
            cutId: `rule:${roleRef}:rbac-roles-escalate`,
            remediable: true,
            remediationKind: 'narrow-role-rule',
            remediationTitle: `Remove cluster-wide "escalate" verb on roles from ${roleRef}`,
            remediationSummary: `Holding cluster-wide escalate on Roles lets an attacker forge privileged Roles across every namespace (including kube-system).`,
            remediationPatch: `# Remove verb "escalate" on roles from ${roleRef} in ${srcFile}:${srcLine}`,
            reason: `${roleRef} grants cluster-wide "escalate" on Roles across all namespaces.`,
            sourceFile: srcFile,
            sourceLine: srcLine,
            resourceRef: roleRef,
          });
        }
      }

      // 4. Aggregated ClusterRole Hijack
      if (
        isClusterScope &&
        hasAnyAggregatedClusterRole.size > 0 &&
        ruleMatches(rule, 'rbac.authorization.k8s.io', 'clusterroles', ['create', 'update', 'patch'])
      ) {
        for (const aggTarget of hasAnyAggregatedClusterRole) {
          const aggId = materializeRoleAndEdges('ClusterRole', aggTarget, '*');
          addEdge({
            from: scopeKey,
            to: aggId,
            kind: 'RBAC_AGGREGATION_HIJACK',
            cutId: `rule:${roleRef}:agg-hijack`,
            remediable: true,
            remediationKind: 'narrow-role-rule',
            remediationTitle: `Remove clusterroles create/patch from ${roleRef} (prevents aggregation hijack)`,
            remediationSummary: `Creating a ClusterRole with matching aggregation labels silently injects permissions into ${aggTarget}.`,
            remediationPatch: `# Remove create/update/patch on clusterroles from ${roleRef} in ${srcFile}:${srcLine}`,
            reason: `${roleRef} can create/patch ClusterRoles and hijack aggregationRule selectors on ClusterRole/${aggTarget}.`,
            sourceFile: srcFile,
            sourceLine: srcLine,
            resourceRef: roleRef,
          });
        }
      }

      // 5. nodes/proxy RCE -> cluster-admin
      if (
        isClusterScope &&
        ruleMatches(rule, '', 'nodes/proxy', ['create', 'get', 'update', 'patch'])
      ) {
        addEdge({
          from: scopeKey,
          to: TZ_CLUSTER_ADMIN,
          kind: 'NODE_PROXY_RCE',
          cutId: `rule:${roleRef}:nodes-proxy`,
          remediable: true,
          remediationKind: 'narrow-role-rule',
          remediationTitle: `Remove nodes/proxy access from ${roleRef}`,
          remediationSummary: `nodes/proxy exposes the raw Kubelet /exec API across all cluster nodes, bypassing API RBAC.`,
          remediationPatch: `# Remove "nodes/proxy" from resources in ${roleRef} (${srcFile}:${srcLine})`,
          reason: `${roleRef} grants access to nodes/proxy, permitting direct Kubelet RCE across cluster nodes.`,
          sourceFile: srcFile,
          sourceLine: srcLine,
          resourceRef: roleRef,
        });
      }

      // 6. Admission Webhook Hijack -> cluster-admin
      if (
        isClusterScope &&
        (ruleMatches(rule, 'admissionregistration.k8s.io', 'mutatingwebhookconfigurations', ['create', 'update', 'patch']) ||
          ruleMatches(rule, 'admissionregistration.k8s.io', 'validatingwebhookconfigurations', ['create', 'update', 'patch']))
      ) {
        addEdge({
          from: scopeKey,
          to: TZ_CLUSTER_ADMIN,
          kind: 'WEBHOOK_HIJACK',
          cutId: `rule:${roleRef}:webhook-hijack`,
          remediable: true,
          remediationKind: 'narrow-role-rule',
          remediationTitle: `Remove webhook write permissions from ${roleRef}`,
          remediationSummary: `Controlling admission webhooks lets an attacker intercept secrets or inject privileged sidecars cluster-wide.`,
          remediationPatch: `# Remove create/update/patch on mutatingwebhookconfigurations/validatingwebhookconfigurations in ${roleRef}`,
          reason: `${roleRef} can modify cluster admission webhook configurations, enabling cluster-wide interception.`,
          sourceFile: srcFile,
          sourceLine: srcLine,
          resourceRef: roleRef,
        });
      }

      // 7. Impersonate (users/groups -> system:masters, or serviceaccounts -> target SA)
      if (isClusterScope && ruleMatches(rule, '', 'groups', ['impersonate'], 'system:masters')) {
        addEdge({
          from: scopeKey,
          to: TZ_CLUSTER_ADMIN,
          kind: 'IMPERSONATE_SYSTEM_MASTERS',
          cutId: `rule:${roleRef}:impersonate-groups`,
          remediable: true,
          remediationKind: 'narrow-role-rule',
          remediationTitle: `Remove impersonate on groups from ${roleRef}`,
          remediationSummary: `Impersonating system:masters grants immediate unrestricted cluster-admin access.`,
          remediationPatch: `# Remove verb "impersonate" on groups in ${roleRef} (${srcFile}:${srcLine})`,
          reason: `${roleRef} grants impersonate on groups (including system:masters), yielding immediate cluster-admin.`,
          sourceFile: srcFile,
          sourceLine: srcLine,
          resourceRef: roleRef,
        });
      }
      if (isClusterScope && ruleMatches(rule, '', 'users', ['impersonate'], 'system:admin')) {
        addEdge({
          from: scopeKey,
          to: TZ_CLUSTER_ADMIN,
          kind: 'IMPERSONATE_SYSTEM_MASTERS',
          cutId: `rule:${roleRef}:impersonate-users`,
          remediable: true,
          remediationKind: 'narrow-role-rule',
          remediationTitle: `Remove unscoped impersonate on users from ${roleRef}`,
          remediationSummary: `Unscoped user impersonation allows acting as cluster administrative users.`,
          remediationPatch: `# Remove verb "impersonate" on users or constrain resourceNames in ${roleRef}`,
          reason: `${roleRef} grants unscoped impersonate on Kubernetes users.`,
          sourceFile: srcFile,
          sourceLine: srcLine,
          resourceRef: roleRef,
        });
      }
      const ruleMayImpersonate =
        ruleVerbs.includes('*') || ruleVerbs.includes('impersonate');
      if (ruleMayImpersonate && (ruleGroups.includes('*') || ruleGroups.includes(''))) {
        for (const saNode of inScopeSAs) {
          const fullSa = `system:serviceaccount:${saNode.namespace}:${saNode.name}`;
          if (
            ruleMatches(rule, '', 'serviceaccounts', ['impersonate'], saNode.name) ||
            (isClusterScope && ruleMatches(rule, '', 'users', ['impersonate'], fullSa))
          ) {
            addEdge({
              from: scopeKey,
              to: saNode.id,
              kind: 'IMPERSONATE_PRINCIPAL',
              cutId: `rule:${roleRef}:impersonate-sa`,
              remediable: true,
              remediationKind: 'narrow-role-rule',
              remediationTitle: `Restrict ServiceAccount impersonation on ${roleRef}`,
              remediationSummary: `Allows API requests authenticated as ${saNode.namespace}/${saNode.name}.`,
              remediationPatch: `# Remove verb "impersonate" on serviceaccounts from ${roleRef} (${srcFile}:${srcLine})`,
              reason: `${roleRef} can impersonate ServiceAccount ${saNode.namespace}/${saNode.name}.`,
              sourceFile: srcFile,
              sourceLine: srcLine,
              resourceRef: roleRef,
            });
          }
        }
      }

      // 8. serviceaccounts/token create (TokenRequest API minting)
      const ruleMayCreateToken =
        (ruleGroups.includes('*') || ruleGroups.includes('')) &&
        (ruleVerbs.includes('*') || ruleVerbs.includes('create')) &&
        (ruleRes.includes('*') || ruleRes.includes('serviceaccounts/token') || ruleRes.includes('*/token'));
      if (ruleMayCreateToken) {
        for (const saNode of inScopeSAs) {
          if (ruleMatches(rule, '', 'serviceaccounts/token', ['create'], saNode.name)) {
            addEdge({
              from: scopeKey,
              to: saNode.id,
              kind: 'TOKEN_REQUEST_CREATE',
              cutId: `rule:${roleRef}:token-request`,
              remediable: true,
              remediationKind: 'narrow-role-rule',
              remediationTitle: `Remove serviceaccounts/token create from ${roleRef}`,
              remediationSummary: `Allows minting valid JWT tokens for ServiceAccount ${saNode.namespace}/${saNode.name} via TokenRequest API.`,
              remediationPatch: `# Remove "serviceaccounts/token" create permission from ${roleRef} (${srcFile}:${srcLine})`,
              reason: `${roleRef} can create bound JWT tokens for ServiceAccount ${saNode.namespace}/${saNode.name} via serviceaccounts/token.`,
              sourceFile: srcFile,
              sourceLine: srcLine,
              resourceRef: roleRef,
            });
          }
        }
      }

      // 9. Secrets get/list/watch
      const ruleMayReadSecrets =
        (ruleGroups.includes('*') || ruleGroups.includes('')) &&
        (ruleRes.includes('*') || ruleRes.includes('secrets')) &&
        ruleVerbs.some((v) => v === '*' || v === 'get' || v === 'list' || v === 'watch');

      const canReadAllSecretsClusterWide =
        isClusterScope &&
        ruleMayReadSecrets &&
        ruleMatches(rule, '', 'secrets', ['get', 'list', 'watch']) &&
        (!rule.resourceNames || rule.resourceNames.length === 0);

      if (canReadAllSecretsClusterWide) {
        addEdge({
          from: scopeKey,
          to: TZ_CLUSTER_SECRETS,
          kind: 'SECRET_EXFIL_CLUSTER',
          cutId: `rule:${roleRef}:cluster-secrets-read`,
          remediable: true,
          remediationKind: 'narrow-role-rule',
          remediationTitle: `Scope down cluster-wide secrets read on ${roleRef}`,
          remediationSummary: `Reading secrets across all namespaces exposes every token, TLS key, and database credential in the cluster.`,
          remediationPatch: `# Replace cluster-wide secrets read on ${roleRef} with namespace-scoped Role + explicit resourceNames.`,
          reason: `${roleRef} grants cluster-wide get/list/watch on all Kubernetes Secrets.`,
          sourceFile: srcFile,
          sourceLine: srcLine,
          resourceRef: roleRef,
        });
      }

      if (ruleMayReadSecrets) {
        for (const sm of inScopeSecrets) {
          if (ruleMatches(rule, '', 'secrets', ['get', 'list', 'watch'], sm.name)) {
            addEdge({
              from: scopeKey,
              to: sm.id,
              kind: sm.cloudRoleArn ? 'SECRET_READ_CLOUD_CREDS' : 'SECRET_READ_SA_TOKEN',
              cutId: `rule:${roleRef}:secrets-read`,
              remediable: true,
              remediationKind: 'narrow-role-rule',
              remediationTitle: `Restrict secrets read permissions on ${roleRef}`,
              remediationSummary: `Grants read access to Secret ${sm.ns}/${sm.name}; restrict via resourceNames or remove secrets verb.`,
              remediationPatch: `# Constrain "secrets" rule in ${roleRef} (${srcFile}:${srcLine}) using explicit resourceNames.`,
              reason: `${roleRef} can read Secret ${sm.ns}/${sm.name}.`,
              sourceFile: srcFile,
              sourceLine: srcLine,
              resourceRef: roleRef,
            });
          }
        }
      }

      // 10. pods/exec, pods/attach, pods/patch, pods/ephemeralcontainers -> RCE into in-scope Workloads
      // Note: Kubernetes authorizes BOTH `create` (SPDY POST) AND `get` (WebSocket GET) for pods/exec & pods/attach!
      const ruleMayTouchPods =
        (ruleGroups.includes('*') || ruleGroups.includes('')) &&
        ruleRes.some(
          (r) =>
            r === '*' ||
            r === 'pods' ||
            r === 'pods/exec' ||
            r === '*/exec' ||
            r === 'pods/attach' ||
            r === '*/attach' ||
            r === 'pods/ephemeralcontainers' ||
            r === '*/ephemeralcontainers'
        ) &&
        ruleVerbs.some((v) => v === '*' || v === 'create' || v === 'get' || v === 'patch' || v === 'update');

      if (ruleMayTouchPods) {
        for (const w of inScopeWorkloads) {
          if (ruleMatches(rule, '', 'pods/exec', ['create', 'get'], w.doc.metadata.name)) {
            addEdge({
              from: scopeKey,
              to: w.id,
              kind: 'POD_EXEC',
              cutId: `rule:${roleRef}:pods-exec`,
              remediable: true,
              remediationKind: 'narrow-role-rule',
              remediationTitle: `Remove pods/exec create/get from ${roleRef}`,
              remediationSummary: `Blocks lateral RCE into running workloads (${w.ns}/${w.doc.metadata.name}) and theft of their mounted tokens/secrets.`,
              remediationPatch: `# Remove "pods/exec" from ${roleRef} in ${srcFile}:${srcLine}`,
              reason: `${roleRef} allows pods/exec into ${w.doc.kind} ${w.ns}/${w.doc.metadata.name}, exposing its SA token and secrets.`,
              sourceFile: srcFile,
              sourceLine: srcLine,
              resourceRef: roleRef,
            });
          } else if (ruleMatches(rule, '', 'pods/attach', ['create', 'get'], w.doc.metadata.name)) {
            addEdge({
              from: scopeKey,
              to: w.id,
              kind: 'POD_ATTACH_PORTFORWARD',
              cutId: `rule:${roleRef}:pods-attach`,
              remediable: true,
              remediationKind: 'narrow-role-rule',
              remediationTitle: `Remove pods/attach create from ${roleRef}`,
              remediationSummary: `Prevents attaching to live container sessions in ${w.ns}/${w.doc.metadata.name}.`,
              remediationPatch: `# Remove "pods/attach" from ${roleRef} in ${srcFile}:${srcLine}`,
              reason: `${roleRef} allows pods/attach on ${w.doc.kind} ${w.ns}/${w.doc.metadata.name}.`,
              sourceFile: srcFile,
              sourceLine: srcLine,
              resourceRef: roleRef,
            });
          }

          if (ruleMatches(rule, '', 'pods', ['patch', 'update'], w.doc.metadata.name)) {
            addEdge({
              from: scopeKey,
              to: w.id,
              kind: 'POD_PATCH',
              cutId: `rule:${roleRef}:pods-patch`,
              remediable: true,
              remediationKind: 'narrow-role-rule',
              remediationTitle: `Remove pods patch/update from ${roleRef}`,
              remediationSummary: `Patching live pod specs (${w.ns}/${w.doc.metadata.name}) lets an attacker swap container images and steal mounted credentials.`,
              remediationPatch: `# Remove patch/update verb on pods from ${roleRef} in ${srcFile}:${srcLine}`,
              reason: `${roleRef} can patch/update ${w.doc.kind} ${w.ns}/${w.doc.metadata.name} to swap container images.`,
              sourceFile: srcFile,
              sourceLine: srcLine,
              resourceRef: roleRef,
            });
          }

          if (
            ruleMatches(rule, '', 'pods/ephemeralcontainers', ['update', 'patch'], w.doc.metadata.name)
          ) {
            addEdge({
              from: scopeKey,
              to: w.id,
              kind: 'POD_EPHEMERAL_CONTAINERS',
              cutId: `rule:${roleRef}:ephemeral-containers`,
              remediable: true,
              remediationKind: 'narrow-role-rule',
              remediationTitle: `Remove pods/ephemeralcontainers write from ${roleRef}`,
              remediationSummary: `Prevents injecting debug sidecar containers into running workload ${w.ns}/${w.doc.metadata.name}.`,
              remediationPatch: `# Remove "pods/ephemeralcontainers" update/patch from ${roleRef} (${srcFile}:${srcLine})`,
              reason: `${roleRef} can inject ephemeral debug containers into ${w.ns}/${w.doc.metadata.name}.`,
              sourceFile: srcFile,
              sourceLine: srcLine,
              resourceRef: roleRef,
            });
          }
        }
      }

      // 11. pods create -> (a) SA pivot in scope, AND (b) Privileged Pod escape if namespace lacks PSA restricted!
      const canCreatePods =
        ruleMatches(rule, '', 'pods', ['create']) &&
        (!rule.resourceNames || rule.resourceNames.length === 0);

      const getFirstUnhardenedNs = (): string | undefined => {
        if (!isClusterScope) {
          const psa = namespaces.get(scopeNs)?.psaEnforce ?? 'privileged';
          return psa !== 'restricted' && psa !== 'baseline' ? scopeNs : undefined;
        }
        for (const [nsName, info] of namespaces.entries()) {
          if (info.psaEnforce !== 'restricted' && info.psaEnforce !== 'baseline') {
            return nsName;
          }
        }
        return undefined;
      };

      if (canCreatePods) {
        // (a) Pivot to any SA in scope (even under PSA restricted, you can still pick any SA in that namespace!)
        for (const saNode of inScopeSAs) {
          addEdge({
            from: scopeKey,
            to: saNode.id,
            kind: 'POD_CREATE_SA_PIVOT',
            cutId: `rule:${roleRef}:pods-create`,
            remediable: true,
            remediationKind: 'narrow-role-rule',
            remediationTitle: `Remove arbitrary pods/create from ${roleRef}`,
            remediationSummary: `Creating pods allows launching a pod as any ServiceAccount in scope (${saNode.namespace}/${saNode.name}) to exfiltrate its token.`,
            remediationPatch: `# Remove verb "create" on pods from ${roleRef} (${srcFile}:${srcLine})`,
            reason: `${roleRef} can create Pods in ${saNode.namespace} and mount ServiceAccount ${saNode.namespace}/${saNode.name}'s token.`,
            sourceFile: srcFile,
            sourceLine: srcLine,
            resourceRef: roleRef,
          });
        }

        // (b) Escape to Node if ANY in-scope namespace does NOT enforce PodSecurity restricted/baseline!
        const firstUnhardened = getFirstUnhardenedNs();
        if (firstUnhardened && defaultNodeName) {
          const targetNodeId = `node:${defaultNodeName}`;
          addEdge({
            from: scopeKey,
            to: targetNodeId,
            kind: 'POD_CREATE_PRIVILEGED_ESCAPE',
            cutId: `psa:${firstUnhardened}:${roleRef}`,
            remediable: true,
            remediationKind: 'enforce-psa',
            remediationTitle: `Enforce PodSecurity "restricted" on namespace ${firstUnhardened} (or remove pods/create on ${roleRef})`,
            remediationSummary: `Namespace ${firstUnhardened} lacks pod-security.kubernetes.io/enforce=restricted, so pods/create allows spawning a privileged hostPath pod to escape to ${defaultNodeName}.`,
            remediationPatch: `kubectl label ns ${firstUnhardened} pod-security.kubernetes.io/enforce=restricted --overwrite`,
            reason: `${roleRef} can create privileged/hostPath Pods in unhardened namespace "${firstUnhardened}" (no PSA enforcement), escalating directly to node ${defaultNodeName}.`,
            sourceFile: srcFile,
            sourceLine: srcLine,
            resourceRef: roleRef,
          });
        }
      }

      // 12. Workload controllers (deployments/daemonsets/statefulsets/replicasets/replicationcontrollers/cronjobs/jobs)
      const controllerTypes: Array<[string, string]> = [
        ['apps', 'deployments'],
        ['apps', 'daemonsets'],
        ['apps', 'statefulsets'],
        ['apps', 'replicasets'],
        ['', 'replicationcontrollers'],
        ['batch', 'jobs'],
        ['batch', 'cronjobs'],
      ];
      const matchedController = controllerTypes.find(([grp, res]) =>
        ruleMatches(rule, grp, res, ['create', 'update', 'patch'])
      );
      if (matchedController && (!rule.resourceNames || rule.resourceNames.length === 0)) {
        for (const saNode of inScopeSAs) {
          addEdge({
            from: scopeKey,
            to: saNode.id,
            kind: 'WORKLOAD_CONTROLLER_PATCH',
            cutId: `rule:${roleRef}:controller-${matchedController[1]}`,
            remediable: true,
            remediationKind: 'narrow-role-rule',
            remediationTitle: `Restrict write access on ${matchedController[1]} in ${roleRef}`,
            remediationSummary: `Patching ${matchedController[1]} lets an attacker modify pod templates to run code as ${saNode.namespace}/${saNode.name}.`,
            remediationPatch: `# Restrict create/update/patch on ${matchedController[1]} in ${roleRef} (${srcFile}:${srcLine})`,
            reason: `${roleRef} can mutate ${matchedController[1]} in ${saNode.namespace}, taking over ServiceAccount ${saNode.namespace}/${saNode.name}.`,
            sourceFile: srcFile,
            sourceLine: srcLine,
            resourceRef: roleRef,
          });
        }
        // DaemonSet/Deployment mutation in unhardened namespace also allows spawning a privileged pod on Node!
        const firstUnhardened = getFirstUnhardenedNs();
        if (firstUnhardened && defaultNodeName) {
          addEdge({
            from: scopeKey,
            to: `node:${defaultNodeName}`,
            kind: 'POD_CREATE_PRIVILEGED_ESCAPE',
            cutId: `psa:${firstUnhardened}:${roleRef}`,
            remediable: true,
            remediationKind: 'enforce-psa',
            remediationTitle: `Enforce PodSecurity "restricted" on namespace ${firstUnhardened} (blocks ${matchedController[1]} escape)`,
            remediationSummary: `Mutating ${matchedController[1]} in unhardened namespace ${firstUnhardened} permits scheduling privileged pods onto ${defaultNodeName}.`,
            remediationPatch: `kubectl label ns ${firstUnhardened} pod-security.kubernetes.io/enforce=restricted --overwrite`,
            reason: `${roleRef} can create/patch ${matchedController[1]} in unhardened namespace "${firstUnhardened}" to launch privileged containers on ${defaultNodeName}.`,
            sourceFile: srcFile,
            sourceLine: srcLine,
            resourceRef: roleRef,
          });
        }
      }
    }

    return scopeKey;
  };

  // Pass 7: Process RoleBindings and ClusterRoleBindings
  const processBinding = (binding: ParsedDocument, isClusterBinding: boolean) => {
    const bindingNs = binding.metadata.namespace || 'default';
    const roleRef = binding.roleRef;
    if (!roleRef?.name || !roleRef?.kind) return;

    const targetRoleKind: 'Role' | 'ClusterRole' =
      roleRef.kind === 'ClusterRole' ? 'ClusterRole' : 'Role';
    const scopeNs: string | '*' = isClusterBinding ? '*' : bindingNs;
    const roleNodeId = materializeRoleAndEdges(targetRoleKind, roleRef.name, scopeNs);

    const bindingRef = isClusterBinding
      ? `ClusterRoleBinding/${binding.metadata.name}`
      : `RoleBinding/${bindingNs}/${binding.metadata.name}`;
    const bindingCutId = isClusterBinding
      ? `crb:${binding.metadata.name}`
      : `rb:${bindingNs}/${binding.metadata.name}`;

    for (const subj of binding.subjects ?? []) {
      let subjectId: string;
      let edgeKind: AttackEdgeKind = 'BOUND_TO_ROLE';

      if (subj.kind === 'ServiceAccount') {
        const subjNs = subj.namespace || bindingNs;
        trackNs(subjNs);
        subjectId = ensureSA(subjNs, subj.name);
      } else {
        const isUnauth =
          subj.name === 'system:unauthenticated' || subj.name === 'system:anonymous';
        const isBroadAuth = subj.name === 'system:authenticated';
        subjectId = `${subj.kind.toLowerCase()}:${subj.name}`;

        ensureNode({
          id: subjectId,
          label: isUnauth ? 'EntryPoint' : 'Principal',
          kind: subj.kind,
          name: subj.name,
          namespace: 'cluster',
          tierZero: subj.name === 'system:masters',
          isEntryPoint: true,
          internetExposed: isUnauth,
          riskScore: isUnauth ? 95 : isBroadAuth ? 75 : 40,
          summary: `${subj.kind} "${subj.name}"${isUnauth ? ' (unauthenticated external access!)' : ''}`,
          sourceFile: binding.__sourceFile,
          sourceLine: binding.__sourceLine,
          metadata: { externalSubject: isUnauth || isBroadAuth },
        });

        if (isUnauth) {
          edgeKind = 'UNAUTHENTICATED_BINDING';
          // Also connect Internet -> system:unauthenticated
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
            sourceFile: binding.__sourceFile,
            sourceLine: binding.__sourceLine,
            metadata: { external: true },
          });
          addEdge({
            from: INTERNET_ID,
            to: subjectId,
            kind: 'UNAUTHENTICATED_BINDING',
            cutId: bindingCutId,
            remediable: true,
            remediationKind: 'remove-binding',
            remediationTitle: `Delete unauthenticated ${bindingRef}`,
            remediationSummary: `Any unauthenticated caller can reach ${roleRef.kind}/${roleRef.name} via ${bindingRef}.`,
            remediationPatch: isClusterBinding
              ? `kubectl delete clusterrolebinding ${binding.metadata.name}`
              : `kubectl delete rolebinding ${binding.metadata.name} -n ${bindingNs}`,
            reason: `${bindingRef} binds ${subj.name} directly to ${roleRef.kind}/${roleRef.name}.`,
            sourceFile: binding.__sourceFile,
            sourceLine: binding.__sourceLine,
            resourceRef: bindingRef,
          });
        } else if (
          isBroadAuth ||
          (subj.kind === 'Group' &&
            (subj.name === 'system:serviceaccounts' ||
              subj.name.startsWith('system:serviceaccounts:')))
        ) {
          edgeKind = 'AUTHENTICATED_GROUP_BINDING';
          const memberSAs =
            subj.name.startsWith('system:serviceaccounts:')
              ? (serviceAccountsByNs.get(subj.name.slice('system:serviceaccounts:'.length)) ?? [])
              : allServiceAccounts;
          for (const node of memberSAs) {
            addEdge({
              from: node.id,
              to: subjectId,
              kind: 'AUTHENTICATED_GROUP_BINDING',
              cutId: bindingCutId,
              remediable: true,
              remediationKind: 'remove-binding',
              remediationTitle: `Remove ${subj.name} from ${bindingRef}`,
              remediationSummary: `Implicit Kubernetes group ${subj.name} grants ${bindingRef} to every matching ServiceAccount.`,
              remediationPatch: isClusterBinding
                ? `kubectl delete clusterrolebinding ${binding.metadata.name}`
                : `kubectl delete rolebinding ${binding.metadata.name} -n ${bindingNs}`,
              reason: `ServiceAccount ${node.namespace}/${node.name} belongs to implicit group ${subj.name}, inheriting ${bindingRef}.`,
              sourceFile: binding.__sourceFile,
              sourceLine: binding.__sourceLine,
              resourceRef: bindingRef,
            });
          }
        } else if (subj.name === 'system:nodes') {
          for (const nodeName of nodes.keys()) {
            addEdge({
              from: `node:${nodeName}`,
              to: subjectId,
              kind: 'NODE_IDENTITY_ASSUME',
              cutId: bindingCutId,
              remediable: true,
              remediationKind: 'remove-binding',
              remediationTitle: `Review custom RBAC binding ${bindingRef} granting extra permissions to system:nodes`,
              remediationSummary: `Every compromised Kubernetes node kubelet belongs to system:nodes and inherits ${bindingRef}.`,
              remediationPatch: isClusterBinding
                ? `kubectl delete clusterrolebinding ${binding.metadata.name}`
                : `kubectl delete rolebinding ${binding.metadata.name} -n ${bindingNs}`,
              reason: `Node ${nodeName} kubelet identity belongs to Group/system:nodes, inheriting ${bindingRef}.`,
              sourceFile: binding.__sourceFile,
              sourceLine: binding.__sourceLine,
              resourceRef: bindingRef,
            });
          }
        }
      }

      addEdge({
        from: subjectId,
        to: roleNodeId,
        kind: edgeKind,
        cutId: bindingCutId,
        remediable: true,
        remediationKind: 'remove-binding',
        remediationTitle: `Remove or narrow ${bindingRef} (${subj.name} -> ${roleRef.name})`,
        remediationSummary: `Severs ${subj.kind} ${subj.name}'s attachment to ${roleRef.kind}/${roleRef.name} (${scopeNs === '*' ? 'cluster-wide' : `ns/${scopeNs}`}).`,
        remediationPatch: isClusterBinding
          ? `kubectl delete clusterrolebinding ${binding.metadata.name}`
          : `kubectl delete rolebinding ${binding.metadata.name} -n ${bindingNs}`,
        reason: `${bindingRef} binds ${subj.kind} "${subj.name}" to ${roleRef.kind}/${roleRef.name}.`,
        sourceFile: binding.__sourceFile,
        sourceLine: binding.__sourceLine,
        resourceRef: bindingRef,
      });
    }
  };

  for (const rb of roleBindings) processBinding(rb, false);
  for (const crb of clusterRoleBindings) processBinding(crb, true);

  // Clean up unused Tier Zero anchors only if there is no cloud surface (keep K8s Tier Zero anchors)
  const nodesArr = [...nodeMap.values()];
  const edgesArr = [...edgeMap.values()];

  let compiled: CompiledGraph = {
    name: clusterName,
    nodes: nodesArr,
    edges: edgesArr,
    stats: {
      resourcesParsed: parsed.documents.length,
      namespaces: namespaces.size,
      workloads: workloadDocs.length,
      principals: nodesArr.filter((n) => n.label === 'Principal').length,
      roles: nodesArr.filter((n) => n.label === 'Role').length,
      secrets: nodesArr.filter((n) => n.label === 'Secret').length,
      cloudRoles: nodesArr.filter((n) => n.label === 'CloudRole').length,
      tierZeroCount: nodesArr.filter((n) => n.tierZero).length,
      internetExposedCount: nodesArr.filter((n) => n.internetExposed && n.label === 'Workload').length,
      parseMs: parsed.parseMs,
      compileMs: Number((performance.now() - compileStart).toFixed(2)),
    },
    warnings: parsed.warnings,
    parseCoverage: parsed.coverage,
    ...(Object.keys(workloadImages).length > 0 ? { workloadImages } : {}),
  };

  // KubeCut v2 Stage 2C: Pipe CI/CD & GitOps inputs when present (0 changes on pure v1 K8s/IAM manifests!)
  const cicdBundle = parseCicdInputs(inputs, parsed.documents);
  const hasCicdSurface =
    cicdBundle.workflows.length > 0 ||
    cicdBundle.githubOidcTrusts.length > 0 ||
    cicdBundle.argoApplications.length > 0 ||
    cicdBundle.argoProjects.length > 0 ||
    Boolean(cicdBundle.argoConfig) ||
    cicdBundle.fluxSources.length > 0 ||
    cicdBundle.fluxReconcilers.length > 0;
  if (hasCicdSurface) {
    compiled = compileCicdAndGitOps(compiled, cicdBundle, parsed.documents, {
      repoName: options?.repoName,
    });
  }

  // Multi-Cloud Terraform HCL2 (.tf/.tfvars) + resolved Plan JSON / .tfstate v4 (AWS/GCP/Azure + tz:cloud-data)
  const tfInputs = inputs.filter((inp) => /\.(?:tf|tfvars)$/i.test(inp.filename));
  const extraTfBlocks = tfPlanResult?.blocks ?? [];
  if (tfInputs.length > 0 || extraTfBlocks.length > 0) {
    const mcBundle = parseMultiCloudTerraform(tfInputs, parsed.documents, extraTfBlocks);
    const hasMultiCloudSurface =
      mcBundle.gcpBindings.length > 0 ||
      mcBundle.gcpWifProviders.length > 0 ||
      mcBundle.gkeClusters.length > 0 ||
      mcBundle.azureRoleAssignments.length > 0 ||
      mcBundle.azureUamis.length > 0 ||
      mcBundle.azureFics.length > 0 ||
      mcBundle.aksClusters.length > 0 ||
      mcBundle.dataAssets.length > 0 ||
      mcBundle.awsExtraPolicies.length > 0;
    if (hasMultiCloudSurface) {
      compiled = compileMultiCloudGraph(compiled, mcBundle, parsed.documents);
    }
  }

  // Enterprise IdP (Okta / Entra ID SSO, AWS Identity Center & PIM) + Cloud Policy Guardrails (AWS SCP, Permission Boundaries, GCP IAM Deny)
  // Zero overhead on pure K8s / Terraform / SBOM scans — only compiles when at least 1 IdP or Cloud Guardrail record is found.
  const { idp: idpBundle, guardrails: cloudGuardrails } = parseIdpAndGuardrails(
    inputs,
    tfPlanResult?.awsSsoPermissionSets
  );
  if (tfPlanResult) {
    if (tfPlanResult.awsScps.length > 0) cloudGuardrails.awsScps.push(...tfPlanResult.awsScps);
    if (tfPlanResult.awsPermissionBoundaries.length > 0) {
      cloudGuardrails.awsPermissionBoundaries.push(...tfPlanResult.awsPermissionBoundaries);
    }
    if (tfPlanResult.gcpDenyPolicies.length > 0) {
      cloudGuardrails.gcpDenyPolicies.push(...tfPlanResult.gcpDenyPolicies);
    }
  }
  const hasIdpOrGuardrailSurface =
    idpBundle.users.length > 0 ||
    idpBundle.groups.length > 0 ||
    idpBundle.apps.length > 0 ||
    idpBundle.conditionalAccessPolicies.length > 0 ||
    (idpBundle.awsSsoPermissionSets?.length ?? 0) > 0 ||
    cloudGuardrails.awsScps.length > 0 ||
    cloudGuardrails.awsPermissionBoundaries.length > 0 ||
    cloudGuardrails.gcpDenyPolicies.length > 0;
  if (hasIdpOrGuardrailSurface) {
    compiled = compileIdpAndGuardrails(compiled, idpBundle, cloudGuardrails);
  }

  // KubeCut v3 Stage 3C: Parse optional Runtime eBPF telemetry (Hubble/Tetragon/Falco) when supplied
  let runtimeTelemetry: RuntimeTelemetrySummary | undefined = options?.runtimeTelemetry;
  if (!runtimeTelemetry) {
    const telemetryInputs = inputs.filter((inp) => {
      const fn = inp.filename.toLowerCase();
      if (fn.endsWith('.yaml') || fn.endsWith('.yml') || fn.endsWith('.tf') || fn.endsWith('.tfvars') || fn.endsWith('.csv')) {
        return false;
      }
      const head = inp.content.slice(0, 1024);
      return /"flow"\s*:|"process_exec"\s*:|"process_kprobe"\s*:|"output_fields"\s*:/.test(head);
    });
    if (telemetryInputs.length > 0) {
      const wlHints = workloadDocs.map((w) => ({
        id: w.id,
        namespace: w.ns,
        name: w.doc.metadata.name,
        kind: w.doc.kind,
        labels: w.podLabels,
      }));
      const parsedTel = parseRuntimeTelemetry(telemetryInputs, {
        windowSeconds: options?.windowSeconds,
        workloads: wlHints,
      });
      if (
        parsedTel.hubbleEventsParsed > 0 ||
        parsedTel.tetragonEventsParsed > 0 ||
        parsedTel.falcoAlertsParsed > 0
      ) {
        runtimeTelemetry = parsedTel;
      }
    }
  }

  // KubeCut v3 Stage 3C: Pipe Istio & Cilium Service Mesh L7 CRDs when present (syncs workloadContexts BEFORE CVE pass!)
  const hasMeshCrds = parsed.documents.some(
    (d) =>
      d.kind === 'AuthorizationPolicy' ||
      d.kind === 'PeerAuthentication' ||
      d.kind === 'VirtualService' ||
      d.kind === 'CiliumNetworkPolicy' ||
      d.kind === 'CiliumClusterwideNetworkPolicy' ||
      (d.kind === 'Gateway' && d.apiVersion.startsWith('networking.istio.io/'))
  );
  if (hasMeshCrds) {
    const meshRes = compileMeshPolicies(compiled, parsed.documents, runtimeTelemetry);
    for (const [wlId, posture] of Object.entries(meshRes.postures)) {
      const ctx = workloadContexts.get(wlId);
      if (!ctx) continue;
      if (posture.istioExternalDenied || posture.ciliumWorldDenied) {
        ctx.hasPublicIngress = false;
      } else if (posture.istioExposedVirtualServices.length > 0) {
        ctx.hasPublicIngress = true;
      }
      if (posture.istioWebhook8443Isolated || posture.ciliumWebhook8443Isolated) {
        ctx.webhookPort8443Isolated = true;
      }
      if (posture.ciliumImdsEgressBlocked) {
        ctx.imdsv2HopLimit1 = true;
      }
    }
  }

  // KubeCut v2 Stage 2C: Pipe SBOM / Trivy / Grype / VEX / KEV / EPSS inputs when present
  const scBundle = parseSupplyChainInputs(inputs);
  if (scBundle.scans.length > 0 || scBundle.vexOverlays.length > 0) {
    enrichAndClassifyVulnerabilities(scBundle);
    compiled = attachSupplyChainAndCves(compiled, scBundle, {
      exposureModel: options?.exposureModel ?? 'cve-gated',
      workloadContexts,
    });
  }

  // 7-Layer Function-Level Call-Graph, SCIP Compiler Index, govulncheck SSA & Runtime Symbol Reachability
  const inlineSourceFiles = inputs.filter(
    (inp) =>
      detectSourceLanguage(inp.filename) !== null ||
      isExternalReachabilityInput(inp.filename, inp.content) !== null
  );
  const allSourceFiles = [...inlineSourceFiles, ...(options?.sourceFiles ?? [])];
  const hasExternalCallGraphOpts = Boolean(
    options?.callGraphOptions &&
      ((options.callGraphOptions.externalInputs && options.callGraphOptions.externalInputs.length > 0) ||
        (options.callGraphOptions.workloadExternalMap && options.callGraphOptions.workloadExternalMap.size > 0) ||
        options.callGraphOptions.scipIndex ||
        options.callGraphOptions.govulncheck ||
        options.callGraphOptions.runtimeTrace)
  );
  if (
    (allSourceFiles.length > 0 ||
      (options?.workloadSourceMap && options.workloadSourceMap.size > 0) ||
      hasExternalCallGraphOpts) &&
    workloadDocs.length > 0
  ) {
    const wlSourceMap = new Map<string, SourceInput[]>();
    if (options?.workloadSourceMap) {
      for (const [wlId, files] of options.workloadSourceMap.entries()) {
        wlSourceMap.set(wlId, [...files]);
      }
    }

    const matchWorkloadsForPath = (filePath: string): WorkloadRecord[] => {
      const normPath = filePath.toLowerCase().replace(/\\/g, '/');
      const segments = normPath.split('/').filter(Boolean);
      const exactSegMatches = workloadDocs.filter((w) => {
        const wn = w.doc.metadata.name.toLowerCase();
        return wn.length >= 2 && segments.some((seg) => seg === wn || seg.startsWith(`${wn}.`));
      });
      if (exactSegMatches.length > 0) return exactSegMatches;
      const subMatches = workloadDocs.filter((w) => {
        const wn = w.doc.metadata.name.toLowerCase();
        return wn.length >= 3 && normPath.includes(wn);
      });
      if (subMatches.length <= 1) return subMatches;
      const maxLen = Math.max(...subMatches.map((w) => w.doc.metadata.name.length));
      const longest = subMatches.filter((w) => w.doc.metadata.name.length === maxLen);
      return longest.length === 1 ? longest : [];
    };

    if (allSourceFiles.length > 0) {
      const unmatchedFiles: string[] = [];
      for (const sf of allSourceFiles) {
        const matched = matchWorkloadsForPath(sf.filename);
        // NEVER broadcast unmatched or ambiguous source files across multiple workloads!
        let target: WorkloadRecord | undefined;
        if (matched.length === 1) {
          target = matched[0];
        } else if (workloadDocs.length === 1 && matched.length === 0) {
          target = workloadDocs[0];
        }
        if (!target) {
          unmatchedFiles.push(sf.filename);
          continue;
        }
        const arr = wlSourceMap.get(target.id) ?? [];
        const duplicate = arr.some(
          (existing) => existing.filename === sf.filename && existing.content === sf.content
        );
        if (!duplicate) {
          arr.push(sf);
          wlSourceMap.set(target.id, arr);
        }
      }
      if (unmatchedFiles.length > 0) {
        compiled.warnings.push(
          `Skipped ${unmatchedFiles.length} unmatched/ambiguous source file(s) across ${workloadDocs.length} workloads (${unmatchedFiles.slice(0, 5).join(', ')}); provide options.workloadSourceMap or workload-scoped paths.`
        );
      }
    }

    if (wlSourceMap.size > 0 || hasExternalCallGraphOpts) {
      const cgRes = evaluateCodeReachability(
        compiled,
        wlSourceMap,
        scBundle.scans.length > 0 ? scBundle : undefined,
        options?.callGraphOptions
      );
      compiled = cgRes.graph;
    }
  }

  // KubeCut v3 Stage 3C: Fuse Runtime eBPF telemetry onto Plane-A :ATTACK edges & Plane-B :Package nodes
  if (runtimeTelemetry) {
    fuseRuntimeTelemetry(compiled, runtimeTelemetry);
  }

  compiled.stats.compileMs = Number((performance.now() - compileStart).toFixed(2));
  return compiled;
}
