import { parse as parseYaml, parseAllDocuments } from 'yaml';
import type {
  AvailabilityRequirement,
  AvailabilityStatus,
  AvailabilityVerificationResult,
  CompiledGraph,
  GraphEdge,
  GraphNode,
  HubbleFlowSummary,
  RemediationKind,
  RuntimeTelemetrySummary,
  ServiceDependencyEdge,
  WorkloadRuntimeProfile,
  ZeroDowntimePlanSummary,
} from '../model/types.js';
import type { ParsedDocument } from '../parser/k8sParser.js';

export type TelemetryCoverage = 'COVERED' | 'PARTIAL' | 'UNOBSERVED';
export type PolicyDocObject = Record<string, unknown>;
export type PolicyDocInput = PolicyDocObject | ParsedDocument | string;

export interface AvailabilityVerificationOptions {
  maxDisruptedRps?: number;
  strictZeroDisruption?: boolean;
  excludeUnverified?: boolean;
  availabilityRequirement?: AvailabilityRequirement;
  /** Optional existing Kubernetes NetworkPolicies (parsed objects or YAML strings) for object-set evaluation. */
  existingNetworkPolicies?: PolicyDocInput[];
  /** Optional existing cluster policy objects (NetworkPolicy, Istio AuthorizationPolicy, Cilium CNP/CCNP) for canonical replacement/union evaluation. */
  existingPolicyDocs?: PolicyDocInput[];
  /** Optional raw manifest inputs from which existing policy objects can be extracted. */
  manifestInputs?: Array<{ filename: string; content: string }>;
}

export interface PolicyEvaluationContext {
  graph?: CompiledGraph;
  telemetry?: RuntimeTelemetrySummary;
  existingNetworkPolicies?: PolicyDocInput[];
  /** Optional existing cluster policy objects (NetworkPolicy, Istio AuthorizationPolicy, Cilium CNP/CCNP). */
  existingPolicyDocs?: PolicyDocInput[];
  /** Additional proposed policy YAML/docs evaluated jointly in the same cut set. */
  additionalPolicyDocs?: Array<PolicyDocObject | ParsedDocument>;
  /** Full ordered list of proposed policy docs across a multi-cut plan (preserves sequential replacement/delete order). */
  orderedProposedPolicyDocs?: Array<PolicyDocObject | ParsedDocument>;
  targetNamespace?: string;
}

const ROLLING_RESTART_KINDS = new Set<RemediationKind | 'none'>([
  'harden-workload',
  'enforce-runtime-mac',
  'enforce-psa',
  'upgrade-package',
  'upgrade-base-image',
  'code-refactor-vuln-call',
]);

const L7_OR_NETPOL_KINDS = new Set<RemediationKind | 'none'>([
  'apply-istio-authz',
  'apply-cilium-l7-policy',
  'apply-network-policy',
  'enforce-istio-mtls',
]);

const CONTROL_PLANE_KINDS = new Set<RemediationKind | 'none'>([
  'pin-irsa-trust',
  'pin-cicd-oidc',
  'pin-wif-condition',
  'harden-cicd',
  'harden-gitops',
  'harden-cloud-data',
  'least-privilege-cloud-iam',
  'enforce-idp-mfa',
  'restrict-cloud-scp-boundary',
]);

const SERVICE_ROUTE_EDGE_KINDS = new Set<string>([
  'EXPOSES_WORKLOAD',
  'ISTIO_GATEWAY_EXPOSE',
  'MESH_L7_EXPOSURE_GATE',
  'NETPOL_ALLOW',
  'SERVICE_ROUTES_TO',
  'INTERNAL_SERVICE_CALL',
  'IRSA_ASSUME_CLOUD_ROLE',
  'USES_SERVICE_ACCOUNT',
]);

const IMDS_CIDR_RE = /169\.254\.169\.254/;
const ISTIO_GATEWAY_SA_RE = /ingressgateway|istio-ingress|gateway/i;
const IPV4_EXTRACT_RE = /\b((?:\d{1,3}\.){3}\d{1,3})\b/;

const WELL_KNOWN_NAMED_PORTS: Record<string, number[]> = {
  http: [80, 8080],
  https: [443, 8443],
  'http-alt': [8080],
  grpc: [50051, 9090],
  dns: [53],
  'dns-udp': [53],
  'dns-tcp': [53],
  metrics: [9090, 9100],
  webhook: [8443, 9443],
  'kube-api': [6443],
  postgres: [5432],
  mysql: [3306],
  redis: [6379],
};

function asRec(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === 'object' && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;
}

function asArr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

function asStrings(v: unknown): string[] {
  return Array.isArray(v) ? v.map((x) => String(x)) : [];
}

function isPublicCidr(cidr: string): boolean {
  const c = cidr.trim();
  return c === '0.0.0.0/0' || c === '::/0';
}

function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    acc = ((acc << 8) | n) >>> 0;
  }
  return acc >>> 0;
}

function parseIpv4Cidr(cidr: string): { network: number; mask: number; prefix: number } | null {
  const trimmed = cidr.trim();
  const slash = trimmed.indexOf('/');
  const ipStr = slash >= 0 ? trimmed.slice(0, slash) : trimmed;
  const prefix = slash >= 0 ? Number(trimmed.slice(slash + 1)) : 32;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const ipInt = parseIpv4ToUint32(ipStr);
  if (ipInt === null) return null;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return { network: (ipInt & mask) >>> 0, mask, prefix };
}

function ipInIpv4Cidr(ip: string, cidr: string): boolean {
  const parsedCidr = parseIpv4Cidr(cidr);
  const ipInt = parseIpv4ToUint32(ip);
  if (!parsedCidr || ipInt === null) return false;
  return ((ipInt & parsedCidr.mask) >>> 0) === parsedCidr.network;
}

function isPrivateRfc1918Cidr(cidr: string): boolean {
  const parsed = parseIpv4Cidr(cidr);
  if (!parsed) return false;
  return (
    ipInIpv4Cidr('10.0.0.1', cidr) ||
    ipInIpv4Cidr('172.16.0.1', cidr) ||
    ipInIpv4Cidr('192.168.0.1', cidr)
  );
}

function extractIpFromEndpoint(endpointId: string, node?: GraphNode): string | null {
  const metaIp = node?.metadata?.podIp ?? node?.metadata?.ip ?? node?.metadata?.clusterIp;
  if (typeof metaIp === 'string') {
    const mMeta = IPV4_EXTRACT_RE.exec(metaIp);
    if (mMeta && parseIpv4ToUint32(mMeta[1]) !== null) return mMeta[1];
  }
  if (endpointId.toLowerCase().includes('imds') || IMDS_CIDR_RE.test(endpointId)) {
    return '169.254.169.254';
  }
  const m = IPV4_EXTRACT_RE.exec(endpointId);
  if (m && parseIpv4ToUint32(m[1]) !== null) return m[1];
  return null;
}

export interface ParsedWorkloadIdentity {
  ns: string;
  kind: string | null;
  name: string;
}

function parseWorkloadIdentity(workloadId: string): ParsedWorkloadIdentity | null {
  if (!workloadId.startsWith('wl:')) return null;
  const parts = workloadId.slice(3).split('/').filter(Boolean);
  if (parts.length < 2) return null;
  if (parts.length === 2) {
    return { ns: parts[0], kind: null, name: parts[1] };
  }
  return {
    ns: parts[0],
    kind: parts[1].toLowerCase(),
    name: parts.slice(2).join('/'),
  };
}

/**
 * Strict canonical workload identity comparison.
 * NEVER collapses across namespaces and NEVER collapses across distinct workload kinds
 * (e.g. `wl:prod/deployment/api` !== `wl:prod/statefulset/api` and `wl:qa/deployment/api` !== `wl:prod/deployment/api`).
 */
export function workloadIdsMatch(a: string, b: string): boolean {
  if (a === b) return true;
  const pa = parseWorkloadIdentity(a);
  const pb = parseWorkloadIdentity(b);
  if (!pa || !pb) return false;
  if (pa.ns !== pb.ns || pa.name !== pb.name) return false;
  if (pa.kind !== null && pb.kind !== null && pa.kind !== pb.kind) return false;
  return true;
}

export function hasHubbleTelemetry(telemetry?: RuntimeTelemetrySummary): boolean {
  return Boolean(telemetry && telemetry.hubbleEventsParsed > 0);
}

export function hasTetragonTelemetry(telemetry?: RuntimeTelemetrySummary): boolean {
  return Boolean(telemetry && telemetry.tetragonEventsParsed > 0);
}

export function hasClusterTelemetry(telemetry?: RuntimeTelemetrySummary): boolean {
  return hasHubbleTelemetry(telemetry) || hasTetragonTelemetry(telemetry);
}

export function matchWorkloadProfile(
  workloadId: string,
  telemetry?: RuntimeTelemetrySummary
): WorkloadRuntimeProfile | undefined {
  if (!telemetry) return undefined;
  const direct = telemetry.byWorkload[workloadId];
  if (direct) return direct;
  const parsed = parseWorkloadIdentity(workloadId);
  if (!parsed) return undefined;
  for (const prof of Object.values(telemetry.byWorkload)) {
    if (workloadIdsMatch(prof.workloadId, workloadId)) {
      return prof;
    }
  }
  return undefined;
}

export function getFlowsForWorkload(
  workloadId: string,
  telemetry?: RuntimeTelemetrySummary,
  direction: 'inbound' | 'outbound' | 'any' = 'any'
): HubbleFlowSummary[] {
  if (!telemetry || telemetry.flows.length === 0) return [];
  return telemetry.flows.filter((f) => {
    if (direction === 'inbound') return workloadIdsMatch(f.dstWorkloadId, workloadId);
    if (direction === 'outbound') return workloadIdsMatch(f.srcWorkloadId, workloadId);
    return workloadIdsMatch(f.dstWorkloadId, workloadId) || workloadIdsMatch(f.srcWorkloadId, workloadId);
  });
}

function getOptionalImdsRps(prof?: WorkloadRuntimeProfile): number {
  if (!prof) return 0;
  const raw = (prof as unknown as Record<string, unknown>).imdsRps;
  return typeof raw === 'number' && Number.isFinite(raw) && raw > 0 ? raw : 0;
}

/**
 * Checks whether Hubble network flow telemetry actually covers `workloadId` in the requested
 * direction (`inbound` | `outbound` | `any`).
 *
 * CRITICAL INVARIANT: Hubble events on an unrelated workload B or Tetragon-only exec events
 * on workload A MUST NEVER count as Hubble coverage for workload A!
 */
export function hasHubbleCoverageForWorkload(
  workloadId: string,
  telemetry?: RuntimeTelemetrySummary,
  direction: 'inbound' | 'outbound' | 'any' = 'any'
): boolean {
  if (!hasHubbleTelemetry(telemetry)) return false;
  if (getFlowsForWorkload(workloadId, telemetry, direction).length > 0) {
    return true;
  }
  const prof = matchWorkloadProfile(workloadId, telemetry);
  if (!prof) return false;
  if (direction === 'inbound') {
    return (
      prof.externalIngressRps > 0 ||
      prof.internalInboundRps > 0 ||
      prof.policyDroppedInboundCount > 0
    );
  }
  if (direction === 'outbound') {
    return prof.kubeApiRps > 0 || getOptionalImdsRps(prof) > 0;
  }
  return (
    prof.externalIngressRps > 0 ||
    prof.internalInboundRps > 0 ||
    prof.kubeApiRps > 0 ||
    prof.policyDroppedInboundCount > 0 ||
    getOptionalImdsRps(prof) > 0
  );
}

/**
 * Checks whether Tetragon process/kprobe telemetry covers `workloadId`.
 * Events on an unrelated workload B NEVER cover workload A.
 */
export function hasTetragonCoverageForWorkload(
  workloadId: string,
  telemetry?: RuntimeTelemetrySummary
): boolean {
  if (!hasTetragonTelemetry(telemetry)) return false;
  const prof = matchWorkloadProfile(workloadId, telemetry);
  if (!prof) return false;
  const hasExecEvidence =
    (Array.isArray(prof.executedBinaries) && prof.executedBinaries.length > 0) ||
    (Array.isArray(prof.accessedSensitiveFiles) && prof.accessedSensitiveFiles.length > 0) ||
    (Array.isArray(prof.runtimeLoadedLibraryHints) && prof.runtimeLoadedLibraryHints.length > 0) ||
    prof.saTokenReadObserved === true;
  if (hasExecEvidence) return true;
  // Also allow explicitly populated workload profile when Tetragon sensor is active for this workload
  const rawRec = prof as unknown as Record<string, unknown>;
  if (Array.isArray(rawRec.loadedBinaries)) return true;
  return prof.externalIngressRps > 0 || prof.internalInboundRps > 0 || prof.kubeApiRps > 0;
}

function splitMethodPath(raw: string): { method?: string; path: string } {
  const trimmed = raw.trim();
  const sp = trimmed.indexOf(' ');
  if (sp > 0) {
    const method = trimmed.slice(0, sp).toUpperCase();
    const path = trimmed.slice(sp + 1).trim() || '/';
    return { method, path };
  }
  return { path: trimmed || '/' };
}

/**
 * Extracts exact per-route RPS entries from a HubbleFlowSummary using `httpRouteRps`
 * (or proportional `httpRouteCounts`) whenever present, avoiding equal-split distortion.
 */
export function getFlowRouteRpsEntries(
  flow: HubbleFlowSummary
): Array<{ route: string; rps: number; method?: string; path: string }> {
  const hasRouteRps = Boolean(flow.httpRouteRps && Object.keys(flow.httpRouteRps).length > 0);
  const hasRouteCounts = Boolean(
    flow.httpRouteCounts && Object.keys(flow.httpRouteCounts).length > 0
  );
  const routes = hasRouteRps
    ? Object.keys(flow.httpRouteRps!)
    : hasRouteCounts
      ? Object.keys(flow.httpRouteCounts!)
      : flow.httpMethodsPaths;

  if (routes.length === 0) return [];

  const totalCounts = hasRouteCounts
    ? Object.values(flow.httpRouteCounts!).reduce((s, c) => s + (c > 0 ? c : 0), 0)
    : 0;

  return routes.map((route) => {
    let rps: number;
    if (hasRouteRps && typeof flow.httpRouteRps![route] === 'number') {
      rps = Number(flow.httpRouteRps![route].toFixed(3));
    } else if (
      hasRouteCounts &&
      typeof flow.httpRouteCounts![route] === 'number' &&
      totalCounts > 0
    ) {
      rps = Number(((flow.observedRps * flow.httpRouteCounts![route]) / totalCounts).toFixed(3));
    } else {
      rps = Number((flow.observedRps / routes.length).toFixed(3));
    }
    const { method, path } = splitMethodPath(route);
    return { route, rps, method, path };
  });
}

function matchesHttpPathPattern(actualPath: string, pattern: string): boolean {
  const p = pattern.trim();
  if (!p || p === '*' || p === '/*' || p === '.*' || p === '^/.*') return true;
  // Cilium-style anchored regex (e.g. ^/api/cart$, ^/api/.*)
  if (p.startsWith('^') || p.endsWith('$') || p.includes('.*')) {
    try {
      const re = new RegExp(p);
      return re.test(actualPath);
    } catch {
      // fall through to glob/exact matching
    }
  }
  if (p.includes('*')) {
    const escaped = p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
    try {
      return new RegExp(`^${escaped}$`).test(actualPath);
    } catch {
      return false;
    }
  }
  return actualPath === p || (p.endsWith('/') && actualPath.startsWith(p));
}

function tryParseYamlDocuments(patchText: string): Record<string, unknown>[] {
  const trimmed = patchText.trim();
  if (!trimmed) return [];
  const nonCommentLines = trimmed
    .split(/\r?\n/)
    .filter((line) => !line.trimStart().startsWith('#'));
  const cleaned = nonCommentLines.join('\n').trim();
  if (!cleaned) return [];
  if (/^(?:kubectl|helm|aws|gcloud|az|gh|git|bash|sh)\s+/i.test(cleaned)) {
    return [];
  }
  if (!/\b(?:apiVersion|kind|spec)\s*:/i.test(cleaned)) {
    return [];
  }
  try {
    const docs = parseAllDocuments(cleaned);
    const out: Record<string, unknown>[] = [];
    for (const d of docs) {
      const rec = asRec(d.toJS());
      if (rec) out.push(rec);
    }
    if (out.length > 0) return out;
  } catch {
    // fall back to single-doc parse
  }
  try {
    const parsed = parseYaml(cleaned);
    const rec = asRec(parsed);
    return rec ? [rec] : [];
  } catch {
    return [];
  }
}

function tryParseYamlDocument(patchText: string): Record<string, unknown> | null {
  const docs = tryParseYamlDocuments(patchText);
  return docs[0] ?? null;
}

function matchesK8sLabelSelector(
  labels: Record<string, string>,
  selector: Record<string, unknown> | undefined
): boolean {
  if (!selector || Object.keys(selector).length === 0) return true;
  const ml = asRec(selector.matchLabels);
  if (ml) {
    for (const [k, v] of Object.entries(ml)) {
      if (labels[k] !== String(v)) return false;
    }
  }
  const me = asArr(selector.matchExpressions);
  for (const rawExpr of me) {
    const expr = asRec(rawExpr);
    if (!expr?.key) continue;
    const key = String(expr.key);
    const op = String(expr.operator ?? '');
    const vals = asArr(expr.values).map(String);
    const actual = labels[key];
    if (op === 'In' && (actual === undefined || !vals.includes(actual))) return false;
    if (op === 'NotIn' && actual !== undefined && vals.includes(actual)) return false;
    if (op === 'Exists' && actual === undefined) return false;
    if (op === 'DoesNotExist' && actual !== undefined) return false;
  }
  return true;
}

function extractNodeLabels(node?: GraphNode, parsed?: ParsedWorkloadIdentity | null): Record<string, string> {
  const labels: Record<string, string> = {};
  if (parsed) {
    labels.app = parsed.name;
    labels['app.kubernetes.io/name'] = parsed.name;
  }
  if (node) {
    if (node.name) {
      labels.app = node.name;
      labels['app.kubernetes.io/name'] = node.name;
    }
    const rawLabels = node.metadata?.labels ?? node.metadata?.podLabels;
    if (typeof rawLabels === 'string' && rawLabels.trim().startsWith('{')) {
      try {
        const parsedObj = asRec(JSON.parse(rawLabels));
        if (parsedObj) {
          for (const [k, v] of Object.entries(parsedObj)) {
            labels[k] = String(v);
          }
        }
      } catch {
        // ignore malformed json
      }
    } else if (typeof rawLabels === 'string' && rawLabels.includes('=')) {
      for (const pair of rawLabels.split(',')) {
        const eq = pair.indexOf('=');
        if (eq > 0) {
          const k = pair.slice(0, eq).trim();
          const v = pair.slice(eq + 1).trim();
          if (k) labels[k] = v;
        }
      }
    } else if (rawLabels && typeof rawLabels === 'object') {
      for (const [k, v] of Object.entries(rawLabels as Record<string, unknown>)) {
        labels[k] = String(v);
      }
    }
    for (const [k, v] of Object.entries(node.metadata ?? {})) {
      if (k.startsWith('label:')) {
        labels[k.slice(6)] = String(v);
      } else if (k === 'app' || k === 'tier' || k === 'role' || k === 'component' || k === 'k8s-app') {
        labels[k] = String(v);
      }
    }
  }
  return labels;
}

function buildNamespaceLabelMap(graph?: CompiledGraph): Map<string, Record<string, string>> {
  const out = new Map<string, Record<string, string>>();
  if (!graph) return out;
  for (const n of graph.nodes) {
    if (n.kind === 'Namespace') {
      const nsName = n.name || n.namespace;
      const lbls = extractNodeLabels(n, null);
      lbls['kubernetes.io/metadata.name'] = nsName;
      lbls.name = nsName;
      out.set(nsName, lbls);
    }
  }
  return out;
}

function effectiveRequirement(dep: ServiceDependencyEdge): 'required' | 'observed' | 'inferred' {
  if (dep.requirement) return dep.requirement;
  if (dep.source === 'declared-k8s' || dep.source === 'declared-mesh') return 'required';
  return 'observed';
}

function inferProtocolFromEdge(edge: GraphEdge): ServiceDependencyEdge['protocol'] {
  const ref = `${edge.resourceRef} ${edge.cutId} ${edge.reason}`.toLowerCase();
  if (ref.includes('grpc')) return 'GRPC';
  if (ref.includes('udp') || ref.includes('dns')) return 'UDP';
  if (
    edge.kind === 'ISTIO_GATEWAY_EXPOSE' ||
    edge.kind === 'MESH_L7_EXPOSURE_GATE' ||
    ref.includes('ingress') ||
    ref.includes('httproute') ||
    ref.includes('virtualservice')
  ) {
    return 'HTTP';
  }
  if (edge.kind === 'USES_SERVICE_ACCOUNT') return 'KUBE_API';
  if (
    edge.kind === 'IRSA_ASSUME_CLOUD_ROLE' ||
    edge.kind === 'CE_HOST_NETWORK_IMDS' ||
    edge.kind === 'CILIUM_IMDS_EGRESS'
  ) {
    return 'CLOUD_API';
  }
  return 'TCP';
}

function inferPortFromText(text: string): number | undefined {
  const m = /(?:hostport|port)\s*[:=]\s*(\d{2,5})/i.exec(text);
  if (m) {
    const p = Number(m[1]);
    if (p > 0 && p <= 65535) return p;
  }
  return undefined;
}

function inferProtocolFromFlow(flow: HubbleFlowSummary): ServiceDependencyEdge['protocol'] {
  if (flow.dstWorkloadId === 'kube-apiserver' || flow.dstPort === 6443) {
    return 'KUBE_API';
  }
  if (flow.dstWorkloadId.includes('169.254.169.254') || flow.dstWorkloadId.includes('imds')) {
    return 'CLOUD_API';
  }
  if (flow.protocol === 'UDP') return 'UDP';
  if (flow.protocol === 'GRPC') return 'GRPC';
  if (flow.protocol === 'HTTP') return 'HTTP';
  if (
    flow.httpMethodsPaths.length > 0 ||
    flow.dstPort === 80 ||
    flow.dstPort === 443 ||
    flow.dstPort === 8080 ||
    flow.dstPort === 8443
  ) {
    return 'HTTP';
  }
  if (flow.dstPort === 50051 || flow.dstPort === 9090) {
    return 'GRPC';
  }
  return 'TCP';
}

function dedupDependencies(deps: ServiceDependencyEdge[]): ServiceDependencyEdge[] {
  const seen = new Map<string, ServiceDependencyEdge>();
  for (const d of deps) {
    const key = [
      d.fromId,
      d.toId,
      d.protocol,
      d.port ?? '',
      d.portName ?? '',
      d.httpPath ?? '',
      d.direction ?? '',
      d.source,
      effectiveRequirement(d),
    ].join('|');
    const prev = seen.get(key);
    if (!prev || d.observedRps > prev.observedRps) {
      seen.set(key, d);
    }
  }
  return [...seen.values()];
}

function resolveGateToWorkloads(graph: CompiledGraph, gateId: string): string[] {
  const out = new Set<string>();
  const visited = new Set<string>([gateId]);
  const queue: string[] = [gateId];
  while (queue.length > 0) {
    const cur = queue.shift()!;
    for (const e of graph.edges) {
      if (e.from !== cur) continue;
      if (e.to.startsWith('wl:')) {
        out.add(e.to);
      } else if (e.to.startsWith('gate:') && !visited.has(e.to)) {
        visited.add(e.to);
        queue.push(e.to);
      }
    }
  }
  return [...out];
}

/**
 * Builds the Service Dependency Graph G_svc by fusing:
 * 1. Declared service dependencies from the compiled K8s / Service Mesh / Cloud graph
 *    (`requirement: 'required'`, except implicit default SA mounts marked `requirement: 'inferred'`).
 * 2. Observed runtime dependencies from Cilium Hubble flows (using exact `httpRouteRps` when present)
 *    & Cilium Tetragon kernel telemetry (`requirement: 'observed'`).
 */
export function buildServiceDependencyGraph(
  graph: CompiledGraph,
  telemetry?: RuntimeTelemetrySummary
): ServiceDependencyEdge[] {
  const deps: ServiceDependencyEdge[] = [];
  const nodeMap = new Map<string, GraphNode>(graph.nodes.map((n) => [n.id, n]));

  // 1. Declared dependencies from graph edges
  const declaredKubeApiWorkloads = new Set<string>();
  const declaredExternalWorkloads = new Set<string>();

  for (const e of graph.edges) {
    const rawKind = String(e.kind);

    // 1a. External Ingress / Service / Gateway exposure
    if (
      e.kind === 'EXPOSES_WORKLOAD' ||
      e.kind === 'ISTIO_GATEWAY_EXPOSE' ||
      e.kind === 'MESH_L7_EXPOSURE_GATE'
    ) {
      const targetWorkloads = e.to.startsWith('wl:')
        ? [e.to]
        : e.to.startsWith('gate:')
          ? resolveGateToWorkloads(graph, e.to)
          : [];
      const gateNode = e.from.startsWith('gate:')
        ? nodeMap.get(e.from)
        : e.to.startsWith('gate:')
          ? nodeMap.get(e.to)
          : undefined;
      const exposedPathsRaw = gateNode?.metadata?.exposedPaths;
      const exposedPaths =
        typeof exposedPathsRaw === 'string' && exposedPathsRaw.trim()
          ? exposedPathsRaw
              .split(',')
              .map((p) => p.trim())
              .filter(Boolean)
          : [];
      const isMesh =
        e.kind === 'ISTIO_GATEWAY_EXPOSE' ||
        e.kind === 'MESH_L7_EXPOSURE_GATE' ||
        e.layer === 'mesh';
      const source: ServiceDependencyEdge['source'] = isMesh ? 'declared-mesh' : 'declared-k8s';
      const protocol = inferProtocolFromEdge(e);
      const port = inferPortFromText(`${e.reason} ${e.resourceRef}`);

      for (const wlId of targetWorkloads) {
        declaredExternalWorkloads.add(wlId);
        if (exposedPaths.length > 0) {
          for (const hp of exposedPaths) {
            const { method } = splitMethodPath(hp);
            deps.push({
              fromId: 'entry:internet',
              toId: wlId,
              protocol: 'HTTP',
              port,
              httpPath: hp,
              httpMethod: method,
              direction: 'ingress',
              requirement: 'required',
              source,
              observedRps: 0,
              description: `Declared external route ${hp} via ${e.resourceRef || e.cutId}`,
            });
          }
        } else {
          deps.push({
            fromId: e.from.startsWith('gate:') ? 'entry:internet' : e.from,
            toId: wlId,
            protocol,
            port,
            direction: 'ingress',
            requirement: 'required',
            source,
            observedRps: 0,
            description: `Declared external exposure via ${e.resourceRef || e.cutId}`,
          });
        }
      }
      continue;
    }

    // 1b. Declared ServiceAccount token mount -> kube-apiserver capability
    if (e.kind === 'USES_SERVICE_ACCOUNT' || rawKind === 'CAN_USE_SA') {
      if (e.from.startsWith('wl:')) {
        declaredKubeApiWorkloads.add(e.from);
        const wlNode = nodeMap.get(e.from);
        const explicitRequired =
          wlNode?.metadata?.requiresKubeApi === true ||
          wlNode?.metadata?.declaredKubeApi === true ||
          wlNode?.metadata?.saTokenRequired === true;
        deps.push({
          fromId: e.from,
          toId: 'kube-apiserver',
          protocol: 'KUBE_API',
          port: 6443,
          direction: 'egress',
          requirement: explicitRequired ? 'required' : 'inferred',
          source: 'declared-k8s',
          observedRps: 0,
          description: explicitRequired
            ? `Explicitly declared kube-apiserver dependency via ${e.to}`
            : `Inferred ServiceAccount token mount (${e.to}) permitting kube-apiserver calls`,
        });
      }
      continue;
    }

    // 1c. Declared Cloud Workload Identity (IRSA / GKE WI / Azure WI)
    if (e.kind === 'IRSA_ASSUME_CLOUD_ROLE') {
      const boundWorkloads = graph.edges
        .filter((we) => we.kind === 'USES_SERVICE_ACCOUNT' && we.to === e.from && we.from.startsWith('wl:'))
        .map((we) => we.from);
      const sources = boundWorkloads.length > 0 ? boundWorkloads : [e.from];
      for (const src of sources) {
        deps.push({
          fromId: src,
          toId: e.to,
          protocol: 'CLOUD_API',
          port: 443,
          direction: 'egress',
          requirement: 'required',
          source: 'declared-k8s',
          observedRps: 0,
          description: `Declared cloud workload identity binding (${e.from} -> ${e.to})`,
        });
      }
      continue;
    }

    // 1d. Extended / synthetic internal service or NetworkPolicy allow edges
    if (rawKind === 'NETPOL_ALLOW' || rawKind === 'SERVICE_ROUTES_TO' || rawKind === 'INTERNAL_SERVICE_CALL') {
      deps.push({
        fromId: e.from,
        toId: e.to,
        protocol: inferProtocolFromEdge(e),
        port: inferPortFromText(`${e.reason} ${e.resourceRef}`),
        direction: e.from.startsWith('wl:') ? 'egress' : 'ingress',
        requirement: 'required',
        source: 'declared-k8s',
        observedRps: typeof e.observedRps === 'number' && e.observedRps > 0 ? e.observedRps : 0,
        description: e.reason || `Declared internal service link ${e.from} -> ${e.to}`,
      });
    }
  }

  // 2. Declared workload & mesh posture metadata dependencies
  for (const n of graph.nodes) {
    if (n.label !== 'Workload') continue;
    const explicitRequired =
      n.metadata?.requiresKubeApi === true ||
      n.metadata?.declaredKubeApi === true ||
      n.metadata?.saTokenRequired === true;
    const saTokenMount =
      n.metadata?.saTokenMount === true ||
      n.metadata?.automountToken === true ||
      explicitRequired;
    if (saTokenMount && !declaredKubeApiWorkloads.has(n.id)) {
      declaredKubeApiWorkloads.add(n.id);
      deps.push({
        fromId: n.id,
        toId: 'kube-apiserver',
        protocol: 'KUBE_API',
        port: 6443,
        direction: 'egress',
        requirement: explicitRequired ? 'required' : 'inferred',
        source: 'declared-k8s',
        observedRps: 0,
        description: `Workload ${n.namespace}/${n.name} declares ServiceAccount token mount`,
      });
    }
    if (n.metadata?.hasPublicIngress === true && !declaredExternalWorkloads.has(n.id)) {
      declaredExternalWorkloads.add(n.id);
      deps.push({
        fromId: 'entry:internet',
        toId: n.id,
        protocol: 'HTTP',
        direction: 'ingress',
        requirement: 'required',
        source: 'declared-k8s',
        observedRps: 0,
        description: `Workload ${n.namespace}/${n.name} declares public ingress exposure`,
      });
    }
    // Optional explicit declared routes / callbacks on workload metadata
    const declaredRoutesRaw = n.metadata?.declaredRoutes ?? n.metadata?.requiredRoutes;
    if (typeof declaredRoutesRaw === 'string' && declaredRoutesRaw.trim()) {
      for (const r of declaredRoutesRaw.split(',').map((s) => s.trim()).filter(Boolean)) {
        const { method } = splitMethodPath(r);
        deps.push({
          fromId: 'entry:internet',
          toId: n.id,
          protocol: 'HTTP',
          httpPath: r,
          httpMethod: method,
          direction: 'ingress',
          requirement: 'required',
          source: 'declared-k8s',
          observedRps: 0,
          description: `Workload ${n.namespace}/${n.name} declares required route ${r}`,
        });
      }
    }
  }

  if (graph.meshPostures) {
    for (const [wlId, posture] of Object.entries(graph.meshPostures)) {
      for (const vs of posture.istioExposedVirtualServices) {
        const paths = vs.paths.length > 0 ? vs.paths : ['/*'];
        for (const p of paths) {
          const { method } = splitMethodPath(p);
          deps.push({
            fromId: 'entry:internet',
            toId: wlId,
            protocol: 'HTTP',
            httpPath: p,
            httpMethod: method,
            direction: 'ingress',
            requirement: 'required',
            source: 'declared-mesh',
            observedRps: 0,
            description: `Istio ${vs.vsRef} declared route ${p}`,
          });
        }
      }
      for (const rule of posture.ciliumL7HttpRules) {
        const httpPath = rule.method && rule.path ? `${rule.method} ${rule.path}` : (rule.path ?? rule.method);
        deps.push({
          fromId: 'mesh:cilium',
          toId: wlId,
          protocol: 'HTTP',
          httpPath,
          httpMethod: rule.method?.toUpperCase(),
          direction: 'ingress',
          requirement: 'required',
          source: 'declared-mesh',
          observedRps: 0,
          description: `Cilium L7 HTTP rule from ${rule.policyRef}`,
        });
      }
    }
  }

  // 3. Observed runtime dependencies from Hubble & Tetragon telemetry (exact per-route RPS!)
  if (telemetry) {
    const hubbleExternalCovered = new Set<string>();
    const hubbleInternalCovered = new Set<string>();
    const hubbleKubeApiCovered = new Set<string>();
    const hubbleImdsCovered = new Set<string>();

    for (const flow of telemetry.flows) {
      if (flow.observedRps <= 0 && flow.forwardedCount <= 0) continue;
      const protocol = inferProtocolFromFlow(flow);
      const direction: 'ingress' | 'egress' =
        flow.direction === 'EGRESS' && flow.srcWorkloadId.startsWith('wl:') && !flow.dstWorkloadId.startsWith('wl:')
          ? 'egress'
          : flow.dstWorkloadId.startsWith('wl:')
            ? 'ingress'
            : 'egress';

      if (flow.srcWorkloadId === 'entry:internet' && flow.dstWorkloadId.startsWith('wl:')) {
        hubbleExternalCovered.add(flow.dstWorkloadId);
      } else if (flow.dstWorkloadId.startsWith('wl:')) {
        hubbleInternalCovered.add(flow.dstWorkloadId);
      }
      if (protocol === 'KUBE_API' && flow.srcWorkloadId.startsWith('wl:')) {
        hubbleKubeApiCovered.add(flow.srcWorkloadId);
      }
      if (protocol === 'CLOUD_API' && flow.srcWorkloadId.startsWith('wl:')) {
        hubbleImdsCovered.add(flow.srcWorkloadId);
      }

      const routeEntries = getFlowRouteRpsEntries(flow);
      if (routeEntries.length > 0) {
        for (const entry of routeEntries) {
          deps.push({
            fromId: flow.srcWorkloadId,
            toId: flow.dstWorkloadId,
            protocol,
            port: flow.dstPort || undefined,
            httpPath: entry.route,
            httpMethod: entry.method,
            direction,
            requirement: 'observed',
            source: 'hubble-observed',
            observedRps: entry.rps,
            description: `Hubble observed ${entry.route} (${entry.rps.toFixed(1)} RPS on port ${flow.dstPort})`,
          });
        }
      } else {
        deps.push({
          fromId: flow.srcWorkloadId,
          toId: flow.dstWorkloadId,
          protocol,
          port: flow.dstPort || undefined,
          direction,
          requirement: 'observed',
          source: 'hubble-observed',
          observedRps: Number(flow.observedRps.toFixed(3)),
          description: `Hubble observed ${protocol} flow ${flow.srcWorkloadId} -> ${flow.dstWorkloadId} (${flow.observedRps.toFixed(1)} RPS)`,
        });
      }
    }

    for (const prof of Object.values(telemetry.byWorkload)) {
      if (
        prof.externalIngressRps > 0 &&
        ![...hubbleExternalCovered].some((id) => workloadIdsMatch(id, prof.workloadId))
      ) {
        deps.push({
          fromId: 'entry:internet',
          toId: prof.workloadId,
          protocol: 'HTTP',
          direction: 'ingress',
          requirement: 'observed',
          source: 'hubble-observed',
          observedRps: Number(prof.externalIngressRps.toFixed(3)),
          description: `Hubble observed ${prof.externalIngressRps.toFixed(1)} external ingress RPS on ${prof.workloadId}`,
        });
      }
      if (
        prof.internalInboundRps > 0 &&
        ![...hubbleInternalCovered].some((id) => workloadIdsMatch(id, prof.workloadId))
      ) {
        deps.push({
          fromId: 'cluster:internal',
          toId: prof.workloadId,
          protocol: 'TCP',
          direction: 'ingress',
          requirement: 'observed',
          source: 'hubble-observed',
          observedRps: Number(prof.internalInboundRps.toFixed(3)),
          description: `Hubble observed ${prof.internalInboundRps.toFixed(1)} internal inbound RPS on ${prof.workloadId}`,
        });
      }
      if (
        prof.kubeApiRps > 0 &&
        ![...hubbleKubeApiCovered].some((id) => workloadIdsMatch(id, prof.workloadId))
      ) {
        deps.push({
          fromId: prof.workloadId,
          toId: 'kube-apiserver',
          protocol: 'KUBE_API',
          port: 6443,
          direction: 'egress',
          requirement: 'observed',
          source: 'hubble-observed',
          observedRps: Number(prof.kubeApiRps.toFixed(3)),
          description: `Hubble observed ${prof.kubeApiRps.toFixed(1)} kube-apiserver RPS from ${prof.workloadId}`,
        });
      }
      const imdsRps = getOptionalImdsRps(prof);
      if (
        imdsRps > 0 &&
        ![...hubbleImdsCovered].some((id) => workloadIdsMatch(id, prof.workloadId))
      ) {
        deps.push({
          fromId: prof.workloadId,
          toId: 'cloud:imds',
          protocol: 'CLOUD_API',
          port: 80,
          direction: 'egress',
          requirement: 'observed',
          source: 'hubble-observed',
          observedRps: Number(imdsRps.toFixed(3)),
          description: `Hubble observed ${imdsRps.toFixed(1)} IMDS RPS from ${prof.workloadId}`,
        });
      }
      if (prof.saTokenReadObserved) {
        deps.push({
          fromId: prof.workloadId,
          toId: 'kube-apiserver',
          protocol: 'KUBE_API',
          port: 6443,
          direction: 'egress',
          requirement: 'observed',
          source: 'tetragon-observed',
          observedRps: Number(prof.kubeApiRps.toFixed(3)),
          description: `Tetragon observed ServiceAccount token read by ${prof.workloadId}`,
        });
      }
    }
  }

  return dedupDependencies(deps);
}

function depMatchesTargetSet(depId: string, targetWorkloadIds: Set<string>): boolean {
  for (const tid of targetWorkloadIds) {
    if (workloadIdsMatch(depId, tid)) return true;
  }
  return false;
}

function isIstioRuleEmpty(rawRule: unknown): boolean {
  const rec = asRec(rawRule);
  return Boolean(rec && Object.keys(rec).length === 0);
}

function inspectIstioRuleUnsupportedFeatures(rawRule: unknown): string[] {
  const features: string[] = [];
  const rule = asRec(rawRule);
  if (!rule) return features;

  if (asArr(rule.when).length > 0) {
    features.push('istio.AuthorizationPolicy.rules.when');
  }
  for (const rawFrom of asArr(rule.from)) {
    const src = asRec(asRec(rawFrom)?.source);
    if (!src) continue;
    for (const key of [
      'notPrincipals',
      'notNamespaces',
      'notIpBlocks',
      'notRemoteIpBlocks',
      'requestPrincipals',
      'notRequestPrincipals',
    ]) {
      if (asArr(src[key]).length > 0) {
        features.push(`istio.AuthorizationPolicy.source.${key}`);
      }
    }
  }
  for (const rawTo of asArr(rule.to)) {
    const op = asRec(asRec(rawTo)?.operation);
    if (!op) continue;
    for (const key of ['notPorts', 'notMethods', 'notPaths', 'hosts', 'notHosts']) {
      if (asArr(op[key]).length > 0) {
        features.push(`istio.AuthorizationPolicy.operation.${key}`);
      }
    }
  }
  return [...new Set(features)];
}

function istioRulePermitsDependency(rawRule: unknown, dep: ServiceDependencyEdge): boolean {
  if (isIstioRuleEmpty(rawRule)) return true;
  const rule = asRec(rawRule);
  if (!rule) return false;

  // Check `from` source constraints
  const froms = asArr(rule.from);
  if (froms.length > 0) {
    const fromMatched = froms.some((rawFrom) => {
      const src = asRec(asRec(rawFrom)?.source);
      if (!src || Object.keys(src).length === 0) return true;
      const principals = asStrings(src.principals);
      const namespaces = asStrings(src.namespaces);
      const ipBlocks = [...asStrings(src.ipBlocks), ...asStrings(src.remoteIpBlocks)];
      if (dep.fromId === 'entry:internet') {
        if (ipBlocks.some(isPublicCidr)) return true;
        if (principals.some((p) => p === '*' || ISTIO_GATEWAY_SA_RE.test(p))) return true;
        if (namespaces.some((n) => n === '*' || n === 'istio-system')) return true;
        return principals.length === 0 && namespaces.length === 0 && ipBlocks.length === 0;
      }
      if (dep.fromId === 'kube-apiserver') {
        if (principals.some((p) => p === '*' || p.includes('kube-apiserver'))) return true;
        if (namespaces.some((n) => n === '*' || n === 'kube-system')) return true;
        return principals.length === 0 && namespaces.length === 0 && ipBlocks.length === 0;
      }
      const parsedFrom = parseWorkloadIdentity(dep.fromId);
      if (parsedFrom) {
        if (namespaces.length > 0 && !namespaces.includes('*') && !namespaces.includes(parsedFrom.ns)) {
          return false;
        }
        if (
          principals.length > 0 &&
          !principals.includes('*') &&
          !principals.some((p) => p.includes(`/ns/${parsedFrom.ns}/`) || p.includes(parsedFrom.name))
        ) {
          return false;
        }
        return true;
      }
      return true;
    });
    if (!fromMatched) return false;
  }

  // Check `to` operation constraints (ports, methods, paths)
  const tos = asArr(rule.to);
  if (tos.length > 0) {
    const { method: parsedMethod, path: depPath } = dep.httpPath
      ? splitMethodPath(dep.httpPath)
      : { method: undefined, path: undefined };
    const depMethod = dep.httpMethod?.toUpperCase() ?? parsedMethod;
    const toMatched = tos.some((rawTo) => {
      const op = asRec(asRec(rawTo)?.operation);
      if (!op || Object.keys(op).length === 0) return true;
      const ports = asStrings(op.ports);
      if (ports.length > 0 && dep.port && !ports.includes(String(dep.port))) {
        return false;
      }
      const methods = asStrings(op.methods).map((m) => m.toUpperCase());
      if (methods.length > 0 && depMethod && !methods.includes('*') && !methods.includes(depMethod)) {
        return false;
      }
      const paths = asStrings(op.paths);
      const isWildcardDeclared =
        dep.source !== 'hubble-observed' && (depPath === '/*' || depPath === '*');
      if (
        paths.length > 0 &&
        depPath &&
        !isWildcardDeclared &&
        !paths.some((pat) => matchesHttpPathPattern(depPath, pat))
      ) {
        return false;
      }
      return true;
    });
    if (!toMatched) return false;
  }

  return true;
}

function ciliumEndpointMatchesPeer(
  rawEndpoint: unknown,
  peerId: string,
  policyNs: string | undefined,
  nodeMap?: Map<string, GraphNode>
): boolean {
  const ep = asRec(rawEndpoint);
  if (!ep || Object.keys(ep).length === 0) return true;
  const mlRaw = asRec(ep.matchLabels);
  const meRaw = asArr(ep.matchExpressions);
  const hasMatchLabels = Boolean(mlRaw && Object.keys(mlRaw).length > 0);
  const hasMatchExprs = meRaw.length > 0;
  if (!hasMatchLabels && !hasMatchExprs) return true;

  if (peerId === 'entry:internet' || peerId.startsWith('cloud:')) {
    return false;
  }

  const normalizedLabels: Record<string, string> = {};
  if (peerId === 'kube-apiserver') {
    normalizedLabels.component = 'kube-apiserver';
    normalizedLabels['k8s:component'] = 'kube-apiserver';
    normalizedLabels.app = 'kube-apiserver';
    normalizedLabels['k8s:app'] = 'kube-apiserver';
    normalizedLabels['io.kubernetes.pod.namespace'] = 'kube-system';
    normalizedLabels['k8s:io.kubernetes.pod.namespace'] = 'kube-system';
  } else if (peerId.startsWith('wl:')) {
    const parsed = parseWorkloadIdentity(peerId);
    const node = nodeMap?.get(peerId);
    const baseLabels = extractNodeLabels(node, parsed);
    for (const [k, v] of Object.entries(baseLabels)) {
      normalizedLabels[k] = v;
      normalizedLabels[`k8s:${k}`] = v;
    }
    if (parsed) {
      normalizedLabels['io.kubernetes.pod.namespace'] = parsed.ns;
      normalizedLabels['k8s:io.kubernetes.pod.namespace'] = parsed.ns;
      // Namespaced CiliumNetworkPolicy defaults endpoint selectors to policyNs unless namespace label explicitly set
      const explicitNs =
        mlRaw?.['io.kubernetes.pod.namespace'] ?? mlRaw?.['k8s:io.kubernetes.pod.namespace'];
      if (!explicitNs && policyNs && parsed.ns !== policyNs) {
        return false;
      }
    }
  } else {
    return false;
  }

  if (mlRaw) {
    for (const [k, v] of Object.entries(mlRaw)) {
      const bareKey = k.startsWith('k8s:') ? k.slice(4) : k;
      if (normalizedLabels[k] !== String(v) && normalizedLabels[bareKey] !== String(v)) {
        return false;
      }
    }
  }
  if (meRaw.length > 0) {
    if (!matchesK8sLabelSelector(normalizedLabels, { matchExpressions: meRaw })) {
      return false;
    }
  }
  return true;
}

function ciliumToPortsMatchesDependency(
  toPorts: unknown[],
  dep: ServiceDependencyEdge,
  unsupportedFeatures: Set<string>
): { matched: boolean; uncertain: boolean } {
  if (toPorts.length === 0) return { matched: true, uncertain: false };
  const { method: parsedMethod, path: depPath } = dep.httpPath
    ? splitMethodPath(dep.httpPath)
    : { method: undefined, path: undefined };
  const depMethod = dep.httpMethod?.toUpperCase() ?? parsedMethod;
  const depL4Proto = dep.protocol === 'UDP' ? 'UDP' : 'TCP';

  let sawUncertain = false;

  for (const rawTp of toPorts) {
    const tp = asRec(rawTp);
    if (!tp) continue;
    const ports = asArr(tp.ports);
    if (ports.length > 0) {
      const portMatch = ports.some((rawP) => {
        const p = asRec(rawP);
        if (!p) return false;
        const ruleProto = String(p.protocol ?? 'ANY').toUpperCase();
        if (ruleProto !== 'ANY' && ruleProto !== depL4Proto) return false;
        if (p.port === undefined || p.port === null || p.port === '' || String(p.port) === '0') {
          return true;
        }
        if (dep.port && dep.port > 0) {
          const pNum = Number(p.port);
          const endPort = p.endPort !== undefined ? Number(p.endPort) : pNum;
          if (Number.isFinite(pNum) && Number.isFinite(endPort)) {
            return dep.port >= pNum && dep.port <= endPort;
          }
        }
        if (dep.portName && String(p.port).toLowerCase() === dep.portName.toLowerCase()) {
          return true;
        }
        if (!dep.port && !dep.portName) return true;
        return false;
      });
      if (!portMatch) continue;
    }

    const rulesObj = asRec(tp.rules);
    if (rulesObj) {
      for (const k of Object.keys(rulesObj)) {
        if (k !== 'http') {
          unsupportedFeatures.add(`cilium.l7.${k}`);
          sawUncertain = true;
        }
      }
      const httpRules = asArr(rulesObj.http);
      const isWildcardDeclared =
        dep.source !== 'hubble-observed' && (depPath === '/*' || depPath === '*');
      if (httpRules.length > 0 && (depPath || depMethod) && !isWildcardDeclared) {
        const l7Match = httpRules.some((rawHr) => {
          const hr = asRec(rawHr);
          if (!hr) return false;
          if (asArr(hr.headers).length > 0 || asArr(hr.headerMatches).length > 0) {
            unsupportedFeatures.add('cilium.l7.http.headers');
            sawUncertain = true;
          }
          const m = hr.method ? String(hr.method).toUpperCase() : undefined;
          const pat = hr.path ? String(hr.path) : undefined;
          if (m && depMethod && m !== '*' && m !== depMethod) return false;
          if (pat && depPath && !matchesHttpPathPattern(depPath, pat)) return false;
          return true;
        });
        if (!l7Match) continue;
      }
    }

    return { matched: true, uncertain: sawUncertain };
  }

  return { matched: false, uncertain: sawUncertain };
}

function ciliumCidrEntriesMatchPeer(
  cidrs: string[],
  cidrSets: unknown[],
  peerId: string,
  node: GraphNode | undefined,
  unsupportedFeatures: Set<string>,
  directionLabel: 'ingress' | 'egress'
): { matched: boolean; uncertain: boolean } {
  const peerIp = extractIpFromEndpoint(peerId, node);
  let sawUncertain = false;

  const evalSingleCidr = (cidr: string, excepts: string[]): { matched: boolean; uncertain: boolean } => {
    const c = cidr.trim();
    if (!c) return { matched: false, uncertain: false };
    if (c.includes(':') && c !== '::/0') {
      unsupportedFeatures.add(`cilium.${directionLabel}.ipv6Cidr`);
      return { matched: false, uncertain: true };
    }
    if (peerIp) {
      if (c === '0.0.0.0/0' || ipInIpv4Cidr(peerIp, c)) {
        const excluded = excepts.some((ex) => ipInIpv4Cidr(peerIp, ex));
        return { matched: !excluded, uncertain: false };
      }
      return { matched: false, uncertain: false };
    }
    if (peerId === 'entry:internet') {
      return { matched: isPublicCidr(c) && !excepts.some(isPublicCidr), uncertain: false };
    }
    if (peerId.startsWith('cloud:')) {
      if (isPublicCidr(c) && !excepts.some(isPublicCidr)) {
        return { matched: true, uncertain: false };
      }
      if (!isPrivateRfc1918Cidr(c)) {
        // Specific public CIDR without known resolved cloud IP
        unsupportedFeatures.add(`cilium.${directionLabel}.cidrResolution`);
        return { matched: false, uncertain: true };
      }
      return { matched: false, uncertain: false };
    }
    if (peerId === 'kube-apiserver') {
      if (isPublicCidr(c) || isPrivateRfc1918Cidr(c)) {
        return { matched: true, uncertain: false };
      }
      return { matched: false, uncertain: false };
    }
    // Cluster workload without known IP
    if (isPublicCidr(c)) {
      return { matched: !excepts.some(isPrivateRfc1918Cidr), uncertain: false };
    }
    if (isPrivateRfc1918Cidr(c)) {
      unsupportedFeatures.add(`cilium.${directionLabel}.podCidrResolution`);
      return { matched: false, uncertain: true };
    }
    return { matched: false, uncertain: false };
  };

  for (const c of cidrs) {
    const r = evalSingleCidr(c, []);
    if (r.matched) return { matched: true, uncertain: false };
    if (r.uncertain) sawUncertain = true;
  }
  for (const rawCs of cidrSets) {
    const cs = asRec(rawCs);
    if (!cs) continue;
    const c = String(cs.cidr ?? '');
    const ex = asStrings(cs.except);
    const r = evalSingleCidr(c, ex);
    if (r.matched) return { matched: true, uncertain: false };
    if (r.uncertain) sawUncertain = true;
  }

  return { matched: false, uncertain: sawUncertain };
}

function ciliumIngressRulePermitsDependency(
  rawRule: unknown,
  dep: ServiceDependencyEdge,
  policyNs: string | undefined,
  nodeMap: Map<string, GraphNode> | undefined,
  unsupportedFeatures: Set<string>
): { matched: boolean; uncertain: boolean } {
  const rule = asRec(rawRule);
  if (!rule) return { matched: false, uncertain: false };

  if (asArr(rule.fromGroups).length > 0) unsupportedFeatures.add('cilium.ingress.fromGroups');
  if (asArr(rule.fromRequires).length > 0) unsupportedFeatures.add('cilium.ingress.fromRequires');
  if (asArr(rule.icmps).length > 0) unsupportedFeatures.add('cilium.ingress.icmps');
  if (rule.authentication !== undefined) unsupportedFeatures.add('cilium.ingress.authentication');

  const entities = asStrings(rule.fromEntities);
  const cidrs = asStrings(rule.fromCIDR);
  const cidrSets = asArr(rule.fromCIDRSet);
  const endpoints = asArr(rule.fromEndpoints);
  const hasSourceFilter =
    entities.length > 0 || cidrs.length > 0 || cidrSets.length > 0 || endpoints.length > 0;

  let sourceUncertain = false;

  if (hasSourceFilter) {
    let sourceOk = false;
    if (dep.fromId === 'entry:internet') {
      if (entities.includes('world') || entities.includes('ingress') || entities.includes('all')) {
        sourceOk = true;
      }
    } else if (dep.fromId === 'kube-apiserver') {
      if (entities.includes('kube-apiserver') || entities.includes('cluster') || entities.includes('all')) {
        sourceOk = true;
      }
    } else if (dep.fromId.startsWith('wl:') || dep.fromId === 'cluster:internal') {
      if (entities.includes('cluster') || entities.includes('all')) {
        sourceOk = true;
      }
    } else if (dep.fromId === 'mesh:cilium') {
      sourceOk = true;
    }

    if (!sourceOk && endpoints.length > 0) {
      sourceOk = endpoints.some((ep) => ciliumEndpointMatchesPeer(ep, dep.fromId, policyNs, nodeMap));
    }
    if (!sourceOk && (cidrs.length > 0 || cidrSets.length > 0)) {
      const cidrRes = ciliumCidrEntriesMatchPeer(
        cidrs,
        cidrSets,
        dep.fromId,
        nodeMap?.get(dep.fromId),
        unsupportedFeatures,
        'ingress'
      );
      if (cidrRes.matched) sourceOk = true;
      if (cidrRes.uncertain) sourceUncertain = true;
    }

    if (!sourceOk) {
      return { matched: false, uncertain: sourceUncertain };
    }
  }

  const portRes = ciliumToPortsMatchesDependency(asArr(rule.toPorts), dep, unsupportedFeatures);
  return { matched: portRes.matched, uncertain: sourceUncertain || portRes.uncertain };
}

function ciliumEgressRulePermitsDependency(
  rawRule: unknown,
  dep: ServiceDependencyEdge,
  policyNs: string | undefined,
  nodeMap: Map<string, GraphNode> | undefined,
  unsupportedFeatures: Set<string>
): { matched: boolean; uncertain: boolean } {
  const rule = asRec(rawRule);
  if (!rule) return { matched: false, uncertain: false };

  let dstUncertain = false;
  if (asArr(rule.toFQDNs).length > 0) {
    unsupportedFeatures.add('cilium.egress.toFQDNs');
    dstUncertain = true;
  }
  if (asArr(rule.toServices).length > 0) {
    unsupportedFeatures.add('cilium.egress.toServices');
    dstUncertain = true;
  }
  if (asArr(rule.toGroups).length > 0) {
    unsupportedFeatures.add('cilium.egress.toGroups');
    dstUncertain = true;
  }
  if (asArr(rule.toRequires).length > 0) {
    unsupportedFeatures.add('cilium.egress.toRequires');
    dstUncertain = true;
  }
  if (asArr(rule.icmps).length > 0) {
    unsupportedFeatures.add('cilium.egress.icmps');
    dstUncertain = true;
  }
  if (rule.authentication !== undefined) {
    unsupportedFeatures.add('cilium.egress.authentication');
    dstUncertain = true;
  }

  const entities = asStrings(rule.toEntities);
  const cidrs = asStrings(rule.toCIDR);
  const cidrSets = asArr(rule.toCIDRSet);
  const endpoints = asArr(rule.toEndpoints);
  const hasUnmodeledDst =
    asArr(rule.toFQDNs).length > 0 ||
    asArr(rule.toServices).length > 0 ||
    asArr(rule.toGroups).length > 0;
  const hasDstFilter =
    entities.length > 0 ||
    cidrs.length > 0 ||
    cidrSets.length > 0 ||
    endpoints.length > 0 ||
    hasUnmodeledDst;

  if (hasDstFilter) {
    let dstOk = false;
    if (dep.toId === 'kube-apiserver') {
      if (entities.includes('kube-apiserver') || entities.includes('cluster') || entities.includes('all')) {
        dstOk = true;
      }
    } else if (dep.toId.includes('imds') || IMDS_CIDR_RE.test(dep.toId)) {
      if (entities.includes('world') || entities.includes('all') || entities.includes('host')) {
        dstOk = true;
      }
    } else if (dep.toId === 'entry:internet' || dep.toId.startsWith('cloud:')) {
      if (entities.includes('world') || entities.includes('all')) {
        dstOk = true;
      }
    } else if (dep.toId.startsWith('wl:') || dep.toId === 'cluster:internal') {
      if (entities.includes('cluster') || entities.includes('all')) {
        dstOk = true;
      }
    }

    if (!dstOk && endpoints.length > 0) {
      dstOk = endpoints.some((ep) => ciliumEndpointMatchesPeer(ep, dep.toId, policyNs, nodeMap));
    }
    if (!dstOk && (cidrs.length > 0 || cidrSets.length > 0)) {
      const cidrRes = ciliumCidrEntriesMatchPeer(
        cidrs,
        cidrSets,
        dep.toId,
        nodeMap?.get(dep.toId),
        unsupportedFeatures,
        'egress'
      );
      if (cidrRes.matched) dstOk = true;
      if (cidrRes.uncertain) dstUncertain = true;
    }

    if (!dstOk) {
      return { matched: false, uncertain: dstUncertain };
    }
  }

  const portRes = ciliumToPortsMatchesDependency(asArr(rule.toPorts), dep, unsupportedFeatures);
  return { matched: portRes.matched, uncertain: dstUncertain || portRes.uncertain };
}

function k8sNetPolGovernsIngress(spec: Record<string, unknown>): boolean {
  const policyTypes = asStrings(spec.policyTypes);
  // Per Kubernetes NetworkPolicy specification: if policyTypes is omitted, Ingress is ALWAYS implied!
  if (policyTypes.length === 0) return true;
  return policyTypes.includes('Ingress');
}

function k8sNetPolGovernsEgress(spec: Record<string, unknown>): boolean {
  const policyTypes = asStrings(spec.policyTypes);
  // Per Kubernetes NetworkPolicy specification: if policyTypes is omitted, Egress is implied iff spec.egress is present!
  if (policyTypes.length === 0) {
    return 'egress' in spec && spec.egress !== undefined;
  }
  return policyTypes.includes('Egress');
}

function k8sNetPolPortMatches(rawPorts: unknown[], dep: ServiceDependencyEdge): boolean {
  if (rawPorts.length === 0) return true;
  const depL4Proto = dep.protocol === 'UDP' ? 'UDP' : 'TCP';

  return rawPorts.some((rawP) => {
    const p = asRec(rawP);
    if (!p) return false;
    // Kubernetes defaults NetworkPolicyPort.protocol to TCP
    const ruleProto = String(p.protocol ?? 'TCP').toUpperCase();
    if (ruleProto !== depL4Proto) return false;

    if (p.port === undefined || p.port === null || p.port === '') {
      return true;
    }

    const rawPortStr = String(p.port).trim();
    const isNumeric = typeof p.port === 'number' || /^\d+$/.test(rawPortStr);
    if (isNumeric) {
      const portNum = Number(rawPortStr);
      const endPort = p.endPort !== undefined ? Number(p.endPort) : portNum;
      if (dep.port !== undefined && dep.port > 0) {
        return dep.port >= portNum && dep.port <= endPort;
      }
      if (dep.portName) {
        const known = WELL_KNOWN_NAMED_PORTS[dep.portName.toLowerCase()];
        if (known) return known.some((k) => k >= portNum && k <= endPort);
        return false;
      }
      // Generic declared edge without port (e.g., EXPOSES_WORKLOAD HTTP): match standard web ports if HTTP
      if (dep.source !== 'hubble-observed' && dep.protocol === 'HTTP') {
        return [80, 443, 8080, 8443].some((k) => k >= portNum && k <= endPort);
      }
      return false;
    }

    // Named port (e.g. `port: http` or `port: metrics`)
    const namedLower = rawPortStr.toLowerCase();
    if (dep.portName) {
      return dep.portName.toLowerCase() === namedLower;
    }
    if (dep.port !== undefined && dep.port > 0) {
      const known = WELL_KNOWN_NAMED_PORTS[namedLower];
      if (known) return known.includes(dep.port);
      return false;
    }
    return false;
  });
}

function k8sNetPolPeerMatches(
  rawPeer: unknown,
  peerId: string,
  policyNs: string | undefined,
  nodeMap?: Map<string, GraphNode>,
  nsLabelMap?: Map<string, Record<string, string>>
): boolean {
  const peer = asRec(rawPeer);
  if (!peer || Object.keys(peer).length === 0) return true;

  const ipb = asRec(peer.ipBlock);
  const nsSel = asRec(peer.namespaceSelector);
  const podSel = asRec(peer.podSelector);

  // ipBlock peer matching (with exact IPv4 CIDR + except evaluation)
  if (ipb) {
    const cidr = String(ipb.cidr ?? '').trim();
    const excepts = asStrings(ipb.except).map((s) => s.trim()).filter(Boolean);
    if (!cidr) return false;

    const peerNode = nodeMap?.get(peerId);
    const knownIp = extractIpFromEndpoint(peerId, peerNode);
    if (knownIp) {
      if (cidr === '0.0.0.0/0' || ipInIpv4Cidr(knownIp, cidr)) {
        return !excepts.some((ex) => ipInIpv4Cidr(knownIp, ex));
      }
      return false;
    }

    if (peerId === 'entry:internet') {
      return isPublicCidr(cidr) && !excepts.some(isPublicCidr);
    }

    if (peerId === 'kube-apiserver') {
      if (isPublicCidr(cidr)) {
        return !excepts.some(isPublicCidr);
      }
      if (isPrivateRfc1918Cidr(cidr)) {
        return true;
      }
      return false;
    }

    if (peerId.startsWith('cloud:')) {
      return isPublicCidr(cidr) && !excepts.some(isPublicCidr);
    }

    if (peerId.startsWith('wl:')) {
      // Without a known pod IP, only an unrestricted 0.0.0.0/0 (not excepting cluster private CIDRs) matches
      if (isPublicCidr(cidr)) {
        return !excepts.some((ex) => ex === '10.0.0.0/8' && excepts.includes('172.16.0.0/12') && excepts.includes('192.168.0.0/16'));
      }
      return false;
    }

    return isPublicCidr(cidr) && !excepts.some(isPublicCidr);
  }

  // podSelector / namespaceSelector peer matching
  if (!nsSel && !podSel) return true;

  if (peerId === 'entry:internet' || peerId.startsWith('cloud:') || extractIpFromEndpoint(peerId) !== null) {
    // External / IP endpoints are NEVER selected by podSelector or namespaceSelector
    return false;
  }

  if (peerId === 'kube-apiserver') {
    const apiNsLabels = {
      'kubernetes.io/metadata.name': 'kube-system',
      name: 'kube-system',
    };
    const cpNsLabels = {
      'kubernetes.io/metadata.name': 'control-plane',
      name: 'control-plane',
    };
    const apiPodLabels = {
      component: 'kube-apiserver',
      app: 'kube-apiserver',
    };
    if (nsSel) {
      const nsOk =
        matchesK8sLabelSelector(apiNsLabels, nsSel) ||
        matchesK8sLabelSelector(cpNsLabels, nsSel);
      if (!nsOk) return false;
    } else if (policyNs && policyNs !== 'kube-system' && policyNs !== 'control-plane') {
      return false;
    }
    if (podSel && !matchesK8sLabelSelector(apiPodLabels, podSel)) {
      return false;
    }
    return true;
  }

  if (peerId === 'cluster:internal') {
    const nsUnrestricted = !nsSel || Object.keys(nsSel).length === 0;
    const podUnrestricted = !podSel || Object.keys(podSel).length === 0;
    return nsUnrestricted && podUnrestricted;
  }

  const parsedPeer = parseWorkloadIdentity(peerId);
  if (parsedPeer) {
    if (nsSel) {
      const nsLabels = nsLabelMap?.get(parsedPeer.ns) ?? {
        'kubernetes.io/metadata.name': parsedPeer.ns,
        name: parsedPeer.ns,
      };
      if (!matchesK8sLabelSelector(nsLabels, nsSel)) return false;
    } else if (policyNs && parsedPeer.ns !== policyNs) {
      // K8s spec: podSelector WITHOUT namespaceSelector ONLY selects pods in policy's namespace!
      return false;
    }

    if (podSel) {
      const podLabels = extractNodeLabels(nodeMap?.get(peerId), parsedPeer);
      if (!matchesK8sLabelSelector(podLabels, podSel)) return false;
    }

    return true;
  }

  return false;
}

function k8sNetPolIngressRulePermitsDependency(
  rawRule: unknown,
  dep: ServiceDependencyEdge,
  policyNs?: string,
  nodeMap?: Map<string, GraphNode>,
  nsLabelMap?: Map<string, Record<string, string>>
): boolean {
  const rule = asRec(rawRule);
  if (!rule) return false;

  if (!k8sNetPolPortMatches(asArr(rule.ports), dep)) {
    return false;
  }

  const froms = asArr(rule.from);
  if (froms.length > 0) {
    const fromOk = froms.some((rawPeer) =>
      k8sNetPolPeerMatches(rawPeer, dep.fromId, policyNs, nodeMap, nsLabelMap)
    );
    if (!fromOk) return false;
  }

  return true;
}

function k8sNetPolEgressRulePermitsDependency(
  rawRule: unknown,
  dep: ServiceDependencyEdge,
  policyNs?: string,
  nodeMap?: Map<string, GraphNode>,
  nsLabelMap?: Map<string, Record<string, string>>
): boolean {
  const rule = asRec(rawRule);
  if (!rule) return false;

  if (!k8sNetPolPortMatches(asArr(rule.ports), dep)) {
    return false;
  }

  const tos = asArr(rule.to);
  if (tos.length > 0) {
    const toOk = tos.some((rawPeer) =>
      k8sNetPolPeerMatches(rawPeer, dep.toId, policyNs, nodeMap, nsLabelMap)
    );
    if (!toOk) return false;
  }

  return true;
}

const CLUSTER_SCOPED_POLICY_KINDS = new Set<string>([
  'ciliumclusterwidenetworkpolicy',
  'clusterrole',
  'clusterrolebinding',
  'clusterpolicy',
  'validatingadmissionpolicy',
  'validatingadmissionpolicybinding',
  'mutatingwebhookconfiguration',
  'validatingwebhookconfiguration',
]);

const DEFAULT_API_GROUP_BY_KIND: Record<string, string> = {
  networkpolicy: 'networking.k8s.io',
  authorizationpolicy: 'security.istio.io',
  peerauthentication: 'security.istio.io',
  ciliumnetworkpolicy: 'cilium.io',
  ciliumclusterwidenetworkpolicy: 'cilium.io',
};

const ALL_POLICY_KINDS = new Set<string>([
  'NetworkPolicy',
  'AuthorizationPolicy',
  'CiliumNetworkPolicy',
  'CiliumClusterwideNetworkPolicy',
]);

function extractPolicyApiGroup(doc: PolicyDocObject, normalizedKind: string): string {
  const rawApi = typeof doc.apiVersion === 'string' ? doc.apiVersion.trim().toLowerCase() : '';
  if (rawApi) {
    const slash = rawApi.indexOf('/');
    if (slash >= 0) {
      return rawApi.slice(0, slash).trim();
    }
    return /^v\d/.test(rawApi) ? '' : rawApi;
  }
  return DEFAULT_API_GROUP_BY_KIND[normalizedKind] ?? '';
}

function getPolicyObjectIdentity(doc: PolicyDocObject): {
  key: string | null;
  apiGroup: string;
  kind: string;
  namespace: string;
  name: string;
  isDelete: boolean;
} {
  const kind = String(doc.kind ?? '').trim().toLowerCase();
  const apiGroup = extractPolicyApiGroup(doc, kind);
  const meta = asRec(doc.metadata);
  const isClusterScoped = CLUSTER_SCOPED_POLICY_KINDS.has(kind);
  const rawNs = typeof meta?.namespace === 'string' ? meta.namespace.trim() : '';
  const namespace = isClusterScoped ? '' : rawNs || 'default';
  const name = typeof meta?.name === 'string' ? meta.name.trim() : '';
  const annotations = asRec(meta?.annotations);
  const isDelete =
    String(doc.operation ?? '').trim().toLowerCase() === 'delete' ||
    String(meta?.operation ?? '').trim().toLowerCase() === 'delete' ||
    String(annotations?.['shear.io/operation'] ?? '').trim().toLowerCase() === 'delete' ||
    doc.deleted === true;
  const key = name ? `${apiGroup}|${kind}|${namespace}|${name}` : null;
  return { key, apiGroup, kind, namespace, name, isDelete };
}

/**
 * Computes the canonical policy object identity key `${apiGroup}|${kind}|${namespace}|${name}`
 * (case-normalized apiGroup/kind, default namespace `'default'` for namespaced kinds, `''` for cluster-scoped kinds).
 */
export function getPolicyObjectKey(doc: PolicyDocObject | ParsedDocument): string | null {
  return getPolicyObjectIdentity(doc as unknown as PolicyDocObject).key;
}

/**
 * Resolves the post-change active policy object set by applying `proposedDocs` onto `baselineDocs`
 * using canonical Kubernetes object identity `${apiGroup}|${kind}|${namespace}|${name}`:
 * - Same `(apiGroup, kind, namespace, name)` -> REPLACES the baseline (or prior sequential edit), retiring old rules.
 * - Different name / namespace / kind / apiGroup -> ADDITIVE (both remain active).
 * - Explicit deletion marker (`metadata.annotations['shear.io/operation'] === 'delete'` or `operation: 'delete'`)
 *   -> removes that object from the active set.
 */
export function applyPolicyOperations(
  baselineDocs: ReadonlyArray<PolicyDocObject | ParsedDocument>,
  proposedDocs: ReadonlyArray<PolicyDocObject | ParsedDocument>
): PolicyDocObject[] {
  const active = new Map<string, PolicyDocObject>();
  let anonCounter = 0;

  for (const rawDoc of baselineDocs) {
    const doc = rawDoc as unknown as PolicyDocObject;
    if (!doc || typeof doc !== 'object') continue;
    const id = getPolicyObjectIdentity(doc);
    if (id.isDelete) {
      if (id.key) active.delete(id.key);
      continue;
    }
    const key = id.key ?? `__anon_baseline_${++anonCounter}`;
    active.set(key, doc);
  }

  for (const rawDoc of proposedDocs) {
    const doc = rawDoc as unknown as PolicyDocObject;
    if (!doc || typeof doc !== 'object') continue;
    const id = getPolicyObjectIdentity(doc);
    if (id.isDelete) {
      if (id.key) active.delete(id.key);
      continue;
    }
    const key = id.key ?? `__anon_proposed_${++anonCounter}`;
    active.set(key, doc);
  }

  return [...active.values()];
}

function collectPolicyDocsFromInputList(
  items: ReadonlyArray<PolicyDocInput> | undefined,
  allowedKinds: ReadonlySet<string>,
  out: PolicyDocObject[]
): void {
  if (!items) return;
  for (const item of items) {
    if (typeof item === 'string') {
      for (const d of tryParseYamlDocuments(item)) {
        if (allowedKinds.has(String(d.kind ?? ''))) out.push(d);
      }
    } else if (item && typeof item === 'object') {
      const rec = item as unknown as PolicyDocObject;
      if (allowedKinds.has(String(rec.kind ?? ''))) out.push(rec);
    }
  }
}

function extractPolicyDocs(
  allowedKinds: ReadonlySet<string>,
  rawPolicies?: PolicyDocInput[],
  existingPolicyDocs?: PolicyDocInput[],
  manifestInputs?: Array<{ filename: string; content: string }>,
  graph?: CompiledGraph
): PolicyDocObject[] {
  const out: PolicyDocObject[] = [];

  collectPolicyDocsFromInputList(rawPolicies, allowedKinds, out);
  if (existingPolicyDocs && existingPolicyDocs !== rawPolicies) {
    collectPolicyDocsFromInputList(existingPolicyDocs, allowedKinds, out);
  }

  if (manifestInputs) {
    const kindList = [...allowedKinds];
    for (const inp of manifestInputs) {
      if (!inp.content || !kindList.some((k) => inp.content.includes(k))) continue;
      for (const d of tryParseYamlDocuments(inp.content)) {
        if (allowedKinds.has(String(d.kind ?? ''))) out.push(d);
      }
    }
  }

  if (graph) {
    const graphRec = graph as unknown as Record<string, unknown>;
    const attachedLists = [
      graphRec.existingPolicyDocs,
      graphRec.existingNetworkPolicies,
      graphRec.networkPolicies,
    ];
    for (const attached of attachedLists) {
      if (Array.isArray(attached)) {
        collectPolicyDocsFromInputList(attached as PolicyDocInput[], allowedKinds, out);
      }
    }

    for (const n of graph.nodes) {
      if (allowedKinds.has(n.kind)) {
        const yamlRaw = n.metadata?.yaml ?? n.metadata?.manifest;
        if (typeof yamlRaw === 'string') {
          for (const d of tryParseYamlDocuments(yamlRaw)) {
            if (allowedKinds.has(String(d.kind ?? ''))) out.push(d);
          }
        } else if (typeof n.metadata?.spec === 'string') {
          try {
            const specObj = asRec(JSON.parse(n.metadata.spec));
            if (specObj) {
              const defaultApiVersion =
                n.kind === 'AuthorizationPolicy'
                  ? 'security.istio.io/v1'
                  : n.kind === 'CiliumNetworkPolicy' || n.kind === 'CiliumClusterwideNetworkPolicy'
                    ? 'cilium.io/v2'
                    : 'networking.k8s.io/v1';
              out.push({
                apiVersion: defaultApiVersion,
                kind: n.kind,
                metadata: { name: n.name, namespace: n.namespace },
                spec: specObj,
              });
            }
          } catch {
            // ignore
          }
        }
      }

      for (const metaField of [n.metadata?.existingPolicyDocs, n.metadata?.existingNetworkPolicies]) {
        if (typeof metaField === 'string' && metaField.trim()) {
          if (metaField.trim().startsWith('[') || metaField.trim().startsWith('{')) {
            try {
              const parsed = JSON.parse(metaField);
              const arr = Array.isArray(parsed) ? parsed : [parsed];
              collectPolicyDocsFromInputList(arr as PolicyDocInput[], allowedKinds, out);
            } catch {
              for (const d of tryParseYamlDocuments(metaField)) {
                if (allowedKinds.has(String(d.kind ?? ''))) out.push(d);
              }
            }
          } else {
            for (const d of tryParseYamlDocuments(metaField)) {
              if (allowedKinds.has(String(d.kind ?? ''))) out.push(d);
            }
          }
        }
      }
    }
  }

  return out;
}

function networkPolicySelectsWorkload(
  npDoc: Record<string, unknown>,
  workloadId: string,
  nodeMap?: Map<string, GraphNode>
): boolean {
  const parsed = parseWorkloadIdentity(workloadId);
  const meta = asRec(npDoc.metadata);
  const npNs = meta?.namespace ? String(meta.namespace) : undefined;
  if (npNs && parsed && npNs !== parsed.ns) return false;
  const spec = asRec(npDoc.spec);
  if (!spec) return false;
  const podSel = asRec(spec.podSelector);
  if (!podSel || Object.keys(podSel).length === 0) return true;
  const labels = extractNodeLabels(nodeMap?.get(workloadId), parsed);
  return matchesK8sLabelSelector(labels, podSel);
}

function istioAuthzSelectsWorkload(
  pDoc: Record<string, unknown>,
  workloadId: string,
  nodeMap?: Map<string, GraphNode>
): boolean {
  const parsed = parseWorkloadIdentity(workloadId);
  const meta = asRec(pDoc.metadata);
  const pNs = typeof meta?.namespace === 'string' && meta.namespace.trim() ? meta.namespace.trim() : undefined;
  if (pNs && pNs !== 'istio-system' && parsed && pNs !== parsed.ns) return false;
  const pSpec = asRec(pDoc.spec);
  if (!pSpec) return false;
  const sel = asRec(pSpec.selector);
  const ml = asRec(sel?.matchLabels);
  if (!ml || Object.keys(ml).length === 0) return true;
  const labels = extractNodeLabels(nodeMap?.get(workloadId), parsed);
  return matchesK8sLabelSelector(labels, { matchLabels: ml });
}

function ciliumSpecSelectsWorkload(
  sp: Record<string, unknown>,
  isClusterwide: boolean,
  policyNs: string | undefined,
  workloadId: string,
  nodeMap?: Map<string, GraphNode>
): boolean {
  const parsed = parseWorkloadIdentity(workloadId);
  if (!isClusterwide && policyNs && parsed && policyNs !== parsed.ns) return false;
  const epSel = asRec(sp.endpointSelector);
  if (!epSel || Object.keys(epSel).length === 0) return true;
  const ml = asRec(epSel.matchLabels);
  const me = asArr(epSel.matchExpressions);
  if ((!ml || Object.keys(ml).length === 0) && me.length === 0) return true;
  return ciliumEndpointMatchesPeer(epSel, workloadId, isClusterwide ? undefined : policyNs, nodeMap);
}

function getTargetNamespace(
  doc: Record<string, unknown> | null,
  targetWorkloadIds: Set<string>,
  context?: PolicyEvaluationContext
): string | undefined {
  if (context?.targetNamespace) return context.targetNamespace;
  const docNs = asRec(doc?.metadata)?.namespace;
  if (typeof docNs === 'string' && docNs.trim()) return docNs.trim();
  for (const wlId of targetWorkloadIds) {
    const parsed = parseWorkloadIdentity(wlId);
    if (parsed) return parsed.ns;
  }
  return undefined;
}

function checkDirectionalHubbleCoverage(
  targetWorkloadIds: Set<string>,
  baseCoverage: TelemetryCoverage,
  hasHubble: boolean,
  requiredDirs: Array<'inbound' | 'outbound'>,
  telemetry?: RuntimeTelemetrySummary
): TelemetryCoverage {
  if (!hasHubble || targetWorkloadIds.size === 0) return 'UNOBSERVED';
  if (!telemetry) return baseCoverage;

  let covered = 0;
  for (const wlId of targetWorkloadIds) {
    const ok = requiredDirs.every((dir) => hasHubbleCoverageForWorkload(wlId, telemetry, dir));
    if (ok) covered++;
  }
  if (covered === 0) return 'UNOBSERVED';
  if (covered === targetWorkloadIds.size) return 'COVERED';
  return 'PARTIAL';
}

function targetHasOmittedHubbleRoutes(
  targetWorkloadIds: Set<string>,
  telemetry?: RuntimeTelemetrySummary
): boolean {
  if (!telemetry) return false;
  for (const wlId of targetWorkloadIds) {
    for (const flow of getFlowsForWorkload(wlId, telemetry, 'any')) {
      if ((flow.omittedRouteCount ?? 0) > 0) return true;
    }
  }
  return false;
}

/**
 * Evaluates a parsed K8s NetworkPolicy, Istio AuthorizationPolicy, or Cilium CiliumNetworkPolicy
 * patch against target workloads' required declared AND Hubble-observed service dependencies.
 *
 * CRITICAL INVARIANTS:
 * - Observed flows NEVER hide required declared dependencies (`declared-k8s` / `declared-mesh`),
 *   and known declared conflicts are NEVER discarded when telemetry coverage is `COVERED`.
 * - Empty target workload sets ALWAYS return `UNVERIFIED` (`UNOBSERVED`), never `VERIFIED`.
 * - Istio `CUSTOM` / `when` conditions and unmodeled Cilium predicates return `UNVERIFIED`
 *   with `unsupportedPolicyFeatures` populated, never `VERIFIED`.
 * - Kubernetes NetworkPolicy follows exact omitted `policyTypes`, egress peer matching, and
 *   additive union semantics across existing + proposed NetworkPolicies.
 */
export function evaluatePolicyPatchAgainstFlows(
  patchText: string,
  cutId: string,
  kind: RemediationKind,
  targetWorkloadIds: Set<string>,
  dependencies: ServiceDependencyEdge[],
  hasHubble: boolean,
  workloadCoverage: TelemetryCoverage,
  context?: PolicyEvaluationContext
): {
  evaluated: boolean;
  status: AvailabilityStatus;
  disruptedRps: number;
  brokenDependencies: ServiceDependencyEdge[];
  unsupportedPolicyFeatures?: string[];
  reason: string;
} {
  const effectiveBaseCoverage: TelemetryCoverage =
    targetWorkloadIds.size === 0 ? 'UNOBSERVED' : workloadCoverage;
  const nodeMap = context?.graph
    ? new Map<string, GraphNode>(context.graph.nodes.map((n) => [n.id, n]))
    : undefined;
  const nsLabelMap = buildNamespaceLabelMap(context?.graph);

  // Separate observed vs required declared dependencies — ALWAYS check BOTH!
  const inboundObserved = dependencies.filter(
    (d) =>
      effectiveRequirement(d) === 'observed' &&
      d.source === 'hubble-observed' &&
      depMatchesTargetSet(d.toId, targetWorkloadIds)
  );
  const inboundRequired = dependencies.filter(
    (d) =>
      effectiveRequirement(d) === 'required' &&
      depMatchesTargetSet(d.toId, targetWorkloadIds)
  );
  const inboundToCheck = dedupDependencies([...inboundObserved, ...inboundRequired]);

  const outboundObserved = dependencies.filter(
    (d) =>
      effectiveRequirement(d) === 'observed' &&
      (d.source === 'hubble-observed' || d.source === 'tetragon-observed') &&
      depMatchesTargetSet(d.fromId, targetWorkloadIds)
  );
  const outboundRequired = dependencies.filter(
    (d) =>
      effectiveRequirement(d) === 'required' &&
      depMatchesTargetSet(d.fromId, targetWorkloadIds)
  );
  const outboundToCheck = dedupDependencies([...outboundObserved, ...outboundRequired]);

  const patchDocs = tryParseYamlDocuments(patchText);
  const doc = patchDocs[0] ?? null;
  const docKind = String(doc?.kind ?? '');
  const spec = asRec(doc?.spec);
  const isDeletionDoc = Boolean(doc && getPolicyObjectIdentity(doc).isDelete);
  const policyNs = getTargetNamespace(doc, targetWorkloadIds, context);

  // 1. Istio AuthorizationPolicy YAML (canonical (apiGroup, kind, namespace, name) merge/replace/delete!)
  if (doc && docKind === 'AuthorizationPolicy' && (spec || isDeletionDoc)) {
    const unsupportedSet = new Set<string>();
    if (targetHasOmittedHubbleRoutes(targetWorkloadIds, context?.telemetry)) {
      unsupportedSet.add('hubble.omittedRoutes');
    }

    const istioKinds = new Set<string>(['AuthorizationPolicy']);
    const baselineIstioDocs = extractPolicyDocs(
      istioKinds,
      context?.existingNetworkPolicies,
      context?.existingPolicyDocs,
      undefined,
      context?.graph
    );

    const rawProposedIstio: Array<PolicyDocObject | ParsedDocument> = context?.orderedProposedPolicyDocs
      ? context.orderedProposedPolicyDocs.filter(
          (d) => String((d as PolicyDocObject).kind ?? '') === 'AuthorizationPolicy'
        )
      : [
          ...patchDocs.filter((d) => String(d.kind ?? '') === 'AuthorizationPolicy'),
          ...(context?.additionalPolicyDocs ?? []).filter(
            (d) => String((d as PolicyDocObject).kind ?? '') === 'AuthorizationPolicy'
          ),
        ];

    const postChangeIstioDocs = applyPolicyOperations(baselineIstioDocs, rawProposedIstio);

    const istioDocsForWorkload = (wlId: string): PolicyDocObject[] =>
      postChangeIstioDocs.filter((pDoc) => istioAuthzSelectsWorkload(pDoc, wlId, nodeMap));

    const relevantIstioDocs =
      targetWorkloadIds.size > 0
        ? postChangeIstioDocs.filter((pDoc) =>
            [...targetWorkloadIds].some((wlId) => istioAuthzSelectsWorkload(pDoc, wlId, nodeMap))
          )
        : postChangeIstioDocs;

    for (const pDoc of relevantIstioDocs) {
      const pSpec = asRec(pDoc.spec);
      if (!pSpec) continue;
      const action = String(pSpec.action ?? 'ALLOW').toUpperCase();
      if (action === 'CUSTOM') {
        unsupportedSet.add('istio.AuthorizationPolicy.action=CUSTOM');
      } else if (action !== 'ALLOW' && action !== 'DENY' && action !== 'AUDIT') {
        unsupportedSet.add(`istio.AuthorizationPolicy.action=${action}`);
      }
      for (const r of asArr(pSpec.rules)) {
        for (const f of inspectIstioRuleUnsupportedFeatures(r)) {
          unsupportedSet.add(f);
        }
      }
    }

    const broken: ServiceDependencyEdge[] = [];
    const hasCustomAction = unsupportedSet.has('istio.AuthorizationPolicy.action=CUSTOM');

    if (!hasCustomAction) {
      // Evaluate DENY & ALLOW policies per target workload (deny overrides allow; union across ALLOW policies)
      for (const dep of inboundToCheck) {
        const wlDocs = istioDocsForWorkload(dep.toId);
        const allowPolicies: PolicyDocObject[] = [];
        const denyPolicies: PolicyDocObject[] = [];
        for (const pDoc of wlDocs) {
          const pSpec = asRec(pDoc.spec);
          if (!pSpec) continue;
          const action = String(pSpec.action ?? 'ALLOW').toUpperCase();
          if (action === 'ALLOW') allowPolicies.push(pDoc);
          else if (action === 'DENY') denyPolicies.push(pDoc);
        }

        let unconditionallyDenied = false;
        for (const dDoc of denyPolicies) {
          const rules = asArr(asRec(dDoc.spec)?.rules);
          for (const r of rules) {
            const feats = inspectIstioRuleUnsupportedFeatures(r);
            if (feats.length === 0 && istioRulePermitsDependency(r, dep)) {
              unconditionallyDenied = true;
              break;
            }
          }
          if (unconditionallyDenied) break;
        }
        if (unconditionallyDenied) {
          broken.push(dep);
          continue;
        }

        // Evaluate ALLOW policies (union across ALLOW policies; empty rules = deny-all!)
        if (allowPolicies.length > 0) {
          let allowedUnconditionally = false;
          let maybeAllowedByConditional = false;
          for (const aDoc of allowPolicies) {
            const rules = asArr(asRec(aDoc.spec)?.rules);
            for (const r of rules) {
              if (!istioRulePermitsDependency(r, dep)) continue;
              const feats = inspectIstioRuleUnsupportedFeatures(r);
              if (feats.length === 0) {
                allowedUnconditionally = true;
                break;
              } else {
                maybeAllowedByConditional = true;
              }
            }
            if (allowedUnconditionally) break;
          }
          if (!allowedUnconditionally && !maybeAllowedByConditional) {
            broken.push(dep);
          }
        }
      }
    }

    const dedupBroken = dedupDependencies(broken);
    const brokenObserved = dedupBroken.filter((d) => d.source === 'hubble-observed');
    const disruptedRps = Number(
      brokenObserved.reduce((sum, d) => sum + d.observedRps, 0).toFixed(3)
    );
    const unsupportedList = [...unsupportedSet];

    // CRITICAL: NEVER discard required declared conflicts when telemetryCoverage === 'COVERED'!
    if (dedupBroken.length > 0) {
      return {
        evaluated: true,
        status: 'DISRUPTIVE',
        disruptedRps,
        brokenDependencies: dedupBroken,
        ...(unsupportedList.length > 0 ? { unsupportedPolicyFeatures: unsupportedList } : {}),
        reason:
          disruptedRps > 0
            ? `Istio AuthorizationPolicy blocks ${dedupBroken.length} legitimate inbound dependency route(s) (${disruptedRps.toFixed(1)} live RPS disrupted).`
            : `Istio AuthorizationPolicy blocks ${dedupBroken.length} required declared inbound service route(s).`,
      };
    }

    if (unsupportedList.length > 0) {
      return {
        evaluated: true,
        status: 'UNVERIFIED',
        disruptedRps: 0,
        brokenDependencies: [],
        unsupportedPolicyFeatures: unsupportedList,
        reason: `Istio AuthorizationPolicy uses unmodeled feature(s) (${unsupportedList.join(', ')}); availability cannot be certified.`,
      };
    }

    const inboundCoverage = checkDirectionalHubbleCoverage(
      targetWorkloadIds,
      effectiveBaseCoverage,
      hasHubble,
      ['inbound'],
      context?.telemetry
    );

    if (hasHubble && inboundCoverage === 'COVERED') {
      return {
        evaluated: true,
        status: 'VERIFIED',
        disruptedRps: 0,
        brokenDependencies: [],
        reason:
          'Istio AuthorizationPolicy allowlist verified against Hubble baseline and declared dependencies: all legitimate routes remain permitted (0 RPS disrupted).',
      };
    }

    return {
      evaluated: true,
      status: 'UNVERIFIED',
      disruptedRps: 0,
      brokenDependencies: [],
      reason: !hasHubble
        ? 'Hubble flow telemetry unavailable (0 Hubble events parsed); Istio AuthorizationPolicy allowlist cannot be verified zero-downtime.'
        : 'Target workload(s) lack complete inbound Hubble coverage; Istio AuthorizationPolicy availability is unverified.',
    };
  }

  // 2. Cilium CiliumNetworkPolicy / CiliumClusterwideNetworkPolicy YAML (canonical object-set replacement/delete!)
  if (
    doc &&
    (docKind === 'CiliumNetworkPolicy' || docKind === 'CiliumClusterwideNetworkPolicy')
  ) {
    const unsupportedSet = new Set<string>();
    if (targetHasOmittedHubbleRoutes(targetWorkloadIds, context?.telemetry)) {
      unsupportedSet.add('hubble.omittedRoutes');
    }

    const ciliumKinds = new Set<string>([
      'CiliumNetworkPolicy',
      'CiliumClusterwideNetworkPolicy',
    ]);
    const baselineCiliumDocs = extractPolicyDocs(
      ciliumKinds,
      context?.existingNetworkPolicies,
      context?.existingPolicyDocs,
      undefined,
      context?.graph
    );

    const rawProposedCilium: Array<PolicyDocObject | ParsedDocument> = context?.orderedProposedPolicyDocs
      ? context.orderedProposedPolicyDocs.filter((d) =>
          ciliumKinds.has(String((d as PolicyDocObject).kind ?? ''))
        )
      : [
          ...patchDocs.filter((d) => ciliumKinds.has(String(d.kind ?? ''))),
          ...(context?.additionalPolicyDocs ?? []).filter((d) =>
            ciliumKinds.has(String((d as PolicyDocObject).kind ?? ''))
          ),
        ];

    const postChangeCiliumDocs = applyPolicyOperations(baselineCiliumDocs, rawProposedCilium);

    const specs: Array<{ spec: Record<string, unknown>; ns?: string; isClusterwide: boolean }> = [];
    for (const cDoc of postChangeCiliumDocs) {
      const isClusterwide = String(cDoc.kind ?? '') === 'CiliumClusterwideNetworkPolicy';
      const metaNs = asRec(cDoc.metadata)?.namespace;
      const cNs = isClusterwide
        ? undefined
        : typeof metaNs === 'string' && metaNs.trim()
          ? metaNs.trim()
          : policyNs;
      const cSpec = asRec(cDoc.spec);
      if (cSpec) specs.push({ spec: cSpec, ns: cNs, isClusterwide });
      for (const s of asArr(cDoc.specs)) {
        const sr = asRec(s);
        if (sr) specs.push({ spec: sr, ns: cNs, isClusterwide });
      }
    }

    const specsForWorkload = (wlId: string) =>
      specs.filter((entry) =>
        ciliumSpecSelectsWorkload(entry.spec, entry.isClusterwide, entry.ns, wlId, nodeMap)
      );

    const relevantSpecs =
      targetWorkloadIds.size > 0
        ? specs.filter((entry) =>
            [...targetWorkloadIds].some((wlId) =>
              ciliumSpecSelectsWorkload(entry.spec, entry.isClusterwide, entry.ns, wlId, nodeMap)
            )
          )
        : specs;

    const governsIngress = relevantSpecs.some(
      ({ spec: sp }) => sp.ingress !== undefined || asArr(sp.ingressDeny).length > 0
    );
    const governsEgress = relevantSpecs.some(
      ({ spec: sp }) => sp.egress !== undefined || asArr(sp.egressDeny).length > 0
    );

    const broken: ServiceDependencyEdge[] = [];

    // 2a. Evaluate ingress & ingressDeny across ALL inbound dependencies (observed + required declared)
    if (governsIngress) {
      for (const dep of inboundToCheck) {
        const wlSpecs = specsForWorkload(dep.toId);
        const wlGovernsIngress = wlSpecs.some(
          ({ spec: sp }) => sp.ingress !== undefined || asArr(sp.ingressDeny).length > 0
        );
        if (!wlGovernsIngress) continue;
        const hasAnyIngressAllow = wlSpecs.some(({ spec: sp }) => sp.ingress !== undefined);

        let denied = false;
        for (const { spec: sp, ns } of wlSpecs) {
          for (const rawD of asArr(sp.ingressDeny)) {
            const denyRes = ciliumIngressRulePermitsDependency(rawD, dep, ns, nodeMap, unsupportedSet);
            if (denyRes.matched) {
              denied = true;
              break;
            }
          }
          if (denied) break;
        }
        if (denied) {
          broken.push(dep);
          continue;
        }

        if (hasAnyIngressAllow) {
          let allowed = false;
          let maybeAllowedUncertain = false;
          for (const { spec: sp, ns } of wlSpecs) {
            if (sp.ingress === undefined) continue;
            for (const r of asArr(sp.ingress)) {
              const res = ciliumIngressRulePermitsDependency(r, dep, ns, nodeMap, unsupportedSet);
              if (res.matched) {
                allowed = true;
                break;
              }
              if (res.uncertain) maybeAllowedUncertain = true;
            }
            if (allowed) break;
          }
          if (!allowed && !maybeAllowedUncertain) {
            broken.push(dep);
          }
        }
      }
    }

    // 2b. Evaluate egress & egressDeny across ALL outbound dependencies (observed + required declared)
    if (governsEgress) {
      // Scan relevant egress rules for unmodeled features even when outboundToCheck is empty
      for (const { spec: sp } of relevantSpecs) {
        for (const rawR of [...asArr(sp.egress), ...asArr(sp.egressDeny)]) {
          const r = asRec(rawR);
          if (!r) continue;
          if (asArr(r.toFQDNs).length > 0) unsupportedSet.add('cilium.egress.toFQDNs');
          if (asArr(r.toServices).length > 0) unsupportedSet.add('cilium.egress.toServices');
          if (asArr(r.toGroups).length > 0) unsupportedSet.add('cilium.egress.toGroups');
          if (asArr(r.toRequires).length > 0) unsupportedSet.add('cilium.egress.toRequires');
          if (asArr(r.icmps).length > 0) unsupportedSet.add('cilium.egress.icmps');
          if (r.authentication !== undefined) unsupportedSet.add('cilium.egress.authentication');
          for (const rawTp of asArr(r.toPorts)) {
            const rulesObj = asRec(asRec(rawTp)?.rules);
            if (rulesObj) {
              for (const k of Object.keys(rulesObj)) {
                if (k !== 'http') unsupportedSet.add(`cilium.l7.${k}`);
              }
            }
          }
        }
      }

      for (const outDep of outboundToCheck) {
        const wlSpecs = specsForWorkload(outDep.fromId);
        const wlGovernsEgress = wlSpecs.some(
          ({ spec: sp }) => sp.egress !== undefined || asArr(sp.egressDeny).length > 0
        );
        if (!wlGovernsEgress) continue;
        const hasAnyEgressAllow = wlSpecs.some(({ spec: sp }) => sp.egress !== undefined);

        let denied = false;
        for (const { spec: sp, ns } of wlSpecs) {
          for (const rawED of asArr(sp.egressDeny)) {
            const edRes = ciliumEgressRulePermitsDependency(rawED, outDep, ns, nodeMap, unsupportedSet);
            if (edRes.matched) {
              denied = true;
              break;
            }
          }
          if (denied) break;
        }
        if (denied) {
          broken.push(outDep);
          continue;
        }

        if (hasAnyEgressAllow) {
          let allowed = false;
          let maybeAllowedUncertain = false;
          for (const { spec: sp, ns } of wlSpecs) {
            if (sp.egress === undefined) continue;
            for (const rawE of asArr(sp.egress)) {
              const eRes = ciliumEgressRulePermitsDependency(rawE, outDep, ns, nodeMap, unsupportedSet);
              if (eRes.matched) {
                allowed = true;
                break;
              }
              if (eRes.uncertain) maybeAllowedUncertain = true;
            }
            if (allowed) break;
          }
          if (!allowed && !maybeAllowedUncertain) {
            broken.push(outDep);
          }
        }
      }
    }

    const dedupBroken = dedupDependencies(broken);
    const brokenObserved = dedupBroken.filter((d) => d.source === 'hubble-observed');
    const disruptedRps = Number(
      brokenObserved.reduce((sum, d) => sum + d.observedRps, 0).toFixed(3)
    );
    const unsupportedList = [...unsupportedSet];

    if (dedupBroken.length > 0) {
      return {
        evaluated: true,
        status: 'DISRUPTIVE',
        disruptedRps,
        brokenDependencies: dedupBroken,
        ...(unsupportedList.length > 0 ? { unsupportedPolicyFeatures: unsupportedList } : {}),
        reason:
          disruptedRps > 0
            ? `CiliumNetworkPolicy blocks ${dedupBroken.length} observed/declared flow/route(s) (${disruptedRps.toFixed(1)} live RPS disrupted).`
            : `CiliumNetworkPolicy blocks ${dedupBroken.length} required declared service dependency route(s).`,
      };
    }

    if (unsupportedList.length > 0) {
      return {
        evaluated: true,
        status: 'UNVERIFIED',
        disruptedRps: 0,
        brokenDependencies: [],
        unsupportedPolicyFeatures: unsupportedList,
        reason: `CiliumNetworkPolicy uses unmodeled predicate(s) (${unsupportedList.join(', ')}); availability cannot be certified.`,
      };
    }

    const requiredDirs: Array<'inbound' | 'outbound'> = [];
    if (governsIngress) requiredDirs.push('inbound');
    if (governsEgress) requiredDirs.push('outbound');
    const scopedCoverage =
      requiredDirs.length > 0
        ? checkDirectionalHubbleCoverage(
            targetWorkloadIds,
            effectiveBaseCoverage,
            hasHubble,
            requiredDirs,
            context?.telemetry
          )
        : effectiveBaseCoverage;

    if (hasHubble && scopedCoverage === 'COVERED') {
      return {
        evaluated: true,
        status: 'VERIFIED',
        disruptedRps: 0,
        brokenDependencies: [],
        reason:
          'CiliumNetworkPolicy L7/L4 allowlist verified against Hubble baseline and declared dependencies: all legitimate routes remain permitted (0 RPS disrupted).',
      };
    }

    return {
      evaluated: true,
      status: 'UNVERIFIED',
      disruptedRps: 0,
      brokenDependencies: [],
      reason: !hasHubble
        ? 'Hubble flow telemetry unavailable (0 Hubble events parsed); Cilium L7 policy cannot be verified zero-downtime.'
        : `Target workload(s) lack complete ${requiredDirs.join('/')} Hubble coverage; Cilium L7 policy availability is unverified.`,
    };
  }

  // 3. Kubernetes NetworkPolicy YAML (canonical (apiGroup, kind, namespace, name) replacement/delete + selector-scoped additive union!)
  if (doc && docKind === 'NetworkPolicy' && (spec || isDeletionDoc)) {
    const netPolKinds = new Set<string>(['NetworkPolicy']);
    const existingNetPols = extractPolicyDocs(
      netPolKinds,
      context?.existingNetworkPolicies,
      context?.existingPolicyDocs,
      undefined,
      context?.graph
    );

    const rawProposedNetPols: Array<PolicyDocObject | ParsedDocument> = context?.orderedProposedPolicyDocs
      ? context.orderedProposedPolicyDocs.filter(
          (d) => String((d as PolicyDocObject).kind ?? '') === 'NetworkPolicy'
        )
      : [
          ...patchDocs.filter((d) => String(d.kind ?? '') === 'NetworkPolicy'),
          ...(context?.additionalPolicyDocs ?? []).filter(
            (d) => String((d as PolicyDocObject).kind ?? '') === 'NetworkPolicy'
          ),
        ];

    const postChangeNetPols = applyPolicyOperations(existingNetPols, rawProposedNetPols);

    // Every policy (baseline OR proposed/companion) ONLY applies to a workload if networkPolicySelectsWorkload is true!
    const allPoliciesForWorkload = (wlId: string): Record<string, unknown>[] =>
      postChangeNetPols.filter((np) => networkPolicySelectsWorkload(np, wlId, nodeMap));

    const relevantNetPols =
      targetWorkloadIds.size > 0
        ? postChangeNetPols.filter((np) =>
            [...targetWorkloadIds].some((wlId) => networkPolicySelectsWorkload(np, wlId, nodeMap))
          )
        : postChangeNetPols;

    const anyGovernsIngress = relevantNetPols.some((np) => {
      const sp = asRec(np.spec);
      return sp ? k8sNetPolGovernsIngress(sp) : false;
    });
    const anyGovernsEgress = relevantNetPols.some((np) => {
      const sp = asRec(np.spec);
      return sp ? k8sNetPolGovernsEgress(sp) : false;
    });

    const broken: ServiceDependencyEdge[] = [];

    // 3a. Ingress evaluation under K8s additive union semantics
    if (anyGovernsIngress) {
      for (const dep of inboundToCheck) {
        const wlPolicies = allPoliciesForWorkload(dep.toId);
        const ingressPolicies = wlPolicies.filter((np) => {
          const sp = asRec(np.spec);
          return sp ? k8sNetPolGovernsIngress(sp) : false;
        });
        if (ingressPolicies.length === 0) continue;

        const permittedByUnion = ingressPolicies.some((np) => {
          const sp = asRec(np.spec)!;
          const npNs = asRec(np.metadata)?.namespace
            ? String(asRec(np.metadata)?.namespace)
            : policyNs;
          const ingressRules = asArr(sp.ingress);
          return ingressRules.some((r) =>
            k8sNetPolIngressRulePermitsDependency(r, dep, npNs, nodeMap, nsLabelMap)
          );
        });
        if (!permittedByUnion) {
          broken.push(dep);
        }
      }
    }

    // 3b. Egress evaluation under K8s additive union semantics (exact peer + port + protocol + ipBlock/except!)
    if (anyGovernsEgress) {
      for (const outDep of outboundToCheck) {
        const wlPolicies = allPoliciesForWorkload(outDep.fromId);
        const egressPolicies = wlPolicies.filter((np) => {
          const sp = asRec(np.spec);
          return sp ? k8sNetPolGovernsEgress(sp) : false;
        });
        if (egressPolicies.length === 0) continue;

        const permittedByUnion = egressPolicies.some((np) => {
          const sp = asRec(np.spec)!;
          const npNs = asRec(np.metadata)?.namespace
            ? String(asRec(np.metadata)?.namespace)
            : policyNs;
          const egressRules = asArr(sp.egress);
          return egressRules.some((r) =>
            k8sNetPolEgressRulePermitsDependency(r, outDep, npNs, nodeMap, nsLabelMap)
          );
        });
        if (!permittedByUnion) {
          broken.push(outDep);
        }
      }
    }

    const dedupBroken = dedupDependencies(broken);
    const brokenObserved = dedupBroken.filter((d) => d.source === 'hubble-observed');
    const disruptedRps = Number(
      brokenObserved.reduce((sum, d) => sum + d.observedRps, 0).toFixed(3)
    );

    if (dedupBroken.length > 0) {
      return {
        evaluated: true,
        status: 'DISRUPTIVE',
        disruptedRps,
        brokenDependencies: dedupBroken,
        reason:
          disruptedRps > 0
            ? `Kubernetes NetworkPolicy blocks ${dedupBroken.length} observed/declared dependency flow(s) (${disruptedRps.toFixed(1)} live RPS disrupted).`
            : `Kubernetes NetworkPolicy blocks ${dedupBroken.length} required declared service dependency flow(s).`,
      };
    }

    const requiredDirs: Array<'inbound' | 'outbound'> = [];
    if (anyGovernsIngress) requiredDirs.push('inbound');
    if (anyGovernsEgress) requiredDirs.push('outbound');
    const scopedCoverage =
      requiredDirs.length > 0
        ? checkDirectionalHubbleCoverage(
            targetWorkloadIds,
            effectiveBaseCoverage,
            hasHubble,
            requiredDirs,
            context?.telemetry
          )
        : effectiveBaseCoverage;

    if (hasHubble && scopedCoverage === 'COVERED') {
      return {
        evaluated: true,
        status: 'VERIFIED',
        disruptedRps: 0,
        brokenDependencies: [],
        reason:
          'Kubernetes NetworkPolicy verified against Hubble baseline and declared dependencies: all legitimate dependencies remain permitted (0 RPS disrupted).',
      };
    }

    return {
      evaluated: true,
      status: 'UNVERIFIED',
      disruptedRps: 0,
      brokenDependencies: [],
      reason: !hasHubble
        ? 'Hubble flow telemetry unavailable (0 Hubble events parsed); NetworkPolicy cannot be verified zero-downtime.'
        : `Target workload(s) lack complete ${requiredDirs.join('/')} Hubble coverage; NetworkPolicy availability is unverified.`,
    };
  }

  // 4. Non-YAML webhook :8443 virtual patch (`vpatch:netpol-8443:...`)
  if (cutId.includes('netpol-8443')) {
    const broken8443 = inboundToCheck.filter(
      (d) => d.port === 8443 && d.fromId !== 'kube-apiserver'
    );
    const disruptedRps = Number(
      broken8443
        .filter((d) => d.source === 'hubble-observed')
        .reduce((sum, d) => sum + d.observedRps, 0)
        .toFixed(3)
    );
    if (broken8443.length > 0) {
      return {
        evaluated: true,
        status: 'DISRUPTIVE',
        disruptedRps,
        brokenDependencies: broken8443,
        reason: `Port 8443 NetworkPolicy disrupts ${broken8443.length} non-kube-apiserver dependency flow(s) (${disruptedRps.toFixed(1)} RPS) on port 8443.`,
      };
    }
    const inboundCoverage = checkDirectionalHubbleCoverage(
      targetWorkloadIds,
      effectiveBaseCoverage,
      hasHubble,
      ['inbound'],
      context?.telemetry
    );
    if (hasHubble && inboundCoverage === 'COVERED') {
      return {
        evaluated: true,
        status: 'VERIFIED',
        disruptedRps: 0,
        brokenDependencies: [],
        reason:
          'Hubble baseline confirms 0 non-kube-apiserver traffic on port 8443; webhook isolation virtual patch verified zero-downtime.',
      };
    }
    return {
      evaluated: true,
      status: 'UNVERIFIED',
      disruptedRps: 0,
      brokenDependencies: [],
      reason:
        'Hubble inbound flow telemetry unavailable for target workload(s); port 8443 isolation virtual patch is unverified.',
    };
  }

  // 5. Generic / non-YAML L7 / NetworkPolicy / Istio mTLS cut
  const genericCoverage = checkDirectionalHubbleCoverage(
    targetWorkloadIds,
    effectiveBaseCoverage,
    hasHubble,
    ['inbound'],
    context?.telemetry
  );
  if (!hasHubble || genericCoverage !== 'COVERED') {
    return {
      evaluated: true,
      status: 'UNVERIFIED',
      disruptedRps: 0,
      brokenDependencies: [],
      reason: !hasHubble
        ? `Hubble flow telemetry unavailable (0 Hubble events parsed); ${kind} cannot be verified zero-downtime.`
        : `Target workload(s) lack complete Hubble coverage; ${kind} availability is unverified.`,
    };
  }

  return {
    evaluated: true,
    status: 'OBSERVED_SAFE',
    disruptedRps: 0,
    brokenDependencies: [],
    reason: `Hubble telemetry covers target workload(s) and confirms ${kind} disrupts 0 observed RPS.`,
  };
}

function resolveTargetWorkloadsForCut(
  graph: CompiledGraph,
  cutEdges: GraphEdge[],
  kind: RemediationKind | 'none',
  telemetry?: RuntimeTelemetrySummary
): string[] {
  const workloads = new Set<string>();

  for (const e of cutEdges) {
    if (e.from.startsWith('wl:')) workloads.add(e.from);
    if (e.to.startsWith('wl:')) workloads.add(e.to);
    if (e.to.startsWith('gate:')) {
      for (const wl of resolveGateToWorkloads(graph, e.to)) workloads.add(wl);
    }
    if (e.from.startsWith('gate:')) {
      for (const wl of resolveGateToWorkloads(graph, e.from)) workloads.add(wl);
    }
  }

  // For RBAC cuts (`remove-binding` / `narrow-role-rule`), walk backwards role <- sa <- wl
  if (kind === 'remove-binding' || kind === 'narrow-role-rule') {
    const saIds = new Set<string>();
    const roleQueue: string[] = [];
    const seenRoles = new Set<string>();

    for (const e of cutEdges) {
      if (e.from.startsWith('sa:')) saIds.add(e.from);
      if (e.to.startsWith('sa:')) saIds.add(e.to);
      if (e.from.startsWith('role:') || e.from.startsWith('clusterrole:')) {
        if (!seenRoles.has(e.from)) {
          seenRoles.add(e.from);
          roleQueue.push(e.from);
        }
      }
    }

    while (roleQueue.length > 0) {
      const roleId = roleQueue.shift()!;
      for (const e of graph.edges) {
        if (e.to !== roleId) continue;
        if (e.from.startsWith('sa:')) {
          saIds.add(e.from);
        } else if (
          (e.from.startsWith('role:') || e.from.startsWith('clusterrole:')) &&
          !seenRoles.has(e.from)
        ) {
          seenRoles.add(e.from);
          roleQueue.push(e.from);
        }
      }
    }

    for (const saId of saIds) {
      let foundExplicit = false;
      for (const e of graph.edges) {
        if (e.kind === 'USES_SERVICE_ACCOUNT' && e.to === saId && e.from.startsWith('wl:')) {
          workloads.add(e.from);
          foundExplicit = true;
        }
      }
      const saParts = saId.slice(3).split('/');
      const saNs = saParts[0];
      const saRawName = saParts[1] ?? '';
      if (!foundExplicit) {
        for (const n of graph.nodes) {
          if (
            n.label === 'Workload' &&
            n.namespace === saNs &&
            n.metadata?.serviceAccount === saRawName
          ) {
            workloads.add(n.id);
            foundExplicit = true;
          }
        }
      }
      if (!foundExplicit && telemetry) {
        const stem = saRawName.replace(/-sa$/, '');
        for (const p of Object.values(telemetry.byWorkload)) {
          const parsed = parseWorkloadIdentity(p.workloadId);
          if (parsed && parsed.ns === saNs && stem && (parsed.name === stem || parsed.name.startsWith(`${stem}-`))) {
            workloads.add(p.workloadId);
          }
        }
      }
    }
  }

  // For node isolation / upgrade, find workloads hosted on the node
  if (kind === 'isolate-node' || kind === 'upgrade-node-runtime') {
    const nodeIds = new Set<string>();
    for (const e of cutEdges) {
      if (e.from.startsWith('node:')) nodeIds.add(e.from);
      if (e.to.startsWith('node:')) nodeIds.add(e.to);
    }
    for (const e of graph.edges) {
      if (e.kind === 'NODE_TO_HOSTED_POD' && nodeIds.has(e.from) && e.to.startsWith('wl:')) {
        workloads.add(e.to);
      }
      if (nodeIds.has(e.to) && e.from.startsWith('wl:')) {
        workloads.add(e.from);
      }
    }
  }

  // For cloud IRSA/WI cuts on a ServiceAccount, map SA -> bound workloads
  if (kind === 'pin-irsa-trust') {
    for (const e of cutEdges) {
      if (e.kind === 'IRSA_ASSUME_CLOUD_ROLE' && e.from.startsWith('sa:')) {
        for (const we of graph.edges) {
          if (we.kind === 'USES_SERVICE_ACCOUNT' && we.to === e.from && we.from.startsWith('wl:')) {
            workloads.add(we.from);
          }
        }
      }
    }
  }

  return [...workloads];
}

/**
 * Computes scoped telemetry coverage bound strictly to canonical workload identity,
 * sensor (`any` | `hubble-inbound` | `hubble-outbound` | `hubble-any` | `tetragon`),
 * and target workload set.
 *
 * CRITICAL INVARIANT: An empty target workload set ALWAYS returns `'UNOBSERVED'`, NEVER `'COVERED'`!
 */
function computeWorkloadCoverage(
  workloadIds: string[],
  telemetry?: RuntimeTelemetrySummary,
  sensor: 'any' | 'hubble-inbound' | 'hubble-outbound' | 'hubble-any' | 'tetragon' = 'any'
): {
  coverage: TelemetryCoverage;
  profiles: WorkloadRuntimeProfile[];
  coveredWorkloadIds: Set<string>;
} {
  if (!hasClusterTelemetry(telemetry) || workloadIds.length === 0) {
    return { coverage: 'UNOBSERVED', profiles: [], coveredWorkloadIds: new Set() };
  }

  const profiles: WorkloadRuntimeProfile[] = [];
  const coveredWorkloadIds = new Set<string>();
  const seenProfileIds = new Set<string>();

  for (const wlId of workloadIds) {
    const prof = matchWorkloadProfile(wlId, telemetry);
    let isCovered = false;

    if (sensor === 'hubble-inbound') {
      isCovered = hasHubbleCoverageForWorkload(wlId, telemetry, 'inbound');
    } else if (sensor === 'hubble-outbound') {
      isCovered = hasHubbleCoverageForWorkload(wlId, telemetry, 'outbound');
    } else if (sensor === 'hubble-any') {
      isCovered = hasHubbleCoverageForWorkload(wlId, telemetry, 'any');
    } else if (sensor === 'tetragon') {
      isCovered = hasTetragonCoverageForWorkload(wlId, telemetry);
    } else {
      isCovered =
        hasHubbleCoverageForWorkload(wlId, telemetry, 'any') ||
        hasTetragonCoverageForWorkload(wlId, telemetry);
    }

    if (isCovered) {
      coveredWorkloadIds.add(wlId);
      if (prof && !seenProfileIds.has(prof.workloadId)) {
        seenProfileIds.add(prof.workloadId);
        profiles.push(prof);
      }
    }
  }

  if (coveredWorkloadIds.size === 0) {
    return { coverage: 'UNOBSERVED', profiles, coveredWorkloadIds };
  }
  if (coveredWorkloadIds.size === workloadIds.length) {
    return { coverage: 'COVERED', profiles, coveredWorkloadIds };
  }
  return { coverage: 'PARTIAL', profiles, coveredWorkloadIds };
}

function getEffectiveWorkloadRates(
  wlId: string,
  telemetry?: RuntimeTelemetrySummary
): {
  externalIngressRps: number;
  internalInboundRps: number;
  kubeApiRps: number;
  imdsRps: number;
  saTokenReadObserved: boolean;
} {
  const prof = matchWorkloadProfile(wlId, telemetry);
  const inboundFlows = getFlowsForWorkload(wlId, telemetry, 'inbound');
  const outboundFlows = getFlowsForWorkload(wlId, telemetry, 'outbound');

  let flowExt = 0;
  let flowInt = 0;
  for (const f of inboundFlows) {
    if (f.srcWorkloadId === 'entry:internet') flowExt += f.observedRps;
    else flowInt += f.observedRps;
  }
  let flowKubeApi = 0;
  let flowImds = 0;
  for (const f of outboundFlows) {
    const proto = inferProtocolFromFlow(f);
    if (proto === 'KUBE_API') flowKubeApi += f.observedRps;
    if (proto === 'CLOUD_API') flowImds += f.observedRps;
  }

  return {
    externalIngressRps: Math.max(prof?.externalIngressRps ?? 0, flowExt),
    internalInboundRps: Math.max(prof?.internalInboundRps ?? 0, flowInt),
    kubeApiRps: Math.max(prof?.kubeApiRps ?? 0, flowKubeApi),
    imdsRps: Math.max(getOptionalImdsRps(prof), flowImds),
    saTokenReadObserved: Boolean(prof?.saTokenReadObserved),
  };
}

function hasSurvivingServiceRoute(
  graph: CompiledGraph,
  srcId: string,
  dstId: string,
  excludedCutIds: ReadonlySet<string>,
  requiredHttpPath?: string
): boolean {
  const nodeMap = new Map<string, GraphNode>(graph.nodes.map((n) => [n.id, n]));
  const adj = new Map<string, GraphEdge[]>();

  for (const e of graph.edges) {
    if (excludedCutIds.has(e.cutId)) continue;
    if (!SERVICE_ROUTE_EDGE_KINDS.has(String(e.kind))) continue;
    // If looking for a specific declared route path, skip gates that explicitly expose different routes
    if (requiredHttpPath && e.to.startsWith('gate:')) {
      const gateNode = nodeMap.get(e.to);
      const rawPaths = gateNode?.metadata?.exposedPaths;
      if (typeof rawPaths === 'string' && rawPaths.trim()) {
        const paths = rawPaths.split(',').map((p) => p.trim()).filter(Boolean);
        const { path: reqPath } = splitMethodPath(requiredHttpPath);
        if (paths.length > 0 && !paths.some((p) => matchesHttpPathPattern(reqPath, splitMethodPath(p).path))) {
          continue;
        }
      }
    }
    let list = adj.get(e.from);
    if (!list) {
      list = [];
      adj.set(e.from, list);
    }
    list.push(e);
  }

  const visited = new Set<string>([srcId]);
  const queue: string[] = [srcId];
  while (queue.length > 0) {
    const cur = queue.shift()!;
    const outs = adj.get(cur);
    if (!outs) continue;
    for (const e of outs) {
      if (workloadIdsMatch(e.to, dstId) || e.to === dstId) return true;
      if (!visited.has(e.to)) {
        visited.add(e.to);
        queue.push(e.to);
      }
    }
  }
  return false;
}

function classifyWorkloadRolloutSafety(wlNode?: GraphNode): 'single-replica-disruptive' | 'zero-downtime-rollout' | 'unverified' {
  if (!wlNode) return 'unverified';
  const kind = wlNode.kind.toLowerCase();
  const meta = wlNode.metadata ?? {};
  const replicasRaw = meta.replicas;
  const replicas = typeof replicasRaw === 'number' ? replicasRaw : typeof replicasRaw === 'string' && /^\d+$/.test(replicasRaw) ? Number(replicasRaw) : undefined;
  const strategy = String(meta.updateStrategy ?? meta.strategy ?? '').toLowerCase();

  if (kind === 'pod' || replicas === 1 || strategy === 'recreate') {
    return 'single-replica-disruptive';
  }

  const hasPdb =
    meta.hasPdb === true ||
    meta.pdbMinAvailable !== undefined ||
    meta.pdbMaxUnavailable !== undefined;
  const maxUnavailable = meta.maxUnavailable;
  const zeroMaxUnavailable =
    maxUnavailable === 0 || maxUnavailable === '0' || maxUnavailable === '0%';
  const hasSurge =
    meta.maxSurge !== undefined &&
    meta.maxSurge !== 0 &&
    meta.maxSurge !== '0' &&
    meta.maxSurge !== '0%';
  const readinessOk = meta.hasReadinessProbe !== false;

  if (
    replicas !== undefined &&
    replicas >= 2 &&
    strategy !== 'recreate' &&
    (hasPdb || zeroMaxUnavailable || hasSurge) &&
    readinessOk
  ) {
    return 'zero-downtime-rollout';
  }

  return 'unverified';
}

interface SingleCutAvailability {
  cutId: string;
  status: AvailabilityStatus;
  telemetryCoverage: TelemetryCoverage;
  disruptedRps: number;
  affectedDependencies: ServiceDependencyEdge[];
  syntheticChannelRps: Map<string, number>;
  unsupportedPolicyFeatures: string[];
  reason: string;
}

function verifySingleCutAvailability(
  graph: CompiledGraph,
  cutId: string,
  cutEdges: GraphEdge[],
  deps: ServiceDependencyEdge[],
  telemetry?: RuntimeTelemetrySummary,
  maxDisruptedRps: number = 0,
  options?: AvailabilityVerificationOptions,
  combinedCutSet?: ReadonlySet<string>,
  additionalPolicyDocs?: Array<Record<string, unknown>>,
  orderedProposedPolicyDocs?: Array<Record<string, unknown>>
): SingleCutAvailability {
  const hasCluster = hasClusterTelemetry(telemetry);
  const hasHubble = hasHubbleTelemetry(telemetry);
  const hasTetragon = hasTetragonTelemetry(telemetry);
  const syntheticChannelRps = new Map<string, number>();

  if (cutEdges.length === 0) {
    return {
      cutId,
      status: 'UNVERIFIED',
      telemetryCoverage: 'UNOBSERVED',
      disruptedRps: 0,
      affectedDependencies: [],
      syntheticChannelRps,
      unsupportedPolicyFeatures: [],
      reason: `Cut "${cutId}" matched 0 edges in compiled graph.`,
    };
  }

  const sample = cutEdges.find((e) => e.remediable) ?? cutEdges[0];
  const kind = sample.remediationKind;
  const targetWlIds = resolveTargetWorkloadsForCut(graph, cutEdges, kind, telemetry);
  const targetWlSet = new Set<string>(targetWlIds);
  const { coverage } = computeWorkloadCoverage(targetWlIds, telemetry, 'any');
  const nodeMap = new Map<string, GraphNode>(graph.nodes.map((n) => [n.id, n]));
  const activeCutSet = combinedCutSet ?? new Set<string>([cutId]);

  // 1. L7 / NetworkPolicy / Mesh policies
  if (L7_OR_NETPOL_KINDS.has(kind)) {
    const existingPolicyDocs = extractPolicyDocs(
      ALL_POLICY_KINDS,
      options?.existingNetworkPolicies,
      options?.existingPolicyDocs,
      options?.manifestInputs,
      graph
    );
    const { coverage: hubbleAnyCoverage } = computeWorkloadCoverage(
      targetWlIds,
      telemetry,
      'hubble-any'
    );
    const policyEval = evaluatePolicyPatchAgainstFlows(
      sample.remediationPatch,
      cutId,
      kind as RemediationKind,
      targetWlSet,
      deps,
      hasHubble,
      hubbleAnyCoverage,
      {
        graph,
        telemetry,
        existingPolicyDocs,
        additionalPolicyDocs,
        orderedProposedPolicyDocs,
      }
    );
    const status: AvailabilityStatus =
      policyEval.disruptedRps > maxDisruptedRps ? 'DISRUPTIVE' : policyEval.status;
    const effectiveCoverage: TelemetryCoverage =
      !hasHubble || targetWlIds.length === 0
        ? 'UNOBSERVED'
        : policyEval.status === 'UNVERIFIED' && (policyEval.unsupportedPolicyFeatures?.length ?? 0) === 0
          ? hubbleAnyCoverage === 'COVERED'
            ? 'PARTIAL'
            : hubbleAnyCoverage
          : hubbleAnyCoverage;
    return {
      cutId,
      status,
      telemetryCoverage: effectiveCoverage,
      disruptedRps: policyEval.disruptedRps,
      affectedDependencies: policyEval.brokenDependencies,
      syntheticChannelRps,
      unsupportedPolicyFeatures: policyEval.unsupportedPolicyFeatures ?? [],
      reason: policyEval.reason,
    };
  }

  // 2. Public Ingress / LoadBalancer / VirtualService removal (`restrict-ingress`)
  if (kind === 'restrict-ingress') {
    const { coverage: inboundHubbleCov } = computeWorkloadCoverage(
      targetWlIds,
      telemetry,
      'hubble-inbound'
    );

    const severedWorkloads: string[] = [];
    const redundantPreservedWorkloads: string[] = [];
    for (const wlId of targetWlIds) {
      // Check if an alternate uncut exposure route still connects entry:internet -> wlId!
      const stillConnected = hasSurvivingServiceRoute(graph, 'entry:internet', wlId, activeCutSet);
      // Also check if this cut carries explicit exclusive observedRps on its own edge
      const edgeHasDirectExclusiveRps = cutEdges.some(
        (e) =>
          (workloadIdsMatch(e.to, wlId) || e.to.startsWith('gate:')) &&
          typeof e.observedRps === 'number' &&
          e.observedRps > 0 &&
          !stillConnected
      );
      if (stillConnected && !edgeHasDirectExclusiveRps) {
        redundantPreservedWorkloads.push(wlId);
      } else {
        severedWorkloads.push(wlId);
      }
    }

    // Check if any declared path on the removed gate is NOT served by surviving routes
    const severedDeclaredPaths: ServiceDependencyEdge[] = [];
    for (const wlId of redundantPreservedWorkloads) {
      const declaredPaths = deps.filter(
        (d) =>
          effectiveRequirement(d) === 'required' &&
          d.fromId === 'entry:internet' &&
          workloadIdsMatch(d.toId, wlId) &&
          Boolean(d.httpPath) &&
          d.httpPath !== '/*' &&
          d.httpPath !== '*'
      );
      for (const dp of declaredPaths) {
        if (!hasSurvivingServiceRoute(graph, 'entry:internet', wlId, activeCutSet, dp.httpPath)) {
          severedDeclaredPaths.push(dp);
        }
      }
    }

    if (severedWorkloads.length === 0 && severedDeclaredPaths.length === 0 && redundantPreservedWorkloads.length > 0) {
      if (hasHubble && inboundHubbleCov === 'COVERED') {
        return {
          cutId,
          status: 'OBSERVED_SAFE',
          telemetryCoverage: 'COVERED',
          disruptedRps: 0,
          affectedDependencies: [],
          syntheticChannelRps,
          unsupportedPolicyFeatures: [],
          reason: `Redundant ingress route remains active for ${redundantPreservedWorkloads.length} workload(s) after removing ${cutId}.`,
        };
      }
      return {
        cutId,
        status: 'UNVERIFIED',
        telemetryCoverage: inboundHubbleCov,
        disruptedRps: 0,
        affectedDependencies: [],
        syntheticChannelRps,
        unsupportedPolicyFeatures: [],
        reason: `Redundant ingress route remains active for ${cutId}, but target workload(s) lack complete inbound Hubble coverage.`,
      };
    }

    const severedSet = new Set(severedWorkloads);
    let disruptedRps = 0;
    for (const wlId of severedWorkloads) {
      const extRps = getEffectiveWorkloadRates(wlId, telemetry).externalIngressRps;
      if (extRps > 0) {
        disruptedRps += extRps;
        syntheticChannelRps.set(`${wlId}|external`, extRps);
      }
    }
    if (disruptedRps === 0 && severedWorkloads.length > 0) {
      for (const e of cutEdges) {
        if (typeof e.observedRps === 'number' && e.observedRps > 0) {
          disruptedRps += e.observedRps;
          const wlTarget = severedWorkloads[0];
          syntheticChannelRps.set(
            `${wlTarget}|external`,
            Math.max(syntheticChannelRps.get(`${wlTarget}|external`) ?? 0, e.observedRps)
          );
        }
      }
    }
    disruptedRps = Number(disruptedRps.toFixed(3));

    const externalDeps = dedupDependencies([
      ...deps.filter((d) => d.fromId === 'entry:internet' && depMatchesTargetSet(d.toId, severedSet)),
      ...severedDeclaredPaths,
    ]);
    const observedExternalDeps = externalDeps.filter(
      (d) => d.source === 'hubble-observed' && d.observedRps > 0
    );
    const declaredExternalDeps = externalDeps.filter(
      (d) => effectiveRequirement(d) === 'required'
    );

    if (disruptedRps > 0 || observedExternalDeps.length > 0) {
      return {
        cutId,
        status: 'DISRUPTIVE',
        telemetryCoverage: hasHubble ? inboundHubbleCov : 'UNOBSERVED',
        disruptedRps,
        affectedDependencies: externalDeps,
        syntheticChannelRps,
        unsupportedPolicyFeatures: [],
        reason: `Removing public ingress (${cutId}) disrupts ${disruptedRps.toFixed(1)} live external RPS across ${externalDeps.length} external service dependency edge(s).`,
      };
    }

    if (declaredExternalDeps.length > 0) {
      // Quiet declared dependencies (0 observed RPS) are STILL required dependencies:
      // severing ANY required declared external route is ALWAYS DISRUPTIVE!
      return {
        cutId,
        status: 'DISRUPTIVE',
        telemetryCoverage: hasHubble ? inboundHubbleCov : 'UNOBSERVED',
        disruptedRps: 0,
        affectedDependencies: declaredExternalDeps,
        syntheticChannelRps,
        unsupportedPolicyFeatures: [],
        reason: `Removing declared public ingress (${cutId}) severs ${declaredExternalDeps.length} required declared external service dependency edge(s).`,
      };
    }

    if (hasHubble && inboundHubbleCov === 'COVERED') {
      return {
        cutId,
        status: 'OBSERVED_SAFE',
        telemetryCoverage: 'COVERED',
        disruptedRps: 0,
        affectedDependencies: [],
        syntheticChannelRps,
        unsupportedPolicyFeatures: [],
        reason: `Hubble telemetry covers target workload(s) and observed 0 external ingress RPS for ${cutId}.`,
      };
    }

    return {
      cutId,
      status: 'UNVERIFIED',
      telemetryCoverage: hasHubble ? inboundHubbleCov : 'UNOBSERVED',
      disruptedRps: 0,
      affectedDependencies: [],
      syntheticChannelRps,
      unsupportedPolicyFeatures: [],
      reason: `No Hubble external-ingress telemetry covering target workload(s) for ${cutId}.`,
    };
  }

  // 3. Disable ServiceAccount token automount (`disable-automount`)
  if (kind === 'disable-automount') {
    let apiRps = 0;
    let tokenRead = false;
    let explicitKubeApiDeclared = false;
    for (const wlId of targetWlIds) {
      const rates = getEffectiveWorkloadRates(wlId, telemetry);
      apiRps += rates.kubeApiRps;
      if (rates.saTokenReadObserved) tokenRead = true;
      const wlNode = nodeMap.get(wlId);
      if (
        wlNode?.metadata?.requiresKubeApi === true ||
        wlNode?.metadata?.declaredKubeApi === true ||
        wlNode?.metadata?.saTokenRequired === true
      ) {
        explicitKubeApiDeclared = true;
      }
      if (rates.saTokenReadObserved || rates.kubeApiRps > 0) {
        syntheticChannelRps.set(`${wlId}|kube-api`, Math.max(10, rates.kubeApiRps));
      }
    }

    const kubeApiDeps = deps.filter(
      (d) => d.protocol === 'KUBE_API' && depMatchesTargetSet(d.fromId, targetWlSet)
    );

    if (tokenRead || apiRps > 0) {
      const disruptedRps = Number(Math.max(10, apiRps).toFixed(3));
      const observedKubeDeps = kubeApiDeps.filter(
        (d) => d.source === 'hubble-observed' || d.source === 'tetragon-observed'
      );
      return {
        cutId,
        status: 'DISRUPTIVE',
        telemetryCoverage: hasCluster ? coverage : 'UNOBSERVED',
        disruptedRps,
        affectedDependencies: observedKubeDeps.length > 0 ? observedKubeDeps : kubeApiDeps,
        syntheticChannelRps,
        unsupportedPolicyFeatures: [],
        reason: `Tetragon/Hubble observed active SA token / kube-apiserver dependency (${apiRps.toFixed(1)} RPS, tokenRead=${tokenRead}).`,
      };
    }

    const requiredKubeApiDeps = kubeApiDeps.filter((d) => effectiveRequirement(d) === 'required');
    if (explicitKubeApiDeclared || requiredKubeApiDeps.length > 0) {
      return {
        cutId,
        status: 'DISRUPTIVE',
        telemetryCoverage: hasCluster ? coverage : 'UNOBSERVED',
        disruptedRps: 0,
        affectedDependencies: requiredKubeApiDeps.length > 0 ? requiredKubeApiDeps : kubeApiDeps,
        syntheticChannelRps,
        unsupportedPolicyFeatures: [],
        reason: `Workload explicitly declares required kube-apiserver SA token dependency.`,
      };
    }

    const { coverage: tetCov } = computeWorkloadCoverage(targetWlIds, telemetry, 'tetragon');
    const { coverage: outHubbleCov } = computeWorkloadCoverage(targetWlIds, telemetry, 'hubble-outbound');
    const saCoverage: TelemetryCoverage =
      tetCov === 'COVERED'
        ? 'COVERED'
        : outHubbleCov === 'COVERED'
          ? 'COVERED'
          : tetCov === 'PARTIAL' || outHubbleCov === 'PARTIAL'
            ? 'PARTIAL'
            : 'UNOBSERVED';

    if (targetWlIds.length > 0 && saCoverage === 'COVERED') {
      return {
        cutId,
        status: 'OBSERVED_SAFE',
        telemetryCoverage: 'COVERED',
        disruptedRps: 0,
        affectedDependencies: [],
        syntheticChannelRps,
        unsupportedPolicyFeatures: [],
        reason: hasTetragon
          ? `Tetragon proved 0 SA token reads and Hubble proved 0 kube-apiserver calls for ${cutId} (observed-safe).`
          : `Outbound Hubble telemetry covers target workload(s) and observed 0 kube-apiserver calls for ${cutId}.`,
      };
    }

    return {
      cutId,
      status: 'UNVERIFIED',
      telemetryCoverage: saCoverage,
      disruptedRps: 0,
      affectedDependencies: [],
      syntheticChannelRps,
      unsupportedPolicyFeatures: [],
      reason: `No Tetragon / outbound Hubble telemetry covering target workload(s); SA token dependency for ${cutId} is unverified.`,
    };
  }

  // 4. RBAC cuts (`remove-binding` / `narrow-role-rule`)
  if (kind === 'remove-binding' || kind === 'narrow-role-rule') {
    let apiRps = 0;
    for (const wlId of targetWlIds) {
      const rps = getEffectiveWorkloadRates(wlId, telemetry).kubeApiRps;
      apiRps += rps;
      if (rps > 0) syntheticChannelRps.set(`${wlId}|kube-api`, rps);
    }
    apiRps = Number(apiRps.toFixed(3));

    const kubeApiDeps = deps.filter(
      (d) => d.protocol === 'KUBE_API' && depMatchesTargetSet(d.fromId, targetWlSet)
    );

    if (apiRps > 0) {
      return {
        cutId,
        status: 'DISRUPTIVE',
        telemetryCoverage: hasCluster ? coverage : 'UNOBSERVED',
        disruptedRps: apiRps,
        affectedDependencies: kubeApiDeps.filter((d) => d.observedRps > 0 || d.source === 'hubble-observed'),
        syntheticChannelRps,
        unsupportedPolicyFeatures: [],
        reason: `RBAC cut (${cutId}) affects workload(s) with ${apiRps.toFixed(1)} observed kube-apiserver RPS.`,
      };
    }

    const requiredRbacKubeDeps = kubeApiDeps.filter((d) => effectiveRequirement(d) === 'required');
    if (requiredRbacKubeDeps.length > 0) {
      return {
        cutId,
        status: 'DISRUPTIVE',
        telemetryCoverage: hasCluster ? coverage : 'UNOBSERVED',
        disruptedRps: 0,
        affectedDependencies: requiredRbacKubeDeps,
        syntheticChannelRps,
        unsupportedPolicyFeatures: [],
        reason: `RBAC cut (${cutId}) affects workload(s) with ${requiredRbacKubeDeps.length} required declared kube-apiserver dependency edge(s).`,
      };
    }

    if (!hasCluster || targetWlIds.length === 0 || coverage !== 'COVERED') {
      return {
        cutId,
        status: 'UNVERIFIED',
        telemetryCoverage: targetWlIds.length === 0 ? 'UNOBSERVED' : coverage,
        disruptedRps: 0,
        affectedDependencies: [],
        syntheticChannelRps,
        unsupportedPolicyFeatures: [],
        reason:
          targetWlIds.length === 0
            ? `RBAC cut (${cutId}) has no resolved target workload with telemetry coverage; availability is unverified.`
            : `Bound workload(s) for ${cutId} lack complete telemetry coverage (${coverage}).`,
      };
    }

    return {
      cutId,
      status: 'OBSERVED_SAFE',
      telemetryCoverage: 'COVERED',
      disruptedRps: 0,
      affectedDependencies: [],
      syntheticChannelRps,
      unsupportedPolicyFeatures: [],
      reason: `0 observed kube-apiserver RPS across all ${targetWlIds.length} covered bound workload(s) for ${cutId}.`,
    };
  }

  // 5. Node drain / runtime upgrade (`isolate-node` / `upgrade-node-runtime`)
  if (kind === 'isolate-node' || kind === 'upgrade-node-runtime') {
    let rps = 0;
    for (const wlId of targetWlIds) {
      const rates = getEffectiveWorkloadRates(wlId, telemetry);
      const wlRps = rates.externalIngressRps + rates.internalInboundRps;
      rps += wlRps;
      if (wlRps > 0) syntheticChannelRps.set(`${wlId}|inbound`, wlRps);
    }
    rps = Number(rps.toFixed(3));

    const liveInboundDeps = deps.filter(
      (d) =>
        d.source === 'hubble-observed' &&
        d.observedRps > 0 &&
        depMatchesTargetSet(d.toId, targetWlSet)
    );

    if (rps > 0) {
      return {
        cutId,
        status: 'DISRUPTIVE',
        telemetryCoverage: hasCluster ? coverage : 'UNOBSERVED',
        disruptedRps: rps,
        affectedDependencies: liveInboundDeps,
        syntheticChannelRps,
        unsupportedPolicyFeatures: [],
        reason: `Node isolation / runtime upgrade (${cutId}) disrupts ${rps.toFixed(1)} live RPS across hosted workload(s).`,
      };
    }

    if (!hasCluster || targetWlIds.length === 0 || coverage !== 'COVERED') {
      return {
        cutId,
        status: 'UNVERIFIED',
        telemetryCoverage: targetWlIds.length === 0 ? 'UNOBSERVED' : coverage,
        disruptedRps: 0,
        affectedDependencies: [],
        syntheticChannelRps,
        unsupportedPolicyFeatures: [],
        reason: `No complete Hubble/Tetragon telemetry covering hosted workload(s); node cut (${cutId}) is unverified.`,
      };
    }

    return {
      cutId,
      status: 'OBSERVED_SAFE',
      telemetryCoverage: 'COVERED',
      disruptedRps: 0,
      affectedDependencies: [],
      syntheticChannelRps,
      unsupportedPolicyFeatures: [],
      reason: `Hubble telemetry observed 0 live RPS on hosted workload(s) for ${cutId}.`,
    };
  }

  // 6. Rolling restart cuts (`harden-workload`, `enforce-runtime-mac`, `enforce-psa`, `upgrade-package`, `upgrade-base-image`, `code-refactor-vuln-call`)
  // NEVER blindly guess a fixed 5% traffic loss without rollout/replica/PDB metadata!
  if (ROLLING_RESTART_KINDS.has(kind)) {
    const { coverage: inboundHubbleCov } = computeWorkloadCoverage(
      targetWlIds,
      telemetry,
      'hubble-inbound'
    );
    let totalWlRps = 0;
    let singleReplicaDisruptedRps = 0;
    let anySingleReplicaDisruptive = false;
    let anyUnverifiedRollout = false;

    for (const wlId of targetWlIds) {
      const rates = getEffectiveWorkloadRates(wlId, telemetry);
      const wlRps = rates.externalIngressRps + rates.internalInboundRps;
      totalWlRps += wlRps;

      if (wlRps > 0) {
        const rolloutClass = classifyWorkloadRolloutSafety(nodeMap.get(wlId));
        if (rolloutClass === 'single-replica-disruptive') {
          anySingleReplicaDisruptive = true;
          singleReplicaDisruptedRps += wlRps;
          syntheticChannelRps.set(`${wlId}|inbound`, wlRps);
        } else if (rolloutClass === 'unverified') {
          anyUnverifiedRollout = true;
        }
      }
    }

    const liveInboundDeps = deps.filter(
      (d) =>
        d.source === 'hubble-observed' &&
        d.observedRps > 0 &&
        depMatchesTargetSet(d.toId, targetWlSet)
    );

    if (anySingleReplicaDisruptive) {
      return {
        cutId,
        status: 'DISRUPTIVE',
        telemetryCoverage: hasHubble ? inboundHubbleCov : 'UNOBSERVED',
        disruptedRps: Number(singleReplicaDisruptedRps.toFixed(3)),
        affectedDependencies: liveInboundDeps,
        syntheticChannelRps,
        unsupportedPolicyFeatures: [],
        reason: `Restart cut (${cutId}) restarts single-replica / Recreate / bare Pod workload(s) serving ${singleReplicaDisruptedRps.toFixed(1)} live RPS.`,
      };
    }

    if (totalWlRps > 0 && anyUnverifiedRollout) {
      return {
        cutId,
        status: 'UNVERIFIED',
        telemetryCoverage: hasHubble ? inboundHubbleCov : 'UNOBSERVED',
        disruptedRps: 0,
        affectedDependencies: [],
        syntheticChannelRps,
        unsupportedPolicyFeatures: ['workload.rolloutMetadataMissing'],
        reason: `Restart cut (${cutId}) on live workload (${totalWlRps.toFixed(1)} observed RPS) lacks multi-replica / maxSurge / PDB / readinessProbe evidence; availability is UNVERIFIED.`,
      };
    }

    if (totalWlRps > 0) {
      // Every live target workload has explicit multi-replica + surge/PDB zero-downtime rollout metadata
      return {
        cutId,
        status: 'OBSERVED_SAFE',
        telemetryCoverage: hasHubble ? inboundHubbleCov : 'COVERED',
        disruptedRps: 0,
        affectedDependencies: [],
        syntheticChannelRps,
        unsupportedPolicyFeatures: [],
        reason: `Restart cut (${cutId}) backed by multi-replica rolling surge / PDB metadata across live workload(s) (${totalWlRps.toFixed(1)} RPS preserved).`,
      };
    }

    if (!hasHubble || targetWlIds.length === 0 || inboundHubbleCov !== 'COVERED') {
      return {
        cutId,
        status: 'UNVERIFIED',
        telemetryCoverage: targetWlIds.length === 0 ? 'UNOBSERVED' : inboundHubbleCov,
        disruptedRps: 0,
        affectedDependencies: [],
        syntheticChannelRps,
        unsupportedPolicyFeatures: [],
        reason: `Rolling pod restart (${cutId}) availability is UNVERIFIED: target workload(s) lack complete inbound Hubble telemetry coverage.`,
      };
    }

    return {
      cutId,
      status: 'OBSERVED_SAFE',
      telemetryCoverage: 'COVERED',
      disruptedRps: 0,
      affectedDependencies: [],
      syntheticChannelRps,
      unsupportedPolicyFeatures: [],
      reason: `Hubble telemetry covers target workload(s) and observed 0 live inbound RPS for rolling restart (${cutId}).`,
    };
  }

  // 7. Control-plane / Cloud IAM / IdP / CI-CD / GitOps cuts
  if (CONTROL_PLANE_KINDS.has(kind)) {
    const isDirectIrsaRemoval = cutEdges.some((e) => e.kind === 'IRSA_ASSUME_CLOUD_ROLE');
    if (isDirectIrsaRemoval) {
      const cloudDeps = deps.filter(
        (d) =>
          d.protocol === 'CLOUD_API' &&
          (depMatchesTargetSet(d.fromId, targetWlSet) ||
            cutEdges.some((e) => e.from === d.fromId && e.to === d.toId))
      );
      let imdsRps = 0;
      for (const wlId of targetWlIds) {
        const r = getEffectiveWorkloadRates(wlId, telemetry).imdsRps;
        imdsRps += r;
        if (r > 0) syntheticChannelRps.set(`${wlId}|imds`, r);
      }
      if (imdsRps > 0) {
        return {
          cutId,
          status: 'DISRUPTIVE',
          telemetryCoverage: hasCluster ? coverage : 'UNOBSERVED',
          disruptedRps: Number(imdsRps.toFixed(3)),
          affectedDependencies: cloudDeps,
          syntheticChannelRps,
          unsupportedPolicyFeatures: [],
          reason: `Removing cloud workload identity (${cutId}) disrupts ${imdsRps.toFixed(1)} observed cloud/IMDS RPS.`,
        };
      }
      if (cloudDeps.length > 0 && targetWlIds.length > 0) {
        // Check if an alternate uncut IRSA route survives
        const anySevered = cloudDeps.some(
          (cd) => !hasSurvivingServiceRoute(graph, cd.fromId, cd.toId, activeCutSet)
        );
        if (anySevered) {
          return {
            cutId,
            status: 'DISRUPTIVE',
            telemetryCoverage: hasCluster ? coverage : 'UNOBSERVED',
            disruptedRps: 0,
            affectedDependencies: cloudDeps,
            syntheticChannelRps,
            unsupportedPolicyFeatures: [],
            reason: `Removing declared workload cloud identity (${cutId}) severs ${cloudDeps.length} required declared CLOUD_API dependency edge(s).`,
          };
        }
      }
    }

    // CRITICAL: Unrelated workload B telemetry NEVER marks workload A or untargeted cut VERIFIED/COVERED!
    if (!hasCluster || targetWlIds.length === 0 || coverage !== 'COVERED') {
      return {
        cutId,
        status: 'UNVERIFIED',
        telemetryCoverage: targetWlIds.length === 0 ? 'UNOBSERVED' : coverage,
        disruptedRps: 0,
        affectedDependencies: [],
        syntheticChannelRps,
        unsupportedPolicyFeatures: [],
        reason:
          targetWlIds.length === 0
            ? `Control-plane / IAM / CI-CD cut (${cutId}) has empty target workload telemetry scope; availability is unverified.`
            : `Target workload(s) for ${cutId} lack complete telemetry coverage (${coverage}).`,
      };
    }

    return {
      cutId,
      status: 'VERIFIED',
      telemetryCoverage: 'COVERED',
      disruptedRps: 0,
      affectedDependencies: [],
      syntheticChannelRps,
      unsupportedPolicyFeatures: [],
      reason: `Control-plane / IAM / CI-CD cut (${cutId}) verified against G_svc and scoped target workload telemetry: 0 service dependencies affected.`,
    };
  }

  // Fallback for unknown / 'none' kinds
  return {
    cutId,
    status: 'UNVERIFIED',
    telemetryCoverage: targetWlIds.length === 0 ? 'UNOBSERVED' : coverage,
    disruptedRps: 0,
    affectedDependencies: [],
    syntheticChannelRps,
    unsupportedPolicyFeatures: [],
    reason: `Cut (${cutId}) has remediation kind "${kind}" with unverified availability semantics.`,
  };
}

function computeDeduplicatedDisruptedRps(
  affectedDependencies: ServiceDependencyEdge[],
  syntheticChannelRps: Map<string, number>
): number {
  const dedupObserved = new Map<string, number>();
  const coveredChannels = new Set<string>();

  for (const d of affectedDependencies) {
    if (d.source !== 'hubble-observed' && d.source !== 'tetragon-observed') continue;
    if (d.observedRps <= 0) continue;
    const flowKey = [
      d.fromId,
      d.toId,
      d.protocol,
      d.port ?? '',
      d.httpPath ?? '',
      d.direction ?? '',
    ].join('|');
    const prev = dedupObserved.get(flowKey) ?? 0;
    if (d.observedRps > prev) {
      dedupObserved.set(flowKey, d.observedRps);
    }
    if (d.fromId === 'entry:internet') coveredChannels.add(`${d.toId}|external`);
    if (d.protocol === 'KUBE_API') coveredChannels.add(`${d.fromId}|kube-api`);
    if (d.protocol === 'CLOUD_API') coveredChannels.add(`${d.fromId}|imds`);
    if (d.toId.startsWith('wl:')) coveredChannels.add(`${d.toId}|inbound`);
  }

  let total = 0;
  for (const rps of dedupObserved.values()) total += rps;
  for (const [channelKey, rps] of syntheticChannelRps.entries()) {
    if (!coveredChannels.has(channelKey) && rps > 0) {
      total += rps;
    }
  }
  return Number(total.toFixed(3));
}

/**
 * Counterfactually verifies whether applying `cutIds` (evaluated JOINTLY as a composed cut set!)
 * preserves all required declared and Hubble/Tetragon-observed service dependencies in G_svc,
 * returning a strict 4-valued `AvailabilityStatus`:
 * - `'VERIFIED'`: Explicit policy/dependency constraints + scoped telemetry prove 0 disrupted dependencies.
 * - `'OBSERVED_SAFE'`: Complete scoped workload telemetry observes 0 disrupted RPS and 0 broken dependencies.
 * - `'DISRUPTIVE'`: Any required declared or observed service dependency is broken (including jointly
 *   severing redundant routes!) or deduplicated `disruptedRps > maxDisruptedRps`.
 * - `'UNVERIFIED'`: Missing/incomplete scoped telemetry, empty target scope, or unsupported policy features.
 */
export function verifyCounterfactualAvailability(
  graph: CompiledGraph,
  cutIds: string[],
  telemetry?: RuntimeTelemetrySummary,
  options?: AvailabilityVerificationOptions
): AvailabilityVerificationResult {
  const uniqueCutIds = [...new Set(cutIds.filter(Boolean))];
  const maxDisruptedRps =
    options?.availabilityRequirement?.maxDisruptedRps ?? options?.maxDisruptedRps ?? 0;
  const hasCluster = hasClusterTelemetry(telemetry);

  if (uniqueCutIds.length === 0) {
    if (!hasCluster) {
      return {
        cutIds: [],
        status: 'UNVERIFIED',
        telemetryCoverage: 'UNOBSERVED',
        disruptedRps: 0,
        affectedDependencies: [],
        zeroDowntimeCertified: false,
        reason: 'No cuts provided and no Hubble/Tetragon runtime telemetry observed.',
      };
    }
    return {
      cutIds: [],
      status: 'VERIFIED',
      telemetryCoverage: 'COVERED',
      disruptedRps: 0,
      affectedDependencies: [],
      zeroDowntimeCertified: true,
      reason: 'Empty cut set preserves all declared and observed service dependencies.',
    };
  }

  const deps = buildServiceDependencyGraph(graph, telemetry);
  const edgesByCut = new Map<string, GraphEdge[]>();
  for (const e of graph.edges) {
    let list = edgesByCut.get(e.cutId);
    if (!list) {
      list = [];
      edgesByCut.set(e.cutId, list);
    }
    list.push(e);
  }

  const combinedCutSet = new Set<string>(uniqueCutIds);
  // Route-removal cuts physically remove routing/identity edges; L7/NetPol allowlist cuts filter
  // traffic via policy evaluation rather than deleting the underlying Service/Ingress/Gateway.
  const routeRemovalCutSet = new Set<string>();
  for (const cid of uniqueCutIds) {
    const cEdges = edgesByCut.get(cid) ?? [];
    const sample = cEdges.find((e) => e.remediable) ?? cEdges[0];
    if (!sample || !L7_OR_NETPOL_KINDS.has(sample.remediationKind)) {
      routeRemovalCutSet.add(cid);
    }
  }

  // Pre-parse all policy documents in the combined cut set in EXACT sequential order so multi-cut
  // policies (including sequential updates/deletes to the same (apiGroup, kind, namespace, name))
  // resolve deterministically via `applyPolicyOperations`.
  const policyDocsByCut = new Map<string, { docs: Record<string, unknown>[]; workloads: Set<string> }>();
  for (const cid of uniqueCutIds) {
    const cEdges = edgesByCut.get(cid) ?? [];
    if (cEdges.length === 0) continue;
    const sample = cEdges.find((e) => e.remediable) ?? cEdges[0];
    if (!L7_OR_NETPOL_KINDS.has(sample.remediationKind)) continue;
    const docs = tryParseYamlDocuments(sample.remediationPatch);
    if (docs.length === 0) continue;
    const wls = new Set(resolveTargetWorkloadsForCut(graph, cEdges, sample.remediationKind, telemetry));
    policyDocsByCut.set(cid, { docs, workloads: wls });
  }

  const perCut: SingleCutAvailability[] = uniqueCutIds.map((cid) => {
    const myPolicy = policyDocsByCut.get(cid);
    const companionDocs: Record<string, unknown>[] = [];
    const orderedProposedDocs: Record<string, unknown>[] = [];
    if (myPolicy && uniqueCutIds.length > 1) {
      for (const otherCid of uniqueCutIds) {
        const otherPolicy = policyDocsByCut.get(otherCid);
        if (!otherPolicy) continue;
        const sharesWorkload =
          otherCid === cid ||
          [...myPolicy.workloads].some((w) =>
            [...otherPolicy.workloads].some((ow) => workloadIdsMatch(w, ow))
          );
        if (sharesWorkload) {
          orderedProposedDocs.push(...otherPolicy.docs);
          if (otherCid !== cid) {
            companionDocs.push(...otherPolicy.docs);
          }
        }
      }
    }
    return verifySingleCutAvailability(
      graph,
      cid,
      edgesByCut.get(cid) ?? [],
      deps,
      telemetry,
      maxDisruptedRps,
      options,
      routeRemovalCutSet,
      companionDocs.length > 0 ? companionDocs : undefined,
      orderedProposedDocs.length > 0 ? orderedProposedDocs : undefined
    );
  });

  // Composed cross-cut route connectivity verification:
  // Detect ANY internal or external service dependency (including quiet 0-RPS required declared
  // routes & redundant internal routes) that was connected BEFORE the combined cut set and is
  // SEVERED after applying ALL cuts together!
  const composedSeveredDeps: ServiceDependencyEdge[] = [];
  const mergedSyntheticChannels = new Map<string, number>();
  for (const c of perCut) {
    for (const [k, v] of c.syntheticChannelRps.entries()) {
      mergedSyntheticChannels.set(k, Math.max(mergedSyntheticChannels.get(k) ?? 0, v));
    }
  }

  const emptySet = new Set<string>();
  for (const dep of deps) {
    if (effectiveRequirement(dep) === 'inferred') continue;
    if (dep.fromId === 'cluster:internal' || dep.fromId === 'mesh:cilium') continue;
    const wasConnected = hasSurvivingServiceRoute(graph, dep.fromId, dep.toId, emptySet, dep.httpPath);
    if (!wasConnected) continue;
    const stillConnected = hasSurvivingServiceRoute(graph, dep.fromId, dep.toId, routeRemovalCutSet, dep.httpPath);
    if (!stillConnected) {
      composedSeveredDeps.push(dep);
      if (dep.observedRps > 0 && dep.fromId === 'entry:internet') {
        mergedSyntheticChannels.set(
          `${dep.toId}|external`,
          Math.max(mergedSyntheticChannels.get(`${dep.toId}|external`) ?? 0, dep.observedRps)
        );
      }
    }
  }

  const affectedDependencies = dedupDependencies([
    ...perCut.flatMap((c) => c.affectedDependencies),
    ...composedSeveredDeps,
  ]);
  const hasBrokenRequiredDependency = affectedDependencies.some(
    (d) => effectiveRequirement(d) === 'required'
  );
  const disruptiveDependencies = dedupDependencies([
    ...perCut.filter((c) => c.status === 'DISRUPTIVE').flatMap((c) => c.affectedDependencies),
    ...composedSeveredDeps,
  ]);
  const disruptedRps = computeDeduplicatedDisruptedRps(
    disruptiveDependencies,
    mergedSyntheticChannels
  );

  const unsupportedPolicyFeatures = [
    ...new Set(perCut.flatMap((c) => c.unsupportedPolicyFeatures)),
  ];

  // Aggregate telemetry coverage across all cuts
  let telemetryCoverage: TelemetryCoverage;
  if (!hasCluster) {
    telemetryCoverage = 'UNOBSERVED';
  } else if (perCut.every((c) => c.telemetryCoverage === 'COVERED')) {
    telemetryCoverage = 'COVERED';
  } else if (perCut.every((c) => c.telemetryCoverage === 'UNOBSERVED')) {
    telemetryCoverage = 'UNOBSERVED';
  } else {
    telemetryCoverage = 'PARTIAL';
  }

  // Worst-case lattice: DISRUPTIVE > UNVERIFIED > OBSERVED_SAFE > VERIFIED
  // Severing ANY required declared dependency (even at 0 observed RPS!) is ALWAYS DISRUPTIVE!
  let status: AvailabilityStatus;
  if (
    perCut.some((c) => c.status === 'DISRUPTIVE') ||
    composedSeveredDeps.length > 0 ||
    hasBrokenRequiredDependency ||
    disruptedRps > maxDisruptedRps
  ) {
    status = 'DISRUPTIVE';
  } else if (perCut.some((c) => c.status === 'UNVERIFIED') || unsupportedPolicyFeatures.length > 0) {
    status = 'UNVERIFIED';
  } else if (perCut.every((c) => c.status === 'VERIFIED')) {
    status = 'VERIFIED';
  } else {
    status = 'OBSERVED_SAFE';
  }

  // CRITICAL INVARIANT: UNVERIFIED and DISRUPTIVE cuts (including 0-RPS required dependency breaks!)
  // are NEVER certified zero-downtime!
  const zeroDowntimeCertified =
    (status === 'VERIFIED' || status === 'OBSERVED_SAFE') &&
    disruptedRps === 0 &&
    !hasBrokenRequiredDependency &&
    affectedDependencies.length === 0 &&
    unsupportedPolicyFeatures.length === 0;

  let reason: string;
  if (perCut.length === 1 && composedSeveredDeps.length === 0) {
    reason = perCut[0].reason;
  } else if (status === 'DISRUPTIVE') {
    const bad = perCut.filter((c) => c.status === 'DISRUPTIVE');
    if (bad.length > 0) {
      reason = `${bad.length}/${perCut.length} cut(s) DISRUPTIVE (${disruptedRps.toFixed(1)} deduplicated disrupted RPS): ${bad.map((b) => `${b.cutId}: ${b.reason}`).join(' | ')}`;
    } else {
      reason = `Combined cut set jointly severs ${composedSeveredDeps.length} redundant service route(s) (${disruptedRps.toFixed(1)} deduplicated disrupted RPS).`;
    }
  } else if (status === 'UNVERIFIED') {
    const unv = perCut.filter((c) => c.status === 'UNVERIFIED');
    reason = `${unv.length}/${perCut.length} cut(s) UNVERIFIED (${telemetryCoverage} telemetry): ${unv.map((u) => u.cutId).join(', ')}.`;
  } else {
    reason = `All ${perCut.length} cut(s) ${status} (${telemetryCoverage} telemetry, 0 disrupted RPS, 0 broken dependencies).`;
  }

  return {
    cutIds: uniqueCutIds,
    status,
    telemetryCoverage,
    disruptedRps,
    affectedDependencies,
    zeroDowntimeCertified,
    ...(unsupportedPolicyFeatures.length > 0 ? { unsupportedPolicyFeatures } : {}),
    reason,
  };
}

/**
 * Evaluates whether a verified cut result is permitted under the caller's availability constraint.
 *
 * CRITICAL INVARIANT: Under `strictZeroDisruption: true` (or `maxDisruptedRps === 0 && excludeUnverified: true`),
 * `'UNVERIFIED'` and `'DISRUPTIVE'` cuts are ALWAYS rejected so missing telemetry can never bypass a strict
 * zero-disruption SLA.
 */
export function isCutPermittedUnderAvailabilityConstraint(
  result: AvailabilityVerificationResult,
  options?: AvailabilityVerificationOptions
): boolean {
  const maxDisruptedRps =
    options?.availabilityRequirement?.maxDisruptedRps ?? options?.maxDisruptedRps;
  const strictZero = Boolean(
    options?.strictZeroDisruption || options?.availabilityRequirement?.strictZeroDisruption
  );
  const excludeUnverified = Boolean(strictZero || options?.excludeUnverified);

  if (strictZero) {
    const ceiling = maxDisruptedRps ?? 0;
    return (
      (result.status === 'VERIFIED' || result.status === 'OBSERVED_SAFE') &&
      result.zeroDowntimeCertified &&
      result.disruptedRps <= ceiling &&
      result.affectedDependencies.length === 0
    );
  }

  if (result.status === 'UNVERIFIED') {
    if (excludeUnverified) return false;
    if (typeof maxDisruptedRps === 'number') {
      return result.disruptedRps <= maxDisruptedRps;
    }
    return true;
  }

  if (result.status === 'DISRUPTIVE') {
    if (typeof maxDisruptedRps === 'number' && maxDisruptedRps > 0) {
      return result.disruptedRps <= maxDisruptedRps;
    }
    return false;
  }

  // VERIFIED or OBSERVED_SAFE
  if (typeof maxDisruptedRps === 'number') {
    return result.disruptedRps <= maxDisruptedRps;
  }
  return result.disruptedRps === 0;
}

/**
 * Computes total cluster live measured RPS across ALL channels represented in
 * `disruptedRpsTotal`: external ingress, internal inbound, kube-apiserver egress, and IMDS/cloud egress.
 */
export function computeTotalClusterLiveRps(telemetry?: RuntimeTelemetrySummary): number {
  if (!telemetry) return 0;
  let total = 0;

  for (const p of Object.values(telemetry.byWorkload)) {
    const imdsRps = getOptionalImdsRps(p);
    total +=
      (p.externalIngressRps || 0) +
      (p.internalInboundRps || 0) +
      (p.kubeApiRps || 0) +
      imdsRps;
  }

  // Account for any Hubble flows whose channel RPS exceeds (or isn't present in) byWorkload profiles
  if (telemetry.flows.length > 0) {
    const flowInboundByWl = new Map<string, number>();
    const flowKubeApiByWl = new Map<string, number>();
    const flowImdsByWl = new Map<string, number>();

    for (const f of telemetry.flows) {
      if (f.observedRps <= 0) continue;
      const proto = inferProtocolFromFlow(f);
      if (proto === 'KUBE_API' && f.srcWorkloadId.startsWith('wl:')) {
        flowKubeApiByWl.set(
          f.srcWorkloadId,
          (flowKubeApiByWl.get(f.srcWorkloadId) ?? 0) + f.observedRps
        );
      } else if (proto === 'CLOUD_API' && f.srcWorkloadId.startsWith('wl:')) {
        flowImdsByWl.set(
          f.srcWorkloadId,
          (flowImdsByWl.get(f.srcWorkloadId) ?? 0) + f.observedRps
        );
      } else if (f.dstWorkloadId.startsWith('wl:')) {
        flowInboundByWl.set(
          f.dstWorkloadId,
          (flowInboundByWl.get(f.dstWorkloadId) ?? 0) + f.observedRps
        );
      }
    }

    const allFlowWls = new Set<string>([
      ...flowInboundByWl.keys(),
      ...flowKubeApiByWl.keys(),
      ...flowImdsByWl.keys(),
    ]);
    for (const wlId of allFlowWls) {
      const prof = matchWorkloadProfile(wlId, telemetry);
      const profIn = (prof?.externalIngressRps ?? 0) + (prof?.internalInboundRps ?? 0);
      const profApi = prof?.kubeApiRps ?? 0;
      const profImds = getOptionalImdsRps(prof);
      total += Math.max(0, (flowInboundByWl.get(wlId) ?? 0) - profIn);
      total += Math.max(0, (flowKubeApiByWl.get(wlId) ?? 0) - profApi);
      total += Math.max(0, (flowImdsByWl.get(wlId) ?? 0) - profImds);
    }
  }

  return Number(total.toFixed(3));
}

export interface UnifiedZeroDowntimeSummaryInput {
  availabilityVerification: AvailabilityVerificationResult;
  telemetry?: RuntimeTelemetrySummary;
  selectedSteps: ReadonlyArray<{ cutId: string }>;
  unremediablePairIds?: string[];
  activeIncidentPathsPrioritized?: number;
  zeroDowntimeCutsSelected?: number;
  unverifiedCutsSelected?: number;
  disruptiveCutsSelected?: number;
}

export interface UnifiedZeroDowntimeSummary
  extends Omit<ZeroDowntimePlanSummary, 'liveRpsPreservedPct'> {
  liveRpsPreservedPct: number | null;
  observedSubsetRpsPreservedPct: number | null;
  telemetryCoverage: TelemetryCoverage;
  availabilityStatus: AvailabilityStatus;
  zeroDowntimeVerified: boolean;
  declaredDependencyBreakageCount: number;
  affectedDependencies: ServiceDependencyEdge[];
  reason: string;
  unverifiedCutsSelected: number;
  disruptiveCutsSelected: number;
}

/**
 * Unified authoritative Zero-Downtime Plan Summary builder backed by full counterfactual
 * `AvailabilityVerificationResult`.
 *
 * CRITICAL INVARIANTS:
 * - Measured traffic preservation (`liveRpsPreservedPct`) is kept strictly separate from
 *   `declaredDependencyBreakageCount`, `availabilityStatus`, and `zeroDowntimeVerified`.
 * - Empty/infeasible plans (`selectedSteps.length === 0` with `unremediablePairIds.length > 0`)
 *   NEVER report `availabilityStatus = 'VERIFIED'`, `zeroDowntimeVerified = true`, or `liveRpsPreservedPct = 100`.
 * - `OBSERVED_SAFE` is NEVER promoted to `zeroDowntimeVerified = true`: `zeroDowntimeVerified` is `true`
 *   ONLY when `availabilityStatus === 'VERIFIED'` AND `declaredDependencyBreakageCount === 0` AND
 *   `disruptedRpsTotal === 0` AND `unremediablePairIds.length === 0`.
 */
export function buildUnifiedZeroDowntimeSummary(
  input: UnifiedZeroDowntimeSummaryInput
): UnifiedZeroDowntimeSummary {
  const { availabilityVerification, telemetry, selectedSteps } = input;
  const uniqueUnremediable = [...new Set(input.unremediablePairIds ?? [])];
  const hasBaseline = hasClusterTelemetry(telemetry);
  const totalClusterLiveRps = computeTotalClusterLiveRps(telemetry);
  const affectedDependencies = availabilityVerification.affectedDependencies ?? [];
  const declaredDependencyBreakageCount = affectedDependencies.filter(
    (d) => effectiveRequirement(d) === 'required'
  ).length;
  const disruptedRpsTotal = Number((availabilityVerification.disruptedRps ?? 0).toFixed(3));
  const isEmptyInfeasiblePlan = selectedSteps.length === 0 && uniqueUnremediable.length > 0;
  const hasUnsupportedFeatures = (availabilityVerification.unsupportedPolicyFeatures?.length ?? 0) > 0;

  const telemetryCoverage: TelemetryCoverage = !hasBaseline
    ? 'UNOBSERVED'
    : availabilityVerification.telemetryCoverage;

  let availabilityStatus: AvailabilityStatus;
  if (isEmptyInfeasiblePlan) {
    availabilityStatus =
      availabilityVerification.status === 'DISRUPTIVE' ? 'DISRUPTIVE' : 'UNVERIFIED';
  } else if (
    declaredDependencyBreakageCount > 0 ||
    disruptedRpsTotal > 0 ||
    availabilityVerification.status === 'DISRUPTIVE'
  ) {
    availabilityStatus = 'DISRUPTIVE';
  } else if (
    !hasBaseline ||
    availabilityVerification.status === 'UNVERIFIED' ||
    hasUnsupportedFeatures
  ) {
    availabilityStatus = 'UNVERIFIED';
  } else {
    availabilityStatus = availabilityVerification.status;
  }

  const unverifiedCutsSelected =
    input.unverifiedCutsSelected ??
    (availabilityStatus === 'UNVERIFIED' ? selectedSteps.length : 0);
  const disruptiveCutsSelected =
    input.disruptiveCutsSelected ??
    (availabilityStatus === 'DISRUPTIVE' ? selectedSteps.length : 0);
  const zeroDowntimeCutsSelected =
    input.zeroDowntimeCutsSelected ??
    (availabilityStatus === 'VERIFIED' || availabilityStatus === 'OBSERVED_SAFE'
      ? selectedSteps.length
      : 0);

  const zeroDowntimeVerified =
    !isEmptyInfeasiblePlan &&
    hasBaseline &&
    availabilityStatus === 'VERIFIED' &&
    declaredDependencyBreakageCount === 0 &&
    disruptedRpsTotal === 0 &&
    uniqueUnremediable.length === 0 &&
    !hasUnsupportedFeatures;

  const observedSubsetRpsPreservedPct: number | null =
    !isEmptyInfeasiblePlan &&
    hasBaseline &&
    totalClusterLiveRps > 0 &&
    telemetryCoverage !== 'UNOBSERVED'
      ? Number(
          (
            (Math.max(0, totalClusterLiveRps - disruptedRpsTotal) / totalClusterLiveRps) *
            100
          ).toFixed(2)
        )
      : null;

  const liveRpsPreservedPct: number | null =
    isEmptyInfeasiblePlan ||
    !hasBaseline ||
    availabilityStatus === 'UNVERIFIED' ||
    unverifiedCutsSelected > 0 ||
    telemetryCoverage !== 'COVERED' ||
    totalClusterLiveRps <= 0
      ? null
      : Number(
          (
            (Math.max(0, totalClusterLiveRps - disruptedRpsTotal) / totalClusterLiveRps) *
            100
          ).toFixed(2)
        );

  const reason = isEmptyInfeasiblePlan
    ? `Remediation plan is empty while ${uniqueUnremediable.length} attack path pair(s) remain unremediated; zero-downtime remediation not achieved.`
    : !hasBaseline && availabilityStatus === 'UNVERIFIED'
      ? 'No Hubble/Tetragon runtime telemetry observed; remediation plan availability is UNVERIFIED.'
      : availabilityVerification.reason;

  return {
    totalClusterLiveRps,
    disruptedRpsTotal,
    liveRpsPreservedPct,
    observedSubsetRpsPreservedPct,
    zeroDowntimeCutsSelected,
    unverifiedCutsSelected,
    disruptiveCutsSelected,
    telemetryCoverage,
    availabilityStatus,
    zeroDowntimeVerified,
    declaredDependencyBreakageCount,
    affectedDependencies,
    reason,
    maintenanceWindowRequiredPairIds: uniqueUnremediable,
    activeIncidentPathsPrioritized: input.activeIncidentPathsPrioritized ?? 0,
  };
}
