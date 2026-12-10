import { TECHNIQUES } from '../model/techniques.js';
import type {
  AttackEdgeKind,
  CompiledGraph,
  EdgeEvidenceState,
  GraphEdge,
  GraphNode,
  MeshMtlsMode,
  RemediationKind,
  RuntimeTelemetrySummary,
  WorkloadMeshPosture,
} from '../model/types.js';
import type { ParsedDocument } from '../parser/k8sParser.js';

const INTERNET_ID = 'entry:internet';
const IMDS_CIDR_RE = /169\.254\.169\.254/;
const ISTIO_GATEWAY_SA_RE = /ingressgateway|istio-ingress|gateway/i;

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

function matchesLabelSelector(
  podLabels: Record<string, string>,
  selector?: Record<string, unknown>
): boolean {
  if (!selector || Object.keys(selector).length === 0) return true;
  const matchLabels = asRec(selector.matchLabels);
  if (matchLabels) {
    for (const [k, v] of Object.entries(matchLabels)) {
      const strippedKey = k.startsWith('k8s:') ? k.slice(4) : k;
      if (strippedKey === 'io.kubernetes.pod.namespace') continue;
      if (podLabels[strippedKey] !== String(v)) return false;
    }
  }
  const matchExprs = asArr(selector.matchExpressions);
  for (const rawExpr of matchExprs) {
    const expr = asRec(rawExpr);
    if (!expr?.key) continue;
    const key = String(expr.key).replace(/^k8s:/, '');
    const op = String(expr.operator ?? 'In');
    const vals = asStrings(expr.values);
    const actual = podLabels[key];
    if (op === 'In' && (!actual || !vals.includes(actual))) return false;
    if (op === 'NotIn' && actual && vals.includes(actual)) return false;
    if (op === 'Exists' && actual === undefined) return false;
    if (op === 'DoesNotExist' && actual !== undefined) return false;
  }
  // Handle flat key/value selectors (e.g. Service.spec.selector)
  if (!matchLabels && matchExprs.length === 0) {
    for (const [k, v] of Object.entries(selector)) {
      if (typeof v === 'string' && podLabels[k] !== v) return false;
    }
  }
  return true;
}

function extractWorkloadPodLabels(doc: ParsedDocument): Record<string, string> {
  const spec = asRec(doc.spec);
  const templateMeta =
    doc.kind === 'Pod'
      ? doc.metadata
      : doc.kind === 'CronJob'
        ? asRec(asRec(asRec(spec?.jobTemplate)?.spec)?.template)?.metadata
        : asRec(spec?.template)?.metadata;
  const metaLabels = asRec(asRec(templateMeta)?.labels) as Record<string, string> | undefined;
  return {
    ...(doc.metadata.labels ?? {}),
    ...(metaLabels ?? {}),
  };
}

function extractWorkloadPodAnnotations(doc: ParsedDocument): Record<string, string> {
  const spec = asRec(doc.spec);
  const templateMeta =
    doc.kind === 'Pod'
      ? doc.metadata
      : doc.kind === 'CronJob'
        ? asRec(asRec(asRec(spec?.jobTemplate)?.spec)?.template)?.metadata
        : asRec(spec?.template)?.metadata;
  const metaAnnos = asRec(asRec(templateMeta)?.annotations) as Record<string, string> | undefined;
  return {
    ...(doc.metadata.annotations ?? {}),
    ...(metaAnnos ?? {}),
  };
}

function extractWorkloadHostNetwork(doc: ParsedDocument): boolean {
  const spec = asRec(doc.spec);
  const podSpec =
    doc.kind === 'Pod'
      ? spec
      : doc.kind === 'CronJob'
        ? asRec(asRec(asRec(spec?.jobTemplate)?.spec)?.template)?.spec
        : asRec(spec?.template)?.spec;
  return asRec(podSpec)?.hostNetwork === true;
}

function isRuleEmptyObject(rawRule: unknown): boolean {
  const rec = asRec(rawRule);
  if (!rec) return false;
  return Object.keys(rec).length === 0;
}

function parseCiliumSpecs(doc: ParsedDocument): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  if (doc.spec && Object.keys(doc.spec).length > 0) out.push(doc.spec);
  if (Array.isArray(doc.specs)) {
    for (const s of doc.specs) {
      const sr = asRec(s);
      if (sr) out.push(sr);
    }
  }
  return out;
}

function isPublicCidr(cidr: string): boolean {
  const c = cidr.trim();
  return c === '0.0.0.0/0' || c === '::/0';
}

export interface MeshCompilationResult {
  postures: Record<string, WorkloadMeshPosture>;
  edgesAdded: number;
  edgesSuppressed: number;
  gatesCreated: number;
  warnings: string[];
}

/**
 * Compiles Istio (`PeerAuthentication`, `AuthorizationPolicy`, `Gateway` strictly guarded by
 * `apiVersion.startsWith('networking.istio.io/')` per Resolution W3-R4, `VirtualService`) and
 * Cilium (`CiliumNetworkPolicy`, `CiliumClusterwideNetworkPolicy`) policies onto a `CompiledGraph`:
 *
 * 1. Resolves Istio `Gateway` + `VirtualService` external exposure (`ISTIO_GATEWAY_EXPOSE`).
 * 2. Evaluates Istio `PeerAuthentication` inheritance (`Workload > Namespace > istio-system > PERMISSIVE`)
 *    and `AuthorizationPolicy` precedence (`CUSTOM > DENY > ALLOW`, empty `rules:[]` deny-all vs `rules:[{}]`
 *    wildcard allow-all), suppressing blocked paths (**0 FP**) and flagging `PERMISSIVE` DENY-by-principal
 *    and `hostNetwork`/port-exclusion sidecar bypasses (`ISTIO_AUTHZ_BYPASS`, `ISTIO_SIDECAR_BYPASS`).
 * 3. Evaluates Cilium `CNP`/`CCNP` (`ingressDeny`/`egressDeny` precedence over `ingress`/`egress`,
 *    `world`/`cluster`/`kube-apiserver`, `:8443` webhook isolation, `169.254.169.254/32` IMDS egress block,
 *    and L7 `toPorts[].rules.http`).
 * 4. Synthesizes Hubble-grounded zero-downtime L7 virtual-patch gates (`MESH_L7_EXPOSURE_GATE`).
 */
export function compileMeshPolicies(
  graph: CompiledGraph,
  parsedDocs: ParsedDocument[],
  telemetry?: RuntimeTelemetrySummary,
  options?: { meshRootNamespace?: string }
): MeshCompilationResult {
  const meshRootNs = options?.meshRootNamespace ?? 'istio-system';
  const warnings: string[] = [];

  // Partition relevant Istio, Cilium, Service, and Workload resources
  const peerAuthDocs: ParsedDocument[] = [];
  const authzDocs: ParsedDocument[] = [];
  const istioGateways: ParsedDocument[] = [];
  const istioVirtualServices: ParsedDocument[] = [];
  const ciliumPolicies: ParsedDocument[] = [];
  const servicesByKey = new Map<string, ParsedDocument>();
  const workloadDocsById = new Map<string, { doc: ParsedDocument; ns: string; name: string; labels: Record<string, string>; annotations: Record<string, string>; hostNetwork: boolean }>();

  for (const doc of parsedDocs) {
    const api = (doc.apiVersion ?? '').toLowerCase();
    const ns = doc.metadata.namespace || 'default';
    if (doc.kind === 'PeerAuthentication' && (api.startsWith('security.istio.io/') || !api)) {
      peerAuthDocs.push(doc);
    } else if (doc.kind === 'AuthorizationPolicy' && (api.startsWith('security.istio.io/') || !api)) {
      authzDocs.push(doc);
    } else if (doc.kind === 'Gateway' && api.startsWith('networking.istio.io/')) {
      // Resolution W3-R4: Strictly distinguish Istio Gateway from K8s Gateway API (`gateway.networking.k8s.io/v1`)
      istioGateways.push(doc);
    } else if (doc.kind === 'VirtualService' && (api.startsWith('networking.istio.io/') || !api)) {
      istioVirtualServices.push(doc);
    } else if (doc.kind === 'CiliumNetworkPolicy' || doc.kind === 'CiliumClusterwideNetworkPolicy') {
      ciliumPolicies.push(doc);
    } else if (doc.kind === 'Service') {
      servicesByKey.set(`${ns}/${doc.metadata.name}`, doc);
    } else if (
      doc.kind === 'Deployment' ||
      doc.kind === 'DaemonSet' ||
      doc.kind === 'StatefulSet' ||
      doc.kind === 'ReplicaSet' ||
      doc.kind === 'ReplicationController' ||
      doc.kind === 'Pod' ||
      doc.kind === 'Job' ||
      doc.kind === 'CronJob'
    ) {
      const wlId = `wl:${ns}/${doc.kind.toLowerCase()}/${doc.metadata.name}`;
      workloadDocsById.set(wlId, {
        doc,
        ns,
        name: doc.metadata.name,
        labels: extractWorkloadPodLabels(doc),
        annotations: extractWorkloadPodAnnotations(doc),
        hostNetwork: extractWorkloadHostNetwork(doc),
      });
    }
  }

  const hasMeshOrCilium =
    peerAuthDocs.length > 0 ||
    authzDocs.length > 0 ||
    istioGateways.length > 0 ||
    istioVirtualServices.length > 0 ||
    ciliumPolicies.length > 0;

  if (!hasMeshOrCilium) {
    return { postures: {}, edgesAdded: 0, edgesSuppressed: 0, gatesCreated: 0, warnings };
  }

  const nodeMap = new Map<string, GraphNode>(graph.nodes.map((n) => [n.id, n]));
  const existingEdgeKeys = new Set<string>(graph.edges.map((e) => `${e.from}|${e.to}|${e.kind}|${e.cutId}`));
  let edgeSeq = graph.edges.length;
  let edgesAdded = 0;
  let edgesSuppressed = 0;
  let gatesCreated = 0;

  const ensureNode = (node: GraphNode) => {
    if (!nodeMap.has(node.id)) {
      nodeMap.set(node.id, node);
      graph.nodes.push(node);
    }
  };

  const addMeshEdge = (params: {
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
    isVirtualPatch?: boolean;
    evidenceState?: EdgeEvidenceState;
  }) => {
    const key = `${params.from}|${params.to}|${params.kind}|${params.cutId}`;
    if (existingEdgeKeys.has(key)) return;
    existingEdgeKeys.add(key);
    const tech = TECHNIQUES[params.kind];
    const edge: GraphEdge = {
      id: `mesh_e_${++edgeSeq}`,
      from: params.from,
      to: params.to,
      kind: params.kind,
      layer: tech.layer,
      technique: tech.technique,
      mitreId: tech.mitreId,
      severity: tech.severity,
      weight: tech.weight,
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
      isVirtualPatch: params.isVirtualPatch,
      evidenceState: params.evidenceState ?? 'PROVEN',
    };
    graph.edges.push(edge);
    edgesAdded++;
  };

  const ensureInternetNode = (sourceFile: string, sourceLine: number) => {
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
  };

  // --- 1. Resolve Istio Gateway + VirtualService External Exposures ---
  const istioGatewayKeys = new Set<string>();
  const istioGatewayNames = new Set<string>();
  for (const gw of istioGateways) {
    const ns = gw.metadata.namespace || 'default';
    istioGatewayKeys.add(`${ns}/${gw.metadata.name}`);
    istioGatewayNames.add(gw.metadata.name);
  }

  const vsExposuresByWl = new Map<
    string,
    Array<{ vsDoc: ParsedDocument; vsRef: string; hosts: string[]; paths: string[] }>
  >();

  for (const vs of istioVirtualServices) {
    const vsNs = vs.metadata.namespace || 'default';
    const spec = asRec(vs.spec);
    if (!spec) continue;

    const gateways = asStrings(spec.gateways);
    // VirtualServices with no gateways or strictly `['mesh']` are internal mesh-only (NOT internet-exposed)
    const externalGateways = gateways.filter((g) => g !== 'mesh');
    if (externalGateways.length === 0) continue;

    // Bind if matching declared Istio Gateway OR referencing an external ingress gateway name
    const bindsExternalGateway = externalGateways.some((g) => {
      if (istioGatewayKeys.has(g) || istioGatewayKeys.has(`${vsNs}/${g}`) || istioGatewayNames.has(g)) {
        return true;
      }
      return istioGateways.length === 0; // Standalone VirtualService referencing external gateway
    });
    if (!bindsExternalGateway) continue;

    const hosts = asStrings(spec.hosts);
    const httpBlocks = asArr(spec.http);
    const paths: string[] = [];
    const targetServices = new Set<string>();

    for (const rawHttp of httpBlocks) {
      const h = asRec(rawHttp);
      if (!h) continue;
      for (const rawMatch of asArr(h.match)) {
        const uri = asRec(asRec(rawMatch)?.uri);
        if (!uri) continue;
        if (uri.exact) paths.push(String(uri.exact));
        else if (uri.prefix) paths.push(`${String(uri.prefix)}*`);
        else if (uri.regex) paths.push(String(uri.regex));
      }
      for (const rawRoute of asArr(h.route)) {
        const dest = asRec(asRec(rawRoute)?.destination);
        const host = dest?.host ? String(dest.host) : '';
        if (!host) continue;
        // Resolve K8s FQDN `<svc>.<ns>.svc.cluster.local` or short name `<svc>`
        const parts = host.split('.');
        const svcName = parts[0];
        const svcNs = parts.length >= 2 && parts[1] !== 'svc' ? parts[1] : vsNs;
        targetServices.add(`${svcNs}/${svcName}`);
      }
    }

    for (const svcKey of targetServices) {
      const [svcNs, svcName] = svcKey.split('/');
      const svcDoc = servicesByKey.get(svcKey);
      const selector = asRec(asRec(svcDoc?.spec)?.selector);

      for (const [wlId, wl] of workloadDocsById.entries()) {
        if (wl.ns !== svcNs) continue;
        const matched = selector
          ? matchesLabelSelector(wl.labels, selector)
          : wl.name === svcName || wl.name.startsWith(`${svcName}-`) || wl.labels.app === svcName;
        if (!matched) continue;
        let list = vsExposuresByWl.get(wlId);
        if (!list) {
          list = [];
          vsExposuresByWl.set(wlId, list);
        }
        list.push({
          vsDoc: vs,
          vsRef: `VirtualService/${vsNs}/${vs.metadata.name}`,
          hosts,
          paths: paths.length > 0 ? paths : ['/*'],
        });
      }
    }
  }

  // --- 2. Evaluate Effective Istio PeerAuthentication + AuthorizationPolicy & Cilium CNP/CCNP per Workload ---
  const postures: Record<string, WorkloadMeshPosture> = {};
  const externalDeniedWorkloads = new Set<string>();
  const webhook8443IsolatedWorkloads = new Set<string>();
  const imdsBlockedWorkloads = new Set<string>();
  const workloadsWithActiveIstioMesh = new Set<string>();
  const workloadsWithActiveCilium = new Set<string>();

  // Helper: resolve effective Istio PeerAuthentication mTLS mode (Workload > Namespace > meshRootNs > PERMISSIVE)
  const resolveMtlsMode = (wl: { ns: string; labels: Record<string, string> }): MeshMtlsMode => {
    let meshMode: MeshMtlsMode = 'PERMISSIVE';
    let nsMode: MeshMtlsMode | null = null;
    let wlMode: MeshMtlsMode | null = null;

    for (const pa of peerAuthDocs) {
      const paNs = pa.metadata.namespace || 'default';
      const spec = asRec(pa.spec);
      const rawMode = String(asRec(spec?.mtls)?.mode ?? 'UNSET').toUpperCase() as MeshMtlsMode;
      if (rawMode === 'UNSET') continue;
      const selector = asRec(spec?.selector);
      const hasSelector = Boolean(selector && Object.keys(selector).length > 0);

      if (!hasSelector && paNs === meshRootNs) {
        meshMode = rawMode;
      } else if (!hasSelector && paNs === wl.ns) {
        nsMode = rawMode;
      } else if (hasSelector && paNs === wl.ns && matchesLabelSelector(wl.labels, selector)) {
        wlMode = rawMode;
      }
    }

    return wlMode ?? nsMode ?? meshMode;
  };

  for (const [wlId, wl] of workloadDocsById.entries()) {
    const mtlsMode = resolveMtlsMode(wl);
    const hasSidecarExclude =
      Boolean(wl.annotations['traffic.sidecar.istio.io/excludeOutboundPorts']) ||
      Boolean(wl.annotations['traffic.sidecar.istio.io/excludeInboundPorts']) ||
      wl.annotations['sidecar.istio.io/inject'] === 'false';
    const istioSidecarBypassed =
      (peerAuthDocs.length > 0 || authzDocs.length > 0) && (wl.hostNetwork || hasSidecarExclude);

    // Collect applicable AuthorizationPolicies for this workload
    const applicableAuthz = authzDocs.filter((ap) => {
      const apNs = ap.metadata.namespace || 'default';
      const spec = asRec(ap.spec);
      const selector = asRec(spec?.selector);
      const hasSelector = Boolean(selector && Object.keys(selector).length > 0);
      if (!hasSelector && apNs === meshRootNs) return true;
      if (!hasSelector && apNs === wl.ns) return true;
      if (hasSelector && apNs === wl.ns && matchesLabelSelector(wl.labels, selector)) return true;
      return false;
    });

    if (applicableAuthz.length > 0 || peerAuthDocs.some((p) => (p.metadata.namespace || 'default') === wl.ns || (p.metadata.namespace || 'default') === meshRootNs)) {
      workloadsWithActiveIstioMesh.add(wlId);
    }

    const denyPolicies = applicableAuthz.filter(
      (p) => String(asRec(p.spec)?.action ?? 'ALLOW').toUpperCase() === 'DENY'
    );
    const allowPolicies = applicableAuthz.filter(
      (p) => String(asRec(p.spec)?.action ?? 'ALLOW').toUpperCase() === 'ALLOW'
    );

    let istioExternalDenied = false;
    let istioWebhook8443Isolated = false;
    let istioAuthzPermissiveBypass = false;
    let istioAllowAllWildcardDoc: ParsedDocument | null = null;
    let istioPermissiveDenyDoc: ParsedDocument | null = null;

    // Step 2a: Evaluate DENY policies (highest enforcement precedence after CUSTOM)
    for (const dp of denyPolicies) {
      const rules = asArr(asRec(dp.spec)?.rules);
      for (const rawRule of rules) {
        if (isRuleEmptyObject(rawRule)) {
          // DENY with empty rule `{}` blocks everything!
          istioExternalDenied = true;
          istioWebhook8443Isolated = true;
        }
        const r = asRec(rawRule);
        const froms = asArr(r?.from);
        const hasPrincipalOrNsDeny = froms.some((f) => {
          const src = asRec(asRec(f)?.source);
          return (
            asStrings(src?.principals).length > 0 ||
            asStrings(src?.namespaces).length > 0 ||
            asStrings(src?.notPrincipals).length > 0
          );
        });
        // Primary Istio Security Invariant: DENY on principals/namespaces CAN BE BYPASSED by plaintext when mTLS !== STRICT!
        if (hasPrincipalOrNsDeny && mtlsMode !== 'STRICT') {
          istioAuthzPermissiveBypass = true;
          istioPermissiveDenyDoc = dp;
        }
        // DENY matching external IP blocks 0.0.0.0/0
        const deniesWorldIp = froms.some((f) => {
          const src = asRec(asRec(f)?.source);
          return [...asStrings(src?.ipBlocks), ...asStrings(src?.remoteIpBlocks)].some(isPublicCidr);
        });
        if (deniesWorldIp && asArr(r?.to).length === 0) {
          istioExternalDenied = true;
        }
      }
    }

    // Step 2b: Evaluate ALLOW policies (if >= 1 ALLOW policy selects workload, default is DENY unless matched!)
    const istioAuthzEnforced = !istioSidecarBypassed && (denyPolicies.length > 0 || allowPolicies.length > 0);
    if (!istioExternalDenied && allowPolicies.length > 0) {
      let anyRulePermitsExternal = false;
      let anyRulePermitsCluster8443 = false;

      for (const ap of allowPolicies) {
        const rules = asArr(asRec(ap.spec)?.rules);
        // Empty `spec: {}` or `rules: []` on ALLOW = canonical Istio default-deny all!
        if (rules.length === 0) continue;

        for (const rawRule of rules) {
          if (isRuleEmptyObject(rawRule)) {
            // `action: ALLOW` with `rules: [{}]` is an allow-all wildcard!
            anyRulePermitsExternal = true;
            anyRulePermitsCluster8443 = true;
            istioAllowAllWildcardDoc = ap;
            continue;
          }
          const r = asRec(rawRule);
          const froms = asArr(r?.from);
          const tos = asArr(r?.to);

          // Determine if `from` allows untrusted external callers
          let ruleAllowsExternal = false;
          let ruleAllowsNonApiserver = false;

          if (froms.length === 0) {
            // No `from` constraint (e.g. Bookinfo `productpage-viewer` restricting only `to.operation`)
            ruleAllowsExternal = true;
            ruleAllowsNonApiserver = true;
          } else {
            for (const f of froms) {
              const src = asRec(asRec(f)?.source);
              if (!src || Object.keys(src).length === 0) {
                ruleAllowsExternal = true;
                ruleAllowsNonApiserver = true;
                continue;
              }
              const principals = asStrings(src.principals);
              const namespaces = asStrings(src.namespaces);
              const ipBlocks = [...asStrings(src.ipBlocks), ...asStrings(src.remoteIpBlocks)];
              const hasPrincipalPin = principals.length > 0 && !principals.includes('*');
              const hasNsPin = namespaces.length > 0 && !namespaces.includes('*');

              if (ipBlocks.some(isPublicCidr)) {
                ruleAllowsExternal = true;
              }
              if (principals.some((p) => p === '*' || ISTIO_GATEWAY_SA_RE.test(p))) {
                ruleAllowsExternal = true;
              }
              if (namespaces.some((n) => n === '*' || n === meshRootNs) && !hasPrincipalPin) {
                ruleAllowsExternal = true;
              }
              if (!hasPrincipalPin && !hasNsPin && ipBlocks.length === 0) {
                ruleAllowsExternal = true;
              }

              const onlyApiserver =
                principals.length > 0 &&
                principals.every((p) => p.includes('kube-apiserver'));
              if (!onlyApiserver) {
                ruleAllowsNonApiserver = true;
              }
            }
          }

          if (ruleAllowsExternal) anyRulePermitsExternal = true;

          // Check port 8443 exposure
          const covers8443 =
            tos.length === 0 ||
            tos.some((t) => {
              const op = asRec(asRec(t)?.operation);
              const ports = asStrings(op?.ports);
              return ports.length === 0 || ports.includes('8443');
            });
          if (covers8443 && ruleAllowsNonApiserver) {
            anyRulePermitsCluster8443 = true;
          }
        }
      }

      if (!istioSidecarBypassed && !anyRulePermitsExternal) {
        istioExternalDenied = true;
      }
      if (!istioSidecarBypassed && !anyRulePermitsCluster8443 && mtlsMode === 'STRICT') {
        istioWebhook8443Isolated = true;
      }
    }

    // --- Step 2c: Evaluate Cilium CNP & CCNP ---
    let ciliumIngressDefaultDeny = false;
    let ciliumWorldDenied = false;
    let ciliumWorldExplicitlyDenied = false;
    let ciliumWorldAllowed = false;
    let ciliumCluster8443Allowed = false;
    let ciliumHasAnyIngressAllow = false;
    let ciliumImdsEgressBlocked = false;
    const ciliumL7HttpRules: Array<{ method?: string; path?: string; policyRef: string }> = [];

    for (const cp of ciliumPolicies) {
      const isClusterwide = cp.kind === 'CiliumClusterwideNetworkPolicy';
      const cpNs = cp.metadata.namespace || 'default';
      if (!isClusterwide && cpNs !== wl.ns) continue;

      const policyRef = `${cp.kind}/${isClusterwide ? '' : `${cpNs}/`}${cp.metadata.name}`;
      for (const spec of parseCiliumSpecs(cp)) {
        const epSel = asRec(spec.endpointSelector);
        if (!matchesLabelSelector(wl.labels, epSel)) continue;
        workloadsWithActiveCilium.add(wlId);

        // 1. Evaluate `ingressDeny` (L3/L4 — ALWAYS overrides `ingress`!)
        for (const rawDeny of asArr(spec.ingressDeny)) {
          const d = asRec(rawDeny);
          if (!d) continue;
          const entities = asStrings(d.fromEntities);
          const cidrs = asStrings(d.fromCIDR);
          const ports = asArr(d.toPorts);
          const coversAllPorts = ports.length === 0;
          const covers8443 =
            coversAllPorts ||
            ports.some((tp) =>
              asArr(asRec(tp)?.ports).some((p) => String(asRec(p)?.port) === '8443')
            );

          if (entities.includes('world') || entities.includes('all') || cidrs.some(isPublicCidr)) {
            if (coversAllPorts) {
              ciliumWorldExplicitlyDenied = true;
            }
          }
          if ((entities.includes('cluster') || entities.includes('all')) && covers8443) {
            // Explicit cluster deny on 8443
            ciliumCluster8443Allowed = false;
          }
        }

        // 2. Evaluate `ingress` allow rules (activates default-deny ingress!)
        const ingressRules = asArr(spec.ingress);
        if (spec.ingress !== undefined) {
          ciliumIngressDefaultDeny = true;
        }
        for (const rawIng of ingressRules) {
          const ing = asRec(rawIng);
          if (!ing) continue;
          ciliumHasAnyIngressAllow = true;

          const entities = asStrings(ing.fromEntities);
          const cidrs = [
            ...asStrings(ing.fromCIDR),
            ...asArr(ing.fromCIDRSet).map((c) => String(asRec(c)?.cidr ?? '')),
          ];
          const fromEndpoints = asArr(ing.fromEndpoints);
          const toPorts = asArr(ing.toPorts);

          // Collect L7 HTTP allow rules
          for (const rawTp of toPorts) {
            const tp = asRec(rawTp);
            const httpRules = asArr(asRec(tp?.rules)?.http);
            for (const rawHr of httpRules) {
              const hr = asRec(rawHr);
              if (!hr) continue;
              ciliumL7HttpRules.push({
                method: hr.method ? String(hr.method).toUpperCase() : undefined,
                path: hr.path ? String(hr.path) : undefined,
                policyRef,
              });
            }
          }

          if (
            entities.includes('world') ||
            entities.includes('all') ||
            entities.includes('ingress') ||
            cidrs.some(isPublicCidr)
          ) {
            ciliumWorldAllowed = true;
          }

          // Check whether non-apiserver cluster pods can hit port 8443
          const covers8443 =
            toPorts.length === 0 ||
            toPorts.some((tp) =>
              asArr(asRec(tp)?.ports).some((p) => String(asRec(p)?.port) === '8443')
            );
          if (covers8443) {
            const onlyApiserverEntity =
              entities.length > 0 &&
              entities.every((e) => e === 'kube-apiserver') &&
              fromEndpoints.length === 0 &&
              cidrs.length === 0;
            const onlyApiserverEndpoints =
              fromEndpoints.length > 0 &&
              entities.length === 0 &&
              fromEndpoints.every((ep) => {
                const ml = asRec(asRec(ep)?.matchLabels);
                return Boolean(
                  ml &&
                    (ml.component === 'kube-apiserver' ||
                      ml['k8s:component'] === 'kube-apiserver' ||
                      ml.app === 'kube-apiserver')
                );
              });
            if (!onlyApiserverEntity && !onlyApiserverEndpoints) {
              ciliumCluster8443Allowed = true;
            }
          }
        }

        // 3. Evaluate `egressDeny` / `egress` for IMDS (169.254.169.254/32) blocking
        for (const rawEDeny of asArr(spec.egressDeny)) {
          const ed = asRec(rawEDeny);
          if (!ed) continue;
          const cidrs = [
            ...asStrings(ed.toCIDR),
            ...asArr(ed.toCIDRSet).map((c) => String(asRec(c)?.cidr ?? '')),
          ];
          const entities = asStrings(ed.toEntities);
          if (cidrs.some((c) => IMDS_CIDR_RE.test(c)) || entities.includes('world') || entities.includes('all')) {
            ciliumImdsEgressBlocked = true;
          }
        }
        if (spec.egress !== undefined && !ciliumImdsEgressBlocked) {
          const egressRules = asArr(spec.egress);
          const allowsImds = egressRules.some((rawE) => {
            const e = asRec(rawE);
            if (!e) return false;
            const entities = asStrings(e.toEntities);
            if (entities.includes('world') || entities.includes('all')) return true;
            const cidrs = [
              ...asStrings(e.toCIDR),
              ...asArr(e.toCIDRSet).map((c) => String(asRec(c)?.cidr ?? '')),
            ];
            return cidrs.some((c) => isPublicCidr(c) || IMDS_CIDR_RE.test(c));
          });
          if (!allowsImds) {
            ciliumImdsEgressBlocked = true;
          }
        }
      }
    }

    if (ciliumWorldExplicitlyDenied || (ciliumIngressDefaultDeny && !ciliumWorldAllowed)) {
      ciliumWorldDenied = true;
    }
    const ciliumWebhook8443Isolated =
      ciliumIngressDefaultDeny && !ciliumCluster8443Allowed && (ciliumHasAnyIngressAllow || ciliumIngressDefaultDeny);

    const exposedVss = (vsExposuresByWl.get(wlId) ?? []).map((v) => ({
      vsRef: v.vsRef,
      hosts: v.hosts,
      paths: v.paths,
    }));

    postures[wlId] = {
      workloadId: wlId,
      mtlsMode,
      istioAuthzEnforced,
      istioExternalDenied,
      istioWebhook8443Isolated,
      istioSidecarBypassed,
      istioAuthzPermissiveBypass,
      istioExposedVirtualServices: exposedVss,
      ciliumIngressDefaultDeny,
      ciliumWorldDenied,
      ciliumWebhook8443Isolated,
      ciliumL7HttpRules,
      ciliumImdsEgressBlocked,
    };

    if (istioExternalDenied || ciliumWorldDenied) {
      externalDeniedWorkloads.add(wlId);
    }
    if (istioWebhook8443Isolated || ciliumWebhook8443Isolated) {
      webhook8443IsolatedWorkloads.add(wlId);
    }
    if (ciliumImdsEgressBlocked) {
      imdsBlockedWorkloads.add(wlId);
    }

    // Emit Istio bypass edges when misconfigurations are detected!
    if (istioAllowAllWildcardDoc && !ciliumWorldDenied) {
      warnings.push(
        `Istio AuthorizationPolicy ${istioAllowAllWildcardDoc.metadata.namespace || 'default'}/${istioAllowAllWildcardDoc.metadata.name} uses allow-all rule [{}] on ${wl.ns}/${wl.name}.`
      );
      ensureInternetNode(istioAllowAllWildcardDoc.__sourceFile, istioAllowAllWildcardDoc.__sourceLine);
      addMeshEdge({
        from: INTERNET_ID,
        to: wlId,
        kind: 'ISTIO_AUTHZ_BYPASS',
        cutId: `istio-authz:${istioAllowAllWildcardDoc.metadata.namespace || 'default'}/${istioAllowAllWildcardDoc.metadata.name}`,
        remediable: true,
        remediationKind: 'apply-istio-authz',
        remediationTitle: `Replace allow-all rules:[{}] on AuthorizationPolicy/${istioAllowAllWildcardDoc.metadata.namespace || 'default'}/${istioAllowAllWildcardDoc.metadata.name}`,
        remediationSummary: `Wildcard rules:[{}] allows all unauthenticated requests to ${wl.ns}/${wl.name}. Replace with explicit SPIFFE principals and L7 paths.`,
        remediationPatch: `kubectl delete authorizationpolicy ${istioAllowAllWildcardDoc.metadata.name} -n ${istioAllowAllWildcardDoc.metadata.namespace || 'default'}`,
        reason: `AuthorizationPolicy/${istioAllowAllWildcardDoc.metadata.name} has action: ALLOW with empty rule [{}], matching all callers.`,
        sourceFile: istioAllowAllWildcardDoc.__sourceFile,
        sourceLine: istioAllowAllWildcardDoc.__sourceLine,
        resourceRef: `AuthorizationPolicy/${istioAllowAllWildcardDoc.metadata.namespace || 'default'}/${istioAllowAllWildcardDoc.metadata.name}`,
        isVirtualPatch: true,
      });
    }

    if (istioAuthzPermissiveBypass && istioPermissiveDenyDoc) {
      warnings.push(
        `Istio PeerAuthentication is ${mtlsMode} on ${wl.ns}/${wl.name}: plaintext callers bypass principal/namespace DENY in ${istioPermissiveDenyDoc.metadata.name}.`
      );
      ensureInternetNode(istioPermissiveDenyDoc.__sourceFile, istioPermissiveDenyDoc.__sourceLine);
      addMeshEdge({
        from: INTERNET_ID,
        to: wlId,
        kind: 'ISTIO_AUTHZ_BYPASS',
        cutId: `istio-mtls:${wl.ns}`,
        remediable: true,
        remediationKind: 'enforce-istio-mtls',
        remediationTitle: `Enforce PeerAuthentication mtls.mode: STRICT in namespace ${wl.ns}`,
        remediationSummary: `Under ${mtlsMode} mTLS, unauthenticated plaintext requests carry empty source.principal and bypass DENY-by-principal AuthorizationPolicies.`,
        remediationPatch: `apiVersion: security.istio.io/v1\nkind: PeerAuthentication\nmetadata:\n  name: default-strict\n  namespace: ${wl.ns}\nspec:\n  mtls:\n    mode: STRICT`,
        reason: `PeerAuthentication mode is ${mtlsMode}, allowing plaintext traffic to bypass principal-based DENY policy ${istioPermissiveDenyDoc.metadata.name}.`,
        sourceFile: istioPermissiveDenyDoc.__sourceFile,
        sourceLine: istioPermissiveDenyDoc.__sourceLine,
        resourceRef: `PeerAuthentication/${wl.ns}/default`,
        isVirtualPatch: true,
      });
    }

    if (istioSidecarBypassed) {
      ensureInternetNode(wl.doc.__sourceFile, wl.doc.__sourceLine);
      addMeshEdge({
        from: INTERNET_ID,
        to: wlId,
        kind: 'ISTIO_SIDECAR_BYPASS',
        cutId: `istio-sidecar:${wl.ns}/${wl.name}`,
        remediable: true,
        remediationKind: 'harden-workload',
        remediationTitle: `Remove hostNetwork / Istio sidecar port exclusions on ${wl.ns}/${wl.name}`,
        remediationSummary: `Workload ${wl.ns}/${wl.name} bypasses Istio Envoy sidecar mTLS and AuthorizationPolicy enforcement.`,
        remediationPatch: `# Remove hostNetwork: true and traffic.sidecar.istio.io/exclude* annotations on ${wl.doc.kind}/${wl.ns}/${wl.name}`,
        reason: `Workload ${wl.ns}/${wl.name} disables or bypasses the Istio Envoy sidecar proxy.`,
        sourceFile: wl.doc.__sourceFile,
        sourceLine: wl.doc.__sourceLine,
        resourceRef: `${wl.doc.kind}/${wl.ns}/${wl.name}`,
      });
    }

    // Wire Istio Gateway + VirtualService exposures (unless denied by Istio/Cilium policy!)
    const vss = vsExposuresByWl.get(wlId) ?? [];
    if (vss.length > 0 && !externalDeniedWorkloads.has(wlId)) {
      for (const vsItem of vss) {
        ensureInternetNode(vsItem.vsDoc.__sourceFile, vsItem.vsDoc.__sourceLine);
        const gateId = `gate:istio-vs:${vsItem.vsDoc.metadata.namespace || 'default'}/${vsItem.vsDoc.metadata.name}`;
        if (!nodeMap.has(gateId)) {
          gatesCreated++;
          ensureNode({
            id: gateId,
            label: 'ExposureGate',
            kind: 'IstioVirtualServiceGate',
            name: vsItem.vsDoc.metadata.name,
            namespace: vsItem.vsDoc.metadata.namespace || 'default',
            tierZero: false,
            isEntryPoint: false,
            internetExposed: true,
            riskScore: 80,
            summary: `Istio VirtualService ${vsItem.vsRef} exposing ${vsItem.paths.join(', ')}`,
            sourceFile: vsItem.vsDoc.__sourceFile,
            sourceLine: vsItem.vsDoc.__sourceLine,
            metadata: {
              hosts: vsItem.hosts.join(','),
              exposedPaths: vsItem.paths.join(','),
            },
          });
        }
        const wlNode = nodeMap.get(wlId);
        if (wlNode) {
          wlNode.internetExposed = true;
          wlNode.riskScore = Math.max(wlNode.riskScore, 80);
        }

        // Build Hubble-grounded L7 AuthorizationPolicy patch when runtime traffic is known!
        const observedHttp = (telemetry?.flows ?? [])
          .filter((f) => f.dstWorkloadId === wlId)
          .flatMap((f) => f.httpMethodsPaths);
        const allowMethods = [...new Set(observedHttp.map((s) => s.split(' ')[0]).filter(Boolean))];
        const allowPaths = [...new Set(observedHttp.map((s) => s.split(' ')[1]).filter(Boolean))];
        const l7Patch =
          allowPaths.length > 0
            ? `apiVersion: security.istio.io/v1\nkind: AuthorizationPolicy\nmetadata:\n  name: l7-virtual-patch-${wl.name}\n  namespace: ${wl.ns}\nspec:\n  selector:\n    matchLabels:\n      app: ${wl.labels.app ?? wl.name}\n  action: ALLOW\n  rules:\n    - to:\n        - operation:\n            methods: [${allowMethods.map((m) => `"${m}"`).join(', ')}]\n            paths: [${allowPaths.slice(0, 6).map((p) => `"${p}"`).join(', ')}]`
            : `apiVersion: security.istio.io/v1\nkind: AuthorizationPolicy\nmetadata:\n  name: l7-virtual-patch-${wl.name}\n  namespace: ${wl.ns}\nspec:\n  selector:\n    matchLabels:\n      app: ${wl.labels.app ?? wl.name}\n  action: ALLOW\n  rules: []`;

        addMeshEdge({
          from: INTERNET_ID,
          to: gateId,
          kind: 'ISTIO_GATEWAY_EXPOSE',
          cutId: `expose:istio-vs/${vsItem.vsDoc.metadata.namespace || 'default'}/${vsItem.vsDoc.metadata.name}`,
          remediable: true,
          remediationKind: 'restrict-ingress',
          remediationTitle: `Restrict public Istio Gateway exposure on ${vsItem.vsRef}`,
          remediationSummary: `Removing external Gateway binding on ${vsItem.vsRef} blocks direct internet ingress.`,
          remediationPatch: `kubectl delete virtualservice ${vsItem.vsDoc.metadata.name} -n ${vsItem.vsDoc.metadata.namespace || 'default'}`,
          reason: `${vsItem.vsRef} binds an external Istio Gateway to ${wl.ns}/${wl.name} (${vsItem.paths.join(', ')}).`,
          sourceFile: vsItem.vsDoc.__sourceFile,
          sourceLine: vsItem.vsDoc.__sourceLine,
          resourceRef: vsItem.vsRef,
        });

        addMeshEdge({
          from: gateId,
          to: wlId,
          kind: 'MESH_L7_EXPOSURE_GATE',
          cutId: `vpatch:istio-l7:${wl.ns}/${wl.name}`,
          remediable: true,
          remediationKind: 'apply-istio-authz',
          remediationTitle: `Apply zero-downtime Istio L7 AuthorizationPolicy allowlist on ${wl.ns}/${wl.name}`,
          remediationSummary: `Enforces L7 HTTP path/method allowlist matching observed traffic on ${wl.ns}/${wl.name} without disrupting legitimate ingress.`,
          remediationPatch: l7Patch,
          reason: `Workload ${wl.ns}/${wl.name} lacks a restrictive L7 Istio AuthorizationPolicy gating exposed VirtualService routes.`,
          sourceFile: vsItem.vsDoc.__sourceFile,
          sourceLine: vsItem.vsDoc.__sourceLine,
          resourceRef: `${wl.doc.kind}/${wl.ns}/${wl.name}`,
          isVirtualPatch: true,
        });
      }
    }
  }

  // --- 3. Suppress Static Exposure / Webhook / IMDS Edges Blocked by Istio or Cilium (Zero-FP Guarantee!) ---
  const beforeLen = graph.edges.length;
  graph.edges = graph.edges.filter((e) => {
    // Suppress direct internet exposure when Istio Authz or Cilium CNP/CCNP denies world traffic!
    if (e.from === INTERNET_ID && e.kind === 'EXPOSES_WORKLOAD' && externalDeniedWorkloads.has(e.to)) {
      return false;
    }
    // Suppress cluster-network :8443 admission webhook RCE when Cilium or Istio STRICT isolates port 8443!
    if (
      (e.kind === 'CVE_CLUSTER_NETWORK_RCE' || e.cutId.includes('netpol-8443')) &&
      webhook8443IsolatedWorkloads.has(e.to)
    ) {
      return false;
    }
    // Suppress IMDS credential theft when Cilium blocks 169.254.169.254/32 egress!
    if (
      (e.kind === 'CE_HOST_NETWORK_IMDS' || e.kind === 'CVE_EXPLOIT_SSRF_IMDS') &&
      imdsBlockedWorkloads.has(e.from)
    ) {
      return false;
    }
    return true;
  });
  edgesSuppressed = beforeLen - graph.edges.length;

  // Update Workload `internetExposed` flag cleanly for suppressed workloads
  const stillExposedWls = new Set<string>();
  for (const e of graph.edges) {
    if (e.from === INTERNET_ID) stillExposedWls.add(e.to);
    if (e.kind === 'MESH_L7_EXPOSURE_GATE') stillExposedWls.add(e.to);
  }
  for (const wlId of externalDeniedWorkloads) {
    if (!stillExposedWls.has(wlId)) {
      const wn = nodeMap.get(wlId);
      if (wn) wn.internetExposed = false;
    }
  }

  // --- 4. Synthesize Cilium L7 Virtual-Patch Gates for Exposed Workloads under Cilium ---
  for (const wlId of workloadsWithActiveCilium) {
    if (externalDeniedWorkloads.has(wlId)) continue;
    const directInternetEdgeIdx = graph.edges.findIndex(
      (e) => e.from === INTERNET_ID && e.to === wlId && e.kind === 'EXPOSES_WORKLOAD'
    );
    if (directInternetEdgeIdx < 0) continue;

    const wl = workloadDocsById.get(wlId);
    if (!wl) continue;
    const posture = postures[wlId];
    if (posture && posture.ciliumL7HttpRules.length > 0) continue; // Already has L7 rules

    const origEdge = graph.edges[directInternetEdgeIdx];
    const gateId = `gate:cilium-l7:${wl.ns}/${wl.name}`;
    gatesCreated++;
    ensureNode({
      id: gateId,
      label: 'ExposureGate',
      kind: 'CiliumL7Gate',
      name: `cilium-l7-${wl.name}`,
      namespace: wl.ns,
      tierZero: false,
      isEntryPoint: false,
      internetExposed: true,
      riskScore: 75,
      summary: `Cilium L7 HTTP virtual-patch gate for ${wl.ns}/${wl.name}`,
      sourceFile: origEdge.sourceFile,
      sourceLine: origEdge.sourceLine,
      metadata: { ciliumManaged: true },
    });

    // Interpose `:ExposureGate` between `entry:internet` and `wlId` so solver can pick 0-RPS L7 virtual patch over high-RPS ingress teardown!
    origEdge.to = gateId;
    const observedHttp = (telemetry?.flows ?? [])
      .filter((f) => f.dstWorkloadId === wlId)
      .flatMap((f) => f.httpMethodsPaths);
    const httpEntries =
      observedHttp.length > 0
        ? observedHttp.slice(0, 6).map((hp) => {
            const [m, p] = hp.split(' ');
            return `          - method: "${m || 'GET'}"\n            path: "^${p || '/'}$"`;
          })
        : ['          - method: "GET"\n            path: "^/healthz$"'];

    addMeshEdge({
      from: gateId,
      to: wlId,
      kind: 'MESH_L7_EXPOSURE_GATE',
      cutId: `vpatch:cilium-l7:${wl.ns}/${wl.name}`,
      remediable: true,
      remediationKind: 'apply-cilium-l7-policy',
      remediationTitle: `Apply zero-downtime Cilium L7 HTTP allowlist policy on ${wl.ns}/${wl.name}`,
      remediationSummary: `Restricts inbound HTTP traffic on ${wl.ns}/${wl.name} to Hubble-verified routes via CiliumNetworkPolicy L7 rules with 0 RPS disrupted.`,
      remediationPatch: `apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: l7-virtual-patch-${wl.name}\n  namespace: ${wl.ns}\nspec:\n  endpointSelector:\n    matchLabels:\n      app: ${wl.labels.app ?? wl.name}\n  ingress:\n    - fromEntities: ["world", "ingress"]\n      toPorts:\n        - ports:\n            - port: "8080"\n              protocol: TCP\n          rules:\n            http:\n${httpEntries.join('\n')}`,
      reason: `Exposed workload ${wl.ns}/${wl.name} lacks Cilium L7 HTTP method/path allowlists.`,
      sourceFile: origEdge.sourceFile,
      sourceLine: origEdge.sourceLine,
      resourceRef: `${wl.doc.kind}/${wl.ns}/${wl.name}`,
      isVirtualPatch: true,
    });
  }

  graph.meshPostures = postures;
  graph.warnings.push(...warnings);

  return {
    postures,
    edgesAdded,
    edgesSuppressed,
    gatesCreated,
    warnings,
  };
}
