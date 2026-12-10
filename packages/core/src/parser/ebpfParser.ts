import type {
  HubbleFlowSummary,
  RuntimeTelemetrySummary,
  WorkloadRuntimeProfile,
} from '../model/types.js';
import type { SourceInput } from './k8sParser.js';

export interface WorkloadRefHint {
  id: string;
  namespace: string;
  name: string;
  kind: string;
  labels?: Record<string, string>;
}

const PRIORITY_RANK: Record<WorkloadRuntimeProfile['maxAlertPriority'], number> = {
  NONE: 0,
  NOTICE: 1,
  WARNING: 2,
  ERROR: 3,
  CRITICAL: 4,
  ALERT: 5,
  EMERGENCY: 6,
};

const INGRESS_CONTROLLER_RE =
  /ingress[-_]?nginx|istio[-_]?ingressgateway|contour|envoy[-_]?gateway|traefik|haproxy[-_]?ingress|alb[-_]?ingress/i;

const SA_TOKEN_PATH_RE =
  /\/var\/run\/secrets\/kubernetes\.io\/serviceaccount\/token|\/run\/secrets\/kubernetes\.io\/serviceaccount\/token/i;

const SENSITIVE_FILE_RE =
  /\/var\/run\/secrets\/kubernetes\.io\/serviceaccount\/token|\/var\/run\/docker\.sock|\/run\/containerd\/containerd\.sock|\/etc\/shadow|\/etc\/kubernetes\/admin\.conf|\/proc\/1\/root/i;

const ESCAPE_BINARY_RE = /(?:^|\/)(?:nsenter|chroot|mount|unshare|insmod|modprobe|kubectl|crictl)$/i;
const ESCAPE_KPROBE_RE = /commit_creds|prepare_kernel_cred|security_bprm_check|sys_setns|__x64_sys_mount/i;

function asRec(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === 'object' && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;
}

function asArr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

function parseCiliumLabels(raw: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (Array.isArray(raw)) {
    for (const item of raw) {
      const s = String(item ?? '').trim();
      const stripped = s.startsWith('k8s:') ? s.slice(4) : s;
      const eq = stripped.indexOf('=');
      if (eq > 0) {
        out[stripped.slice(0, eq)] = stripped.slice(eq + 1);
      } else if (s) {
        out[s] = 'true';
      }
    }
  } else {
    const rec = asRec(raw);
    if (rec) {
      for (const [k, v] of Object.entries(rec)) {
        out[k] = String(v ?? '');
      }
    }
  }
  return out;
}

function stripPodSuffix(podName: string): string[] {
  const candidates: string[] = [podName];
  // Deployment: <name>-<rsHash:7-10>-<podHash:4-5>
  const mDep = /^(.+?)-[0-9a-f]{6,10}-[a-z0-9]{4,5}$/i.exec(podName);
  if (mDep) candidates.push(mDep[1]);
  // Short pod hash or DaemonSet/Job: <name>-<4-10 alnum>
  const mShort = /^(.+?)-[a-z0-9]{4,10}$/i.exec(podName);
  if (mShort) candidates.push(mShort[1]);
  // Trim trailing `-pod` suffix if present (e.g., legacy-admin-pod-1a2b -> legacy-admin-pod -> legacy-admin)
  const last = candidates[candidates.length - 1];
  if (last.endsWith('-pod')) {
    candidates.push(last.slice(0, -4));
  }
  // StatefulSet ordinal: <name>-0
  const mSts = /^(.+?)-\d+$/.exec(podName);
  if (mSts) candidates.push(mSts[1]);
  return [...new Set(candidates.filter(Boolean))];
}

const MAX_TRACKED_ROUTES = 500;

function normalizeWorkloadKind(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const s = raw.trim().toLowerCase();
  if (!s) return undefined;
  if (s === 'deploy') return 'deployment';
  if (s === 'sts') return 'statefulset';
  if (s === 'ds') return 'daemonset';
  if (s === 'rs') return 'replicaset';
  if (s === 'cj') return 'cronjob';
  if (s === 'rc') return 'replicationcontroller';
  return s;
}

function inferWorkloadKindFromPod(
  podName: string,
  labels: Record<string, string>,
  matchedName?: string
): string | undefined {
  const explicitLabel = normalizeWorkloadKind(
    labels['k8s.workload.kind'] ??
      labels['workload.kind'] ??
      labels['app.kubernetes.io/managed-by-kind']
  );
  if (explicitLabel) return explicitLabel;
  if (labels['statefulset.kubernetes.io/pod-name']) return 'statefulset';
  if (labels['batch.kubernetes.io/cronjob-name'] || labels['cronjob-name']) return 'cronjob';
  if (labels['batch.kubernetes.io/job-name'] || labels['job-name']) return 'job';
  if (labels['pod-template-hash']) return 'deployment';
  if (labels['controller-revision-hash']) return 'daemonset';
  if (podName) {
    if (/^.+-\d+$/.test(podName)) return 'statefulset';
    if (/^.+-\d{8,10}-[a-z0-9]{4,5}$/i.test(podName)) return 'cronjob';
    if (/^.+-[0-9a-f]{6,10}-[a-z0-9]{4,5}$/i.test(podName)) return 'deployment';
    if (matchedName && podName === matchedName) return 'pod';
  }
  return undefined;
}

function selectWorkloadCandidate(
  matches: WorkloadRefHint[],
  podName: string,
  labels: Record<string, string>,
  explicitKind?: string
): { outcome: 'matched'; workload: WorkloadRefHint } | { outcome: 'none' | 'ambiguous' | 'kind-mismatch' } {
  if (matches.length === 0) return { outcome: 'none' };

  if (explicitKind) {
    const kindFiltered = matches.filter((w) => normalizeWorkloadKind(w.kind) === explicitKind);
    if (kindFiltered.length === 1) return { outcome: 'matched', workload: kindFiltered[0] };
    if (kindFiltered.length > 1) return { outcome: 'ambiguous' };
    return { outcome: 'kind-mismatch' };
  }

  if (matches.length === 1) {
    return { outcome: 'matched', workload: matches[0] };
  }

  // Multiple workloads in the same namespace matched (e.g. Deployment/foo and StatefulSet/foo):
  // disambiguate using pod naming/label kind hints; NEVER silently collapse distinct kinds!
  const matchedName = matches[0].name;
  const inferred = inferWorkloadKindFromPod(podName, labels, matchedName);
  if (inferred) {
    const narrowed = matches.filter((w) => {
      const wk = normalizeWorkloadKind(w.kind);
      if (wk === inferred) return true;
      if (inferred === 'deployment' && wk === 'replicaset') return true;
      if (inferred === 'cronjob' && wk === 'job') return true;
      return false;
    });
    if (narrowed.length === 1) return { outcome: 'matched', workload: narrowed[0] };
  }

  return { outcome: 'ambiguous' };
}

/**
 * Resolves a runtime pod reference (from Hubble, Tetragon, or Falco) to a canonical
 * KubeCut workload ID (`wl:<ns>/<kind>/<name>`, `entry:internet`, `kube-apiserver`,
 * or `unresolved:<ns>/<name>` when a workload registry is supplied and no same-namespace match exists).
 */
export function resolvePodNameToWorkloadId(
  namespace: string,
  podName: string,
  labels: Record<string, string>,
  workloadHint?: string,
  workloads?: WorkloadRefHint[],
  identity?: number,
  ownerKindHint?: string
): string {
  // Reserved Cilium / Kubernetes control-plane & external entities
  if (
    identity === 2 ||
    labels['reserved:world'] === 'true' ||
    labels['reserved:ingress'] === 'true' ||
    podName === 'world' ||
    podName === 'external'
  ) {
    return 'entry:internet';
  }
  if (
    identity === 7 ||
    labels['reserved:kube-apiserver'] === 'true' ||
    podName === 'kube-apiserver' ||
    podName.startsWith('kube-apiserver-')
  ) {
    return 'kube-apiserver';
  }

  const ns = namespace || labels['io.kubernetes.pod.namespace'] || 'default';

  let parsedHintKind: string | undefined;
  let cleanWorkloadHint = workloadHint;
  if (workloadHint && workloadHint.includes('/')) {
    const segs = workloadHint.split('/').filter(Boolean);
    if (segs.length >= 2) {
      parsedHintKind = normalizeWorkloadKind(segs[segs.length - 2]);
      cleanWorkloadHint = segs[segs.length - 1];
    }
  }
  const explicitKind =
    normalizeWorkloadKind(ownerKindHint) ??
    parsedHintKind ??
    normalizeWorkloadKind(labels['k8s.workload.kind'] ?? labels['workload.kind']);

  const canonicalName =
    cleanWorkloadHint ||
    labels.app ||
    labels['app.kubernetes.io/name'] ||
    (podName ? stripPodSuffix(podName).pop()! : 'unknown');

  // Tier 1: Match strictly within the event's own namespace against compiled cluster workloads
  // NEVER fall back to searching across other namespaces!
  if (workloads && workloads.length > 0) {
    const nsWorkloads = workloads.filter((w) => w.namespace === ns);
    if (nsWorkloads.length === 0) {
      return explicitKind
        ? `unresolved:${ns}/${explicitKind}/${canonicalName}`
        : `unresolved:${ns}/${canonicalName}`;
    }

    if (cleanWorkloadHint) {
      const hintMatches = nsWorkloads.filter((w) => w.name === cleanWorkloadHint);
      const picked = selectWorkloadCandidate(hintMatches, podName, labels, explicitKind);
      if (picked.outcome === 'matched') return picked.workload.id;
      if (picked.outcome === 'kind-mismatch' || picked.outcome === 'ambiguous') {
        return explicitKind
          ? `unresolved:${ns}/${explicitKind}/${canonicalName}`
          : `unresolved:${ns}/${canonicalName}`;
      }
    }

    // Pod name match before generic app label when pod name directly identifies owner
    if (podName) {
      const stripped = stripPodSuffix(podName);
      for (const cand of stripped) {
        const nameMatches = nsWorkloads.filter((w) => w.name === cand);
        const picked = selectWorkloadCandidate(nameMatches, podName, labels, explicitKind);
        if (picked.outcome === 'matched') return picked.workload.id;
        if (picked.outcome === 'kind-mismatch' || picked.outcome === 'ambiguous') {
          return explicitKind
            ? `unresolved:${ns}/${explicitKind}/${canonicalName}`
            : `unresolved:${ns}/${canonicalName}`;
        }
      }
    }

    // Label match strictly within same namespace
    const appLabel = labels.app ?? labels['app.kubernetes.io/name'];
    if (appLabel) {
      const labelMatches = nsWorkloads.filter(
        (w) =>
          w.name === appLabel ||
          w.labels?.app === appLabel ||
          w.labels?.['app.kubernetes.io/name'] === appLabel
      );
      const picked = selectWorkloadCandidate(labelMatches, podName, labels, explicitKind);
      if (picked.outcome === 'matched') return picked.workload.id;
      if (picked.outcome === 'kind-mismatch' || picked.outcome === 'ambiguous') {
        return explicitKind
          ? `unresolved:${ns}/${explicitKind}/${canonicalName}`
          : `unresolved:${ns}/${canonicalName}`;
      }
    }

    if (podName) {
      // Longest prefix fallback strictly inside the same namespace
      let bestPrefixLen = -1;
      let prefixMatches: WorkloadRefHint[] = [];
      for (const w of nsWorkloads) {
        if (podName.startsWith(`${w.name}-`) || podName === w.name) {
          if (w.name.length > bestPrefixLen) {
            bestPrefixLen = w.name.length;
            prefixMatches = [w];
          } else if (w.name.length === bestPrefixLen) {
            prefixMatches.push(w);
          }
        }
      }
      const picked = selectWorkloadCandidate(prefixMatches, podName, labels, explicitKind);
      if (picked.outcome === 'matched') return picked.workload.id;
    }

    return explicitKind
      ? `unresolved:${ns}/${explicitKind}/${canonicalName}`
      : `unresolved:${ns}/${canonicalName}`;
  }

  // Tier 2: Standalone canonical fallback ID when no workload registry was supplied
  const resolvedKind = explicitKind ?? 'deployment';
  return `wl:${ns}/${resolvedKind}/${canonicalName}`;
}

function normalizeFalcoPriority(raw: unknown): WorkloadRuntimeProfile['maxAlertPriority'] {
  const s = String(raw ?? '').trim().toUpperCase();
  if (s === 'EMERGENCY') return 'EMERGENCY';
  if (s === 'ALERT') return 'ALERT';
  if (s === 'CRITICAL') return 'CRITICAL';
  if (s === 'ERROR') return 'ERROR';
  if (s === 'WARNING') return 'WARNING';
  if (s === 'NOTICE' || s === 'INFORMATIONAL' || s === 'DEBUG') return 'NOTICE';
  return 'NONE';
}

function maxPriority(
  a: WorkloadRuntimeProfile['maxAlertPriority'],
  b: WorkloadRuntimeProfile['maxAlertPriority']
): WorkloadRuntimeProfile['maxAlertPriority'] {
  return PRIORITY_RANK[b] > PRIORITY_RANK[a] ? b : a;
}

function extractLibraryHints(binary: string, args: string, filePath?: string): string[] {
  const hints = new Set<string>();
  const probe = `${binary} ${args} ${filePath ?? ''}`.toLowerCase();
  const baseBin = binary.split('/').pop()?.toLowerCase() ?? '';
  if (baseBin) hints.add(baseBin);

  // Extract shared-library names (e.g. libssl.so.3 -> openssl/libssl)
  const soMatches = probe.match(/lib([a-z0-9_-]+)\.so/g);
  if (soMatches) {
    for (const m of soMatches) {
      hints.add(m);
      const stem = m.replace(/^lib/, '').replace(/\.so.*$/, '');
      if (stem) hints.add(stem);
      if (stem === 'ssl' || stem === 'crypto') hints.add('openssl');
    }
  }
  if (/\bnode\b|server\.js|index\.js/.test(probe)) hints.add('node');
  if (/\bpython3?\b|\.py\b/.test(probe)) hints.add('python');
  if (/\bjava\b|\.jar\b/.test(probe)) hints.add('java');
  if (/\bnginx\b/.test(probe)) hints.add('nginx');
  if (/\bcurl\b/.test(probe)) hints.add('curl');
  return [...hints];
}

function parseJsonRecords(content: string): Record<string, unknown>[] {
  const trimmed = content.trim();
  if (!trimmed) return [];

  // Fast path: full JSON array or single JSON object
  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        return parsed.map((x) => asRec(x)).filter((x): x is Record<string, unknown> => Boolean(x));
      }
    } catch {
      // fall through to line-by-line NDJSON
    }
  }

  const out: Record<string, unknown>[] = [];
  if (trimmed.startsWith('{') && !trimmed.includes('\n')) {
    try {
      const obj = asRec(JSON.parse(trimmed));
      if (obj) out.push(obj);
      return out;
    } catch {
      return [];
    }
  }

  // Streaming NDJSON line split
  const lines = trimmed.split(/\r?\n/);
  let singleDocParsed = false;
  if (lines.length > 1 && trimmed.startsWith('{') && trimmed.endsWith('}')) {
    // Check if first line alone is valid JSON (NDJSON) vs pretty-printed multi-line single JSON
    try {
      const first = asRec(JSON.parse(lines[0].trim()));
      if (!first) {
        const full = asRec(JSON.parse(trimmed));
        if (full) {
          out.push(full);
          singleDocParsed = true;
        }
      }
    } catch {
      try {
        const full = asRec(JSON.parse(trimmed));
        if (full) {
          out.push(full);
          singleDocParsed = true;
        }
      } catch {
        // parse line by line below
      }
    }
  }
  if (singleDocParsed) return out;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || !line.startsWith('{')) continue;
    try {
      const obj = asRec(JSON.parse(line));
      if (obj) out.push(obj);
    } catch {
      // ignore malformed log line
    }
  }
  return out;
}

function isLikelyTelemetryInput(input: SourceInput): boolean {
  const fn = input.filename.toLowerCase();
  if (fn.endsWith('.yaml') || fn.endsWith('.yml') || fn.endsWith('.tf') || fn.endsWith('.md') || fn.endsWith('.csv')) {
    return false;
  }
  const head = input.content.trimStart().slice(0, 64);
  return head.startsWith('{') || head.startsWith('[');
}

function parseTimestampMs(raw: unknown): number | null {
  if (typeof raw !== 'string' || !raw) return null;
  const ms = Date.parse(raw);
  return Number.isFinite(ms) ? ms : null;
}

function extractHttpPath(rawUrl: string): string {
  if (!rawUrl) return '/';
  const schemeIdx = rawUrl.indexOf('://');
  if (schemeIdx >= 0) {
    const pathIdx = rawUrl.indexOf('/', schemeIdx + 3);
    const p = pathIdx >= 0 ? rawUrl.slice(pathIdx) : '/';
    const qIdx = p.indexOf('?');
    return qIdx >= 0 ? p.slice(0, qIdx) : p;
  }
  const qIdx = rawUrl.indexOf('?');
  return qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
}

/**
 * Pure-TS auto-detecting runtime eBPF telemetry parser unifying:
 * - **Cilium Hubble** (`flow.proto` JSON / JSONL: `verdict`, `source`/`destination`, `l4`, `l7.http`)
 * - **Cilium Tetragon** (`process_exec`, `process_kprobe`: binaries, SA-token reads, kernel escapes, loaded libs)
 * - **CNCF Falco** (`rule`, `priority`, `output_fields`: live incident alerts)
 *
 * ZERO `node:*` imports — runs identically in Node CLI and Browser WebAssembly!
 */
export function parseRuntimeTelemetry(
  inputs: SourceInput[],
  options?: { windowSeconds?: number; workloads?: WorkloadRefHint[] }
): RuntimeTelemetrySummary {
  const workloads = options?.workloads;
  let hubbleEventsParsed = 0;
  let tetragonEventsParsed = 0;
  let falcoAlertsParsed = 0;

  let minTs = Number.POSITIVE_INFINITY;
  let maxTs = Number.NEGATIVE_INFINITY;
  const trackTs = (raw: unknown) => {
    const ms = parseTimestampMs(raw);
    if (ms === null) return;
    if (ms < minTs) minTs = ms;
    if (ms > maxTs) maxTs = ms;
  };

  interface FlowAccum {
    srcWorkloadId: string;
    dstWorkloadId: string;
    dstPort: number;
    protocol: NonNullable<HubbleFlowSummary['protocol']>;
    direction: NonNullable<HubbleFlowSummary['direction']>;
    forwardedCount: number;
    droppedCount: number;
    l4FlowEventCount: number;
    httpRequestCount: number;
    httpRouteCounts: Map<string, number>;
    omittedRoutes: Set<string>;
    isExternalIngress: boolean;
  }

  interface ProfileAccum {
    workloadId: string;
    externalForwarded: number;
    internalForwarded: number;
    kubeApiForwarded: number;
    saTokenReadObserved: boolean;
    executedBinaries: Set<string>;
    accessedSensitiveFiles: Set<string>;
    runtimeLoadedLibraryHints: Set<string>;
    activeAlertCount: number;
    maxAlertPriority: WorkloadRuntimeProfile['maxAlertPriority'];
    falcoRulesTriggered: Set<string>;
    policyDroppedInboundCount: number;
  }

  const flowAccums = new Map<string, FlowAccum>();
  const profileAccums = new Map<string, ProfileAccum>();

  const ensureProfile = (wlId: string): ProfileAccum => {
    let p = profileAccums.get(wlId);
    if (!p) {
      p = {
        workloadId: wlId,
        externalForwarded: 0,
        internalForwarded: 0,
        kubeApiForwarded: 0,
        saTokenReadObserved: false,
        executedBinaries: new Set(),
        accessedSensitiveFiles: new Set(),
        runtimeLoadedLibraryHints: new Set(),
        activeAlertCount: 0,
        maxAlertPriority: 'NONE',
        falcoRulesTriggered: new Set(),
        policyDroppedInboundCount: 0,
      };
      profileAccums.set(wlId, p);
    }
    return p;
  };

  const extractHubbleWorkloadHint = (
    endpoint: Record<string, unknown>
  ): { name?: string; kind?: string } => {
    const wls = asArr(endpoint.workloads);
    for (const rawW of wls) {
      const w = asRec(rawW);
      if (w && (w.name || w.kind)) {
        return {
          name: w.name ? String(w.name) : undefined,
          kind: w.kind ? String(w.kind) : undefined,
        };
      }
    }
    return {
      name: endpoint.workload ? String(endpoint.workload) : undefined,
      kind: endpoint.workload_kind ? String(endpoint.workload_kind) : undefined,
    };
  };

  const normalizeDirection = (raw: unknown): NonNullable<HubbleFlowSummary['direction']> => {
    const d = String(raw ?? '').trim().toUpperCase();
    if (d === 'INGRESS') return 'INGRESS';
    if (d === 'EGRESS') return 'EGRESS';
    return 'UNKNOWN';
  };

  for (const inp of inputs) {
    if (!isLikelyTelemetryInput(inp)) continue;
    const records = parseJsonRecords(inp.content);

    for (const rec of records) {
      // 1. Cilium Hubble flow event (`{ flow: { verdict, source, destination, ... } }` or flat flow)
      const flowObj = asRec(rec.flow) ?? (rec.verdict && (rec.source || rec.destination) ? rec : undefined);
      if (flowObj && (flowObj.verdict !== undefined || flowObj.source !== undefined)) {
        hubbleEventsParsed++;
        trackTs(flowObj.time ?? rec.time);

        const verdict = String(flowObj.verdict ?? 'FORWARDED').toUpperCase();
        const direction = normalizeDirection(flowObj.traffic_direction ?? flowObj.direction);
        const src = asRec(flowObj.source) ?? {};
        const dst = asRec(flowObj.destination) ?? {};
        const srcLabels = parseCiliumLabels(src.labels);
        const dstLabels = parseCiliumLabels(dst.labels);
        const srcPod = String(src.pod_name ?? '');
        const dstPod = String(dst.pod_name ?? '');
        const srcNs = String(src.namespace ?? '');
        const dstNs = String(dst.namespace ?? '');
        const srcIdentity = typeof src.identity === 'number' ? src.identity : undefined;
        const dstIdentity = typeof dst.identity === 'number' ? dst.identity : undefined;
        const srcHint = extractHubbleWorkloadHint(src);
        const dstHint = extractHubbleWorkloadHint(dst);

        const srcWlId = resolvePodNameToWorkloadId(
          srcNs,
          srcPod,
          srcLabels,
          srcHint.name,
          workloads,
          srcIdentity,
          srcHint.kind
        );
        const dstWlId = resolvePodNameToWorkloadId(
          dstNs,
          dstPod,
          dstLabels,
          dstHint.name,
          workloads,
          dstIdentity,
          dstHint.kind
        );

        const l4 = asRec(flowObj.l4);
        const tcp = asRec(l4?.TCP ?? l4?.tcp);
        const udp = asRec(l4?.UDP ?? l4?.udp);
        const icmp = asRec(
          l4?.ICMPv4 ?? l4?.ICMPv6 ?? l4?.icmpv4 ?? l4?.icmpv6 ?? l4?.ICMP ?? l4?.icmp
        );
        const rawDstPort = Number(tcp?.destination_port ?? udp?.destination_port ?? 0);
        const dstPort = Number.isFinite(rawDstPort) && rawDstPort >= 0 ? rawDstPort : 0;

        const l7 = asRec(flowObj.l7);
        const http = asRec(l7?.http);
        const grpc = asRec(l7?.grpc);
        const httpMethod = http?.method ? String(http.method).toUpperCase() : '';
        const httpUrl = http?.url ? String(http.url) : '';
        const httpPath = httpUrl ? extractHttpPath(httpUrl) : '';
        const isHttpRequestEvent = Boolean(http && (httpMethod || httpPath || httpUrl));

        const protocol: NonNullable<HubbleFlowSummary['protocol']> =
          grpc || String(l7?.protocol ?? '').toUpperCase() === 'GRPC'
            ? 'GRPC'
            : http
              ? 'HTTP'
              : tcp
                ? 'TCP'
                : udp
                  ? 'UDP'
                  : icmp
                    ? 'ICMP'
                    : 'UNKNOWN';

        const isExternalSource =
          srcWlId === 'entry:internet' ||
          INGRESS_CONTROLLER_RE.test(srcPod) ||
          INGRESS_CONTROLLER_RE.test(srcLabels.app ?? '');

        const isKubeApiDest =
          dstWlId === 'kube-apiserver' ||
          dstPort === 6443 ||
          (dstPort === 443 && /kube-apiserver|kubernetes\.default/i.test(`${dstPod} ${httpUrl}`));

        const flowKey = `${srcWlId}|${dstWlId}|${dstPort}|${protocol}|${direction}`;
        let acc = flowAccums.get(flowKey);
        if (!acc) {
          acc = {
            srcWorkloadId: srcWlId,
            dstWorkloadId: dstWlId,
            dstPort,
            protocol,
            direction,
            forwardedCount: 0,
            droppedCount: 0,
            l4FlowEventCount: 0,
            httpRequestCount: 0,
            httpRouteCounts: new Map(),
            omittedRoutes: new Set(),
            isExternalIngress: isExternalSource,
          };
          flowAccums.set(flowKey, acc);
        }

        if (verdict === 'DROPPED' || verdict === 'ERROR') {
          acc.droppedCount++;
          if (dstWlId.startsWith('wl:')) {
            ensureProfile(dstWlId).policyDroppedInboundCount++;
          }
        } else {
          acc.forwardedCount++;
          if (isHttpRequestEvent) {
            acc.httpRequestCount++;
            if (httpMethod && httpPath) {
              const routeKey = `${httpMethod} ${httpPath}`;
              const prevCount = acc.httpRouteCounts.get(routeKey);
              if (prevCount !== undefined) {
                acc.httpRouteCounts.set(routeKey, prevCount + 1);
              } else if (acc.httpRouteCounts.size < MAX_TRACKED_ROUTES) {
                acc.httpRouteCounts.set(routeKey, 1);
              } else {
                acc.omittedRoutes.add(routeKey);
              }
            }
          } else {
            acc.l4FlowEventCount++;
          }
          if (dstWlId.startsWith('wl:')) {
            const dstProf = ensureProfile(dstWlId);
            if (isExternalSource) {
              dstProf.externalForwarded++;
            } else {
              dstProf.internalForwarded++;
            }
          }
          if (srcWlId.startsWith('wl:') && isKubeApiDest) {
            ensureProfile(srcWlId).kubeApiForwarded++;
          }
        }
        continue;
      }

      // 2. Cilium Tetragon event (`process_exec` / `process_kprobe`)
      const execObj = asRec(rec.process_exec);
      const kprobeObj = asRec(rec.process_kprobe);
      if (execObj || kprobeObj) {
        tetragonEventsParsed++;
        trackTs(rec.time);

        const body = (execObj ?? kprobeObj)!;
        const proc = asRec(body.process) ?? {};
        const pod = asRec(proc.pod) ?? {};
        const podNs = String(pod.namespace ?? 'default');
        const podName = String(pod.name ?? '');
        const workloadHint = pod.workload ? String(pod.workload) : undefined;
        const workloadKindHint =
          pod.workload_kind ?? pod.workloadKind ?? pod.owner_kind ?? pod.kind;
        const podLabels = parseCiliumLabels(pod.labels);

        const wlId = resolvePodNameToWorkloadId(
          podNs,
          podName,
          podLabels,
          workloadHint,
          workloads,
          undefined,
          workloadKindHint ? String(workloadKindHint) : undefined
        );
        if (!wlId.startsWith('wl:')) continue;
        const prof = ensureProfile(wlId);

        const binary = String(proc.binary ?? '');
        const argsStr = String(proc.arguments ?? '');
        if (binary) prof.executedBinaries.add(binary);

        let kprobePath = '';
        if (kprobeObj) {
          const fnName = String(kprobeObj.function_name ?? kprobeObj.function_Name ?? '');
          const action = String(kprobeObj.action ?? '');
          for (const rawArg of asArr(kprobeObj.args)) {
            const a = asRec(rawArg);
            const fileArg = asRec(a?.file_arg);
            const p = String(fileArg?.path ?? a?.arg_value ?? a?.string_arg ?? '');
            if (p) {
              kprobePath = p;
              if (SA_TOKEN_PATH_RE.test(p)) {
                prof.saTokenReadObserved = true;
              }
              if (SENSITIVE_FILE_RE.test(p)) {
                prof.accessedSensitiveFiles.add(p);
              }
            }
          }

          if (
            ESCAPE_KPROBE_RE.test(fnName) ||
            ESCAPE_BINARY_RE.test(binary) ||
            action === 'KPROBE_ACTION_SIGKILL'
          ) {
            prof.activeAlertCount++;
            prof.maxAlertPriority = maxPriority(prof.maxAlertPriority, 'CRITICAL');
            prof.falcoRulesTriggered.add(`Tetragon:${fnName || binary}`);
          } else if (prof.saTokenReadObserved && /curl|wget|sh|bash/i.test(`${binary} ${argsStr}`)) {
            prof.activeAlertCount++;
            prof.maxAlertPriority = maxPriority(prof.maxAlertPriority, 'WARNING');
            prof.falcoRulesTriggered.add(`Tetragon:SA-Token-Read(${fnName || 'kprobe'})`);
          }
        }

        if (SA_TOKEN_PATH_RE.test(argsStr)) {
          prof.saTokenReadObserved = true;
        }
        for (const hint of extractLibraryHints(binary, argsStr, kprobePath)) {
          prof.runtimeLoadedLibraryHints.add(hint);
        }
        continue;
      }

      // 3. CNCF Falco JSON alert (`rule` + `output_fields`)
      if (typeof rec.rule === 'string' && asRec(rec.output_fields)) {
        falcoAlertsParsed++;
        trackTs(rec.time);

        const fields = asRec(rec.output_fields)!;
        const ns = String(fields['k8s.ns.name'] ?? 'default');
        const podName = String(fields['k8s.pod.name'] ?? '');
        const ruleName = String(rec.rule);
        const prio = normalizeFalcoPriority(rec.priority);

        let falcoWlHint: string | undefined;
        let falcoKindHint: string | undefined;
        if (fields['k8s.deployment.name']) {
          falcoWlHint = String(fields['k8s.deployment.name']);
          falcoKindHint = 'Deployment';
        } else if (fields['k8s.statefulset.name']) {
          falcoWlHint = String(fields['k8s.statefulset.name']);
          falcoKindHint = 'StatefulSet';
        } else if (fields['k8s.daemonset.name']) {
          falcoWlHint = String(fields['k8s.daemonset.name']);
          falcoKindHint = 'DaemonSet';
        } else if (fields['k8s.cronjob.name']) {
          falcoWlHint = String(fields['k8s.cronjob.name']);
          falcoKindHint = 'CronJob';
        } else if (fields['k8s.job.name']) {
          falcoWlHint = String(fields['k8s.job.name']);
          falcoKindHint = 'Job';
        } else if (fields['k8s.workload.kind']) {
          falcoKindHint = String(fields['k8s.workload.kind']);
        }

        const wlId = resolvePodNameToWorkloadId(
          ns,
          podName,
          {},
          falcoWlHint,
          workloads,
          undefined,
          falcoKindHint
        );
        if (!wlId.startsWith('wl:')) continue;
        const prof = ensureProfile(wlId);

        prof.activeAlertCount++;
        prof.maxAlertPriority = maxPriority(prof.maxAlertPriority, prio);
        prof.falcoRulesTriggered.add(ruleName);

        const fdName = String(fields['fd.name'] ?? '');
        const cmdline = String(fields['proc.cmdline'] ?? '');
        const exepath = String(fields['proc.exepath'] ?? fields['proc.name'] ?? '');
        if (exepath) prof.executedBinaries.add(exepath);
        if (SA_TOKEN_PATH_RE.test(fdName) || SA_TOKEN_PATH_RE.test(cmdline)) {
          prof.saTokenReadObserved = true;
          if (fdName) prof.accessedSensitiveFiles.add(fdName);
        }
        if (fdName && SENSITIVE_FILE_RE.test(fdName)) {
          prof.accessedSensitiveFiles.add(fdName);
        }
        if (/kubernetes\.default|\/api\/v1\/|\/apis\//i.test(cmdline)) {
          prof.kubeApiForwarded = Math.max(prof.kubeApiForwarded, 1);
        }
      }
    }
  }

  // Compute observation window in seconds (honor explicit override; else span of timestamps or 60s default)
  const inferredSpanSec =
    Number.isFinite(minTs) && Number.isFinite(maxTs) && maxTs > minTs
      ? Math.max(1, (maxTs - minTs) / 1000)
      : 60;
  const windowSeconds =
    typeof options?.windowSeconds === 'number' && options.windowSeconds > 0
      ? options.windowSeconds
      : inferredSpanSec;

  const flows: HubbleFlowSummary[] = [];
  for (const acc of flowAccums.values()) {
    const sortedRoutes = [...acc.httpRouteCounts.entries()].sort((a, b) => {
      if (b[1] !== a[1]) return b[1] - a[1];
      return a[0].localeCompare(b[0]);
    });
    const httpMethodsPaths = sortedRoutes.map(([route]) => route);
    const httpRouteCounts: Record<string, number> = {};
    const httpRouteRps: Record<string, number> = {};
    for (const [route, count] of sortedRoutes) {
      httpRouteCounts[route] = count;
      httpRouteRps[route] = Number((count / windowSeconds).toFixed(3));
    }

    flows.push({
      srcWorkloadId: acc.srcWorkloadId,
      dstWorkloadId: acc.dstWorkloadId,
      dstPort: acc.dstPort,
      protocol: acc.protocol,
      direction: acc.direction,
      forwardedCount: acc.forwardedCount,
      droppedCount: acc.droppedCount,
      observedRps: Number((acc.forwardedCount / windowSeconds).toFixed(3)),
      l4FlowEventCount: acc.l4FlowEventCount,
      httpRequestCount: acc.httpRequestCount,
      httpMethodsPaths,
      httpRouteCounts,
      httpRouteRps,
      omittedRouteCount: acc.omittedRoutes.size,
    });
  }
  flows.sort((a, b) => b.observedRps - a.observedRps);

  const byWorkload: Record<string, WorkloadRuntimeProfile> = {};
  for (const [wlId, p] of profileAccums.entries()) {
    byWorkload[wlId] = {
      workloadId: wlId,
      externalIngressRps: Number((p.externalForwarded / windowSeconds).toFixed(3)),
      internalInboundRps: Number((p.internalForwarded / windowSeconds).toFixed(3)),
      kubeApiRps: Number((p.kubeApiForwarded / windowSeconds).toFixed(3)),
      saTokenReadObserved: p.saTokenReadObserved,
      executedBinaries: [...p.executedBinaries].sort(),
      accessedSensitiveFiles: [...p.accessedSensitiveFiles].sort(),
      runtimeLoadedLibraryHints: [...p.runtimeLoadedLibraryHints].sort(),
      activeAlertCount: p.activeAlertCount,
      maxAlertPriority: p.maxAlertPriority,
      falcoRulesTriggered: [...p.falcoRulesTriggered].sort(),
      policyDroppedInboundCount: p.policyDroppedInboundCount,
    };
  }

  return {
    windowSeconds: Number(windowSeconds.toFixed(2)),
    hubbleEventsParsed,
    tetragonEventsParsed,
    falcoAlertsParsed,
    flows,
    byWorkload,
  };
}
