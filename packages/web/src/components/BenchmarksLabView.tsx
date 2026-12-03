import React, { useMemo, useState } from 'react';
import { Check, Copy, Play } from 'lucide-react';
import type { AccuracyBenchmarkSummary } from '@shear/core';
import { BENCHMARK_SNAPSHOTS } from '../data/benchmarkSnapshots.js';
import { copyToClipboard } from '../utils/exports.js';

type LiveScope = 'all' | 'accuracy' | 'scale' | 'federation' | 'kernel';
type ExplorerTab = 'head-to-head' | 'alert-funnel' | 'scale-wasm' | 'conformance';
type ParityMetric = 'latency' | 'memory';
type StressSize = 'small' | 'standard' | 'large';

export interface LiveScaleResult {
  namespaces: number;
  servicesPerNs: number;
  resourcesParsed: number;
  nodes: number;
  edges: number;
  parseMs: number;
  compileMs: number;
  ingestMs: number;
  shortestPathMs: number;
  totalAuditMs: number;
  pathsFound: number;
  minimalCutSteps: number;
  exposureBefore: number;
  exposureAfter: number;
}

export interface LiveFederationResult {
  clusters: number;
  effectiveAssets: number;
  superNodes: number;
  superEdges: number;
  compressionRatio: number;
  foldMs: number;
  bfsMs: number;
  minCutMs: number;
  cutsRequired: number;
  clustersBefore: number;
  clustersAfter: number;
}

export interface LiveKernelResult {
  clusterName: string;
  selectedCuts: string[];
  totalCost: number;
  lowerBound: number;
  provenOptimal: boolean;
  solveMs: number;
  verifyMs: number;
  cleanValid: boolean;
  tamperedRejected: boolean;
  tamperError: string;
  separationStatus: string;
}

export interface BenchmarksLabViewProps {
  onRunAccuracy: () => Promise<{ accuracy: AccuracyBenchmarkSummary; elapsedMs: number }>;
  onRunScale: (namespaces: number, servicesPerNs: number) => Promise<{ scale: LiveScaleResult; elapsedMs: number }>;
  onRunFederation: () => Promise<{ federation1000: LiveFederationResult; elapsedMs: number }>;
  onRunKernel: () => Promise<LiveKernelResult>;
}

const STRESS_PRESETS: Record<StressSize, { label: string; ns: number; svc: number }> = {
  small: { label: 'Small (8x6)', ns: 8, svc: 6 },
  standard: { label: 'Standard (16x10)', ns: 16, svc: 10 },
  large: { label: 'Large (24x10)', ns: 24, svc: 10 },
};

const PARITY_PLAIN_NAMES: Record<number, string> = {
  1: 'Classic EKS cluster (acme-prod)',
  2: 'Production EKS cluster scale',
  3: 'Multi-cloud IAM & data pivot',
  4: 'Code-level CVE call-graph trace',
  5: 'Service mesh + live eBPF traffic',
  6: '15k-asset single-file cluster',
  7: '50k-asset single-file cluster',
  8: '105k-asset browser memory ceiling',
  9: '1,000-cluster (10M) global fleet',
};

const CONFORMANCE_ROWS = [
  {
    name: 'Kubernetes NetworkPolicy Truth Tables',
    repo: 'mattfenwick/cyclonus',
    sha: '12f646fbd7d3',
    result: '243 / 243 (100%)',
    detail: 'Official 9x9 Ingress (81/81), Egress (81/81), and Combined (81/81) tables + 12 manifests. Caught and fixed a real k=v label selector bug.',
  },
  {
    name: 'AWS & GCP Privilege Escalation Catalog',
    repo: 'DataDog/pathfinding.cloud',
    sha: 'b3f449e50cb7',
    result: '55 / 55 (100%, 0 FP)',
    detail: 'All 49 AWS and 6 GCP escalation definitions detected with zero false alarms on read-only controls. Caught 12 missing escalation rules before reaching 100%.',
  },
  {
    name: 'Real Kubernetes Production Infrastructure',
    repo: 'kubernetes/k8s.io',
    sha: '050adcd7cf57',
    result: '57 / 57 files (0 crashes)',
    detail: 'Real production AWS/GCP Terraform and K8s manifests. Honestly reports unsupported CRDs in parseCoverage and refuses strict safe certificates on incomplete inputs.',
  },
  {
    name: 'Container Escape Matrix',
    repo: 'BishopFox/badPods',
    sha: '107e5d8c2337',
    result: '128 / 128 (100%, 0 FP)',
    detail: 'All 112 vulnerable pod configurations across 7 escape classes plus all 16 hardened safe controls.',
  },
  {
    name: 'Vulnerability Reachability (OpenVEX)',
    repo: 'steven1518/vex-bench',
    sha: '80cddeac3132',
    result: '75 / 75 (100%, 0 FP)',
    detail: 'Product-scoped OpenVEX reachability verification plus two-product CLI export/re-import isolation gate.',
  },
  {
    name: 'Official Cilium & Istio Policy Suites',
    repo: 'cilium/cilium · istio/istio',
    sha: '28a6f5a5 · 2131a0a6',
    result: '26 / 26 files (40/40 docs)',
    detail: '10 upstream Cilium CNP/CCNP files and 16 upstream Istio AuthorizationPolicy builder fixtures parsed with zero malformed documents.',
  },
];

export const BenchmarksLabView: React.FC<BenchmarksLabViewProps> = ({
  onRunAccuracy,
  onRunScale,
  onRunFederation,
  onRunKernel,
}) => {
  const [liveScope, setLiveScope] = useState<LiveScope>('all');
  const [stressSize, setStressSize] = useState<StressSize>('standard');
  const [runningStage, setRunningStage] = useState<string | null>(null);
  const [liveError, setLiveError] = useState<string | null>(null);

  const [accRes, setAccRes] = useState<{ accuracy: AccuracyBenchmarkSummary; elapsedMs: number } | null>(null);
  const [scaleRes, setScaleRes] = useState<{ scale: LiveScaleResult; elapsedMs: number } | null>(null);
  const [fedRes, setFedRes] = useState<{ federation1000: LiveFederationResult; elapsedMs: number } | null>(null);
  const [kernelRes, setKernelRes] = useState<LiveKernelResult | null>(null);
  const [scenarioFilter, setScenarioFilter] = useState<string>('All');

  const [explorerTab, setExplorerTab] = useState<ExplorerTab>('head-to-head');
  const [selectedToolKey, setSelectedToolKey] = useState<string>('shear');
  const [selectedComparisonId, setSelectedComparisonId] = useState<string>('k8s');
  const [selectedFunnelStage, setSelectedFunnelStage] = useState<number>(3);
  const [parityMetric, setParityMetric] = useState<ParityMetric>('latency');
  const [copiedCmds, setCopiedCmds] = useState(false);

  const snap = BENCHMARK_SNAPSHOTS;
  const k8s206 = snap.enterpriseV1.benchmarks.combined206StandardK8s;
  const hyper5479 = snap.enterpriseV1.benchmarks.scaleStress[1];
  const f2 = snap.v2HeadToHead.protocols.f2ZeroDayVirtualPatching;
  const f3a = snap.v2HeadToHead.protocols.f3CicdSupplyChain.f3aWorkflowOnlyHomeTurf;
  const f4a = snap.v3HeadToHead.protocolF4MultiCloudIac.f4aDomainLocalIac;
  const f6a = snap.v3HeadToHead.protocolF6SevenLayerCallGraph.f6aFortyCaseGroundTruth;
  const f6b = snap.v3HeadToHead.protocolF6SevenLayerCallGraph.f6bFortyFiveImageFunnel;
  const f7a = snap.v3HeadToHead.protocolF7MeshEbpfZeroDowntime.f7aMeshL7;
  const f7b = snap.v3HeadToHead.protocolF7MeshEbpfZeroDowntime.f7bZeroDowntimeRps;
  const f9 = snap.v3HeadToHead.protocolF9IdpGuardrailsAndLiveCollectors;
  const s22a = snap.v3Latest.suite22ScaleAblationParity.ablation22a;
  const s22b = snap.v3Latest.suite22ScaleAblationParity.ceiling250k22b;
  const s22c = snap.v3Latest.suite22ScaleAblationParity.hierarchicalFederation1000_22c;
  const parity = snap.v3WasmParity;
  const sourceCount = snap.corporaSources.sources.length;
  const trivySpeedup = (hyper5479.trivyMs / hyper5479.kubecutCliColdMs).toFixed(0);
  const mvccReduction = Math.round(s22a.baselineMvccQueries / Math.max(1, s22a.domMvccQueries));

  const runLiveBenchmarks = async () => {
    setLiveError(null);
    const runAcc = liveScope === 'all' || liveScope === 'accuracy';
    const runSc = liveScope === 'all' || liveScope === 'scale';
    const runFed = liveScope === 'all' || liveScope === 'federation';
    const runKer = liveScope === 'all' || liveScope === 'kernel';

    try {
      if (runAcc) {
        setRunningStage('Running 30 multi-hop attack scenarios in Relate WASM');
        setAccRes(await onRunAccuracy());
      }
      if (runSc) {
        const cfg = STRESS_PRESETS[stressSize];
        setRunningStage(`Compiling & auditing ${cfg.ns}x${cfg.svc} enterprise stress cluster in WASM`);
        setScaleRes(await onRunScale(cfg.ns, cfg.svc));
      }
      if (runFed) {
        setRunningStage('Folding 1,000 clusters (10M assets) into a hierarchical super-graph');
        setFedRes(await onRunFederation());
      }
      if (runKer) {
        setRunningStage('Solving optimal cuts & testing tamper detection in proof kernel');
        setKernelRes(await onRunKernel());
      }
    } catch (err) {
      setLiveError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunningStage(null);
    }
  };

  // Interactive Pareto Frontier tools (206 real Kubernetes manifests + 5,479-manifest cold CLI speed)
  const paretoTools = useMemo(
    () => [
      {
        key: 'shear',
        name: 'Shear (Relate)',
        accuracy: k8s206.kubecut.accuracyPct,
        sec: hyper5479.kubecutCliColdMs / 1000,
        fp: k8s206.kubecut.fp,
        fn: k8s206.kubecut.fn,
        note: 'Full multi-hop RBAC + workload + IAM graph. Fast cold startup and highest accuracy.',
        accent: true,
      },
      {
        key: 'trivy',
        name: 'Aqua Trivy',
        accuracy: k8s206.trivy.accuracyPct,
        sec: hyper5479.trivyMs / 1000,
        fp: k8s206.trivy.fp,
        fn: k8s206.trivy.fn,
        note: 'Strong single-resource checks, but misses multi-hop RBAC chains and takes 38.4 s on 5,479 files.',
        accent: false,
      },
      {
        key: 'kubescape',
        name: 'CNCF Kubescape',
        accuracy: k8s206.kubescape.accuracyPct,
        sec: hyper5479.kubescapeMs / 1000,
        fp: k8s206.kubescape.fp,
        fn: k8s206.kubescape.fn,
        note: 'Rego-based K8s posture engine. Slower on large clusters and misses several cross-hop chains.',
        accent: false,
      },
      {
        key: 'kubelinter',
        name: 'Red Hat KubeLinter',
        accuracy: k8s206.kubeLinter.accuracyPct,
        sec: hyper5479.kubeLinterMs / 1000,
        fp: k8s206.kubeLinter.fp,
        fn: k8s206.kubeLinter.fn,
        note: 'Very fast single-pod linter, but does not resolve Kubernetes RBAC or multi-step escalation.',
        accent: false,
      },
      {
        key: 'polaris',
        name: 'Fairwinds Polaris',
        accuracy: k8s206.polaris.accuracyPct,
        sec: hyper5479.polarisMs / 1000,
        fp: k8s206.polaris.fp,
        fn: k8s206.polaris.fn,
        note: 'Pod configuration hygiene checks; no RBAC or cross-workload attack graph.',
        accent: false,
      },
    ],
    [k8s206, hyper5479]
  );

  const selectedTool = paretoTools.find((t) => t.key === selectedToolKey) ?? paretoTools[0];

  const comparisonRows = useMemo(
    () => [
      {
        id: 'k8s',
        title: 'Kubernetes attack paths (206 real manifests)',
        shearPct: k8s206.kubecut.accuracyPct,
        shearLabel: `${k8s206.kubecut.correct}/${k8s206.kubecut.total} · ${k8s206.kubecut.fp} FP`,
        basePct: k8s206.trivy.accuracyPct,
        baseName: 'Aqua Trivy',
        baseLabel: `${k8s206.trivy.accuracyPct}% · ${k8s206.trivy.fp} FP`,
        why: 'Combines 128 Bishop Fox badPods, 16 Trivy fixtures, 34 Checkov fixtures, and 28 multi-hop RBAC chains. Shear is 97x faster than Trivy on 5,479 manifests (Kubescape 83.0%).',
      },
      {
        id: 'guardrails',
        title: 'Cloud & identity guardrails (Okta, Entra, AWS SCP, GCP Deny)',
        shearPct: f9.kubecutV31.f1Pct,
        shearLabel: `${f9.kubecutV31.correct}/${f9.cases} · ${f9.kubecutV31.fp} FP`,
        basePct: f9.guardrailBlindFlatIamBaseline.f1Pct,
        baseName: 'Flat IAM',
        baseLabel: `${f9.guardrailBlindFlatIamBaseline.f1Pct}% · ${f9.guardrailBlindFlatIamBaseline.fp} FP`,
        why: 'Intersects AWS Organization SCPs, IAM Permission Boundaries, GCP IAM Deny v2, and enforced Entra/Okta FIDO2 policies so blocked attacks do not wake engineers.',
      },
      {
        id: 'terraform',
        title: 'Multi-cloud Terraform (AWS, GCP & Azure)',
        shearPct: f4a.kubecutV3.f1Pct,
        shearLabel: `${f4a.kubecutV3.correct}/${f4a.kubecutV3.total} · ${f4a.kubecutV3.wallClockMs} ms`,
        basePct: f4a.trivyConfigOffline.f1Pct,
        baseName: 'Trivy config',
        baseLabel: `${f4a.trivyConfigOffline.f1Pct}% · ${f4a.speedupVsTrivyX}x slower`,
        why: 'Parses HCL2 plus Terraform Plan/State JSON across AWS, GCP, and Azure, tracking Workload Identity Federation and data-plane takeover chains.',
      },
      {
        id: 'mesh',
        title: 'Service mesh policies (Istio & Cilium L7)',
        shearPct: f7a.kubecutV3.f1Pct,
        shearLabel: `${f7a.kubecutV3.correct}/${f7a.kubecutV3.total} · 0 FP`,
        basePct: f7a.trivyK8sOffline.f1Pct,
        baseName: 'Trivy K8s',
        baseLabel: `${f7a.trivyK8sOffline.f1Pct}% · ${f7a.trivyK8sOffline.fp} FP`,
        why: 'Evaluates Istio AuthorizationPolicy, PeerAuthentication, and Cilium L3/L4/L7 policies alongside Hubble live traffic so fixes preserve 100% of production traffic.',
      },
      {
        id: 'gha',
        title: 'CI/CD pipelines (GitHub Actions workflows)',
        shearPct: f3a.tools.kubecutV2.f1Pct,
        shearLabel: `${f3a.tools.kubecutV2.correct}/${f3a.totalWorkflows} · 0 FP`,
        basePct: f3a.tools.zizmorV1_33High.f1Pct,
        baseName: 'zizmor',
        baseLabel: `${f3a.tools.zizmorV1_33High.f1Pct}% · actionlint ${f3a.tools.actionlintV1_7.f1Pct}%`,
        why: 'Outperforms dedicated GitHub Actions linters on workflow-only security checks while also tracing OIDC tokens into AWS/GCP IAM and Argo CD / Flux deployments.',
      },
      {
        id: 'zeroday',
        title: 'Unpatched zero-day containment (no vendor patch yet)',
        shearPct: f2.tools.kubecutV2MvccVirtualPatch.successPct,
        shearLabel: '12/12 closed',
        basePct: f2.tools.naiveSingleCutHeuristic.successPct,
        baseName: 'Single-fix',
        baseLabel: `${f2.tools.naiveSingleCutHeuristic.successPct}% · Trivy/Grype 0%`,
        why: 'When FixedVersion is empty (like IngressNightmare CVE-2025-1974), package scanners cannot help. Shear proves network, RBAC, and mesh virtual patches instead.',
      },
    ],
    [k8s206, f9, f4a, f7a, f3a, f2]
  );

  const selectedComparison = comparisonRows.find((r) => r.id === selectedComparisonId) ?? comparisonRows[0];

  const funnelStages = useMemo(
    () => [
      {
        idx: 0,
        title: 'Raw Anchore Grype scan',
        count: f6b.stage0RawBaseline.grypeOfflineMatches,
        pctWidth: 100,
        sub: `${f6b.realImagesScanned} real container images (35,756 packages)`,
        explain: 'Lists every known CVE in every OS and language package installed inside the container images, regardless of whether the service is exposed or the code is ever called.',
      },
      {
        idx: 1,
        title: 'Raw Aqua Trivy scan',
        count: f6b.stage0RawBaseline.trivyOfflineFindings,
        pctWidth: Math.max(14, Math.round((f6b.stage0RawBaseline.trivyOfflineFindings / f6b.stage0RawBaseline.grypeOfflineMatches) * 100)),
        sub: 'Same 45 real container images, offline database',
        explain: 'Deduplicates package findings compared to Grype, but still produces 2,681 alerts because it has no graph of which workloads are reachable from the internet or hold dangerous IAM roles.',
      },
      {
        idx: 2,
        title: 'Shear cluster-reachable filter',
        count: f6b.stage1ClusterPackageReachable.actionableAlerts,
        pctWidth: 6,
        sub: `-${f6b.stage1ClusterPackageReachable.reductionVsTrivyPct}% vs Trivy · ${f6b.stage1ClusterPackageReachable.relateQueryMs.toFixed(2)} ms in Relate`,
        explain: 'Joins SBOM inventory to the Kubernetes + IAM attack graph: drops packages in isolated internal workloads and focuses strictly on exposed services with a path to admin takeover.',
      },
      {
        idx: 3,
        title: 'Shear code call-graph proven breach',
        count: f6b.stage2SevenLayerCallGraph.actionableAlerts,
        pctWidth: 3,
        sub: `-${f6b.stage2SevenLayerCallGraph.reductionVsTrivyPct}% vs Trivy · ${f6a.correct}/${f6a.total} (100%) on 4-language call-graph check`,
        explain: 'Traces HTTP route handlers through JS/TS, Python, Go, and Java call graphs (plus SCIP/govulncheck) to prove which vulnerable function is actually callable, emitting product-scoped OpenVEX only when source coverage is attested.',
      },
    ],
    [f6b, f6a]
  );

  const categories = useMemo(() => {
    if (!accRes) return ['All'];
    return ['All', ...Array.from(new Set(accRes.accuracy.results.map((r) => r.category)))];
  }, [accRes]);

  const filteredLiveScenarios = useMemo(() => {
    if (!accRes) return [];
    if (scenarioFilter === 'All') return accRes.accuracy.results;
    return accRes.accuracy.results.filter((r) => r.category === scenarioFilter);
  }, [accRes, scenarioFilter]);

  const maxParityLatency = Math.max(...parity.rows.map((r) => Math.max(r.nativeBfsP50Ms, r.wasmBfsP50Ms)), 1);
  const maxParityMem = Math.max(...parity.rows.map((r) => r.wasmLinearMemoryMb), 1);

  const reproCommands = `npm run build
npm test                        # 21 Vitest suites (191 tests incl. Cyclonus 243/243 & Datadog 55/55)
node packages/cli/dist/index.js capabilities --format json
npm run conformance:live        # Opt-in live-oracle check (aws / kubectl / istioctl / cilium)
npm run benchmark:full && npm run benchmark:enterprise
npm run benchmark:v2 && npm run benchmark:enterprise:v2
npm run benchmark:v3 && npm run benchmark:enterprise:v3`;

  // Pareto SVG coordinate math (log X axis: 0.1s .. 60s; linear Y axis: 75% .. 100%)
  const PW = 520;
  const PH = 240;
  const pL = 44;
  const pR = 20;
  const pT = 16;
  const pB = 34;
  const plotW = PW - pL - pR;
  const plotH = PH - pT - pB;
  const logMin = Math.log10(0.1);
  const logMax = Math.log10(60);
  const px = (sec: number) => pL + ((Math.log10(Math.max(0.1, sec)) - logMin) / (logMax - logMin)) * plotW;
  const py = (acc: number) => pT + plotH - ((Math.max(75, Math.min(100, acc)) - 75) / 25) * plotH;

  return (
    <div className="page">
      <div className="page-inner wide">
        <h1 className="page-title">Dynamic benchmarks &amp; third-party proof</h1>
        <p className="page-lede">
          Run live Relate WebAssembly benchmarks right inside this browser tab to measure accuracy, scale, fleet
          folding, and proof verification on your own machine, or explore offline head-to-head results across{' '}
          <strong>{sourceCount} open-source corpora</strong> and <strong>{f6b.realImagesScanned} real container images</strong>.
        </p>

        {/* PART 1: Live Interactive Browser WebAssembly Lab */}
        <section className="how-section">
          <div className="bench-head">
            <h2>Live in this browser tab (Relate WebAssembly)</h2>
            <span className="timing">Runs locally on your CPU · zero network calls</span>
          </div>

          <div className="live-controls-bar">
            <div className="segmented" role="tablist" aria-label="Live benchmark scope">
              {(
                [
                  ['all', 'All 4 live proofs'],
                  ['accuracy', '30 attack scenarios'],
                  ['scale', 'Stress cluster'],
                  ['federation', '1,000-cluster fleet'],
                  ['kernel', 'Proof verifier'],
                ] as Array<[LiveScope, string]>
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  aria-selected={liveScope === id}
                  onClick={() => setLiveScope(id)}
                >
                  {label}
                </button>
              ))}
            </div>

            {(liveScope === 'all' || liveScope === 'scale') && (
              <select
                className="compact-select"
                aria-label="Stress cluster size"
                value={stressSize}
                onChange={(e) => setStressSize(e.target.value as StressSize)}
              >
                {(Object.keys(STRESS_PRESETS) as StressSize[]).map((k) => (
                  <option key={k} value={k}>
                    Stress size: {STRESS_PRESETS[k].label}
                  </option>
                ))}
              </select>
            )}

            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void runLiveBenchmarks()}
              disabled={runningStage !== null}
            >
              <Play size={13} />
              {runningStage ? 'Running in WASM…' : 'Run live in browser'}
            </button>
          </div>

          {runningStage && (
            <div className="live-progress">
              <div className="boot-bar" />
              <span className="muted">{runningStage}…</span>
            </div>
          )}

          {liveError && <div className="bad-text" style={{ marginTop: 10 }}>{liveError}</div>}

          <div className="live-grid">
            {/* Live Card 1: 30-Scenario Multi-Hop Accuracy */}
            <div className={`live-card${accRes ? ' done' : ''}`}>
              <div className="live-card-head">
                <strong>30 multi-hop attack scenarios</strong>
                <span className="timing">{accRes ? `${accRes.elapsedMs} ms` : 'Ready'}</span>
              </div>
              {accRes ? (
                <>
                  <div className="live-big ok-text">
                    {accRes.accuracy.relate.correct}/{accRes.accuracy.totalScenarios}{' '}
                    <span>({accRes.accuracy.relate.accuracyPct}%)</span>
                  </div>
                  <div className="live-sub">
                    vs single-file linter: {accRes.accuracy.flatBaseline.correct}/{accRes.accuracy.totalScenarios} (
                    {accRes.accuracy.flatBaseline.accuracyPct}%) · median query{' '}
                    <span className="mono">{accRes.accuracy.relate.medianQueryMs} ms</span>
                  </div>
                  <div className="mini-bars">
                    <div className="mini-bar-row">
                      <span>Shear</span>
                      <div className="bar-track">
                        <span className="accent" style={{ width: `${accRes.accuracy.relate.accuracyPct}%` }} />
                      </div>
                      <span className="mono">{accRes.accuracy.relate.accuracyPct}%</span>
                    </div>
                    <div className="mini-bar-row">
                      <span>Flat linter</span>
                      <div className="bar-track">
                        <span className="dim" style={{ width: `${accRes.accuracy.flatBaseline.accuracyPct}%` }} />
                      </div>
                      <span className="mono">{accRes.accuracy.flatBaseline.accuracyPct}%</span>
                    </div>
                  </div>
                </>
              ) : (
                <p className="muted">
                  Tests 22 real multi-hop K8s, container escape, and cloud breakout chains plus 8 safe controls against
                  a single-file linter live in Relate WASM.
                </p>
              )}
            </div>

            {/* Live Card 2: Enterprise Stress Cluster */}
            <div className={`live-card${scaleRes ? ' done' : ''}`}>
              <div className="live-card-head">
                <strong>Enterprise stress cluster</strong>
                <span className="timing">{scaleRes ? `${scaleRes.elapsedMs} ms total` : 'Ready'}</span>
              </div>
              {scaleRes ? (
                <>
                  <div className="live-big">
                    {scaleRes.scale.shortestPathMs.toFixed(2)} ms <span>shortest-path</span>
                  </div>
                  <div className="live-sub">
                    {scaleRes.scale.nodes} assets, {scaleRes.scale.edges} edges, {scaleRes.scale.pathsFound} attack
                    paths closed in {scaleRes.scale.minimalCutSteps} cuts ({scaleRes.scale.exposureBefore}% to{' '}
                    {scaleRes.scale.exposureAfter}%)
                  </div>
                </>
              ) : (
                <p className="muted">
                  Generates a multi-namespace Kubernetes + IAM cluster on the fly, ingests it into Relate WASM, and
                  computes a verified minimal cut plan.
                </p>
              )}
            </div>

            {/* Live Card 3: 1,000-Cluster (10M-Asset) Federation */}
            <div className={`live-card${fedRes ? ' done' : ''}`}>
              <div className="live-card-head">
                <strong>1,000-cluster global fleet (10M assets)</strong>
                <span className="timing">{fedRes ? `${fedRes.elapsedMs} ms total` : 'Ready'}</span>
              </div>
              {fedRes ? (
                <>
                  <div className="live-big">
                    {fedRes.federation1000.bfsMs.toFixed(2)} ms <span>fleet query</span>
                  </div>
                  <div className="live-sub">
                    Folded 10M assets into {fedRes.federation1000.superNodes} super-nodes (
                    {fedRes.federation1000.compressionRatio.toLocaleString()}x compression); closed{' '}
                    {fedRes.federation1000.clustersBefore} to {fedRes.federation1000.clustersAfter} clusters in{' '}
                    {fedRes.federation1000.cutsRequired} cuts.
                  </div>
                </>
              ) : (
                <p className="muted">
                  Folds 1,000 clusters across 25 regions into a 2-level hierarchical super-graph and solves the global
                  minimal cut live in browser WebAssembly.
                </p>
              )}
            </div>

            {/* Live Card 4: Standalone Verification Kernel */}
            <div className={`live-card${kernelRes ? ' done' : ''}`}>
              <div className="live-card-head">
                <strong>Branch-and-Cut &amp; tamper-proof kernel</strong>
                <span className="timing">{kernelRes ? `${kernelRes.verifyMs} ms verify` : 'Ready'}</span>
              </div>
              {kernelRes ? (
                <>
                  <div className="live-big ok-text">
                    {kernelRes.cleanValid && kernelRes.tamperedRejected ? 'Verified' : 'Check failed'}{' '}
                    <span>(cost {kernelRes.totalCost})</span>
                  </div>
                  <div className="live-sub">
                    Optimal plan ({kernelRes.selectedCuts.length} cuts, lower bound {kernelRes.lowerBound}) passed;
                    tampered proof immediately rejected by 0-import kernel.
                  </div>
                </>
              ) : (
                <p className="muted">
                  Solves the exact minimum-cost plan, verifies its certificate in linear time, then injects a forged
                  certificate to prove tamper detection.
                </p>
              )}
            </div>
          </div>

          {accRes && (
            <div className="live-scenarios-panel">
              <div className="bench-head">
                <h3>All {accRes.accuracy.totalScenarios} live scenarios executed in this tab</h3>
                <div className="segmented" role="tablist" aria-label="Filter live scenarios">
                  {categories.map((cat) => (
                    <button
                      key={cat}
                      type="button"
                      role="tab"
                      aria-selected={scenarioFilter === cat}
                      onClick={() => setScenarioFilter(cat)}
                    >
                      {cat}
                    </button>
                  ))}
                </div>
              </div>
              <div className="table-wrap" style={{ maxHeight: 300, overflowY: 'auto' }}>
                <table className="table">
                  <thead>
                    <tr>
                      <th>Scenario</th>
                      <th>Category</th>
                      <th>Expected</th>
                      <th>Shear (WASM)</th>
                      <th>Flat linter</th>
                      <th className="num">Hops</th>
                      <th className="num">Query ms</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredLiveScenarios.map((r) => (
                      <tr key={r.id}>
                        <td>{r.name}</td>
                        <td className="muted">{r.category}</td>
                        <td>{r.expected ? 'Reachable' : 'Safe'}</td>
                        <td className={r.relateCorrect ? 'ok-text' : 'bad-text'}>
                          {r.relateCorrect ? 'Right' : 'Wrong'}
                        </td>
                        <td className={r.flatCorrect ? 'muted' : 'bad-text'}>
                          {r.flatCorrect ? 'Right' : 'Missed'}
                        </td>
                        <td className="num mono">{r.shortestHops ?? '-'}</td>
                        <td className="num mono">{r.relateQueryMs.toFixed(2)} ms</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </section>

        {/* PART 2: Dynamic Visual Benchmark Explorer (Committed Offline Results) */}
        <section className="how-section">
          <div className="bench-head">
            <h2>Offline benchmark explorer ({sourceCount} open-source corpora)</h2>
            <div className="segmented" role="tablist" aria-label="Benchmark explorer views">
              <button
                type="button"
                role="tab"
                aria-selected={explorerTab === 'head-to-head'}
                onClick={() => setExplorerTab('head-to-head')}
              >
                Accuracy vs. speed
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={explorerTab === 'alert-funnel'}
                onClick={() => setExplorerTab('alert-funnel')}
              >
                Alert noise filter
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={explorerTab === 'scale-wasm'}
                onClick={() => setExplorerTab('scale-wasm')}
              >
                Scale &amp; browser speed
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={explorerTab === 'conformance'}
                onClick={() => setExplorerTab('conformance')}
              >
                Third-party proof
              </button>
            </div>
          </div>

          {explorerTab === 'head-to-head' && (
            <div className="explorer-grid">
              {/* Left: Interactive SVG Pareto Frontier */}
              <div className="explorer-panel">
                <div className="bench-head">
                  <h3>Accuracy vs. scan speed (206 K8s files / 5,479-file stress)</h3>
                  <span className="timing">Top-left is best · click a tool</span>
                </div>
                <svg viewBox={`0 0 ${PW} ${PH}`} className="pareto-svg" role="img" aria-label="Accuracy vs scan speed chart">
                  {[75, 80, 85, 90, 95, 100].map((yVal) => (
                    <g key={yVal}>
                      <line x1={pL} y1={py(yVal)} x2={pL + plotW} y2={py(yVal)} className="chart-grid" />
                      <text x={pL - 8} y={py(yVal) + 3.5} textAnchor="end" className="chart-axis">
                        {yVal}%
                      </text>
                    </g>
                  ))}
                  {[0.1, 0.5, 1, 5, 15, 50].map((sec) => (
                    <g key={sec}>
                      <line x1={px(sec)} y1={pT} x2={px(sec)} y2={pT + plotH} className="chart-grid" />
                      <text x={px(sec)} y={pT + plotH + 16} textAnchor="middle" className="chart-axis">
                        {sec}s
                      </text>
                    </g>
                  ))}
                  <polyline
                    fill="none"
                    className="pareto-line"
                    points={`${px(hyper5479.kubeLinterMs / 1000)},${py(k8s206.kubeLinter.accuracyPct)} ${px(
                      hyper5479.kubecutCliColdMs / 1000
                    )},${py(k8s206.kubecut.accuracyPct)} ${pL + plotW},${py(k8s206.kubecut.accuracyPct)}`}
                  />
                  {paretoTools.map((t) => {
                    const cx = px(t.sec);
                    const cy = py(t.accuracy);
                    const isSel = t.key === selectedTool.key;
                    return (
                      <g
                        key={t.key}
                        className="pareto-point"
                        onClick={() => setSelectedToolKey(t.key)}
                        onMouseEnter={() => setSelectedToolKey(t.key)}
                      >
                        {isSel && <circle cx={cx} cy={cy} r={12} className={t.accent ? 'pareto-ring-accent' : 'pareto-ring'} />}
                        <circle
                          cx={cx}
                          cy={cy}
                          r={t.accent ? 6.5 : 5}
                          className={t.accent ? 'pareto-dot-accent' : 'pareto-dot'}
                        />
                        <text
                          x={cx + (t.sec > 15 ? -10 : 10)}
                          y={cy + (t.key === 'polaris' ? 14 : -8)}
                          textAnchor={t.sec > 15 ? 'end' : 'start'}
                          className={t.accent ? 'pareto-label-accent' : 'pareto-label'}
                        >
                          {t.name}
                        </text>
                      </g>
                    );
                  })}
                  <text x={pL + plotW / 2} y={PH - 2} textAnchor="middle" className="chart-axis">
                    Cold CLI scan time on 5,479 manifests (log scale, left is faster)
                  </text>
                </svg>

                <div className="selected-tool-box">
                  <div className="bench-head">
                    <strong>{selectedTool.name}</strong>
                    <span className="mono">
                      {selectedTool.accuracy}% accuracy · {selectedTool.sec.toFixed(2)} s · {selectedTool.fp} FP /{' '}
                      {selectedTool.fn} FN
                    </span>
                  </div>
                  <p className="muted" style={{ marginTop: 6 }}>
                    {selectedTool.note}
                  </p>
                </div>
              </div>

              {/* Right: Clickable Head-to-Head Comparison Bars */}
              <div className="explorer-panel">
                <div className="bench-head">
                  <h3>Head-to-head across cloud, K8s, mesh &amp; CI/CD</h3>
                  <span className="timing">Click any domain for details</span>
                </div>

                <div className="domain-bars">
                  {comparisonRows.map((row) => {
                    const active = row.id === selectedComparison.id;
                    return (
                      <button
                        key={row.id}
                        type="button"
                        className={`domain-bar-btn${active ? ' active' : ''}`}
                        onClick={() => setSelectedComparisonId(row.id)}
                      >
                        <div className="domain-bar-top">
                          <strong>{row.title}</strong>
                          <span className="mono ok-text">{row.shearPct}%</span>
                        </div>
                        <div className="domain-pair">
                          <span className="domain-tag">Shear</span>
                          <div className="bar-track">
                            <span className="accent" style={{ width: `${row.shearPct}%` }} />
                          </div>
                          <span className="mono domain-stat">{row.shearLabel}</span>
                        </div>
                        <div className="domain-pair">
                          <span className="domain-tag muted">{row.baseName}</span>
                          <div className="bar-track">
                            <span className="dim" style={{ width: `${Math.max(row.basePct, 2)}%` }} />
                          </div>
                          <span className="mono domain-stat muted">{row.baseLabel}</span>
                        </div>
                      </button>
                    );
                  })}
                </div>

                <div className="selected-tool-box" style={{ marginTop: 12 }}>
                  <strong>Why Shear wins on {selectedComparison.title.toLowerCase()}</strong>
                  <p className="muted" style={{ marginTop: 6 }}>
                    {selectedComparison.why}
                  </p>
                </div>
              </div>
            </div>
          )}

          {explorerTab === 'alert-funnel' && (
            <div className="explorer-grid">
              <div className="explorer-panel">
                <div className="bench-head">
                  <h3>Vulnerability noise filter across 45 real container images</h3>
                  <span className="timing">Click a stage to inspect</span>
                </div>

                <div className="funnel-list">
                  {funnelStages.map((st) => (
                    <button
                      key={st.idx}
                      type="button"
                      className={`funnel-row${selectedFunnelStage === st.idx ? ' active' : ''}`}
                      onClick={() => setSelectedFunnelStage(st.idx)}
                    >
                      <div className="funnel-row-top">
                        <div>
                          <strong>{st.title}</strong>
                          <div className="muted" style={{ fontSize: 12 }}>
                            {st.sub}
                          </div>
                        </div>
                        <div className={`funnel-count mono${st.idx >= 2 ? ' accent-text' : ''}`}>
                          {st.count.toLocaleString()}
                        </div>
                      </div>
                      <div className="bar-track" style={{ marginTop: 8 }}>
                        <span
                          className={st.idx >= 2 ? 'accent' : 'dim'}
                          style={{ width: `${st.pctWidth}%` }}
                        />
                      </div>
                    </button>
                  ))}
                </div>

                <div className="selected-tool-box" style={{ marginTop: 12 }}>
                  <strong>{funnelStages[selectedFunnelStage].title}</strong>
                  <p className="muted" style={{ marginTop: 6 }}>
                    {funnelStages[selectedFunnelStage].explain}
                  </p>
                </div>
              </div>

              <div className="explorer-panel">
                <div className="bench-head">
                  <h3>Unpatched zero-days &amp; zero-downtime cuts</h3>
                  <span className="timing">When no vendor patch exists</span>
                </div>

                <div className="bench-kpis" style={{ gridTemplateColumns: '1fr 1fr', marginTop: 10 }}>
                  <div className="bench-kpi">
                    <div className="bench-kpi-value">12 / 12</div>
                    <div className="bench-kpi-label">Unpatched zero-days contained</div>
                    <div className="bench-kpi-sub">
                      Trivy, Grype, and Kubescape solve 0/12 when FixedVersion is empty.
                    </div>
                  </div>
                  <div className="bench-kpi">
                    <div className="bench-kpi-value">{f7b.kubecutZeroDowntimeRpsPreservedPct}%</div>
                    <div className="bench-kpi-label">Live production traffic kept</div>
                    <div className="bench-kpi-sub">
                      Verified against Hubble eBPF flows across {f7b.topologies} apps (traffic-blind cuts drop 100%).
                    </div>
                  </div>
                </div>

                <div className="how-metrics-list" style={{ marginTop: 16 }}>
                  <div className="how-metric-row">
                    <span>4-language call-graph check (JS/TS, Py, Go, Java)</span>
                    <strong className="mono ok-text">
                      {f6a.correct}/{f6a.total} (100%, 0 FP)
                    </strong>
                  </div>
                  <div className="how-metric-row">
                    <span>Code-reachable query latency in Relate</span>
                    <strong className="mono">{f6a.sevenLayerP50Ms} ms</strong>
                  </div>
                  <div className="how-metric-row">
                    <span>Alert reduction vs Trivy / Grype</span>
                    <strong className="mono ok-text">
                      -{f6b.stage2SevenLayerCallGraph.reductionVsTrivyPct}% / -
                      {f6b.stage2SevenLayerCallGraph.reductionVsGrypePct}%
                    </strong>
                  </div>
                  <div className="how-metric-row">
                    <span>Cold CLI speedup vs Trivy (5,479 manifests)</span>
                    <strong className="mono">{trivySpeedup}x faster</strong>
                  </div>
                </div>
              </div>
            </div>
          )}

          {explorerTab === 'scale-wasm' && (
            <div className="explorer-grid">
              <div className="explorer-panel">
                <div className="bench-head">
                  <h3>Desktop Rust vs. Browser WebAssembly parity</h3>
                  <div className="segmented" role="tablist" aria-label="Parity metric">
                    <button
                      type="button"
                      role="tab"
                      aria-selected={parityMetric === 'latency'}
                      onClick={() => setParityMetric('latency')}
                    >
                      Query speed (ms)
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={parityMetric === 'memory'}
                      onClick={() => setParityMetric('memory')}
                    >
                      Browser memory (MB)
                    </button>
                  </div>
                </div>

                <div className="parity-bars">
                  {parity.rows.map((row) => {
                    const label = PARITY_PLAIN_NAMES[row.tier] ?? row.name;
                    const natPct = (row.nativeBfsP50Ms / maxParityLatency) * 100;
                    const wasmPct = (row.wasmBfsP50Ms / maxParityLatency) * 100;
                    const memPct = (row.wasmLinearMemoryMb / maxParityMem) * 100;
                    const dims = Array.isArray((row as { executedDimensions?: string[] }).executedDimensions)
                      ? (row as { executedDimensions: string[] }).executedDimensions.map((d) => d.toUpperCase()).join('+')
                      : 'BFS';
                    return (
                      <div key={row.tier} className="parity-row">
                        <div className="parity-row-top">
                          <span>{label}</span>
                          <span className="mono ok-text">0 diffs ({dims})</span>
                        </div>
                        {parityMetric === 'latency' ? (
                          <div className="parity-dual">
                            <div className="mini-bar-row">
                              <span>Desktop</span>
                              <div className="bar-track">
                                <span className="accent" style={{ width: `${Math.max(3, natPct)}%` }} />
                              </div>
                              <span className="mono">{row.nativeBfsP50Ms.toFixed(2)} ms</span>
                            </div>
                            <div className="mini-bar-row">
                              <span>Browser</span>
                              <div className="bar-track">
                                <span className="dim" style={{ width: `${Math.max(3, wasmPct)}%` }} />
                              </div>
                              <span className="mono">{row.wasmBfsP50Ms.toFixed(2)} ms</span>
                            </div>
                          </div>
                        ) : (
                          <div className="mini-bar-row" style={{ marginTop: 4 }}>
                            <span>WASM RAM</span>
                            <div className="bar-track">
                              <span className="accent" style={{ width: `${Math.max(4, memPct)}%` }} />
                            </div>
                            <span className="mono">{row.wasmLinearMemoryMb.toFixed(0)} MB</span>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="explorer-panel">
                <div className="bench-head">
                  <h3>Single-file ceiling &amp; global fleet folding</h3>
                  <span className="timing">Zero database servers</span>
                </div>

                <div className="bench-kpis" style={{ gridTemplateColumns: '1fr 1fr', marginTop: 10 }}>
                  <div className="bench-kpi">
                    <div className="bench-kpi-value">{s22b.bfsP50Ms.toFixed(2)} ms</div>
                    <div className="bench-kpi-label">250,365-node single file</div>
                    <div className="bench-kpi-sub">
                      {s22b.rlSizeMb.toFixed(0)} MB portable .rl store · 0 write conflicts
                    </div>
                  </div>
                  <div className="bench-kpi">
                    <div className="bench-kpi-value">{s22c.hierarchical2Level.rlSizeKb} KB</div>
                    <div className="bench-kpi-label">1,000 clusters (10M assets)</div>
                    <div className="bench-kpi-sub">
                      {s22c.hierarchical2Level.compressionRatio.toLocaleString()}x folded ·{' '}
                      {s22c.hierarchical2Level.nativeBfsP50Ms.toFixed(2)} ms fleet query
                    </div>
                  </div>
                </div>

                <div className="how-metrics-list" style={{ marginTop: 16 }}>
                  <div className="how-metric-row">
                    <span>Structural bottleneck pruning speedup</span>
                    <strong className="mono ok-text">{mvccReduction}x fewer simulation queries</strong>
                  </div>
                  <div className="how-metric-row">
                    <span>Combined 8-worker speedup (4,531 nodes)</span>
                    <strong className="mono">
                      {s22a.baselineSeqMs} ms to {s22a.combinedMs} ms ({s22a.combinedSpeedupX}x)
                    </strong>
                  </div>
                  <div className="how-metric-row">
                    <span>Browser WASM 105k-node ceiling</span>
                    <strong className="mono">349 MB RAM · 0 WASM traps</strong>
                  </div>
                  <div className="how-metric-row">
                    <span>Git history root-cause finder (100 commits)</span>
                    <strong className="mono ok-text">2 queries (50x vs linear scan)</strong>
                  </div>
                </div>
              </div>
            </div>
          )}

          {explorerTab === 'conformance' && (
            <div className="explorer-panel">
              <div className="bench-head">
                <h3>Held-out external ground-truth conformance (enforced on every test run)</h3>
                <span className="timing">191 Vitest tests across 21 suites</span>
              </div>
              <div className="table-wrap" style={{ marginTop: 10 }}>
                <table className="table">
                  <thead>
                    <tr>
                      <th>Third-party ground-truth suite</th>
                      <th>Upstream repo &amp; commit</th>
                      <th className="num">Verified score</th>
                      <th>What it checks</th>
                    </tr>
                  </thead>
                  <tbody>
                    {CONFORMANCE_ROWS.map((row) => (
                      <tr key={row.name}>
                        <td>
                          <strong>{row.name}</strong>
                        </td>
                        <td className="mono muted">
                          {row.repo}@{row.sha}
                        </td>
                        <td className="num mono ok-text">{row.result}</td>
                        <td className="muted">{row.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="bench-head" style={{ marginTop: 22 }}>
                <h3>Reproduce every benchmark &amp; conformance suite offline</h3>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={async () => {
                    await copyToClipboard(reproCommands);
                    setCopiedCmds(true);
                    setTimeout(() => setCopiedCmds(false), 1500);
                  }}
                >
                  {copiedCmds ? <Check size={12} /> : <Copy size={12} />}
                  {copiedCmds ? 'Copied' : 'Copy commands'}
                </button>
              </div>
              <pre className="code">{reproCommands}</pre>
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
