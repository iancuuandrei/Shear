import React, { useMemo, useState } from 'react';
import { Play } from 'lucide-react';
import type { AccuracyBenchmarkSummary } from '@shear/core';
import { BENCHMARK_SNAPSHOTS } from '../data/benchmarkSnapshots.js';
import review from '../../../../benchmarks/review.json';

type LiveScope = 'all' | 'accuracy' | 'scale' | 'federation' | 'kernel';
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

export const RecordedQualification: React.FC = () => {
  const { v3Latest, v3HeadToHead } = BENCHMARK_SNAPSHOTS;
  const { f7bZeroDowntime: traffic, f7cGameTheoryResilience: bridges } = v3Latest.suite20MeshEbpfGameTheory;
  const guard = v3Latest.suite23IdpGuardrailsAndCollectors.f9IdpAndGuardrails;
  const coverage = v3HeadToHead.protocolF6SevenLayerCallGraph.f6bFortyFiveImageFunnel.coverageDenominators;
  return (
    <aside className="selected-tool-box" aria-label="Recorded benchmark qualification">
      <strong>Recorded v3 qualification · {v3Latest.sourceSha.slice(0, 8)}</strong>
      <p>
        Suites {v3Latest.qualification.passed ? 'passed' : 'failed'} · Head-to-head {v3HeadToHead.qualification.passed ? 'passed' : 'failed'} ·{' '}
        <a href="https://github.com/iancuuandrei/Shear/blob/main/docs/benchmark-evidence.md" style={{ textDecoration: 'underline' }}>
          Benchmark evidence and limits
        </a>
      </p>
      <ul className="facts">
        <li><strong>F6b</strong> · {coverage.realOciImagesScanned} real images plus one synthetic reference.
          Source mappings covered {coverage.mappedSourceWorkloads}/{coverage.totalWorkloads} workloads.
          The sole call-graph finding came from the synthetic reference. Unmapped workloads remain uncertain.</li>
        <li><strong>F7b</strong> · {traffic.measuredCount}/{traffic.topologiesEvaluated} topologies measured.
          Modeled traffic preserved {traffic.avgLiveRpsPreservedPct}% on average, with {traffic.avgResidualExposurePct}% average exposure left.
          Fully remediated {traffic.fullyRemediatedCount}/{traffic.measuredCount}.</li>
        <li><strong>F7c</strong> · Dominator sets matched in {bridges.dominatorExactMatches}/{bridges.topologiesEvaluated} cases.
          The {bridges.topologiesEvaluated - bridges.dominatorExactMatches} mismatches involved parallel routes.</li>
        <li><strong>F9</strong> · {guard.correct}/{guard.total} correct ({guard.accuracyPct}% accuracy, {guard.f1Pct}% F1).
          The GCP Deny case produced a false positive. Margin lower bounds matched in {guard.latentGuardMarginLowerBoundMatches}/{guard.latentGuardMarginChecked} checks.</li>
      </ul>
    </aside>
  );
};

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
        setRunningStage('Folding 1,000 clusters (10M modeled assets) into a hierarchical super-graph');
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

  const categories = useMemo(() => {
    if (!accRes) return ['All'];
    return ['All', ...Array.from(new Set(accRes.accuracy.results.map((r) => r.category)))];
  }, [accRes]);

  const filteredLiveScenarios = useMemo(() => {
    if (!accRes) return [];
    if (scenarioFilter === 'All') return accRes.accuracy.results;
    return accRes.accuracy.results.filter((r) => r.category === scenarioFilter);
  }, [accRes, scenarioFilter]);

  return (
    <div className="page">
      <div className="page-inner wide">
        <h1 className="page-title">Browser benchmarks and recorded results</h1>
        <p className="page-lede">
          Run local checks on internally authored fixtures.
        </p>
        <RecordedQualification />
        <p className="muted">
          The archived scores combine different decision rules and incomplete execution records. They describe the original
          fixtures. Live decisions require explicit evidence.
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
                  ['all', 'All 4 checks'],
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
                    {accRes.accuracy.relate.covered} covered · remaining cases count as unsuccessful
                  </div>
                </>
              ) : (
                <p className="muted">
                  Measures explicit outcomes on authored fixtures in Relate WASM.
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
                    paths found · {scaleRes.scale.minimalCutSteps} proposed cuts ({scaleRes.scale.exposureBefore}% to{' '}
                    {scaleRes.scale.exposureAfter}%)
                  </div>
                </>
              ) : (
                <p className="muted">
                  Generates a multi-namespace Kubernetes + IAM cluster on the fly, ingests it into Relate WASM, and
                  reports the greedy plan and its remaining exposure.
                </p>
              )}
            </div>

            {/* Live Card 3: modelled 1,000-cluster federation */}
            <div className={`live-card${fedRes ? ' done' : ''}`}>
              <div className="live-card-head">
                <strong>Modelled 1,000-cluster fleet (10M assets as a model input)</strong>
                <span className="timing">{fedRes ? `${fedRes.elapsedMs} ms total` : 'Ready'}</span>
              </div>
              {fedRes ? (
                <>
                  <div className="live-big">
                    {fedRes.federation1000.bfsMs.toFixed(2)} ms <span>fleet query</span>
                  </div>
                  <div className="live-sub">
                    Folded the modelled fleet into {fedRes.federation1000.superNodes} super-nodes (
                    {fedRes.federation1000.compressionRatio.toLocaleString()}x compression) · exposed clusters{' '}
                    {fedRes.federation1000.clustersBefore} to {fedRes.federation1000.clustersAfter} in{' '}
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
                <strong>Branch-and-cut certificate check</strong>
                <span className="timing">{kernelRes ? `${kernelRes.verifyMs} ms verify` : 'Ready'}</span>
              </div>
              {kernelRes ? (
                <>
                  <div className={`live-big ${kernelRes.cleanValid && kernelRes.tamperedRejected ? 'ok-text' : 'bad-text'}`}>
                    {kernelRes.cleanValid && kernelRes.tamperedRejected ? 'Verified' : 'Check failed'}{' '}
                    <span>(cost {kernelRes.totalCost})</span>
                  </div>
                  <div className="live-sub">
                    {kernelRes.cleanValid && kernelRes.provenOptimal ? 'Certified minimum cost' : 'Optimality unconfirmed'}
                    {' '}({kernelRes.selectedCuts.length} cuts, lower bound {kernelRes.lowerBound}).
                    Original {kernelRes.cleanValid ? 'accepted' : 'rejected'}, modified proof {kernelRes.tamperedRejected ? 'rejected' : 'accepted'}.
                  </div>
                </>
              ) : (
                <p className="muted">
                  Checks the candidate certificate and tests whether the verifier rejects a modified copy.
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
                          {r.relateCorrect ? 'Right' : r.outcome}
                        </td>
                        <td className={r.flatCorrect ? 'muted' : 'bad-text'}>
                          {r.flatDetected === null ? 'Abstained' : r.flatCorrect ? 'Right' : 'Missed'}
                        </td>
                        <td className="num mono">{r.shortestHops ?? '-'}</td>
                        <td className="num mono">{r.relateQueryMs?.toFixed(2) ?? '—'} ms</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </section>

        <section className="how-section">
          <h2>Archived evidence review</h2>
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Study</th><th>Evidence</th><th>Historical</th><th>Recomputed</th><th>Limit</th></tr></thead>
              <tbody>{review.map(row => <tr key={row.id}>
                <td>{row.id}</td><td>{row.measurement}</td><td>{row.original}</td><td>{row.corrected ?? 'Unavailable'}</td><td>{row.limit}</td>
              </tr>)}</tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
};
