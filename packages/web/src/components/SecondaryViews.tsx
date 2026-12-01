import React, { useState } from 'react';
import { Check, Copy, Download, Play, Scissors } from 'lucide-react';
import type {
  AccuracyBenchmarkSummary,
  AuditReport,
  ManifestDiffReport,
  RelateQueryResult,
} from '@kubecut/core';
import {
  CYPHER_QUERIES,
  formatDiffAsMarkdown,
  formatRemediationScript,
} from '@kubecut/core';
import { copyToClipboard, downloadTextFile, slugifyClusterName } from '../utils/exports.js';

const PRESET_CYPHER_QUERIES = [
  {
    label: 'Shortest paths to Tier Zero (Reverse-Anchored O(V+E) BFS)',
    query: `MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH p = shortestPath((tz)<-[:ATTACK*1..12]-(entry:Asset {isEntryPoint: true}))
WHERE entry.id <> tz.id
RETURN entry.name AS foothold, tz.name AS target, length(p) AS hops, reverse([n IN nodes(p) | n.name]) AS chain
ORDER BY hops ASC`,
  },
  {
    label: 'MITRE ATT&CK technique inventory',
    query: `MATCH ()-[r:ATTACK]->()
RETURN r.mitreId AS mitre, r.technique AS technique, r.severity AS severity, count(r) AS edges
ORDER BY edges DESC`,
  },
  {
    label: 'Full-text search (Relate FULLTEXT INDEX)',
    query: `MATCH (n:Asset)
SEARCH n IN (FULLTEXT INDEX asset_search_idx FOR 'exec' LIMIT 15)
SCORE AS relevance
RETURN n.kind AS kind, n.namespace AS namespace, n.name AS name, n.summary AS summary, relevance`,
  },
  {
    label: 'Internet-exposed toxic combinations',
    query: `MATCH (net:Asset {id: 'entry:internet'}), (tz:TierZero)
MATCH p = shortestPath((net)-[:ATTACK*1..12]->(tz))
RETURN tz.name AS crownJewel, length(p) AS hops, [r IN relationships(p) | r.kind] AS techniques`,
  },
  {
    label: 'Top remediable choke candidates',
    query: `MATCH ()-[r:ATTACK]->()
WHERE r.remediable = true
RETURN r.cutId AS cutId, r.remediationTitle AS fix, r.sourceFile AS file, r.sourceLine AS line, count(r) AS edges
ORDER BY edges DESC
LIMIT 15`,
  },
  {
    label: 'Cluster asset breakdown',
    query: `MATCH (n:Asset)
RETURN n.label AS category, n.kind AS kind, count(n) AS count
ORDER BY count DESC`,
  },
];

export const DEFAULT_PR_BASE_YAML = `apiVersion: v1
kind: Namespace
metadata:
  name: prod
  labels:
    pod-security.kubernetes.io/enforce: restricted
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: api-sa, namespace: prod }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: release-sa, namespace: prod }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: public-api
  namespace: prod
  labels: { app: public-api }
spec:
  template:
    metadata: { labels: { app: public-api } }
    spec:
      serviceAccountName: api-sa
      containers: [{ name: api, image: acme/api:1.2 }]
---
apiVersion: v1
kind: Service
metadata: { name: public-api-lb, namespace: prod }
spec:
  type: LoadBalancer
  selector: { app: public-api }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: release-bot
  namespace: prod
  labels: { app: release-bot }
spec:
  template:
    metadata: { labels: { app: release-bot } }
    spec:
      serviceAccountName: release-sa
      containers: [{ name: bot, image: acme/release-bot:2.0 }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: release-bot-admin }
subjects: [{ kind: ServiceAccount, name: release-sa, namespace: prod }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin }`;

export const DEFAULT_PR_HEAD_YAML = `${DEFAULT_PR_BASE_YAML}
---
# PR #412 adds pods/exec for "quick production debugging"
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: api-debug-helper, namespace: prod }
rules:
  - apiGroups: [""]
    resources: ["pods/exec"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: api-debug-binding, namespace: prod }
subjects: [{ kind: ServiceAccount, name: api-sa, namespace: prod }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: api-debug-helper }`;

export const MinimalCutView: React.FC<{
  audit: AuditReport;
  activeCutIds: string[];
  onApplyCutSequence: (cutIds: string[]) => void;
}> = ({ audit, activeCutIds, onApplyCutSequence }) => {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const copyText = (id: string, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1500);
  };

  const allStepCuts = audit.minimalCutPlan.map((s) => s.cutId);

  return (
    <div className="workspace-full" style={{ maxWidth: 1080 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 16, marginBottom: 20 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: '1.35rem', letterSpacing: '-0.025em' }}>
            Minimal-cut remediation plan for {audit.clusterName}
          </h1>
          <p style={{ margin: '6px 0 0 0', color: 'var(--text-secondary)', fontSize: 'var(--text-body)', maxWidth: '65ch' }}>
            Computed inside Relate via counterfactual O(V+E) <code>shortestPath</code> simulation (MVCC rollback in Native CLI; reversible edge-type isolation in Browser WASM). Applying these {audit.minimalCutPlan.length} targeted changes drops Tier Zero exposure from{' '}
            <strong className="tabular">{audit.summary.tierZeroExposurePct}%</strong> to{' '}
            <strong className="tabular" style={{ color: 'var(--safe)' }}>0%</strong>.
          </p>
        </div>

        {allStepCuts.length > 0 && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
            <button
              type="button"
              className="action-btn"
              onClick={() =>
                downloadTextFile(
                  `kubecut-fix-${slugifyClusterName(audit.clusterName)}.sh`,
                  formatRemediationScript(audit),
                  'text/x-shellscript;charset=utf-8'
                )
              }
            >
              <Download size={14} />
              Download .sh script
            </button>
            <button
              type="button"
              className="action-btn action-btn-primary"
              onClick={() => onApplyCutSequence([...new Set([...activeCutIds, ...allStepCuts])])}
            >
              <Scissors size={14} />
              Simulate all {allStepCuts.length} fixes in graph
            </button>
          </div>
        )}
      </div>

      {audit.minimalCutPlan.length === 0 ? (
        <div style={{ padding: 20, background: 'var(--safe-surface)', border: '1px solid var(--safe)', borderRadius: 8 }}>
          Cluster is already at 0% Tier Zero exposure under current simulation cuts.
        </div>
      ) : (
        <div>
          {audit.minimalCutPlan.map((step) => (
            <div
              key={step.cutId}
              style={{
                padding: '16px 0',
                borderTop: '1px solid var(--border-hairline)',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
                <div style={{ fontSize: 'var(--text-heading)', fontWeight: 600 }}>
                  Step {step.step}. {step.title}
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 14, fontSize: 'var(--text-compact)' }}>
                  <span className="tabular" style={{ color: 'var(--safe)', fontWeight: 600 }}>
                    -{step.pathsBrokenThisStep} paths ({step.pathsRemainingAfter} remaining)
                  </span>
                  <span className="tabular" style={{ color: 'var(--text-secondary)' }}>
                    Exposure after: {step.exposurePctAfter}%
                  </span>
                  <button
                    type="button"
                    className="action-btn"
                    style={{ height: 28 }}
                    onClick={() => copyText(step.cutId, step.patch)}
                  >
                    {copiedId === step.cutId ? <Check size={13} /> : <Copy size={13} />}
                    {copiedId === step.cutId ? 'Copied' : 'Copy fix'}
                  </button>
                </div>
              </div>
              <div className="mono" style={{ fontSize: 'var(--text-compact)', color: 'var(--text-muted)', marginTop: 4 }}>
                {step.sourceFile}:{step.sourceLine} · cutId={step.cutId}
              </div>
              <pre className="code-block">{step.patch}</pre>
            </div>
          ))}
        </div>
      )}

      {audit.telemetry.length > 0 && (
        <div style={{ marginTop: 28, paddingTop: 18, borderTop: '1px solid var(--border-strong)' }}>
          <h2 className="section-heading">Relate Cypher query telemetry ({audit.totalRelateMs.toFixed(2)} ms total)</h2>
          <table className="data-table">
            <thead>
              <tr>
                <th>Stage</th>
                <th>Rows</th>
                <th>Engine time</th>
              </tr>
            </thead>
            <tbody>
              {audit.telemetry.map((t, i) => (
                <tr key={i}>
                  <td>{t.name}</td>
                  <td className="tabular">{t.rowCount}</td>
                  <td className="tabular mono" style={{ color: 'var(--accent)' }}>{t.elapsedMs.toFixed(3)} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
          <pre className="code-block" style={{ marginTop: 12 }}>{CYPHER_QUERIES.countRemainingActive}</pre>
        </div>
      )}
    </div>
  );
};

export const PrDiffView: React.FC<{
  onRunDiff: (baseYaml: string, headYaml: string) => Promise<ManifestDiffReport>;
}> = ({ onRunDiff }) => {
  const [baseYaml, setBaseYaml] = useState(DEFAULT_PR_BASE_YAML);
  const [headYaml, setHeadYaml] = useState(DEFAULT_PR_HEAD_YAML);
  const [diff, setDiff] = useState<ManifestDiffReport | null>(null);
  const [running, setRunning] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [copiedMd, setCopiedMd] = useState(false);

  const handleRun = async () => {
    setRunning(true);
    setErr(null);
    try {
      const res = await onRunDiff(baseYaml, headYaml);
      setDiff(res);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="workspace-full" style={{ maxWidth: 1240 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: '1.35rem', letterSpacing: '-0.025em' }}>
            Pull-request RBAC security gate
          </h1>
          <p style={{ margin: '4px 0 0 0', color: 'var(--text-secondary)', fontSize: 'var(--text-body)' }}>
            Compares base vs. proposed manifests in two isolated Relate WASM graphs and blocks PRs that open new multi-hop paths to Tier Zero.
          </p>
        </div>
        <button type="button" className="action-btn action-btn-primary" onClick={handleRun} disabled={running}>
          <Play size={14} />
          {running ? 'Evaluating in Relate...' : 'Run PR gate'}
        </button>
      </div>

      <div className="two-col-grid">
        <div>
          <label style={{ display: 'block', marginBottom: 6, fontSize: 'var(--text-compact)', fontWeight: 600, color: 'var(--text-secondary)' }}>
            Base branch manifest (main)
          </label>
          <textarea className="yaml-editor" value={baseYaml} onChange={(e) => setBaseYaml(e.target.value)} spellCheck={false} />
        </div>
        <div>
          <label style={{ display: 'block', marginBottom: 6, fontSize: 'var(--text-compact)', fontWeight: 600, color: 'var(--text-secondary)' }}>
            Proposed PR manifest (head)
          </label>
          <textarea className="yaml-editor" value={headYaml} onChange={(e) => setHeadYaml(e.target.value)} spellCheck={false} />
        </div>
      </div>

      {err && (
        <div style={{ marginTop: 16, padding: 12, background: 'var(--danger-surface)', border: '1px solid var(--danger)', borderRadius: 6 }}>
          {err}
        </div>
      )}

      {diff && (
        <div style={{ marginTop: 22, paddingTop: 18, borderTop: '1px solid var(--border-strong)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 18, marginBottom: 14 }}>
            <span
              style={{
                fontSize: '1.15rem',
                fontWeight: 700,
                color: diff.verdict === 'FAIL' ? 'var(--danger)' : 'var(--safe)',
              }}
            >
              Gate verdict: {diff.verdict}
            </span>
            <span className="tabular" style={{ color: 'var(--text-secondary)', fontSize: 'var(--text-body)' }}>
              Exposure: {diff.baseSummary.tierZeroExposurePct}% -&gt; {diff.headSummary.tierZeroExposurePct}% ({diff.riskDeltaPct >= 0 ? '+' : ''}
              {diff.riskDeltaPct}%)
            </span>
            <span className="tabular" style={{ color: 'var(--danger)', fontSize: 'var(--text-body)', fontWeight: 600 }}>
              +{diff.introducedPaths.length} introduced path(s)
            </span>
            <span className="tabular" style={{ color: 'var(--safe)', fontSize: 'var(--text-body)' }}>
              -{diff.resolvedPaths.length} resolved
            </span>
            <button
              type="button"
              className="action-btn"
              style={{ marginLeft: 'auto', height: 28 }}
              onClick={async () => {
                await copyToClipboard(formatDiffAsMarkdown(diff));
                setCopiedMd(true);
                setTimeout(() => setCopiedMd(false), 1500);
              }}
            >
              {copiedMd ? <Check size={13} /> : <Copy size={13} />}
              {copiedMd ? 'Copied Markdown' : 'Copy PR Markdown'}
            </button>
          </div>

          {diff.introducedPaths.length > 0 && (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Hops</th>
                  <th>Newly introduced attack chain</th>
                </tr>
              </thead>
              <tbody>
                {diff.introducedPaths.map((p) => (
                  <tr key={p.id}>
                    <td className={p.isToxicCombination ? 'status-cell-warn' : 'status-cell-fail'}>
                      {p.isToxicCombination ? 'Toxic' : p.severity}
                    </td>
                    <td className="tabular">{p.hops}</td>
                    <td className="mono">{p.nodes.map((n) => `${n.kind}/${n.name}`).join(' -> ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </div>
  );
};

export const CypherConsoleView: React.FC<{
  onRunCypher: (query: string) => Promise<RelateQueryResult>;
}> = ({ onRunCypher }) => {
  const [query, setQuery] = useState(PRESET_CYPHER_QUERIES[0].query);
  const [result, setResult] = useState<RelateQueryResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [copiedQuery, setCopiedQuery] = useState(false);

  const execute = async (q = query) => {
    setRunning(true);
    setError(null);
    try {
      const res = await onRunCypher(q);
      setResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="workspace-full" style={{ maxWidth: 1200 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, marginBottom: 14 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: '1.35rem', letterSpacing: '-0.025em' }}>
            Live Relate Cypher 25 console
          </h1>
          <p style={{ margin: '4px 0 0 0', color: 'var(--text-secondary)', fontSize: 'var(--text-body)' }}>
            Execute Cypher directly against the in-browser Relate WebAssembly engine.
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <select
            className="cluster-select"
            aria-label="Preset Cypher query"
            onChange={(e) => {
              const found = PRESET_CYPHER_QUERIES[Number(e.target.value)];
              if (found) {
                setQuery(found.query);
                void execute(found.query);
              }
            }}
          >
            {PRESET_CYPHER_QUERIES.map((pq, idx) => (
              <option key={pq.label} value={idx}>
                Preset: {pq.label}
              </option>
            ))}
          </select>
          <button type="button" className="action-btn action-btn-primary" onClick={() => execute()} disabled={running} title="Run query (Ctrl+Enter)">
            <Play size={14} />
            {running ? 'Running...' : 'Run Cypher'}
          </button>
        </div>
      </div>

      <textarea
        className="yaml-editor"
        style={{ minHeight: 150 }}
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        onKeyDown={(e) => {
          if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
            e.preventDefault();
            void execute();
          }
        }}
        spellCheck={false}
      />

      {error && (
        <div style={{ marginTop: 14, padding: 12, background: 'var(--danger-surface)', border: '1px solid var(--danger)', borderRadius: 6 }} className="mono">
          {error}
        </div>
      )}

      {result && (
        <div style={{ marginTop: 18 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8, fontSize: 'var(--text-compact)', color: 'var(--text-secondary)', gap: 10 }}>
            <span className="tabular">{result.rows.length} row(s) returned</span>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <span className="mono tabular" style={{ color: 'var(--accent)' }}>
                Relate WASM execution: {result.elapsedMs.toFixed(3)} ms
              </span>
              <button
                type="button"
                className="action-btn"
                style={{ height: 26, padding: '0 8px' }}
                onClick={async () => {
                  await copyToClipboard(query);
                  setCopiedQuery(true);
                  setTimeout(() => setCopiedQuery(false), 1500);
                }}
              >
                {copiedQuery ? <Check size={12} /> : <Copy size={12} />}
                {copiedQuery ? 'Copied' : 'Copy Cypher'}
              </button>
              <button
                type="button"
                className="action-btn"
                style={{ height: 26, padding: '0 8px' }}
                onClick={() =>
                  downloadTextFile(
                    'kubecut-cypher-result.json',
                    JSON.stringify(result.rows, null, 2),
                    'application/json'
                  )
                }
              >
                <Download size={12} />
                Export JSON
              </button>
            </div>
          </div>
          <div style={{ overflowX: 'auto', border: '1px solid var(--border-hairline)', borderRadius: 6 }}>
            <table className="data-table">
              <thead>
                <tr>
                  {result.columns.map((c) => (
                    <th key={c} className="mono">{c}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {result.rows.slice(0, 100).map((row, ri) => (
                  <tr key={ri}>
                    {result.columns.map((c) => (
                      <td key={c} className="mono">
                        {typeof row[c] === 'object' && row[c] !== null
                          ? JSON.stringify(row[c])
                          : String(row[c] ?? '')}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};

export const BenchmarkView: React.FC<{
  onRunBenchmark: () => Promise<{
    accuracy: AccuracyBenchmarkSummary;
    scale: {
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
    };
  }>;
}> = ({ onRunBenchmark }) => {
  const [data, setData] = useState<Awaited<ReturnType<typeof onRunBenchmark>> | null>(null);
  const [running, setRunning] = useState(false);

  const run = async () => {
    setRunning(true);
    try {
      setData(await onRunBenchmark());
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="workspace-full" style={{ maxWidth: 1180 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 16, marginBottom: 20 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: '1.35rem', letterSpacing: '-0.025em' }}>
            Reproducible accuracy &amp; enterprise-scale benchmark
          </h1>
          <p style={{ margin: '4px 0 0 0', color: 'var(--text-secondary)', fontSize: 'var(--text-body)', maxWidth: '68ch' }}>
            Runs all 30 Kubernetes &amp; Cloud IAM scenarios (22 attack chains + 8 hardened negative controls) plus a 587-node multi-tenant stress cluster live inside Relate WebAssembly with zero API keys.
          </p>
        </div>
        <button type="button" className="action-btn action-btn-primary" onClick={run} disabled={running}>
          <Play size={14} />
          {running ? 'Running 30 scenarios in WASM...' : 'Run live benchmark'}
        </button>
      </div>

      {data && (
        <>
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(4, 1fr)',
              gap: 16,
              padding: '16px 0',
              borderTop: '1px solid var(--border-hairline)',
              borderBottom: '1px solid var(--border-hairline)',
              marginBottom: 20,
            }}
          >
            <div className="metric-cell">
              <span className="metric-label">KubeCut (Relate Graph)</span>
              <span className="metric-number tabular status-value-safe">
                {data.accuracy.relate.correct}/{data.accuracy.totalScenarios} ({data.accuracy.relate.accuracyPct}%)
              </span>
              <span className="metric-sub">
                Precision {data.accuracy.relate.precisionPct}% · Recall {data.accuracy.relate.recallPct}% · {data.accuracy.relate.medianQueryMs} ms median
              </span>
            </div>
            <div className="metric-cell">
              <span className="metric-label">Flat Single-Hop Linter</span>
              <span className="metric-number tabular status-value-danger">
                {data.accuracy.flatBaseline.correct}/{data.accuracy.totalScenarios} ({data.accuracy.flatBaseline.accuracyPct}%)
              </span>
              <span className="metric-sub">
                {data.accuracy.flatBaseline.fp} false positives · {data.accuracy.flatBaseline.fn} missed multi-hop chains
              </span>
            </div>
            <div className="metric-cell">
              <span className="metric-label">Enterprise Stress Graph</span>
              <span className="metric-number tabular">
                {data.scale.nodes} nodes
              </span>
              <span className="metric-sub">
                {data.scale.resourcesParsed} manifests · {data.scale.edges} attack edges
              </span>
            </div>
            <div className="metric-cell">
              <span className="metric-label">WASM Shortest-Path Time</span>
              <span className="metric-number tabular mono" style={{ color: 'var(--accent)' }}>
                {data.scale.shortestPathMs.toFixed(1)} ms
              </span>
              <span className="metric-sub">
                {data.scale.pathsFound} paths -&gt; 0% in {data.scale.minimalCutSteps} cuts
              </span>
            </div>
          </div>

          <table className="data-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Category</th>
                <th>Scenario</th>
                <th>Expected</th>
                <th>Relate Graph</th>
                <th>Flat Linter</th>
                <th>Hops</th>
                <th>Query ms</th>
              </tr>
            </thead>
            <tbody>
              {data.accuracy.results.map((r) => (
                <tr key={r.id}>
                  <td className="mono">{r.id}</td>
                  <td>{r.category}</td>
                  <td>{r.name}</td>
                  <td>{r.expected ? 'Reachable' : 'Safe'}</td>
                  <td className={r.relateCorrect ? 'status-cell-pass' : 'status-cell-fail'}>
                    {r.relateCorrect ? 'PASS' : 'FAIL'}
                  </td>
                  <td className={r.flatCorrect ? 'status-cell-pass' : 'status-cell-fail'}>
                    {r.flatCorrect ? 'PASS' : 'MISS'}
                  </td>
                  <td className="tabular">{r.shortestHops ?? '-'}</td>
                  <td className="tabular mono">{r.relateQueryMs.toFixed(2)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </div>
  );
};
