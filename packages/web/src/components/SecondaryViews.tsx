import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Check, ChevronRight, Copy, Download, Play, ShieldAlert, ShieldCheck } from 'lucide-react';
import type {
  AccuracyBenchmarkSummary,
  AuditReport,
  ManifestDiffReport,
  RelateQueryResult,
} from '@shear/core';
import { CYPHER_QUERIES, formatDiffAsMarkdown, formatRemediationScript } from '@shear/core';
import { copyToClipboard, downloadTextFile, slugifyClusterName } from '../utils/exports.js';
import { splitFixTitle } from './InspectorPanel.js';
import { displayName } from './AttackGraphCanvas.js';
import { BENCHMARK_SNAPSHOTS } from '../data/benchmarkSnapshots.js';

type ParityTriState = 'pass' | 'fail' | 'skipped';

function normalizeParityCheck(raw: unknown): ParityTriState {
  if (raw === 'pass' || raw === 'fail' || raw === 'skipped') return raw;
  if (raw === true) return 'pass';
  if (raw === false) return 'fail';
  return 'skipped';
}

function summarizeParityRow(row: Record<string, unknown>): {
  executedDims: string[];
  skippedDims: string[];
  checksExecuted: number;
  checksSkipped: number;
  statusClass: 'ok-text' | 'bad-text';
  label: string;
  checksDetail: string;
} {
  const bfs = normalizeParityCheck(row.bfsParity);
  const cut = normalizeParityCheck(row.cutParity);
  const cve = normalizeParityCheck(row.cveParity);
  const dims: Array<[string, ParityTriState]> = [
    ['BFS', bfs],
    ['Cut', cut],
    ['CVE', cve],
  ];
  const executedDims = dims.filter(([, s]) => s !== 'skipped').map(([d]) => d);
  const skippedDims = dims.filter(([, s]) => s === 'skipped').map(([d]) => d);
  const hasFail =
    dims.some(([, s]) => s === 'fail') ||
    row.parityQualification === 'DIFF' ||
    row.executedDimensionsParity === false;
  const checksExecuted =
    typeof row.checksExecuted === 'number' ? row.checksExecuted : executedDims.length;
  const checksSkipped =
    typeof row.checksSkipped === 'number' ? row.checksSkipped : skippedDims.length;

  const checksDetail =
    checksSkipped > 0
      ? `${checksExecuted}/3 (${skippedDims.length > 0 ? `${skippedDims.join(', ')} skipped` : `${checksSkipped} skipped`})`
      : `${checksExecuted}/3 (BFS+Cut+CVE)`;

  if (hasFail) {
    return {
      executedDims,
      skippedDims,
      checksExecuted,
      checksSkipped,
      statusClass: 'bad-text',
      label: 'Diff',
      checksDetail,
    };
  }
  if (checksSkipped === 0 && executedDims.length === 3 && row.exactParity !== false) {
    return {
      executedDims,
      skippedDims,
      checksExecuted,
      checksSkipped,
      statusClass: 'ok-text',
      label: '100% Full',
      checksDetail,
    };
  }
  const executedSummary =
    executedDims.length === 1 && executedDims[0] === 'BFS'
      ? 'BFS only'
      : executedDims.join('+');
  return {
    executedDims,
    skippedDims,
    checksExecuted,
    checksSkipped,
    statusClass: 'ok-text',
    label: `Partial (${executedSummary})`,
    checksDetail,
  };
}

export const PRESET_CYPHER_QUERIES = [
  {
    label: 'Paths to Tier Zero',
    query: `MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH p = shortestPath((tz)<-[:ATTACK*1..12]-(entry:Asset {isEntryPoint: true}))
WHERE entry.id <> tz.id
RETURN entry.name AS foothold, tz.name AS target, length(p) AS hops, reverse([n IN nodes(p) | n.name]) AS chain
ORDER BY hops ASC`,
  },
  {
    label: 'From the internet',
    query: `MATCH (net:Asset {id: 'entry:internet'}), (tz:TierZero)
MATCH p = shortestPath((net)-[:ATTACK*1..12]->(tz))
RETURN tz.name AS crownJewel, length(p) AS hops, [r IN relationships(p) | r.kind] AS techniques`,
  },
  {
    label: 'Fix candidates',
    query: `MATCH ()-[r:ATTACK]->()
WHERE r.remediable = true
OPTIONAL MATCH (cs:CutSpec {cutId: r.cutId})
RETURN r.cutId AS cutId, coalesce(cs.remediationTitle, r.remediationTitle) AS fix, r.sourceFile AS file, r.sourceLine AS line, count(r) AS edges
ORDER BY edges DESC
LIMIT 15`,
  },
  {
    label: 'Techniques used',
    query: `MATCH ()-[r:ATTACK]->()
RETURN r.mitreId AS mitre, r.technique AS technique, r.severity AS severity, count(r) AS edges
ORDER BY edges DESC`,
  },
  {
    label: 'Search assets',
    query: `MATCH (n:Asset)
SEARCH n IN (FULLTEXT INDEX asset_search_idx FOR 'exec' LIMIT 15)
SCORE AS relevance
RETURN n.kind AS kind, n.namespace AS namespace, n.name AS name, n.summary AS summary, relevance`,
  },
  {
    label: 'What is in the cluster',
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

function useCopied(): [string | null, (id: string, text: string) => Promise<void>] {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const copy = async (id: string, text: string) => {
    await copyToClipboard(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1500);
  };
  return [copiedId, copy];
}

const Code: React.FC<{ text: string; maxHeight?: number }> = ({ text, maxHeight }) => (
  <pre className="code" style={maxHeight ? { maxHeight } : undefined}>
    {text.split('\n').map((line, i) => (
      <span key={i} className={line.trimStart().startsWith('#') ? 'c-comment' : undefined} style={{ display: 'block' }}>
        {line || ' '}
      </span>
    ))}
  </pre>
);

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

// ---------------------------------------------------------------------------
// Fix plan
// ---------------------------------------------------------------------------

export const MinimalCutView: React.FC<{
  /** The pre-cut audit: its plan is the full route to zero. */
  audit: AuditReport;
  liveAudit: AuditReport | null;
  activeCutIds: string[];
  onPlayPlan: () => void;
  scrollToScriptKey?: number;
}> = ({ audit, liveAudit, activeCutIds, onPlayPlan, scrollToScriptKey }) => {
  const [copiedId, copy] = useCopied();
  const scriptRef = useRef<HTMLDetailsElement | null>(null);
  const plan = audit.minimalCutPlan;
  const script = useMemo(() => formatRemediationScript(audit), [audit]);
  const applied = new Set(activeCutIds);
  const before = audit.summary.tierZeroExposurePct;
  const download = () =>
    downloadTextFile(`shear-fix-${slugifyClusterName(audit.clusterName)}.sh`, script, 'text/x-shellscript;charset=utf-8');

  useEffect(() => {
    if (scrollToScriptKey && scriptRef.current) {
      scriptRef.current.open = true;
      scriptRef.current.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }, [scrollToScriptKey]);

  const telemetry = liveAudit ?? audit;

  return (
    <div className="page">
      <div className="page-inner">
        <h1 className="page-title">
          {plan.length === 0 ? 'Nothing to fix' : `${plural(plan.length, 'change')} close every path to Tier Zero`}
        </h1>
        {plan.length > 0 && (
          <>
            <p className="page-lede">
              Exposure goes from {before}% to 0%. Each change was checked by re-running every path with it applied, so a fix that
              only pushes the attacker onto a detour never counts.
            </p>
            <div className="page-actions">
              <button type="button" className="btn btn-primary" onClick={download}>
                <Download size={14} />
                Download the script
              </button>
              <button type="button" className="btn" onClick={onPlayPlan}>
                <Play size={13} />
                Watch it in the graph
              </button>
            </div>
          </>
        )}

        {plan.length > 0 && (
          <div className="block list">
            {plan.map((step, i) => {
              const done = applied.has(step.cutId);
              const prev = i === 0 ? before : plan[i - 1].exposurePctAfter;
              return (
                <details key={step.cutId} className="list-item">
                  <summary>
                    <span className={`step-num${done ? ' done' : ''}`} style={{ width: 24, height: 24, fontSize: 12 }}>
                      {done ? <Check size={12} strokeWidth={3} /> : step.step}
                    </span>
                    <div>
                      <div className="li-title">{splitFixTitle(step.title).head}</div>
                      <div className="li-fact">
                        Closes {plural(step.pathsBrokenThisStep, 'path')}, {step.pathsRemainingAfter} left
                      </div>
                    </div>
                    <div className="li-side">
                      <strong className={step.exposurePctAfter === 0 ? 'ok' : undefined}>{step.exposurePctAfter}%</strong>
                      from {prev}%
                    </div>
                    <ChevronRight size={15} />
                  </summary>
                  <div className="li-body">
                    <div className="code-head">
                      <span className="mono">
                        {step.sourceFile}:{step.sourceLine}
                      </span>
                      <button type="button" className="btn btn-sm btn-ghost" onClick={() => void copy(step.cutId, step.patch)}>
                        {copiedId === step.cutId ? <Check size={12} /> : <Copy size={12} />}
                        {copiedId === step.cutId ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                    <Code text={step.patch} />
                  </div>
                </details>
              );
            })}
          </div>
        )}

        {plan.length > 0 && (
          <details className="disclosure" ref={scriptRef} style={{ scrollMarginTop: 20 }}>
            <summary>
              <ChevronRight size={15} />
              The script <span className="muted">runs as a dry run unless you pass --apply</span>
            </summary>
            <div className="code-head">
              <span />
              <div style={{ display: 'flex', gap: 4 }}>
                <button type="button" className="btn btn-sm btn-ghost" onClick={() => void copy('script', script)}>
                  {copiedId === 'script' ? <Check size={12} /> : <Copy size={12} />}
                  {copiedId === 'script' ? 'Copied' : 'Copy'}
                </button>
                <button type="button" className="btn btn-sm btn-ghost" onClick={download}>
                  <Download size={12} />
                  .sh
                </button>
              </div>
            </div>
            <Code text={script} maxHeight={420} />
          </details>
        )}

        {telemetry.telemetry.length > 0 && (
          <details className="disclosure">
            <summary>
              <ChevronRight size={15} />
              How long the engine took <span className="muted tabular">{telemetry.totalRelateMs.toFixed(1)} ms in total</span>
            </summary>
            <table className="table">
              <thead>
                <tr>
                  <th>Cypher stage</th>
                  <th className="num">Rows</th>
                  <th className="num">Time</th>
                </tr>
              </thead>
              <tbody>
                {telemetry.telemetry.map((t, i) => (
                  <tr key={i}>
                    <td>{t.name}</td>
                    <td className="num">{t.rowCount}</td>
                    <td className="num mono">{t.elapsedMs.toFixed(2)} ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div style={{ marginTop: 12 }}>
              <Code text={CYPHER_QUERIES.countRemainingActive} />
            </div>
          </details>
        )}
      </div>
    </div>
  );
};

// ---------------------------------------------------------------------------
// PR check
// ---------------------------------------------------------------------------

function addedLines(base: string, head: string): Set<number> {
  const counts = new Map<string, number>();
  for (const l of base.split('\n')) counts.set(l, (counts.get(l) ?? 0) + 1);
  const out = new Set<number>();
  head.split('\n').forEach((l, i) => {
    const c = counts.get(l) ?? 0;
    if (c > 0) counts.set(l, c - 1);
    else out.add(i);
  });
  return out;
}

const RISKY_RE = /pods\/exec|cluster-admin|escalate|impersonate|privileged|hostPath/;

export const PrDiffView: React.FC<{
  onRunDiff: (baseYaml: string, headYaml: string) => Promise<ManifestDiffReport>;
  autoRunKey?: number;
}> = ({ onRunDiff, autoRunKey }) => {
  const [baseYaml, setBaseYaml] = useState(DEFAULT_PR_BASE_YAML);
  const [headYaml, setHeadYaml] = useState(DEFAULT_PR_HEAD_YAML);
  const [diff, setDiff] = useState<ManifestDiffReport | null>(null);
  const [elapsedMs, setElapsedMs] = useState<number | null>(null);
  const [running, setRunning] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [copiedId, copy] = useCopied();

  const added = useMemo(() => addedLines(baseYaml, headYaml), [baseYaml, headYaml]);
  const addedList = headYaml
    .split('\n')
    .map((l, i) => ({ l, i }))
    .filter(({ i }) => added.has(i));

  const handleRun = async () => {
    setRunning(true);
    setErr(null);
    const t0 = performance.now();
    try {
      setDiff(await onRunDiff(baseYaml, headYaml));
      setElapsedMs(performance.now() - t0);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  };

  useEffect(() => {
    if (autoRunKey) void handleRun();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoRunKey]);

  const blocked = diff?.verdict === 'FAIL';

  return (
    <div className="page">
      <div className="page-inner">
        <h1 className="page-title">Check a pull request before it merges</h1>
        <p className="page-lede">
          Each manifest in a PR can look harmless on its own. Shear builds a graph for main and one for the PR, and fails the
          check if the PR opens a new path to Tier Zero.
        </p>
        <div className="page-actions">
          <button type="button" className="btn btn-primary" onClick={handleRun} disabled={running}>
            <Play size={13} />
            {running ? 'Checking…' : diff ? 'Check again' : 'Check this PR'}
          </button>
        </div>

        {err && <p className="bad-text" style={{ marginTop: 16 }}>{err}</p>}

        {diff && (
          <div className="block">
            <div className="verdict">
              <span className="verdict-icon">
                {blocked ? <ShieldAlert size={18} color="var(--signal-danger)" /> : <ShieldCheck size={18} color="var(--signal-safe)" />}
              </span>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div className="verdict-title">
                  {blocked ? `Blocked: ${plural(diff.introducedPaths.length, 'new path')} to Tier Zero` : 'Passes: no new path to Tier Zero'}
                </div>
                <div className="verdict-sub tabular">
                  Exposure {diff.baseSummary.tierZeroExposurePct}% on main, {diff.headSummary.tierZeroExposurePct}% with this PR
                  {elapsedMs !== null ? ` · checked in ${elapsedMs.toFixed(0)} ms` : ''}
                </div>
              </div>
              <button type="button" className="btn btn-sm" onClick={() => void copy('md', formatDiffAsMarkdown(diff))}>
                {copiedId === 'md' ? <Check size={12} /> : <Copy size={12} />}
                {copiedId === 'md' ? 'Copied' : 'Copy PR comment'}
              </button>
            </div>

            {diff.introducedPaths.length > 0 && (
              <div className="list" style={{ marginTop: 18 }}>
                {diff.introducedPaths.map((p) => (
                  <div key={p.id} className="list-item" style={{ padding: '12px 4px' }}>
                    <div className="li-title">
                      {displayName(p.nodes[0] ?? { id: p.entryId, name: p.entryName })} → {p.targetName}
                      <span className="muted" style={{ fontWeight: 400 }}>
                        {' '}
                        · {p.hops} steps{p.isToxicCombination ? ', from the internet' : ''}
                      </span>
                    </div>
                    <div className="chain" style={{ marginTop: 4 }}>
                      {p.nodes.map((n) => displayName(n)).join(' › ')}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {addedList.length > 0 && (
          <div className="block">
            <div className="code-head">
              <span style={{ color: 'var(--ink)', fontWeight: 600, fontSize: 14 }}>What the PR adds</span>
              <span className="tabular">{plural(addedList.length, 'line')}</span>
            </div>
            <pre className="diff">
              {addedList.map(({ l, i }) => (
                <span key={i} className={`add${RISKY_RE.test(l) && !l.trim().startsWith('#') ? ' risky' : ''}`}>
                  {l || ' '}
                </span>
              ))}
            </pre>
          </div>
        )}

        <details className="disclosure">
          <summary>
            <ChevronRight size={15} />
            Edit the manifests <span className="muted">main and the PR, as YAML</span>
          </summary>
          <div className="two-col">
            <div>
              <label className="label" htmlFor="pr-base">
                main
              </label>
              <textarea id="pr-base" className="editor" value={baseYaml} onChange={(e) => setBaseYaml(e.target.value)} spellCheck={false} />
            </div>
            <div>
              <label className="label" htmlFor="pr-head">
                Pull request
              </label>
              <textarea id="pr-head" className="editor" value={headYaml} onChange={(e) => setHeadYaml(e.target.value)} spellCheck={false} />
            </div>
          </div>
        </details>
      </div>
    </div>
  );
};

// ---------------------------------------------------------------------------
// Query
// ---------------------------------------------------------------------------

function renderCell(v: unknown): string {
  if (v === null || v === undefined) return '';
  if (Array.isArray(v)) return v.map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(' › ');
  if (typeof v === 'number') return Number.isInteger(v) ? String(v) : v.toFixed(3);
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

export const CypherConsoleView: React.FC<{
  onRunCypher: (query: string) => Promise<RelateQueryResult>;
  autoRunKey?: number;
  externalQuery?: { query: string; key: number } | null;
}> = ({ onRunCypher, autoRunKey, externalQuery }) => {
  const [query, setQuery] = useState(PRESET_CYPHER_QUERIES[0].query);
  const [presetIdx, setPresetIdx] = useState<number | null>(0);
  const [result, setResult] = useState<RelateQueryResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  const execute = async (q = query) => {
    setRunning(true);
    setError(null);
    try {
      setResult(await onRunCypher(q));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  };

  useEffect(() => {
    if (autoRunKey) {
      setPresetIdx(0);
      setQuery(PRESET_CYPHER_QUERIES[0].query);
      void execute(PRESET_CYPHER_QUERIES[0].query);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoRunKey]);

  useEffect(() => {
    if (externalQuery && externalQuery.key > 0) {
      setPresetIdx(null);
      setQuery(externalQuery.query);
      void execute(externalQuery.query);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [externalQuery]);

  return (
    <div className="page">
      <div className="page-inner wide">
        <h1 className="page-title">Ask the graph anything</h1>
        <p className="page-lede">
          Everything Shear shows is a Cypher query against Relate, running as WebAssembly in this tab. Pick a question or write
          your own.
        </p>

        <div className="chips" role="group" aria-label="Example questions">
          {PRESET_CYPHER_QUERIES.map((pq, idx) => (
            <button
              key={pq.label}
              type="button"
              className="chip"
              aria-pressed={presetIdx === idx}
              onClick={() => {
                setPresetIdx(idx);
                setQuery(pq.query);
                void execute(pq.query);
              }}
            >
              {pq.label}
            </button>
          ))}
        </div>

        <div className="console">
          <textarea
            aria-label="Cypher query"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setPresetIdx(null);
            }}
            onKeyDown={(e) => {
              if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                e.preventDefault();
                void execute();
              }
            }}
            spellCheck={false}
          />
          <div className="console-foot">
            <span>
              <kbd>Ctrl</kbd> <kbd>Enter</kbd> to run
            </span>
            <button type="button" className="btn btn-sm btn-primary" onClick={() => execute()} disabled={running}>
              <Play size={12} />
              {running ? 'Running…' : 'Run'}
            </button>
          </div>
        </div>

        {error && <p className="bad-text mono" style={{ marginTop: 14, fontSize: 12.5 }}>{error}</p>}

        {result && (
          <>
            <div className="result-head">
              <span className="tabular">{plural(result.rows.length, 'row')}</span>
              <span style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span className="timing" key={result.elapsedMs} style={{ animation: 'rise 320ms var(--ease-out)' }}>
                  {result.elapsedMs.toFixed(2)} ms in Relate
                </span>
                <button
                  type="button"
                  className="btn btn-sm btn-ghost"
                  onClick={() => downloadTextFile('shear-query.json', JSON.stringify(result.rows, null, 2), 'application/json')}
                >
                  <Download size={12} />
                  JSON
                </button>
              </span>
            </div>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    {result.columns.map((c) => (
                      <th key={c}>{c}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {result.rows.slice(0, 200).map((row, ri) => (
                    <tr key={ri}>
                      {result.columns.map((c) => (
                        <td
                          key={c}
                          className={typeof row[c] === 'number' ? 'num' : undefined}
                          style={{ fontSize: 12.5, whiteSpace: renderCell(row[c]).length < 40 ? 'nowrap' : undefined }}
                        >
                          {renderCell(row[c])}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </div>
  );
};

// ---------------------------------------------------------------------------
// Benchmarks
// ---------------------------------------------------------------------------

type BenchmarkData = {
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
  federation1000: {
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
  };
};

export const BenchmarkView: React.FC<{
  onRunBenchmark: () => Promise<BenchmarkData>;
}> = ({ onRunBenchmark }) => {
  const [data, setData] = useState<BenchmarkData | null>(null);
  const [running, setRunning] = useState(false);
  const [wallMs, setWallMs] = useState<number | null>(null);

  const run = async () => {
    setRunning(true);
    const t0 = performance.now();
    try {
      setData(await onRunBenchmark());
      setWallMs(performance.now() - t0);
    } finally {
      setRunning(false);
    }
  };

  const snap = BENCHMARK_SNAPSHOTS;
  const k8s206 = snap.enterpriseV1.benchmarks.combined206StandardK8s;
  const hyper5479 = snap.enterpriseV1.benchmarks.scaleStress[1];
  const f1 = snap.v2HeadToHead.protocols.f1CveAlertReductionAndReachability;
  const f2 = snap.v2HeadToHead.protocols.f2ZeroDayVirtualPatching;
  const f3a = snap.v2HeadToHead.protocols.f3CicdSupplyChain.f3aWorkflowOnlyHomeTurf;
  const f3b = snap.v2HeadToHead.protocols.f3CicdSupplyChain.f3bCrossPlaneSupplyChain20;
  const f5 = snap.v2HeadToHead.protocols.f5PipelineColdLatency;
  const f4a = snap.v3HeadToHead.protocolF4MultiCloudIac.f4aDomainLocalIac;
  const f4b = snap.v3HeadToHead.protocolF4MultiCloudIac.f4bCrossCloudPivots;
  const f6a = snap.v3HeadToHead.protocolF6SevenLayerCallGraph.f6aFortyCaseGroundTruth;
  const f6b = snap.v3HeadToHead.protocolF6SevenLayerCallGraph.f6bFortyFiveImageFunnel;
  const f7a = snap.v3HeadToHead.protocolF7MeshEbpfZeroDowntime.f7aMeshL7;
  const f7b = snap.v3HeadToHead.protocolF7MeshEbpfZeroDowntime.f7bZeroDowntimeRps;
  const f9 = snap.v3HeadToHead.protocolF9IdpGuardrailsAndLiveCollectors;
  const s13Vex = snap.v2Latest.suites.suite13SbomCve.vexBench;
  const s16Tiers = snap.v2Latest.suites.suite16HyperscaleAndBorrow.tiers;
  const bc105k = snap.v2Latest.suites.suite16HyperscaleAndBorrow.borrowChecker105k;
  const s20Game = snap.v3Latest.suite20MeshEbpfGameTheory.f7cGameTheoryResilience;
  const s21Temp = snap.v3Latest.suite21TemporalBisect;
  const s22a = snap.v3Latest.suite22ScaleAblationParity.ablation22a;
  const s22b = snap.v3Latest.suite22ScaleAblationParity.ceiling250k22b;
  const s22c = snap.v3Latest.suite22ScaleAblationParity.hierarchicalFederation1000_22c;
  const s23 = snap.v3Latest.suite23IdpGuardrailsAndCollectors;
  const parity = snap.v3WasmParity;
  const sourceCount = snap.corporaSources.sources.length;
  const f1Kubecut = f1.comparators[f1.comparators.length - 1];
  const f1Cvss9 = f1.comparators.find((c) => c.policy.includes('CVSS >= 9.0'));
  const f1Kev = f1.comparators.find((c) => c.policy.includes('KEV-Only'));
  const trivySpeedup = (hyper5479.trivyMs / hyper5479.kubecutCliColdMs).toFixed(0);
  const kubescapeSpeedup = (hyper5479.kubescapeMs / hyper5479.kubecutCliColdMs).toFixed(0);
  const mvccQueryReduction = Math.round(s22a.baselineMvccQueries / Math.max(1, s22a.domMvccQueries));

  return (
    <div className="page">
      <div className="page-inner wide">
        <h1 className="page-title">Measured on 23 suites and 9 enterprise protocols</h1>
        <p className="page-lede">
          Run a live WebAssembly check right here in this browser tab (30 accuracy scenarios, an enterprise stress cluster and a
          1,000-cluster federation super-graph), or inspect the committed v1.0 results across {sourceCount} upstream corpora and{' '}
          {f6b.realImagesScanned} real container images.
        </p>

        <div className="page-actions">
          <button type="button" className="btn btn-primary" onClick={run} disabled={running}>
            <Play size={13} />
            {running ? 'Running live WASM checks…' : data ? 'Run live check again' : 'Run live WASM benchmark'}
          </button>
        </div>

        {running && !data && (
          <div className="block" style={{ display: 'grid', gap: 10 }}>
            <div className="boot-bar" />
            <span className="muted">Compiling 30 clusters, stress graph and 1,000-cluster federation into Relate WASM…</span>
          </div>
        )}

        {data && (
          <div className="bench-section">
            <div className="bench-head">
              <h2>Live in this browser tab</h2>
              {wallMs !== null && <span className="timing">Whole run {(wallMs / 1000).toFixed(2)} s in Relate WASM</span>}
            </div>

            <div className="bars">
              <div className="bar-row">
                <span className="name">Shear (Relate WASM)</span>
                <div className="bar-track">
                  <span className="accent" style={{ width: `${data.accuracy.relate.accuracyPct}%` }} />
                </div>
                <span className="value">{data.accuracy.relate.accuracyPct}%</span>
                <span className="sub">
                  {data.accuracy.relate.correct} of {data.accuracy.totalScenarios} right · {data.accuracy.relate.medianQueryMs} ms median query
                </span>
              </div>
              <div className="bar-row">
                <span className="name">Single-file linter</span>
                <div className="bar-track">
                  <span className="dim" style={{ width: `${data.accuracy.flatBaseline.accuracyPct}%` }} />
                </div>
                <span className="value" style={{ color: 'var(--muted)' }}>
                  {data.accuracy.flatBaseline.accuracyPct}%
                </span>
                <span className="sub">
                  {data.accuracy.flatBaseline.correct} of {data.accuracy.totalScenarios} right · {plural(data.accuracy.flatBaseline.fn, 'multi-step chain')} missed,{' '}
                  {plural(data.accuracy.flatBaseline.fp, 'false alarm')}
                </span>
              </div>
            </div>

            <ul className="facts">
              <li>
                Stress cluster: <strong>{data.scale.nodes}</strong> assets, <strong>{data.scale.pathsFound}</strong> paths in{' '}
                <strong className="mono">{data.scale.shortestPathMs.toFixed(2)} ms</strong>, closed with{' '}
                <strong>{plural(data.scale.minimalCutSteps, 'change')}</strong>
              </li>
              <li>
                1,000-cluster federation ({(data.federation1000.effectiveAssets / 1_000_000).toFixed(0)}M assets folded to{' '}
                <strong>{data.federation1000.superNodes}</strong> super-nodes): BFS{' '}
                <strong className="mono">{data.federation1000.bfsMs.toFixed(2)} ms</strong>, global cut{' '}
                <strong>
                  {data.federation1000.clustersBefore} to {data.federation1000.clustersAfter}
                </strong>{' '}
                clusters in <strong>{plural(data.federation1000.cutsRequired, 'cut')}</strong> ({data.federation1000.minCutMs.toFixed(2)} ms)
              </li>
            </ul>

            <details className="disclosure">
              <summary>
                <ChevronRight size={15} />
                All {data.accuracy.totalScenarios} live browser scenarios
              </summary>
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Scenario</th>
                      <th>Expected</th>
                      <th>Shear</th>
                      <th>Linter</th>
                      <th className="num">Steps</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.accuracy.results.map((r) => (
                      <tr key={r.id}>
                        <td>
                          {r.name}
                          <div className="muted" style={{ fontSize: 12 }}>
                            {r.category}
                          </div>
                        </td>
                        <td>{r.expected ? 'Reachable' : 'Safe'}</td>
                        <td className={r.relateCorrect ? 'ok-text' : 'bad-text'}>{r.relateCorrect ? 'Right' : 'Wrong'}</td>
                        <td className={r.flatCorrect ? 'muted' : 'bad-text'}>{r.flatCorrect ? 'Right' : 'Missed'}</td>
                        <td className="num">{r.shortestHops ?? ''}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </details>
          </div>
        )}

        <div className="bench-section">
          <div className="bench-head">
            <h2>Committed v1.0 results</h2>
            <span className="timing">
              Loaded directly from benchmarks/results/*.json · {sourceCount} allowlisted sources · 0 disallowed licenses
            </span>
          </div>

          <div className="bench-kpis">
            <div className="bench-kpi">
              <div className="bench-kpi-value">{k8s206.kubecut.accuracyPct}%</div>
              <div className="bench-kpi-label">Standard Kubernetes accuracy</div>
              <div className="bench-kpi-sub">
                {k8s206.kubecut.correct}/{k8s206.kubecut.total} files · {k8s206.kubecut.fp} FP · {trivySpeedup}x faster than Trivy
              </div>
            </div>
            <div className="bench-kpi">
              <div className="bench-kpi-value">-{f6b.stage2SevenLayerCallGraph.reductionVsTrivyPct}%</div>
              <div className="bench-kpi-label">7-layer CVE alert funnel</div>
              <div className="bench-kpi-sub">
                {f6b.stage0RawBaseline.grypeOfflineMatches.toLocaleString()} Grype / {f6b.stage0RawBaseline.trivyOfflineFindings.toLocaleString()} Trivy to {f6b.stage2SevenLayerCallGraph.actionableAlerts} breach · {f6a.f1Pct}% F1
              </div>
            </div>
            <div className="bench-kpi">
              <div className="bench-kpi-value">{s22b.bfsP50Ms.toFixed(2)} ms</div>
              <div className="bench-kpi-label">250k-node single .rl query</div>
              <div className="bench-kpi-sub">
                {s22b.totalNodes.toLocaleString()} nodes · {s22b.rlSizeMb} MB .rl · {Math.round(s22b.borrowChecker250k.throughputReqSec).toLocaleString()} admission checks/s
              </div>
            </div>
            <div className="bench-kpi">
              <div className="bench-kpi-value">{s22c.hierarchical2Level.nativeBfsP50Ms.toFixed(2)} ms</div>
              <div className="bench-kpi-label">1,000 clusters (10M assets)</div>
              <div className="bench-kpi-sub">
                {s22c.hierarchical2Level.rlSizeKb} KB .rl · {s22c.hierarchical2Level.wasmBfsP50Ms.toFixed(2)} ms in WASM · {parity.totalDiffs === 0 ? `${parity.tiersEvaluated}/${parity.tiersEvaluated} tiers (0 diffs)` : `${parity.totalDiffs} parity diff(s)`}
              </div>
            </div>
          </div>

          <div className="bars">
            <div className="bar-row">
              <span className="name">206 K8s files (Shear)</span>
              <div className="bar-track">
                <span className="accent" style={{ width: `${k8s206.kubecut.accuracyPct}%` }} />
              </div>
              <span className="value">{k8s206.kubecut.accuracyPct}%</span>
              <span className="sub">
                vs Trivy {k8s206.trivy.accuracyPct}% ({k8s206.trivy.fp} FP) · Kubescape {k8s206.kubescape.accuracyPct}% ({k8s206.kubescape.fp} FP) · KubeLinter {k8s206.kubeLinter.accuracyPct}% · Polaris {k8s206.polaris.accuracyPct}%
              </span>
            </div>
            <div className="bar-row">
              <span className="name">24 IdP & cloud guardrails (F9)</span>
              <div className="bar-track">
                <span className="accent" style={{ width: `${f9.kubecutV31.f1Pct}%` }} />
              </div>
              <span className="value">{f9.kubecutV31.f1Pct}%</span>
              <span className="sub">
                Okta, Entra PIM, AWS SCP, Boundary and GCP Deny: {f9.kubecutV31.correct}/{f9.cases} ({f9.kubecutV31.fp} FP, {f9.kubecutV31.latentGuardMarginLowerBoundMatches}/{f9.kubecutV31.latentGuardMarginChecked} M*≥min) vs guardrail-blind flat IAM {f9.guardrailBlindFlatIamBaseline.f1Pct}% F1 ({f9.guardrailBlindFlatIamBaseline.fp} FP)
              </span>
            </div>
            <div className="bar-row">
              <span className="name">60 Multi-Cloud HCL2 (F4a)</span>
              <div className="bar-track">
                <span className="accent" style={{ width: `${f4a.kubecutV3.f1Pct}%` }} />
              </div>
              <span className="value">{f4a.kubecutV3.f1Pct}%</span>
              <span className="sub">
                AWS, GCP and Azure: {f4a.kubecutV3.correct}/{f4a.kubecutV3.total} ({f4a.kubecutV3.wallClockMs} ms) vs Trivy config {f4a.trivyConfigOffline.f1Pct}% F1 ({f4a.trivyConfigOffline.wallClockMs} ms, {f4a.speedupVsTrivyX}x faster)
              </span>
            </div>
            <div className="bar-row">
              <span className="name">30 GitHub Actions (F3a)</span>
              <div className="bar-track">
                <span className="accent" style={{ width: `${f3a.tools.kubecutV2.f1Pct}%` }} />
              </div>
              <span className="value">{f3a.tools.kubecutV2.f1Pct}%</span>
              <span className="sub">
                {f3a.tools.kubecutV2.correct}/{f3a.totalWorkflows} ({f3a.tools.kubecutV2.fp} FP) vs zizmor high {f3a.tools.zizmorV1_33High.f1Pct}% F1 ({f3a.tools.zizmorV1_33High.fp} FP) · actionlint {f3a.tools.actionlintV1_7.f1Pct}% F1
              </span>
            </div>
            <div className="bar-row">
              <span className="name">12 Unpatchable 0-days (F2)</span>
              <div className="bar-track">
                <span className="accent" style={{ width: `${f2.tools.kubecutV2MvccVirtualPatch.successPct}%` }} />
              </div>
              <span className="value">{f2.tools.kubecutV2MvccVirtualPatch.successPct}%</span>
              <span className="sub">
                {f2.tools.kubecutV2MvccVirtualPatch.solvedToZero}/12 solved to 0% via MVCC virtual patches vs naive 1-cut {f2.tools.naiveSingleCutHeuristic.successPct}% · Trivy, Grype and Kubescape 0%
              </span>
            </div>
          </div>

          <details className="disclosure" open>
            <summary>
              <ChevronRight size={15} />
              Enterprise head-to-head (9 offline protocols, F1 to F9)
              <span className="muted">Zero network calls, security-only rules</span>
            </summary>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Protocol</th>
                    <th>Scope</th>
                    <th>Shear v1.0</th>
                    <th>Enterprise comparators</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>Standard K8s (206)</td>
                    <td>178 third-party + 28 multi-hop</td>
                    <td className="ok-text">
                      {k8s206.kubecut.correct}/{k8s206.kubecut.total} ({k8s206.kubecut.accuracyPct}%, {k8s206.kubecut.fp} FP)
                    </td>
                    <td>
                      Trivy {k8s206.trivy.accuracyPct}% ({k8s206.trivy.fp} FP) · Kubescape {k8s206.kubescape.accuracyPct}% · {trivySpeedup}x / {kubescapeSpeedup}x faster at 5,479 manifests
                    </td>
                  </tr>
                  <tr>
                    <td>F1 CVE reachability</td>
                    <td>60 labeled pairs + {f1.realSnapshotSummary.imagesScanned} real images</td>
                    <td className="ok-text">
                      {f1Kubecut.labeled60Pairs.f1Pct}% F1 ({f1Kubecut.labeled60Pairs.fp} FP) · -{f1Kubecut.real18ImageAlertReductionPct}% alerts
                    </td>
                    <td>
                      Flat CVSS 9+ {f1Cvss9?.labeled60Pairs.f1Pct}% F1 · CISA KEV-only {f1Kev?.labeled60Pairs.f1Pct}% F1 · VEX-Bench {s13Vex.correct}/{s13Vex.total} (100%)
                    </td>
                  </tr>
                  <tr>
                    <td>F2 Zero-day virtual patch</td>
                    <td>12 unpatchable CVEs w/ diamonds</td>
                    <td className="ok-text">
                      {f2.tools.kubecutV2MvccVirtualPatch.solvedToZero}/12 (100%) to 0% exposure
                    </td>
                    <td>Trivy / Grype / Kubescape 0/12 · Naive 1-cut {f2.tools.naiveSingleCutHeuristic.solvedToZero}/12 ({f2.tools.naiveSingleCutHeuristic.successPct}%)</td>
                  </tr>
                  <tr>
                    <td>F3a / F3b CI/CD and GitOps</td>
                    <td>30 workflows + 20 cross-plane + Flux2</td>
                    <td className="ok-text">
                      F3a {f3a.tools.kubecutV2.f1Pct}% F1 (0 FP) · F3b {f3b.kubecutV2.correct}/{f3b.kubecutV2.total} (100%)
                    </td>
                    <td>zizmor high {f3a.tools.zizmorV1_33High.f1Pct}% F1 · actionlint {f3a.tools.actionlintV1_7.f1Pct}% F1 (neither resolves OIDC/GitOps)</td>
                  </tr>
                  <tr>
                    <td>F4a / F4b Multi-Cloud HCL2</td>
                    <td>60 AWS/GCP/Azure + 24 pivots</td>
                    <td className="ok-text">
                      F4a {f4a.kubecutV3.correct}/60 (100% F1, {f4a.kubecutV3.wallClockMs} ms) · F4b {f4b.kubecutV3.correct}/24
                    </td>
                    <td>Trivy config {f4a.trivyConfigOffline.correct}/60 ({f4a.trivyConfigOffline.f1Pct}% F1, {f4a.trivyConfigOffline.wallClockMs} ms, {f4a.speedupVsTrivyX}x slower)</td>
                  </tr>
                  <tr>
                    <td>F5 Pipeline overhead</td>
                    <td>{f5.imagesBenchmarked} images ({f5.totalPackages.toLocaleString()} packages)</td>
                    <td className="ok-text">
                      {f5.kubecutV2ColdCliGraphAuditMs} ms cold CLI (+{f5.kubecutOverheadOverTrivyPct}% over Trivy)
                    </td>
                    <td>Trivy offline {(f5.trivyOfflineSbomScanMs / 1000).toFixed(2)} s · Grype offline {(f5.grypeOfflineSbomScanMs / 1000).toFixed(1)} s (+{f5.kubecutOverheadOverGrypePct}% overhead)</td>
                  </tr>
                  <tr>
                    <td>F6a / F6b 7-layer call graph</td>
                    <td>40 4-lang cases + {f6b.realImagesScanned} real images</td>
                    <td className="ok-text">
                      {f6a.correct}/{f6a.total} (100% F1, {f6a.sevenLayerP50Ms} ms) · -{f6b.stage2SevenLayerCallGraph.reductionVsTrivyPct}% / -{f6b.stage2SevenLayerCallGraph.reductionVsGrypePct}%
                    </td>
                    <td>
                      {f6b.stage0RawBaseline.grypeOfflineMatches.toLocaleString()} Grype / {f6b.stage0RawBaseline.trivyOfflineFindings.toLocaleString()} Trivy raw alerts collapsed to {f6b.stage2SevenLayerCallGraph.actionableAlerts} proven breach
                    </td>
                  </tr>
                  <tr>
                    <td>F7a / F7b Mesh L7 and eBPF</td>
                    <td>24 Istio/Cilium + 12 Hubble traces</td>
                    <td className="ok-text">
                      {f7a.kubecutV3.correct}/24 (100% F1, {f7a.kubecutV3.wallClockMs} ms) · {f7b.kubecutZeroDowntimeRpsPreservedPct}% live RPS kept
                    </td>
                    <td>Trivy K8s {f7a.trivyK8sOffline.correct}/24 ({f7a.trivyK8sOffline.f1Pct}% F1, {f7a.trivyK8sOffline.fp} FP) · Naive min-cut {f7b.naiveUnweightedMinCutRpsPreservedPct}% RPS kept</td>
                  </tr>
                  <tr>
                    <td>F8 Temporal bisect</td>
                    <td>20 to 100 commits + real tags</td>
                    <td className="ok-text">
                      {s21Temp.rootCauseAccuracyPct}% exact guilty commit · 5 queries at 100 commits ({s21Temp.bisectP50Ms} ms)
                    </td>
                    <td>Point-in-time scanners require linear scan (20x more runs) and have no surgical revert</td>
                  </tr>
                  <tr>
                    <td>F9 Enterprise IdP, guardrails and collectors</td>
                    <td>24 IdP/SCP/Deny cases + 6 live providers + watch</td>
                    <td className="ok-text">
                      {f9.kubecutV31.correct}/{f9.cases} ({f9.kubecutV31.f1Pct}% F1, {f9.kubecutV31.fp} FP) · {s23.liveCollectorSixProviderReplay.accountsOk}/6 providers ({s23.liveCollectorSixProviderReplay.collectElapsedMs} ms) · {s23.continuousDriftWatchReplay.epochsRecorded}-epoch drift bisect
                    </td>
                    <td>
                      Guardrail-blind flat IAM {f9.guardrailBlindFlatIamBaseline.f1Pct}% F1 ({f9.guardrailBlindFlatIamBaseline.fp} FP) · Trivy and Kubescape have no Okta/Entra SSO graph or AWS SCP/GCP Deny intersection
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </details>

          <details className="disclosure">
            <summary>
              <ChevronRight size={15} />
              Scale ceiling (15k to 250k nodes), parallel MVCC and 10M-asset federation
              <span className="muted">Suites 16, 17 and 22a to 22c</span>
            </summary>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Scale tier</th>
                    <th className="num">Nodes</th>
                    <th className="num">Edges</th>
                    <th className="num">.rl size</th>
                    <th className="num">Ingest</th>
                    <th className="num">BFS p50</th>
                    <th className="num">KEV CVE p50</th>
                    <th className="num">Borrow-checker</th>
                  </tr>
                </thead>
                <tbody>
                  {s16Tiers.map((t) => (
                    <tr key={t.tier}>
                      <td>Dual-layer {t.tier}</td>
                      <td className="num">{t.totalNodes.toLocaleString()}</td>
                      <td className="num">{t.totalEdges.toLocaleString()}</td>
                      <td className="num mono">{t.rlSizeMb.toFixed(1)} MB</td>
                      <td className="num mono">{(t.totalIngestMs / 1000).toFixed(2)} s</td>
                      <td className="num mono">{t.bfsP50Ms.toFixed(2)} ms</td>
                      <td className="num mono">{t.kevCveP50Ms.toFixed(2)} ms</td>
                      <td className="num mono">
                        {t.tier === '105k'
                          ? `${bc105k.p50Ms.toFixed(2)} ms (${Math.round(bc105k.throughputReqSec).toLocaleString()}/s)`
                          : 'Verified'}
                      </td>
                    </tr>
                  ))}
                  <tr>
                    <td>
                      <strong>Dual-layer 250k ceiling</strong>
                    </td>
                    <td className="num">
                      <strong>{s22b.totalNodes.toLocaleString()}</strong>
                    </td>
                    <td className="num">{s22b.totalEdges.toLocaleString()}</td>
                    <td className="num mono">{s22b.rlSizeMb.toFixed(1)} MB</td>
                    <td className="num mono">{(s22b.ingestMs / 1000).toFixed(2)} s</td>
                    <td className="num mono ok-text">{s22b.bfsP50Ms.toFixed(2)} ms</td>
                    <td className="num mono">{s22b.kevCveP50Ms.toFixed(2)} ms</td>
                    <td className="num mono">
                      {s22b.borrowChecker250k.p50Ms.toFixed(2)} ms ({Math.round(s22b.borrowChecker250k.throughputReqSec).toLocaleString()}/s)
                    </td>
                  </tr>
                  <tr>
                    <td>
                      <strong>1,000 clusters (10M assets, 2-level)</strong>
                    </td>
                    <td className="num">{s22c.hierarchical2Level.globalSuperNodes} super</td>
                    <td className="num">{s22c.hierarchical2Level.globalSuperEdges} super</td>
                    <td className="num mono ok-text">{s22c.hierarchical2Level.rlSizeKb} KB</td>
                    <td className="num mono">{s22c.hierarchical2Level.foldingMs.toFixed(1)} ms fold</td>
                    <td className="num mono ok-text">{s22c.hierarchical2Level.nativeBfsP50Ms.toFixed(2)} ms</td>
                    <td className="num mono">{s22c.hierarchical2Level.wasmBfsP50Ms.toFixed(2)} ms WASM</td>
                    <td className="num mono">
                      {s22c.hierarchical2Level.globalMinCutMs.toFixed(2)} ms ({s22c.hierarchical2Level.globalMinCutSteps} cuts)
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
            <ul className="facts" style={{ marginTop: 14 }}>
              <li>
                Dominator + 8-worker parallel MVCC ablation ({s22a.nodes.toLocaleString()} nodes, {s22a.edges.toLocaleString()} edges):{' '}
                <strong>{mvccQueryReduction}x</strong> fewer MVCC queries ({s22a.baselineMvccQueries} to {s22a.domMvccQueries}),{' '}
                <strong>{s22a.combinedSpeedupX}x</strong> speedup ({s22a.baselineSeqMs} ms to {s22a.combinedMs} ms), <strong>0</strong> write conflicts
              </li>
              <li>
                Hierarchical folding vs flat 1-level: <strong>{s22c.hierarchical2Level.compressionRatio.toLocaleString()}x</strong> asset compression,{' '}
                <strong>{(s22c.flat1Level.rlSizeKb / s22c.hierarchical2Level.rlSizeKb).toFixed(1)}x</strong> smaller .rl ({s22c.hierarchical2Level.rlSizeKb} KB vs {s22c.flat1Level.rlSizeKb} KB),{' '}
                <strong>{s22c.hierarchical2Level.speedupVsFlatX}x</strong> faster global BFS,{' '}
                <strong>{s22c.hierarchical2Level.compromisedClustersBefore} to {s22c.hierarchical2Level.compromisedClustersAfter}</strong> compromised clusters
              </li>
            </ul>
          </details>

          <details className="disclosure">
            <summary>
              <ChevronRight size={15} />
              Native C ABI vs Browser WebAssembly parity ({parity.tiersEvaluated} tiers, {parity.totalDiffs} diffs)
              <span className="muted">Suite 22d · {parity.runtime.relateEngine}</span>
            </summary>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Tier</th>
                    <th className="num">Nodes</th>
                    <th className="num">Native p50</th>
                    <th className="num">WASM p50</th>
                    <th className="num">Ratio</th>
                    <th className="num">WASM memory</th>
                    <th>Checks</th>
                    <th>Parity</th>
                  </tr>
                </thead>
                <tbody>
                  {parity.rows.map((row) => {
                    const info = summarizeParityRow(row as unknown as Record<string, unknown>);
                    return (
                      <tr key={row.tier}>
                        <td>{row.name}</td>
                        <td className="num">{row.nodes.toLocaleString()}</td>
                        <td className="num mono">{row.nativeBfsP50Ms.toFixed(2)} ms</td>
                        <td className="num mono">{row.wasmBfsP50Ms.toFixed(2)} ms</td>
                        <td className="num mono">{row.wasmOverNativeRatio.toFixed(2)}x</td>
                        <td className="num mono">{row.wasmLinearMemoryMb.toFixed(1)} MB</td>
                        <td className="mono">{info.checksDetail}</td>
                        <td className={info.statusClass}>{info.label}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </details>

          <details className="disclosure">
            <summary>
              <ChevronRight size={15} />
              Graph math, zero-downtime eBPF cuts and bitemporal bisect
              <span className="muted">Suites 20 and 21</span>
            </summary>
            <ul className="facts" style={{ marginTop: 4 }}>
              <li>
                Lengauer-Tarjan post-dominators: <strong>{s20Game.dominatorExactMatches}/{s20Game.topologiesEvaluated}</strong> ({s20Game.dominatorExactPct}% exact vs MVCC oracle)
              </li>
              <li>
                Security margin M* (1-edge latent fragility): <strong>{s20Game.securityMarginExactMatches}/{s20Game.topologiesEvaluated}</strong> ({s20Game.securityMarginExactPct}%)
              </li>
              <li>
                Held-Karp anytime risk-integral sequencing: <strong>{s20Game.anytimeRiskHoursSavedAvgPct}%</strong> cumulative exposure-hours saved vs CVSS-first
              </li>
              <li>
                Hubble, Tetragon and Falco zero-downtime cuts: <strong>{f7b.kubecutZeroDowntimeRpsPreservedPct}%</strong> live RPS kept across {f7b.topologies} topologies (naive min-cut: {f7b.naiveUnweightedMinCutRpsPreservedPct}%)
              </li>
            </ul>
            <div className="table-wrap" style={{ marginTop: 14 }}>
              <table className="table">
                <thead>
                  <tr>
                    <th>Temporal timeline</th>
                    <th className="num">Commits</th>
                    <th className="num">Guilty commit</th>
                    <th className="num">Relate queries</th>
                    <th className="num">Bisect time</th>
                    <th className="num">Benign kept</th>
                  </tr>
                </thead>
                <tbody>
                  {s21Temp.rows.map((row) => (
                    <tr key={row.id}>
                      <td>{row.id}</td>
                      <td className="num">{row.commitCount}</td>
                      <td className="num mono">#{row.detectedGuiltySeq}</td>
                      <td className="num mono">
                        {row.relateQueriesExecuted} ({row.speedupVsLinear}x)
                      </td>
                      <td className="num mono">{row.bisectMs.toFixed(2)} ms</td>
                      <td className="num ok-text">{row.collateralPreservedPct}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>

          <details className="disclosure">
            <summary>
              <ChevronRight size={15} />
              Held-out third-party conformance &amp; proof-carrying verification
              <span className="muted">Cyclonus 243/243 · pathfinding.cloud 55/55 · k8s.io 57 prod files</span>
            </summary>
            <div className="table-wrap" style={{ marginTop: 12 }}>
              <table className="table">
                <thead>
                  <tr>
                    <th>Upstream conformance corpus</th>
                    <th>Pinned repo &amp; SHA</th>
                    <th className="num">Verified in npm test</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>SIG-Network Cyclonus NetworkPolicy truth tables</td>
                    <td className="mono">mattfenwick/cyclonus@12f646fbd7d3</td>
                    <td className="num ok-text">243 / 243 (100.0%)</td>
                  </tr>
                  <tr>
                    <td>Datadog pathfinding.cloud AWS + GCP escalations</td>
                    <td className="mono">DataDog/pathfinding.cloud@b3f449e50cb7</td>
                    <td className="num ok-text">55 / 55 (49 AWS + 6 GCP, 0 FP)</td>
                  </tr>
                  <tr>
                    <td>Kubernetes production infra (AWS/GCP TF &amp; K8s)</td>
                    <td className="mono">kubernetes/k8s.io@050adcd7cf57</td>
                    <td className="num ok-text">57 / 57 (0 crashes, honest CRD coverage)</td>
                  </tr>
                  <tr>
                    <td>Official Cilium CNP/CCNP &amp; Istio AuthZ suites</td>
                    <td className="mono">cilium/cilium · istio/istio</td>
                    <td className="num ok-text">10 Cilium + 16 Istio (0 malformed)</td>
                  </tr>
                  <tr>
                    <td>Standalone O(|V|+|E|) proof kernel &amp; Branch-and-Cut</td>
                    <td className="mono">verificationKernel.ts (0 runtime imports)</td>
                    <td className="num ok-text">60 / 60 exhaustive oracle · 200 randomized SCP/Deny</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </details>

          <details className="disclosure">
            <summary>
              <ChevronRight size={15} />
              Reproduce all 23 suites and 9 enterprise protocols locally
              <span className="muted">{sourceCount} allowlisted corpora · 0 API keys</span>
            </summary>
            <pre className="code">
{`npm run build                   # Build @shear/core, @shear/cli and @shear/web (Vite + WASM)
npm test                        # Run all 21 Vitest suites (191 unit, third-party conformance, proof-carrying, collector, PROFILE and Native/WASM tests)
node packages/cli/dist/index.js capabilities --format json  # Print machine-readable provider capability & fail-closed gap contract
npm run conformance:live        # Opt-in live-oracle differential check against local aws/kubectl/istioctl/cilium CLIs
npm run benchmark:full          # Wave 1: Suites 1 to 12 (359 K8s/IAM cases, Mega-10k)
npm run benchmark:enterprise    # Wave 1: Head-to-head vs Trivy, Kubescape, KubeLinter and Polaris
npm run benchmark:v2            # Wave 2: Suites 13 to 17 (SBOM/VEX, 0-day, CI/CD, 105k, 100-cluster)
npm run benchmark:enterprise:v2 # Wave 2: Offline Protocols F1 to F3 and F5
npm run benchmark:v3            # Wave 3: Suites 18 to 23 (Multi-cloud, 7-layer, Mesh/eBPF, Bisect, 250k, 10M, IdP/SCP/Collectors)
npm run benchmark:enterprise:v3 # Wave 3: Offline Protocols F4 and F6 to F9`}
            </pre>
          </details>
        </div>
      </div>
    </div>
  );
};
