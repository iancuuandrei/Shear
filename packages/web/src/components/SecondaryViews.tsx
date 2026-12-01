import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Check, ChevronRight, Copy, Download, Play, ShieldAlert, ShieldCheck } from 'lucide-react';
import type {
  AccuracyBenchmarkSummary,
  AuditReport,
  ManifestDiffReport,
  RelateQueryResult,
} from '@kubecut/core';
import { CYPHER_QUERIES, formatDiffAsMarkdown, formatRemediationScript } from '@kubecut/core';
import { copyToClipboard, downloadTextFile, slugifyClusterName } from '../utils/exports.js';
import { splitFixTitle } from './InspectorPanel.js';
import { displayName } from './AttackGraphCanvas.js';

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
RETURN r.cutId AS cutId, r.remediationTitle AS fix, r.sourceFile AS file, r.sourceLine AS line, count(r) AS edges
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
    downloadTextFile(`kubecut-fix-${slugifyClusterName(audit.clusterName)}.sh`, script, 'text/x-shellscript;charset=utf-8');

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
          Each manifest in a PR can look harmless on its own. KubeCut builds a graph for main and one for the PR, and fails the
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
}> = ({ onRunCypher, autoRunKey }) => {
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

  return (
    <div className="page">
      <div className="page-inner wide">
        <h1 className="page-title">Ask the graph anything</h1>
        <p className="page-lede">
          Everything KubeCut shows is a Cypher query against Relate, running as WebAssembly in this tab. Pick a question or write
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
                  onClick={() => downloadTextFile('kubecut-query.json', JSON.stringify(result.rows, null, 2), 'application/json')}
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

  return (
    <div className="page">
      <div className="page-inner">
        <h1 className="page-title">Does a graph actually find more?</h1>
        <p className="page-lede">
          30 cluster scenarios: 22 real attack chains and 8 hardened setups that must stay clean. KubeCut and a single-file linter
          read the same YAML, here in your browser.
        </p>
        <div className="page-actions">
          <button type="button" className="btn btn-primary" onClick={run} disabled={running}>
            <Play size={13} />
            {running ? 'Running 30 scenarios…' : data ? 'Run again' : 'Run the benchmark'}
          </button>
        </div>

        {running && !data && (
          <div className="block" style={{ display: 'grid', gap: 10 }}>
            <div className="boot-bar" />
            <span className="muted">Compiling 30 clusters into Relate…</span>
          </div>
        )}

        {data && (
          <>
            <div className="bars">
              <div className="bar-row">
                <span className="name">KubeCut</span>
                <div className="bar-track">
                  <span style={{ width: `${data.accuracy.relate.accuracyPct}%` }} />
                </div>
                <span className="value">{data.accuracy.relate.accuracyPct}%</span>
                <span className="sub">
                  {data.accuracy.relate.correct} of {data.accuracy.totalScenarios} right · {data.accuracy.relate.medianQueryMs} ms per query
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
                Stress cluster: <strong>{data.scale.nodes}</strong> assets, <strong>{data.scale.pathsFound}</strong> paths found in{' '}
                <strong>{data.scale.shortestPathMs.toFixed(1)} ms</strong>
              </li>
              <li>
                Closed with <strong>{plural(data.scale.minimalCutSteps, 'change')}</strong>
              </li>
              {wallMs !== null && (
                <li>
                  Whole run <strong>{(wallMs / 1000).toFixed(1)} s</strong> in this tab
                </li>
              )}
            </ul>

            <details className="disclosure">
              <summary>
                <ChevronRight size={15} />
                All {data.accuracy.totalScenarios} scenarios
              </summary>
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Scenario</th>
                      <th>Expected</th>
                      <th>KubeCut</th>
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
          </>
        )}

        <p className="muted" style={{ marginTop: 40, fontSize: 12.5 }}>
          The full 12-suite benchmark (206 files, 5,479 manifests) runs from the CLI with <span className="mono">npm run benchmark:full</span>.
        </p>
      </div>
    </div>
  );
};
