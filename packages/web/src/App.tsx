import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  ChevronDown,
  Download,
  HelpCircle,
  Plus,
  Redo2,
  RotateCcw,
  Scissors,
  Search,
  Undo2,
  Upload,
} from 'lucide-react';
import type {
  AttackLayer,
  AuditReport,
  BlastRadiusReport,
  GraphEdge,
  GraphNode,
  SourceInput,
} from '@kubecut/core';
import {
  computeRiskGrade,
  formatAuditAsMarkdown,
  formatAuditAsSarif,
  formatRemediationScript,
  PRESET_CLUSTERS,
} from '@kubecut/core';
import { RelateWorkerClient } from './worker/client.js';
import {
  AttackGraphCanvas,
  type CutImpactDelta,
  type GraphFilters,
} from './components/AttackGraphCanvas.js';
import { InspectorPanel } from './components/InspectorPanel.js';
import {
  BenchmarkView,
  CypherConsoleView,
  MinimalCutView,
  PrDiffView,
} from './components/SecondaryViews.js';
import {
  buildActiveCypherExport,
  copyToClipboard,
  downloadTextFile,
  slugifyClusterName,
} from './utils/exports.js';

type TabMode = 'graph' | 'minimal-cut' | 'pr-diff' | 'cypher' | 'benchmarks';

const DEFAULT_FILTERS: GraphFilters = {
  namespace: 'all',
  layer: 'all',
  severity: 'all',
  toxicOnly: false,
};

const VALID_UPLOAD_EXT = /\.(ya?ml|json|tf)$/i;
const IGNORED_UPLOAD_FILES = new Set([
  'package.json',
  'package-lock.json',
  'tsconfig.json',
  'pnpm-lock.yaml',
  'yarn.lock',
]);

async function readEntryRecursively(
  entry: FileSystemEntry,
  prefix = ''
): Promise<SourceInput[]> {
  if (entry.isFile) {
    const fileEntry = entry as FileSystemFileEntry;
    const name = entry.name;
    if (!VALID_UPLOAD_EXT.test(name) || IGNORED_UPLOAD_FILES.has(name.toLowerCase())) {
      return [];
    }
    const file = await new Promise<File>((resolve, reject) =>
      fileEntry.file(resolve, reject)
    );
    return [{ filename: prefix ? `${prefix}/${name}` : name, content: await file.text() }];
  }
  if (entry.isDirectory) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules') return [];
    const dirEntry = entry as FileSystemDirectoryEntry;
    const reader = dirEntry.createReader();
    const entries = await new Promise<FileSystemEntry[]>((resolve, reject) => {
      const all: FileSystemEntry[] = [];
      const pump = () => {
        reader.readEntries((batch) => {
          if (batch.length === 0) resolve(all);
          else {
            all.push(...batch);
            pump();
          }
        }, reject);
      };
      pump();
    });
    const out: SourceInput[] = [];
    const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
    for (const child of entries) {
      out.push(...(await readEntryRecursively(child, nextPrefix)));
    }
    return out;
  }
  return [];
}

async function extractDroppedInputs(dt: DataTransfer): Promise<SourceInput[]> {
  const items = Array.from(dt.items ?? []);
  const entries = items
    .map((i) => (typeof i.webkitGetAsEntry === 'function' ? i.webkitGetAsEntry() : null))
    .filter((e): e is FileSystemEntry => Boolean(e));

  if (entries.length > 0) {
    const out: SourceInput[] = [];
    for (const entry of entries) {
      out.push(...(await readEntryRecursively(entry)));
    }
    if (out.length > 0) return out;
  }

  const out: SourceInput[] = [];
  for (const file of Array.from(dt.files ?? [])) {
    if (!VALID_UPLOAD_EXT.test(file.name) || IGNORED_UPLOAD_FILES.has(file.name.toLowerCase())) {
      continue;
    }
    out.push({ filename: file.name, content: await file.text() });
  }
  return out;
}

export const App: React.FC = () => {
  const clientRef = useRef<RelateWorkerClient | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const dragDepthRef = useRef(0);
  const appendNextUploadRef = useRef(false);

  const [tab, setTab] = useState<TabMode>('graph');
  const [selectedDataset, setSelectedDataset] = useState<string>('acme-prod-eks');
  const [loadingMsg, setLoadingMsg] = useState<string>('Initializing Relate WebAssembly engine...');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [nodes, setNodes] = useState<GraphNode[]>([]);
  const [edges, setEdges] = useState<GraphEdge[]>([]);
  const [baselineAudit, setBaselineAudit] = useState<AuditReport | null>(null);
  const [audit, setAudit] = useState<AuditReport | null>(null);
  const [ingestMs, setIngestMs] = useState<number>(0);
  const [loadWarnings, setLoadWarnings] = useState<string[]>([]);
  const [uploadedInputs, setUploadedInputs] = useState<SourceInput[]>([]);

  // Undo/Redo cut history stack
  const [cutHistory, setCutHistory] = useState<{
    past: string[][];
    present: string[];
    future: string[][];
  }>({ past: [], present: [], future: [] });
  const activeCutIds = cutHistory.present;

  const [selectedPathId, setSelectedPathId] = useState<string | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [blastReport, setBlastReport] = useState<BlastRadiusReport | null>(null);
  const [showFullGraph, setShowFullGraph] = useState<boolean>(false);
  const [filters, setFilters] = useState<GraphFilters>(DEFAULT_FILTERS);

  const [searchTerm, setSearchTerm] = useState<string>('');
  const [searchResults, setSearchResults] = useState<
    Array<{ id: string; kind: string; name: string; namespace: string; summary: string }>
  >([]);
  const [searchMs, setSearchMs] = useState<number | null>(null);
  const [isDraggingFile, setIsDraggingFile] = useState<boolean>(false);

  const [showExportMenu, setShowExportMenu] = useState<boolean>(false);
  const [showShortcuts, setShowShortcuts] = useState<boolean>(false);
  const [copiedCypherToast, setCopiedCypherToast] = useState<boolean>(false);

  const resetLoadedState = (loaded: {
    nodes: GraphNode[];
    edges: GraphEdge[];
    audit: AuditReport;
    ingestMs: number;
    warnings: string[];
  }) => {
    setNodes(loaded.nodes);
    setEdges(loaded.edges);
    setBaselineAudit(loaded.audit);
    setAudit(loaded.audit);
    setIngestMs(loaded.ingestMs);
    setLoadWarnings(loaded.warnings ?? []);
    setCutHistory({ past: [], present: [], future: [] });
    setFilters(DEFAULT_FILTERS);
    setSelectedNodeId(null);
    setBlastReport(null);
    setSelectedPathId(loaded.audit.paths[0]?.id ?? null);
    setShowFullGraph(false);
  };

  // Boot dedicated Relate WASM Web Worker
  useEffect(() => {
    const client = new RelateWorkerClient();
    clientRef.current = client;

    void (async () => {
      try {
        const loaded = await client.loadPreset('acme-prod-eks');
        resetLoadedState(loaded);
        setLoadingMsg('');
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : String(err));
        setLoadingMsg('');
      }
    })();

    return () => {
      client.dispose();
    };
  }, []);

  const switchDataset = async (value: string) => {
    if (!clientRef.current) return;
    if (value === '__upload__') {
      appendNextUploadRef.current = false;
      fileInputRef.current?.click();
      return;
    }
    setSelectedDataset(value);
    setUploadedInputs([]);
    setLoadingMsg('Compiling manifests and loading Relate WASM graph...');
    setErrorMsg(null);
    setSearchTerm('');
    setSearchResults([]);

    try {
      const loaded =
        value === 'enterprise-scale'
          ? await clientRef.current.loadEnterprise(16, 10)
          : await clientRef.current.loadPreset(value);
      resetLoadedState(loaded);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingMsg('');
    }
  };

  const loadCustomInputs = async (nextInputs: SourceInput[]) => {
    if (!clientRef.current || nextInputs.length === 0) return;
    setLoadingMsg('Parsing uploaded YAML/JSON into Relate WASM...');
    setErrorMsg(null);
    try {
      const name =
        nextInputs.length === 1
          ? nextInputs[0].filename
          : `${nextInputs.length} uploaded manifests`;
      const loaded = await clientRef.current.loadCustom(name, nextInputs);
      setSelectedDataset('custom');
      setUploadedInputs(nextInputs);
      resetLoadedState(loaded);
      setTab('graph');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingMsg('');
    }
  };

  const handleFiles = async (fileList: FileList | null, append = false) => {
    if (!fileList || fileList.length === 0) return;
    const incoming: SourceInput[] = [];
    for (const file of Array.from(fileList)) {
      if (!VALID_UPLOAD_EXT.test(file.name) || IGNORED_UPLOAD_FILES.has(file.name.toLowerCase())) {
        continue;
      }
      incoming.push({ filename: file.name, content: await file.text() });
    }
    if (incoming.length === 0) return;
    const merged =
      append && selectedDataset === 'custom'
        ? [
            ...uploadedInputs.filter((u) => !incoming.some((n) => n.filename === u.filename)),
            ...incoming,
          ]
        : incoming;
    await loadCustomInputs(merged);
  };

  const runAuditForCuts = useCallback(
    async (nextCuts: string[]) => {
      if (!clientRef.current) return;
      try {
        const res = await clientRef.current.audit(nextCuts, true);
        setAudit(res.audit);
        setSelectedPathId((prev) =>
          res.audit.paths.some((p) => p.id === prev) ? prev : (res.audit.paths[0]?.id ?? null)
        );
        if (selectedNodeId) {
          const br = await clientRef.current.blastRadius(selectedNodeId, nextCuts);
          setBlastReport(br.report);
        }
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : String(err));
      }
    },
    [selectedNodeId]
  );

  const commitCuts = useCallback(
    (nextCutsRaw: string[]) => {
      const nextCuts = [...new Set(nextCutsRaw)];
      setCutHistory((prev) => ({
        past: [...prev.past.slice(-49), prev.present],
        present: nextCuts,
        future: [],
      }));
      void runAuditForCuts(nextCuts);
    },
    [runAuditForCuts]
  );

  const undoCut = useCallback(() => {
    if (cutHistory.past.length === 0) return;
    const previous = cutHistory.past[cutHistory.past.length - 1];
    setCutHistory((prev) => {
      if (prev.past.length === 0) return prev;
      return {
        past: prev.past.slice(0, -1),
        present: prev.past[prev.past.length - 1],
        future: [prev.present, ...prev.future],
      };
    });
    void runAuditForCuts(previous);
  }, [cutHistory.past, runAuditForCuts]);

  const redoCut = useCallback(() => {
    if (cutHistory.future.length === 0) return;
    const next = cutHistory.future[0];
    setCutHistory((prev) => {
      if (prev.future.length === 0) return prev;
      return {
        past: [...prev.past, prev.present],
        present: prev.future[0],
        future: prev.future.slice(1),
      };
    });
    void runAuditForCuts(next);
  }, [cutHistory.future, runAuditForCuts]);

  const toggleCut = useCallback(
    (cutId: string) => {
      const next = activeCutIds.includes(cutId)
        ? activeCutIds.filter((c) => c !== cutId)
        : [...activeCutIds, cutId];
      commitCuts(next);
    },
    [activeCutIds, commitCuts]
  );

  // Global keyboard shortcuts
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const isEditing =
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable);

      if (e.key === 'Escape') {
        if (showExportMenu) {
          setShowExportMenu(false);
          return;
        }
        if (showShortcuts) {
          setShowShortcuts(false);
          return;
        }
        if (searchTerm) {
          setSearchTerm('');
          setSearchResults([]);
          searchInputRef.current?.blur();
          return;
        }
        if (blastReport || selectedNodeId) {
          setBlastReport(null);
          setSelectedNodeId(null);
          return;
        }
        if (selectedPathId) {
          setSelectedPathId(null);
          return;
        }
        setFilters(DEFAULT_FILTERS);
        return;
      }

      if (isEditing) return;

      if (e.key === '/') {
        e.preventDefault();
        setTab('graph');
        setTimeout(() => {
          searchInputRef.current?.focus();
          searchInputRef.current?.select();
        }, 0);
        return;
      }
      if (e.key === '?') {
        e.preventDefault();
        setShowShortcuts((s) => !s);
        return;
      }
      if (!e.ctrlKey && !e.metaKey && !e.altKey) {
        if (e.key === '1') setTab('graph');
        else if (e.key === '2') setTab('minimal-cut');
        else if (e.key === '3') setTab('pr-diff');
        else if (e.key === '4') setTab('cypher');
        else if (e.key === '5') setTab('benchmarks');
        else if (e.key === 'u') undoCut();
        else if (e.key === 'U') redoCut();
        else if (e.key === 'r' && activeCutIds.length > 0) commitCuts([]);
        else if (e.key === 'f' && tab === 'graph') setShowFullGraph((v) => !v);
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'z') {
        e.preventDefault();
        if (e.shiftKey) redoCut();
        else undoCut();
      } else if (e.ctrlKey && e.key.toLowerCase() === 'y') {
        e.preventDefault();
        redoCut();
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [
    showExportMenu,
    showShortcuts,
    searchTerm,
    blastReport,
    selectedNodeId,
    selectedPathId,
    activeCutIds.length,
    tab,
    undoCut,
    redoCut,
    commitCuts,
  ]);

  const handleSelectNode = async (nodeId: string) => {
    if (!clientRef.current) return;
    setSelectedNodeId(nodeId);
    try {
      const res = await clientRef.current.blastRadius(nodeId, activeCutIds);
      setBlastReport(res.report);
    } catch {
      setBlastReport(null);
    }
  };

  const handleSearchChange = async (value: string) => {
    setSearchTerm(value);
    if (!clientRef.current || !value.trim()) {
      setSearchResults([]);
      setSearchMs(null);
      return;
    }
    try {
      const res = await clientRef.current.search(value);
      setSearchResults(res.results);
      setSearchMs(res.elapsedMs);
    } catch {
      setSearchResults([]);
    }
  };

  // Live Before/After Cut Impact Delta (zero extra WASM queries!)
  const cutImpactDelta: CutImpactDelta | null = useMemo(() => {
    if (activeCutIds.length === 0 || !baselineAudit || !audit) return null;
    const baseById = new Map(baselineAudit.paths.map((p) => [p.id, p]));
    const fallbackDetourPathIds: string[] = [];
    for (const p of audit.paths) {
      const bp = baseById.get(p.id);
      if (bp && bp.nodeIds.join('>') !== p.nodeIds.join('>')) {
        fallbackDetourPathIds.push(p.id);
      }
    }
    return {
      pathsDelta: audit.summary.totalAttackPaths - baselineAudit.summary.totalAttackPaths,
      toxicDelta: audit.summary.toxicCombinations - baselineAudit.summary.toxicCombinations,
      exposureBeforePct: baselineAudit.summary.tierZeroExposurePct,
      exposureAfterPct: audit.summary.tierZeroExposurePct,
      fallbackDetourPathIds,
      cutsCount: activeCutIds.length,
    };
  }, [activeCutIds, baselineAudit, audit]);

  const fallbackDetourSet = useMemo(
    () => new Set(cutImpactDelta?.fallbackDetourPathIds ?? []),
    [cutImpactDelta]
  );

  // Synchronized graph filter options & filtered paths
  const { availableNamespaces, availableLayers, filteredPaths } = useMemo(() => {
    const allPaths = audit?.paths ?? [];
    const nsSet = new Set<string>();
    const layerSet = new Set<AttackLayer>();
    for (const p of allPaths) {
      if (p.entryNamespace && p.entryNamespace !== 'external' && p.entryNamespace !== 'cluster') {
        nsSet.add(p.entryNamespace);
      }
      for (const n of p.nodes) {
        if (n.namespace && n.namespace !== 'external' && n.namespace !== 'cluster') {
          nsSet.add(n.namespace);
        }
      }
      for (const st of p.steps) layerSet.add(st.layer);
    }
    const filtered = allPaths.filter((p) => {
      if (filters.toxicOnly && !p.isToxicCombination) return false;
      if (filters.severity !== 'all' && p.severity !== filters.severity) return false;
      if (filters.layer !== 'all' && !p.steps.some((s) => s.layer === filters.layer)) return false;
      if (
        filters.namespace !== 'all' &&
        p.entryNamespace !== filters.namespace &&
        !p.nodes.some((n) => n.namespace === filters.namespace)
      ) {
        return false;
      }
      return true;
    });
    return {
      availableNamespaces: [...nsSet].sort(),
      availableLayers: [...layerSet],
      filteredPaths: filtered,
    };
  }, [audit, filters]);

  const blastHighlightNodeIds = useMemo(() => {
    const set = new Set<string>();
    if (!blastReport) return set;
    for (const p of blastReport.paths) {
      for (const id of p.nodeIds) set.add(id);
    }
    return set;
  }, [blastReport]);

  const displayedChokePoints = useMemo(() => {
    if (!audit) return [];
    const list = [...audit.chokePoints];
    const seen = new Set(list.map((c) => c.cutId));
    for (const cid of activeCutIds) {
      if (!seen.has(cid)) {
        const edge = edges.find((e) => e.cutId === cid);
        if (edge) {
          list.unshift({
            cutId: cid,
            remediationKind:
              edge.remediationKind === 'none' ? 'narrow-role-rule' : edge.remediationKind,
            title: edge.remediationTitle,
            summary: edge.remediationSummary,
            patch: edge.remediationPatch,
            sourceFile: edge.sourceFile,
            sourceLine: edge.sourceLine,
            resourceRef: edge.resourceRef,
            severity: edge.severity,
            edgeCount: 1,
            pathsBroken: 0,
            totalPathsBefore: audit.summary.totalAttackPaths,
            pathsRemaining: audit.summary.totalAttackPaths,
            toxicBroken: 0,
            entriesProtected: 0,
            riskReductionPct: 0,
            affectedTechniques: [edge.technique],
          });
        }
      }
    }
    return list;
  }, [audit, activeCutIds, edges]);

  const exportFixScript = () => {
    const targetReport = baselineAudit ?? audit;
    if (!targetReport) return;
    downloadTextFile(
      `kubecut-fix-${slugifyClusterName(targetReport.clusterName)}.sh`,
      formatRemediationScript(targetReport),
      'text/x-shellscript;charset=utf-8'
    );
    setShowExportMenu(false);
  };

  const riskGrade = audit ? computeRiskGrade(audit) : null;

  return (
    <div
      className="app-shell"
      onDragEnter={(e) => {
        e.preventDefault();
        dragDepthRef.current += 1;
        setIsDraggingFile(true);
      }}
      onDragOver={(e) => {
        e.preventDefault();
      }}
      onDragLeave={(e) => {
        e.preventDefault();
        dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
        if (dragDepthRef.current === 0) setIsDraggingFile(false);
      }}
      onDrop={(e) => {
        e.preventDefault();
        dragDepthRef.current = 0;
        setIsDraggingFile(false);
        const shouldAppend = e.shiftKey && selectedDataset === 'custom';
        void (async () => {
          const dropped = await extractDroppedInputs(e.dataTransfer);
          if (dropped.length === 0) return;
          const merged = shouldAppend
            ? [
                ...uploadedInputs.filter((u) => !dropped.some((n) => n.filename === u.filename)),
                ...dropped,
              ]
            : dropped;
          await loadCustomInputs(merged);
        })();
      }}
    >
      <input
        ref={fileInputRef}
        type="file"
        multiple
        accept=".yaml,.yml,.json"
        style={{ display: 'none' }}
        onChange={(e) => {
          const append = appendNextUploadRef.current;
          appendNextUploadRef.current = false;
          void handleFiles(e.target.files, append);
          e.target.value = '';
        }}
      />

      {/* Single-line compact top navigation */}
      <header className="topbar">
        <div className="topbar-left">
          <div className="brand-mark">
            <Scissors size={18} strokeWidth={2.2} />
            <span>KubeCut</span>
          </div>

          <select
            className="cluster-select"
            aria-label="Select Kubernetes cluster dataset"
            value={selectedDataset}
            onChange={(e) => void switchDataset(e.target.value)}
          >
            {PRESET_CLUSTERS.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
            <option value="enterprise-scale">Enterprise Stress Cluster (587 nodes)</option>
            {selectedDataset === 'custom' && (
              <option value="custom">Uploaded: {audit?.clusterName ?? 'Custom'}</option>
            )}
            <option value="__upload__">Upload YAML / kubectl JSON / AWS IAM...</option>
          </select>

          <nav className="segmented-nav" role="tablist" aria-label="Workspace views">
            {(
              [
                ['graph', 'Attack graph'],
                ['minimal-cut', 'Minimal cut'],
                ['pr-diff', 'PR diff gate'],
                ['cypher', 'Cypher console'],
                ['benchmarks', 'Benchmarks'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                role="tab"
                className="segmented-item"
                aria-selected={tab === id}
                onClick={() => setTab(id)}
              >
                {label}
              </button>
            ))}
          </nav>
        </div>

        <div className="topbar-right">
          {audit && riskGrade && (
            <div className="status-summary tabular">
              <span>
                Grade{' '}
                <strong
                  className={
                    riskGrade.grade === 'A'
                      ? 'status-value-safe'
                      : riskGrade.grade === 'F' || riskGrade.grade === 'D'
                        ? 'status-value-danger'
                        : ''
                  }
                >
                  {riskGrade.grade}
                </strong>
              </span>
              <span>
                Exposure:{' '}
                <span
                  className={
                    audit.summary.totalAttackPaths > 0
                      ? 'status-value-danger'
                      : 'status-value-safe'
                  }
                >
                  {audit.summary.tierZeroExposurePct}%
                </span>
              </span>
              <span>{audit.summary.totalAttackPaths} paths</span>
            </div>
          )}

          {(cutHistory.past.length > 0 || cutHistory.future.length > 0) && (
            <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
              <button
                type="button"
                className="action-btn"
                style={{ padding: '0 8px' }}
                disabled={cutHistory.past.length === 0}
                onClick={undoCut}
                title="Undo cut (u)"
              >
                <Undo2 size={13} />
              </button>
              <button
                type="button"
                className="action-btn"
                style={{ padding: '0 8px' }}
                disabled={cutHistory.future.length === 0}
                onClick={redoCut}
                title="Redo cut (Shift+U)"
              >
                <Redo2 size={13} />
              </button>
            </div>
          )}

          {activeCutIds.length > 0 && (
            <button
              type="button"
              className="action-btn"
              onClick={() => commitCuts([])}
              title="Reset all simulated cuts (r)"
            >
              <RotateCcw size={13} />
              Reset {activeCutIds.length}
            </button>
          )}

          {audit && (
            <div className="popover-wrap">
              <button
                type="button"
                className="action-btn"
                onClick={() => setShowExportMenu((v) => !v)}
              >
                <Download size={13} />
                Export
                <ChevronDown size={12} />
              </button>
              {showExportMenu && (
                <div className="popover-menu">
                  <button type="button" className="popover-item" onClick={exportFixScript}>
                    <span>Remediation Script</span>
                    <span className="mono" style={{ color: 'var(--text-muted)' }}>.sh</span>
                  </button>
                  <button
                    type="button"
                    className="popover-item"
                    onClick={() => {
                      downloadTextFile(
                        `kubecut-${slugifyClusterName(audit.clusterName)}.sarif.json`,
                        JSON.stringify(formatAuditAsSarif(audit), null, 2),
                        'application/sarif+json'
                      );
                      setShowExportMenu(false);
                    }}
                  >
                    <span>SARIF 2.1.0 Code Scanning</span>
                    <span className="mono" style={{ color: 'var(--text-muted)' }}>.sarif</span>
                  </button>
                  <button
                    type="button"
                    className="popover-item"
                    onClick={() => {
                      downloadTextFile(
                        `kubecut-${slugifyClusterName(audit.clusterName)}.md`,
                        formatAuditAsMarkdown(audit),
                        'text/markdown;charset=utf-8'
                      );
                      setShowExportMenu(false);
                    }}
                  >
                    <span>Markdown Audit Report</span>
                    <span className="mono" style={{ color: 'var(--text-muted)' }}>.md</span>
                  </button>
                  <button
                    type="button"
                    className="popover-item"
                    onClick={async () => {
                      await copyToClipboard(buildActiveCypherExport(activeCutIds));
                      setCopiedCypherToast(true);
                      setTimeout(() => setCopiedCypherToast(false), 1400);
                      setShowExportMenu(false);
                    }}
                  >
                    <span>{copiedCypherToast ? 'Copied Cypher!' : 'Copy Shortest-Path Cypher'}</span>
                    {copiedCypherToast ? <Check size={13} color="#22c55e" /> : <span className="mono" style={{ color: 'var(--text-muted)' }}>.cql</span>}
                  </button>
                </div>
              )}
            </div>
          )}

          <button
            type="button"
            className="action-btn"
            onClick={() => {
              appendNextUploadRef.current = false;
              fileInputRef.current?.click();
            }}
            title="Drop or upload Kubernetes YAML, kubectl JSON, or AWS IAM authorization JSON"
          >
            <Upload size={13} />
            Load YAML
          </button>

          <button
            type="button"
            className="action-btn"
            style={{ padding: '0 8px' }}
            onClick={() => setShowShortcuts((v) => !v)}
            title="Keyboard shortcuts (?)"
            aria-label="Keyboard shortcuts"
          >
            <HelpCircle size={14} />
          </button>
        </div>
      </header>

      {errorMsg && (
        <div
          style={{
            padding: '10px 18px',
            background: 'var(--danger-surface)',
            borderBottom: '1px solid var(--danger)',
            fontSize: 'var(--text-compact)',
          }}
        >
          {errorMsg}
        </div>
      )}

      {loadingMsg ? (
        <div
          style={{
            flex: 1,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            color: 'var(--text-secondary)',
            fontSize: 'var(--text-body)',
          }}
        >
          {loadingMsg}
        </div>
      ) : tab === 'graph' && audit ? (
        <main className="workspace-body">
          {/* Left Rail: Exposure Telemetry + Loaded Files + Relate Full-Text Search + Choke Points */}
          <aside className="rail">
            {selectedDataset === 'custom' && uploadedInputs.length > 0 && (
              <div className="rail-section">
                <div className="section-heading" style={{ marginBottom: 4 }}>
                  <span style={{ fontSize: 'var(--text-compact)' }}>
                    Loaded files ({uploadedInputs.length})
                  </span>
                  <button
                    type="button"
                    className="action-btn"
                    style={{ height: 24, padding: '0 7px', fontSize: '0.72rem' }}
                    onClick={() => {
                      appendNextUploadRef.current = true;
                      fileInputRef.current?.click();
                    }}
                    title="Append another K8s YAML or AWS IAM JSON file"
                  >
                    <Plus size={11} />
                    Add file
                  </button>
                </div>
                <div className="file-pill-strip">
                  {uploadedInputs.map((inp) => (
                    <span key={inp.filename} className="file-pill">
                      {inp.filename}
                      {uploadedInputs.length > 1 && (
                        <button
                          type="button"
                          aria-label={`Remove ${inp.filename}`}
                          onClick={() =>
                            void loadCustomInputs(
                              uploadedInputs.filter((u) => u.filename !== inp.filename)
                            )
                          }
                        >
                          ×
                        </button>
                      )}
                    </span>
                  ))}
                </div>
                {loadWarnings.length > 0 && (
                  <div
                    style={{
                      marginTop: 8,
                      fontSize: '0.74rem',
                      color: 'var(--warning)',
                      display: 'flex',
                      alignItems: 'center',
                      gap: 5,
                    }}
                    title={loadWarnings.join('\n')}
                  >
                    <AlertTriangle size={12} />
                    {loadWarnings.length} parser warning{loadWarnings.length === 1 ? '' : 's'}
                  </div>
                )}
              </div>
            )}

            <div className="rail-section">
              <div className="metrics-grid">
                <div className="metric-cell">
                  <span className="metric-label">Tier Zero exposure</span>
                  <span
                    className={`metric-number tabular ${
                      audit.summary.totalAttackPaths > 0
                        ? 'status-value-danger'
                        : 'status-value-safe'
                    }`}
                  >
                    {audit.summary.tierZeroExposurePct}%
                  </span>
                  <span className="metric-sub tabular">
                    {audit.summary.compromisedEntries}/{audit.summary.totalEntries} footholds
                  </span>
                </div>
                <div className="metric-cell">
                  <span className="metric-label">Toxic combos</span>
                  <span
                    className="metric-number tabular"
                    style={{
                      color:
                        audit.summary.toxicCombinations > 0
                          ? 'var(--warning)'
                          : 'var(--safe)',
                    }}
                  >
                    {audit.summary.toxicCombinations}
                  </span>
                  <span className="metric-sub">Internet to Tier Zero</span>
                </div>
                <div className="metric-cell">
                  <span className="metric-label">Graph size</span>
                  <span className="metric-number tabular" style={{ fontSize: '1.1rem' }}>
                    {audit.summary.totalNodes} / {audit.summary.totalEdges}
                  </span>
                  <span className="metric-sub">Nodes / attack edges</span>
                </div>
                <div className="metric-cell">
                  <span className="metric-label">Relate WASM</span>
                  <span
                    className="metric-number tabular mono"
                    style={{ fontSize: '1.1rem', color: 'var(--accent)' }}
                  >
                    {(audit.telemetry[0]?.elapsedMs ?? 0).toFixed(2)} ms
                  </span>
                  <span className="metric-sub tabular">Ingest {ingestMs.toFixed(0)} ms</span>
                </div>
              </div>
            </div>

            <div className="rail-section">
              <div className="search-box">
                <Search size={14} />
                <input
                  ref={searchInputRef}
                  type="search"
                  placeholder="Full-text search assets in Relate... (/)"
                  value={searchTerm}
                  onChange={(e) => void handleSearchChange(e.target.value)}
                />
              </div>
              {searchResults.length > 0 && (
                <div style={{ marginTop: 8, maxHeight: 140, overflowY: 'auto' }}>
                  <div style={{ fontSize: 'var(--text-compact)', color: 'var(--text-muted)', marginBottom: 4 }}>
                    {searchResults.length} matches ({searchMs?.toFixed(2)} ms via FULLTEXT INDEX)
                  </div>
                  {searchResults.slice(0, 8).map((r) => (
                    <div
                      key={r.id}
                      style={{
                        padding: '5px 6px',
                        cursor: 'pointer',
                        borderRadius: 4,
                        fontSize: 'var(--text-compact)',
                      }}
                      onClick={() => {
                        void handleSelectNode(r.id);
                        setSearchTerm('');
                        setSearchResults([]);
                      }}
                    >
                      <strong>{r.kind}/{r.name}</strong>{' '}
                      <span style={{ color: 'var(--text-muted)' }}>({r.namespace})</span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="rail-section" style={{ paddingBottom: 10 }}>
              <h2 className="section-heading" style={{ marginBottom: 4 }}>
                Choke points (What-If)
                <span style={{ fontSize: 'var(--text-compact)', color: 'var(--text-secondary)' }}>
                  Toggle to cut
                </span>
              </h2>
              <p className="section-subtitle" style={{ marginBottom: 0 }}>
                Verified counterfactually in Relate, including fallback detour routes.
              </p>
            </div>

            <div className="rail-scroll">
              {displayedChokePoints.length === 0 ? (
                <div style={{ padding: 16, fontSize: 'var(--text-compact)', color: 'var(--safe)' }}>
                  No active choke points remain.
                </div>
              ) : (
                displayedChokePoints.map((cp) => {
                  const isCut = activeCutIds.includes(cp.cutId);
                  return (
                    <div
                      key={cp.cutId}
                      className={`choke-row ${isCut ? 'active' : ''}`}
                      onClick={() => toggleCut(cp.cutId)}
                    >
                      <div className="choke-row-top">
                        <div className="choke-title">{cp.title}</div>
                        <button
                          type="button"
                          role="switch"
                          aria-checked={isCut}
                          aria-label={`Simulate cutting ${cp.title}`}
                          className="cut-switch"
                          onClick={(e) => {
                            e.stopPropagation();
                            toggleCut(cp.cutId);
                          }}
                        >
                          <span className="cut-switch-thumb" />
                        </button>
                      </div>
                      <div className="choke-meta">
                        <span
                          className="tabular"
                          style={{
                            color: isCut
                              ? 'var(--safe)'
                              : cp.pathsBroken > 0
                                ? 'var(--warning)'
                                : 'var(--text-muted)',
                            fontWeight: 600,
                          }}
                        >
                          {isCut
                            ? 'Severed in What-If simulation'
                            : cp.pathsBroken > 0
                              ? `Breaks ${cp.pathsBroken}/${cp.totalPathsBefore} paths (-${cp.riskReductionPct}%)`
                              : 'Has fallback bypass (multi-cut needed)'}
                        </span>
                        <span className="mono" style={{ color: 'var(--text-muted)' }}>
                          {cp.sourceFile}:{cp.sourceLine}
                        </span>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </aside>

          {/* Center Interactive Attack Graph */}
          <AttackGraphCanvas
            nodes={nodes}
            edges={edges}
            paths={filteredPaths}
            totalUnfilteredPaths={audit.paths.length}
            activeCutIds={activeCutIds}
            selectedPathId={selectedPathId}
            selectedNodeId={selectedNodeId}
            blastHighlightNodeIds={blastHighlightNodeIds}
            showFullGraph={showFullGraph}
            onToggleFullGraph={setShowFullGraph}
            onSelectNode={(id) => void handleSelectNode(id)}
            onToggleCut={toggleCut}
            relateMs={audit.totalRelateMs}
            filters={filters}
            onChangeFilters={setFilters}
            availableNamespaces={availableNamespaces}
            availableLayers={availableLayers}
            toxicTotalCount={audit.summary.toxicCombinations}
            cutImpactDelta={cutImpactDelta}
            canUndo={cutHistory.past.length > 0}
            canRedo={cutHistory.future.length > 0}
            onUndoCut={undoCut}
            onRedoCut={redoCut}
            onResetCuts={() => commitCuts([])}
            onFocusPath={(id) => {
              setBlastReport(null);
              setSelectedNodeId(null);
              setSelectedPathId(id);
            }}
            onDownloadFixScript={exportFixScript}
          />

          {/* Right Inspector: Attack Chain Proof / Live Blast Radius */}
          <InspectorPanel
            paths={filteredPaths}
            edges={edges}
            selectedPathId={selectedPathId}
            onSelectPath={(id) => {
              setBlastReport(null);
              setSelectedNodeId(null);
              setSelectedPathId(id);
            }}
            blastReport={blastReport}
            onClearBlast={() => {
              setBlastReport(null);
              setSelectedNodeId(null);
            }}
            activeCutIds={activeCutIds}
            onToggleCut={toggleCut}
            fallbackDetourPathIds={fallbackDetourSet}
          />
        </main>
      ) : tab === 'minimal-cut' && audit ? (
        <MinimalCutView
          audit={audit}
          activeCutIds={activeCutIds}
          onApplyCutSequence={(cuts) => {
            commitCuts(cuts);
            setTab('graph');
          }}
        />
      ) : tab === 'pr-diff' ? (
        <PrDiffView
          onRunDiff={async (baseYaml, headYaml) => {
            if (!clientRef.current) throw new Error('Worker not ready');
            const res = await clientRef.current.diff(baseYaml, headYaml);
            return res.diff;
          }}
        />
      ) : tab === 'cypher' ? (
        <CypherConsoleView
          onRunCypher={async (q) => {
            if (!clientRef.current) throw new Error('Worker not ready');
            const res = await clientRef.current.cypher(q);
            return res.result;
          }}
        />
      ) : tab === 'benchmarks' ? (
        <BenchmarkView
          onRunBenchmark={async () => {
            if (!clientRef.current) throw new Error('Worker not ready');
            const res = await clientRef.current.benchmark();
            return { accuracy: res.accuracy, scale: res.scale };
          }}
        />
      ) : null}

      {showShortcuts && (
        <div className="shortcut-popover" role="dialog" aria-label="Keyboard shortcuts">
          <div style={{ fontWeight: 700, marginBottom: 8, display: 'flex', justifyContent: 'space-between' }}>
            <span>Keyboard shortcuts</span>
            <kbd>?</kbd>
          </div>
          <div className="shortcut-row"><span>Search Relate FULLTEXT</span><kbd>/</kbd></div>
          <div className="shortcut-row"><span>Switch workspace tabs</span><span><kbd>1</kbd>–<kbd>5</kbd></span></div>
          <div className="shortcut-row"><span>Undo / Redo cut</span><span><kbd>u</kbd> / <kbd>Shift+U</kbd></span></div>
          <div className="shortcut-row"><span>Reset all cuts</span><kbd>r</kbd></div>
          <div className="shortcut-row"><span>Toggle full cluster graph</span><kbd>f</kbd></div>
          <div className="shortcut-row"><span>Run Cypher query</span><kbd>Ctrl+Enter</kbd></div>
          <div className="shortcut-row"><span>Clear selection / popovers</span><kbd>Esc</kbd></div>
        </div>
      )}

      {isDraggingFile && (
        <div className="drop-overlay">
          <div style={{ textAlign: 'center' }}>
            <Upload size={36} color="#38bdf8" />
            <div style={{ fontSize: '1.25rem', fontWeight: 600, marginTop: 12 }}>
              Drop Kubernetes YAML, folders, kubectl JSON, or AWS IAM JSON
            </div>
            <div style={{ color: 'var(--text-secondary)', marginTop: 6 }}>
              Parsed and queried 100% locally in Relate WebAssembly · Hold Shift while dropping to append files
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
