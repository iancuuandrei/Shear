import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  ChevronLeft,
  ChevronRight,
  Download,
  HelpCircle,
  Moon,
  Pause,
  Play,
  Plus,
  Redo2,
  RotateCcw,
  Scissors,
  Search,
  Sun,
  Undo2,
  Upload,
  X,
} from 'lucide-react';
import type {
  AttackLayer,
  AttackPath,
  AuditReport,
  BlastRadiusReport,
  ChokePoint,
  GraphEdge,
  GraphNode,
  SourceInput,
} from '@shear/core';
import {
  computeRiskGrade,
  formatAuditAsMarkdown,
  formatAuditAsSarif,
  formatRemediationScript,
  PRESET_CLUSTERS,
} from '@shear/core';
import { RelateWorkerClient } from './worker/client.js';
import { takeHandoff } from './utils/handoff.js';
import {
  AttackGraphCanvas,
  DEFAULT_GRAPH_FILTERS,
  type GraphFilters,
} from './components/AttackGraphCanvas.js';
import { InspectorPanel, splitFixTitle, type FixRow } from './components/InspectorPanel.js';
import {
  CypherConsoleView,
  MinimalCutView,
  PrDiffView,
} from './components/SecondaryViews.js';
import { HowItWorksView } from './components/HowItWorksView.js';
import { BenchmarksLabView } from './components/BenchmarksLabView.js';
import { BrandLockup, BrandMonogram } from './components/Brand.js';
import { useAnimatedNumber, useTheme, wait } from './hooks.js';
import {
  buildActiveCypherExport,
  copyToClipboard,
  downloadTextFile,
  slugifyClusterName,
} from './utils/exports.js';

type TabMode = 'graph' | 'minimal-cut' | 'pr-diff' | 'cypher' | 'how-it-works' | 'benchmarks';

const TABS: ReadonlyArray<readonly [TabMode, string]> = [
  ['graph', 'Graph'],
  ['minimal-cut', 'Fix plan'],
  ['pr-diff', 'PR check'],
  ['cypher', 'Query'],
  ['how-it-works', 'How it works'],
  ['benchmarks', 'Benchmarks'],
];

const DEMO_DATASET = 'acme-prod-eks';
/** The fix most people try first on acme-prod-eks: it closes nothing on its own. */
const DEMO_DECOY_CUT = 'automount:edge/deployment/edge-gateway';

const VALID_UPLOAD_EXT = /\.(ya?ml|json|tf|tfvars|ndjson|jsonl|csv|ts|tsx|js|jsx|mjs|cjs|py|go|java)$/i;
const ALLOWED_UPLOAD_DOT_DIRS = new Set(['.github']);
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
    if ((entry.name.startsWith('.') && !ALLOWED_UPLOAD_DOT_DIRS.has(entry.name)) || entry.name === 'node_modules') return [];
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

function listJoin(items: string[]): string {
  if (items.length <= 1) return items.join('');
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
}

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}


/** The path a judge should see first: internet to cluster-admin if it exists, else the longest. */
function pickStoryPath(paths: AttackPath[]): AttackPath | null {
  if (paths.length === 0) return null;
  const internet = paths.filter((p) => p.entryId === 'entry:internet');
  const pool = internet.length > 0 ? internet : paths;
  const admin = pool.filter((p) => p.targetName === 'cluster-admin');
  const pick = (admin.length > 0 ? admin : pool).slice().sort((a, b) => b.hops - a.hops);
  return pick[0] ?? null;
}

interface DetourInfo {
  cutId: string;
  companionCutId: string | null;
}

interface DemoCaption {
  title: string;
  text: string;
}

const DEMO_STEP_COUNT = 6;
const DEMO_DWELL_MS = [6500, 7500, 1800, 6000, 6500, 6500];

export const App: React.FC = () => {
  const clientRef = useRef<RelateWorkerClient | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const dragDepthRef = useRef(0);
  const appendNextUploadRef = useRef(false);
  const [theme, toggleTheme] = useTheme();

  const [tab, setTab] = useState<TabMode>('graph');
  const [selectedDataset, setSelectedDataset] = useState<string>(DEMO_DATASET);
  const [loadingMsg, setLoadingMsg] = useState<string>('Starting Relate in your browser');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [nodes, setNodes] = useState<GraphNode[]>([]);
  const [edges, setEdges] = useState<GraphEdge[]>([]);
  const [baselineAudit, setBaselineAudit] = useState<AuditReport | null>(null);
  const [audit, setAudit] = useState<AuditReport | null>(null);
  const [ingestMs, setIngestMs] = useState<number>(0);
  const [loadWarnings, setLoadWarnings] = useState<string[]>([]);
  const [uploadedInputs, setUploadedInputs] = useState<SourceInput[]>([]);

  // Undo/redo cut history (functional updates keep it StrictMode-safe)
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
  const [filters, setFilters] = useState<GraphFilters>(DEFAULT_GRAPH_FILTERS);

  const [searchTerm, setSearchTerm] = useState<string>('');
  const [searchResults, setSearchResults] = useState<
    Array<{ id: string; kind: string; name: string; namespace: string; summary: string }>
  >([]);
  const [searchMs, setSearchMs] = useState<number | null>(null);
  const [isDraggingFile, setIsDraggingFile] = useState<boolean>(false);

  const [showExportMenu, setShowExportMenu] = useState<boolean>(false);
  const [showShortcuts, setShowShortcuts] = useState<boolean>(false);
  const [copiedCypherToast, setCopiedCypherToast] = useState<boolean>(false);
  const [detourInfo, setDetourInfo] = useState<DetourInfo | null>(null);
  const [detailPathId, setDetailPathId] = useState<string | null>(null);
  const [searchOpen, setSearchOpen] = useState(false);

  // Guided demo
  const [demoStep, setDemoStep] = useState<number | null>(null);
  const [demoPlaying, setDemoPlaying] = useState(false);
  const [demoCaption, setDemoCaption] = useState<DemoCaption | null>(null);
  const [demoStepDone, setDemoStepDone] = useState(false);
  const demoRunRef = useRef(0);
  const [prAutoRun, setPrAutoRun] = useState(0);
  const [cypherAutoRun, setCypherAutoRun] = useState(0);
  const [externalCypher, setExternalCypher] = useState<{ query: string; key: number } | null>(null);
  const [scriptScrollKey, setScriptScrollKey] = useState(0);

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
    setFilters(DEFAULT_GRAPH_FILTERS);
    setSelectedNodeId(null);
    setBlastReport(null);
    setDetourInfo(null);
    setDetailPathId(null);
    setSelectedPathId(pickStoryPath(loaded.audit.paths)?.id ?? null);
    setShowFullGraph(false);
  };

  // Boot the dedicated Relate WASM Web Worker
  useEffect(() => {
    const client = new RelateWorkerClient();
    clientRef.current = client;

    void (async () => {
      try {
        // Files or a sample chosen on the landing page open here directly.
        const handoff = takeHandoff();
        if (handoff?.inputs?.length) {
          const loaded = await client.loadCustom(handoff.name, handoff.inputs);
          setSelectedDataset('custom');
          setUploadedInputs(handoff.inputs);
          resetLoadedState(loaded);
        } else if (handoff?.preset) {
          const loaded = await client.loadPreset(handoff.preset);
          setSelectedDataset(handoff.preset);
          resetLoadedState(loaded);
        } else {
          const loaded = await client.loadPreset(DEMO_DATASET);
          resetLoadedState(loaded);
        }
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
    setLoadingMsg('Compiling manifests into Relate');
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
    setLoadingMsg('Reading your files into Relate');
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
    async (nextCuts: string[]): Promise<AuditReport | null> => {
      if (!clientRef.current) return null;
      try {
        const res = await clientRef.current.audit(nextCuts, true);
        setAudit(res.audit);
        setSelectedPathId((prev) =>
          res.audit.paths.some((p) => p.id === prev) ? prev : (pickStoryPath(res.audit.paths)?.id ?? null)
        );
        setDetailPathId((prev) => (prev && res.audit.paths.some((p) => p.id === prev) ? prev : null));
        if (selectedNodeId) {
          const br = await clientRef.current.blastRadius(selectedNodeId, nextCuts);
          setBlastReport(br.report);
        }
        return res.audit;
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : String(err));
        return null;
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
      return runAuditForCuts(nextCuts);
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
      void commitCuts(next);
    },
    [activeCutIds, commitCuts]
  );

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

  // ---- Derived state ------------------------------------------------------

  const baselineNodeIds = useMemo(() => {
    const s = new Set<string>();
    for (const p of baselineAudit?.paths ?? []) for (const id of p.nodeIds) s.add(id);
    return s;
  }, [baselineAudit]);

  const fallbackDetourSet = useMemo(() => {
    const out = new Set<string>();
    if (activeCutIds.length === 0 || !baselineAudit || !audit) return out;
    const baseById = new Map(baselineAudit.paths.map((p) => [p.id, p]));
    for (const p of audit.paths) {
      const bp = baseById.get(p.id);
      if (bp && bp.nodeIds.join('>') !== p.nodeIds.join('>')) out.add(p.id);
    }
    return out;
  }, [activeCutIds, baselineAudit, audit]);

  const detourVia = useMemo(() => {
    if (!audit || fallbackDetourSet.size === 0) return null;
    for (const p of audit.paths) {
      if (!fallbackDetourSet.has(p.id)) continue;
      const n = p.nodes.find((x) => !baselineNodeIds.has(x.id));
      if (n) return n;
    }
    return null;
  }, [audit, fallbackDetourSet, baselineNodeIds]);

  // Ask Relate for the companion cut whenever a new cut reveals a detour.
  const lastCutId = activeCutIds[activeCutIds.length - 1] ?? null;
  useEffect(() => {
    if (!lastCutId || fallbackDetourSet.size === 0 || !clientRef.current) {
      setDetourInfo(null);
      return;
    }
    let cancelled = false;
    const prior = activeCutIds.slice(0, -1);
    void clientRef.current
      .explainCut(lastCutId, prior)
      .then((res) => {
        if (!cancelled) {
          setDetourInfo({ cutId: lastCutId, companionCutId: res.explanation.recommendedCompanionCutId });
        }
      })
      .catch(() => {
        if (!cancelled) setDetourInfo({ cutId: lastCutId, companionCutId: null });
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lastCutId, fallbackDetourSet.size]);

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

  const planCutIds = useMemo(
    () => (baselineAudit?.minimalCutPlan ?? []).map((s) => s.cutId),
    [baselineAudit]
  );
  const planCutSet = useMemo(() => new Set(planCutIds), [planCutIds]);

  /** Fix list: stable order from the pre-cut audit, live numbers from the current one. */
  const fixRows = useMemo(() => {
    if (!baselineAudit || !audit) return [] as FixRow[];
    const liveById = new Map(audit.chokePoints.map((c) => [c.cutId, c]));
    const baseIds = new Set(baselineAudit.chokePoints.map((c) => c.cutId));
    const planIndex = new Map(planCutIds.map((id, i) => [id, i + 1]));
    const rows = baselineAudit.chokePoints.map((cp) => ({
      cp,
      live: liveById.get(cp.cutId) ?? null,
      planStep: planIndex.get(cp.cutId) ?? null,
      isNew: false,
    }));
    const fresh = audit.chokePoints
      .filter((c) => !baseIds.has(c.cutId))
      .map((cp) => ({ cp, live: cp as ChokePoint | null, planStep: null as number | null, isNew: true }));
    const inPlan = rows.filter((r) => r.planStep !== null).sort((a, b) => a.planStep! - b.planStep!);
    const rest = rows.filter((r) => r.planStep === null);
    return [...fresh, ...inPlan, ...rest];
  }, [baselineAudit, audit, planCutIds]);

  const cutTitles = useMemo(() => {
    const m = new Map<string, string>();
    for (const c of baselineAudit?.chokePoints ?? []) m.set(c.cutId, c.title);
    for (const c of audit?.chokePoints ?? []) m.set(c.cutId, c.title);
    for (const e of edges) if (!m.has(e.cutId)) m.set(e.cutId, e.remediationTitle);
    return m;
  }, [baselineAudit, audit, edges]);

  const exportFixScript = () => {
    const targetReport = baselineAudit ?? audit;
    if (!targetReport) return;
    downloadTextFile(
      `shear-fix-${slugifyClusterName(targetReport.clusterName)}.sh`,
      formatRemediationScript(targetReport),
      'text/x-shellscript;charset=utf-8'
    );
    setShowExportMenu(false);
  };

  const riskGrade = audit ? computeRiskGrade(audit) : null;

  /** Applies the plan one change at a time so the exposure visibly falls. */
  const playPlan = useCallback(async () => {
    const plan = baselineAudit?.minimalCutPlan ?? [];
    setDetailPathId(null);
    setBlastReport(null);
    setSelectedNodeId(null);
    const applied: string[] = [];
    await commitCuts([]);
    for (const step of plan) {
      await wait(750);
      applied.push(step.cutId);
      await commitCuts([...applied]);
    }
  }, [baselineAudit, commitCuts]);

  // ---- Guided demo --------------------------------------------------------

  const latest = useRef({
    commitCuts,
    switchDataset,
    audit,
    baselineAudit,
    selectedDataset,
    activeCutIds,
    planCutIds,
    edges,
  });
  latest.current = {
    commitCuts,
    switchDataset,
    audit,
    baselineAudit,
    selectedDataset,
    activeCutIds,
    planCutIds,
    edges,
  };

  const runDemoStep = useCallback(async (step: number) => {
    const runId = ++demoRunRef.current;
    const alive = () => runId === demoRunRef.current;
    const L = () => latest.current;
    setDemoStepDone(false);
    setSearchOpen(false);
    setBlastReport(null);
    setSelectedNodeId(null);
    setFilters(DEFAULT_GRAPH_FILTERS);
    setShowFullGraph(false);

    if (step <= 2 && L().selectedDataset !== DEMO_DATASET) {
      await L().switchDataset(DEMO_DATASET);
      await wait(400);
      if (!alive()) return;
    }

    if (step === 0) {
      setTab('graph');
      let report = L().audit;
      if (L().activeCutIds.length > 0) report = await L().commitCuts([]);
      if (!alive() || !report) return;
      const story = pickStoryPath(report.paths);
      setSelectedPathId(story?.id ?? null);
      setDetailPathId(story?.id ?? null);
      const s = report.summary;
      setDemoCaption({
        title: story
          ? `${story.entryId === 'entry:internet' ? 'From the internet' : `From ${story.entryName}`} to ${story.targetName} in ${story.hops} steps`
          : `${plural(s.totalAttackPaths, 'path')} to Tier Zero`,
        text: `${report.clusterName} is ${s.totalNodes} assets from Kubernetes YAML and AWS IAM, compiled into a graph by Relate inside this tab. ${plural(s.totalAttackPaths, 'path')} reach Tier Zero. The red line is the one an outsider would take.`,
      });
    }

    if (step === 1) {
      setTab('graph');
      const base = L().baselineAudit;
      if (!base) return;
      let decoy = DEMO_DECOY_CUT;
      if (!L().edges.some((e) => e.cutId === decoy)) {
        decoy = base.chokePoints.find((c) => c.pathsBroken === 0)?.cutId ?? base.chokePoints[0]?.cutId ?? '';
      }
      if (L().activeCutIds.length > 0) {
        await L().commitCuts([]);
        await wait(500);
        if (!alive()) return;
      }
      const title = splitFixTitle(base.chokePoints.find((c) => c.cutId === decoy)?.title ?? decoy).head;
      setDemoCaption({
        title: 'Try the obvious fix first',
        text: `${title}. It looks like it should break the chain. Relate re-runs every shortest path with that change applied…`,
      });
      await wait(1600);
      if (!alive()) return;
      const after = await L().commitCuts([decoy]);
      if (!alive() || !after) return;
      const baseById = new Map(base.paths.map((p) => [p.id, p]));
      const detours = after.paths.filter((p) => {
        const bp = baseById.get(p.id);
        return bp && bp.nodeIds.join('>') !== p.nodeIds.join('>');
      });
      const baseNodes = new Set(base.paths.flatMap((p) => p.nodeIds));
      const via = detours.flatMap((p) => p.nodes).find((n) => !baseNodes.has(n.id));
      const shown = detours.find((p) => p.entryId === 'entry:internet') ?? detours[0];
      if (shown) {
        setSelectedPathId(shown.id);
        setDetailPathId(shown.id);
      }
      const closed = base.summary.totalAttackPaths - after.summary.totalAttackPaths;
      setDemoCaption({
        title: closed === 0 ? `Still ${after.summary.totalAttackPaths} paths. The attacker took a detour.` : `${closed} closed, ${plural(detours.length, 'detour')} found`,
        text: via
          ? `${plural(detours.length, 'path')} now go through ${via.kind}/${via.name}, a route no single-file scanner would connect. A flat alert list would have marked this fixed.`
          : `Relate found ${plural(detours.length, 'fallback route')} around that change.`,
      });
    }

    if (step === 2) {
      setTab('graph');
      const base = L().baselineAudit;
      if (!base) return;
      const plan = base.minimalCutPlan;
      setDetailPathId(null);
      await L().commitCuts([]);
      if (!alive()) return;
      setDemoCaption({
        title: `Shear's plan: ${plural(plan.length, 'change')}`,
        text: `Chosen greedily, each one verified against every path in Relate before the next is picked. Watch exposure fall.`,
      });
      await wait(1400);
      const applied: string[] = [];
      let last: AuditReport | null = null;
      for (let i = 0; i < plan.length; i++) {
        if (!alive()) return;
        applied.push(plan[i].cutId);
        last = await L().commitCuts([...applied]);
        if (!alive() || !last) return;
        setDemoCaption({
          title: `Fix ${i + 1} of ${plan.length}: exposure ${last.summary.tierZeroExposurePct}%`,
          text: `${splitFixTitle(plan[i].title).head}. ${plural(last.summary.totalAttackPaths, 'path')} left, checked in ${last.totalRelateMs.toFixed(1)} ms of Relate time.`,
        });
        await wait(1900);
      }
      if (!alive() || !last) return;
      const grade = computeRiskGrade(last).grade;
      setDemoCaption({
        title: `${plural(plan.length, 'change')}. ${last.summary.tierZeroExposurePct}% exposure. Grade ${grade}.`,
        text: `From ${base.summary.tierZeroExposurePct}% and ${plural(base.summary.totalAttackPaths, 'path')} to nothing reaching Tier Zero, verified in WebAssembly in this tab.`,
      });
    }

    if (step === 3) {
      setTab('minimal-cut');
      await wait(350);
      setScriptScrollKey((k) => k + 1);
      setDemoCaption({
        title: 'Every fix points at a file and a line',
        text: 'The plan becomes a remediation script you can review. It is a dry run unless you pass --apply, and the same plan comes out of the CLI and the MCP server.',
      });
    }

    if (step === 4) {
      setTab('pr-diff');
      setDemoCaption({
        title: 'Then stop the next one at review time',
        text: 'This PR grants pods/exec "for quick production debugging". Each manifest looks harmless. Base and head go into two Relate graphs and the gate compares them.',
      });
      await wait(900);
      if (!alive()) return;
      setPrAutoRun((k) => k + 1);
    }

    if (step === 5) {
      setTab('cypher');
      setDemoCaption({
        title: 'It is all Cypher, and it all runs here',
        text: 'The paths, the plan and the gate are Cypher 25 queries against Relate compiled to WebAssembly. No database server, no API key, no upload.',
      });
      await wait(700);
      if (!alive()) return;
      setCypherAutoRun((k) => k + 1);
    }

    if (alive()) setDemoStepDone(true);
  }, []);

  const startDemo = useCallback(() => {
    setShowShortcuts(false);
    setShowExportMenu(false);
    setDemoStep(0);
    setDemoPlaying(true);
  }, []);

  const exitDemo = useCallback(() => {
    demoRunRef.current++;
    setDemoStep(null);
    setDemoPlaying(false);
    setDemoCaption(null);
    setTab('graph');
  }, []);

  const goDemo = useCallback(
    (step: number) => {
      if (step >= DEMO_STEP_COUNT) {
        exitDemo();
        return;
      }
      setDemoStep(Math.max(0, step));
    },
    [exitDemo]
  );

  useEffect(() => {
    if (demoStep === null) return;
    void runDemoStep(demoStep);
  }, [demoStep, runDemoStep]);

  useEffect(() => {
    if (demoStep === null || !demoPlaying || !demoStepDone) return;
    if (demoStep >= DEMO_STEP_COUNT - 1) {
      setDemoPlaying(false);
      return;
    }
    const t = setTimeout(() => goDemo(demoStep + 1), DEMO_DWELL_MS[demoStep] ?? 6000);
    return () => clearTimeout(t);
  }, [demoStep, demoPlaying, demoStepDone, goDemo]);

  // ?demo=1 starts the walkthrough once the graph is loaded (useful for recording).
  const autoDemoDone = useRef(false);
  useEffect(() => {
    if (autoDemoDone.current || !audit) return;
    if (new URLSearchParams(window.location.search).get('demo') === '1') {
      autoDemoDone.current = true;
      setTimeout(startDemo, 900);
    }
  }, [audit, startDemo]);

  // ---- Keyboard -----------------------------------------------------------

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
        if (showExportMenu) return setShowExportMenu(false);
        if (showShortcuts) return setShowShortcuts(false);
        if (searchOpen) return setSearchOpen(false);
        if (demoStep !== null) return exitDemo();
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
        if (detailPathId) return setDetailPathId(null);
        setFilters(DEFAULT_GRAPH_FILTERS);
        return;
      }

      if (isEditing) return;

      if (demoStep !== null && (e.key === 'ArrowRight' || e.key === 'ArrowLeft')) {
        e.preventDefault();
        setDemoPlaying(false);
        goDemo(demoStep + (e.key === 'ArrowRight' ? 1 : -1));
        return;
      }
      if (e.key === '/') {
        e.preventDefault();
        setTab('graph');
        setSearchOpen(true);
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
        if (e.key >= '1' && e.key <= '6') setTab(TABS[Number(e.key) - 1][0]);
        else if (e.key === 'u') undoCut();
        else if (e.key === 'U') redoCut();
        else if (e.key === 'r' && activeCutIds.length > 0) void commitCuts([]);
        else if (e.key === 'f' && tab === 'graph') setShowFullGraph((v) => !v);
        else if (e.key === 't') toggleTheme();
        else if (e.key === 'd') (demoStep === null ? startDemo() : exitDemo());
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
    detailPathId,
    searchOpen,
    activeCutIds.length,
    tab,
    undoCut,
    redoCut,
    commitCuts,
    toggleTheme,
    demoStep,
    startDemo,
    exitDemo,
    goDemo,
  ]);

  // ---- Render -------------------------------------------------------------

  const canUndo = cutHistory.past.length > 0;
  const canRedo = cutHistory.future.length > 0;
  const detourCount = fallbackDetourSet.size;

  const canvasOverlay = (() => {
    if (!audit || !baselineAudit || activeCutIds.length === 0 || demoStep === 2) return null;
    if (detourCount > 0 && audit.summary.totalAttackPaths > 0) {
      const lastTitle = lastCutId ? splitFixTitle(cutTitles.get(lastCutId) ?? lastCutId).head : 'That change';
      const companion = detourInfo?.cutId === lastCutId ? detourInfo?.companionCutId : null;
      const firstDetour =
        audit.paths.find((p) => fallbackDetourSet.has(p.id) && p.entryId === 'entry:internet') ??
        audit.paths.find((p) => fallbackDetourSet.has(p.id));
      return (
        <div className="callout" role="status">
          <div className="callout-title">
            <AlertTriangle size={16} color="var(--signal-warn)" />
            The attacker found a detour
          </div>
          <div className="callout-body">
            After “{lastTitle}”, {detourCount === 1 ? 'one path reroutes' : `${detourCount} paths reroute`}
            {detourVia ? (
              <>
                {' '}through <strong>{detourVia.name}</strong>
              </>
            ) : null}
            .
          </div>
          <div className="callout-actions">
            {firstDetour && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  setSelectedPathId(firstDetour.id);
                  setDetailPathId(firstDetour.id);
                }}
              >
                Show the detour
              </button>
            )}
            {companion && !activeCutIds.includes(companion) && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => void commitCuts([...activeCutIds, companion])}
                title={cutTitles.get(companion) ?? companion}
              >
                <Scissors size={12} />
                Close it too
              </button>
            )}
            <button type="button" className="btn btn-sm btn-ghost" onClick={undoCut} disabled={!canUndo}>
              Undo
            </button>
          </div>
        </div>
      );
    }
    return null;
  })();

  const headline = (() => {
    if (!audit || !baselineAudit) return null;
    const s = audit.summary;
    const b = baselineAudit.summary;
    const cuts = activeCutIds.length;
    if (s.totalAttackPaths === 0) {
      return {
        title:
          cuts > 0 ? (
            <>
              {plural(cuts, 'change')}, and <span className="ok">nothing reaches Tier Zero.</span>
            </>
          ) : (
            <span className="ok">Nothing in {audit.clusterName} reaches Tier Zero.</span>
          ),
        sub: cuts > 0 ? `Every one of the ${b.totalAttackPaths} paths is closed. Relate re-ran them all to check.` : `${plural(s.totalNodes, 'asset')} checked.`,
      };
    }
    if (cuts > 0 && detourCount > 0) {
      const closed = b.totalAttackPaths - s.totalAttackPaths;
      return {
        title: closed <= 0 ? <>That fix closed nothing. The attacker took a detour.</> : <>{plural(closed, 'path')} closed, but {plural(detourCount, 'detour')} opened.</>,
        sub: `${plural(s.totalAttackPaths, 'path')} still reach Tier Zero.`,
      };
    }
    if (cuts > 0) {
      const remaining = planCutIds.filter((id) => !activeCutIds.includes(id)).length;
      return {
        title: (
          <>
            {plural(cuts, 'change')} in, {plural(s.totalAttackPaths, 'path')} still open.
          </>
        ),
        sub: remaining > 0 ? `${plural(remaining, 'more fix', 'more fixes')} from the plan close the rest.` : 'These paths need a fix outside the plan.',
      };
    }
    const story = pickStoryPath(audit.paths);
    return {
      title: story ? (
        <>
          {story.entryId === 'entry:internet' ? 'Someone on the internet' : story.entryName} can become {story.targetName} in {story.hops} steps.
        </>
      ) : (
        <>{plural(s.totalAttackPaths, 'path')} reach Tier Zero.</>
      ),
      sub: `${plural(s.totalAttackPaths, 'path')} to Tier Zero in ${audit.clusterName}. ${plural(baselineAudit.minimalCutPlan.length, 'fix', 'fixes')} close all of them.`,
    };
  })();

  const demoOnGraph = demoStep !== null && tab === 'graph' && demoCaption !== null;
  const exposurePct = audit?.summary.tierZeroExposurePct ?? 0;
  const animatedExposure = useAnimatedNumber(exposurePct, 900);
  const storyPathId = useMemo(() => (audit ? pickStoryPath(audit.paths)?.id ?? null : null), [audit]);

  const toolbarExtra = (
    <>
      <div className="pop-anchor">
        <div className="toolgroup">
          <button
            type="button"
            className="btn btn-sm"
            aria-expanded={searchOpen}
            onClick={() => {
              setSearchOpen((o) => !o);
              setTimeout(() => searchInputRef.current?.focus(), 0);
            }}
            title="Find an asset (/)"
          >
            <Search size={13} />
            Find
          </button>
        </div>
        {searchOpen && (
          <div className="pop left" style={{ width: 300 }}>
            <input
              ref={searchInputRef}
              className="search-input"
              type="search"
              placeholder="Workload, account, role, secret…"
              aria-label="Find an asset"
              value={searchTerm}
              onChange={(e) => void handleSearchChange(e.target.value)}
            />
            {searchTerm && (
              <div style={{ marginTop: 6, maxHeight: 260, overflowY: 'auto' }}>
                {searchResults.length === 0 ? (
                  <div className="menu-item" style={{ cursor: 'default', color: 'var(--muted)' }}>
                    No asset matches
                  </div>
                ) : (
                  searchResults.slice(0, 8).map((r) => (
                    <button
                      key={r.id}
                      type="button"
                      className="menu-item"
                      onClick={() => {
                        void handleSelectNode(r.id);
                        setSearchTerm('');
                        setSearchResults([]);
                        setSearchOpen(false);
                      }}
                    >
                      <span>{r.name}</span>
                      <span className="hint" style={{ fontFamily: 'var(--font-sans)' }}>
                        {r.kind}
                      </span>
                    </button>
                  ))
                )}
                {searchMs !== null && searchResults.length > 0 && (
                  <div className="timing" style={{ padding: '4px 9px' }}>
                    {searchMs.toFixed(2)} ms
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
      {(canUndo || activeCutIds.length > 0) && (
        <div className="toolgroup">
          <button type="button" className="btn btn-sm btn-icon" disabled={!canUndo} onClick={undoCut} title="Undo (u)" aria-label="Undo">
            <Undo2 size={13} />
          </button>
          <button type="button" className="btn btn-sm btn-icon" disabled={!canRedo} onClick={redoCut} title="Redo (Shift U)" aria-label="Redo">
            <Redo2 size={13} />
          </button>
          {activeCutIds.length > 0 && (
            <>
              <span className="sep" />
              <button type="button" className="btn btn-sm" onClick={() => void commitCuts([])} title="Remove every cut (r)">
                <RotateCcw size={12} />
                Reset
              </button>
            </>
          )}
        </div>
      )}
    </>
  );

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
        accept=".yaml,.yml,.json,.tf,.tfvars,.ndjson,.jsonl,.csv,.ts,.tsx,.js,.jsx,.mjs,.cjs,.py,.go,.java"
        style={{ display: 'none' }}
        onChange={(e) => {
          const append = appendNextUploadRef.current;
          appendNextUploadRef.current = false;
          void handleFiles(e.target.files, append);
          e.target.value = '';
        }}
      />

      <header className="topbar">
        <BrandLockup />
        <span className="slash" aria-hidden="true">/</span>
        <select
          className="cluster-picker"
          aria-label="Cluster"
          value={selectedDataset}
          onChange={(e) => void switchDataset(e.target.value)}
        >
          {PRESET_CLUSTERS.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
          <option value="enterprise-scale">Enterprise stress cluster</option>
          {selectedDataset === 'custom' && <option value="custom">Your files</option>}
          <option value="__upload__">Open your own files…</option>
        </select>

        <nav className="tabs" role="tablist" aria-label="Views">
          {TABS.map(([id, label], i) => (
            <button
              key={id}
              type="button"
              role="tab"
              className="tab"
              aria-selected={tab === id}
              onClick={() => setTab(id)}
              title={`${label} (${i + 1})`}
            >
              {label}
            </button>
          ))}
        </nav>

        <span className="topbar-spacer" />

        {audit && (
          <div className="pop-anchor">
            <button type="button" className="btn btn-ghost" onClick={() => setShowExportMenu((v) => !v)} aria-expanded={showExportMenu}>
              <Download size={14} />
              Export
            </button>
            {showExportMenu && (
              <div className="pop right" role="menu">
                <button type="button" role="menuitem" className="menu-item" onClick={exportFixScript}>
                  Fix script <span className="hint">.sh</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="menu-item"
                  onClick={() => {
                    downloadTextFile(
                      `shear-${slugifyClusterName(audit.clusterName)}.md`,
                      formatAuditAsMarkdown(audit),
                      'text/markdown;charset=utf-8'
                    );
                    setShowExportMenu(false);
                  }}
                >
                  Report <span className="hint">.md</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="menu-item"
                  onClick={() => {
                    downloadTextFile(
                      `shear-${slugifyClusterName(audit.clusterName)}.sarif.json`,
                      JSON.stringify(formatAuditAsSarif(audit), null, 2),
                      'application/sarif+json'
                    );
                    setShowExportMenu(false);
                  }}
                >
                  Code scanning <span className="hint">.sarif</span>
                </button>
                <div className="menu-sep" />
                <button
                  type="button"
                  role="menuitem"
                  className="menu-item"
                  onClick={async () => {
                    await copyToClipboard(buildActiveCypherExport(activeCutIds));
                    setCopiedCypherToast(true);
                    setTimeout(() => setCopiedCypherToast(false), 1400);
                    setShowExportMenu(false);
                  }}
                >
                  {copiedCypherToast ? 'Copied' : 'Copy Cypher'}
                  {copiedCypherToast ? <Check size={13} /> : <span className="hint">.cql</span>}
                </button>
              </div>
            )}
          </div>
        )}
        <button
          type="button"
          className="btn btn-ghost btn-icon"
          onClick={toggleTheme}
          title={`${theme === 'dark' ? 'Light' : 'Dark'} theme (t)`}
          aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
        >
          {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
        </button>
        <button
          type="button"
          className="btn btn-ghost btn-icon"
          onClick={() => setShowShortcuts((v) => !v)}
          title="Keyboard shortcuts (?)"
          aria-label="Keyboard shortcuts"
        >
          <HelpCircle size={15} />
        </button>
        <button type="button" className="btn" onClick={() => (demoStep === null ? startDemo() : exitDemo())} disabled={!audit} title="A one-minute walk through (d)">
          {demoStep === null ? <Play size={12} fill="currentColor" /> : <X size={13} />}
          {demoStep === null ? 'Guided demo' : 'End demo'}
        </button>
      </header>

      {demoStep !== null && (
        <section className="demo" aria-live="polite" aria-label="Guided demo">
          <div className="demo-copy" key={`${demoStep}-${demoOnGraph ? '' : (demoCaption?.title ?? '')}`}>
            <h2 className="demo-title demo-fade">
              <span>
                Guided demo · {demoStep + 1} of {DEMO_STEP_COUNT}
              </span>
              {demoOnGraph ? '' : (demoCaption?.title ?? '')}
            </h2>
            {!demoOnGraph && <p className="demo-text demo-fade">{demoCaption?.text ?? ''}</p>}
          </div>
          <div className="demo-steps" aria-hidden="true">
            {Array.from({ length: DEMO_STEP_COUNT }, (_, i) => {
              const p = i < demoStep ? 1 : i === demoStep ? (demoStepDone ? 1 : 0.2) : 0;
              const dur = i === demoStep && demoPlaying && demoStepDone ? `${DEMO_DWELL_MS[i]}ms` : '300ms';
              return (
                <button
                  key={i}
                  type="button"
                  tabIndex={-1}
                  onClick={() => {
                    setDemoPlaying(false);
                    goDemo(i);
                  }}
                >
                  <span style={{ ['--p' as string]: p, ['--dur' as string]: dur } as React.CSSProperties} />
                </button>
              );
            })}
          </div>
          <div className="demo-controls">
            <button
              type="button"
              className="btn btn-sm btn-icon btn-ghost"
              onClick={() => {
                setDemoPlaying(false);
                goDemo(demoStep - 1);
              }}
              disabled={demoStep === 0}
              aria-label="Previous step"
            >
              <ChevronLeft size={15} />
            </button>
            <button type="button" className="btn btn-sm btn-icon btn-ghost" onClick={() => setDemoPlaying((p) => !p)} aria-label={demoPlaying ? 'Pause' : 'Play'}>
              {demoPlaying ? <Pause size={13} /> : <Play size={13} />}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                setDemoPlaying(false);
                goDemo(demoStep + 1);
              }}
            >
              {demoStep >= DEMO_STEP_COUNT - 1 ? 'Finish' : 'Next'}
              <ChevronRight size={13} />
            </button>
          </div>
        </section>
      )}

      {errorMsg && <div className="error-strip">{errorMsg}</div>}

      {loadingMsg ? (
        <div className="boot">
          <BrandMonogram size={40} />
          <div className="boot-bar" />
          <span>{loadingMsg}…</span>
        </div>
      ) : tab === 'graph' && audit && baselineAudit ? (
        <>
          {headline && riskGrade && (
            <section className="status" aria-label="Current state">
              <div className="status-copy">
                <h1 className="status-title" key={demoOnGraph ? `demo-${demoCaption?.title}` : activeCutIds.join('|')}>
                  {demoOnGraph ? demoCaption?.title : headline.title}
                </h1>
                <p className="status-sub">{demoOnGraph ? demoCaption?.text : headline.sub}</p>
                {selectedDataset === 'custom' && uploadedInputs.length > 0 && (
                  <div className="file-list">
                    {uploadedInputs.map((inp) => (
                      <span key={inp.filename} className="file-pill">
                        {inp.filename}
                        {uploadedInputs.length > 1 && (
                          <button
                            type="button"
                            aria-label={`Remove ${inp.filename}`}
                            onClick={() => void loadCustomInputs(uploadedInputs.filter((u) => u.filename !== inp.filename))}
                          >
                            <X size={10} />
                          </button>
                        )}
                      </span>
                    ))}
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      onClick={() => {
                        appendNextUploadRef.current = true;
                        fileInputRef.current?.click();
                      }}
                    >
                      <Plus size={11} />
                      Add a file
                    </button>
                    {loadWarnings.length > 0 && (
                      <span className="warn-text" style={{ fontSize: 12 }} title={loadWarnings.join('\n')}>
                        {plural(loadWarnings.length, 'line')} skipped
                      </span>
                    )}
                  </div>
                )}
              </div>
              <div className="status-figures">
                <div className="figure" aria-label={`Tier Zero exposure ${exposurePct}%`}>
                  <span className={`figure-value${exposurePct === 0 ? ' ok' : ''}`}>
                    {animatedExposure.toFixed(1)}
                    <small>%</small>
                  </span>
                  <span className="figure-label">Tier Zero exposure</span>
                  <div className="meter">
                    <span className={exposurePct === 0 ? 'ok' : undefined} style={{ width: `${exposurePct}%` }} />
                  </div>
                </div>
                <span className="figure-sep" />
                <div className="figure" title={riskGrade.label}>
                  <span className={`figure-value${riskGrade.grade === 'A' ? ' ok' : ''}`} key={riskGrade.grade} style={{ animation: 'rise 380ms var(--ease-out)' }}>
                    {riskGrade.grade}
                  </span>
                  <span className="figure-label">Grade</span>
                  <div className="meter" style={{ visibility: 'hidden', width: 1 }} />
                </div>
              </div>
            </section>
          )}

          <main className="workspace">
            <AttackGraphCanvas
              nodes={nodes}
              edges={edges}
              paths={filteredPaths}
              baselinePaths={baselineAudit.paths}
              totalUnfilteredPaths={audit.paths.length}
              activeCutIds={activeCutIds}
              planCutIds={planCutIds}
              cutTitles={cutTitles}
              detourPathIds={fallbackDetourSet}
              selectedPathId={selectedPathId}
              selectedNodeId={selectedNodeId}
              blastHighlightNodeIds={blastHighlightNodeIds}
              showFullGraph={showFullGraph}
              onToggleFullGraph={setShowFullGraph}
              onSelectNode={(id) => void handleSelectNode(id)}
              onToggleCut={toggleCut}
              filters={filters}
              onChangeFilters={setFilters}
              availableNamespaces={availableNamespaces}
              availableLayers={availableLayers}
              toxicTotalCount={audit.summary.toxicCombinations}
              fitKey={`${selectedDataset}:${baselineAudit.clusterName}:${uploadedInputs.length}`}
              toolbarExtra={toolbarExtra}
              overlay={canvasOverlay}
            />

            <InspectorPanel
              audit={audit}
              baselineAudit={baselineAudit}
              paths={filteredPaths}
              fixRows={fixRows}
              activeCutIds={activeCutIds}
              onToggleCut={toggleCut}
              onApplyPlan={() => void playPlan()}
              onDownloadScript={exportFixScript}
              detailPathId={detailPathId}
              onOpenPath={(id) => {
                setBlastReport(null);
                setSelectedNodeId(null);
                setDetailPathId(id);
                setSelectedPathId(id ?? storyPathId);
              }}
              storyPathId={storyPathId}
              blastReport={blastReport}
              onCloseBlast={() => {
                setBlastReport(null);
                setSelectedNodeId(null);
              }}
              detourPathIds={fallbackDetourSet}
              baselineNodeIds={baselineNodeIds}
              engineMs={audit.totalRelateMs}
            />
          </main>
        </>
      ) : tab === 'minimal-cut' && baselineAudit ? (
        <MinimalCutView
          audit={baselineAudit}
          liveAudit={audit}
          activeCutIds={activeCutIds}
          scrollToScriptKey={scriptScrollKey}
          onPlayPlan={() => {
            setTab('graph');
            void playPlan();
          }}
        />
      ) : tab === 'pr-diff' ? (
        <PrDiffView
          autoRunKey={prAutoRun}
          onRunDiff={async (baseYaml, headYaml) => {
            if (!clientRef.current) throw new Error('The engine is still starting. Try again in a second.');
            const res = await clientRef.current.diff(baseYaml, headYaml);
            return res.diff;
          }}
        />
      ) : tab === 'cypher' ? (
        <CypherConsoleView
          autoRunKey={cypherAutoRun}
          externalQuery={externalCypher}
          onRunCypher={async (q) => {
            if (!clientRef.current) throw new Error('The engine is still starting. Try again in a second.');
            const res = await clientRef.current.cypher(q);
            return res.result;
          }}
        />
      ) : tab === 'how-it-works' ? (
        <HowItWorksView
          nodes={nodes}
          edges={edges}
          audit={audit}
          baselineAudit={baselineAudit}
          ingestMs={ingestMs}
          onJumpToGraphDetour={() => {
            setTab('graph');
            void (async () => {
              if (selectedDataset !== DEMO_DATASET) {
                await switchDataset(DEMO_DATASET);
              }
              await commitCuts([DEMO_DECOY_CUT]);
            })();
          }}
          onRunInQueryTab={(cypher) => {
            setExternalCypher({ query: cypher, key: Date.now() });
            setTab('cypher');
          }}
          onJumpToBenchmarks={() => setTab('benchmarks')}
        />
      ) : tab === 'benchmarks' ? (
        <BenchmarksLabView
          onRunAccuracy={async () => {
            if (!clientRef.current) throw new Error('The engine is still starting. Try again in a second.');
            const res = await clientRef.current.benchAccuracy();
            return { accuracy: res.accuracy, elapsedMs: res.elapsedMs };
          }}
          onRunScale={async (namespaces, servicesPerNs) => {
            if (!clientRef.current) throw new Error('The engine is still starting. Try again in a second.');
            const res = await clientRef.current.benchScale(namespaces, servicesPerNs);
            return { scale: res.scale, elapsedMs: res.elapsedMs };
          }}
          onRunFederation={async () => {
            if (!clientRef.current) throw new Error('The engine is still starting. Try again in a second.');
            const res = await clientRef.current.benchFederation();
            return { federation1000: res.federation1000, elapsedMs: res.elapsedMs };
          }}
          onRunKernel={async () => {
            if (!clientRef.current) throw new Error('The engine is still starting. Try again in a second.');
            return clientRef.current.benchKernel();
          }}
        />
      ) : null}

      {showShortcuts && (
        <div className="shortcuts" role="dialog" aria-label="Keyboard shortcuts">
          <div style={{ fontWeight: 600, color: 'var(--ink)', marginBottom: 4 }}>Keyboard shortcuts</div>
          <div><span>Guided demo</span><kbd>d</kbd></div>
          <div><span>Find an asset</span><kbd>/</kbd></div>
          <div><span>Switch view</span><span><kbd>1</kbd> to <kbd>6</kbd></span></div>
          <div><span>Undo, redo</span><span><kbd>u</kbd> <kbd>Shift U</kbd></span></div>
          <div><span>Remove every cut</span><kbd>r</kbd></div>
          <div><span>Whole cluster</span><kbd>f</kbd></div>
          <div><span>Light or dark</span><kbd>t</kbd></div>
          <div><span>Close, go back</span><kbd>Esc</kbd></div>
        </div>
      )}

      {isDraggingFile && (
        <div className="drop-overlay">
          <Upload size={28} style={{ margin: '0 auto', color: 'var(--ink-2)' }} />
          <div style={{ fontFamily: 'var(--font-display)', fontSize: 20, fontWeight: 700, letterSpacing: '-0.02em', marginTop: 12 }}>
            Drop YAML, Terraform, SBOMs, eBPF logs or a folder
          </div>
          <div style={{ color: 'var(--muted)', marginTop: 4 }}>Read in this tab. Hold Shift to add to the files already open.</div>
        </div>
      )}
    </div>
  );
};
