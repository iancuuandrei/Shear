import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import {
  Box,
  Bug,
  Cloud,
  Crown,
  Database,
  GitBranch,
  GitMerge,
  Globe,
  KeyRound,
  ListFilter,
  Maximize2,
  Minus,
  Network,
  Package,
  Plus,
  Scissors,
  Server,
  Shield,
  ShieldAlert,
  UserRound,
  Workflow,
  type LucideIcon,
} from 'lucide-react';
import type { AssetLabel, AttackLayer, AttackPath, GraphEdge, GraphNode, Severity } from '@shear/core';

export interface GraphFilters {
  namespace: string;
  layer: AttackLayer | 'all';
  severity: Severity | 'all';
  toxicOnly: boolean;
}

export const DEFAULT_GRAPH_FILTERS: GraphFilters = {
  namespace: 'all',
  layer: 'all',
  severity: 'all',
  toxicOnly: false,
};

const LAYER_LABELS: Record<AttackLayer, string> = {
  exposure: 'Exposure',
  'container-escape': 'Container escape',
  rbac: 'RBAC',
  workload: 'Workload',
  credential: 'Credentials',
  cloud: 'Cloud IAM',
  vulnerability: 'CVE / Vulnerability',
  'supply-chain': 'CI/CD supply chain',
  gitops: 'GitOps',
  federation: 'Federation',
  mesh: 'Service mesh L7',
  data: 'Cloud data',
  identity: 'Enterprise IdP / SSO',
};

const KIND_ICON: Record<AssetLabel, LucideIcon> = {
  EntryPoint: Globe,
  Workload: Box,
  Principal: UserRound,
  Secret: KeyRound,
  Role: Shield,
  Node: Server,
  CloudRole: Cloud,
  CrownJewel: Crown,
  ExposureGate: Bug,
  RuntimeGate: ShieldAlert,
  CodeRepo: GitBranch,
  Pipeline: Workflow,
  RegistryImage: Package,
  GitOpsApp: GitMerge,
  DataAsset: Database,
  ClusterPortal: Network,
};

interface AttackGraphCanvasProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  /** Live attack paths after the active cuts (filtered). */
  paths: AttackPath[];
  /** Paths before any cut: they anchor the layout, so cutting never reshuffles it. */
  baselinePaths: AttackPath[];
  totalUnfilteredPaths: number;
  activeCutIds: string[];
  /** Cuts in the minimal plan: shown as scissor handles on their edge. */
  planCutIds: string[];
  cutTitles: Map<string, string>;
  detourPathIds: Set<string>;
  selectedPathId: string | null;
  selectedNodeId: string | null;
  blastHighlightNodeIds: Set<string>;
  showFullGraph: boolean;
  onToggleFullGraph: (full: boolean) => void;
  onSelectNode: (nodeId: string) => void;
  onToggleCut: (cutId: string) => void;
  filters: GraphFilters;
  onChangeFilters: (next: GraphFilters) => void;
  availableNamespaces: string[];
  availableLayers: AttackLayer[];
  toxicTotalCount: number;
  /** Changes when a new dataset loads, so the view re-fits. */
  fitKey: string;
  /** Extra controls for the top-left toolbar (search, undo). */
  toolbarExtra?: React.ReactNode;
  overlay?: React.ReactNode;
  footNote?: React.ReactNode;
}

const COLUMN_ORDER: Array<{ key: string; title: string; labels: AssetLabel[] }> = [
  { key: 'entry', title: 'Entry points', labels: ['EntryPoint', 'CodeRepo', 'Pipeline', 'ExposureGate'] },
  { key: 'workload', title: 'Workloads', labels: ['Workload', 'RegistryImage', 'GitOpsApp', 'RuntimeGate'] },
  { key: 'identity', title: 'Identities and secrets', labels: ['Principal', 'Secret'] },
  { key: 'rbac', title: 'Roles', labels: ['Role'] },
  { key: 'infra', title: 'Nodes and cloud IAM', labels: ['Node', 'CloudRole', 'ClusterPortal'] },
  { key: 'tz', title: 'Tier Zero', labels: ['CrownJewel', 'DataAsset'] },
];

function getColumnIndex(node: GraphNode): number {
  if (node.tierZero || node.label === 'CrownJewel') return 5;
  for (let i = 0; i < COLUMN_ORDER.length; i++) {
    if (COLUMN_ORDER[i].labels.includes(node.label)) return i;
  }
  return 2;
}

/** The internet entry point reads better as one word. */
export function displayName(n: { id: string; name: string }): string {
  return n.id === 'entry:internet' || n.name.startsWith('Internet (') ? 'Internet' : n.name;
}

function truncate(s: string, max: number): string {
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

const COL_WIDTH = 232;
const NODE_W = 192;
const NODE_H = 46;
const ROW_GAP = 62;
const PAD_X = 24;
const PAD_TOP = 56;
const PAD_BOTTOM = 24;
const FULL_GRAPH_CAP = 160;
const MIN_ZOOM = 0.25;
const MAX_ZOOM = 2.2;
/** Room kept clear for the floating toolbars and the legend. */
const SAFE_TOP = 56;
const SAFE_BOTTOM = 40;

/** closed: was on a path before any cut, no longer is. It keeps its full shape so a secured graph still reads. */
type EdgeState = 'live' | 'revealed' | 'cut' | 'closed' | 'neutral';
type NodeState = 'live' | 'revealed' | 'closed' | 'neutral' | 'secured';

interface View {
  x: number;
  y: number;
  k: number;
}

interface EdgeGeom {
  d: string;
  mx: number;
  my: number;
}

function edgeGeometry(src: { x: number; y: number }, dst: { x: number; y: number }): EdgeGeom {
  const sameCol = Math.abs(dst.x - src.x) < 10;
  if (sameCol) {
    const x1 = src.x + NODE_W;
    const y1 = src.y + NODE_H / 2;
    const x2 = dst.x + NODE_W;
    const y2 = dst.y + NODE_H / 2;
    const bulge = 26 + Math.min(36, Math.abs(y2 - y1) * 0.25);
    const c1x = x1 + bulge;
    const c2x = x2 + bulge;
    return {
      d: `M ${x1} ${y1} C ${c1x} ${y1}, ${c2x} ${y2}, ${x2} ${y2}`,
      mx: (x1 + 3 * c1x + 3 * c2x + x2) / 8,
      my: (y1 + y2) / 2,
    };
  }
  const forward = dst.x > src.x;
  const x1 = forward ? src.x + NODE_W : src.x;
  const y1 = src.y + NODE_H / 2;
  const x2 = forward ? dst.x : dst.x + NODE_W;
  const y2 = dst.y + NODE_H / 2;
  const dx = Math.max(36, Math.abs(x2 - x1) * 0.42);
  // Hops back to an earlier column (exec into a pod) arc below the row.
  const lift = forward ? 0 : 30;
  const c1x = forward ? x1 + dx : x1 - dx;
  const c2x = forward ? x2 - dx : x2 + dx;
  const c1y = y1 + lift;
  const c2y = y2 + lift;
  return {
    d: `M ${x1} ${y1} C ${c1x} ${c1y}, ${c2x} ${c2y}, ${x2} ${y2}`,
    mx: (x1 + 3 * c1x + 3 * c2x + x2) / 8,
    my: (y1 + 3 * c1y + 3 * c2y + y2) / 8,
  };
}

/** CSS `d` lets Chromium and Firefox tween a path between layouts; the attribute stays as fallback. */
function pathStyle(d: string): React.CSSProperties {
  return { d: `path('${d}')` } as unknown as React.CSSProperties;
}

export const AttackGraphCanvas: React.FC<AttackGraphCanvasProps> = ({
  nodes,
  edges,
  paths,
  baselinePaths,
  totalUnfilteredPaths,
  activeCutIds,
  planCutIds,
  cutTitles,
  detourPathIds,
  selectedPathId,
  selectedNodeId,
  blastHighlightNodeIds,
  showFullGraph,
  onToggleFullGraph,
  onSelectNode,
  onToggleCut,
  filters,
  onChangeFilters,
  availableNamespaces,
  availableLayers,
  toxicTotalCount,
  fitKey,
  toolbarExtra,
  overlay,
  footNote,
}) => {
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const [view, setView] = useState<View>({ x: 20, y: 60, k: 0.9 });
  const [animateView, setAnimateView] = useState(false);
  const userAdjustedRef = useRef(false);
  const [dragging, setDragging] = useState(false);
  const dragOrigin = useRef({ x: 0, y: 0, vx: 0, vy: 0 });
  const [hoveredEdgeId, setHoveredEdgeId] = useState<string | null>(null);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [filtersOpen, setFiltersOpen] = useState(false);

  const activeFilterCount =
    (filters.toxicOnly ? 1 : 0) +
    (filters.namespace !== 'all' ? 1 : 0) +
    (filters.layer !== 'all' ? 1 : 0) +
    (filters.severity !== 'all' ? 1 : 0);
  const hasActiveFilter = activeFilterCount > 0;

  const cutSet = useMemo(() => new Set(activeCutIds), [activeCutIds]);
  const planSet = useMemo(() => new Set(planCutIds), [planCutIds]);

  const selectedPath = useMemo(
    () => paths.find((p) => p.id === selectedPathId) ?? null,
    [paths, selectedPathId]
  );

  // ---- What is on stage, and in what state -------------------------------
  const model = useMemo(() => {
    const liveNodes = new Set<string>();
    const liveEdges = new Set<string>();
    for (const p of paths) {
      for (const nid of p.nodeIds) liveNodes.add(nid);
      for (const st of p.steps) liveEdges.add(st.edgeId);
    }
    const baseNodes = new Set<string>();
    const baseEdges = new Set<string>();
    for (const p of baselinePaths) {
      for (const nid of p.nodeIds) baseNodes.add(nid);
      for (const st of p.steps) baseEdges.add(st.edgeId);
    }
    const detourEdges = new Set<string>();
    const detourNodes = new Set<string>();
    for (const p of paths) {
      if (!detourPathIds.has(p.id)) continue;
      for (const st of p.steps) if (!baseEdges.has(st.edgeId)) detourEdges.add(st.edgeId);
      for (const nid of p.nodeIds) if (!baseNodes.has(nid)) detourNodes.add(nid);
    }

    const stageNodes = new Set<string>(hasActiveFilter ? liveNodes : [...baseNodes, ...liveNodes]);
    for (const e of edges) {
      if (cutSet.has(e.cutId)) {
        stageNodes.add(e.from);
        stageNodes.add(e.to);
      }
    }
    for (const b of blastHighlightNodeIds) stageNodes.add(b);
    if (selectedNodeId) stageNodes.add(selectedNodeId);

    const anyTierZeroOnStage = nodes.some((n) => n.tierZero && stageNodes.has(n.id));
    const visibleNodes = showFullGraph
      ? nodes.slice(0, FULL_GRAPH_CAP)
      : nodes.filter(
          (n) => stageNodes.has(n.id) || (n.tierZero && (!anyTierZeroOnStage || stageNodes.size === 0))
        );
    const visibleIds = new Set(visibleNodes.map((n) => n.id));
    const visibleEdges = edges.filter((e) => {
      if (!visibleIds.has(e.from) || !visibleIds.has(e.to)) return false;
      if (showFullGraph) return true;
      if (hasActiveFilter) return liveEdges.has(e.id) || cutSet.has(e.cutId);
      return (
        liveEdges.has(e.id) ||
        baseEdges.has(e.id) ||
        cutSet.has(e.cutId) ||
        (blastHighlightNodeIds.has(e.to) && blastHighlightNodeIds.has(e.from))
      );
    });

    const edgeState = (e: GraphEdge): EdgeState => {
      if (cutSet.has(e.cutId)) return 'cut';
      if (detourEdges.has(e.id)) return 'revealed';
      if (liveEdges.has(e.id)) return 'live';
      if (baseEdges.has(e.id)) return 'closed';
      return 'neutral';
    };
    const nodeState = (n: GraphNode): NodeState => {
      if (n.tierZero || n.label === 'CrownJewel') return liveNodes.has(n.id) ? 'live' : 'secured';
      if (detourNodes.has(n.id)) return 'revealed';
      if (liveNodes.has(n.id)) return 'live';
      if (baseNodes.has(n.id)) return 'closed';
      return 'neutral';
    };

    return { visibleNodes, visibleEdges, edgeState, nodeState };
  }, [
    nodes,
    edges,
    paths,
    baselinePaths,
    detourPathIds,
    cutSet,
    showFullGraph,
    hasActiveFilter,
    blastHighlightNodeIds,
    selectedNodeId,
  ]);

  // ---- Deterministic layered layout with one barycentric sweep -------------
  const layout = useMemo(() => {
    const cols: GraphNode[][] = Array.from({ length: COLUMN_ORDER.length }, () => []);
    for (const n of model.visibleNodes) cols[getColumnIndex(n)].push(n);
    for (const col of cols) {
      col.sort((a, b) => {
        if (a.internetExposed !== b.internetExposed) return a.internetExposed ? -1 : 1;
        if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
        return a.name.localeCompare(b.name);
      });
    }
    const maxRows = Math.max(1, ...cols.map((c) => c.length));
    const rowY = (ci: number, ri: number) =>
      PAD_TOP + ((maxRows - cols[ci].length) * ROW_GAP) / 2 + ri * ROW_GAP;

    const yOf = new Map<string, number>();
    cols[0].forEach((n, ri) => yOf.set(n.id, rowY(0, ri)));
    const incoming = new Map<string, string[]>();
    for (const e of model.visibleEdges) {
      const list = incoming.get(e.to) ?? [];
      list.push(e.from);
      incoming.set(e.to, list);
    }
    for (let ci = 1; ci < cols.length; ci++) {
      const col = cols[ci];
      const order = new Map(col.map((n, i) => [n.id, i]));
      const bary = new Map<string, number>();
      for (const n of col) {
        const ys = (incoming.get(n.id) ?? [])
          .map((src) => yOf.get(src))
          .filter((y): y is number => y !== undefined);
        bary.set(n.id, ys.length ? ys.reduce((a, b) => a + b, 0) / ys.length : Number.POSITIVE_INFINITY);
      }
      col.sort((a, b) => {
        const ba = bary.get(a.id)!;
        const bb = bary.get(b.id)!;
        if (ba !== bb) return ba - bb;
        return order.get(a.id)! - order.get(b.id)!;
      });
      col.forEach((n, ri) => yOf.set(n.id, rowY(ci, ri)));
    }

    const pos = new Map<string, { x: number; y: number }>();
    const colX: number[] = [];
    cols.forEach((col, ci) => {
      const x = PAD_X + ci * COL_WIDTH;
      colX.push(x);
      col.forEach((n, ri) => pos.set(n.id, { x, y: rowY(ci, ri) }));
    });
    const width = PAD_X * 2 + (COLUMN_ORDER.length - 1) * COL_WIDTH + NODE_W + 24;
    const height = PAD_TOP + maxRows * ROW_GAP + PAD_BOTTOM;
    return { pos, colX, width, height, colCounts: cols.map((c) => c.length) };
  }, [model.visibleNodes, model.visibleEdges]);

  const geoms = useMemo(() => {
    const out = new Map<string, EdgeGeom>();
    for (const e of model.visibleEdges) {
      const s = layout.pos.get(e.from);
      const t = layout.pos.get(e.to);
      if (s && t) out.set(e.id, edgeGeometry(s, t));
    }
    return out;
  }, [model.visibleEdges, layout]);

  // ---- Focus: hovered node > selected path > blast radius -------------------
  const focus = useMemo(() => {
    if (hoveredNodeId) {
      const ns = new Set<string>([hoveredNodeId]);
      const es = new Set<string>();
      for (const p of paths) {
        if (!p.nodeIds.includes(hoveredNodeId)) continue;
        p.nodeIds.forEach((id) => ns.add(id));
        p.steps.forEach((s) => es.add(s.edgeId));
      }
      if (es.size === 0) {
        for (const e of model.visibleEdges) {
          if (e.from === hoveredNodeId || e.to === hoveredNodeId) {
            es.add(e.id);
            ns.add(e.from);
            ns.add(e.to);
          }
        }
      }
      return { nodes: ns, edges: es, flow: false };
    }
    if (selectedPath) {
      return {
        nodes: new Set(selectedPath.nodeIds),
        edges: new Set(selectedPath.steps.map((s) => s.edgeId)),
        flow: true,
      };
    }
    if (blastHighlightNodeIds.size > 0) {
      const es = new Set<string>();
      for (const e of model.visibleEdges) {
        if (blastHighlightNodeIds.has(e.from) && blastHighlightNodeIds.has(e.to)) es.add(e.id);
      }
      return { nodes: blastHighlightNodeIds, edges: es, flow: false };
    }
    return null;
  }, [hoveredNodeId, selectedPath, blastHighlightNodeIds, paths, model.visibleEdges]);

  const selectedIsDetour = Boolean(selectedPath && detourPathIds.has(selectedPath.id));

  // ---- Fit to screen, pan, zoom --------------------------------------------
  const fitToScreen = useCallback(
    (animate: boolean) => {
      const el = viewportRef.current;
      if (!el) return;
      const { width: vw, height: vh } = el.getBoundingClientRect();
      if (vw < 40 || vh < 40) return;
      const availH = vh - SAFE_TOP - SAFE_BOTTOM;
      const k = Math.max(MIN_ZOOM, Math.min(1.2, (vw - 40) / layout.width, availH / layout.height));
      setAnimateView(animate);
      setView({
        k,
        x: (vw - layout.width * k) / 2,
        y: SAFE_TOP + Math.max(0, (availH - layout.height * k) / 2),
      });
    },
    [layout.width, layout.height]
  );

  useEffect(() => {
    userAdjustedRef.current = false;
  }, [fitKey, showFullGraph]);

  useLayoutEffect(() => {
    if (!userAdjustedRef.current) fitToScreen(true);
  }, [fitToScreen, fitKey, showFullGraph]);

  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return;
    const ro = new ResizeObserver(() => {
      if (!userAdjustedRef.current) fitToScreen(false);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [fitToScreen]);

  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const rect = el.getBoundingClientRect();
      const cx = e.clientX - rect.left;
      const cy = e.clientY - rect.top;
      userAdjustedRef.current = true;
      setAnimateView(false);
      setView((v) => {
        const k = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, v.k * Math.exp(-e.deltaY * 0.0015)));
        const r = k / v.k;
        return { k, x: cx - (cx - v.x) * r, y: cy - (cy - v.y) * r };
      });
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, []);

  const zoomBy = (factor: number) => {
    const el = viewportRef.current;
    if (!el) return;
    const { width: vw, height: vh } = el.getBoundingClientRect();
    userAdjustedRef.current = true;
    setAnimateView(true);
    setView((v) => {
      const k = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, v.k * factor));
      const r = k / v.k;
      return { k, x: vw / 2 - (vw / 2 - v.x) * r, y: vh / 2 - (vh / 2 - v.y) * r };
    });
  };

  const handlePointerDown = (e: React.PointerEvent) => {
    if ((e.target as Element).closest('[data-interactive="true"]')) return;
    if (e.button !== 0) return;
    setDragging(true);
    setAnimateView(false);
    setFiltersOpen(false);
    dragOrigin.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y };
    (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
  };

  const handlePointerMove = (e: React.PointerEvent) => {
    if (!dragging) return;
    const dx = e.clientX - dragOrigin.current.x;
    const dy = e.clientY - dragOrigin.current.y;
    if (Math.abs(dx) + Math.abs(dy) > 3) userAdjustedRef.current = true;
    setView((v) => ({ ...v, x: dragOrigin.current.vx + dx, y: dragOrigin.current.vy + dy }));
  };

  const endDrag = () => setDragging(false);

  const hoveredEdge = useMemo(
    () => model.visibleEdges.find((e) => e.id === hoveredEdgeId) ?? null,
    [model.visibleEdges, hoveredEdgeId]
  );

  // One handle / mark per cutId, on its first visible edge.
  const handleEdgeIds = useMemo(() => {
    const seenPlan = new Set<string>();
    const seenCut = new Set<string>();
    const plan = new Set<string>();
    const cut = new Set<string>();
    for (const e of model.visibleEdges) {
      const st = model.edgeState(e);
      if (st === 'cut' && !seenCut.has(e.cutId)) {
        seenCut.add(e.cutId);
        cut.add(e.id);
      } else if ((st === 'live' || st === 'revealed') && e.remediable && planSet.has(e.cutId) && !seenPlan.has(e.cutId)) {
        seenPlan.add(e.cutId);
        plan.add(e.id);
      }
    }
    return { plan, cut };
  }, [model, planSet]);

  const edgeOrder = (s: EdgeState, focused: boolean) =>
    ({ neutral: 0, closed: 1, cut: 2, live: 3, revealed: 4 } as const)[s] + (focused ? 10 : 0);
  const sortedEdges = useMemo(
    () =>
      [...model.visibleEdges].sort(
        (a, b) =>
          edgeOrder(model.edgeState(a), focus?.edges.has(a.id) ?? false) -
          edgeOrder(model.edgeState(b), focus?.edges.has(b.id) ?? false)
      ),
    [model, focus]
  );

  return (
    <div className="stage">
      <div className="stage-bar">
        <div className="stage-bar-group">
          <div className="toolgroup" role="group" aria-label="Graph scope">
            <button type="button" className="btn btn-sm" aria-pressed={!showFullGraph} onClick={() => onToggleFullGraph(false)}>
              Attack paths
            </button>
            <button type="button" className="btn btn-sm" aria-pressed={showFullGraph} onClick={() => onToggleFullGraph(true)}>
              Whole cluster
            </button>
          </div>
          {totalUnfilteredPaths > 0 && (
            <div className="pop-anchor">
              <div className="toolgroup">
                <button
                  type="button"
                  className="btn btn-sm"
                  aria-expanded={filtersOpen}
                  onClick={() => setFiltersOpen((o) => !o)}
                >
                  <ListFilter size={13} />
                  Filter
                  {hasActiveFilter && <span className="count-dot">{activeFilterCount}</span>}
                </button>
              </div>
              {filtersOpen && (
                <div className="pop left" style={{ width: 270 }}>
                  <div className="field">
                    Starting point
                    <select
                      className="select"
                      value={filters.toxicOnly ? 'internet' : 'all'}
                      onChange={(e) => onChangeFilters({ ...filters, toxicOnly: e.target.value === 'internet' })}
                    >
                      <option value="all">Anywhere</option>
                      <option value="internet">The internet ({toxicTotalCount})</option>
                    </select>
                  </div>
                  <div className="field">
                    Severity
                    <select
                      className="select"
                      value={filters.severity}
                      onChange={(e) => onChangeFilters({ ...filters, severity: e.target.value as GraphFilters['severity'] })}
                    >
                      <option value="all">Any</option>
                      <option value="CRITICAL">Critical</option>
                      <option value="HIGH">High</option>
                    </select>
                  </div>
                  {availableLayers.length > 1 && (
                    <div className="field">
                      Uses a step of type
                      <select
                        className="select"
                        value={filters.layer}
                        onChange={(e) => onChangeFilters({ ...filters, layer: e.target.value as GraphFilters['layer'] })}
                      >
                        <option value="all">Any</option>
                        {availableLayers.map((l) => (
                          <option key={l} value={l}>
                            {LAYER_LABELS[l] ?? l}
                          </option>
                        ))}
                      </select>
                    </div>
                  )}
                  {availableNamespaces.length > 1 && (
                    <div className="field">
                      Namespace
                      <select
                        className="select"
                        value={filters.namespace}
                        onChange={(e) => onChangeFilters({ ...filters, namespace: e.target.value })}
                      >
                        <option value="all">Any</option>
                        {availableNamespaces.map((ns) => (
                          <option key={ns} value={ns}>
                            {ns}
                          </option>
                        ))}
                      </select>
                    </div>
                  )}
                  {hasActiveFilter && (
                    <>
                      <div className="menu-sep" />
                      <button type="button" className="menu-item" onClick={() => onChangeFilters(DEFAULT_GRAPH_FILTERS)}>
                        Clear filters
                        <span className="hint tabular">
                          {paths.length} of {totalUnfilteredPaths}
                        </span>
                      </button>
                    </>
                  )}
                </div>
              )}
            </div>
          )}
          {toolbarExtra}
        </div>

        <div className="toolgroup">
          <button type="button" className="btn btn-sm btn-icon" aria-label="Zoom out" onClick={() => zoomBy(1 / 1.2)}>
            <Minus size={13} />
          </button>
          <span className="zoom-readout">{Math.round(view.k * 100)}%</span>
          <button type="button" className="btn btn-sm btn-icon" aria-label="Zoom in" onClick={() => zoomBy(1.2)}>
            <Plus size={13} />
          </button>
          <span className="sep" />
          <button
            type="button"
            className="btn btn-sm btn-icon"
            aria-label="Fit to screen"
            title="Fit to screen (double-click the canvas)"
            onClick={() => {
              userAdjustedRef.current = false;
              fitToScreen(true);
            }}
          >
            <Maximize2 size={13} />
          </button>
        </div>
      </div>

      <div
        ref={viewportRef}
        className="viewport"
        style={{ cursor: dragging ? 'grabbing' : 'grab' }}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={endDrag}
        onPointerCancel={endDrag}
        onDoubleClick={(e) => {
          if ((e.target as Element).closest('[data-interactive="true"]')) return;
          userAdjustedRef.current = false;
          fitToScreen(true);
        }}
      >
        <svg role="img" aria-label="Attack graph, entry points on the left, Tier Zero on the right">
          <defs>
            {(['live', 'focus', 'neutral', 'closed', 'cut', 'warn'] as const).map((k) => (
              <marker
                key={k}
                id={`kc-arrow-${k}`}
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="5.5"
                markerHeight="5.5"
                orient="auto-start-reverse"
              >
                <path d="M 0 1.5 L 9 5 L 0 8.5 z" className={`g-arrow-${k}`} />
              </marker>
            ))}
          </defs>

          <g
            style={{
              transform: `translate(${view.x}px, ${view.y}px) scale(${view.k})`,
              transformOrigin: '0 0',
              transition: animateView ? 'transform 520ms cubic-bezier(0.65, 0, 0.35, 1)' : 'none',
            }}
          >
            {COLUMN_ORDER.map((col, idx) =>
              layout.colCounts[idx] > 0 ? (
                <text key={col.key} x={layout.colX[idx]} y={26}>
                  <tspan className="g-col-head">{col.title}</tspan>
                  <tspan className="g-col-count" dx={6}>
                    {layout.colCounts[idx]}
                  </tspan>
                </text>
              ) : null
            )}

            {sortedEdges.map((edge) => {
              const g = geoms.get(edge.id);
              if (!g) return null;
              const state = model.edgeState(edge);
              const inFocus = focus ? focus.edges.has(edge.id) : false;
              const dim = focus && !inFocus && state !== 'cut';
              const marker =
                state === 'cut'
                  ? 'cut'
                  : state === 'revealed'
                    ? 'warn'
                    : state === 'live'
                      ? inFocus
                        ? 'focus'
                        : 'live'
                      : state === 'closed'
                        ? 'closed'
                        : 'neutral';
              const clickable = edge.remediable && state !== 'neutral' && state !== 'closed';
              return (
                <g
                  key={edge.id}
                  className={`g-edge${dim ? ' g-dim' : ''}`}
                  data-state={state}
                  data-focus={inFocus}
                  data-interactive="true"
                  style={{ cursor: clickable ? 'pointer' : 'default' }}
                  onPointerEnter={() => setHoveredEdgeId(edge.id)}
                  onPointerLeave={() => setHoveredEdgeId((p) => (p === edge.id ? null : p))}
                  onClick={() => {
                    if (clickable) onToggleCut(edge.cutId);
                  }}
                >
                  <path className="g-hit" d={g.d} style={pathStyle(g.d)} />
                  <path className="g-line" d={g.d} style={pathStyle(g.d)} markerEnd={`url(#kc-arrow-${marker})`} />
                </g>
              );
            })}

            {focus?.flow &&
              selectedPath?.steps.map((s) => {
                const g = geoms.get(s.edgeId);
                const e = model.visibleEdges.find((x) => x.id === s.edgeId);
                if (!g || !e) return null;
                const st = model.edgeState(e);
                if (st === 'cut' || st === 'neutral' || st === 'closed') return null;
                return (
                  <path
                    key={`flow-${s.edgeId}`}
                    className={`g-flow ${selectedIsDetour || st === 'revealed' ? 'warn' : 'danger'}`}
                    d={g.d}
                    style={pathStyle(g.d)}
                  />
                );
              })}

            {model.visibleNodes.map((node) => {
              const p = layout.pos.get(node.id);
              if (!p) return null;
              const state = model.nodeState(node);
              const isTz = node.tierZero || node.label === 'CrownJewel';
              const isSelected = selectedNodeId === node.id;
              const onFocus = focus ? focus.nodes.has(node.id) : false;
              const dim = focus && !onFocus && !isSelected;
              const Icon = KIND_ICON[node.label] ?? Box;
              const flag =
                isTz && state === 'live'
                  ? 'danger'
                  : isTz && state === 'secured'
                    ? 'safe'
                    : state === 'revealed'
                      ? 'warn'
                      : null;
              const kindLine =
                node.namespace && node.namespace !== 'external' && node.namespace !== 'cluster'
                  ? `${node.kind} · ${node.namespace}`
                  : node.kind;
              return (
                <g key={node.id} className="g-move" style={{ transform: `translate(${p.x}px, ${p.y}px)` }}>
                  <g
                    className={`g-node${dim ? ' g-dim' : ''}`}
                    data-state={state}
                    data-selected={isSelected}
                    data-onfocus={onFocus && Boolean(focus)}
                    data-interactive="true"
                    role="button"
                    aria-label={`${node.kind} ${node.name}`}
                    onPointerEnter={() => setHoveredNodeId(node.id)}
                    onPointerLeave={() => setHoveredNodeId((h) => (h === node.id ? null : h))}
                    onClick={() => onSelectNode(node.id)}
                  >
                    <rect className="g-card" width={NODE_W} height={NODE_H} rx={8} />
                    <rect className="g-icon-bg" x={8} y={9} width={28} height={28} rx={6} />
                    <Icon className="g-icon" x={15} y={16} size={14} strokeWidth={1.75} />
                    <text className="g-kind" x={46} y={19}>
                      {truncate(kindLine, 26)}
                    </text>
                    <text className="g-name" x={46} y={35}>
                      {truncate(displayName(node), 20)}
                    </text>
                    {flag && <circle className={`g-flag ${flag}`} cx={NODE_W - 12} cy={12} r={3.5} />}
                  </g>
                </g>
              );
            })}

            {model.visibleEdges.map((edge) => {
              const g = geoms.get(edge.id);
              if (!g) return null;
              if (handleEdgeIds.cut.has(edge.id)) {
                return (
                  <g
                    key={`mark-${edge.id}`}
                    data-interactive="true"
                    style={{ cursor: 'pointer', transform: `translate(${g.mx}px, ${g.my}px)` }}
                    onClick={() => onToggleCut(edge.cutId)}
                    onPointerEnter={() => setHoveredEdgeId(edge.id)}
                    onPointerLeave={() => setHoveredEdgeId((p) => (p === edge.id ? null : p))}
                  >
                    <g className="g-cutmark">
                      <circle r={9} />
                      <Scissors x={-5.5} y={-5.5} size={11} color="#fff" strokeWidth={2.2} />
                    </g>
                  </g>
                );
              }
              if (handleEdgeIds.plan.has(edge.id)) {
                const dim = focus && !focus.edges.has(edge.id);
                return (
                  <g
                    key={`handle-${edge.id}`}
                    className={`g-handle${dim ? ' g-dim' : ''}`}
                    data-interactive="true"
                    style={{ transform: `translate(${g.mx}px, ${g.my}px)` }}
                    onClick={() => onToggleCut(edge.cutId)}
                    onPointerEnter={() => setHoveredEdgeId(edge.id)}
                    onPointerLeave={() => setHoveredEdgeId((p) => (p === edge.id ? null : p))}
                    role="button"
                    aria-label={`Cut: ${cutTitles.get(edge.cutId) ?? edge.remediationTitle}`}
                  >
                    <circle r={9} />
                    <Scissors x={-5.5} y={-5.5} size={11} strokeWidth={2} />
                  </g>
                );
              }
              return null;
            })}

            {hoveredEdge &&
              (() => {
                const g = geoms.get(hoveredEdge.id);
                if (!g) return null;
                const st = model.edgeState(hoveredEdge);
                const label =
                  st === 'cut'
                    ? `Cut. Click to restore`
                    : hoveredEdge.remediable && st !== 'neutral' && st !== 'closed'
                      ? `${hoveredEdge.technique}. Click to cut`
                      : hoveredEdge.technique;
                const text = truncate(label, 52);
                const w = text.length * 6 + 20;
                return (
                  <g className="g-tip" transform={`translate(${g.mx - w / 2}, ${g.my - 36})`} pointerEvents="none">
                    <rect width={w} height={22} rx={6} />
                    <text x={w / 2} y={15} textAnchor="middle">
                      {text}
                    </text>
                  </g>
                );
              })()}
          </g>
        </svg>

        {overlay}

        {paths.length === 0 && totalUnfilteredPaths > 0 && hasActiveFilter && (
          <div className="callout" style={{ bottom: 'auto', top: 60 }}>
            <div className="callout-title">No path matches these filters</div>
            <div className="callout-actions" style={{ marginLeft: 0 }}>
              <button type="button" className="btn btn-sm" onClick={() => onChangeFilters(DEFAULT_GRAPH_FILTERS)}>
                Clear filters
              </button>
            </div>
          </div>
        )}
      </div>

      <div className="stage-foot">
        <div className="legend">
          <span>
            <i className="danger" />
            Selected path
          </span>
          <span>
            <i />
            Other paths
          </span>
          <span>
            <i className="safe" />
            Cut
          </span>
          {detourPathIds.size > 0 && (
            <span>
              <i className="warn" />
              Detour
            </span>
          )}
        </div>
        <div>{footNote}</div>
      </div>
    </div>
  );
};
