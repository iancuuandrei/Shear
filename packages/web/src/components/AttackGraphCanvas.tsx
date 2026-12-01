import React, { useMemo, useRef, useState } from 'react';
import { Download, Maximize2, Redo2, RotateCcw, Scissors, Undo2, ZoomIn, ZoomOut } from 'lucide-react';
import type { AssetLabel, AttackLayer, AttackPath, GraphEdge, GraphNode, Severity } from '@kubecut/core';

export interface GraphFilters {
  namespace: string;
  layer: AttackLayer | 'all';
  severity: Severity | 'all';
  toxicOnly: boolean;
}

export interface CutImpactDelta {
  pathsDelta: number;
  toxicDelta: number;
  exposureBeforePct: number;
  exposureAfterPct: number;
  fallbackDetourPathIds: string[];
  cutsCount: number;
}

const LAYER_LABELS: Record<AttackLayer, string> = {
  exposure: 'Exposure',
  'container-escape': 'Escape',
  rbac: 'RBAC',
  workload: 'Workload',
  credential: 'Credential',
  cloud: 'Cloud IAM',
};

interface AttackGraphCanvasProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  paths: AttackPath[];
  totalUnfilteredPaths: number;
  activeCutIds: string[];
  selectedPathId: string | null;
  selectedNodeId: string | null;
  blastHighlightNodeIds: Set<string>;
  showFullGraph: boolean;
  onToggleFullGraph: (full: boolean) => void;
  onSelectNode: (nodeId: string) => void;
  onToggleCut: (cutId: string) => void;
  relateMs: number;
  filters: GraphFilters;
  onChangeFilters: (next: GraphFilters) => void;
  availableNamespaces: string[];
  availableLayers: AttackLayer[];
  toxicTotalCount: number;
  cutImpactDelta: CutImpactDelta | null;
  canUndo: boolean;
  canRedo: boolean;
  onUndoCut: () => void;
  onRedoCut: () => void;
  onResetCuts: () => void;
  onFocusPath: (pathId: string) => void;
  onDownloadFixScript: () => void;
}

const COLUMN_ORDER: Array<{ key: string; title: string; labels: AssetLabel[] }> = [
  { key: 'entry', title: 'Entry', labels: ['EntryPoint'] },
  { key: 'workload', title: 'Workloads', labels: ['Workload'] },
  { key: 'identity', title: 'Principals & Secrets', labels: ['Principal', 'Secret'] },
  { key: 'rbac', title: 'RBAC Roles', labels: ['Role'] },
  { key: 'infra', title: 'Nodes & Cloud IAM', labels: ['Node', 'CloudRole'] },
  { key: 'tz', title: 'Tier Zero', labels: ['CrownJewel'] },
];

function getColumnIndex(node: GraphNode): number {
  if (node.tierZero || node.label === 'CrownJewel') return 5;
  for (let i = 0; i < COLUMN_ORDER.length; i++) {
    if (COLUMN_ORDER[i].labels.includes(node.label)) return i;
  }
  return 2;
}

function getNodeAccent(node: GraphNode, inActivePath: boolean, inBlast: boolean): string {
  if (node.tierZero || node.label === 'CrownJewel') return '#ef4444';
  if (node.id === 'entry:internet' || node.internetExposed) return '#f97316';
  if (inBlast) return '#38bdf8';
  if (inActivePath) return '#f43f5e';
  switch (node.label) {
    case 'Workload':
      return '#64748b';
    case 'Principal':
      return '#38bdf8';
    case 'Secret':
      return '#eab308';
    case 'Role':
      return '#94a3b8';
    case 'Node':
      return '#cbd5e1';
    case 'CloudRole':
      return '#f59e0b';
    default:
      return '#64748b';
  }
}

function truncate(s: string, max: number): string {
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

const COL_WIDTH = 228;
const NODE_W = 186;
const NODE_H = 54;
const ROW_GAP = 72;
const PAD_X = 48;
const PAD_Y = 76;

export const AttackGraphCanvas: React.FC<AttackGraphCanvasProps> = ({
  nodes,
  edges,
  paths,
  totalUnfilteredPaths,
  activeCutIds,
  selectedPathId,
  selectedNodeId,
  blastHighlightNodeIds,
  showFullGraph,
  onToggleFullGraph,
  onSelectNode,
  onToggleCut,
  relateMs,
  filters,
  onChangeFilters,
  availableNamespaces,
  availableLayers,
  toxicTotalCount,
  cutImpactDelta,
  canUndo,
  canRedo,
  onUndoCut,
  onRedoCut,
  onResetCuts,
  onFocusPath,
  onDownloadFixScript,
}) => {
  const [zoom, setZoom] = useState(0.92);
  const [pan, setPan] = useState({ x: 18, y: 12 });
  const [dragging, setDragging] = useState(false);
  const [hoveredEdgeId, setHoveredEdgeId] = useState<string | null>(null);
  const [detourCursor, setDetourCursor] = useState(0);
  const dragOrigin = useRef({ x: 0, y: 0, px: 0, py: 0 });
  const hasActiveFilter =
    filters.toxicOnly ||
    filters.namespace !== 'all' ||
    filters.layer !== 'all' ||
    filters.severity !== 'all';

  const cutSet = useMemo(() => new Set(activeCutIds), [activeCutIds]);

  const selectedPath = useMemo(
    () => paths.find((p) => p.id === selectedPathId) ?? null,
    [paths, selectedPathId]
  );

  const selectedPathNodeIds = useMemo(
    () => new Set(selectedPath?.nodeIds ?? []),
    [selectedPath]
  );
  const selectedPathEdgeIds = useMemo(
    () => new Set(selectedPath?.steps.map((s) => s.edgeId) ?? []),
    [selectedPath]
  );

  // Determine which nodes & edges are visible
  const { visibleNodes, visibleEdges, activePathNodeSet, activePathEdgeSet } = useMemo(() => {
    const activeNodes = new Set<string>();
    const activeEdges = new Set<string>();
    for (const p of paths) {
      for (const nid of p.nodeIds) activeNodes.add(nid);
      for (const st of p.steps) activeEdges.add(st.edgeId);
    }

    // Also keep severed edges & their endpoints visible so users see what they cut!
    const severedEdges = edges.filter((e) => cutSet.has(e.cutId));
    for (const se of severedEdges) {
      activeNodes.add(se.from);
      activeNodes.add(se.to);
    }

    // Include blast-radius nodes if a node is inspected
    for (const bId of blastHighlightNodeIds) {
      activeNodes.add(bId);
    }
    if (selectedNodeId) activeNodes.add(selectedNodeId);

    const vNodes =
      showFullGraph || (activeNodes.size === 0 && nodes.length <= 90)
        ? nodes.slice(0, 140)
        : nodes.filter((n) => activeNodes.has(n.id) || n.tierZero);

    const vNodeIds = new Set(vNodes.map((n) => n.id));
    const vEdges = edges.filter((e) => {
      if (!vNodeIds.has(e.from) || !vNodeIds.has(e.to)) return false;
      if (showFullGraph) return true;
      return activeEdges.has(e.id) || cutSet.has(e.cutId) || blastHighlightNodeIds.has(e.to);
    });

    return {
      visibleNodes: vNodes,
      visibleEdges: vEdges,
      activePathNodeSet: activeNodes,
      activePathEdgeSet: activeEdges,
    };
  }, [nodes, edges, paths, cutSet, showFullGraph, blastHighlightNodeIds, selectedNodeId]);

  // Compute clean deterministic layered positions
  const { positioned, canvasW, canvasH, colX } = useMemo(() => {
    const cols: GraphNode[][] = Array.from({ length: COLUMN_ORDER.length }, () => []);
    for (const n of visibleNodes) {
      cols[getColumnIndex(n)].push(n);
    }

    // Sort each column: selected path nodes & higher-risk nodes toward top
    for (const col of cols) {
      col.sort((a, b) => {
        const aSel = selectedPathNodeIds.has(a.id) ? 1 : 0;
        const bSel = selectedPathNodeIds.has(b.id) ? 1 : 0;
        if (aSel !== bSel) return bSel - aSel;
        if (a.internetExposed !== b.internetExposed) return a.internetExposed ? -1 : 1;
        if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
        return a.name.localeCompare(b.name);
      });
    }

    const maxRows = Math.max(1, ...cols.map((c) => c.length));
    const totalH = Math.max(520, PAD_Y * 2 + maxRows * ROW_GAP);
    const totalW = PAD_X * 2 + COLUMN_ORDER.length * COL_WIDTH;
    const pos = new Map<string, { x: number; y: number; node: GraphNode }>();
    const colXs: number[] = [];

    cols.forEach((col, ci) => {
      const x = PAD_X + ci * COL_WIDTH;
      colXs.push(x);
      const colSpan = col.length * ROW_GAP;
      const startY = Math.max(PAD_Y, (totalH - colSpan) / 2);
      col.forEach((node, ri) => {
        pos.set(node.id, {
          x,
          y: startY + ri * ROW_GAP,
          node,
        });
      });
    });

    return { positioned: pos, canvasW: totalW, canvasH: totalH, colX: colXs };
  }, [visibleNodes, selectedPathNodeIds]);

  const hoveredEdge = useMemo(
    () => visibleEdges.find((e) => e.id === hoveredEdgeId) ?? null,
    [visibleEdges, hoveredEdgeId]
  );

  const handleMouseDown = (e: React.MouseEvent) => {
    if ((e.target as HTMLElement).closest('[data-interactive="true"]')) return;
    setDragging(true);
    dragOrigin.current = { x: e.clientX, y: e.clientY, px: pan.x, py: pan.y };
  };

  const handleMouseMove = (e: React.MouseEvent) => {
    if (!dragging) return;
    setPan({
      x: dragOrigin.current.px + (e.clientX - dragOrigin.current.x),
      y: dragOrigin.current.py + (e.clientY - dragOrigin.current.y),
    });
  };

  const handleMouseUp = () => setDragging(false);

  const handleWheel = (e: React.WheelEvent) => {
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.09 : 0.92;
    setZoom((z) => Math.max(0.35, Math.min(2.0, Number((z * factor).toFixed(3)))));
  };

  const resetView = () => {
    setZoom(0.86);
    setPan({ x: 16, y: 12 });
  };

  return (
    <div className="canvas-stage">
      <div className="canvas-toolbar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <div className="segmented-nav" role="tablist" aria-label="Graph scope">
            <button
              type="button"
              role="tab"
              className="segmented-item"
              aria-selected={!showFullGraph}
              onClick={() => onToggleFullGraph(false)}
            >
              Attack surface ({visibleNodes.length})
            </button>
            <button
              type="button"
              role="tab"
              className="segmented-item"
              aria-selected={showFullGraph}
              onClick={() => onToggleFullGraph(true)}
            >
              Full cluster ({nodes.length})
            </button>
          </div>
          <span style={{ color: 'var(--text-secondary)' }}>
            Click any node for blast radius, or click an attack edge to cut it
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <button
            type="button"
            className="action-btn"
            aria-label="Zoom out"
            onClick={() => setZoom((z) => Math.max(0.35, Number((z - 0.12).toFixed(2))))}
          >
            <ZoomOut size={14} />
          </button>
          <span className="tabular" style={{ minWidth: 42, textAlign: 'center', color: 'var(--text-secondary)' }}>
            {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            className="action-btn"
            aria-label="Zoom in"
            onClick={() => setZoom((z) => Math.min(2.0, Number((z + 0.12).toFixed(2))))}
          >
            <ZoomIn size={14} />
          </button>
          <button type="button" className="action-btn" onClick={resetView} title="Reset viewport">
            <Maximize2 size={14} />
            Fit
          </button>
        </div>
      </div>

      {/* Live Before/After Cut Impact Banner */}
      {cutImpactDelta && (
        <div className="impact-banner">
          <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
            <strong style={{ color: 'var(--text-primary)' }}>
              What-If Impact ({cutImpactDelta.cutsCount} cut{cutImpactDelta.cutsCount === 1 ? '' : 's'}):
            </strong>
            <span className="delta-pill delta-pill-safe tabular">
              {cutImpactDelta.pathsDelta <= 0 ? cutImpactDelta.pathsDelta : `+${cutImpactDelta.pathsDelta}`} paths
            </span>
            {cutImpactDelta.toxicDelta !== 0 && (
              <span className="delta-pill delta-pill-safe tabular">
                {cutImpactDelta.toxicDelta} toxic
              </span>
            )}
            <span className="mono tabular" style={{ color: 'var(--text-secondary)' }}>
              Exposure {cutImpactDelta.exposureBeforePct}% -&gt;{' '}
              <strong style={{ color: cutImpactDelta.exposureAfterPct === 0 ? 'var(--safe)' : 'var(--text-primary)' }}>
                {cutImpactDelta.exposureAfterPct}%
              </strong>
            </span>
            {cutImpactDelta.fallbackDetourPathIds.length > 0 && (
              <button
                type="button"
                className="delta-pill delta-pill-warn"
                title="Click to inspect surviving fallback detour path"
                onClick={() => {
                  const id =
                    cutImpactDelta.fallbackDetourPathIds[
                      detourCursor % cutImpactDelta.fallbackDetourPathIds.length
                    ];
                  setDetourCursor((c) => c + 1);
                  onFocusPath(id);
                }}
              >
                +{cutImpactDelta.fallbackDetourPathIds.length} fallback detour
                {cutImpactDelta.fallbackDetourPathIds.length === 1 ? '' : 's'} revealed
              </button>
            )}
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
            <button
              type="button"
              className="action-btn"
              style={{ height: 24, padding: '0 8px' }}
              disabled={!canUndo}
              onClick={onUndoCut}
              title="Undo last cut (u)"
            >
              <Undo2 size={12} />
            </button>
            <button
              type="button"
              className="action-btn"
              style={{ height: 24, padding: '0 8px' }}
              disabled={!canRedo}
              onClick={onRedoCut}
              title="Redo cut (Shift+U)"
            >
              <Redo2 size={12} />
            </button>
            <button
              type="button"
              className="action-btn"
              style={{ height: 24, padding: '0 8px' }}
              onClick={onResetCuts}
              title="Reset all cuts (r)"
            >
              <RotateCcw size={12} />
              Reset
            </button>
          </div>
        </div>
      )}

      {/* Compact Synchronized Filter Pills */}
      {totalUnfilteredPaths > 0 && (
        <div className="filter-bar">
          <div className="filter-group">
            <button
              type="button"
              className={`filter-pill ${filters.toxicOnly ? 'active-warn' : ''}`}
              onClick={() => onChangeFilters({ ...filters, toxicOnly: !filters.toxicOnly })}
            >
              Toxic only ({toxicTotalCount})
            </button>
            {(['all', 'CRITICAL', 'HIGH'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                className={`filter-pill ${filters.severity === sev ? 'active' : ''}`}
                onClick={() => onChangeFilters({ ...filters, severity: sev })}
              >
                {sev === 'all' ? 'All sev' : sev}
              </button>
            ))}
            {availableLayers.length > 1 && (
              <>
                <button
                  type="button"
                  className={`filter-pill ${filters.layer === 'all' ? 'active' : ''}`}
                  onClick={() => onChangeFilters({ ...filters, layer: 'all' })}
                >
                  All layers
                </button>
                {availableLayers.map((l) => (
                  <button
                    key={l}
                    type="button"
                    className={`filter-pill ${filters.layer === l ? 'active' : ''}`}
                    onClick={() =>
                      onChangeFilters({ ...filters, layer: filters.layer === l ? 'all' : l })
                    }
                  >
                    {LAYER_LABELS[l] ?? l}
                  </button>
                ))}
              </>
            )}
            {availableNamespaces.length > 1 && (
              <select
                className="filter-select"
                aria-label="Filter by namespace"
                value={filters.namespace}
                onChange={(e) => onChangeFilters({ ...filters, namespace: e.target.value })}
              >
                <option value="all">All namespaces</option>
                {availableNamespaces.map((ns) => (
                  <option key={ns} value={ns}>
                    ns/{ns}
                  </option>
                ))}
              </select>
            )}
          </div>
          {hasActiveFilter && (
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: 'var(--text-secondary)' }}>
              <span className="tabular">
                Showing {paths.length} / {totalUnfilteredPaths}
              </span>
              <button
                type="button"
                className="filter-pill"
                onClick={() =>
                  onChangeFilters({ namespace: 'all', layer: 'all', severity: 'all', toxicOnly: false })
                }
              >
                Clear
              </button>
            </div>
          )}
        </div>
      )}

      <div
        className="canvas-viewport"
        style={{ cursor: dragging ? 'grabbing' : 'grab' }}
        onMouseDown={handleMouseDown}
        onMouseMove={handleMouseMove}
        onMouseUp={handleMouseUp}
        onMouseLeave={handleMouseUp}
        onWheel={handleWheel}
      >
        <svg viewBox={`0 0 ${canvasW} ${canvasH}`} preserveAspectRatio="xMinYMin meet">
          <defs>
            <marker id="arrow-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444" />
            </marker>
            <marker id="arrow-amber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#f97316" />
            </marker>
            <marker id="arrow-green" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#22c55e" />
            </marker>
            <marker id="arrow-muted" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />
            </marker>
          </defs>

          <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
            {/* Subtle column guide headers */}
            {COLUMN_ORDER.map((col, idx) => (
              <g key={col.key}>
                <line
                  x1={colX[idx] + NODE_W / 2}
                  y1={42}
                  x2={colX[idx] + NODE_W / 2}
                  y2={canvasH - 24}
                  stroke="#1c232f"
                  strokeWidth={1}
                  strokeDasharray="3 5"
                />
                <text
                  x={colX[idx] + NODE_W / 2}
                  y={28}
                  textAnchor="middle"
                  fill="#8b96a6"
                  fontSize={12}
                  fontWeight={600}
                >
                  {col.title}
                </text>
              </g>
            ))}

            {/* Edges */}
            {visibleEdges.map((edge) => {
              const src = positioned.get(edge.from);
              const dst = positioned.get(edge.to);
              if (!src || !dst) return null;

              const isCut = cutSet.has(edge.cutId);
              const isSelectedEdge = selectedPathEdgeIds.has(edge.id);
              const isActive = activePathEdgeSet.has(edge.id);
              const isHovered = hoveredEdgeId === edge.id;
              const dimmed = selectedPath && !isSelectedEdge && !isCut && !isHovered;

              const forward = dst.x >= src.x;
              const sameCol = Math.abs(dst.x - src.x) < 10;

              let d: string;
              let midX: number;
              let midY: number;

              if (sameCol) {
                const x1 = src.x + NODE_W;
                const y1 = src.y + NODE_H / 2;
                const x2 = dst.x + NODE_W;
                const y2 = dst.y + NODE_H / 2;
                const bulge = 46;
                d = `M ${x1} ${y1} C ${x1 + bulge} ${y1}, ${x2 + bulge} ${y2}, ${x2} ${y2}`;
                midX = x1 + bulge * 0.78;
                midY = (y1 + y2) / 2;
              } else {
                const x1 = forward ? src.x + NODE_W : src.x;
                const y1 = src.y + NODE_H / 2;
                const x2 = forward ? dst.x : dst.x + NODE_W;
                const y2 = dst.y + NODE_H / 2;
                const dx = Math.max(48, Math.abs(x2 - x1) * 0.45);
                const c1x = forward ? x1 + dx : x1 - dx;
                const c2x = forward ? x2 - dx : x2 + dx;
                d = `M ${x1} ${y1} C ${c1x} ${y1}, ${c2x} ${y2}, ${x2} ${y2}`;
                midX = (x1 + x2) / 2;
                midY = (y1 + y2) / 2;
              }

              const stroke = isCut
                ? '#22c55e'
                : isSelectedEdge
                  ? selectedPath?.isToxicCombination
                    ? '#f97316'
                    : '#ef4444'
                  : isActive
                    ? '#dc2626'
                    : '#475569';

              const marker = isCut
                ? 'url(#arrow-green)'
                : isSelectedEdge
                  ? selectedPath?.isToxicCombination
                    ? 'url(#arrow-amber)'
                    : 'url(#arrow-red)'
                  : isActive
                    ? 'url(#arrow-red)'
                    : 'url(#arrow-muted)';

              return (
                <g
                  key={edge.id}
                  data-interactive="true"
                  style={{ cursor: edge.remediable ? 'pointer' : 'default' }}
                  onMouseEnter={() => setHoveredEdgeId(edge.id)}
                  onMouseLeave={() => setHoveredEdgeId((prev) => (prev === edge.id ? null : prev))}
                  onClick={() => {
                    if (edge.remediable) onToggleCut(edge.cutId);
                  }}
                >
                  {/* Wide invisible hit target for easy clicking */}
                  <path d={d} fill="none" stroke="transparent" strokeWidth={14} />
                  <path
                    d={d}
                    fill="none"
                    stroke={stroke}
                    strokeWidth={isSelectedEdge || isHovered ? 2.6 : isActive || isCut ? 1.8 : 1.15}
                    strokeDasharray={isCut ? '6 5' : undefined}
                    opacity={dimmed ? 0.2 : isCut ? 0.85 : 0.95}
                    markerEnd={marker}
                  />
                  {(isSelectedEdge || isHovered || isCut) && (
                    <g transform={`translate(${midX}, ${midY})`}>
                      <rect
                        x={-68}
                        y={-11}
                        width={136}
                        height={21}
                        rx={4}
                        fill={isCut ? '#0c2415' : '#12161c'}
                        stroke={isCut ? '#22c55e' : stroke}
                        strokeWidth={1}
                      />
                      <text
                        x={0}
                        y={3}
                        textAnchor="middle"
                        fill={isCut ? '#86efac' : '#e2e8f0'}
                        fontSize={10.5}
                        fontFamily="IBM Plex Mono, monospace"
                      >
                        {isCut ? `CUT: ${truncate(edge.kind, 15)}` : truncate(edge.kind, 19)}
                      </text>
                    </g>
                  )}
                </g>
              );
            })}

            {/* Nodes */}
            {visibleNodes.map((node) => {
              const p = positioned.get(node.id);
              if (!p) return null;
              const isSelected = selectedNodeId === node.id;
              const inSelPath = selectedPathNodeIds.has(node.id);
              const inActive = activePathNodeSet.has(node.id);
              const inBlast = blastHighlightNodeIds.has(node.id);
              const dimmed = selectedPath && !inSelPath && !isSelected && !inBlast;
              const accent = getNodeAccent(node, inActive, inBlast);

              return (
                <g
                  key={node.id}
                  data-interactive="true"
                  transform={`translate(${p.x}, ${p.y})`}
                  style={{ cursor: 'pointer' }}
                  opacity={dimmed ? 0.3 : 1}
                  onClick={() => onSelectNode(node.id)}
                >
                  <rect
                    width={NODE_W}
                    height={NODE_H}
                    rx={7}
                    fill={node.tierZero ? '#211216' : isSelected ? '#152536' : '#141921'}
                    stroke={isSelected ? '#38bdf8' : inSelPath ? accent : '#2b3646'}
                    strokeWidth={isSelected || inSelPath || node.tierZero ? 1.8 : 1}
                  />
                  {/* Left semantic accent bar */}
                  <rect x={0} y={0} width={4} height={NODE_H} rx={2} fill={accent} />

                  <text
                    x={13}
                    y={21}
                    fill="#94a3b8"
                    fontSize={10.5}
                    fontWeight={500}
                    fontFamily="IBM Plex Mono, monospace"
                  >
                    {truncate(`${node.kind} · ${node.namespace}`, 24)}
                  </text>
                  <text x={13} y={39} fill="#f1f5f9" fontSize={12.5} fontWeight={600}>
                    {truncate(node.name, 22)}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>

        {/* Empty filter overlay */}
        {paths.length === 0 && totalUnfilteredPaths > 0 && hasActiveFilter && (
          <div
            style={{
              position: 'absolute',
              top: '50%',
              left: '50%',
              transform: 'translate(-50%, -50%)',
              padding: '12px 16px',
              background: 'var(--bg-elevated)',
              border: '1px solid var(--border-strong)',
              borderRadius: 8,
              display: 'flex',
              alignItems: 'center',
              gap: 12,
              fontSize: 'var(--text-compact)',
            }}
          >
            <span>No attack paths match active filters.</span>
            <button
              type="button"
              className="action-btn"
              style={{ height: 26 }}
              onClick={() =>
                onChangeFilters({ namespace: 'all', layer: 'all', severity: 'all', toxicOnly: false })
              }
            >
              Reset filters
            </button>
          </div>
        )}

        {/* Zero-Exposure Verified Banner inside canvas when all paths are cut */}
        {totalUnfilteredPaths === 0 && activeCutIds.length > 0 && (
          <div
            style={{
              position: 'absolute',
              bottom: 16,
              left: 16,
              padding: '10px 14px',
              background: '#0d2316',
              border: '1px solid #22c55e',
              borderRadius: 6,
              color: '#bbf7d0',
              fontSize: '0.875rem',
              display: 'flex',
              alignItems: 'center',
              gap: 10,
            }}
          >
            <Scissors size={16} />
            <span>
              <strong>0% Tier Zero Exposure verified in Relate</strong> — all escalation paths severed with {activeCutIds.length} cut{activeCutIds.length === 1 ? '' : 's'}.
            </span>
            <button
              type="button"
              className="action-btn"
              style={{ height: 26, padding: '0 9px', borderColor: '#22c55e' }}
              onClick={onDownloadFixScript}
            >
              <Download size={12} />
              Download .sh
            </button>
          </div>
        )}
      </div>

      <div className="canvas-footer">
        <div>
          {hoveredEdge ? (
            <span>
              <strong style={{ color: 'var(--text-primary)' }}>{hoveredEdge.technique}</strong> ({hoveredEdge.mitreId})
              {' · '}
              {hoveredEdge.remediable
                ? cutSet.has(hoveredEdge.cutId)
                  ? 'Click edge to restore'
                  : 'Click edge to simulate cutting this link'
                : 'Structural post-compromise link'}
            </span>
          ) : (
            <span>
              Showing {visibleNodes.length} nodes and {visibleEdges.length} edges
              {activeCutIds.length > 0 ? ` · ${activeCutIds.length} What-If cut(s) active` : ''}
            </span>
          )}
        </div>
        <div className="mono tabular" style={{ color: 'var(--accent)' }}>
          Relate WASM: {relateMs.toFixed(2)} ms
        </div>
      </div>
    </div>
  );
};
