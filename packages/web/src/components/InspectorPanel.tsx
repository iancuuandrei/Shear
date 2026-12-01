import React, { useState } from 'react';
import { ArrowRight, Check, Copy, Crosshair, Scissors, ShieldAlert, X } from 'lucide-react';
import type { AttackPath, BlastRadiusReport, GraphEdge } from '@kubecut/core';
import { copyToClipboard } from '../utils/exports.js';

interface InspectorPanelProps {
  paths: AttackPath[];
  edges?: GraphEdge[];
  selectedPathId: string | null;
  onSelectPath: (id: string | null) => void;
  blastReport: BlastRadiusReport | null;
  onClearBlast: () => void;
  activeCutIds: string[];
  onToggleCut: (cutId: string) => void;
  fallbackDetourPathIds?: Set<string>;
}

export const InspectorPanel: React.FC<InspectorPanelProps> = ({
  paths,
  edges = [],
  selectedPathId,
  onSelectPath,
  blastReport,
  onClearBlast,
  activeCutIds,
  onToggleCut,
  fallbackDetourPathIds,
}) => {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const selectedPath = paths.find((p) => p.id === selectedPathId) ?? null;
  const cutSet = new Set(activeCutIds);
  const patchByEdgeId = new Map(edges.map((e) => [e.id, e.remediationPatch]));

  const handleCopy = async (id: string, text: string) => {
    await copyToClipboard(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1500);
  };

  if (blastReport) {
    const src = blastReport.sourceNode;
    return (
      <aside className="rail rail-right">
        <div className="rail-section">
          <div className="section-heading">
            <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <Crosshair size={15} color="#38bdf8" />
              Blast radius
            </span>
            <button type="button" className="action-btn" onClick={onClearBlast} style={{ height: 26, padding: '0 8px' }}>
              <X size={13} />
              Close
            </button>
          </div>
          <div style={{ fontSize: 'var(--text-body)', fontWeight: 600 }}>
            {src.kind}/{src.name}
          </div>
          <div className="mono" style={{ fontSize: 'var(--text-compact)', color: 'var(--text-secondary)', marginTop: 2 }}>
            {src.namespace} · {src.sourceFile}:{src.sourceLine}
          </div>
          <div className="metrics-grid" style={{ marginTop: 12 }}>
            <div className="metric-cell">
              <span className="metric-label">Reachable assets</span>
              <span className="metric-number tabular">{blastReport.reachableCount}</span>
            </div>
            <div className="metric-cell">
              <span className="metric-label">Tier Zero reached</span>
              <span
                className={`metric-number tabular ${blastReport.tierZeroReachable.length > 0 ? 'status-value-danger' : 'status-value-safe'}`}
              >
                {blastReport.tierZeroReachable.length}
              </span>
            </div>
            <div className="metric-cell">
              <span className="metric-label">Secrets exposed</span>
              <span className="metric-number tabular">{blastReport.reachableSecrets.length}</span>
            </div>
            <div className="metric-cell">
              <span className="metric-label">Relate query</span>
              <span className="metric-number tabular mono" style={{ fontSize: '1rem', color: 'var(--accent)' }}>
                {blastReport.telemetry.elapsedMs.toFixed(2)} ms
              </span>
            </div>
          </div>
        </div>

        <div className="rail-scroll">
          {blastReport.tierZeroReachable.length > 0 && (
            <div className="rail-section">
              <div style={{ fontSize: 'var(--text-compact)', fontWeight: 600, color: 'var(--danger)', marginBottom: 6 }}>
                Compromised Tier Zero targets
              </div>
              {blastReport.tierZeroReachable.map((tz) => (
                <div key={tz.id} className="mono" style={{ fontSize: 'var(--text-compact)', padding: '3px 0' }}>
                  {tz.kind}/{tz.name}
                </div>
              ))}
            </div>
          )}

          {blastReport.reachableCloudRoles.length > 0 && (
            <div className="rail-section">
              <div style={{ fontSize: 'var(--text-compact)', fontWeight: 600, color: 'var(--warning)', marginBottom: 6 }}>
                Reachable Cloud IAM roles
              </div>
              {blastReport.reachableCloudRoles.map((cr) => (
                <div key={cr.id} className="mono" style={{ fontSize: 'var(--text-compact)', padding: '3px 0' }}>
                  {cr.kind}/{cr.name}
                </div>
              ))}
            </div>
          )}

          <div className="rail-section" style={{ borderBottom: 'none' }}>
            <div style={{ fontSize: 'var(--text-compact)', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 8 }}>
              Shortest downstream paths ({blastReport.paths.length})
            </div>
            {blastReport.paths.slice(0, 20).map((p) => (
              <div key={p.id} style={{ padding: '7px 0', borderBottom: '1px solid var(--border-hairline)', fontSize: 'var(--text-compact)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontWeight: 600 }}>
                  <span>{p.targetKind}/{p.targetName}</span>
                  <span className="tabular" style={{ color: 'var(--text-muted)' }}>{p.hops} hops</span>
                </div>
                <div className="path-chain-preview mono">
                  {p.nodes.map((n) => n.name).join(' -> ')}
                </div>
              </div>
            ))}
          </div>
        </div>
      </aside>
    );
  }

  if (selectedPath) {
    const isDetour = Boolean(fallbackDetourPathIds?.has(selectedPath.id));
    const pathMarkdown = [
      `### ${selectedPath.isToxicCombination ? '[TOXIC] ' : ''}${selectedPath.entryName} -> ${selectedPath.targetName} (${selectedPath.hops} hops)`,
      '',
      ...selectedPath.steps.map(
        (s, idx) =>
          `${idx + 1}. **${s.technique}** (\`${s.mitreId}\`) — ${s.reason} (\`${s.sourceFile}:${s.sourceLine}\`${s.remediable ? `, cutId=\`${s.cutId}\`` : ''})`
      ),
    ].join('\n');

    return (
      <aside className="rail rail-right">
        <div className="rail-section">
          <div className="section-heading">
            <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <ShieldAlert size={15} color={selectedPath.isToxicCombination ? '#f97316' : '#ef4444'} />
              Attack chain ({selectedPath.hops}h)
            </span>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <button
                type="button"
                className="action-btn"
                onClick={() => void handleCopy('path-md', pathMarkdown)}
                style={{ height: 26, padding: '0 8px' }}
                title="Copy attack chain proof as Markdown"
              >
                {copiedId === 'path-md' ? <Check size={12} /> : <Copy size={12} />}
                {copiedId === 'path-md' ? 'Copied' : '.md'}
              </button>
              <button type="button" className="action-btn" onClick={() => onSelectPath(null)} style={{ height: 26, padding: '0 8px' }}>
                <X size={13} />
                All
              </button>
            </div>
          </div>
          <div style={{ fontSize: 'var(--text-body)', fontWeight: 600, display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            <span>
              {selectedPath.entryName} <ArrowRight size={13} style={{ verticalAlign: 'middle' }} /> {selectedPath.targetName}
            </span>
            {isDetour && <span className="detour-badge">Fallback detour</span>}
          </div>
          <div style={{ fontSize: 'var(--text-compact)', color: selectedPath.isToxicCombination ? 'var(--warning)' : 'var(--danger)', marginTop: 4 }}>
            {selectedPath.isToxicCombination
              ? 'Toxic combination: internet-exposed foothold reaches Tier Zero'
              : `${selectedPath.severity} in-cluster privilege escalation chain`}
          </div>
        </div>

        <div className="rail-scroll">
          {selectedPath.steps.map((step, idx) => {
            const fromNode = selectedPath.nodes[idx];
            const toNode = selectedPath.nodes[idx + 1];
            const isCut = cutSet.has(step.cutId);
            const patchText = patchByEdgeId.get(step.edgeId);
            return (
              <div key={step.edgeId} className="rail-section">
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, alignItems: 'center' }}>
                  <span style={{ fontSize: 'var(--text-body)', fontWeight: 600 }}>
                    Step {idx + 1}: {step.technique}
                  </span>
                  <span className="mono" style={{ fontSize: 'var(--text-compact)', color: 'var(--text-muted)' }}>
                    {step.mitreId}
                  </span>
                </div>
                <div className="mono" style={{ fontSize: 'var(--text-compact)', color: 'var(--accent)', marginTop: 4 }}>
                  {fromNode?.name} -&gt; {toNode?.name}
                </div>
                <p style={{ margin: '6px 0', fontSize: 'var(--text-compact)', color: 'var(--text-secondary)' }}>
                  {step.reason}
                </p>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, marginTop: 8 }}>
                  <span className="mono" style={{ fontSize: 'var(--text-compact)', color: 'var(--text-muted)' }}>
                    {step.sourceFile}:{step.sourceLine}
                  </span>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    {step.remediable && patchText && (
                      <button
                        type="button"
                        className="action-btn"
                        style={{ height: 26, padding: '0 8px' }}
                        onClick={() => void handleCopy(step.edgeId, patchText)}
                        title="Copy remediation fix"
                      >
                        {copiedId === step.edgeId ? <Check size={12} /> : <Copy size={12} />}
                      </button>
                    )}
                    {step.remediable && (
                      <button
                        type="button"
                        className="action-btn"
                        style={{ height: 26, padding: '0 9px' }}
                        onClick={() => onToggleCut(step.cutId)}
                      >
                        <Scissors size={12} />
                        {isCut ? 'Restore' : 'Cut link'}
                      </button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </aside>
    );
  }

  return (
    <aside className="rail rail-right">
      <div className="rail-section">
        <h2 className="section-heading">
          Shortest attack paths
          <span className="tabular" style={{ fontSize: 'var(--text-compact)', color: 'var(--text-secondary)' }}>
            {paths.length} active
          </span>
        </h2>
        <p className="section-subtitle" style={{ marginBottom: 0 }}>
          Reverse-anchored O(V+E) BFS in Relate WASM. Select any path for hop-by-hop provenance.
        </p>
      </div>

      <div className="rail-scroll">
        {paths.length === 0 ? (
          <div style={{ padding: 20, color: 'var(--safe)', fontSize: 'var(--text-body)' }}>
            Zero Tier Zero attack paths remain under the active filters and remediation cuts.
          </div>
        ) : (
          paths.slice(0, 60).map((p) => {
            const isDetour = Boolean(fallbackDetourPathIds?.has(p.id));
            return (
              <div
                key={p.id}
                className={`path-row ${selectedPathId === p.id ? 'selected' : ''}`}
                onClick={() => onSelectPath(p.id)}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                  <span style={{ fontSize: 'var(--text-body)', fontWeight: 600 }}>
                    {p.entryName} -&gt; {p.targetName}
                  </span>
                  <span
                    className="tabular"
                    style={{
                      fontSize: 'var(--text-compact)',
                      fontWeight: 600,
                      color: p.isToxicCombination ? 'var(--warning)' : 'var(--danger)',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {p.isToxicCombination ? 'Toxic' : p.severity} · {p.hops}h
                  </span>
                </div>
                {isDetour && (
                  <div style={{ marginTop: 4 }}>
                    <span className="detour-badge">Fallback detour</span>
                  </div>
                )}
                <div className="path-chain-preview mono">
                  {p.nodes.map((n) => n.name).join(' -> ')}
                </div>
              </div>
            );
          })
        )}
      </div>
    </aside>
  );
};
