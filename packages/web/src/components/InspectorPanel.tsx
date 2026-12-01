import React, { useState } from 'react';
import { ArrowRight, Check, ChevronLeft, ChevronRight, Copy, Download, Globe, Box, Scissors } from 'lucide-react';
import type { AttackPath, AuditReport, BlastRadiusReport, ChokePoint } from '@kubecut/core';
import { copyToClipboard } from '../utils/exports.js';
import { displayName } from './AttackGraphCanvas.js';

export interface FixRow {
  cp: ChokePoint;
  live: ChokePoint | null;
  planStep: number | null;
  isNew: boolean;
}

/** Splits "Remove X (a -> b)" into a short title and the binding detail. */
export function splitFixTitle(title: string): { head: string; detail: string | null } {
  const m = title.match(/^(.*?)\s*\(([^()]*->[^()]*)\)\s*$/);
  if (!m) return { head: title, detail: null };
  return { head: m[1], detail: m[2].replace(/\s*->\s*/g, ' › ') };
}

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

interface SidePanelProps {
  audit: AuditReport;
  baselineAudit: AuditReport;
  paths: AttackPath[];
  fixRows: FixRow[];
  activeCutIds: string[];
  onToggleCut: (cutId: string) => void;
  onApplyPlan: () => void;
  onDownloadScript: () => void;
  detailPathId: string | null;
  onOpenPath: (id: string | null) => void;
  storyPathId: string | null;
  blastReport: BlastRadiusReport | null;
  onCloseBlast: () => void;
  detourPathIds: Set<string>;
  baselineNodeIds: Set<string>;
  engineMs: number;
}

const FixListRow: React.FC<{
  row: FixRow;
  total: number;
  isCut: boolean;
  onToggle: () => void;
}> = ({ row, total, isCut, onToggle }) => {
  const { head } = splitFixTitle(row.cp.title);
  const closes = row.live?.pathsBroken ?? 0;
  return (
    <div className="row" onClick={onToggle} role="group" aria-label={head}>
      {row.planStep !== null ? (
        <span className={`step-num${isCut ? ' done' : ''}`}>{isCut ? <Check size={11} strokeWidth={3} /> : row.planStep}</span>
      ) : (
        <span className="row-icon">
          <Scissors size={13} strokeWidth={1.75} />
        </span>
      )}
      <div className="row-main">
        <div className="row-title">{head}</div>
        <div className="row-fact tabular">
          {isCut ? (
            <span className="ok">Cut</span>
          ) : row.isNew ? (
            <span className="warn">Closes the detour</span>
          ) : closes > 0 ? (
            `Closes ${closes} of ${total} ${total === 1 ? 'path' : 'paths'}`
          ) : (
            'Closes none on its own'
          )}
        </div>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={isCut}
        aria-label={`Cut: ${head}`}
        className="switch"
        onClick={(e) => {
          e.stopPropagation();
          onToggle();
        }}
      />
    </div>
  );
};

const PathRow: React.FC<{
  path: AttackPath;
  isDetour: boolean;
  onOpen: () => void;
}> = ({ path, isDetour, onOpen }) => {
  const middle = path.nodes.slice(1, -1).map((n) => n.name);
  const via = middle.length > 2 ? `${middle[0]}, ${middle[middle.length - 1]}` : middle.join(', ');
  return (
    <div
      className="row"
      onClick={onOpen}
      role="button"
      tabIndex={0}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onOpen();
        }
      }}
    >
      <span className="row-icon">{path.entryId === 'entry:internet' ? <Globe size={14} strokeWidth={1.75} /> : <Box size={14} strokeWidth={1.75} />}</span>
      <div className="row-main">
        <div className="row-title" style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
          <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {displayName(path.nodes[0] ?? { id: path.entryId, name: path.entryName })}
          </span>
          <ArrowRight size={12} style={{ color: 'var(--muted)', flexShrink: 0 }} />
          <span style={{ whiteSpace: 'nowrap' }}>{path.targetName}</span>
        </div>
        <div className="row-fact">
          {isDetour ? <span className="warn">Detour · </span> : null}
          {path.hops} steps{via ? ` via ${via}` : ''}
        </div>
      </div>
      <ChevronRight size={14} className="row-chevron" />
    </div>
  );
};

export const InspectorPanel: React.FC<SidePanelProps> = ({
  audit,
  baselineAudit,
  paths,
  fixRows,
  activeCutIds,
  onToggleCut,
  onApplyPlan,
  onDownloadScript,
  detailPathId,
  onOpenPath,
  storyPathId,
  blastReport,
  onCloseBlast,
  detourPathIds,
  baselineNodeIds,
  engineMs,
}) => {
  const [copied, setCopied] = useState(false);
  const cutSet = new Set(activeCutIds);
  const total = audit.summary.totalAttackPaths;

  // ---- Level 2: an asset's blast radius --------------------------------------
  if (blastReport) {
    const src = blastReport.sourceNode;
    const tz = blastReport.tierZeroReachable;
    return (
      <aside className="panel" aria-label="Asset">
        <div className="panel-head">
          <button type="button" className="crumb" onClick={onCloseBlast}>
            <ChevronLeft size={14} />
            Overview
          </button>
          <h2 className="panel-title">{src.name}</h2>
          <p className="panel-sub">
            {src.kind}
            {src.namespace && src.namespace !== 'cluster' ? ` in ${src.namespace}` : ''}
          </p>
        </div>
        <div className="panel-body" key={src.id}>
          <div className="figures-row">
            <div className="figure">
              <span className="figure-value">{blastReport.reachableCount}</span>
              <span className="figure-label">Reachable</span>
            </div>
            <div className="figure">
              <span className="figure-value">{tz.length}</span>
              <span className="figure-label">Tier Zero</span>
            </div>
            <div className="figure">
              <span className="figure-value">{blastReport.reachableSecrets.length}</span>
              <span className="figure-label">Secrets</span>
            </div>
          </div>
          <div className="panel-section">
            <div className="section-row">
              <h3 className="section-title">If this is compromised</h3>
            </div>
            {tz.length === 0 ? (
              <p className="row-fact" style={{ marginTop: 0 }}>
                It cannot reach Tier Zero under the current cuts.
              </p>
            ) : (
              tz.map((t) => (
                <div key={t.id} className="row" style={{ cursor: 'default' }}>
                  <span className="row-icon">
                    <svg width="8" height="8" aria-hidden="true">
                      <circle cx="4" cy="4" r="3.5" fill="var(--signal-danger)" />
                    </svg>
                  </span>
                  <div className="row-main">
                    <div className="row-title">{t.name}</div>
                    <div className="row-fact">{t.kind}</div>
                  </div>
                  <span />
                </div>
              ))
            )}
            {blastReport.reachableCloudRoles.length > 0 && (
              <details className="more">
                <summary>
                  <ChevronRight size={13} />
                  {plural(blastReport.reachableCloudRoles.length, 'cloud role')} it can assume
                </summary>
                {blastReport.reachableCloudRoles.map((cr) => (
                  <div key={cr.id} className="row-fact" style={{ padding: '3px 0' }}>
                    {cr.name}
                  </div>
                ))}
              </details>
            )}
            {blastReport.paths.length > 0 && (
              <details className="more">
                <summary>
                  <ChevronRight size={13} />
                  {plural(blastReport.paths.length, 'downstream path')}
                </summary>
                {blastReport.paths.slice(0, 20).map((p) => (
                  <div key={p.id} style={{ padding: '5px 0' }}>
                    <div style={{ fontSize: 12.5, fontWeight: 500 }}>
                      {p.targetName} <span className="muted">· {p.hops} steps</span>
                    </div>
                    <div className="chain">{p.nodes.map((n) => displayName(n)).join(' › ')}</div>
                  </div>
                ))}
              </details>
            )}
          </div>
        </div>
        <div className="panel-note">
          {src.sourceFile}:{src.sourceLine} · {blastReport.telemetry.elapsedMs.toFixed(1)} ms in Relate
        </div>
      </aside>
    );
  }

  // ---- Level 2: one attack path ---------------------------------------------
  const detail = detailPathId ? paths.find((p) => p.id === detailPathId) ?? null : null;
  if (detail) {
    const isDetour = detourPathIds.has(detail.id);
    const md = [
      `### ${detail.entryName} -> ${detail.targetName} (${detail.hops} steps)`,
      '',
      ...detail.steps.map(
        (s, i) => `${i + 1}. **${s.technique}** (\`${s.mitreId}\`): ${s.reason} (\`${s.sourceFile}:${s.sourceLine}\`)`
      ),
    ].join('\n');
    return (
      <aside className="panel" aria-label="Attack path">
        <div className="panel-head">
          <button type="button" className="crumb" onClick={() => onOpenPath(null)}>
            <ChevronLeft size={14} />
            Overview
          </button>
          <h2 className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            {displayName(detail.nodes[0] ?? { id: detail.entryId, name: detail.entryName })}
            <ArrowRight size={15} style={{ color: 'var(--muted)' }} />
            {detail.targetName}
          </h2>
          <p className="panel-sub">
            {detail.hops} steps
            {detail.entryId === 'entry:internet' ? ', starting on the internet' : detail.internetExposed ? ', from a workload exposed to the internet' : ''}
            {isDetour ? <span className="warn-text"> · a detour around your cut</span> : null}
          </p>
        </div>
        <div className="panel-body" key={detail.id}>
          <div className="timeline">
            {detail.nodes.map((n, i) => {
              const step = detail.steps[i];
              const isLast = i === detail.nodes.length - 1;
              const isNew = isDetour && !baselineNodeIds.has(n.id);
              const isCut = step ? cutSet.has(step.cutId) : false;
              return (
                <div key={`${n.id}-${i}`} className={`hop${isLast ? ' end' : ''}`}>
                  <span className="hop-dot" />
                  <div>
                    <span className={`hop-name${isNew ? ' warn-text' : ''}`}>{displayName(n)}</span>
                    {n.kind !== displayName(n) && <span className="hop-kind">{n.kind}</span>}
                  </div>
                  {step && (
                    <div className={`hop-how${isCut ? ' cut' : ''}`}>
                      <div className="hop-how-top">
                        <span>{step.technique}</span>
                        {step.remediable && (
                          <button
                            type="button"
                            className={`btn btn-sm hop-cut${isCut ? ' on' : ''}`}
                            onClick={() => onToggleCut(step.cutId)}
                            title={isCut ? 'Restore this link' : 'Cut this link and re-run every path'}
                          >
                            {isCut ? <Check size={12} /> : <Scissors size={12} />}
                            {isCut ? 'Cut' : 'Cut here'}
                          </button>
                        )}
                      </div>
                      <details>
                        <summary>Why, and where in the YAML</summary>
                        <p>{step.reason}</p>
                        <div className="mono" style={{ marginTop: 4 }}>
                          {step.sourceFile}:{step.sourceLine} · {step.mitreId}
                        </div>
                      </details>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
        <div className="panel-cta">
          <button
            type="button"
            className="btn"
            onClick={async () => {
              await copyToClipboard(md);
              setCopied(true);
              setTimeout(() => setCopied(false), 1400);
            }}
          >
            {copied ? <Check size={13} /> : <Copy size={13} />}
            {copied ? 'Copied' : 'Copy as Markdown'}
          </button>
        </div>
      </aside>
    );
  }

  // ---- Level 1: overview --------------------------------------------------------
  const planRows = fixRows.filter((r) => r.planStep !== null || r.isNew);
  const otherRows = fixRows.filter((r) => r.planStep === null && !r.isNew);
  const planLeft = baselineAudit.minimalCutPlan.filter((s) => !cutSet.has(s.cutId)).length;
  const ordered = [...paths].sort((a, b) => (a.id === storyPathId ? -1 : b.id === storyPathId ? 1 : 0));
  const firstPaths = ordered.slice(0, 3);
  const restPaths = ordered.slice(3);

  return (
    <aside className="panel" aria-label="Overview">
      <div className="panel-body">
        <section className="panel-section">
          <div className="section-row">
            <h2 className="section-title">Fix plan</h2>
            <span className="section-meta tabular">
              {baselineAudit.minimalCutPlan.length === 0
                ? 'Nothing to fix'
                : planLeft === 0
                  ? 'All applied'
                  : `${plural(baselineAudit.minimalCutPlan.length, 'change')} to zero`}
            </span>
          </div>
          {planRows.map((r) => (
            <FixListRow key={r.cp.cutId} row={r} total={total} isCut={cutSet.has(r.cp.cutId)} onToggle={() => onToggleCut(r.cp.cutId)} />
          ))}
          {otherRows.length > 0 && (
            <details className="more">
              <summary>
                <ChevronRight size={13} />
                {plural(otherRows.length, 'other fix', 'other fixes')}
              </summary>
              {otherRows.map((r) => (
                <FixListRow key={r.cp.cutId} row={r} total={total} isCut={cutSet.has(r.cp.cutId)} onToggle={() => onToggleCut(r.cp.cutId)} />
              ))}
            </details>
          )}
        </section>

        <section className="panel-section">
          <div className="section-row">
            <h2 className="section-title">Paths to Tier Zero</h2>
            <span className="section-meta tabular">{total === 0 ? 'None' : total}</span>
          </div>
          {total === 0 ? (
            <p className="row-fact" style={{ margin: '0 0 8px' }}>
              No entry point reaches cluster-admin, node root, cloud admin or cluster secrets.
            </p>
          ) : (
            <>
              {firstPaths.map((p) => (
                <PathRow key={p.id} path={p} isDetour={detourPathIds.has(p.id)} onOpen={() => onOpenPath(p.id)} />
              ))}
              {restPaths.length > 0 && (
                <details className="more">
                  <summary>
                    <ChevronRight size={13} />
                    {plural(restPaths.length, 'more path')}
                  </summary>
                  {restPaths.map((p) => (
                    <PathRow key={p.id} path={p} isDetour={detourPathIds.has(p.id)} onOpen={() => onOpenPath(p.id)} />
                  ))}
                </details>
              )}
            </>
          )}
        </section>
      </div>

      <div className="panel-cta">
        {total === 0 ? (
          <button type="button" className="btn btn-primary" onClick={onDownloadScript}>
            <Download size={14} />
            Download the fix script
          </button>
        ) : planLeft > 0 ? (
          <button type="button" className="btn btn-primary" onClick={onApplyPlan}>
            <Scissors size={14} />
            Apply the {plural(baselineAudit.minimalCutPlan.length, 'fix', 'fixes')}
          </button>
        ) : (
          <button type="button" className="btn" onClick={onDownloadScript}>
            <Download size={14} />
            Download the fix script
          </button>
        )}
      </div>
      <div className="panel-note tabular">Computed in this tab by Relate (WebAssembly) in {engineMs.toFixed(1)} ms</div>
    </aside>
  );
};
