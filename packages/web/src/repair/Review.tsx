import React, { useMemo, useState } from 'react';
import { Check, CheckCircle2, Download, FileCheck2, GitPullRequest, Info, ShieldCheck } from 'lucide-react';
import { diffLines } from 'diff';
import type { RbacChangeReview, RbacReview, RbacReviewRequest, RepairBundle } from '@shear/core';
import { downloadTextFile } from '../utils/exports.js';

function changes(before: string, after: string) {
  const segments = diffLines(before, after, { maxEditLength: 2500, timeout: 350 });
  if (!segments) return null;
  let old = 0, current = 0;
  const rows = [];
  for (const [index, segment] of segments.entries()) {
    const lines = segment.value.split('\n');
    if (lines.at(-1) === '') lines.pop();
    // Skip the middle of unchanged runs before allocating any row objects.
    // Preserve two lines next to each adjacent edit and exact line numbers.
    const unchanged = !segment.added && !segment.removed;
    const head = index > 0 ? 2 : 0;
    const tail = index < segments.length - 1 ? 2 : 0;
    for (let i = 0; i < lines.length; i++) {
      if (unchanged && i === head && lines.length > head + tail) {
        const hidden = lines.length - head - tail;
        rows.push({ old: '', current: '', sign: '…', line: '' });
        old += hidden;
        current += hidden;
        i += hidden - 1;
        continue;
      }
      rows.push({
        old: segment.added ? '' : ++old, current: segment.removed ? '' : ++current,
        sign: segment.added ? '+' : segment.removed ? '−' : ' ',
        line: lines[i].replace(/\r$/, ''),
      });
    }
  }
  return rows;
}

const Patch = React.memo(function Patch({ before, after }: { before: string; after: string }) {
  const rows = useMemo(() => before === after ? null : changes(before, after), [before, after]);
  const [whole, setWhole] = useState(false);
  if (before === after) return <p className="rr-note">The two manifests are byte-for-byte identical.</p>;
  const plus = rows?.filter(r => r.sign === '+').length;
  const minus = rows?.filter(r => r.sign === '−').length;
  return <section className="rr-patch" aria-label="YAML comparison">
    <div className="rr-bar">
      <span className="rr-inline"><GitPullRequest size={15}/> Candidate YAML</span>
      {rows && <><span className="rr-counts"><b>+{plus}</b> <em>−{minus}</em></span>
        <button type="button" className="rr-link" onClick={() => setWhole(!whole)}>{whole ? 'Show diff' : 'Full file'}</button></>}
    </div>
    {!rows && <p className="rr-note">Diff limit reached. Showing the full candidate.</p>}
    <div className="rr-code" tabIndex={0} role="region" aria-label="Candidate contents">
      {whole || !rows ? <pre>{after}</pre> :
        <pre>{rows.map((r, i) => <span className="rr-line" key={i} data-sign={r.sign}>
          <span className="rr-num">{r.old}</span><span className="rr-num">{r.current}</span>
          <span className="rr-sign">{r.sign}</span>{r.line}{'\n'}
        </span>)}</pre>}
    </div>
  </section>;
});

function operation(edit: RbacReview['catalog'][number]) {
  switch (edit.op) {
    case 'remove-rule-cell': return 'Remove ' + edit.verb + ' on ' + edit.resource;
    case 'remove-rule-resource': return 'Remove ' + edit.resource + ' for all verbs';
    case 'remove-rule-verb': return 'Remove ' + edit.verb + ' for all resources';
    case 'remove-role-rule': return 'Remove rule ' + (edit.index + 1);
    case 'remove-binding-subject': return 'Unbind subject ' + (edit.index + 1);
  }
}

function requestLabel(q: RbacReviewRequest) {
  const subject = q.subject.kind === 'ServiceAccount' ? q.subject.namespace + '/' + q.subject.name : q.subject.name;
  const target = q.kind === 'resource' ? [q.namespace, q.apiGroup, q.resource, q.name].filter(Boolean).join('/') : q.nonResourceURL;
  return subject + ' · ' + q.verb + ' ' + target;
}

const Decisions = React.memo(function Decisions({ report, receipt }: { report: RbacReview; receipt: RepairBundle }) {
  if (report.choices.status !== 'optimal') return null;
  const compared = new Map(report.choices.choices.map(c => [c.id, c]));
  const selected = new Set(receipt.plan.selectedCutIds);
  const edits = [...report.catalog].sort((a,b) => Number(selected.has(b.id)) - Number(selected.has(a.id)));
  const label = { always: 'Every', sometimes: 'Some', never: 'None' };
  return <section className="rr-decisions">
    <h3>Which edits matter?</h3>
    <p>Each row shows the cheapest total cost if you require or exclude that edit. A dash means no valid plan exists under that condition.</p>
    {edits.length === 0 ? <p>No eligible edits.</p> :
    <div className="rr-table"><table><thead><tr>
      <th>Eligible edit</th><th>In cheapest plans</th><th>Require</th><th>Exclude</th>
    </tr></thead><tbody>
      {edits.map(e => {
        const c = compared.get(e.id)!;
        return <tr key={e.id} data-selected={selected.has(e.id)}>
          <td><span className="rr-inline">{selected.has(e.id) && <Check size={14} aria-label="Selected"/>}{operation(e)}</span>
            <small>{e.targetKind} · {e.namespace ? e.namespace + '/' : ''}{e.name} · {e.field}[{e.index}]</small>
            {e.breaks.length > 0 && <details className="rr-impact">
              <summary>Would break {e.breaks.length} required {e.breaks.length === 1 ? 'operation' : 'operations'}</summary>
              {e.breaks.map(r => <code key={r.index}>{requestLabel(r.request)}</code>)}
            </details>}
          </td>
          <td>{label[c.frequency]}</td><td>{c.forcedCost ?? '—'}</td><td>{c.excludedCost ?? '—'}</td>
        </tr>;
      })}
    </tbody></table></div>}
  </section>;
});

function Conflict({ conflict }: { conflict: NonNullable<RbacReview['conflict']> }) {
  return <section className="rr-conflict">
    <h3>{conflict.requirements.length ? conflict.minimal ? 'Minimal conflict' : 'Conflicting requirements' : 'No eligible change works'}</h3>
    {!conflict.requirements.length ? <p>Even without required access, the allowed edits cannot remove all forbidden permissions.</p> :
      <><p>Keeping these operations while enforcing every denial is impossible with this catalog.
        {conflict.minimal ? ' Each listed operation is necessary for this conflict.' : ' Search stopped before proving minimality.'}</p>
        <ul>{conflict.requirements.map(({index,request:q}) => <li key={index}>
          <strong>{q.subject.kind === 'ServiceAccount' ? q.subject.namespace + '/' : ''}{q.subject.name}</strong>
          <code>{q.verb} {q.kind === 'resource' ? [q.namespace, q.apiGroup, q.resource, q.name].filter(Boolean).join('/') : q.nonResourceURL}</code>
        </li>)}</ul></>}
  </section>;
}

export function Comparison({data, source, candidate}: {data: RbacChangeReview; source: string; candidate: string}) {
  const pass = data.status === 'pass';
  const groups = [
    ['Required access missing', data.missingRequired],
    ['Forbidden access retained', data.stillForbidden],
    ['Newly allowed', data.added],
    ['Other access lost', data.lost],
    ['Requested removals', data.removedForbidden],
  ] as const;
  return <article className="rr-result" data-testid="comparison" data-status={data.status}>
    <div className="rr-verdict" role="status">
      <h2>{pass ? <CheckCircle2 size={22}/> : <Info size={22}/>}{pass ? 'Proposal meets the contract' : 'Proposal needs changes'}</h2>
      <p>{data.representatives.toLocaleString()} representative requests · {data.scope}</p>
    </div>
    <p className="rr-note">New access always fails this check. Other losses {data.preserveOtherSupportedAccess ? 'also fail the contract.' : 'are reported for review.'} This check covers authorization only.</p>
    <div className="rr-comparison">
      {groups.map(([label,requests], index) => {
        const blocked = requests.length > 0 && (index < 3 || (index === 3 && data.preserveOtherSupportedAccess));
        return requests.length ?
          <details key={label} open={blocked} data-blocked={blocked}>
            <summary>{label} · {requests.length}</summary>
            <div>{requests.map((q,i) => <code key={i}>{requestLabel(q)}</code>)}</div>
          </details> : <p key={label}>{label} · 0</p>;
      })}
    </div>
    <Patch before={source} after={candidate}/>
    <div className="rr-downloads"><button className="rr-button" onClick={() =>
      downloadTextFile('change-review.json', JSON.stringify(data, null, 2) + '\n', 'application/json')}>
      <Download size={15}/>Download comparison</button></div>
  </article>;
}

export function Review({report, source, onReplay, onChange, onCompare, busy}: {
  report: RbacReview; source: string; onReplay: (b: RepairBundle) => void; onChange: () => void; onCompare: (s: string) => void; busy: boolean;
}) {
  const [alt, setAlt] = useState(false);
  const receipt = alt && report.alternative ? report.alternative : report.bundle;
  const { plan, patchedSource } = receipt;
  const optimal = plan.status === 'optimal';
  const impossible = plan.status === 'infeasible';
  const count = report.choices.status === 'optimal' ? report.choices.count : null;
  const selected = report.catalog.filter(e => plan.selectedCutIds?.includes(e.id));
  const filename = alt ? 'alternative' : 'candidate';
  const summary = optimal ? plan.cost === 0 ? 'Already satisfied' : 'Minimum cost verified'
    : impossible ? 'No feasible repair' : patchedSource ? 'Feasible · search incomplete' : 'Search incomplete';
  const incomplete = report.choices.status === 'budget' || report.conflict?.minimal === false;
  return <article className="rr-result" data-testid="review-result" data-status={plan.status}>
    <div className="rr-verdict" role="status">
      <h2>{optimal ? <CheckCircle2 size={22}/> : <Info size={22}/>}{summary}</h2>
      <p>{report.forbiddenRequests} forbidden · {report.protectedRequests} required
        {plan.cost !== null && <> · Cost <b>{plan.cost}</b></>}
        {count && <> · <b>{BigInt(count).toLocaleString('en-US')}</b> optimal {count === '1' ? 'set' : 'sets'}</>}
      </p>
    </div>
    {incomplete && <p className="rr-note">Analysis limit reached. The receipt covers the plan only. Increase the CLI budget for a complete review.</p>}
    {report.alternative && <div className="rr-tabs">{['Primary', 'Alternative'].map((l,i) =>
      <button key={l} disabled={busy} aria-pressed={alt === Boolean(i)} onClick={() => {setAlt(Boolean(i)); onChange();}}>{l}</button>)}</div>}
    {selected.length > 0 && <div className="rr-selected">{selected.map(edit =>
      <div key={edit.id}><Check size={15}/><span>{operation(edit)} <small>in {edit.name}</small></span></div>)}</div>}
    {report.conflict && <Conflict conflict={report.conflict}/>}
    {patchedSource !== null && <Patch before={source} after={patchedSource}/>}
    <div className="rr-downloads">
      {patchedSource !== null && <button className="rr-button primary" onClick={() => downloadTextFile(filename + '.yaml', patchedSource)}><Download size={15}/>Download YAML</button>}
      <button className="rr-button" onClick={() => downloadTextFile(filename + '.receipt.json', JSON.stringify(receipt, null, 2) + '\n', 'application/json')}><FileCheck2 size={15}/>Receipt</button>
      <button className="rr-button" onClick={() => onReplay(receipt)} disabled={busy}><ShieldCheck size={16}/>Replay proof</button>
      {patchedSource !== null && <button className="rr-button" disabled={busy} onClick={() => onCompare(patchedSource)}>Compare access</button>}
    </div>
    <Decisions report={report} receipt={receipt}/>
    <details className="rr-proof"><summary>Verification details</summary>
      <dl><dt>Scope</dt><dd>{report.bundle.scope}</dd><dt>Source</dt><dd>{receipt.sourceDigest}</dd>
        <dt>Contract</dt><dd>{receipt.contractDigest}</dd>{receipt.patchedDigest && <><dt>Candidate</dt><dd>{receipt.patchedDigest}</dd></>}
        <dt>Work</dt><dd>{report.choices.stats.states} decision states · {plan.subproblems} proof states</dd>
      </dl>
      <p>Each receipt covers one plan for the supplied inputs. The full review includes both candidates when tied. Replay recomputes the choice analysis.</p>
      {!incomplete && <button className="rr-button" onClick={() => downloadTextFile('review.json', JSON.stringify(report,null,2) + '\n', 'application/json')}>Download full review</button>}
    </details>
  </article>;
}
