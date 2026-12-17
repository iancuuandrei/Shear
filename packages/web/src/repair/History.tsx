import React, { useEffect, useRef, useState } from 'react';
import { ArrowRight, Database, GitCompare, Plus, Trash2 } from 'lucide-react';
import type { RbacReview, ReviewComparison, ReviewSummary } from '@shear/core';
import wasmAsset from '@relate/relate-wasm/relate_bg.wasm?url';
import type { HistoryJob, HistoryReply, HistoryTrace } from './historyWorker.js';
import './history.css';

const digest = (value: string) => value.replace(/^sha256:/, '').slice(0, 10);
const name = (row: ReviewSummary) => `#${row.seq} · ${row.status === 'optimal' ? 'Cost ' + row.cost : 'Infeasible'}`;
const count = (value: string | null) => value === null ? '—' : BigInt(value).toLocaleString();

function describe(state: ReviewComparison['changes'][number]['before']) {
  if (!state) return 'Not eligible';
  const frequency: Record<string, string> = {
    always: 'in every minimum-cost plan',
    sometimes: 'in some minimum-cost plans',
    never: 'in no minimum-cost plan',
    infeasible: 'no feasible plan',
  };
  return [
    state.selected ? 'Selected' : 'Not selected',
    frequency[state.frequency] ?? state.frequency,
    'cost ' + state.cost,
    state.breaks ? `would break ${state.breaks} required ${state.breaks === 1 ? 'operation' : 'operations'}` : '',
  ].filter(Boolean).join(' · ');
}

function Trace({ id, result, rows }: { id: string; result: HistoryTrace; rows: ReviewSummary[] }) {
  const label = (key: string) => '#' + rows.find(row => row.id === key)?.seq;
  return <section className="rh-changes" aria-label="Review connections">
    <h3>Connections for review {label(id)}</h3>
    <p>Relate links an earlier candidate to a later review when the input manifest matches that candidate byte for byte.</p>
    <dl>
      <div><dt>Input from</dt><dd>{result.parents.map(label).join(', ') || 'No earlier candidate'}</dd></div>
      <div><dt>Output used by</dt><dd>{result.children.map(label).join(', ') || 'No other review'}</dd></div>
    </dl>
    <h4>Edits that would break required access · {result.impacts.length}</h4>
    {result.impacts.length === 0 ? <p>No recorded impacts.</p> :
      <ul>{result.impacts.map(({ edit, operation }, i) => <li key={i}>
        <span>{edit}</span><ArrowRight size={14} aria-label="would break"/><span>{operation}</span>
      </li>)}</ul>}
  </section>;
}

function Changes({ result }: { result: ReviewComparison }) {
  const { left, right, costDelta, changes, operations } = result;
  const fields = [
    ['Outcome', left.status, right.status],
    ['Minimum cost', left.cost ?? '—', right.cost ?? '—'],
    ['Optimal sets', count(left.optimalSets), count(right.optimalSets)],
    ['Required', left.required, right.required],
    ['Forbidden', left.forbidden, right.forbidden],
    ['Selected edits', left.selected, right.selected],
  ];
  return <section className="rh-changes" aria-label="Review differences">
    <h3>Review #{left.seq} <ArrowRight size={16} aria-label="to"/> #{right.seq}</h3>
    <p>{result.sameSource ? 'Same manifest' : 'Manifest changed'} · {result.sameContract ? 'Same contract' : 'Contract changed'}
      {costDelta !== null && <> · Cost change {costDelta > 0 ? '+' : ''}{costDelta}</>}</p>
    <dl>{fields.map(([label, a, b]) => <div key={label}>
      <dt>{label}</dt><dd>{a}{a !== b && <> <ArrowRight size={13} aria-label="to"/> <strong>{b}</strong></>}</dd>
    </div>)}</dl>
    <h4>Changes to declared requirements · {operations.length}</h4>
    {operations.length === 0 ? <p>The declared operations are unchanged.</p> :
      <ul>{operations.map(op => <li key={op.key}>
        <code>{op.label}</code>
        <span>{op.before ?? 'Not specified'}</span><ArrowRight size={14} aria-label="to"/><span>{op.after ?? 'Not specified'}</span>
      </li>)}</ul>}
    <h4>Changes to eligible edits · {changes.length}</h4>
    {!result.sameSource && <p>Each edit belongs to one manifest. The same edit in a different manifest appears separately.</p>}
    {changes.length === 0 ? <p>No recorded edit changes.</p> :
      <ul>{changes.map(change => <li key={change.key}>
        <code>{change.label}</code>
        <span>{describe(change.before)}</span><ArrowRight size={14} aria-label="to"/><span>{describe(change.after)}</span>
      </li>)}</ul>}
  </section>;
}

export function History({ source, contract, report }: { source: string; contract: string; report?: RbacReview }) {
  const [rows, setRows] = useState<ReviewSummary[]>([]);
  const [left, setLeft] = useState('');
  const [right, setRight] = useState('');
  const [result, setResult] = useState<ReviewComparison>();
  const [trace, setTrace] = useState<{ id: string; result: HistoryTrace }>();
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const worker = useRef<Worker | null>(null);
  const generation = useRef(0);
  const complete = report && report.bundle.plan.status !== 'budget' &&
    report.choices.status !== 'budget' && report.conflict?.minimal !== false;

  function dispose() {
    generation.current++;
    worker.current?.terminate();
    worker.current = null;
  }
  function clear() {
    dispose();
    setRows([]);
    setLeft('');
    setRight('');
    setResult(undefined);
    setTrace(undefined);
    setBusy(false);
    setStatus('History cleared.');
    setError('');
  }
  useEffect(() => {
    window.addEventListener('pagehide', clear);
    return () => {
      window.removeEventListener('pagehide', clear);
      dispose();
    };
  }, []);

  async function send(job: HistoryJob) {
    if (busy) return;
    const token = generation.current;
    setBusy(true);
    setStatus(job.action === 'record' ? 'Verifying the review for Relate…' :
      job.action === 'trace' ? 'Finding related reviews…' : 'Comparing recorded reviews…');
    setError('');
    setResult(undefined);
    setTrace(undefined);
    const fail = (message: string, discard = true) => {
      if (token !== generation.current) return;
      if (discard) clear();
      setBusy(false);
      setStatus('');
      setError((discard && rows.length ? 'The in-memory history was lost. ' : '') + message);
    };
    try {
      if (!worker.current) {
        const { default: HistoryWorker } = await import('./historyWorker.ts?worker&inline');
        if (token !== generation.current) return;
        if (job.action !== 'record') throw new Error('Record a review first.');
        // The standalone file carries a compressed module. The regular site
        // shares the same static WASM asset as the graph workbench.
        if (wasmAsset === '#relate-module') {
          if (document.readyState === 'loading') {
            await new Promise<void>(resolve => document.addEventListener('DOMContentLoaded', () => resolve(), { once: true }));
            if (token !== generation.current) return;
          }
          const bytes = document.getElementById('relate-module')?.textContent;
          if (!bytes) throw new Error('The embedded Relate module is missing.');
          job.wasm = 'gzip:' + bytes;
        } else {
          const asset = new URL(wasmAsset, document.baseURI);
          if (location.protocol === 'file:' || asset.origin !== location.origin) {
            throw new Error('This build does not include a local Relate module.');
          }
          job.wasm = asset.href;
        }
        worker.current = new HistoryWorker();
      }
      const current = worker.current;
      current.onerror = current.onmessageerror = () => fail('The Relate worker stopped. Try recording again.');
      current.onmessage = ({ data }: MessageEvent<HistoryReply>) => {
        // Release this render's callback closures once the operation settles.
        current.onmessage = current.onerror = current.onmessageerror = null;
        if (token !== generation.current) return;
        if (data.action === 'error') return fail(data.message, data.discard);
        setBusy(false);
        if (data.action === 'trace') {
          setStatus('');
          setTrace({ id: data.id, result: data.result });
        } else if (data.action === 'compare') {
          setStatus('');
          setResult(data.result);
        } else {
          setRows(data.rows);
          setLeft(data.rows.find(row => row.id !== data.review.id)?.id ?? '');
          setRight(data.review.id);
          setStatus(`Review #${data.review.seq} ${data.inserted ? 'verified and recorded' : 'already recorded'}.`);
        }
      };
      current.postMessage(job);
    } catch (e) {
      fail(e instanceof Error ? e.message : String(e));
    }
  }

  return <section className="rh-panel" aria-labelledby="history-heading">
    <div className="rh-top">
      <div>
        <h2 id="history-heading"><Database size={18} aria-hidden="true"/> Review history</h2>
        <p>Shear rechecks the proof. Relate stores the results in memory for this session, without the raw files.
          Leaving this screen or reloading clears the history.</p>
      </div>
      <div className="rh-actions">
        <button className="rr-button" disabled={!complete || busy}
          onClick={() => report && void send({ action: 'record', source, contract, report })}>
          <Plus size={15} aria-hidden="true"/>Record review
        </button>
        {(rows.length > 0 || busy) && <button className="rr-link" onClick={clear}>
          <Trash2 size={14} aria-hidden="true"/>Clear history
        </button>}
      </div>
    </div>
    {status && <p role="status">{status}</p>}
    {error && <p role="alert">{error}</p>}
    {report && !complete && <p>Only complete reviews can be recorded.</p>}
    {rows.length > 0 && <div className="rh-list">
      <table aria-label="Recorded reviews">
        <thead><tr>{['Review', 'Manifest', 'Contract', 'Cost', 'Optimal sets', 'Selected edits', 'Connections'].map(text =>
          <th key={text} scope="col">{text}</th>)}</tr></thead>
        <tbody>{rows.map(row => <tr key={row.id}>
          <th scope="row" title={row.id}>#{row.seq} · {row.status === 'optimal' ? 'Optimal' : 'Infeasible'}</th>
          <td data-field="Manifest"><code title={row.sourceDigest}>{digest(row.sourceDigest)}</code></td>
          <td data-field="Contract"><code title={row.contractDigest}>{digest(row.contractDigest)}</code></td>
          <td data-field="Cost">{row.cost ?? '—'}</td>
          <td data-field="Optimal sets">{count(row.optimalSets)}</td>
          <td data-field="Selected edits">{row.selected} / {row.edits}</td>
          <td><button className="rr-link" aria-label={`Trace review #${row.seq}`} aria-expanded={trace?.id === row.id}
            disabled={busy} onClick={() => trace?.id === row.id ? setTrace(undefined) : void send({ action: 'trace', id: row.id })}>
            {trace?.id === row.id ? 'Hide trace' : 'Trace'} <ArrowRight size={13} aria-hidden="true"/>
          </button></td>
        </tr>)}</tbody>
      </table>
    </div>}
    {rows.length === 1 && <p>Record another review to compare the eligible edits and required access.</p>}
    {rows.length > 1 && <div className="rh-compare">
      <label>From review<select value={left} disabled={busy} onChange={event => {
        setLeft(event.target.value); setResult(undefined);
      }}>{rows.map(row => <option key={row.id} value={row.id}>{name(row)}</option>)}</select></label>
      <label>To review<select value={right} disabled={busy} onChange={event => {
        setRight(event.target.value); setResult(undefined);
      }}>{rows.map(row => <option key={row.id} value={row.id}>{name(row)}</option>)}</select></label>
      <button className="rr-button" disabled={busy || left === right} onClick={() => void send({ action: 'compare', left, right })}>
        <GitCompare size={15} aria-hidden="true"/>Compare reviews
      </button>
    </div>}
    {result && <Changes result={result}/>}
    {trace && <Trace id={trace.id} result={trace.result} rows={rows}/>}
  </section>;
}
