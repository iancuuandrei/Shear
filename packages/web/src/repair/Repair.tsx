/// <reference types="vite/client" />
import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowRight, FileUp, Loader2, LockKeyhole, Moon, RotateCcw, ShieldCheck, Sun } from 'lucide-react';
import type { RbacChangeReview, RbacReview, RepairBundle } from '@shear/core';
import splitYaml from '../../../../examples/rbac-split/access.yaml?raw';
import splitJson from '../../../../examples/rbac-split/contract.json?raw';
import releaseYaml from '../../../../examples/rbac-repair/access.yaml?raw';
import releaseJson from '../../../../examples/rbac-repair/contract.json?raw';
import { BrandLockup, BrandMonogram } from '../components/Brand.js';
import { useTheme } from '../hooks.js';
import { downloadTextFile } from '../utils/exports.js';
import type { Command, Job, Response } from './worker.js';
import LocalReviewWorker from './worker.ts?worker&inline';
import { Comparison, Review } from './Review.js';
import { History } from './History.js';
import './repair.css';

type Inputs = Pick<Job, 'source' | 'contract'>;
const rule = JSON.parse(splitJson);
const demos = {
  split: { title: 'Split a shared rule', source: splitYaml, contract: splitJson },
  tie: { title: 'Compare equal costs', source: splitYaml,
    contract: JSON.stringify({ ...rule, required: [rule.required[0]] }, null, 2) + '\n' },
  conflict: { title: 'Explain a conflict', source: splitYaml,
    contract: JSON.stringify({ ...rule, editCosts: {} }, null, 2) + '\n' },
  release: { title: 'Protect release reads', source: releaseYaml, contract: releaseJson },
};
type Example = keyof typeof demos;
type InputKind = 'source' | 'contract' | 'proposal';
const decode = async (file: File) =>
  new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(await file.arrayBuffer());

export default function Repair({ standalone = false }: { standalone?: boolean }) {
  const [theme, toggle] = useTheme();
  const [example, setExample] = useState<Example>('split');
  const [tab, setTab] = useState<InputKind>('source');
  const [inputs, setInputs] = useState<Inputs>(demos.split);
  const [report, setReport] = useState<RbacReview>();
  const [proposal, setProposal] = useState('');
  const [comparison, setComparison] = useState<RbacChangeReview>();
  const [busy, setBusy] = useState<Job['action']>();
  const [error, setError] = useState('');
  const [verified, setVerified] = useState('');
  const [receiptFile, setReceiptFile] = useState<File>();
  const [candidateFile, setCandidateFile] = useState<File>();
  const task = useRef<{ worker: Worker; pending: boolean; source?: string } | null>(null);
  const op = useRef(0);
  const upload = useRef<HTMLInputElement>(null);
  const options = useRef<HTMLDetailsElement>(null);
  const dispose = () => {
    task.current?.worker.terminate();
    task.current = null;
  };
  const reset = () => {
    // An active solver runs synchronously. Posting a cancel message would
    // leave the next review queued behind it, so preempt it instead.
    if (task.current?.pending) dispose();
    op.current++;
    setBusy(undefined);
    setError('');
    setVerified('');
  };
  function run(job: Job) {
    reset();
    if (job.action !== 'verify') {
      setReport(undefined);
      setComparison(undefined);
    }
    setBusy(job.action);
    const id = op.current;
    const current = task.current ??= { worker: new LocalReviewWorker(), pending: false };
    const { worker } = current;
    worker.onmessage = ({ data }: MessageEvent<Response>) => {
      if (current !== task.current || id !== op.current || id !== data.id) return;
      current.pending = false;
      reset();
      const { reply } = data;
      if ('error' in reply) setError(reply.error);
      else if ('report' in reply) setReport(reply.report);
      else if ('comparison' in reply) setComparison(reply.comparison);
      else setVerified(reply.verified);
    };
    worker.onerror = worker.onmessageerror = () => {
      if (current !== task.current) return;
      dispose();
      reset();
      setError('The local review worker stopped. Check the input and try again.');
    };
    const { source, ...request } = job;
    current.pending = true;
    worker.postMessage({ ...request, id, ...(source === current.source ? {} : { source }) } satisfies Command);
    current.source = source;
  }
  function load(id: Example) {
    const { source, contract } = demos[id];
    setExample(id);
    setInputs({ source, contract });
    setProposal('');
    setTab('source');
    setReceiptFile(undefined);
    setCandidateFile(undefined);
    if (options.current) options.current.open = false;
    run({ action: 'review', source, contract });
  }
  useEffect(() => {
    document.title = 'Shear · Review RBAC changes';
    load('split');
    return () => { dispose(); op.current++; };
  }, []);
  const change = (value: string) => {
    reset();
    if (tab === 'source' && task.current?.source !== undefined && task.current.source !== value) {
      task.current.worker.postMessage({ action: 'clear' } satisfies Command);
      delete task.current.source;
    }
    setReport(undefined);
    setComparison(undefined);
    if (tab === 'proposal') setProposal(value);
    else setInputs(old => ({ ...old, [tab]: value }));
  };
  const uploadInput = async (file: File) => {
    reset();
    setReport(undefined);
    setComparison(undefined);
    const id = op.current;
    try {
      const value = await decode(file);
      if (id === op.current) change(value);
    } catch { if (id === op.current) setError('Choose a valid UTF-8 text file.'); }
  };
  const verifyExternal = async () => {
    if (!receiptFile) return;
    reset();
    const id = op.current;
    try {
      const receipt = await decode(receiptFile);
      const candidate = candidateFile ? await decode(candidateFile) : undefined;
      if (id === op.current) run({ action: 'verify', ...inputs, receipt, candidate });
    } catch { if (id === op.current) setError('Cannot read receipt or candidate as UTF-8.'); }
  };
  const onReplay = (b: RepairBundle) => run({
    action: 'verify', ...inputs, receipt: b,
  });
  const dirty = inputs.source !== demos[example].source || inputs.contract !== demos[example].contract || !!proposal;
  const filename = tab === 'source' ? 'access.yaml' : tab === 'contract' ? 'contract.json' : 'proposal.yaml';
  const editor = tab === 'proposal' ? proposal : inputs[tab];
  const start = () => run(tab === 'proposal'
    ? { action: 'compare', ...inputs, candidate: proposal } : { action: 'review', ...inputs });
  const compare = (candidate: string) => {
    if (proposal && proposal !== candidate && !window.confirm('Replace the proposal you edited with this candidate?')) return;
    setTab('proposal');
    setProposal(candidate);
    run({ action: 'compare', ...inputs, candidate });
  };
  // Offer only edits the active schema supports. Each control updates the
  // actual JSON and reruns the same worker as a hand-authored contract.
  const policy = useMemo(() => report ? JSON.parse(inputs.contract) : null, [report, inputs.contract]);
  const updatePolicy = (field: 'split' | 'preserve', enabled: boolean) => {
    const updated = JSON.parse(inputs.contract);
    if (field === 'preserve') updated.preserveOtherSupportedAccess = enabled;
    else {
      updated.editCosts ??= {};
      if (enabled) updated.editCosts['remove-rule-cell'] = 1;
      else delete updated.editCosts['remove-rule-cell'];
    }
    const revised = { ...inputs, contract: JSON.stringify(updated, null, 2) + '\n' };
    setInputs(revised);
    run({ action: 'review', ...revised });
  };
  return <div className="rr-page">
    <nav aria-label="Main"><div className="rr-width">
        {standalone ? <span className="brand"><BrandMonogram/><span className="brand-word">Shear</span></span> : <BrandLockup/>}
        <span className="rr-slash">/</span><strong>RBAC repair</strong>
        {standalone ? <span className="rr-offline">Offline</span> : <a href="#/app">Workbench</a>}
      <button className="icon-btn" onClick={toggle} aria-label="Switch theme">{theme === 'dark' ? <Sun size={17}/> : <Moon size={17}/>}</button>
    </div></nav>
    <main className="rr-width">
      <header className="rr-head"><div>
        <h1>Review RBAC changes</h1>
        <p>Remove unwanted permissions while keeping the access your services need.</p>
      </div>
      <label>Example
        <select aria-label="Example" value={example} onChange={e => load(e.target.value as Example)}>
          {Object.entries(demos).map(([id,d]) => <option value={id} key={id}>{d.title}</option>)}
        </select>
      </label></header>
      <div className="rr-layout">
        <section className="rr-editor" aria-label="Review inputs">
          <div className="rr-bar">
            <div className="rr-tabs">{(['source','contract','proposal'] as const).map(t =>
              <button key={t} aria-pressed={tab === t} onClick={() => setTab(t)}>{t === 'source' ? 'Manifest' : t === 'contract' ? 'Contract' : 'Proposal'}</button>)}</div>
            <button type="button" className="rr-link" onClick={() => upload.current?.click()}><FileUp size={14}/>Open file</button>
            <input ref={upload} type="file" hidden accept={tab === 'contract' ? '.json' : '.yaml,.yml,.json'}
              onChange={e => {const f = e.target.files?.[0]; e.target.value = ''; if (f) void uploadInput(f);}}/>
          </div>
          {tab === 'proposal' && <p className="rr-copy">Compare your YAML against the manifest and contract.
            {!proposal && <button className="rr-link" onClick={() => change(inputs.source)}>Copy manifest</button>}
          </p>}
          <textarea key={tab} aria-label={tab === 'source' ? 'Manifest YAML' : tab === 'contract' ? 'Contract JSON' : 'Proposed YAML'}
            wrap="off" autoCapitalize="none" spellCheck={false} autoCorrect="off" value={editor}
            onChange={e => change(e.target.value)} onKeyDown={e => {
              if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {e.preventDefault(); start();}
            }}/>
          <div className="rr-bar rr-file">
            <button className="rr-link" onClick={() => downloadTextFile(filename, editor)}>Save {filename}</button>
            {dirty && <button className="rr-link" onClick={() => load(example)}><RotateCcw size={13}/>Reset example</button>}
          </div>
          {policy && tab !== 'proposal' && <fieldset className="rr-controls" disabled={!!busy}>
            <legend>Update contract and rerun</legend>
            {policy.scope === 'supplied-kubernetes-rbac' && policy.edits === undefined &&
              <label><input type="checkbox" checked={policy.editCosts?.['remove-rule-cell'] !== undefined}
                onChange={e => updatePolicy('split', e.target.checked)}/>Allow rule splitting at cost {policy.editCosts?.['remove-rule-cell'] ?? 1}</label>}
            <label><input type="checkbox" checked={!!policy.preserveOtherSupportedAccess}
              onChange={e => updatePolicy('preserve', e.target.checked)}/>Keep all other supported access</label>
          </fieldset>}
          <div className="rr-actions">
            <span className="rr-inline"><LockKeyhole size={14}/>Local only</span>
            {busy ? <button className="rr-button" onClick={reset}>Cancel</button> :
              <button className="rr-button primary" onClick={start}>{tab === 'proposal' ? 'Check proposal' : 'Review changes'} <ArrowRight size={16}/></button>}
          </div>
          <details className="rr-external" key={example} ref={options}>
            <summary>Verify a saved receipt</summary>
            <p>Use the manifest and contract above. Optionally compare the exact candidate bytes.</p>
            <label>Receipt or full review<input type="file" accept=".json" onChange={e => {reset(); setReceiptFile(e.target.files?.[0]);}}/></label>
            <label>Candidate YAML<input type="file" accept=".yaml,.yml" onChange={e => {reset(); setCandidateFile(e.target.files?.[0]);}}/></label>
            <button className="rr-button" disabled={!receiptFile || !!busy} onClick={verifyExternal}><ShieldCheck size={16}/>Verify files</button>
          </details>
        </section>
        <div className="rr-output" aria-busy={!!busy}>
          {busy && <p className="rr-message" role="status"><Loader2 size={16}/>{busy === 'verify' ? 'Replaying proof…' : busy === 'compare' ? 'Comparing permissions…' : 'Checking eligible edits…'}</p>}
          {error && <div role="alert" className="rr-message is-error"><b>Check the inputs</b><pre>{error}</pre></div>}
          {verified && <p role="status" className="rr-message is-verified">{verified}</p>}
          {comparison && <Comparison data={comparison} source={inputs.source} candidate={proposal}/>}
          {report && tab !== 'proposal' && <Review report={report} source={inputs.source} busy={!!busy} onReplay={onReplay} onChange={reset} onCompare={compare}/>}
          {!comparison && (!report || tab === 'proposal') && !busy && !error && !verified &&
            <div className="rr-prompt"><h2>{tab === 'proposal' ? 'Check your own change' : 'Inputs changed'}</h2>
              <p>{tab === 'proposal' ? 'Paste a proposed manifest and check for added access, missed removals and lost permissions.' : 'Review again to calculate a new candidate and proof.'}</p></div>}
        </div>
      </div>
      <History source={inputs.source} contract={inputs.contract} report={!busy && tab !== 'proposal' ? report : undefined}/>
      <footer>Checks cover the supplied policy, eligible edits and stated requirements. Admission and running workloads need separate validation. No changes are deployed.</footer>
    </main>
  </div>;
}
