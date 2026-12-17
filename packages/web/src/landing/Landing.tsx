import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ArrowRight, Check, Copy, Download, Github, Moon, Play, Sun, Upload } from 'lucide-react';
import type { AuditReport } from '@shear/core';
import { computeRiskGrade, formatAuditAsMarkdown, formatAuditAsSarif, formatRemediationScript, PRESET_CLUSTERS } from '@shear/core';
import type { RelateWorkerClient } from '../worker/client.js';
import { BrandMonogram } from '../components/Brand.js';
import { useAnimatedNumber, useTheme } from '../hooks.js';
import { BENCHMARK_SNAPSHOTS as B } from '../data/benchmarkSnapshots.js';
import HEADLINE_CLAIMS from '../../../../benchmarks/results/complete-audit/headline-claims.json';
import { copyToClipboard, downloadTextFile, slugifyClusterName } from '../utils/exports.js';
import { writeHandoff } from '../utils/handoff.js';
import { STORY, StoryGraph } from './StoryGraph.js';
import { EXAMPLE_YAML } from './example.js';
import { readDrop, readList, type SourceFile } from './files.js';
import './landing.css';

const REPO = 'https://github.com/iancuuandrei/Shear';
const DEMO = '?demo=1';
const KUBECTL =
  'kubectl get ns,sa,pod,deploy,ds,sts,cronjob,svc,ing,netpol,role,rolebinding,clusterrole,clusterrolebinding -A -o json > cluster.json';

/* Every figure below is read from committed benchmark results or from story.json. */

const F6 = B.v3HeadToHead.protocolF6SevenLayerCallGraph.f6bFortyFiveImageFunnel;
const FUNNEL = {
  raw: F6.stage0RawBaseline.grypeOfflineMatches,
  reachable: F6.stage1ClusterPackageReachable.actionableAlerts,
  proven: F6.stage2SevenLayerCallGraph.actionableAlerts,
  images: F6.realImagesScanned,
};

const ZD = B.v2Latest.suites.suite14ZeroDayVirtualPatch;

const CVE_NAMES: Record<string, string> = {
  'CVE-2025-1974': 'IngressNightmare',
  'CVE-2024-21626': 'runc Leaky Vessels',
  'CVE-2021-44228': 'Log4Shell',
  'CVE-2022-0185': 'Linux kernel fsconfig',
  'CVE-2025-24813': 'Apache Tomcat RCE',
  'CVE-2025-55182': 'React Server Components RCE',
  'CVE-2024-23897': 'Jenkins CLI',
  'CVE-2022-22965': 'Spring4Shell',
};

const SAMPLES = PRESET_CLUSTERS.slice(0, 4);

function fmt(n: number) {
  return n.toLocaleString('en-US');
}

function plural(n: number, one: string, many = `${one}s`) {
  return `${fmt(n)} ${n === 1 ? one : many}`;
}

function sentence(s: string) {
  return s ? s[0].toUpperCase() + s.slice(1).toLowerCase() : s;
}

function nodeById(id: string) {
  return STORY.nodes.find((n) => n.id === id)!;
}

function prefersReducedMotion() {
  return typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
}

function where(file: string, line: number) {
  if (file === 'k8s-builtin') return 'Kubernetes built-in role';
  return line > 0 ? `${file}:${line}` : file;
}

/* The real engine, started in this tab right after first paint. */

interface Engine {
  status: 'starting' | 'ready' | 'error';
  client: RelateWorkerClient | null;
}

interface Result {
  audit: AuditReport;
  ingestMs: number;
  label: string;
  files: number;
  inputs?: SourceFile[];
  preset?: string;
  sample: boolean;
}

function useEngine(onFirst: (r: Result) => void): Engine {
  const [engine, setEngine] = useState<Engine>({ status: 'starting', client: null });
  const first = useRef(onFirst);
  useEffect(() => {
    let client: RelateWorkerClient | null = null;
    let cancelled = false;
    const t = window.setTimeout(async () => {
      try {
        const { RelateWorkerClient } = await import('../worker/client.js');
        if (cancelled) return;
        client = new RelateWorkerClient();
        const preset = SAMPLES[0];
        const loaded = await client.loadPreset(preset.id);
        if (cancelled) return;
        setEngine({ status: 'ready', client });
        first.current({ audit: loaded.audit, ingestMs: loaded.ingestMs, label: preset.name, files: preset.inputs.length, preset: preset.id, sample: true });
      } catch {
        if (!cancelled) setEngine((e) => ({ ...e, status: 'error' }));
      }
    }, 50);
    return () => {
      cancelled = true;
      window.clearTimeout(t);
      client?.dispose();
    };
  }, []);
  return engine;
}

/* The tool: drop your config, get the paths and the fixes. */

type Mode = 'files' | 'kubectl' | 'paste';

const Report: React.FC<{ result: Result | null; engine: Engine; busy: boolean; onSample: () => void }> = ({ result, engine, busy, onSample }) => {
  if (!result) {
    return (
      <div className="report report-empty" aria-live="polite">
        <span className="dot" />
        {engine.status === 'error' ? 'This browser could not start the WebAssembly engine.' : 'Starting the engine in your browser…'}
      </div>
    );
  }
  const a = result.audit;
  const grade = computeRiskGrade(a);
  const path = a.paths[0];
  const plan = a.minimalCutPlan;
  const slug = slugifyClusterName(a.clusterName);

  const openWorkbench = () => {
    if (result.inputs) writeHandoff({ name: result.label, inputs: result.inputs });
    else if (result.preset) writeHandoff({ name: result.label, preset: result.preset });
    window.location.hash = '#/app';
  };

  return (
    <div className="report" data-busy={busy} aria-live="polite">
      <div className="report-head">
        <span className="small-print">
          {result.sample ? 'Sample cluster' : 'Your config'} · {result.label}
        </span>
        {!result.sample && (
          <button type="button" className="link small-print" onClick={onSample}>
            Back to the sample
          </button>
        )}
      </div>

      <div className="report-figures">
        <div>
          <span className={`num ${grade.grade === 'A' ? 'safe' : ''}`}>{grade.grade}</span>
          <small>{sentence(grade.label)}</small>
        </div>
        <div>
          <span className="num">{a.summary.tierZeroExposurePct}%</span>
          <small>Tier Zero exposure</small>
        </div>
        <div>
          <span className={`num ${a.summary.totalAttackPaths > 0 ? 'danger' : 'safe'}`}>{a.summary.totalAttackPaths}</span>
          <small>{a.summary.totalAttackPaths === 1 ? 'path' : 'paths'} to Tier Zero</small>
        </div>
      </div>

      <div className="report-actions">
        <button type="button" className="cta primary" onClick={openWorkbench}>
          Open in the workbench <ArrowRight size={15} />
        </button>
        <button
          type="button"
          className="cta"
          disabled={plan.length === 0}
          onClick={() => downloadTextFile(`shear-fix-${slug}.sh`, formatRemediationScript(a), 'text/x-shellscript;charset=utf-8')}
          title="A dry-run script that applies the changes above"
        >
          <Download size={14} />
          Fix script
        </button>
        <button
          type="button"
          className="cta"
          onClick={() => downloadTextFile(`shear-${slug}.sarif.json`, JSON.stringify(formatAuditAsSarif(a), null, 2), 'application/sarif+json')}
          title="For GitHub code scanning"
        >
          SARIF
        </button>
        <button type="button" className="cta" onClick={() => downloadTextFile(`shear-${slug}.md`, formatAuditAsMarkdown(a), 'text/markdown;charset=utf-8')}>
          Report
        </button>
      </div>

      {path ? (
        <div className="report-block">
          <h3>Shortest path, {plural(path.hops, 'step')}</h3>
          <ol className="report-chain">
            {path.nodes.map((n, i) => (
              <li key={`${n.id}-${i}`} data-tz={n.tierZero}>
                {i > 0 && <ArrowRight size={12} className="sep" aria-hidden="true" />}
                <span className="node">
                  <b>{n.id === 'entry:internet' ? 'Internet' : n.name}</b>
                  <small>{n.kind}</small>
                </span>
              </li>
            ))}
          </ol>
        </div>
      ) : (
        <p className="report-ok">No paths to Tier Zero were found in this model.</p>
      )}

      {plan.length > 0 && (
        <div className="report-block">
          <h3>
            Greedy plan · {plural(plan.length, 'change')} · {plan[plan.length - 1].pathsRemainingAfter} paths left in the model
          </h3>
          <ol className="report-fixes">
            {plan.slice(0, 3).map((s) => (
              <li key={s.cutId}>
                <span>{s.title.replace(/\s*\([^()]*->[^()]*\)\s*$/, '')}</span>
                <small className={s.sourceFile === 'k8s-builtin' ? '' : 'mono'}>{where(s.sourceFile, s.sourceLine)}</small>
              </li>
            ))}
          </ol>
          {plan.length > 3 && <p className="small-print">and {plural(plan.length - 3, 'more change')} in the workbench</p>}
        </div>
      )}

      <p className="small-print report-foot">
        {plural(a.summary.totalNodes, 'asset')} from {plural(result.files, 'file')}, read in {fmt(Math.round(result.ingestMs))} ms. Paths found in{' '}
        <span className="mono">{a.totalRelateMs.toFixed(1)} ms</span>, in this tab.
      </p>
    </div>
  );
};

const Tool: React.FC = () => {
  const [result, setResult] = useState<Result | null>(null);
  const [sample, setSample] = useState<Result | null>(null);
  const onFirst = useCallback((r: Result) => {
    setSample(r);
    setResult((cur) => cur ?? r);
  }, []);
  const engine = useEngine(onFirst);
  const [mode, setMode] = useState<Mode>('files');
  const [text, setText] = useState(EXAMPLE_YAML);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const [copied, setCopied] = useState(false);
  const fileRef = useRef<HTMLInputElement | null>(null);

  const runFiles = useCallback(
    async (inputs: SourceFile[], label: string) => {
      if (!engine.client || inputs.length === 0) return;
      setBusy(true);
      setError(null);
      try {
        const loaded = await engine.client.loadCustom(label, inputs);
        setResult({ audit: loaded.audit, ingestMs: loaded.ingestMs, label, files: inputs.length, inputs, sample: false });
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        setBusy(false);
      }
    },
    [engine.client]
  );

  const runPreset = useCallback(
    async (id: string) => {
      const p = SAMPLES.find((x) => x.id === id);
      if (!engine.client || !p) return;
      setBusy(true);
      setError(null);
      try {
        const loaded = await engine.client.loadPreset(id);
        setResult({ audit: loaded.audit, ingestMs: loaded.ingestMs, label: p.name, files: p.inputs.length, preset: id, sample: true });
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        setBusy(false);
      }
    },
    [engine.client]
  );

  const fromFiles = (files: SourceFile[]) => {
    if (!files.length) {
      setError('No YAML, JSON or Terraform files in that drop.');
      return;
    }
    void runFiles(files, files.length === 1 ? files[0].filename : `${files.length} files`);
  };

  const ready = engine.status === 'ready';

  return (
    <div className="tool">
      <div
        className="tool-in"
        data-dragging={dragging}
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          void readDrop(e.dataTransfer).then(fromFiles);
        }}
      >
        <div className="modes" role="tablist" aria-label="How to load your config">
          {(
            [
              ['files', 'Files or a folder', 'Files'],
              ['kubectl', 'From a live cluster', 'kubectl'],
              ['paste', 'Paste YAML', 'Paste'],
            ] as const
          ).map(([id, label, short]) => (
            <button key={id} type="button" role="tab" aria-selected={mode === id} onClick={() => setMode(id)}>
              <span className="long">{label}</span>
              <span className="short">{short}</span>
            </button>
          ))}
        </div>

        {mode === 'files' && (
          <button type="button" className="drop" onClick={() => fileRef.current?.click()} disabled={!ready || busy}>
            <Upload size={22} strokeWidth={1.75} />
            <b>{busy ? 'Finding paths…' : 'Drop your files or a whole folder'}</b>
            <span>Kubernetes YAML, Helm output, kubectl JSON, Terraform, AWS IAM policies</span>
            <span className="cta small">Choose files</span>
          </button>
        )}

        {mode === 'kubectl' && (
          <div className="kubectl">
            <p>Run this where you can read the cluster. It exports the objects that grant access, as JSON.</p>
            <div className="cmd">
              <code className="mono">{KUBECTL}</code>
              <button
                type="button"
                className="icon-btn"
                aria-label="Copy the command"
                onClick={async () => {
                  await copyToClipboard(KUBECTL);
                  setCopied(true);
                  setTimeout(() => setCopied(false), 1400);
                }}
              >
                {copied ? <Check size={15} /> : <Copy size={15} />}
              </button>
            </div>
            <button type="button" className="drop small" onClick={() => fileRef.current?.click()} disabled={!ready || busy}>
              <Upload size={18} strokeWidth={1.75} />
              <b>{busy ? 'Finding paths…' : 'Then drop cluster.json here'}</b>
            </button>
            <p className="small-print">
              Add <span className="mono">secret</span> to the list to also find paths through token secrets. The file never leaves your machine.
            </p>
          </div>
        )}

        {mode === 'paste' && (
          <div className="paste">
            <textarea aria-label="Kubernetes YAML" value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} />
            <button type="button" className="cta" onClick={() => void runFiles([{ filename: 'pasted.yaml', content: text }], 'Pasted YAML')} disabled={!ready || busy}>
              {busy ? 'Finding paths…' : 'Find the paths'}
            </button>
          </div>
        )}

        <input
          ref={fileRef}
          type="file"
          multiple
          accept=".yaml,.yml,.json,.tf,.tfvars"
          hidden
          onChange={(e) => {
            void readList(e.target.files).then(fromFiles);
            e.target.value = '';
          }}
        />

        {error && <p className="tool-error">{error}</p>}

        <div className="samples">
          <span className="small-print">Or try a sample:</span>
          {SAMPLES.map((p) => (
            <button
              key={p.id}
              type="button"
              className="chip"
              aria-pressed={result?.preset === p.id}
              onClick={() => (p.id === sample?.preset && sample ? setResult(sample) : void runPreset(p.id))}
              disabled={!ready || busy}
            >
              {p.name}
            </button>
          ))}
        </div>
        <p className="small-print tool-note">Runs in this tab with Relate compiled to WebAssembly. Nothing is uploaded.</p>
      </div>

      <Report result={result} engine={engine} busy={busy} onSample={() => sample && setResult(sample)} />
    </div>
  );
};

/* Why paths: the scanner vs attacker story. */

type Stage = 0 | 1 | 2 | 3;
const STAGES = ['The path', 'The obvious fix', 'The plan', 'Zero'] as const;
const STAGES_SHORT = ['Path', 'Fix', 'Plan', 'Zero'] as const;
const STAGE_MS = [5200, 5600, 6400, 4800];
const PLAN_TICK = 1300;
const PLAN_LEN = STORY.plan.length;

function useStory(ref: React.RefObject<HTMLElement | null>) {
  const [stage, setStage] = useState<Stage>(0);
  const [k, setK] = useState(0);
  const [auto, setAuto] = useState(() => !prefersReducedMotion());
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const io = new IntersectionObserver(([e]) => setVisible(e.isIntersecting), { threshold: 0.3 });
    io.observe(el);
    return () => io.disconnect();
  }, [ref]);

  useEffect(() => {
    if (stage === 2) {
      setK(0);
      const ticks = STORY.plan.map((_, i) => setTimeout(() => setK(i + 1), 700 + i * PLAN_TICK));
      return () => ticks.forEach(clearTimeout);
    }
    setK(stage === 3 ? PLAN_LEN : 0);
  }, [stage]);

  useEffect(() => {
    if (!auto || !visible) return;
    const t = setTimeout(() => setStage((s) => ((s + 1) % 4) as Stage), STAGE_MS[stage]);
    return () => clearTimeout(t);
  }, [auto, visible, stage]);

  const pick = (s: Stage) => {
    setAuto(false);
    setStage(s);
  };
  return { stage, k, auto, setAuto, pick, running: auto && visible };
}

const Wall: React.FC<{ stage: Stage }> = ({ stage }) => {
  const rows = useMemo(() => Array.from({ length: 26 }, (_, i) => 52 + ((i * 37) % 45)), []);
  const lit = stage === 2 ? FUNNEL.reachable : stage === 3 ? FUNNEL.proven : 0;
  return (
    <div className="wall" data-filtered={lit > 0} aria-hidden="true">
      {rows.map((w, i) => (
        <span key={i} style={{ width: `${w}%` }} data-lit={i === 6 && lit >= 1 ? 'proven' : i === 13 && lit >= 2 ? 'reach' : undefined} />
      ))}
    </div>
  );
};

const Chain: React.FC<{ ids: string[]; newIds?: string[]; tone: 'danger' | 'warn' }> = ({ ids, newIds = [], tone }) => (
  <ol className="chain" data-tone={tone}>
    {ids.map((id, i) => {
      const n = nodeById(id);
      return (
        <li key={`${id}-${i}`} data-new={newIds.includes(id)} data-tz={n.tz} style={{ ['--i' as string]: i } as React.CSSProperties}>
          {i > 0 && <span className="hop" />}
          <span className="card">
            <b>{n.name}</b>
            <small>{n.kind}</small>
          </span>
        </li>
      );
    })}
  </ol>
);

const AttackerColumn: React.FC<{ stage: Stage; k: number }> = ({ stage, k }) => {
  const story = STORY.story;
  if (stage === 0) {
    return (
      <>
        <div className="col-head">
          <span>What an attacker can do</span>
          <span className="num big danger">
            {story.hops} <small>steps</small>
          </span>
        </div>
        <Chain ids={story.nodes} tone="danger" />
        <p className="col-foot">
          One of {STORY.baseline.paths} paths to Tier Zero in the sample cluster, from the open internet to {story.target}.
        </p>
      </>
    );
  }
  if (stage === 1) {
    return (
      <>
        <div className="col-head">
          <span>After the obvious fix</span>
          <span className="num big warn">
            {STORY.decoy.pathsAfter} <small>paths left</small>
          </span>
        </div>
        <Chain ids={STORY.decoy.detourNodes} newIds={STORY.decoy.newNodes} tone="warn" />
        <p className="col-foot">
          Turning off the token mount on edge-gateway closes nothing. {STORY.decoy.detourCount} paths reroute through a leftover token secret.
        </p>
      </>
    );
  }
  const left = stage === 3 ? STORY.plan[PLAN_LEN - 1].pathsAfter : k > 0 ? STORY.plan[k - 1].pathsAfter : STORY.baseline.paths;
  return (
    <>
      <div className="col-head">
        <span>{stage === 3 ? `After ${plural(PLAN_LEN, 'change')}` : 'Shear’s plan'}</span>
        <span className={`num big ${stage === 3 ? 'safe' : ''}`}>
          {left} <small>paths left</small>
        </span>
      </div>
      <ol className="plan">
        {STORY.plan.map((p, i) => {
          const done = i < k;
          return (
            <li key={p.cutId} data-done={done}>
              <span className="tick">{done ? <Check size={12} strokeWidth={3} /> : i + 1}</span>
              <span className="what">
                {p.title}
                <small className="mono">{p.file}</small>
              </span>
              <span className="after num">{done ? `${p.exposureAfter}%` : ''}</span>
            </li>
          );
        })}
      </ol>
      <p className="col-foot">
        {stage === 3
          ? 'The sample shows the remaining paths after replaying the greedy plan.'
          : 'The planner rechecks reachability after each change.'}
      </p>
    </>
  );
};

const Story: React.FC = () => {
  const stageRef = useRef<HTMLDivElement | null>(null);
  const { stage, k, auto, setAuto, pick, running } = useStory(stageRef);
  const exposure =
    stage === 0 ? STORY.baseline.exposure : stage === 1 ? STORY.decoy.exposureAfter : stage === 3 ? STORY.plan[PLAN_LEN - 1].exposureAfter : k > 0 ? STORY.plan[k - 1].exposureAfter : STORY.baseline.exposure;
  const grade =
    stage === 0
      ? STORY.baseline.grade
      : stage === 1
        ? STORY.decoy.grade
        : stage === 3
          ? STORY.plan[PLAN_LEN - 1].grade
          : k > 0
            ? STORY.plan[k - 1].grade
            : STORY.baseline.grade;
  const shown = useAnimatedNumber(exposure, 900);
  const scannerCount = stage === 2 ? FUNNEL.reachable : stage === 3 ? FUNNEL.proven : FUNNEL.raw;

  return (
    <section className="section" id="why">
      <div className="wrap">
        <div className="section-head">
          <h2 className="h2">Scanners count findings. Attackers follow paths.</h2>
          <p className="lede">Compare two separate examples. The F6b benchmark tracks package findings. The sample cluster shows how a change can leave another route open.</p>
        </div>
      </div>
      <div className="wrap" ref={stageRef}>
        <div className="timeline">
          <div className="stops" role="tablist" aria-label="Story">
            {STAGES.map((label, i) => (
              <button key={label} type="button" role="tab" aria-selected={stage === i} data-past={i < stage} onClick={() => pick(i as Stage)}>
                <span className="bar">
                  <i
                    key={`${stage}-${running}`}
                    style={stage === i && running ? ({ animationDuration: `${STAGE_MS[i]}ms` } as React.CSSProperties) : undefined}
                    data-run={stage === i && running}
                  />
                </span>
                <span className="long">{label}</span>
                <span className="short">{STAGES_SHORT[i]}</span>
              </button>
            ))}
            <button type="button" className="playpause" onClick={() => setAuto(!auto)} aria-label={auto ? 'Pause the story' : 'Play the story'}>
              {auto ? <span className="pause" /> : <Play size={12} fill="currentColor" />}
            </button>
          </div>
          <div className="readout">
            <span className="small-print">Tier Zero exposure</span>
            <span className={`num exposure ${exposure === 0 ? 'safe' : ''}`}>
              {shown.toFixed(1)}
              <small>%</small>
            </span>
            <span className={`grade num ${grade === 'A' ? 'safe' : ''}`} key={grade}>
              {grade}
            </span>
          </div>
        </div>

        <div className="split" data-stage={stage}>
          <div className="col scanner" aria-label="What a scanner reports">
            <div className="col-head">
              <span>{stage >= 2 ? 'F6b · Mixed workload model' : 'F6b · Grype matches'}</span>
              <span className="num big">{fmt(scannerCount)}</span>
            </div>
            <Wall stage={stage} />
            <p className="col-foot">
              {stage >= 2
                ? `${FUNNEL.reachable} package findings across ${F6.coverageDenominators.totalWorkloads} workloads. The sole call-graph finding came from the synthetic reference. Only ${F6.coverageDenominators.mappedSourceWorkloads} workloads had source mappings.`
                : `Grype scanned ${FUNNEL.images} real images offline. Shear’s model adds a synthetic reference workload.`}
            </p>
          </div>
          <div className="col attacker" aria-label="What an attacker can do" aria-live="polite">
            <AttackerColumn stage={stage} k={k} />
          </div>
        </div>
      </div>
    </section>
  );
};

/* How, zero-days, proof, where, close. */

const How: React.FC = () => (
  <section className="section" id="how">
    <div className="wrap">
      <div className="section-head">
        <h2 className="h2">One graph of who can reach what.</h2>
        <p className="lede">
          The {STORY.nodes.length} assets on the sample cluster’s {STORY.baseline.paths} paths, from the internet on the left to the crown jewels on the right.
        </p>
      </div>
      <figure className="product">
        <div className="product-scroll">
          <StoryGraph phase={{ kind: 'path' }} />
        </div>
        <figcaption className="small-print">
          <span className="swipe">Swipe to see the whole graph. </span>
          {STORY.source}, audited by the Shear CLI. The red line is the {STORY.story.hops}-step path from the story above.
        </figcaption>
      </figure>

      <ol className="steps">
        <li>
          <span className="step-n num">1</span>
          <h3>Map</h3>
          <p>Reads what you already have and joins it into one graph.</p>
          <div className="chips static">
            {['Kubernetes YAML', 'Helm', 'Terraform', 'AWS IAM', 'GCP', 'Azure', 'Okta', 'Entra ID', 'GitHub Actions', 'Argo CD', 'Istio', 'Cilium', 'SBOMs'].map((c) => (
              <span key={c}>{c}</span>
            ))}
          </div>
        </li>
        <li>
          <span className="step-n num">2</span>
          <h3>Test</h3>
          <p>Tries each candidate fix inside a transaction, re-runs every path, then rolls back. A fix that only reroutes the attacker fails.</p>
          <div className="mini">
            <span>Token mount off</span>
            <span className="num">
              {STORY.baseline.paths} <ArrowRight size={13} /> {STORY.decoy.pathsAfter}
            </span>
            <span className="warn-text">{plural(STORY.decoy.detourCount, 'detour')}</span>
          </div>
        </li>
        <li>
          <span className="step-n num">3</span>
          <h3>Cut</h3>
          <p>The greedy planner picks one change at a time and reports the paths left after each step.</p>
          <div className="mini mono">
            {STORY.plan.map((p) => (
              <span key={p.cutId}>{p.file}</span>
            ))}
          </div>
        </li>
      </ol>
    </div>
  </section>
);

const ZeroDays: React.FC = () => (
  <section className="section" id="zero-days">
    <div className="wrap">
      <div className="section-head">
        <h2 className="h2">
          Historical model reported zero exposure in {ZD.solvedToZeroCount} of {ZD.totalScenarios} simulated cases.
        </h2>
        <p className="lede">
          Archived Suite 14 records modeled exposure after configuration changes. Scanner remediation outcomes are unavailable.
        </p>
      </div>
      <div className="zd" role="table" aria-label="Unpatched zero-day scenarios">
        <div className="zd-row zd-head" role="row">
          <span role="columnheader">Vulnerability</span>
          <span role="columnheader">Shear</span>
          <span role="columnheader">Scanner remediation</span>
        </div>
        {ZD.scenarios.map((r) => (
          <div key={r.id} className="zd-row" role="row">
            <span role="cell" className="zd-name">
              <b>{CVE_NAMES[r.cveId] ?? r.cveId}</b>
              <small>
                <span className="mono">
                  {r.cveId} · CVSS {r.cvss}
                </span>
                {r.hasDiamondDetour ? ' · with a detour' : ''}
              </small>
            </span>
            <span role="cell" className={r.solvedToZero ? 'zd-yes' : 'zd-no'}>
              {r.solvedToZero && <Check size={14} strokeWidth={3} />}
              <span>
                {r.solvedToZero ? 'Closed' : `${r.residualExposurePct}% left`} after {plural(r.virtualPatchSteps, 'change')}
                <small className="mono">{r.elapsedMs.toFixed(1)} ms</small>
              </span>
            </span>
            <span role="cell" className="zd-no">
              Unavailable
            </span>
          </div>
        ))}
        <div className="zd-row zd-total" role="row">
          <span role="cell">Closed to zero</span>
          <span role="cell" className="num safe">
            {ZD.solvedToZeroCount} of {ZD.totalScenarios}
          </span>
          <span role="cell" className="num">
            Unavailable
          </span>
        </div>
      </div>
      <p className="small-print source">
        Archived source is benchmarks/results/v2-latest.json, suite 14.
      </p>
    </div>
  </section>
);

// Every figure below comes from benchmarks/results/complete-audit/headline-claims.json, which is generated from
// the evaluation evidence and checked against it by `npm run test:audit`.
const claim = (id: string): string => HEADLINE_CLAIMS.claims.find((c) => c.id === id)?.display ?? '—';
const PROOF_POINTS = [
  { value: () => claim('pool-precision'), label: 'Precision on third-party Kubernetes manifests',
    detail: () => `${claim('pool-fp')} on ${claim('pool-n').replace(' distinct', '')} distinct inputs. Accuracy ${claim('pool-accuracy')}, practically equivalent to Trivy's security profile (TOST, ±5 pp).` },
  { value: () => claim('math-instances'), label: 'Instances checked against independent oracles',
    detail: () => `Dominators, min-cut, certified optimal cuts, margins and sequencing, with 0 disagreements. Exhaustive over all ${claim('dominator-exhaustive')} four-vertex digraphs.` },
  { value: () => claim('repair-subsets'), label: 'Edit subsets enumerated to verify repair optimality',
    detail: () => `${claim('repair-contracts')} contracts, plus ${claim('k8s-apiserver')} authorization decisions matched against a real Kubernetes API server.` },
  { value: () => claim('native-wasm-tiers'), label: 'Native and browser runtimes agree',
    detail: () => `Identical Relate result sets on every applicable check, and ${claim('native-wasm-random')} on random graphs.` },
] as const;

const Proof: React.FC = () => (
  <section className="section" id="proof">
    <div className="wrap proof">
      <div className="section-head">
        <h2 className="h2">Verified, not asserted</h2>
        <p className="lede">Every number is recomputed from preserved observations and bound to its evidence by an automated test.</p>
      </div>
      <div className="proof-grid">
        {PROOF_POINTS.map((p) => (
          <div className="proof-point" key={p.label}>
            <div className="proof-value">{p.value()}</div>
            <div className="proof-label">{p.label}</div>
            <p className="small-print">{p.detail()}</p>
          </div>
        ))}
      </div>
      <a className="more" href={`${REPO}/blob/main/docs/benchmarks.md`}>
        Methodology, sensitivity analyses and limitations <ArrowRight size={14} />
      </a>
    </div>
  </section>
);

const CLIENTS = [
  {
    id: 'claude',
    name: 'Claude Code',
    how: 'Run once in a terminal',
    cmd: 'claude mcp add --scope user shear -- npx -y shear-cli mcp',
    note: 'Adds Shear to Claude Code for every project. On Windows, put cmd /c before npx.',
  },
  {
    id: 'cursor',
    name: 'Cursor',
    how: 'Add under mcpServers in ~/.cursor/mcp.json',
    cmd: '"shear": { "command": "npx", "args": ["-y", "shear-cli", "mcp"] }',
    note: 'Cursor picks it up in every project after a restart.',
  },
  {
    id: 'codex',
    name: 'Codex',
    how: 'Run once in a terminal',
    cmd: 'codex mcp add shear -- npx -y shear-cli mcp',
    note: 'Adds Shear to Codex for every project.',
  },
] as const;

const ASKS = [
  { q: 'Is this manifest safe to commit?', tool: 'audit_inline_yaml' },
  { q: 'Does this pull request open a new path to cluster-admin?', tool: 'check_manifest_diff' },
  { q: 'Suggest changes and show which paths remain.', tool: 'generate_remediation_plan' },
  { q: 'What could an attacker reach from this pod?', tool: 'blast_radius' },
  { q: 'There is no patch for this CVE yet. What can we change?', tool: 'simulate_zero_day_virtual_patch' },
];

const CopyLine: React.FC<{ cmd: string }> = ({ cmd }) => {
  const [done, setDone] = useState(false);
  return (
    <div className="cmd">
      <code className="mono">{cmd}</code>
      <button
        type="button"
        className="icon-btn"
        aria-label="Copy"
        onClick={async () => {
          await copyToClipboard(cmd);
          setDone(true);
          setTimeout(() => setDone(false), 1400);
        }}
      >
        {done ? <Check size={15} /> : <Copy size={15} />}
      </button>
    </div>
  );
};

const Agents: React.FC = () => {
  const [client, setClient] = useState<(typeof CLIENTS)[number]['id']>('claude');
  const current = CLIENTS.find((c) => c.id === client)!;
  return (
    <section className="section" id="agents">
      <div className="wrap">
        <div className="section-head">
          <h2 className="h2">Your coding agent can run it too.</h2>
          <p className="lede">Shear exposes 32 MCP tools. Compare a proposed YAML change, review alternatives and replay a receipt from your editor.</p>
        </div>
        <div className="agents">
          <div className="agent-setup">
            <div className="modes" role="tablist" aria-label="Agent">
              {CLIENTS.map((c) => (
                <button key={c.id} type="button" role="tab" aria-selected={client === c.id} onClick={() => setClient(c.id)}>
                  {c.name}
                </button>
              ))}
            </div>
            <div className="setup-one">
              <span>{current.how}</span>
              <CopyLine cmd={current.cmd} />
            </div>
            <p className="small-print">
              {current.note} Needs Node.js 20 or later. To work on a saved cluster, add its <span className="mono">.rl</span> file after <span className="mono">mcp</span>.
            </p>
          </div>
          <ul className="asks" aria-label="What you can ask">
            {ASKS.map((x) => (
              <li key={x.tool}>
                <span className="q">{x.q}</span>
                <span className="mono t">{x.tool}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </section>
  );
};

const RUNS = [
  { where: 'On every pull request', cmd: 'shear diff base.yaml head.yaml --fail-on-new', what: 'Fails the PR that opens a new path to Tier Zero, with exit code 1.' },
  { where: 'As a scorecard', cmd: 'shear summary cluster.rl --format json', what: 'Grade, exposure and top fixes as JSON, for dashboards and scripts.' },
  { where: 'In one file', cmd: 'shear scan ./k8s --out cluster.rl', what: 'A portable graph you can query with Cypher. No database server.' },
];

const Runs: React.FC = () => (
  <section className="section" id="runs">
    <div className="wrap">
      <div className="section-head">
        <h2 className="h2">And in your pipeline.</h2>
        <p className="lede">The same engine as a CLI. Run any command with <span className="mono" style={{ whiteSpace: 'nowrap' }}>npx shear-cli</span>, or install it once with <span className="mono" style={{ whiteSpace: 'nowrap' }}>npm i -g shear-cli</span>.</p>
      </div>
      <ul className="runs">
        {RUNS.map((r) => (
          <li key={r.where}>
            <h3>{r.where}</h3>
            <p>{r.what}</p>
            <code className="mono">{r.cmd}</code>
          </li>
        ))}
      </ul>
    </div>
  </section>
);

const Close: React.FC = () => (
  <section className="section close">
    <div className="wrap">
      <h2 className="h2">Watch the sample cluster change.</h2>
      <p className="lede">
        The guided demo walks the sample cluster from {STORY.baseline.paths} paths to zero in {plural(PLAN_LEN, 'change')}, in about a minute.
      </p>
      <div className="actions">
        <a className="cta primary" href={DEMO}>
          <Play size={14} fill="currentColor" />
          Run the guided demo
        </a>
        <a className="cta" href={REPO}>
          <Github size={16} />
          View on GitHub
        </a>
      </div>
    </div>
    <footer className="wrap site-foot">
      <span className="brand-line">
        <BrandMonogram size={18} /> Shear
      </span>
      <span>MIT licensed. Built on Relate by Neo4j.</span>
      <a href={`${REPO}#setup-and-run`}>Setup</a>
      <a href={`${REPO}/blob/main/AGENTS.md`}>CLI and MCP</a>
    </footer>
  </section>
);

/* Page. */

export const Landing: React.FC = () => {
  const [theme, toggleTheme] = useTheme();
  const [scrolled, setScrolled] = useState(false);
  useEffect(() => {
    const on = () => setScrolled(window.scrollY > 8);
    on();
    window.addEventListener('scroll', on, { passive: true });
    return () => window.removeEventListener('scroll', on);
  }, []);
  useEffect(() => {
    document.title = 'Shear · Trace access and test changes in your cluster';
  }, []);

  return (
    <div className="site">
      <nav className="site-nav" data-scrolled={scrolled} aria-label="Main">
        <div className="wrap">
          <a className="brand" href="./" aria-label="Shear home">
            <BrandMonogram size={24} />
            <span className="brand-word">Shear</span>
          </a>
          <div className="end">
            <a className="icon-btn" href={REPO} aria-label="Shear on GitHub">
              <Github size={17} />
            </a>
            <button type="button" className="icon-btn" onClick={toggleTheme} aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}>
              {theme === 'dark' ? <Sun size={16} /> : <Moon size={16} />}
            </button>
            <a className="cta small primary repair-link" href="#/repair">RBAC repair</a>
            <a className="cta small" href={DEMO}>
              <Play size={12} fill="currentColor" />
              Guided demo
            </a>
          </div>
        </div>
      </nav>
      <main>
        <header className="hero">
          <div className="wrap hero-copy">
            <h1 className="display hero-title">Trace access and test changes in your cluster.</h1>
            <p className="lede">Drop Kubernetes, Terraform or IAM files to model who can reach sensitive resources. Review proposed changes and see which paths remain.</p>
          </div>
          <div className="wrap">
            <aside className="repair-invite" aria-labelledby="repair-heading">
              <div>
                <h2 id="repair-heading">Keep required access when you change RBAC.</h2>
                <p>Edit YAML and a JSON contract locally. Compare the candidate diff, see which edits appear in every
                  minimum-cost solution and replay the certificate against your requirements. Nothing is deployed.</p>
              </div>
              <a className="cta primary" href="#/repair">Open protected repair <ArrowRight size={15} aria-hidden="true" /></a>
            </aside>
            <Tool />
          </div>
        </header>
        <Story />
        <How />
        <ZeroDays />
        <Proof />
        <Agents />
        <Runs />
        <Close />
      </main>
    </div>
  );
};
