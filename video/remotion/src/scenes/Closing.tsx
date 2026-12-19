import React from 'react';
import { getInputProps } from 'remotion';
import { Abs, Corner, Headline, Icon, In, Label, Mark, Scene, Source, ToolBadge, useF } from '../components';
import { C, display, fmt, mono, p, sans } from '../theme';
import { Title } from './Bench';
import n from '../data/numbers.json';

const TEMPO = 1.3;

// ---------------------------------------------------------------- what it is
const STACK: [string, string][] = [
  ['kubernetes', 'Kubernetes'],
  ['aws', 'AWS'],
  ['gcp', 'Google Cloud'],
  ['azure', 'Azure'],
  ['okta', 'Okta'],
  ['github', 'GitHub'],
  ['terraform', 'Terraform'],
  ['istio', 'Istio'],
  ['cilium', 'Cilium'],
  ['argo', 'Argo CD'],
];
export const Intro: React.FC = () => {
  const f = useF();
  return (
    <Scene>
      <Abs x={120} y={200} w={1680}>
        <In at={0}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 22, marginBottom: 44 }}>
            <Mark size={64} />
            <span style={{ fontFamily: display, fontWeight: 700, fontSize: 64, color: C.ink, letterSpacing: '-0.045em' }}>Shear</span>
          </div>
        </In>
        <In at={14}>
          <Headline size={84}>Finds every way an attacker gets in,</Headline>
        </In>
        <In at={30}>
          <Headline size={84}>and the fewest changes that close them all.</Headline>
        </In>
        <In at={70}>
          <Label size={30} color={C.ink2} style={{ marginTop: 34 }}>
            Runs on your laptop. Nothing is uploaded. No servers to run.
          </Label>
        </In>
      </Abs>
      <Abs x={120} y={690} w={1680} style={{ display: 'flex', gap: 64 }}>
        {STACK.map(([k, name], i) => {
          const a = p(f, 96 + i * 4, 20);
          return (
            <div key={k} style={{ opacity: a, transform: `translateY(${(1 - a) * 10}px)`, display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 12 }}>
              <Icon name={k} size={52} />
              <span style={{ fontFamily: sans, fontSize: 17, color: C.muted }}>{name}</span>
            </div>
          );
        })}
      </Abs>
    </Scene>
  );
};

// ---------------------------------------------------------------- two kinds of tools
type Mk = 'yes' | 'no' | 'partly';
const ROWS: { q: string; marks: [Mk, Mk, Mk] }[] = [
  { q: 'Shows every way an attacker gets in', marks: ['yes', 'partly', 'yes'] },
  { q: 'Finds the fewest changes that close them', marks: ['partly', 'no', 'yes'] },
  { q: 'Blocks attacks that have no patch yet', marks: ['no', 'no', 'yes'] },
  { q: 'Runs on your laptop, nothing uploaded', marks: ['no', 'yes', 'yes'] },
];
const COLS = [
  { name: 'Security graph platforms', tools: ['wiz', 'bloodhound', 'kubehound'] },
  { name: 'Scanners', tools: ['trivy', 'kubescape', 'grype'] },
  { name: 'Shear', tools: [] as string[] },
];

const Tick: React.FC<{ m: Mk; shear: boolean; t: number }> = ({ m, shear, t }) => {
  const col = shear ? C.accent : C.ink2;
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 14, opacity: t, transform: `scale(${0.85 + 0.15 * t})`, transformOrigin: 'left center' }}>
      <svg width={40} height={40} viewBox="0 0 40 40">
        {m === 'yes' && (
          <>
            <circle cx={20} cy={20} r={18} fill={shear ? C.accent : 'none'} stroke={col} strokeWidth={2} />
            <path d="M12 20.5 L18 26 L28 14" fill="none" stroke={shear ? C.canvas : col} strokeWidth={3} strokeLinecap="round" strokeLinejoin="round" />
          </>
        )}
        {m === 'no' && (
          <>
            <circle cx={20} cy={20} r={18} fill="none" stroke={C.strong} strokeWidth={2} />
            <path d="M14 20 L26 20" stroke={C.muted} strokeWidth={3} strokeLinecap="round" />
          </>
        )}
        {m === 'partly' && (
          <>
            <circle cx={20} cy={20} r={18} fill="none" stroke={C.ink2} strokeWidth={2} />
            <path d="M20 2 A18 18 0 0 1 20 38 Z" fill={C.ink2} />
          </>
        )}
      </svg>
      <span style={{ fontFamily: sans, fontSize: 23, color: m === 'no' ? C.muted : shear ? C.ink : C.ink2 }}>{m === 'yes' ? 'Yes' : m === 'no' ? 'No' : 'Partly'}</span>
    </div>
  );
};

export const Position: React.FC = () => {
  const f = useF();
  const X = [820, 1150, 1500];
  const W = 300;
  const Y0 = 470;
  const RH = 104;
  const panelTop = 350;
  return (
    <Scene tempo={TEMPO}>
      <Corner />
      <Title
        title="Today you pick one kind of tool. Shear is both."
        note="Graph platforms see attack paths but need servers or your data in their cloud. Scanners run locally but check one file at a time."
      />
      <div
        style={{
          position: 'absolute',
          left: X[2] - 28,
          top: panelTop,
          width: W + 28,
          height: Y0 + RH * ROWS.length - panelTop + 8,
          background: C.surface,
          borderRadius: 14,
          borderTop: `3px solid ${C.accent}`,
          opacity: p(f, 20, 24),
        }}
      />
      {COLS.map((c, i) => (
        <Abs key={c.name} x={X[i]} y={376} w={W}>
          <In at={16 + i * 6}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, height: 40 }}>
              {i === 2 ? <Mark size={40} /> : c.tools.map((t) => <ToolBadge key={t} tool={t} size={30} />)}
              {i === 2 && <span style={{ fontFamily: display, fontWeight: 700, fontSize: 38, color: C.ink, letterSpacing: '-0.03em', marginLeft: 6 }}>Shear</span>}
            </div>
            {i < 2 && <div style={{ fontFamily: display, fontWeight: 600, fontSize: 23, color: C.ink, marginTop: 8 }}>{c.name}</div>}
          </In>
        </Abs>
      ))}
      {ROWS.map((r, k) => (
        <React.Fragment key={r.q}>
          <div style={{ position: 'absolute', left: 120, top: Y0 + k * RH, width: 1680, height: 1, background: C.hairline, opacity: p(f, 40 + k * 18, 20) }} />
          <Abs x={120} y={Y0 + k * RH + 34} w={660}>
            <In at={40 + k * 18} dy={10}>
              <span style={{ fontFamily: display, fontWeight: 600, fontSize: 30, color: C.ink, letterSpacing: '-0.02em' }}>{r.q}</span>
            </In>
          </Abs>
          {r.marks.map((m, i) => (
            <Abs key={i} x={X[i]} y={Y0 + k * RH + 32} w={W}>
              <Tick m={m} shear={i === 2} t={p(f, 50 + k * 18 + i * 6, 16)} />
            </Abs>
          ))}
        </React.Fragment>
      ))}
      <Source>Capability matrix in docs/benchmarks.md · Partly: Kubescape follows some multi-step paths, BloodHound lists choke points only</Source>
    </Scene>
  );
};

// ---------------------------------------------------------------- scale
const GC = 40;
const GR = 25;
const CELL = 16;
const GAP = 5;
const hash = (i: number) => {
  let x = (i + 1) * 2654435761;
  x ^= x >>> 15;
  x = Math.imul(x, 2246822519);
  x ^= x >>> 13;
  return (x >>> 0) / 4294967296;
};

export const Scale: React.FC = () => {
  const f = useF();
  const s = n.scale;
  const order = Array.from({ length: s.clusters }, (_, i) => i).sort((a, b) => hash(a) - hash(b));
  const rank = new Map(order.map((v, i) => [v, i]));
  const redIn = p(f, 40, 50, 'inOut');
  const cut = p(f, 120, 50, 'inOut');
  const redNow = Math.round(s.clustersBefore * redIn * (1 - cut));
  const GX = 120;
  const GY = 400;
  return (
    <Scene tempo={TEMPO}>
      <Corner />
      <Title
        title={`${fmt(s.clusters)} clusters fit in one ${fmt(s.fedKb)} KB file.`}
        note={`A modelled federation of ${fmt(s.assets / 1e6)} million assets, folded into a file you can keep in git. Each square below is one cluster.`}
      />
      <svg width={1920} height={1080} style={{ position: 'absolute', inset: 0 }}>
        {Array.from({ length: s.clusters }).map((_, i) => {
          const c = i % GC;
          const r = Math.floor(i / GC);
          const rk = rank.get(i)!;
          const isRed = rk < s.clustersBefore;
          const on = isRed && redIn > rk / s.clustersBefore;
          const swept = cut > c / GC;
          const fill = on && !swept ? C.danger : on && swept ? '#1E3A2F' : C.elevated;
          return <rect key={i} x={GX + c * (CELL + GAP)} y={GY + r * (CELL + GAP)} width={CELL} height={CELL} rx={3} fill={fill} opacity={p(f, (c + r) * 0.4, 12)} />;
        })}
      </svg>
      <Abs x={GX} y={GY + GR * (CELL + GAP) + 14} w={GC * (CELL + GAP)}>
        <Label size={24} color={C.ink}>
          <span style={{ fontFamily: display, fontWeight: 700, fontSize: 34, fontVariantNumeric: 'tabular-nums' }}>{fmt(redNow)}</span>{' '}
          {f < 120 ? 'clusters an attacker could take over' : `left after ${s.fedCuts} changes`}
        </Label>
      </Abs>
      <Abs x={1140} y={400} w={660}>
        {[
          { at: 30, big: `${fmt(s.fedNativeMs, 1)} ms`, small: `to search all ${fmt(s.clusters)} clusters` },
          { at: 46, big: `${fmt(s.fedWasmMs, 1)} ms`, small: 'the same search, inside a browser tab' },
          { at: 130, big: `${s.fedCuts} changes`, small: `secure all ${fmt(s.clustersBefore)} exposed clusters` },
        ].map((r) => (
          <In key={r.big} at={r.at}>
            <div style={{ borderTop: `1px solid ${C.hairline}`, padding: '22px 0 26px' }}>
              <div style={{ fontFamily: display, fontWeight: 700, fontSize: 68, color: C.ink, letterSpacing: '-0.045em', lineHeight: 1, fontVariantNumeric: 'tabular-nums' }}>{r.big}</div>
              <Label size={24} style={{ marginTop: 10 }} color={C.ink2}>
                {r.small}
              </Label>
            </div>
          </In>
        ))}
      </Abs>
      <Source>Source: benchmarks/results/v3-latest.json, suite 22c</Source>
    </Scene>
  );
};

// ---------------------------------------------------------------- end card
const LOGOS = ['kubernetes', 'aws', 'gcp', 'azure', 'okta', 'github', 'terraform', 'istio', 'cilium', 'argo', 'mcp'];
export const End: React.FC = () => {
  const f = useF();
  // Deck mode: the same end card laid out as a wide README banner (1920x760).
  const deck = Boolean(getInputProps().deck);
  const Y = deck ? { top: 110, label: 572, logos: 628 } : { top: 220, label: 852, logos: 910 };
  return (
    <Scene fadeOut={1} tempo={TEMPO}>
      <Abs x={0} y={Y.top} w={1920} style={{ display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
        <In at={0} dy={14}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 30 }}>
            <Mark size={128} />
            <span style={{ fontFamily: display, fontWeight: 700, fontSize: 140, color: C.ink, letterSpacing: '-0.05em', lineHeight: 1 }}>Shear</span>
          </div>
        </In>
        <In at={16}>
          <Headline size={56} style={{ marginTop: 48, textAlign: 'center' }}>
            Every path to takeover. Closed with the fewest changes.
          </Headline>
        </In>
        <In at={34}>
          <div style={{ marginTop: 56, display: 'flex', gap: 20, alignItems: 'center' }}>
            <span style={{ fontFamily: mono, fontSize: 34, color: C.ink }}>iancuuandrei.github.io/Shear</span>
            <span style={{ width: 1, height: 34, background: C.strong }} />
            <span style={{ fontFamily: mono, fontSize: 30, color: C.ink, background: C.surface, border: `1px solid ${C.strong}`, borderRadius: 10, padding: '8px 18px' }}>npx -y shear-cli mcp</span>
          </div>
        </In>
        <In at={42}>
          <div style={{ marginTop: 16, fontFamily: mono, fontSize: 22, color: C.muted }}>github.com/iancuuandrei/Shear · open source, MIT</div>
        </In>
      </Abs>
      <Abs x={0} y={Y.label} w={1920} style={{ display: 'flex', justifyContent: 'center' }}>
        <In at={48} dy={6}>
          <Label size={19}>The same graph also covers identity, Terraform, CI/CD, service mesh, CVE reachability and history</Label>
        </In>
      </Abs>
      <Abs x={0} y={Y.logos} w={1920} style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', gap: 34 }}>
        <In at={52} dy={8}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 14, paddingRight: 34, borderRight: `1px solid ${C.strong}` }}>
            <Icon name="relate" size={34} />
            <span style={{ fontFamily: sans, fontWeight: 600, fontSize: 22, color: C.ink }}>Built on Relate by Neo4j</span>
          </div>
        </In>
        {LOGOS.map((k, i) => (
          <div key={k} style={{ opacity: p(f, 58 + i * 2, 14), transform: `translateY(${(1 - p(f, 58 + i * 2, 14)) * 8}px)` }}>
            <Icon name={k} size={36} />
          </div>
        ))}
      </Abs>
    </Scene>
  );
};
