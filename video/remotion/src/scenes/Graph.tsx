import React from 'react';
import { useCurrentFrame } from 'remotion';
import { Abs, Chapters, Code, Headline, In, Label, Scene, Source } from '../components';
import { C, display, fmt, lerp, mix, mono, p, sans } from '../theme';
import graph from '../data/graph.json';

// 14-36 s. The real acme-prod-eks graph from the CLI: the obvious fix fails, then 4 verified cuts.
type State = (typeof graph.states)[number];
const S = Object.fromEntries(graph.states.map((s) => [s.key, s])) as Record<string, State>;

// Beat times (frames inside this scene). Slow enough to read every title and watch every cut.
export const T = { obvious: 240, detour: 300, undo: 480, planTitle: 500, plan: 560, gap: 95, final: 950, end: 1050 };
// When each state becomes live.
const TIMELINE: { at: number; key: string }[] = [
  { at: 0, key: 'start' },
  { at: T.obvious, key: 'obvious' },
  { at: T.undo, key: 'start' },
  ...[0, 1, 2, 3].map((k) => ({ at: T.plan + T.gap * k, key: `plan${k + 1}` })),
];
const BLEND = 26;

const NODE_W = 216;
const NODE_H = 46;
const COL_X = [120, 420, 720, 1020, 1320, 1620];
const TOP = 250;
const BOTTOM = 780;
const COL_NAMES = ['Internet', 'Apps', 'Identities and keys', 'Permissions', 'Servers and cloud roles', 'Full control'];

const short = (s: string) => s.replace(' (0.0.0.0/0)', '').replace(' (platform-ci)', '');

// Rows ordered so that the path reads top to bottom without crossings where possible.
const ORDER = [
  'entry:internet',
  'wl:edge/deployment/checkout-api',
  'wl:edge/deployment/edge-gateway',
  'wl:platform-ci/deployment/release-deployer',
  'wl:platform-ci/deployment/ci-runner',
  'wl:observability/daemonset/fluent-bit-collector',
];
const pos = (() => {
  const m: Record<string, { x: number; y: number }> = {};
  for (let col = 0; col < 6; col++) {
    const list = graph.nodes.filter((n) => n.col === col);
    list.sort((a, b) => {
      const ia = ORDER.indexOf(a.id);
      const ib = ORDER.indexOf(b.id);
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib);
    });
    const gap = Math.min(92, (BOTTOM - TOP) / Math.max(1, list.length - 1));
    const h = gap * (list.length - 1);
    const y0 = (TOP + BOTTOM) / 2 - h / 2;
    list.forEach((n, i) => (m[n.id] = { x: COL_X[col], y: y0 + i * gap }));
  }
  return m;
})();

const live = (s: State) => ({ e: new Set(s.pathEdges.flat()), n: new Set(s.pathNodes) });
const LIVE = Object.fromEntries(graph.states.map((s) => [s.key, live(s)]));
const START = LIVE.start;

const edgePath = (fromId: string, toId: string) => {
  const a = pos[fromId];
  const b = pos[toId];
  if (b.x > a.x) {
    const x1 = a.x + NODE_W;
    const x2 = b.x;
    const dx = (x2 - x1) * 0.5;
    return `M ${x1} ${a.y} C ${x1 + dx} ${a.y}, ${x2 - dx} ${b.y}, ${x2} ${b.y}`;
  }
  // Backward hop (a node or role leading back to a workload): loop below the cards.
  const x1 = a.x + NODE_W / 2;
  const x2 = b.x + NODE_W / 2;
  const y = Math.max(a.y, b.y) + 70;
  return `M ${x1} ${a.y + NODE_H / 2} C ${x1} ${y}, ${x2} ${y}, ${x2} ${b.y + NODE_H / 2}`;
};
const mid = (fromId: string, toId: string) => {
  const a = pos[fromId];
  const b = pos[toId];
  // Scissors sit in the gutter right after the source card, where they never cover a label.
  if (b.x > a.x) {
    const x1 = a.x + NODE_W;
    if (b.x - x1 < 120) return { x: (x1 + b.x) / 2, y: (a.y + b.y) / 2 };
    return { x: x1 + 40, y: a.y + (b.y - a.y) * 0.06 };
  }
  return { x: (a.x + b.x) / 2 + NODE_W / 2, y: Math.max(a.y, b.y) + 52 };
};

/** Scissors, drawn as two blades; a short turn as it lands. */
const Scissors: React.FC<{ x: number; y: number; t: number; color: string }> = ({ x, y, t, color }) => (
  <g transform={`translate(${x} ${y}) rotate(${(1 - t) * -40}) scale(${0.6 + 0.4 * t})`} opacity={t}>
    <circle r={17} fill={C.canvas} stroke={color} strokeWidth={2} />
    <g stroke={color} strokeWidth={2.2} fill="none" strokeLinecap="round">
      <circle cx={-5} cy={5} r={3.2} />
      <circle cx={5} cy={5} r={3.2} />
      <path d="M -3 2.5 L 6 -8 M 3 2.5 L -6 -8" />
    </g>
  </g>
);

export const Graph: React.FC = () => {
  const f = useCurrentFrame();

  // Current and previous state, and the blend between them.
  let i = 0;
  for (let k = 0; k < TIMELINE.length; k++) if (f >= TIMELINE[k].at) i = k;
  const cur = TIMELINE[i];
  const prev = TIMELINE[Math.max(0, i - 1)];
  const b = i === 0 ? 1 : p(f, cur.at, BLEND, 'inOut');
  const L0 = LIVE[prev.key];
  const L1 = LIVE[cur.key];
  const S1 = S[cur.key];
  const S0 = S[prev.key];

  const exposure = lerp(S0.exposurePct, S1.exposurePct, b);
  const paths = Math.round(lerp(S0.paths, S1.paths, b));
  const grade = exposure > 50 ? 'F' : exposure > 20 ? 'D' : exposure > 0.05 ? 'C' : 'A';
  const expColor = exposure < 0.05 ? C.safe : C.danger;

  // Cuts on screen: the obvious one while it is applied, then the plan cuts as they land.
  const cutsNow = new Set(S1.cuts);
  const cutOrder = [graph.obvious.cutId, ...graph.plan.map((x) => x.cutId)];
  const cutAt: Record<string, number> = { [graph.obvious.cutId]: T.obvious };
  graph.plan.forEach((x, k) => (cutAt[x.cutId] = T.plan + T.gap * k));

  const intro = p(f, 0, 30);
  const appear = (col: number) => p(f, 6 + col * 12, 30);

  // Beat titles.

  return (
    <Scene>
      <Chapters active={f < T.obvious ? 0 : 1} />
      {/* Title block, one line per beat. */}
      <Abs x={120} y={96} w={1200}>
        <In at={0} exit={T.obvious - 12}>
          <Headline size={56}>
            {graph.summary.paths} ways to take over this system.
          </Headline>
        </In>
      </Abs>
      <Abs x={120} y={164} w={1300}>
        <In at={40} exit={T.obvious - 12}>
          <Label size={22} color={C.ink2}>
            Each red line is one route from the internet to full control of the cluster or the cloud account.
          </Label>
        </In>
      </Abs>
      <Abs x={120} y={164} w={1300}>
        <In at={T.planTitle + 30} exit={T.final - 10}>
          <Label size={22} color={C.ink2}>
            Each change is tried inside the graph first, then undone. Nothing touches the real system.
          </Label>
        </In>
      </Abs>
      <Abs x={120} y={96} w={1300}>
        <In at={T.obvious + 6} exit={T.undo - 10}>
          <Headline size={56}>
            The obvious fix closes nothing.
          </Headline>
        </In>
      </Abs>
      <Abs x={120} y={96} w={1300}>
        <In at={T.planTitle} exit={T.final - 10}>
          <Headline size={56}>
            Shear finds the {graph.plan.length} changes that close every route.
          </Headline>
        </In>
      </Abs>
      <Abs x={120} y={96} w={1300}>
        <In at={T.final}>
          <Headline size={56}>
            {graph.plan.length} changes. No way in left.
          </Headline>
        </In>
      </Abs>

      {/* Exposure readout. */}
      <Abs x={1300} y={84} w={500} style={{ textAlign: 'right', opacity: intro }}>
        <div style={{ fontFamily: display, fontWeight: 700, fontSize: 84, color: expColor, letterSpacing: '-0.045em', fontVariantNumeric: 'tabular-nums', lineHeight: 1 }}>
          {paths}
        </div>
        <Label size={21} style={{ marginTop: 6 }} color={C.ink2}>
          {paths === 1 ? 'route' : 'routes'} to full control
        </Label>
      </Abs>

      <svg width={1920} height={1080} style={{ position: 'absolute', inset: 0 }}>
        {/* Column headings */}
        {COL_NAMES.map((t, c) => (
          <text key={t} x={COL_X[c]} y={TOP - 30} fontFamily={sans} fontSize={16} fill={C.muted} opacity={appear(c)}>
            {t}
          </text>
        ))}

        {/* Edges */}
        {graph.edges.map((e) => {
          const d = edgePath(e.from, e.to);
          const on = lerp(L0.e.has(e.id) ? 1 : 0, L1.e.has(e.id) ? 1 : 0, b);
          const detour = !START.e.has(e.id);
          const isCut = e.cutId && cutsNow.has(e.cutId);
          const cutT = e.cutId && cutAt[e.cutId] !== undefined ? p(f, cutAt[e.cutId], 16) : 0;
          const showCut = isCut ? cutT : e.cutId && S0.cuts.includes(e.cutId) && !isCut ? 1 - b : 0;
          const hot = detour ? C.warn : C.danger;
          const a = Math.min(appear(pos[e.from] ? graph.nodes.find((n) => n.id === e.from)!.col : 0), 1);
          return (
            <g key={e.id} opacity={a}>
              <path d={d} fill="none" stroke={f >= T.plan && !detour ? C.muted : C.strong} strokeWidth={1.6} opacity={detour ? 0.0 + 0.9 * on : 0.9} />
              {on > 0.01 && (
                <path
                  d={d}
                  fill="none"
                  stroke={hot}
                  strokeWidth={2.6}
                  opacity={on}
                  strokeDasharray="10 8"
                  strokeDashoffset={-f * 1.2}
                  strokeLinecap="round"
                />
              )}
              {showCut > 0.01 && <path d={d} fill="none" stroke={C.safe} strokeWidth={2.4} strokeDasharray="5 6" opacity={showCut} />}
            </g>
          );
        })}

        {/* Nodes */}
        {graph.nodes.map((n) => {
          const { x, y } = pos[n.id];
          const on = lerp(L0.n.has(n.id) ? 1 : 0, L1.n.has(n.id) ? 1 : 0, b);
          const detour = !START.n.has(n.id);
          const tz = n.col === 5;
          const hot = detour ? C.warn : C.danger;
          // Closed: it was on a path and a cut ended it. It stays at full strength so the secured graph reads.
          const closed = START.n.has(n.id) && f >= T.plan;
          const secured = tz && closed && on < 0.01;
          const stroke = on > 0.01 ? mix(C.strong, hot, on) : secured ? C.safe : closed ? C.muted : C.strong;
          const fade = detour ? 0.25 + 0.75 * on : closed ? 1 : 0.4 + 0.6 * on;
          const a = appear(n.col);
          return (
            <g key={n.id} opacity={a * fade} transform={`translate(0 ${(1 - a) * 12})`}>
              <rect x={x} y={y - NODE_H / 2} width={NODE_W} height={NODE_H} rx={9} fill={C.surface} stroke={stroke} strokeWidth={tz ? 2 : 1.5} />
              {tz && on > 0.01 && <circle cx={x + NODE_W - 14} cy={y - NODE_H / 2 + 12} r={4} fill={C.danger} opacity={on} />}
              {tz && on < 0.99 && L1.n.size >= 0 && (
                <circle cx={x + NODE_W - 14} cy={y - NODE_H / 2 + 12} r={4} fill={C.safe} opacity={(1 - on) * (S1.paths === 0 || !L1.n.has(n.id) ? 1 : 0) * (f > T.plan ? 1 : 0)} />
              )}
              <text x={x + 14} y={y - 5} fontFamily={mono} fontSize={12} fill={C.muted}>
                {n.kind}
              </text>
              <text x={x + 14} y={y + 15} fontFamily={sans} fontSize={17} fontWeight={600} fill={C.ink}>
                {short(n.name).length > 22 ? short(n.name).slice(0, 21) + '…' : short(n.name)}
              </text>
            </g>
          );
        })}

        {/* Scissor marks on the cut edges */}
        {cutOrder.map((cut) => {
          const es = graph.edges.filter((e) => e.cutId === cut);
          const applied = cutsNow.has(cut);
          const leaving = S0.cuts.includes(cut) && !applied ? 1 - b : 0;
          const t = applied ? p(f, cutAt[cut], 18) : leaving;
          if (t <= 0.01) return null;
          const color = cut === graph.obvious.cutId ? C.ink2 : C.safe;
          return es.map((e) => {
            const m = mid(e.from, e.to);
            return <Scissors key={cut + e.id} x={m.x} y={m.y} t={t} color={color} />;
          });
        })}
      </svg>

      {/* Bottom band: the detour callout, then the plan as file:line rows. */}
      <Abs x={120} y={858} w={1100}>
        <In at={T.detour} exit={T.undo - 14} dy={14}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 18 }}>
            <div style={{ width: 10, height: 10, borderRadius: 5, background: C.warn }} />
            <Label size={26} color={C.ink}>
              The attacker takes a detour through an old key. Still {graph.obvious.pathsAfter} routes.
            </Label>
          </div>
          <Label size={20} style={{ marginLeft: 28, marginTop: 6 }}>
            We switched off the token most teams fix first. A scanner would call this fixed; {graph.obvious.detourPaths} routes simply moved.
          </Label>
        </In>
      </Abs>

      <Abs x={120} y={850} w={1680} style={{ display: 'flex', gap: 24 }}>
        {graph.plan.map((s, k) => {
          const at = T.plan + T.gap * k;
          const done = p(f, at, 20);
          return (
            <div key={s.cutId} style={{ flex: 1, opacity: f < T.planTitle ? 0 : 0.35 + 0.65 * done, transform: `translateY(${(1 - p(f, T.planTitle + k * 6, 26)) * 16}px)` }}>
              <div style={{ height: 2, background: mix(C.strong, C.safe, done), marginBottom: 14 }} />
              <div style={{ display: 'flex', alignItems: 'baseline', gap: 12 }}>
                <span style={{ fontFamily: display, fontWeight: 700, fontSize: 30, color: done > 0.5 ? C.safe : C.muted }}>{s.step}</span>
                <span style={{ fontFamily: display, fontWeight: 700, fontSize: 30, color: C.ink, letterSpacing: '-0.03em' }}>
                  {'−'}
                  {s.broken} {s.broken === 1 ? 'route' : 'routes'}
                </span>
              </div>
              <Label size={18} color={C.ink2} style={{ marginTop: 6, height: 50, overflow: 'hidden' }}>
                {PLAN_LABEL[k]}
              </Label>
              <Code size={16}>
                {s.file}:{s.line}
              </Code>
            </div>
          );
        })}
      </Abs>
      <Source>Rendered from shear audit stores/{graph.cluster}.rl · {graph.summary.nodes} assets · {graph.summary.edges} attack steps</Source>
    </Scene>
  );
};

// Short forms of the CLI's own plan titles (graph.plan[k].title).
const PLAN_LABEL = [
  'Remove ClusterRoleBinding release-deployer-rbac-binding',
  'Replace admin policy on eks-release-deployer',
  'Strip iam:AttachRolePolicy from eks-platform-infra',
  'Unmount containerd.sock from fluent-bit-collector',
];
