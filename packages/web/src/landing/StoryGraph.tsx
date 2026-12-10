import React, { useMemo } from 'react';
import { Box, Cloud, Crown, Globe, KeyRound, Scissors, Server, Shield, UserRound, type LucideIcon } from 'lucide-react';
import story from './story.json';

/**
 * The landing page's attack graph. Drawn from story.json, which
 * scripts/build-site-story.mjs writes from a real audit of stores/acme-prod-eks.rl.
 */

export type StoryPhase = { kind: 'path' } | { kind: 'decoy' } | { kind: 'plan'; k: number };

export const STORY = story;

interface SNode {
  id: string;
  name: string;
  kind: string;
  col: number;
  tz: boolean;
}
interface SEdge {
  id: string;
  from: string;
  to: string;
  cut: string;
  technique: string;
}

const NODES = story.nodes as SNode[];
const EDGES = story.edges as SEdge[];

const W = 1180;
const NODE_W = 156;
const NODE_H = 42;
const ROW = 58;
const TOP = 40;
const COLS = 6;
const COL_X = (c: number) => 8 + c * ((W - 16 - NODE_W) / (COLS - 1));
const COL_TITLES = ['Entry', 'Workloads', 'Identities', 'Roles', 'Nodes and cloud IAM', 'Tier Zero'];

function iconFor(n: SNode): LucideIcon {
  if (n.tz) return Crown;
  if (n.col === 0) return Globe;
  if (/Secret/i.test(n.kind)) return KeyRound;
  if (/ServiceAccount|User|Group/i.test(n.kind)) return UserRound;
  if (/Role/i.test(n.kind) && n.col === 3) return Shield;
  if (/Node/i.test(n.kind)) return Server;
  if (/AWS|GCP|Azure|Cloud|IAM/i.test(n.kind)) return Cloud;
  return Box;
}

function trunc(s: string, n: number) {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

/** Column layout with one barycentric sweep so hops read left to right with few crossings. */
function useLayout() {
  return useMemo(() => {
    const cols: SNode[][] = Array.from({ length: COLS }, () => []);
    const storyIdx = new Map(story.story.nodes.map((id, i) => [id, i]));
    NODES.forEach((n) => cols[n.col].push(n));
    cols.forEach((c) => c.sort((a, b) => (storyIdx.has(b.id) ? 1 : 0) - (storyIdx.has(a.id) ? 1 : 0) || a.name.localeCompare(b.name)));
    const maxRows = Math.max(...cols.map((c) => c.length));
    const y = new Map<string, number>();
    const rowY = (ci: number, ri: number) => TOP + ((maxRows - cols[ci].length) * ROW) / 2 + ri * ROW;
    cols[0].forEach((n, i) => y.set(n.id, rowY(0, i)));
    const incoming = new Map<string, string[]>();
    EDGES.forEach((e) => incoming.set(e.to, [...(incoming.get(e.to) ?? []), e.from]));
    for (let ci = 1; ci < COLS; ci++) {
      const col = cols[ci];
      const order = new Map(col.map((n, i) => [n.id, i]));
      const bary = (n: SNode) => {
        const ys = (incoming.get(n.id) ?? []).map((s) => y.get(s)).filter((v): v is number => v !== undefined);
        return ys.length ? ys.reduce((a, b) => a + b, 0) / ys.length : 1e9;
      };
      col.sort((a, b) => bary(a) - bary(b) || order.get(a.id)! - order.get(b.id)!);
      col.forEach((n, i) => y.set(n.id, rowY(ci, i)));
    }
    const pos = new Map(NODES.map((n) => [n.id, { x: COL_X(n.col), y: y.get(n.id)! }]));
    const geo = new Map(
      EDGES.map((e) => {
        const s = pos.get(e.from)!;
        const t = pos.get(e.to)!;
        const forward = t.x > s.x + 4;
        const same = Math.abs(t.x - s.x) < 4;
        let d: string;
        let mx: number;
        let my: number;
        if (same) {
          const x1 = s.x + NODE_W;
          const x2 = t.x + NODE_W;
          const y1 = s.y + NODE_H / 2;
          const y2 = t.y + NODE_H / 2;
          const b = 28 + Math.min(30, Math.abs(y2 - y1) * 0.25);
          d = `M${x1} ${y1} C${x1 + b} ${y1},${x2 + b} ${y2},${x2} ${y2}`;
          mx = x1 + b * 0.75;
          my = (y1 + y2) / 2;
        } else {
          const x1 = forward ? s.x + NODE_W : s.x;
          const x2 = forward ? t.x : t.x + NODE_W;
          const y1 = s.y + NODE_H / 2;
          const y2 = t.y + NODE_H / 2;
          const dx = Math.max(30, Math.abs(x2 - x1) * 0.45) * (forward ? 1 : -1);
          const lift = forward ? 0 : 30;
          d = `M${x1} ${y1} C${x1 + dx} ${y1 + lift},${x2 - dx} ${y2 + lift},${x2} ${y2}`;
          mx = (x1 + x2) / 2;
          my = (y1 + y2) / 2 + lift * 0.75;
        }
        return [e.id, { d, mx, my }];
      })
    );
    const height = TOP + maxRows * ROW + 8;
    return { cols, pos, geo, height };
  }, []);
}

export function phaseState(phase: StoryPhase) {
  if (phase.kind === 'path') {
    return {
      live: new Set(story.livePaths.flat()),
      cut: new Set<string>(),
      focus: new Set(story.story.edges),
      tone: 'danger' as const,
      newNodes: new Set<string>(),
      exposure: story.baseline.exposure,
      grade: story.baseline.grade,
      paths: story.baseline.paths,
    };
  }
  if (phase.kind === 'decoy') {
    return {
      live: new Set(story.decoy.livePaths.flat()),
      cut: new Set(story.decoy.edges),
      focus: new Set(story.decoy.detourEdges),
      tone: 'warn' as const,
      newNodes: new Set(story.decoy.newNodes),
      exposure: story.decoy.exposureAfter,
      grade: story.decoy.grade,
      paths: story.decoy.pathsAfter,
    };
  }
  const k = Math.max(1, Math.min(story.plan.length, phase.k));
  const step = story.plan[k - 1];
  return {
    live: new Set(step.livePaths.flat()),
    cut: new Set(story.plan.slice(0, k).flatMap((s) => s.edges)),
    focus: new Set<string>(),
    tone: 'danger' as const,
    newNodes: new Set<string>(),
    exposure: step.exposureAfter,
    grade: step.grade,
    paths: step.pathsAfter,
  };
}

export const StoryGraph: React.FC<{ phase: StoryPhase; className?: string }> = ({ phase, className }) => {
  const { pos, geo, height, cols } = useLayout();
  const st = phaseState(phase);
  const liveNodes = useMemo(() => {
    const s = new Set<string>();
    EDGES.forEach((e) => {
      if (st.live.has(e.id)) {
        s.add(e.from);
        s.add(e.to);
      }
    });
    return s;
  }, [st.live]);
  const focusNodes = useMemo(() => {
    const s = new Set<string>();
    EDGES.forEach((e) => {
      if (st.focus.has(e.id)) {
        s.add(e.from);
        s.add(e.to);
      }
    });
    return s;
  }, [st.focus]);
  const visibleNode = (n: SNode) => phase.kind === 'decoy' || !st.newNodes.has(n.id) && !story.decoy.newNodes.includes(n.id);
  const visibleEdge = (e: SEdge) => {
    const fromNew = story.decoy.newNodes.includes(e.from) || story.decoy.newNodes.includes(e.to);
    return !fromNew || phase.kind === 'decoy';
  };
  const marks = new Map<string, string>();
  EDGES.forEach((e) => {
    if (st.cut.has(e.id) && ![...marks.values()].includes(e.cut)) marks.set(e.id, e.cut);
  });

  return (
    <svg
      className={`sg ${className ?? ''}`}
      viewBox={`0 0 ${W} ${height}`}
      role="img"
      aria-label={`Attack graph of ${story.cluster}: ${st.paths} paths reach Tier Zero, exposure ${st.exposure}%`}
    >
      <defs>
        {(['live', 'danger', 'warn', 'cut'] as const).map((k) => (
          <marker key={k} id={`sg-a-${k}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
            <path d="M0 1.5 L9 5 L0 8.5z" className={`sg-arrow-${k}`} />
          </marker>
        ))}
      </defs>
      {COL_TITLES.map((t, i) =>
        cols[i].length ? (
          <text key={t} className="sg-col" x={COL_X(i)} y={14}>
            {t}
          </text>
        ) : null
      )}
      {EDGES.filter(visibleEdge).map((e) => {
        const g = geo.get(e.id)!;
        const state = st.cut.has(e.id) ? 'cut' : st.focus.has(e.id) ? st.tone : st.live.has(e.id) ? 'live' : 'gone';
        return (
          <g key={e.id} className="sg-edge" data-state={state}>
            <path d={g.d} className="sg-line" markerEnd={state === 'gone' ? undefined : `url(#sg-a-${state})`} />
            {(state === 'danger' || state === 'warn') && <path d={g.d} className={`sg-flow ${state}`} />}
          </g>
        );
      })}
      {NODES.filter(visibleNode).map((n) => {
        const p = pos.get(n.id)!;
        const Icon = iconFor(n);
        const state = st.newNodes.has(n.id)
          ? 'new'
          : focusNodes.has(n.id)
            ? 'focus'
            : liveNodes.has(n.id)
              ? 'live'
              : 'gone';
        const tzState = n.tz ? (liveNodes.has(n.id) ? 'danger' : 'safe') : null;
        return (
          <g key={n.id} className="sg-node" data-state={state} transform={`translate(${p.x} ${p.y})`}>
            <rect className="sg-card" width={NODE_W} height={NODE_H} rx={8} />
            <rect className="sg-icon-bg" x={7} y={8} width={26} height={26} rx={6} />
            <Icon x={13} y={14} size={14} strokeWidth={1.75} className="sg-icon" />
            <text className="sg-kind" x={41} y={17}>
              {trunc(n.kind, 19)}
            </text>
            <text className="sg-name" x={41} y={32}>
              {trunc(n.name, 15)}
            </text>
            {tzState && <circle className={`sg-dot ${tzState}`} cx={NODE_W - 11} cy={11} r={3.5} />}
          </g>
        );
      })}
      {[...marks.keys()].map((id) => {
        const g = geo.get(id)!;
        return (
          <g key={`m-${id}`} transform={`translate(${g.mx} ${g.my})`}>
            <g className="sg-cut">
              <circle r={10} />
              <Scissors x={-6} y={-6} size={12} color="#fff" strokeWidth={2.2} />
            </g>
          </g>
        );
      })}
    </svg>
  );
};
