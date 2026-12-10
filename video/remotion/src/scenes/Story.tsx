import React from 'react';
import { Img, staticFile } from 'remotion';
import { Abs, Chapters, Code, Corner, Headline, Icon, In, Label, Mark, Scene, Source, ToolBadge, Window, useF } from '../components';
import { C, display, fmt, lerp, mix, mono, p, sans } from '../theme';
import graph from '../data/graph.json';
import n from '../data/numbers.json';

// ================================================================ the three things
// Sets up the chapters the rest of the film walks through.
const Glyph: React.FC<{ kind: 0 | 1 | 2; t: number; f: number }> = ({ kind, t, f }) => {
  const xs = [0, 70, 140, 210, 280];
  if (kind === 2) {
    // A pull-request check that turns red.
    const red = p(f, 0, 1) * t;
    return (
      <div style={{ display: 'flex', alignItems: 'center', gap: 14, opacity: t }}>
        <div style={{ width: 34, height: 34, borderRadius: 17, background: mix(C.elevated, C.danger, red), display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
          <svg width={16} height={16} viewBox="0 0 16 16">
            <path d="M4 4 L12 12 M12 4 L4 12" stroke={C.canvas} strokeWidth={2.6} strokeLinecap="round" />
          </svg>
        </div>
        <span style={{ fontFamily: mono, fontSize: 20, color: C.ink2 }}>merge blocked</span>
      </div>
    );
  }
  return (
    <svg width={300} height={40} viewBox="-10 -20 300 40" style={{ opacity: t, overflow: 'visible' }}>
      <path d="M0 0 L280 0" stroke={kind === 1 ? C.strong : C.danger} strokeWidth={3} strokeDasharray="10 8" strokeDashoffset={kind === 0 ? -f * 1.4 : 0} />
      {xs.map((x, i) => (
        <circle key={x} cx={x} cy={0} r={i === 4 ? 9 : 7} fill={C.canvas} stroke={kind === 1 ? C.strong : C.danger} strokeWidth={2.5} />
      ))}
      {kind === 1 && (
        <g transform="translate(175 0)">
          <circle r={15} fill={C.canvas} stroke={C.safe} strokeWidth={2} />
          <g stroke={C.safe} strokeWidth={2} fill="none" strokeLinecap="round">
            <circle cx={-4.5} cy={4.5} r={3} />
            <circle cx={4.5} cy={4.5} r={3} />
            <path d="M -2.6 2.2 L 5.4 -7 M 2.6 2.2 L -5.4 -7" />
          </g>
        </g>
      )}
    </svg>
  );
};

const PILLARS: { title: string; sub: string }[] = [
  { title: 'Finds every path to takeover', sub: 'Kubernetes and cloud IAM, joined into one attack graph' },
  { title: 'Gives you the fewest changes that close them', sub: 'Each one tested before you touch anything, with zero downtime' },
  { title: 'Stops new paths before they merge', sub: 'In every pull request, and inside your coding agent' },
];

export const Pillars: React.FC = () => {
  const f = useF();
  return (
    <Scene>
      <Abs x={120} y={150}>
        <In at={0}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 20 }}>
            <Mark size={56} />
            <Headline size={72}>Shear does three things.</Headline>
          </div>
        </In>
      </Abs>
      {PILLARS.map((r, i) => {
        const at = 22 + i * 26;
        const t = p(f, at, 28);
        return (
          <React.Fragment key={r.title}>
            <div style={{ position: 'absolute', left: 120, top: 330 + i * 190, width: 1680, height: 1, background: C.hairline, opacity: t }} />
            <Abs x={120} y={330 + i * 190 + 40} w={1680} style={{ display: 'flex', alignItems: 'center', opacity: t, transform: `translateY(${(1 - t) * 18}px)` }}>
              <div style={{ width: 110, fontFamily: display, fontWeight: 700, fontSize: 88, color: C.muted, letterSpacing: '-0.05em', lineHeight: 1 }}>{i + 1}</div>
              <div style={{ flex: 1 }}>
                <Headline size={52}>{r.title}</Headline>
                <Label size={25} color={C.ink2} style={{ marginTop: 10 }}>
                  {r.sub}
                </Label>
              </div>
              <div style={{ width: 330, display: 'flex', justifyContent: 'flex-end' }}>
                <Glyph kind={i as 0 | 1 | 2} t={p(f, at + 12, 24)} f={f} />
              </div>
            </Abs>
          </React.Fragment>
        );
      })}
    </Scene>
  );
};

// ================================================================ how: one Relate file
// The same acme graph, small, inside the file. The Cypher lights the paths; the what-if test cuts and rolls back.
const MINI = (() => {
  const box = { x: 40, y: 150, w: 440, h: 470 };
  const cols: Record<number, typeof graph.nodes> = {};
  graph.nodes.forEach((nd) => (cols[nd.col] ??= []).push(nd));
  const pos: Record<string, { x: number; y: number }> = {};
  Object.entries(cols).forEach(([c, list]) => {
    const gap = box.h / (list.length + 1);
    list.forEach((nd, i) => (pos[nd.id] = { x: box.x + (box.w * Number(c)) / 5, y: box.y + gap * (i + 1) }));
  });
  return pos;
})();
const START = graph.states[0];
const OBV = graph.states[1];
const startEdges = new Set(START.pathEdges.flat());
const obvEdges = new Set(OBV.pathEdges.flat());

const KW = ['MATCH', 'ANY SHORTEST', 'WHERE', 'RETURN', 'ORDER BY', 'AS'];
const CypherLine: React.FC<{ text: string; chars: number }> = ({ text, chars }) => {
  const shown = text.slice(0, chars);
  const parts = shown.split(/(ANY SHORTEST|MATCH|WHERE|RETURN|ORDER BY|\bAS\b|:TierZero|:ATTACK|:Asset)/g);
  return (
    <>
      {parts.map((s, i) => (
        <span key={i} style={{ color: KW.includes(s) ? C.accent : s.startsWith(':') ? C.ink : C.ink2, fontWeight: KW.includes(s) ? 500 : 400 }}>
          {s}
        </span>
      ))}
    </>
  );
};

const OpRow: React.FC<{ at: number; n: number; title: string; children: React.ReactNode; result: React.ReactNode }> = ({ at, n: num, title, children, result }) => {
  const f = useF();
  const t = p(f, at, 26);
  return (
    <div style={{ opacity: t, transform: `translateY(${(1 - t) * 16}px)`, borderTop: `1px solid ${C.hairline}`, padding: '24px 0 28px' }}>
      <div style={{ display: 'flex', alignItems: 'baseline', gap: 16 }}>
        <span style={{ fontFamily: display, fontWeight: 700, fontSize: 26, color: C.muted }}>{num}</span>
        <span style={{ fontFamily: display, fontWeight: 700, fontSize: 34, color: C.ink, letterSpacing: '-0.03em' }}>{title}</span>
        <span style={{ flex: 1 }} />
        {result}
      </div>
      <div style={{ marginTop: 16, marginLeft: 34 }}>{children}</div>
    </div>
  );
};

const Pill: React.FC<{ on: number; children: React.ReactNode; color?: string }> = ({ on, children, color = C.ink }) => (
  <div
    style={{
      fontFamily: mono,
      fontSize: 19,
      padding: '9px 16px',
      borderRadius: 9,
      border: `1.5px solid ${mix(C.strong, color === C.ink ? C.ink2 : color, on)}`,
      color: on > 0.5 ? (color === C.ink ? C.ink : color) : C.muted,
      background: on > 0.5 ? C.elevated : 'transparent',
    }}
  >
    {children}
  </div>
);

export const Relate: React.FC = () => {
  const f = useF();
  const r = n.relate;
  // Beats inside the scene.
  const Q = 40; // cypher types
  const W = 150; // what-if
  const A = 250; // anywhere
  const FORMATTED = r.cypher.replace(' MATCH p', '\nMATCH p').replace(' WHERE', '\nWHERE').replace(' RETURN', '\nRETURN');
  const typedF = Math.round(lerp(0, FORMATTED.length, p(f, Q + 10, 60, 'linear')));
  const lit = p(f, Q + 70, 30);
  const step = f < W + 10 ? -1 : Math.min(3, Math.floor((f - W - 10) / 18));
  const cutOn = step >= 1 && step < 3 ? 1 : step >= 3 ? 1 - p(f, W + 10 + 3 * 18, 16) : 0;
  const detourOn = step >= 2 ? (step >= 3 ? 1 - p(f, W + 10 + 3 * 18, 16) : p(f, W + 10 + 2 * 18, 12)) : 0;
  const obvEdge = graph.edges.filter((e) => e.cutId === graph.obvious.cutId);

  return (
    <Scene>
      <Corner />
      <Abs x={120} y={110} w={1500}>
        <In at={0}>
          <Headline size={64}>All of it runs on one Relate file.</Headline>
        </In>
        <In at={14}>
          <Label size={26} color={C.ink2} style={{ marginTop: 14 }}>
            The attack graph lives in a single {r.storeKb} KB file. No database server. The same file opens in a terminal, in CI, in your agent and in a browser tab.
          </Label>
        </In>
      </Abs>

      {/* The file */}
      <div style={{ position: 'absolute', left: 120, top: 330, width: 520, height: 660, opacity: p(f, 8, 26), transform: `translateY(${(1 - p(f, 8, 26)) * 20}px)` }}>
        <svg width={520} height={660} style={{ position: 'absolute', inset: 0 }}>
          <path d="M 16 0 H 452 L 520 68 V 644 Q 520 660 504 660 H 16 Q 0 660 0 644 V 16 Q 0 0 16 0 Z" fill={C.surface} stroke={C.strong} strokeWidth={1.5} />
          <path d="M 452 0 V 52 Q 452 68 468 68 H 520" fill={C.elevated} stroke={C.strong} strokeWidth={1.5} />
          {graph.edges.map((e) => {
            const a = MINI[e.from];
            const b = MINI[e.to];
            if (!a || !b) return null;
            const isLive = startEdges.has(e.id);
            const isDetour = !isLive && obvEdges.has(e.id);
            const red = isLive ? lit * (obvEdge.some((o) => o.id === e.id) ? 1 - cutOn : 1) : 0;
            const amber = isDetour ? detourOn : 0;
            const d = `M ${a.x} ${a.y} C ${(a.x + b.x) / 2} ${a.y}, ${(a.x + b.x) / 2} ${b.y}, ${b.x} ${b.y}`;
            return (
              <g key={e.id}>
                <path d={d} fill="none" stroke={C.strong} strokeWidth={1.4} opacity={isDetour ? 0.35 : 0.9} />
                {red > 0.01 && <path d={d} fill="none" stroke={C.danger} strokeWidth={2.4} strokeDasharray="8 6" strokeDashoffset={-f * 1.2} opacity={red} />}
                {amber > 0.01 && <path d={d} fill="none" stroke={C.warn} strokeWidth={2.4} strokeDasharray="8 6" strokeDashoffset={-f * 1.2} opacity={amber} />}
              </g>
            );
          })}
          {graph.nodes.map((nd) => {
            const q = MINI[nd.id];
            const on = START.pathNodes.includes(nd.id) ? lit : 0;
            const tz = nd.col === 5;
            return <circle key={nd.id} cx={q.x} cy={q.y} r={tz ? 8 : 5.5} fill={C.canvas} stroke={on > 0.5 ? (tz ? C.danger : C.ink2) : C.strong} strokeWidth={2} />;
          })}
          {obvEdge.map((e) => {
            const a = MINI[e.from];
            const b = MINI[e.to];
            return cutOn > 0.01 ? (
              <g key={e.id} transform={`translate(${(a.x + b.x) / 2} ${(a.y + b.y) / 2})`} opacity={cutOn}>
                <circle r={12} fill={C.canvas} stroke={C.ink2} strokeWidth={1.8} />
                <path d="M -4 -4 L 4 4 M 4 -4 L -4 4" stroke={C.ink2} strokeWidth={2} strokeLinecap="round" />
              </g>
            ) : null;
          })}
        </svg>
        <Abs x={40} y={44}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
            <Icon name="relate" size={30} />
            <span style={{ fontFamily: mono, fontSize: 22, color: C.ink }}>{graph.cluster}.rl</span>
          </div>
          <Label size={18} style={{ marginTop: 8 }}>
            {graph.summary.nodes} assets · {graph.summary.edges} attack steps · {r.storeKb} KB
          </Label>
        </Abs>
      </div>

      {/* What Relate does */}
      <Abs x={740} y={330} w={1060}>
        <OpRow
          at={Q}
          n={1}
          title="Find every path with one Cypher query"
          result={
            <span style={{ fontFamily: display, fontWeight: 700, fontSize: 30, color: C.danger, opacity: lit, fontVariantNumeric: 'tabular-nums' }}>
              {r.cypherRows} paths · {fmt(r.cypherMs, 1)} ms
            </span>
          }
        >
          <div style={{ fontFamily: mono, fontSize: 18, lineHeight: 1.6, background: C.surface, borderRadius: 10, padding: '14px 18px', height: 148, whiteSpace: 'pre-wrap' }}>
            <CypherLine text={FORMATTED} chars={typedF} />
          </div>
        </OpRow>
        <OpRow
          at={W}
          n={2}
          title="Test a fix, then roll it back"
          result={
            <span style={{ fontFamily: display, fontWeight: 700, fontSize: 30, color: C.ink, opacity: p(f, W + 70, 20), fontVariantNumeric: 'tabular-nums' }}>
              {r.whatIfBefore} → {r.whatIfAfter} paths · 0 writes
            </span>
          }
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <Pill on={step >= 0 ? 1 : 0}>BEGIN</Pill>
            <Code size={20}>→</Code>
            <Pill on={step >= 1 ? 1 : 0}>DELETE the edge</Pill>
            <Code size={20}>→</Code>
            <Pill on={step >= 2 ? 1 : 0} color={step >= 2 ? C.warn : C.ink}>
              MATCH paths
            </Pill>
            <Code size={20}>→</Code>
            <Pill on={step >= 3 ? 1 : 0}>ROLLBACK</Pill>
          </div>
          <Label size={19} style={{ marginTop: 12 }}>
            This is how Shear knew the obvious fix would fail: the paths moved to a detour. Each test takes {fmt(r.whatIfMs, 1)} ms.
          </Label>
        </OpRow>
        <OpRow at={A} n={3} title="Run it anywhere" result={null}>
          <div style={{ display: 'flex', gap: 14 }}>
            {[
              ['Terminal and CI', 'shear-cli'],
              ['Coding agents', 'MCP, 29 tools'],
              ['Browser tab', 'WebAssembly'],
            ].map(([a, b], i) => (
              <div key={a} style={{ flex: 1, background: C.surface, borderRadius: 10, padding: '14px 18px', opacity: p(f, A + 8 + i * 6, 18) }}>
                <div style={{ fontFamily: sans, fontWeight: 600, fontSize: 21, color: C.ink }}>{a}</div>
                <Code size={17}>{b}</Code>
              </div>
            ))}
          </div>
        </OpRow>
      </Abs>
      <Source>Queries and timings from shear cypher and shear explain on stores/{graph.cluster}.rl</Source>
    </Scene>
  );
};

// ================================================================ chapter 3: the gate
export const Gate: React.FC = () => {
  const f = useF();
  const g = n.gate;
  const CHECK = 120;
  const red = p(f, CHECK + 30, 14);
  const AG = 150;
  const reply = 'No. It opens 2 new paths to cluster-admin, starting at public-api on the internet. Remove the RoleBinding api-debug-binding.';
  const replyChars = Math.round(lerp(0, reply.length, p(f, AG + 95, 70, 'linear')));
  const danger = (l: string) => /pods\/exec|api-debug-binding/.test(l);
  return (
    <Scene>
      <Corner />
      <Chapters active={2} />
      <Abs x={120} y={110} w={1600}>
        <In at={0}>
          <Headline size={64}>And it stops the next path before it merges.</Headline>
        </In>
      </Abs>

      {/* Pull request */}
      <Abs x={120} y={230}>
        <In at={10}>
          <Label size={22} color={C.ink2}>
            On every pull request
          </Label>
        </In>
      </Abs>
      <div style={{ position: 'absolute', left: 120, top: 280, width: 830, height: 690, borderRadius: 16, background: C.surface, border: `1px solid ${C.strong}`, opacity: p(f, 14, 24), transform: `translateY(${(1 - p(f, 14, 24)) * 20}px)`, overflow: 'hidden' }}>
        <div style={{ padding: '24px 28px', borderBottom: `1px solid ${C.hairline}` }}>
          <div style={{ fontFamily: display, fontWeight: 700, fontSize: 27, color: C.ink, letterSpacing: '-0.02em' }}>{g.title}</div>
          <Code size={16}>examples/pr-diff/head-risky-pr.yaml</Code>
        </div>
        <div style={{ padding: '16px 0', fontFamily: mono, fontSize: 16, lineHeight: 1.58 }}>
          {g.added.map((l, i) => {
            const t = p(f, 30 + i * 3, 12);
            const bad = danger(l) && f > CHECK + 40;
            return (
              <div key={i} style={{ display: 'flex', opacity: t, background: bad ? 'rgba(255,92,106,0.10)' : 'transparent', padding: '0 28px' }}>
                <span style={{ width: 26, color: C.muted }}>+</span>
                <span style={{ flex: 1, color: bad ? C.ink : C.ink2, whiteSpace: 'pre-wrap' }}>{l}</span>
              </div>
            );
          })}
        </div>
        <div style={{ position: 'absolute', left: 0, right: 0, bottom: 0, padding: '20px 28px', borderTop: `1px solid ${C.hairline}`, background: C.elevated, opacity: p(f, CHECK, 16) }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
            <div style={{ width: 30, height: 30, borderRadius: 15, background: mix(C.strong, C.danger, red), display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
              {red > 0.5 ? (
                <svg width={14} height={14} viewBox="0 0 14 14">
                  <path d="M3 3 L11 11 M11 3 L3 11" stroke={C.canvas} strokeWidth={2.4} strokeLinecap="round" />
                </svg>
              ) : (
                <div style={{ width: 12, height: 12, borderRadius: 6, border: `2px solid ${C.ink2}`, borderTopColor: 'transparent', transform: `rotate(${f * 12}deg)` }} />
              )}
            </div>
            <span style={{ fontFamily: sans, fontWeight: 600, fontSize: 22, color: C.ink }}>shear diff --fail-on-new</span>
            <span style={{ flex: 1 }} />
            <span style={{ fontFamily: display, fontWeight: 700, fontSize: 24, color: red > 0.5 ? C.danger : C.muted }}>{red > 0.5 ? 'Blocked' : 'Running'}</span>
          </div>
          <div style={{ marginTop: 10, marginLeft: 44, opacity: red }}>
            <Label size={20} color={C.ink}>
              {g.introduced} new paths to cluster-admin · Tier Zero exposure {g.before}% → {g.after}%
            </Label>
          </div>
        </div>
      </div>

      {/* Coding agent */}
      <Abs x={1010} y={230}>
        <In at={AG - 10}>
          <Label size={22} color={C.ink2}>
            In your coding agent
          </Label>
        </In>
      </Abs>
      <div style={{ position: 'absolute', left: 1010, top: 280, width: 790, height: 690, borderRadius: 16, background: C.surface, border: `1px solid ${C.strong}`, opacity: p(f, AG, 24), transform: `translateY(${(1 - p(f, AG, 24)) * 20}px)`, padding: 28 }}>
        <div style={{ display: 'flex', justifyContent: 'flex-end', opacity: p(f, AG + 14, 18) }}>
          <div style={{ background: C.elevated, borderRadius: '18px 18px 4px 18px', padding: '16px 22px', fontFamily: sans, fontSize: 24, color: C.ink }}>Is this manifest safe to commit?</div>
        </div>
        <div style={{ marginTop: 26, display: 'flex', alignItems: 'center', gap: 12, opacity: p(f, AG + 45, 18) }}>
          <Icon name="mcp" size={26} />
          <span style={{ fontFamily: mono, fontSize: 19, color: C.ink2, border: `1px solid ${C.strong}`, borderRadius: 8, padding: '6px 12px' }}>shear · check_manifest_diff</span>
          <span style={{ fontFamily: mono, fontSize: 19, color: p(f, AG + 80, 10) > 0.5 ? C.danger : C.muted }}>{p(f, AG + 80, 10) > 0.5 ? 'FAIL' : '…'}</span>
        </div>
        <div style={{ marginTop: 26, fontFamily: sans, fontSize: 25, lineHeight: 1.5, color: C.ink, minHeight: 160 }}>{reply.slice(0, replyChars)}</div>
        <div style={{ marginTop: 18, display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8, opacity: p(f, AG + 160, 20) }}>
          {g.path.map((nd, i) => (
            <React.Fragment key={i}>
              {i > 0 && <span style={{ color: C.danger, fontFamily: mono, fontSize: 16 }}>→</span>}
              <span style={{ fontFamily: sans, fontSize: 16, color: i === g.path.length - 1 ? C.danger : C.ink2, border: `1px solid ${i === g.path.length - 1 ? C.danger : C.strong}`, borderRadius: 7, padding: '3px 9px' }}>
                {nd.name} {nd.kind !== nd.name && <span style={{ color: C.muted, fontSize: 13 }}>{nd.kind}</span>}
              </span>
            </React.Fragment>
          ))}
        </div>
        <div style={{ position: 'absolute', left: 28, right: 28, bottom: 26, display: 'flex', alignItems: 'center', gap: 12, opacity: p(f, AG + 20, 20) }}>
          <Label size={18}>Connect once</Label>
          <span style={{ fontFamily: mono, fontSize: 19, color: C.ink, background: C.canvas, borderRadius: 8, padding: '7px 14px' }}>claude mcp add shear -- npx -y shear-cli mcp</span>
        </div>
      </div>
      <Source>PR from examples/pr-diff · verdict from shear diff and the check_manifest_diff MCP tool</Source>
    </Scene>
  );
};

// ================================================================ try it
export const Try: React.FC = () => {
  const f = useF();
  const t = n.terminal;
  const TY = 70;
  const typed = Math.round(lerp(0, t.cmd.length, p(f, TY, 45, 'linear')));
  const zoom = lerp(1, 1.05, p(f, 20, 260, 'inOut'));
  return (
    <Scene>
      <Corner />
      <Abs x={120} y={110} w={1600}>
        <In at={0}>
          <Headline size={64}>Try it now. Nothing to install.</Headline>
        </In>
        <In at={12}>
          <Label size={26} color={C.ink2} style={{ marginTop: 14 }}>
            Drop your files in the browser, or run one command. Your config never leaves your machine.
          </Label>
        </In>
      </Abs>
      <div style={{ opacity: p(f, 16, 26), transform: `translateY(${(1 - p(f, 16, 26)) * 24}px)` }}>
        <Window x={120} y={300} w={1040} h={672} title="iancuuandrei.github.io/Shear">
          <Img src={staticFile('site-hero.png')} style={{ width: 1040, transform: `scale(${zoom})`, transformOrigin: '70% 40%' }} />
        </Window>
      </div>
      <div style={{ opacity: p(f, 50, 24), transform: `translateY(${(1 - p(f, 50, 24)) * 24}px)` }}>
        <Window x={1210} y={420} w={590} h={470}>
          <div style={{ padding: '22px 24px', fontFamily: mono, fontSize: 16.5, lineHeight: 1.6, color: C.ink2 }}>
            <div style={{ color: C.ink, wordBreak: 'break-all' }}>
              <span style={{ color: C.accent }}>$ </span>
              {t.cmd.slice(0, typed)}
              {typed < t.cmd.length && <span style={{ opacity: Math.floor(f / 8) % 2 ? 1 : 0 }}>▍</span>}
            </div>
            <div style={{ marginTop: 14 }}>
              {t.lines.slice(0, 4).map((l, i) => {
                const show = p(f, TY + 60 + i * 8, 10);
                const first = i === 0;
                return (
                  <div key={i} style={{ opacity: show, color: first ? C.ink : C.ink2, fontWeight: first ? 500 : 400, marginBottom: 6 }}>
                    {first ? (
                      <>
                        {l.replace('[F] Critical Exposure', '')}
                        <span style={{ color: C.danger }}>[F] Critical Exposure</span>
                      </>
                    ) : (
                      l
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </Window>
      </div>
      <Source>Live site at iancuuandrei.github.io/Shear · CLI output from npx -y shear-cli</Source>
    </Scene>
  );
};

// ================================================================ proof
const Tile: React.FC<{ at: number; big: string; label: string; sub: string; children?: React.ReactNode }> = ({ at, big, label, sub, children }) => {
  const f = useF();
  const t = p(f, at, 28);
  return (
    <div style={{ flex: 1, borderTop: `2px solid ${C.ink}`, paddingTop: 28, opacity: t, transform: `translateY(${(1 - t) * 20}px)` }}>
      <div style={{ fontFamily: display, fontWeight: 700, fontSize: 92, color: C.ink, letterSpacing: '-0.05em', lineHeight: 1, fontVariantNumeric: 'tabular-nums' }}>{big}</div>
      <div style={{ fontFamily: display, fontWeight: 600, fontSize: 28, color: C.ink, marginTop: 18, letterSpacing: '-0.02em', lineHeight: 1.2, minHeight: 68 }}>{label}</div>
      <Label size={20} style={{ marginTop: 6, minHeight: 56 }}>
        {sub}
      </Label>
      <div style={{ marginTop: 28 }}>{children}</div>
    </div>
  );
};

const Check: React.FC<{ t: number; name: string; value: string; plain?: boolean }> = ({ t, name, value, plain }) => (
  <div style={{ display: 'flex', alignItems: 'center', gap: 12, height: 40, opacity: t }}>
    {!plain && (
      <svg width={22} height={22} viewBox="0 0 22 22">
        <circle cx={11} cy={11} r={10} fill="none" stroke={C.safe} strokeWidth={1.6} />
        <path d="M6.5 11.5 L9.8 14.5 L15.5 7.8" fill="none" stroke={C.safe} strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    )}
    <span style={{ flex: 1, fontFamily: sans, fontSize: 18, color: C.ink2 }}>{name}</span>
    <span style={{ fontFamily: mono, fontSize: 17, color: C.ink }}>{value}</span>
  </div>
);

const MiniBar: React.FC<{ name: string; tool: string; v: number; max: number; t: number; shear?: boolean; text: string }> = ({ name, tool, v, max, t, shear, text }) => (
  <div style={{ display: 'flex', alignItems: 'center', gap: 12, height: 40 }}>
    <div style={{ width: 28, display: 'flex', justifyContent: 'center' }}>
      <ToolBadge tool={tool} size={24} />
    </div>
    <span style={{ width: 110, fontFamily: sans, fontSize: 18, color: shear ? C.ink : C.ink2, fontWeight: shear ? 600 : 400 }}>{name}</span>
    <div style={{ width: Math.max(4, (170 * v * t) / max), height: 14, borderRadius: 3, background: shear ? C.accent : C.strong }} />
    <span style={{ fontFamily: mono, fontSize: 16, color: shear ? C.ink : C.muted }}>{text}</span>
  </div>
);

export const Proof: React.FC = () => {
  const f = useF();
  const k = n.k8s206.tools;
  const z = n.zeroDay;
  const c = n.conformance;
  const sum = (s: string | null) => (s ? s.split('/').map(Number) : [0, 0]);
  const [ca, cb] = [sum(c.cyclonus), sum(c.aws), sum(c.gcp)].reduce((a, b) => [a[0] + b[0], a[1] + b[1]], [0, 0]);
  const bars = (at: number) => p(f, at, 40);
  return (
    <Scene>
      <Corner />
      <Abs x={120} y={110} w={1600}>
        <In at={0}>
          <Headline size={64}>Measured, not claimed.</Headline>
        </In>
        <In at={12}>
          <Label size={26} color={C.ink2} style={{ marginTop: 14 }}>
            Every number below is reproducible offline from the repo, against pinned versions of the tools teams use today.
          </Label>
        </In>
      </Abs>
      <Abs x={120} y={330} w={1680} style={{ display: 'flex', gap: 56 }}>
        <Tile at={24} big={`${ca}/${cb}`} label="Third-party conformance" sub="Upstream test suites Shear did not write">
          {[
            ['Cyclonus NetworkPolicy', c.cyclonus],
            ['pathfinding.cloud, AWS', c.aws],
            ['pathfinding.cloud, GCP', c.gcp],
          ].map(([a, b], i) => (
            <Check key={a} t={p(f, 40 + i * 8, 16)} name={a as string} value={b as string} />
          ))}
        </Tile>
        <Tile at={40} big={`${k[0].acc}%`} label={`Accuracy on ${n.k8s206.total} Kubernetes files`} sub="Mistakes on the same files, missed attacks plus false alarms:">
          {k.slice(0, 3).map((t) => (
            <MiniBar key={t.key} name={t.name} tool={t.key} v={t.fp + t.fn} max={k[2].fp + k[2].fn} t={bars(56)} shear={t.key === 'shear'} text={`${t.fp + t.fn}`} />
          ))}
        </Tile>
        <Tile at={56} big={`${z.shear}/${z.total}`} label="Unpatched zero-days closed" sub="Real CVEs with no fix yet, closed by changing the graph around them">
          {[
            { name: 'Shear', tool: 'shear', v: z.shear },
            { name: 'Trivy', tool: 'trivy', v: z.trivy },
            { name: 'Grype', tool: 'grype', v: z.grype },
          ].map((t) => (
            <MiniBar key={t.tool} name={t.name} tool={t.tool} v={t.v} max={z.total} t={bars(72)} shear={t.tool === 'shear'} text={`${t.v}/${z.total}`} />
          ))}
        </Tile>
        <Tile at={72} big={`${fmt(n.scale.bfsMs, 2)} ms`} label={`Every path across ${fmt(n.scale.nodes)} assets`} sub="One file, no server, measured at the 50th percentile">
          {[
            [`${fmt(n.scale.clusters)} clusters, ${fmt(n.scale.assets / 1e6)}M assets`, `${n.scale.fedKb} KB`],
            ['Searched natively', `${fmt(n.scale.fedNativeMs, 2)} ms`],
            ['Searched in a browser tab', `${fmt(n.scale.fedWasmMs, 2)} ms`],
          ].map(([a, b], i) => (
            <Check key={a} t={p(f, 88 + i * 8, 16)} name={a} value={b} plain />
          ))}
        </Tile>
      </Abs>
      <Source>benchmarks/results/*.json · shear capabilities · Trivy v0.77.0, Grype v0.122.1, Kubescape v4.0.21</Source>
    </Scene>
  );
};
