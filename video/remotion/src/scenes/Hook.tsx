import React from 'react';
import { useCurrentFrame } from 'remotion';
import { Abs, Code, Headline, In, Label, Mark, Scene, Source } from '../components';
import { C, display, mono, p, sans } from '../theme';
import graph from '../data/graph.json';

// 0-6 s. The result first: one real path, internet to cluster-admin, drawn hop by hop.
export const Hook: React.FC = () => {
  const f = useCurrentFrame();
  const nodes = graph.hook.nodes;
  const steps = graph.hook.steps;
  const x0 = 150;
  const x1 = 1770;
  const y = 660;
  const xs = nodes.map((_, i) => x0 + ((x1 - x0) * i) / (nodes.length - 1));
  const draw = p(f, 24, 150, 'inOut');
  const reached = draw * steps;
  const count = Math.min(steps, Math.floor(reached + 0.001));
  const headX = x0 + (x1 - x0) * draw;
  const tech = graph.hook.techniques[Math.min(steps - 1, Math.floor(reached))];
  const done = p(f, 176, 30);
  const name = (n: { name: string }) => n.name.replace(' (0.0.0.0/0)', '').replace(' (platform-ci)', '');

  return (
    <Scene fadeIn={1}>
      <Abs x={120} y={110} style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
        <In at={0} dy={0}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
            <Mark size={34} />
            <Code size={22} color={C.ink2}>
              stores/{graph.cluster}.rl
            </Code>
          </div>
        </In>
      </Abs>

      {/* The count carries the message. */}
      <Abs x={112} y={190} style={{ display: 'flex', alignItems: 'flex-end', gap: 36 }}>
        <div
          style={{
            fontFamily: display,
            fontWeight: 700,
            fontSize: 300,
            lineHeight: 0.8,
            letterSpacing: '-0.06em',
            color: C.ink,
            fontVariantNumeric: 'tabular-nums',
            width: 190,
          }}
        >
          {count}
        </div>
        <div style={{ paddingBottom: 6 }}>
          <Headline size={64}>steps from the internet</Headline>
          <In at={178} dy={12}>
            <Headline size={64}>to full control of the cluster.</Headline>
          </In>
        </div>
      </Abs>

      <svg width={1920} height={1080} style={{ position: 'absolute', inset: 0 }}>
        <line x1={x0} y1={y} x2={x1} y2={y} stroke={C.hairline} strokeWidth={2} />
        <line x1={x0} y1={y} x2={headX} y2={y} stroke={C.danger} strokeWidth={4} strokeLinecap="round" />
        {xs.map((x, i) => {
          const lit = reached >= i - 0.0001 && draw > 0;
          const last = i === nodes.length - 1;
          const pop = p(f, 24 + (150 * i) / steps - 4, 16);
          return (
            <g key={i}>
              <circle cx={x} cy={y} r={last ? 16 : 11} fill={lit ? (last ? C.danger : C.canvas) : C.canvas} stroke={lit ? C.danger : C.strong} strokeWidth={3} />
              {last && done > 0 && <circle cx={x} cy={y} r={16 + 22 * done} fill="none" stroke={C.danger} strokeWidth={2} opacity={0.6 * (1 - done)} />}
              <text
                x={x}
                y={y + 58}
                textAnchor="middle"
                fontFamily={sans}
                fontSize={last ? 26 : 19}
                fontWeight={last ? 600 : 500}
                fill={lit ? (last ? C.danger : C.ink) : C.muted}
                opacity={0.35 + 0.65 * pop}
              >
                {name(nodes[i])}
              </text>
            </g>
          );
        })}
        {draw > 0 && draw < 1 && (
          <text x={Math.max(330, Math.min(headX, 1590))} y={y + 120} textAnchor="middle" fontFamily={mono} fontSize={19} fill={C.ink2}>
            {tech}
          </text>
        )}
      </svg>

      <Abs x={120} y={860}>
        <In at={200}>
          <Label size={28} color={C.ink2}>
            A realistic production setup on AWS. No software bug needed, only permissions it already grants.
          </Label>
        </In>
      </Abs>
      <Source at={20}>Path from shear audit stores/{graph.cluster}.rl</Source>
    </Scene>
  );
};
