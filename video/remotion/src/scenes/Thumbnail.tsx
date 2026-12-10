import React from 'react';
import { AbsoluteFill } from 'remotion';
import { Icon, Mark } from '../components';
import { C, display, sans } from '../theme';

// Devpost thumbnail, 3:2. Read at about 300 px wide, so: the mark, the name, one line, and the
// story in one picture: a path to takeover with one cut that closes it.
export const THUMB = { w: 1500, h: 1000 };

const NODES = [0, 1, 2, 3, 4, 5, 6];
const X0 = 150;
const X1 = 1350;
const Y = 735;
const CUT = 3.5; // the cut sits between node 3 and node 4

export const Thumbnail: React.FC = () => {
  const xs = NODES.map((i) => X0 + ((X1 - X0) * i) / (NODES.length - 1));
  const cx = X0 + ((X1 - X0) * CUT) / (NODES.length - 1);
  return (
    <AbsoluteFill style={{ background: C.canvas }}>
      {/* A soft lift behind the lockup so the mark reads at small sizes. */}
      <div
        style={{
          position: 'absolute',
          left: -200,
          top: -300,
          width: 1100,
          height: 1100,
          borderRadius: '50%',
          background: 'radial-gradient(closest-side, rgba(79,139,255,0.16), rgba(79,139,255,0))',
        }}
      />
      <div style={{ position: 'absolute', left: 150, top: 150, display: 'flex', alignItems: 'center', gap: 44 }}>
        <Mark size={250} />
        <span style={{ fontFamily: display, fontWeight: 700, fontSize: 232, color: C.ink, letterSpacing: '-0.055em', lineHeight: 1 }}>Shear</span>
      </div>
      <div
        style={{
          position: 'absolute',
          left: 150,
          top: 470,
          width: 1200,
          fontFamily: display,
          fontWeight: 700,
          fontSize: 74,
          lineHeight: 1.08,
          letterSpacing: '-0.035em',
          color: C.ink,
        }}
      >
        Every path to takeover.
        <br />
        <span style={{ color: C.ink2 }}>Closed with the fewest changes.</span>
      </div>

      <svg width={THUMB.w} height={THUMB.h} style={{ position: 'absolute', inset: 0 }}>
        {/* Live path up to the cut, closed after it. */}
        <path d={`M ${X0} ${Y} L ${cx - 34} ${Y}`} stroke={C.danger} strokeWidth={7} strokeDasharray="22 16" strokeLinecap="round" />
        <path d={`M ${cx + 34} ${Y} L ${X1} ${Y}`} stroke={C.strong} strokeWidth={7} strokeDasharray="22 16" strokeLinecap="round" />
        {xs.map((x, i) => {
          const live = i < CUT;
          const last = i === NODES.length - 1;
          return (
            <circle
              key={i}
              cx={x}
              cy={Y}
              r={last ? 26 : 18}
              fill={C.canvas}
              stroke={live ? C.danger : last ? C.safe : C.strong}
              strokeWidth={6}
            />
          );
        })}
        <g transform={`translate(${cx} ${Y})`}>
          <circle r={40} fill={C.canvas} stroke={C.safe} strokeWidth={5} />
          <g stroke={C.safe} strokeWidth={5} fill="none" strokeLinecap="round">
            <circle cx={-11} cy={11} r={8} />
            <circle cx={11} cy={11} r={8} />
            <path d="M -6 5 L 14 -18 M 6 5 L -14 -18" />
          </g>
        </g>
      </svg>

      <div style={{ position: 'absolute', left: 150, top: 845, display: 'flex', alignItems: 'center', gap: 18 }}>
        <Icon name="relate" size={46} />
        <span style={{ fontFamily: sans, fontWeight: 600, fontSize: 38, color: C.ink2 }}>Built on Relate by Neo4j</span>
      </div>
    </AbsoluteFill>
  );
};
