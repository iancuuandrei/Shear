import React from 'react';
import { getInputProps, useCurrentFrame } from 'remotion';
import { Abs, Corner, Headline, In, Label, Scene, Source, ToolBadge } from '../components';
import { C, display, fmt, lerp, p } from '../theme';
import n from '../data/numbers.json';

// 6-14 s. Scanners see files, not paths: every alert is a dot, then only one stays.
const COLS = 150;
const PITCH = 7;
const DOT = 4;
const GX = 720;
const GY = 300;
const T_KEEP = 215;

export const Noise: React.FC = () => {
  const f = useCurrentFrame();
  const { trivy, grype, callGraph, reductionVsTrivyPct, images } = n.funnel;

  const fillA = p(f, 12, 90, 'inOut'); // Trivy count
  const fillB = p(f, 120, 70, 'inOut'); // up to Grype count
  const shown = Math.round(lerp(0, trivy, fillA) + lerp(0, grype - trivy, fillB));
  const collapse = p(f, T_KEEP - 10, 44, 'inOut');
  const rows = Math.ceil(grype / COLS);
  const full = Math.floor(shown / COLS);
  const rest = shown % COLS;
  const trivyRows = Math.floor(trivy / COLS);
  const trivyRest = trivy % COLS;

  // The one finding that is reachable from the internet through real code.
  const keep = 4170;
  const kx = GX + (keep % COLS) * PITCH;
  const ky = GY + Math.floor(keep / COLS) * PITCH;
  const grow = p(f, T_KEEP + 10, 34);

  const row = (tool: string, name: string, value: number, at: number, color: string, sub: string) => (
    <In at={at} dy={16}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 20, height: 92 }}>
        <div style={{ width: 52, display: 'flex', justifyContent: 'center' }}>
          <ToolBadge tool={tool} size={46} />
        </div>
        <div style={{ flex: 1 }}>
          <div style={{ fontFamily: display, fontWeight: 600, fontSize: 30, color: C.ink, letterSpacing: '-0.02em' }}>{name}</div>
          <Label size={19}>{sub}</Label>
        </div>
        <div style={{ fontFamily: display, fontWeight: 700, fontSize: 64, color, letterSpacing: '-0.04em', fontVariantNumeric: 'tabular-nums' }}>
          {fmt(value)}
        </div>
      </div>
    </In>
  );

  const trivyShown = Math.min(trivy, shown);
  const grypeShown = shown;

  return (
    <Scene>
      <Corner />
      <Abs x={120} y={120} w={1300}>
        <In at={0}>
          <Headline size={64}>Scanners bury you in warnings.</Headline>
        </In>
        <In at={T_KEEP}>
          <Headline size={64}>Shear keeps the one an attacker can use.</Headline>
        </In>
      </Abs>

      <Abs x={120} y={330} w={520}>
        {row('trivy', 'Trivy', trivyShown, 6, C.ink, 'warnings')}
        <div style={{ height: 1, background: C.hairline }} />
        {row('grype', 'Grype', grypeShown, 110, C.ink, 'warnings')}
        <div style={{ height: 1, background: C.hairline, opacity: p(f, T_KEEP, 20) }} />
        {row('shear', 'Shear', callGraph, T_KEEP + 6, C.danger, 'can actually be reached by an attacker')}
      </Abs>

      <svg width={1920} height={1080} style={{ position: 'absolute', inset: 0 }}>
        <defs>
          <pattern id="dots" width={PITCH} height={PITCH} patternUnits="userSpaceOnUse" x={GX} y={GY}>
            <rect width={DOT} height={DOT} rx={1} fill={C.strong} />
          </pattern>
          <pattern id="dotsT" width={PITCH} height={PITCH} patternUnits="userSpaceOnUse" x={GX} y={GY}>
            <rect width={DOT} height={DOT} rx={1} fill={C.muted} />
          </pattern>
        </defs>
        <g opacity={1 - collapse * (getInputProps().deck ? 0.5 : 0.86)}>
          <rect x={GX} y={GY} width={COLS * PITCH} height={full * PITCH} fill="url(#dots)" />
          <rect x={GX} y={GY + full * PITCH} width={rest * PITCH} height={PITCH} fill="url(#dots)" />
          {/* Trivy's share, brighter, so both counts read on one wall. */}
          <rect x={GX} y={GY} width={COLS * PITCH} height={Math.min(full, trivyRows) * PITCH} fill="url(#dotsT)" opacity={fillA > 0 ? 1 : 0} />
          {full >= trivyRows && <rect x={GX} y={GY + trivyRows * PITCH} width={trivyRest * PITCH} height={PITCH} fill="url(#dotsT)" />}
        </g>
        {grow > 0 && (
          <g>
            <circle cx={kx + DOT / 2} cy={ky + DOT / 2} r={3 + 13 * grow} fill={C.danger} />
            <circle cx={kx + DOT / 2} cy={ky + DOT / 2} r={3 + 40 * grow} fill="none" stroke={C.danger} strokeWidth={1.5} opacity={0.5 * (1 - grow)} />
          </g>
        )}
        <text x={GX} y={GY - 22} fontFamily={display} fontSize={22} fill={C.muted} opacity={p(f, 10, 20)}>
          {`Every dot is one warning, from ${images} real container images`}
        </text>
        <text x={GX} y={GY + rows * PITCH + 46} fontFamily={display} fontWeight={700} fontSize={22} fill={C.muted} opacity={p(f, 150, 20)}>
          {`${fmt(grype)} dots`}
        </text>
      </svg>

      <Abs x={GX + COLS * PITCH - 560} y={GY + rows * PITCH + 70} w={560} style={{ textAlign: 'right' }}>
        <In at={T_KEEP + 40}>
          <div style={{ fontFamily: display, fontWeight: 700, fontSize: 132, color: C.ink, letterSpacing: '-0.05em', lineHeight: 1 }}>
            {'−'}
            {reductionVsTrivyPct}%
          </div>
          <Label size={22}>fewer warnings than Trivy, every real case still caught</Label>
        </In>
      </Abs>
      <Source>benchmarks/results/v3-head-to-head.json · protocol F6b</Source>
    </Scene>
  );
};
