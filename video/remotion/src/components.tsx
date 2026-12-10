import React from 'react';
import { AbsoluteFill, Img, staticFile, useCurrentFrame, useVideoConfig } from 'remotion';
import { C, display, mono, p, sans } from './theme';

/** Scene tempo: a scene can run its choreography slower than real frames (2 = half speed). */
const Tempo = React.createContext(1);
/** The scene's frame, in choreography time. */
export const useF = () => useCurrentFrame() / React.useContext(Tempo);

/** Fades a whole scene in and out, so cuts between scenes are calm cross-fades. */
export const Scene: React.FC<{ children: React.ReactNode; fadeIn?: number; fadeOut?: number; tempo?: number }> = ({
  children,
  fadeIn = 12,
  fadeOut = 14,
  tempo = 1,
}) => {
  const f = useCurrentFrame();
  const { durationInFrames } = useVideoConfig();
  const o = Math.min(p(f, 0, fadeIn, 'linear'), 1 - p(f, durationInFrames - fadeOut, fadeOut, 'linear'));
  return (
    <Tempo.Provider value={tempo}>
      <AbsoluteFill style={{ opacity: o, background: C.canvas }}>{children}</AbsoluteFill>
    </Tempo.Provider>
  );
};

/** Enters at frame `at` with a short rise; optionally leaves at `exit`. */
export const In: React.FC<{
  at: number;
  exit?: number;
  dy?: number;
  dx?: number;
  dur?: number;
  style?: React.CSSProperties;
  children: React.ReactNode;
}> = ({ at, exit, dy = 22, dx = 0, dur = 26, style, children }) => {
  const f = useF();
  const a = p(f, at, dur);
  const b = exit === undefined ? 0 : p(f, exit, 14, 'inOut');
  return (
    <div
      style={{
        opacity: a * (1 - b),
        transform: `translate(${(1 - a) * dx}px, ${(1 - a) * dy - b * 12}px)`,
        ...style,
      }}
    >
      {children}
    </div>
  );
};

export const Abs: React.FC<{ x: number; y: number; w?: number; children: React.ReactNode; style?: React.CSSProperties }> = ({
  x,
  y,
  w,
  children,
  style,
}) => <div style={{ position: 'absolute', left: x, top: y, width: w, ...style }}>{children}</div>;

/** The Shearwater mark from packages/web/public/favicon.svg, dark palette. */
export const Mark: React.FC<{ size: number; ink?: string; accent?: string }> = ({ size, ink = C.ink, accent = C.accent }) => (
  <svg width={size} height={size} viewBox="0 0 100 100" fill="none" style={{ display: 'block', flexShrink: 0 }}>
    <path
      fill={ink}
      d="M 91 27 C 83 24.5, 75.5 23.8, 68 25.5 C 57.5 17.5, 42 11, 24 9.5 C 34 20, 44 30.5, 52.5 40.5 C 40.5 48, 28 59, 20 71.5 C 35 64.5, 50 55.5, 61.5 46 C 69 40, 76 35.5, 83.5 32.2 C 87 30.6, 89.5 29.2, 91 27 Z"
    />
    <path fill={ink} opacity={0.46} d="M 42.5 42.2 L 14.5 46.2 L 27.5 50.2 L 45 46.5 Z" />
    <path fill={accent} opacity={0.44} d="M 27 77.5 C 37 70.5, 49.5 64, 64.5 62 C 53.5 66.5, 43 72, 34.5 78.2 Z" />
    <path
      fill={accent}
      d="M 7 85.5 C 16 88.5, 25 87.5, 34 83.5 C 44 79, 54 71.5, 67.5 69.5 C 77 68, 85 70, 92 74.5 C 84 74.8, 76.5 75.8, 67.5 78.8 C 55.5 82.8, 45.5 89.5, 32 91.5 C 21.5 93, 13 90.2, 7 85.5 Z"
    />
  </svg>
);

/** A full-colour brand icon from public/icons. */
export const Icon: React.FC<{ name: string; size: number; style?: React.CSSProperties }> = ({ name, size, style }) => (
  <Img src={staticFile(`icons/${name}.svg`)} style={{ width: size, height: size, objectFit: 'contain', display: 'block', flexShrink: 0, ...style }} />
);

/** A brand icon drawn in one flat colour (rival tools stay neutral; only Shear carries the accent). */
export const MonoIcon: React.FC<{ name: string; size: number; color?: string }> = ({ name, size, color = C.ink2 }) => {
  const url = `url(${staticFile(`icons/${name}.svg`)})`;
  return (
    <div
      style={{
        width: size,
        height: size,
        flexShrink: 0,
        backgroundColor: color,
        WebkitMaskImage: url,
        maskImage: url,
        WebkitMaskSize: 'contain',
        maskSize: 'contain',
        WebkitMaskRepeat: 'no-repeat',
        maskRepeat: 'no-repeat',
        WebkitMaskPosition: 'center',
        maskPosition: 'center',
      }}
    />
  );
};

/** Tools without a published icon get a quiet monogram instead of an invented logo. */
export const Monogram: React.FC<{ text: string; size: number; color?: string }> = ({ text, size, color = C.ink2 }) => (
  <div
    style={{
      width: size,
      height: size,
      borderRadius: size * 0.22,
      border: `1.5px solid ${C.strong}`,
      color,
      fontFamily: display,
      fontWeight: 700,
      fontSize: size * 0.46,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      flexShrink: 0,
      letterSpacing: '-0.03em',
    }}
  >
    {text}
  </div>
);

const ICONS: Record<string, string> = { trivy: 'trivy', kubescape: 'kubescape', kubelinter: 'redhat', kubehound: 'datadog', zizmor: '', grype: '', polaris: '', flat: '' };
const MONO: Record<string, string> = { zizmor: 'z', grype: 'G', polaris: 'P', flat: 'IAM', wiz: 'W', bloodhound: 'BH' };

/** Tool badge: Shear mark in accent, rivals in neutral ink. */
export const ToolBadge: React.FC<{ tool: string; size: number }> = ({ tool, size }) => {
  if (tool === 'shear') return <Mark size={size} />;
  const icon = ICONS[tool];
  if (icon) return <MonoIcon name={icon} size={size * 0.86} />;
  return <Monogram text={MONO[tool] ?? tool[0].toUpperCase()} size={size} />;
};

export const Headline: React.FC<{ size?: number; children: React.ReactNode; style?: React.CSSProperties }> = ({
  size = 64,
  children,
  style,
}) => (
  <div
    style={{
      fontFamily: display,
      fontWeight: 700,
      fontSize: size,
      lineHeight: 1.04,
      letterSpacing: '-0.04em',
      color: C.ink,
      fontVariantNumeric: 'tabular-nums',
      ...style,
    }}
  >
    {children}
  </div>
);

export const Label: React.FC<{ children: React.ReactNode; size?: number; color?: string; style?: React.CSSProperties }> = ({
  children,
  size = 24,
  color = C.muted,
  style,
}) => <div style={{ fontFamily: sans, fontSize: size, color, lineHeight: 1.35, ...style }}>{children}</div>;

export const Code: React.FC<{ children: React.ReactNode; size?: number; color?: string; style?: React.CSSProperties }> = ({
  children,
  size = 20,
  color = C.muted,
  style,
}) => <span style={{ fontFamily: mono, fontSize: size, color, ...style }}>{children}</span>;

/** Source line in the bottom-left corner: where the figures on screen come from. */
export const Source: React.FC<{ children: React.ReactNode; at?: number }> = ({ children, at = 12 }) => (
  <Abs x={120} y={1010}>
    <In at={at} dy={0}>
      <Code size={17} color={C.muted}>
        {children}
      </Code>
    </In>
  </Abs>
);

/** Small persistent brand corner so every frame says what it is. */
export const Corner: React.FC = () => (
  <Abs x={1800 - 220} y={64} w={220} style={{ display: 'flex', justifyContent: 'flex-end', alignItems: 'center', gap: 12 }}>
    <Mark size={30} />
    <span style={{ fontFamily: display, fontWeight: 700, fontSize: 26, color: C.ink, letterSpacing: '-0.04em' }}>Shear</span>
  </Abs>
);

/** The three chapters of the story, pinned top-left so every beat says where it sits. */
export const CHAPTERS = ['Every path', 'Fewest changes', 'The gate'];
export const Chapters: React.FC<{ active: number; at?: number; dim?: boolean }> = ({ active, at = 0, dim }) => {
  const f = useF();
  const a = p(f, at, 20);
  return (
    <Abs x={120} y={52} style={{ display: 'flex', alignItems: 'center', gap: 34, opacity: a }}>
      {CHAPTERS.map((t, i) => {
        const on = i === active && !dim;
        return (
          <div key={t} style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <div
              style={{
                width: 28,
                height: 28,
                borderRadius: 14,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                fontFamily: display,
                fontWeight: 700,
                fontSize: 15,
                background: on ? C.ink : 'transparent',
                color: on ? C.canvas : C.muted,
                border: `1.5px solid ${on ? C.ink : C.strong}`,
              }}
            >
              {i + 1}
            </div>
            <span style={{ fontFamily: sans, fontWeight: on ? 600 : 500, fontSize: 19, color: on ? C.ink : C.muted }}>{t}</span>
          </div>
        );
      })}
    </Abs>
  );
};

/** A window frame: title-bar dots and an optional address. */
export const Window: React.FC<{ x: number; y: number; w: number; h: number; title?: string; children: React.ReactNode; style?: React.CSSProperties }> = ({
  x,
  y,
  w,
  h,
  title,
  children,
  style,
}) => (
  <div
    style={{
      position: 'absolute',
      left: x,
      top: y,
      width: w,
      height: h,
      borderRadius: 16,
      background: C.surface,
      border: `1px solid ${C.strong}`,
      overflow: 'hidden',
      boxShadow: '0 40px 80px rgba(0,0,0,0.45)',
      ...style,
    }}
  >
    <div style={{ height: 44, display: 'flex', alignItems: 'center', gap: 8, padding: '0 18px', borderBottom: `1px solid ${C.hairline}`, background: C.elevated }}>
      {[0, 1, 2].map((i) => (
        <div key={i} style={{ width: 11, height: 11, borderRadius: 6, background: C.strong }} />
      ))}
      {title && (
        <div style={{ flex: 1, display: 'flex', justifyContent: 'center', marginRight: 50 }}>
          <span style={{ fontFamily: mono, fontSize: 15, color: C.ink2, background: C.canvas, borderRadius: 8, padding: '5px 18px' }}>{title}</span>
        </div>
      )}
    </div>
    <div style={{ position: 'relative', height: h - 44 }}>{children}</div>
  </div>
);
