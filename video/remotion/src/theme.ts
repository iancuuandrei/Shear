import { Easing, interpolate } from 'remotion';
import { loadFont as loadHanken } from '@remotion/google-fonts/HankenGrotesk';
import { loadFont as loadGeist } from '@remotion/google-fonts/Geist';
import { loadFont as loadGeistMono } from '@remotion/google-fonts/GeistMono';

// Same tokens as packages/web/DESIGN.md (dark): warm obsidian, one cobalt accent,
// red only for a live path to Tier Zero, green for a cut, amber for a detour.
export const C = {
  canvas: '#111214',
  surface: '#17191D',
  elevated: '#1D2026',
  ink: '#F4F4F0',
  ink2: '#B5B8C1',
  muted: '#828692',
  hairline: '#262930',
  strong: '#383D47',
  accent: '#4F8BFF',
  danger: '#FF5C6A',
  safe: '#3ECF8E',
  warn: '#F5A524',
};

export const display = loadHanken('normal', { weights: ['500', '600', '700'], subsets: ['latin'] }).fontFamily;
export const sans = loadGeist('normal', { weights: ['400', '500', '600'], subsets: ['latin'] }).fontFamily;
export const mono = loadGeistMono('normal', { weights: ['400', '500'], subsets: ['latin'] }).fontFamily;

export const FPS = 30;
export const W = 1920;
export const H = 1080;

const out = Easing.bezier(0.16, 1, 0.3, 1);
const inOut = Easing.bezier(0.65, 0, 0.35, 1);

/** 0..1 progress of a move that starts at `start` and lasts `dur` frames (expo-out). */
export const p = (frame: number, start: number, dur: number, easing: 'out' | 'inOut' | 'linear' = 'out') =>
  interpolate(frame, [start, start + dur], [0, 1], {
    extrapolateLeft: 'clamp',
    extrapolateRight: 'clamp',
    easing: easing === 'out' ? out : easing === 'inOut' ? inOut : (x) => x,
  });

export const lerp = (a: number, b: number, t: number) => a + (b - a) * t;

export const fmt = (n: number, digits = 0) =>
  n.toLocaleString('en-US', { minimumFractionDigits: digits, maximumFractionDigits: digits });

/** Mix two #rrggbb colours. */
export const mix = (a: string, b: string, t: number) => {
  const h = (s: string) => [1, 3, 5].map((i) => parseInt(s.slice(i, i + 2), 16));
  const [x, y] = [h(a), h(b)];
  return `rgb(${x.map((v, i) => Math.round(lerp(v, y[i], t))).join(',')})`;
};
