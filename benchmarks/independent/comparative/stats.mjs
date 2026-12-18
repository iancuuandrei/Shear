// Pure statistical primitives for the comparative re-analysis.
// No imports from @shear/core or from the earlier independent scorer: every formula is re-derived here so
// that agreement with the earlier scorer is a genuine cross-check, not a shared-code tautology.

export const DEFINITIVE = new Set(['positive', 'negative']);

// ---------------------------------------------------------------------------- special functions
const LANCZOS = [676.5203681218851, -1259.1392167224028, 771.32342877765313, -176.61502916214059,
  12.507343278686905, -0.13857109526572012, 9.9843695780195716e-6, 1.5056327351493116e-7];
export function logGamma(x) {
  if (x < 0.5) return Math.log(Math.PI / Math.sin(Math.PI * x)) - logGamma(1 - x);
  x -= 1;
  let a = 0.99999999999980993;
  const t = x + 7.5;
  for (let i = 0; i < 8; i++) a += LANCZOS[i] / (x + i + 1);
  return 0.5 * Math.log(2 * Math.PI) + (x + 0.5) * Math.log(t) - t + Math.log(a);
}
export function logChoose(n, k) { return logGamma(n + 1) - logGamma(k + 1) - logGamma(n - k + 1); }
export function binomPmf(k, n, p) {
  if (k < 0 || k > n) return 0;
  if (p === 0) return k === 0 ? 1 : 0;
  if (p === 1) return k === n ? 1 : 0;
  return Math.exp(logChoose(n, k) + k * Math.log(p) + (n - k) * Math.log(1 - p));
}
export function binomCdf(k, n, p) {
  if (k < 0) return 0;
  if (k >= n) return 1;
  let s = 0;
  for (let i = 0; i <= k; i++) s += binomPmf(i, n, p);
  return Math.min(1, s);
}
// Inverse standard normal (Acklam), used only to turn confidence levels into z.
export function normInv(p) {
  const a = [-3.969683028665376e1, 2.209460984245205e2, -2.759285104469687e2, 1.383577518672690e2, -3.066479806614716e1, 2.506628277459239];
  const b = [-5.447609879822406e1, 1.615858368580409e2, -1.556989798598866e2, 6.680131188771972e1, -1.328068155288572e1];
  const c = [-7.784894002430293e-3, -3.223964580411365e-1, -2.400758277161838, -2.549732539343734, 4.374664141464968, 2.938163982698783];
  const d = [7.784695709041462e-3, 3.224671290700398e-1, 2.445134137142996, 3.754408661907416];
  const pl = 0.02425;
  if (p < pl) { const q = Math.sqrt(-2 * Math.log(p)); return (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1); }
  if (p > 1 - pl) return -normInv(1 - p);
  const q = p - 0.5, r = q * q;
  return (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * q / (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1);
}

// ---------------------------------------------------------------------------- intervals
export function wilson(k, n, conf = 0.95) {
  if (!n) return [null, null];
  const z = normInv(1 - (1 - conf) / 2);
  const p = k / n, z2 = z * z;
  const centre = (p + z2 / (2 * n)) / (1 + z2 / n);
  const half = (z * Math.sqrt(p * (1 - p) / n + z2 / (4 * n * n))) / (1 + z2 / n);
  return [Math.max(0, centre - half), Math.min(1, centre + half)];
}
// Exact Clopper-Pearson via bisection on the binomial CDF.
export function clopperPearson(k, n, conf = 0.95) {
  if (!n) return [null, null];
  const alpha = 1 - conf;
  const solve = (f) => { let lo = 0, hi = 1; for (let i = 0; i < 100; i++) { const m = (lo + hi) / 2; if (f(m)) hi = m; else lo = m; } return (lo + hi) / 2; };
  const lower = k === 0 ? 0 : solve((p) => 1 - binomCdf(k - 1, n, p) >= alpha / 2);
  const upper = k === n ? 1 : solve((p) => binomCdf(k, n, p) <= alpha / 2);
  return [lower, upper];
}

// ---------------------------------------------------------------------------- paired tests
// Exact two-sided McNemar: under H0 the discordant pairs split Bin(b+c, 1/2).
export function mcnemarExact(b, c) {
  const n = b + c;
  if (n === 0) return 1;
  return Math.min(1, 2 * binomCdf(Math.min(b, c), n, 0.5));
}
export function holm(ps) {
  const idx = ps.map((p, i) => [p, i]).filter(([p]) => p !== null && p !== undefined).sort((x, y) => x[0] - y[0]);
  const out = ps.map(() => null);
  let running = 0;
  idx.forEach(([p, i], r) => { running = Math.max(running, Math.min(1, (idx.length - r) * p)); out[i] = running; });
  return out;
}
export function benjaminiHochberg(ps) {
  const idx = ps.map((p, i) => [p, i]).filter(([p]) => p !== null && p !== undefined).sort((x, y) => x[0] - y[0]);
  const m = idx.length, out = ps.map(() => null);
  let running = 1;
  for (let r = m - 1; r >= 0; r--) { const [p, i] = idx[r]; running = Math.min(running, (m * p) / (r + 1)); out[i] = Math.min(1, running); }
  return out;
}
// Newcombe (1998) method 10: CI for a paired difference of proportions p1 - p2.
// a = both correct, b = left only, c = right only, d = neither.
export function newcombePaired(a, b, c, d, conf = 0.95) {
  const n = a + b + c + d;
  if (!n) return { diff: null, lower: null, upper: null };
  const p1 = (a + b) / n, p2 = (a + c) / n;
  const [l1, u1] = wilson(a + b, n, conf), [l2, u2] = wilson(a + c, n, conf);
  const denom = Math.sqrt((a + b) * (c + d) * (a + c) * (b + d));
  let num = a * d - b * c;
  if (num > 0) num = Math.max(num - n / 2, 0);
  const phi = denom === 0 ? 0 : num / denom;
  const dl = Math.sqrt(Math.max(0, (p1 - l1) ** 2 - 2 * phi * (p1 - l1) * (u2 - p2) + (u2 - p2) ** 2));
  const eu = Math.sqrt(Math.max(0, (u1 - p1) ** 2 - 2 * phi * (u1 - p1) * (p2 - l2) + (p2 - l2) ** 2));
  const diff = p1 - p2;
  return { diff, lower: Math.max(-1, diff - dl), upper: Math.min(1, diff + eu) };
}
// Conditional odds ratio of discordant pairs (b/c) with exact Clopper-Pearson-derived CI.
export function discordantOddsRatio(b, c, conf = 0.95) {
  if (b + c === 0) return { or: null, lower: null, upper: null };
  const [lo, hi] = clopperPearson(b, b + c, conf);
  const t = (p) => (p >= 1 ? Infinity : p / (1 - p));
  return { or: c === 0 ? Infinity : b / c, lower: t(lo), upper: t(hi) };
}
export function cohensH(p1, p2) {
  if (p1 === null || p2 === null || p1 === undefined || p2 === undefined) return null;
  return 2 * Math.asin(Math.sqrt(p1)) - 2 * Math.asin(Math.sqrt(p2));
}
// Two one-sided tests via the (1 - 2*alpha) paired interval: equivalent iff the interval lies within ±margin.
export function tostEquivalent(a, b, c, d, margin = 0.05, alpha = 0.05) {
  const ci = newcombePaired(a, b, c, d, 1 - 2 * alpha);
  return { equivalent: ci.lower !== null && ci.lower > -margin && ci.upper < margin, ci90: [ci.lower, ci.upper], margin };
}

// ---------------------------------------------------------------------------- classification metrics
// rows: [{label, outcome, weight?}]. Non-definitive outcomes (abstention, unverified, error, timeout, unknown)
// are NEVER counted as correct; they reduce coverage and all-case accuracy.
export function confusion(rows) {
  const c = { n: 0, positives: 0, negatives: 0, tp: 0, tn: 0, fp: 0, fn: 0, nondecided: 0, nondecidedPositive: 0, nondecidedNegative: 0, byOutcome: {} };
  for (const r of rows) {
    const w = r.weight ?? 1;
    c.n += w;
    c.byOutcome[r.outcome] = (c.byOutcome[r.outcome] ?? 0) + w;
    if (r.label === 'positive') c.positives += w; else c.negatives += w;
    if (!DEFINITIVE.has(r.outcome)) { c.nondecided += w; if (r.label === 'positive') c.nondecidedPositive += w; else c.nondecidedNegative += w; continue; }
    if (r.label === 'positive') { if (r.outcome === 'positive') c.tp += w; else c.fn += w; }
    else { if (r.outcome === 'negative') c.tn += w; else c.fp += w; }
  }
  return c;
}
const div = (a, b) => (b > 0 ? a / b : null);
export function metricsFromConfusion(c) {
  const decided = c.tp + c.tn + c.fp + c.fn;
  const precision = div(c.tp, c.tp + c.fp);
  const recall = div(c.tp, c.tp + c.fn); // conditional on a definitive decision
  const specificity = div(c.tn, c.tn + c.fp);
  const f1 = precision !== null && recall !== null && precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : (c.tp === 0 && (c.fp + c.fn) > 0 ? 0 : null);
  const den = Math.sqrt((c.tp + c.fp) * (c.tp + c.fn) * (c.tn + c.fp) * (c.tn + c.fn));
  return {
    n: c.n, decided, tp: c.tp, tn: c.tn, fp: c.fp, fn: c.fn, nondecided: c.nondecided,
    coverage: div(decided, c.n), abstentionRate: div(c.nondecided, c.n),
    allCaseAccuracy: div(c.tp + c.tn, c.n), conditionalAccuracy: div(c.tp + c.tn, decided),
    precision, recall, recallAllCase: div(c.tp, c.positives), specificity, specificityAllCase: div(c.tn, c.negatives),
    f1, balancedAccuracy: recall !== null && specificity !== null ? (recall + specificity) / 2 : null,
    mcc: den > 0 ? (c.tp * c.tn - c.fp * c.fn) / den : null,
  };
}
export function metrics(rows) { return metricsFromConfusion(confusion(rows)); }

// Paired correctness table between two tools on the same cases (keyed by case key).
export function pairTable(leftRows, rightRows, keyFn = (r) => r.key) {
  const right = new Map(rightRows.map((r) => [keyFn(r), r]));
  let a = 0, b = 0, c = 0, d = 0, missing = 0;
  for (const l of leftRows) {
    const r = right.get(keyFn(l));
    if (!r) { missing++; continue; }
    const lc = DEFINITIVE.has(l.outcome) && l.outcome === l.label;
    const rc = DEFINITIVE.has(r.outcome) && r.outcome === r.label;
    if (lc && rc) a++; else if (lc) b++; else if (rc) c++; else d++;
  }
  return { a, b, c, d, n: a + b + c + d, missing };
}

// ---------------------------------------------------------------------------- bootstrap
export function mulberry32(seed) {
  let t = seed >>> 0;
  return () => { t = (t + 0x6D2B79F5) >>> 0; let x = t; x = Math.imul(x ^ (x >>> 15), x | 1); x ^= x + Math.imul(x ^ (x >>> 7), x | 61); return ((x ^ (x >>> 14)) >>> 0) / 4294967296; };
}
export function quantile(sorted, q) {
  if (!sorted.length) return null;
  const pos = (sorted.length - 1) * q, lo = Math.floor(pos), hi = Math.ceil(pos);
  return sorted[lo] + (sorted[hi] - sorted[lo]) * (pos - lo);
}
// Cluster (block) percentile bootstrap of paired differences. `items` = [{cluster, left:{label,outcome}, right:{...}}].
// Returns CIs for allCaseAccuracy difference and MCC difference. Clusters are resampled with replacement.
export function clusterBootstrapPaired(items, { B = 10000, seed = 20261218, conf = 0.95 } = {}) {
  const clusters = new Map();
  for (const it of items) {
    let s = clusters.get(it.cluster);
    if (!s) { s = { n: 0, lc: 0, rc: 0, L: [0, 0, 0, 0], R: [0, 0, 0, 0] }; clusters.set(it.cluster, s); }
    s.n++;
    for (const [side, acc, cm] of [['left', 'lc', 'L'], ['right', 'rc', 'R']]) {
      const o = it[side];
      const correct = DEFINITIVE.has(o.outcome) && o.outcome === o.label;
      if (correct) s[acc]++;
      if (DEFINITIVE.has(o.outcome)) {
        const k = o.label === 'positive' ? (o.outcome === 'positive' ? 0 : 3) : (o.outcome === 'negative' ? 1 : 2);
        s[cm][k]++;
      }
    }
  }
  const list = [...clusters.values()];
  const K = list.length;
  const mcc = (m) => { const [tp, tn, fp, fn] = m; const den = Math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)); return den > 0 ? (tp * tn - fp * fn) / den : null; };
  const rnd = mulberry32(seed);
  const dAcc = [], dMcc = [];
  for (let b = 0; b < B; b++) {
    let n = 0, lc = 0, rc = 0; const L = [0, 0, 0, 0], R = [0, 0, 0, 0];
    for (let k = 0; k < K; k++) {
      const s = list[Math.floor(rnd() * K)];
      n += s.n; lc += s.lc; rc += s.rc;
      for (let j = 0; j < 4; j++) { L[j] += s.L[j]; R[j] += s.R[j]; }
    }
    dAcc.push((lc - rc) / n);
    const ml = mcc(L), mr = mcc(R);
    if (ml !== null && mr !== null) dMcc.push(ml - mr);
  }
  dAcc.sort((x, y) => x - y); dMcc.sort((x, y) => x - y);
  const lo = (1 - conf) / 2, hi = 1 - lo;
  return { clusters: K, B, seed, accDiff: [quantile(dAcc, lo), quantile(dAcc, hi)],
    mccDiff: dMcc.length ? [quantile(dMcc, lo), quantile(dMcc, hi)] : [null, null], mccDefinedResamples: dMcc.length };
}
