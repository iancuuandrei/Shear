// Small, dependency-free descriptive statistics for timing samples.
// Median: mean of the middle two for even n. p95: nearest rank. Quartiles: linear interpolation (type 7).
export function quantile(sorted, q) {
  if (!sorted.length) return null;
  const pos = (sorted.length - 1) * q;
  const lo = Math.floor(pos), hi = Math.ceil(pos);
  return sorted[lo] + (sorted[hi] - sorted[lo]) * (pos - lo);
}

export function describe(samples) {
  const s = samples.filter((x) => Number.isFinite(x)).sort((a, b) => a - b);
  const n = s.length;
  if (!n) return { n: 0, median: null, p95: null, q1: null, q3: null, iqr: null, min: null, max: null, mean: null, cv: null };
  const median = n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2;
  const p95 = s[Math.min(n - 1, Math.ceil(0.95 * n) - 1)];
  const q1 = quantile(s, 0.25), q3 = quantile(s, 0.75);
  const mean = s.reduce((a, b) => a + b, 0) / n;
  const sd = n > 1 ? Math.sqrt(s.reduce((a, b) => a + (b - mean) ** 2, 0) / (n - 1)) : 0;
  const r = (x) => (x == null ? null : Number(x.toFixed(4)));
  return { n, median: r(median), p95: r(p95), q1: r(q1), q3: r(q3), iqr: r(q3 - q1), min: r(s[0]), max: r(s[n - 1]), mean: r(mean), cv: r(mean ? sd / mean : null) };
}

// Ratio of medians plus a paired percentile bootstrap interval of the median ratio (deterministic PRNG).
export function pairedRatio(numer, denom, reps = 2000, seed = 42) {
  const n = Math.min(numer.length, denom.length);
  const ratios = Array.from({ length: n }, (_, i) => numer[i] / denom[i]);
  let state = seed >>> 0;
  const rnd = () => ((state = (Math.imul(state, 1664525) + 1013904223) >>> 0) / 2 ** 32);
  const boot = [];
  for (let b = 0; b < reps; b++) {
    const sample = Array.from({ length: n }, () => ratios[Math.floor(rnd() * n)]);
    boot.push(describe(sample).median);
  }
  boot.sort((a, b) => a - b);
  return { medianPairedRatio: describe(ratios).median, ci95: [quantile(boot, 0.025), quantile(boot, 0.975)].map((x) => Number(x.toFixed(3))), pairs: n };
}

// Ordinary least squares slope of log(y) on log(x): an empirical scaling exponent over the measured range only.
export function logLogSlope(xs, ys) {
  const pts = xs.map((x, i) => [Math.log(x), Math.log(ys[i])]).filter(([a, b]) => Number.isFinite(a) && Number.isFinite(b));
  const n = pts.length;
  if (n < 3) return null;
  const mx = pts.reduce((a, p) => a + p[0], 0) / n, my = pts.reduce((a, p) => a + p[1], 0) / n;
  const sxx = pts.reduce((a, p) => a + (p[0] - mx) ** 2, 0), sxy = pts.reduce((a, p) => a + (p[0] - mx) * (p[1] - my), 0);
  const slope = sxy / sxx;
  const ssTot = pts.reduce((a, p) => a + (p[1] - my) ** 2, 0);
  const ssRes = pts.reduce((a, p) => a + (p[1] - (my + slope * (p[0] - mx))) ** 2, 0);
  return { slope: Number(slope.toFixed(3)), r2: Number((1 - ssRes / ssTot).toFixed(3)), points: n };
}
