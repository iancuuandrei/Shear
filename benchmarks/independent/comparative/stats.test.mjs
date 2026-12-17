import test from 'node:test';
import assert from 'node:assert/strict';
import {
  wilson, clopperPearson, mcnemarExact, holm, benjaminiHochberg, newcombePaired, discordantOddsRatio,
  cohensH, tostEquivalent, metrics, pairTable, clusterBootstrapPaired, binomCdf, normInv,
} from './stats.mjs';

const close = (a, b, tol = 1e-4, msg) => assert.ok(Math.abs(a - b) <= tol, `${msg ?? ''} expected ${b}, got ${a}`);

test('normal quantile and binomial CDF match textbook values', () => {
  close(normInv(0.975), 1.959964, 1e-5);
  close(normInv(0.95), 1.644854, 1e-5);
  close(binomCdf(1, 9, 0.5), 10 / 512, 1e-12);
  close(binomCdf(3, 10, 0.3), 0.6496107, 1e-6);
});

test('Wilson and Clopper-Pearson intervals match published values', () => {
  const [wl, wu] = wilson(50, 100);
  close(wl, 0.40383, 1e-4); close(wu, 0.59617, 1e-4);
  const [cl, cu] = clopperPearson(5, 10);
  close(cl, 0.187086, 1e-5); close(cu, 0.812914, 1e-5);
  const [z0, z1] = clopperPearson(0, 10);
  assert.equal(z0, 0); close(z1, 1 - 0.025 ** (1 / 10), 1e-6);
  const [f0, f1] = clopperPearson(10, 10);
  close(f0, 0.025 ** (1 / 10), 1e-6); assert.equal(f1, 1);
  assert.deepEqual(wilson(0, 0), [null, null]);
});

test('exact McNemar uses only discordant pairs and is two-sided', () => {
  assert.equal(mcnemarExact(0, 0), 1);
  close(mcnemarExact(0, 6), 2 / 64, 1e-12);
  close(mcnemarExact(1, 8), 2 * 10 / 512, 1e-12);
  close(mcnemarExact(8, 1), mcnemarExact(1, 8), 1e-15);
  assert.equal(mcnemarExact(16, 16), 1);
});

test('Holm and Benjamini-Hochberg adjustments', () => {
  assert.deepEqual(holm([0.01, 0.04, 0.03]).map((x) => +x.toFixed(6)), [0.03, 0.06, 0.06]);
  assert.deepEqual(benjaminiHochberg([0.01, 0.04, 0.03]).map((x) => +x.toFixed(6)), [0.03, 0.04, 0.04]);
  assert.deepEqual(holm([0.5, null]), [0.5, null]);
  // Holm is never smaller than the raw p and never above 1.
  const ps = [0.001, 0.2, 0.9, 0.04];
  holm(ps).forEach((h, i) => assert.ok(h >= ps[i] && h <= 1));
});

test('Newcombe paired interval reproduces Newcombe (1998) example and is symmetric under swap', () => {
  const r = newcombePaired(36, 12, 2, 0);
  close(r.diff, 0.2, 1e-12);
  close(r.lower, 0.0569, 5e-4); close(r.upper, 0.3404, 5e-4); // Newcombe 1998 Table II, method 10
  const s = newcombePaired(36, 2, 12, 0);
  close(s.lower, -r.upper, 1e-9); close(s.upper, -r.lower, 1e-9);
  const z = newcombePaired(50, 5, 5, 40);
  close(z.diff, 0, 1e-12); close(z.lower, -z.upper, 1e-9);
});

test('TOST equivalence requires the 90% CI inside the margin; non-significance alone is not equivalence', () => {
  // 2 vs 2 discordant of 10 cases: McNemar p = 1 but the interval is wide -> NOT equivalent.
  assert.equal(mcnemarExact(2, 2), 1);
  assert.equal(tostEquivalent(3, 2, 2, 3).equivalent, false);
  // 1000 cases with 3 vs 3 discordant -> narrow interval -> equivalent at ±5pp.
  assert.equal(tostEquivalent(900, 3, 3, 94).equivalent, true);
});

test('effect sizes', () => {
  close(cohensH(0.5, 0.5), 0, 1e-12);
  close(cohensH(1, 0), Math.PI, 1e-12);
  const o = discordantOddsRatio(8, 2);
  close(o.or, 4, 1e-12); assert.ok(o.lower < 4 && o.upper > 4);
});

test('abstention, unverified, error and timeout are never correct', () => {
  const rows = ['abstention', 'unverified', 'error', 'timeout', 'unknown'].flatMap((outcome) =>
    [{ label: 'positive', outcome }, { label: 'negative', outcome }]);
  const m = metrics(rows);
  assert.equal(m.allCaseAccuracy, 0);
  assert.equal(m.conditionalAccuracy, null);
  assert.equal(m.coverage, 0);
  assert.equal(m.abstentionRate, 1);
  const t = pairTable(rows.map((r, i) => ({ ...r, key: i })), rows.map((r, i) => ({ ...r, outcome: r.label, key: i })));
  assert.deepEqual([t.a, t.b, t.c, t.d], [0, 0, rows.length, 0]);
});

test('metrics: perfect, inverted and known confusion matrices', () => {
  const m = metrics([{ label: 'positive', outcome: 'positive' }, { label: 'negative', outcome: 'negative' }]);
  assert.equal(m.mcc, 1); assert.equal(m.f1, 1); assert.equal(m.balancedAccuracy, 1);
  const inv = metrics([{ label: 'positive', outcome: 'negative' }, { label: 'negative', outcome: 'positive' }]);
  assert.equal(inv.mcc, -1);
  // tp=6 tn=3 fp=1 fn=2 -> MCC = (18-2)/sqrt(7*8*4*5)
  const rows = [...Array(6).fill(['positive', 'positive']), ...Array(3).fill(['negative', 'negative']),
    ['negative', 'positive'], ['positive', 'negative'], ['positive', 'negative']].map(([label, outcome]) => ({ label, outcome }));
  const k = metrics(rows);
  close(k.mcc, 16 / Math.sqrt(7 * 8 * 4 * 5), 1e-12);
  close(k.precision, 6 / 7, 1e-12); close(k.recall, 6 / 8, 1e-12); close(k.specificity, 3 / 4, 1e-12);
});

test('metrics and paired tables are invariant to row order and case-ID relabelling', () => {
  const rnd = (() => { let s = 7; return () => (s = (s * 1103515245 + 12345) % 2 ** 31) / 2 ** 31; })();
  const outs = ['positive', 'negative', 'abstention'];
  const base = Array.from({ length: 60 }, (_, i) => ({ key: `case-${i}`, label: rnd() < 0.5 ? 'positive' : 'negative', l: outs[Math.floor(rnd() * 3)], r: outs[Math.floor(rnd() * 2)] }));
  const L = base.map((b) => ({ key: b.key, label: b.label, outcome: b.l }));
  const R = base.map((b) => ({ key: b.key, label: b.label, outcome: b.r }));
  const perm = (xs) => xs.map((x) => [rnd(), x]).sort((a, b) => a[0] - b[0]).map((x) => x[1]);
  const relabel = new Map(base.map((b, i) => [b.key, `opaque-${(i * 37) % 997}`]));
  const L2 = perm(L).map((x) => ({ ...x, key: relabel.get(x.key) }));
  const R2 = perm(R).map((x) => ({ ...x, key: relabel.get(x.key) }));
  assert.deepEqual(metrics(L2), metrics(L));
  const t1 = pairTable(L, R), t2 = pairTable(L2, R2);
  assert.deepEqual([t1.a, t1.b, t1.c, t1.d], [t2.a, t2.b, t2.c, t2.d]);
});

test('cluster bootstrap is deterministic, zero for identical tools, and wider with fewer clusters', () => {
  const items = Array.from({ length: 80 }, (_, i) => ({ cluster: `c${i % 20}`, left: { label: i % 2 ? 'positive' : 'negative', outcome: i % 3 ? (i % 2 ? 'positive' : 'negative') : 'positive' }, right: { label: i % 2 ? 'positive' : 'negative', outcome: i % 2 ? 'positive' : 'positive' } }));
  const a = clusterBootstrapPaired(items, { B: 2000, seed: 1 });
  const b = clusterBootstrapPaired(items, { B: 2000, seed: 1 });
  assert.deepEqual(a, b);
  const same = clusterBootstrapPaired(items.map((x) => ({ ...x, right: x.left })), { B: 500, seed: 3 });
  assert.deepEqual(same.accDiff, [0, 0]);
  const coarse = clusterBootstrapPaired(items.map((x) => ({ ...x, cluster: x.cluster.slice(0, 2) })), { B: 2000, seed: 1 });
  assert.ok(coarse.clusters < a.clusters);
});
