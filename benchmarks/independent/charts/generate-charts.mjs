#!/usr/bin/env node
// Publication charts for docs/benchmarks.md and README.md, generated from machine-readable evidence only.
// Output: docs/assets/benchmarks/*.svg. Each SVG carries its own light/dark styles (prefers-color-scheme) and a
// transparent background so it renders on GitHub in both themes. Axes are linear and start at 0 unless stated in the
// chart's own axis title; no range is cropped to exaggerate a difference.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const OUT = path.join(ROOT, 'docs/assets/benchmarks');
const CA = path.join(ROOT, 'benchmarks/results/complete-audit');
const J = (p) => JSON.parse(fs.readFileSync(path.join(CA, p), 'utf8'));
const comp = J('comparative/comparative.json');
const math = J('math-post-fix/math-verification.json');
const cyc = J('cyclonus/cyclonus-investigation.json').contracts;
const f6a = J('f6a/f6a-investigation.json').summary;
const defdom = J('def-dom-01/def-dom-01-validation.json');

const THEMES = {
  light: { text: '#1f2328', muted: '#59636e', axis: '#d1d9e0', grid: '#eaeef2', comp: '#8c959f', accent: '#0d9488', fp: '#cf222e', fn: '#9a6700' },
  dark: { text: '#e6edf3', muted: '#9198a1', axis: '#3d444d', grid: '#262c36', comp: '#9198a1', accent: '#2dd4bf', fp: '#ff7b72', fn: '#d29922' },
};
let T = THEMES.light;
const style = () => `<style>
  .bg{fill:none} .t{font:600 15px system-ui,-apple-system,'Segoe UI',sans-serif;fill:${T.text}}
  .s{font:12px system-ui,-apple-system,'Segoe UI',sans-serif;fill:${T.muted}} .l{font:12px system-ui,-apple-system,'Segoe UI',sans-serif;fill:${T.text}}
  .lb{font:600 12px system-ui,-apple-system,'Segoe UI',sans-serif;fill:${T.accent}} .ax{stroke:${T.axis};stroke-width:1} .g{stroke:${T.grid};stroke-width:1}
  .c{fill:${T.comp}} .cs{stroke:${T.comp};stroke-width:2} .a{fill:${T.accent}} .as{stroke:${T.accent};stroke-width:2.5} .band{fill:${T.accent};fill-opacity:.12}
  .fp{fill:${T.fp};fill-opacity:.8} .fn{fill:${T.fn};fill-opacity:.8} .ok{fill:${T.accent}} .ab{fill:${T.comp};fill-opacity:.45} .n{font:600 10px system-ui,sans-serif;fill:${T.text}}
</style>`;
const svg = (w, h, body, title) => `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" role="img" aria-label="${title}">\n<title>${title}</title>\n${style()}\n<rect class="bg" width="${w}" height="${h}"/>\n${body}\n</svg>\n`;
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;');
const pct = (x) => `${(100 * x).toFixed(1)}%`;
const LABEL = {
  'shear-path': 'Shear', 'trivy-security': 'Trivy (security)', 'trivy-default-hc': 'Trivy (default)', 'polaris-security': 'Polaris (security)',
  'polaris-default-danger': 'Polaris (default)', 'kube-linter-security': 'KubeLinter (security)', 'kube-linter-default': 'KubeLinter (default)',
  'kubescape-security': 'Kubescape (security)', 'kubescape-default-hc': 'Kubescape (default)',
};
const pool = comp.metrics.filter((m) => m.scopeId === 'external-k8s-pool' && m.variant === 'canonicalDedup' && LABEL[m.tool])
  .sort((a, b) => b.allCaseAccuracy - a.allCaseAccuracy);
const n = pool[0].n;
const files = {};
function build() {

// 1. Precision vs recall (both axes 50-100%, identical scale)
{
  const W = 880, H = 470, x0 = 70, y0 = 70, pw = 560, ph = 340, lo = 0.5;
  const X = (v) => x0 + ((v - lo) / (1 - lo)) * pw, Y = (v) => y0 + ph - ((v - lo) / (1 - lo)) * ph;
  let b = `<text class="t" x="20" y="28">Precision vs recall, ${n} distinct external Kubernetes manifests</text>
<text class="s" x="20" y="48">Both axes 50–100% on the same scale. Up and right is better. Recall and precision computed on decided cases.</text>`;
  for (let v = 0.5; v <= 1.0001; v += 0.1) {
    b += `<line class="g" x1="${X(v)}" y1="${y0}" x2="${X(v)}" y2="${y0 + ph}"/><line class="g" x1="${x0}" y1="${Y(v)}" x2="${x0 + pw}" y2="${Y(v)}"/>`;
    b += `<text class="s" x="${X(v)}" y="${y0 + ph + 18}" text-anchor="middle">${Math.round(v * 100)}%</text><text class="s" x="${x0 - 8}" y="${Y(v) + 4}" text-anchor="end">${Math.round(v * 100)}%</text>`;
  }
  b += `<line class="ax" x1="${x0}" y1="${y0 + ph}" x2="${x0 + pw}" y2="${y0 + ph}"/><line class="ax" x1="${x0}" y1="${y0}" x2="${x0}" y2="${y0 + ph}"/>`;
  b += `<text class="s" x="${x0 + pw / 2}" y="${H - 12}" text-anchor="middle">Recall</text><text class="s" transform="translate(18 ${y0 + ph / 2}) rotate(-90)" text-anchor="middle">Precision</text>`;
  pool.forEach((m, i) => {
    const cx = X(m.recall), cy = Y(m.precision), isS = m.tool === 'shear-path';
    b += `<circle class="${isS ? 'a' : 'c'}" cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="${isS ? 8 : 6}"/>`;
    b += `<text class="n" x="${cx.toFixed(1)}" y="${(cy - 10).toFixed(1)}" text-anchor="middle">${i + 1}</text>`;
    const ly = y0 + 6 + i * 26;
    b += `<text class="${isS ? 'lb' : 'l'}" x="${x0 + pw + 24}" y="${ly}">${i + 1}  ${esc(LABEL[m.tool])}</text>`;
    b += `<text class="s" x="${x0 + pw + 40}" y="${ly + 13}">P ${pct(m.precision)} · R ${pct(m.recall)}</text>`;
  });
  files['precision-recall.svg'] = svg(W, H, b, `Precision versus recall on ${n} external Kubernetes manifests`);
}

// 2. Accuracy with Wilson 95% intervals (0-100%)
{
  const W = 720, rowH = 30, top = 70, x0 = 200, pw = 470, H = top + rowH * pool.length + 40;
  const X = (v) => x0 + v * pw;
  let b = `<text class="t" x="20" y="28">All-case accuracy with 95% Wilson intervals (n = ${n})</text>
<text class="s" x="20" y="48">Axis 0–100%. Abstentions count as incorrect. Shear and Trivy (security) are practically equivalent (TOST, ±5 pp).</text>`;
  for (let v = 0; v <= 1.0001; v += 0.25) b += `<line class="g" x1="${X(v)}" y1="${top - 10}" x2="${X(v)}" y2="${top + rowH * pool.length}"/><text class="s" x="${X(v)}" y="${top + rowH * pool.length + 18}" text-anchor="middle">${v * 100}%</text>`;
  pool.forEach((m, i) => {
    const y = top + i * rowH + 10, isS = m.tool === 'shear-path';
    b += `<text class="${isS ? 'lb' : 'l'}" x="${x0 - 12}" y="${y + 4}" text-anchor="end">${esc(LABEL[m.tool])}</text>`;
    b += `<line class="${isS ? 'as' : 'cs'}" x1="${X(m.allCaseAccuracyCiLow).toFixed(1)}" y1="${y}" x2="${X(m.allCaseAccuracyCiHigh).toFixed(1)}" y2="${y}"/>`;
    b += `<circle class="${isS ? 'a' : 'c'}" cx="${X(m.allCaseAccuracy).toFixed(1)}" cy="${y}" r="${isS ? 6 : 4.5}"/>`;
    b += `<text class="s" x="${X(1) + 6}" y="${y + 4}">${pct(m.allCaseAccuracy)}</text>`;
  });
  files['accuracy-intervals.svg'] = svg(W + 50, H, b, `Accuracy with confidence intervals on ${n} external manifests`);
}

// 3. False positives and false negatives (counts, axis from 0)
{
  const W = 720, rowH = 30, top = 76, x0 = 200, pw = 420, H = top + rowH * pool.length + 40;
  const max = Math.max(...pool.map((m) => m.fp + m.fn + m.nondecided));
  const scale = pw / max;
  let b = `<text class="t" x="20" y="28">Errors by type (n = ${n}; counts, axis from 0)</text>
<text class="s" x="20" y="48"><tspan class="fp">■</tspan> false positives  <tspan class="fn">■</tspan> false negatives  <tspan class="ab">■</tspan> abstentions</text>`;
  pool.forEach((m, i) => {
    const y = top + i * rowH, isS = m.tool === 'shear-path';
    b += `<text class="${isS ? 'lb' : 'l'}" x="${x0 - 12}" y="${y + 14}" text-anchor="end">${esc(LABEL[m.tool])}</text>`;
    let x = x0;
    for (const [cls, v] of [['fp', m.fp], ['fn', m.fn], ['ab', m.nondecided]]) { if (v) b += `<rect class="${cls}" x="${x.toFixed(1)}" y="${y + 3}" width="${(v * scale).toFixed(1)}" height="16"/>`; x += v * scale; }
    b += `<text class="s" x="${(x + 6).toFixed(1)}" y="${y + 15}">${m.fp} FP · ${m.fn} FN${m.nondecided ? ` · ${m.nondecided} abstain` : ''}</text>`;
  });
  files['error-profile.svg'] = svg(W + 40, H, b, 'False positives and false negatives per tool configuration');
}

// 4. Sensitivity forest plot: Shear minus Trivy (security), both populations
{
  const variants = [
    ['canonicalDedup', 'Primary: 253 distinct inputs'], ['original', 'All 257 recorded observations'],
    ['familyDedupDrop', 'Spec-family dedup (193)'], ['familyDedupMajority', 'Spec-family dedup, majority label (194)'],
    ['canonicalDedup+gtExcludeDisputed', '253 base, disputed labels excluded'], ['gtExcludeDisputed', '257 base, disputed labels excluded'],
    ['canonicalDedup+gtFlipDisputed', '253 base, disputed labels flipped'], ['gtFlipDisputed', '257 base, disputed labels flipped'],
    ['LODO-without-S01-badpods', '253 base, without BadPods'], ['original+LODO-without-S01-badpods', '257 base, without BadPods'],
    ['LODO-without-S04-checkov-k8s', '253 base, without Checkov'], ['LODO-without-S05-trivy-k8s', '253 base, without Trivy fixtures'],
    ['LODO-without-S06-kubescape-rego', 'Without Kubescape Rego (no duplicates left)'],
  ];
  const rows = variants.map(([v, label]) => ({ label, p: comp.pairwise.find((r) => r.scopeId === 'external-k8s-pool' && r.variant === v && r.left === 'shear-path' && r.right === 'trivy-security') })).filter((r) => r.p);
  const W = 760, rowH = 26, top = 78, x0 = 300, pw = 380, lim = 0.15, H = top + rowH * rows.length + 44;
  const X = (v) => x0 + ((v + lim) / (2 * lim)) * pw;
  let b = `<text class="t" x="20" y="28">Accuracy difference, Shear − Trivy (security), with 95% CI</text>
<text class="s" x="20" y="48">Shaded band = ±5 pp equivalence margin. ● TOST-equivalent  ○ not established. Symmetric axis −15 to +15 pp.</text>`;
  b += `<rect class="band" x="${X(-0.05)}" y="${top - 12}" width="${X(0.05) - X(-0.05)}" height="${rowH * rows.length + 4}"/>`;
  for (const v of [-0.15, -0.1, -0.05, 0, 0.05, 0.1, 0.15]) b += `<line class="${v === 0 ? 'ax' : 'g'}" x1="${X(v)}" y1="${top - 12}" x2="${X(v)}" y2="${top + rowH * rows.length - 8}"/><text class="s" x="${X(v)}" y="${top + rowH * rows.length + 12}" text-anchor="middle">${v > 0 ? '+' : ''}${Math.round(v * 100)}</text>`;
  b += `<text class="s" x="${X(0)}" y="${H - 8}" text-anchor="middle">percentage points</text>`;
  rows.forEach(({ label, p }, i) => {
    const y = top + i * rowH, eq = p.tostEquivalent5pp, primary = i === 0;
    b += `<text class="${primary ? 'lb' : 'l'}" x="${x0 - 14}" y="${y + 4}" text-anchor="end">${esc(label)} (n = ${p.n})</text>`;
    b += `<line class="as" x1="${X(Math.max(-lim, p.accDiffCiLow)).toFixed(1)}" y1="${y}" x2="${X(Math.min(lim, p.accDiffCiHigh)).toFixed(1)}" y2="${y}"/>`;
    b += eq ? `<circle class="a" cx="${X(p.accDiff).toFixed(1)}" cy="${y}" r="5"/>` : `<circle cx="${X(p.accDiff).toFixed(1)}" cy="${y}" r="5" fill="none" class="as"/>`;
    b += `<text class="s" x="${X(lim) + 8}" y="${y + 4}">${p.accDiff >= 0 ? '+' : '−'}${Math.abs(100 * p.accDiff).toFixed(1)}</text>`;
  });
  files['sensitivity-trivy.svg'] = svg(W + 40, H, b, 'Sensitivity of the Shear versus Trivy accuracy comparison');
}

// 5. Coverage vs conditional accuracy (abstaining verifiers)
{
  const items = [
    ['Cyclonus NetworkPolicy (243 cells)', cyc.original], ['Cyclonus, policy-consistent evidence (diagnostic)', cyc.oracleConsistentAuxiliaryCoverage],
    ['Call-graph reachability F6a (40)', f6a.original.strict], ['F6a with inventory attestation (diagnostic)', f6a.attestedInventory.strict],
  ].map(([label, c]) => ({ label, coverage: c.decided / c.total, cond: (c.tp + c.tn) / c.decided, wrong: c.fp + c.fn }));
  const W = 760, rowH = 48, top = 76, x0 = 330, pw = 360, H = top + rowH * items.length + 30;
  const X = (v) => x0 + v * pw;
  let b = `<text class="t" x="20" y="28">Explicit uncertainty: coverage vs accuracy of decided cases</text>
<text class="s" x="20" y="48"><tspan class="ab">■</tspan> abstained (UNVERIFIED / UNCERTAIN, never counted correct)  <tspan class="ok">■</tspan> decided. Label: accuracy of decided cases.</text>`;
  items.forEach((it, i) => {
    const y = top + i * rowH;
    b += `<text class="l" x="${x0 - 12}" y="${y + 15}" text-anchor="end">${esc(it.label)}</text>`;
    b += `<rect class="ok" x="${x0}" y="${y + 3}" width="${(it.coverage * pw).toFixed(1)}" height="18"/><rect class="ab" x="${X(it.coverage).toFixed(1)}" y="${y + 3}" width="${((1 - it.coverage) * pw).toFixed(1)}" height="18"/>`;
    b += `<text class="s" x="${x0}" y="${y + 38}">coverage ${pct(it.coverage)} · decided correct ${pct(it.cond)} · wrong decisions ${it.wrong}</text>`;
  });
  files['coverage-vs-accuracy.svg'] = svg(W, H, b, 'Coverage versus conditional accuracy for abstaining verifiers');
}

// 6. Mathematical validation scale (log axis, labelled)
{
  const groups = {};
  for (const p of math.properties) { const k = p.id.split('-')[0]; groups[k] ??= { id: k, sut: p.sut, instances: 0, failures: 0 }; groups[k].instances += p.instances; groups[k].failures += p.failures; }
  const names = { P01: 'Reachability + zero-reachability certificates', P02: 'Certified dominator bridges', P03: 'Exact single-cut pair counts', P04: 'Dominator trees (incl. all 4,096 4-vertex digraphs)',
    P05: 'Dinic min-cut vs Edmonds–Karp', P06: 'Exhaustive optimal cut', P07: 'Certifying optimiser (incl. infeasible)', P08: 'Certificate verification vs forgeries',
    P09: 'Security margin vs exhaustive guards', P10: 'Anytime sequencing (exact) vs m!', P11: 'Anytime sequencing (surrogate) vs m!', P12: 'Metamorphic relations',
    P13: 'Determinism', P14: 'Relate Cypher reachability vs BFS', P15: 'Planner feasibility' };
  const rows = Object.values(groups).map((g) => ({ label: names[g.id] ?? g.id, n: g.instances, f: g.failures }));
  rows.push({ label: 'Bridge certification, exhaustive mixed multigraphs', n: defdom.exhaustiveGraphs + defdom.randomGraphs + 1, f: defdom.postFix.violations });
  const nwExec = Object.values(math.nativeWasm.dimensions).reduce((a, d) => a + d.executed, 0);
  const nwMatch = Object.values(math.nativeWasm.dimensions).reduce((a, d) => a + d.nativeWasmMatch, 0);
  rows.push({ label: 'Native vs WASM Relate result sets', n: nwExec, f: nwExec - nwMatch });
  const W = 780, rowH = 24, top = 70, x0 = 360, pw = 330, H = top + rowH * rows.length + 40;
  const lmax = Math.log10(10000);
  const X = (v) => x0 + (Math.log10(Math.max(1, v)) / lmax) * pw;
  let b = `<text class="t" x="20" y="28">Agreement with independent reference implementations</text>
<text class="s" x="20" y="48">Instances per property, logarithmic axis (1 to 10,000). All bars: 0 disagreements after the DEF-DOM-01 fix.</text>`;
  for (const v of [1, 10, 100, 1000, 10000]) b += `<line class="g" x1="${X(v)}" y1="${top - 8}" x2="${X(v)}" y2="${top + rowH * rows.length}"/><text class="s" x="${X(v)}" y="${top + rowH * rows.length + 16}" text-anchor="middle">${v.toLocaleString('en-US')}</text>`;
  rows.forEach((r, i) => {
    const y = top + i * rowH;
    b += `<text class="l" x="${x0 - 10}" y="${y + 13}" text-anchor="end">${esc(r.label)}</text>`;
    b += `<rect class="${r.f ? 'fp' : 'a'}" x="${x0}" y="${y + 3}" width="${(X(r.n) - x0).toFixed(1)}" height="14"/>`;
    b += `<text class="s" x="${(X(r.n) + 6).toFixed(1)}" y="${y + 14}">${r.n.toLocaleString('en-US')}${r.f ? ` (${r.f} failures)` : ''}</text>`;
  });
  files['math-validation.svg'] = svg(W, H, b, 'Instances validated against independent mathematical oracles');
}

}
fs.mkdirSync(OUT, { recursive: true });
const written = [];
for (const theme of ['light', 'dark']) {
  T = THEMES[theme];
  for (const k of Object.keys(files)) delete files[k];
  build();
  for (const [f, s] of Object.entries(files)) { const name = f.replace('.svg', `-${theme}.svg`); fs.writeFileSync(path.join(OUT, name), s); written.push(name); }
}
for (const f of fs.readdirSync(OUT)) if (!written.includes(f) && f.endsWith('.svg')) fs.rmSync(path.join(OUT, f));
console.log(written.map((f) => `docs/assets/benchmarks/${f}`).join('\n'));
