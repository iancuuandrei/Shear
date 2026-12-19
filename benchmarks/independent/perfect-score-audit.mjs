#!/usr/bin/env node
// Perfect-score audit: treats every 100% fixture result as a hypothesis and tests the DATASETS for
//   (1) label leakage into inputs (identifiers that spell the label, e.g. "-tp3", "-tn2", "safe", "vuln"),
//   (2) single-token perfect separability (a one-feature rule reproduces the labels => trivially separable or
//       confounded; whether the token is causal must then be judged by a human and is recorded as such),
//   (3) redundancy: near-duplicate inputs (token-set Jaccard) and the effective number of distinct cases,
//   (4) label balance and the floor a trivial constant / single-token predictor already achieves.
// Domain-neutral: the scan never reads Shear's output and never imports engine logic (fixtures are loaded from
// the core bundle purely as data). Results: benchmarks/results/complete-audit/perfect-scores/.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const core = await import(pathToFileURL(path.join(ROOT, 'packages/core/dist/index.js')).href);
const OUT = path.join(process.env.SHEAR_AUDIT_OUT ?? path.join(ROOT, 'benchmarks', 'results', 'complete-audit'), 'perfect-scores');

const text = (inputs) => inputs.map((i) => i.content).join('\n---\n');
const datasets = {
  'S11 graph accuracy (30)': core.ACCURACY_SCENARIOS.map((s) => ({ id: s.id, label: s.expectedReachable, text: s.yaml })),
  'S15/F3b CI/CD cross-plane (20)': core.CICD_CROSS_PLANE_SCENARIOS.map((s) => ({ id: s.id, label: s.expectedReachable, text: text(s.inputs) })),
  'S18/F4b multi-cloud pivots (24)': core.generateF4CrossCloudScenarios().map((s) => ({ id: s.id, label: s.expectedReachable, text: text(s.inputs) })),
  'S19/F6a call graph (40)': core.generateF6CallGraphScenarios().map((s) => ({ id: s.id, label: s.expectedReachable, text: text(s.inputs) })),
  'S20/F7a mesh L7 (24)': core.generateF7MeshEbpfScenarios().meshL7Cases.map((s) => ({ id: s.id, label: s.expectedReachable, text: text(s.inputs) })),
  'S23/F9 IdP guardrails (24)': core.generateF9IdpGuardrailScenarios().map((s) => ({ id: s.id, label: s.expectedReachable, text: text(s.inputs) })),
};
// BadPods (S01, 128 external manifests): label derived from the directory class (nothing-allowed = negative).
{
  const dir = path.join(ROOT, 'benchmarks/corpora/bishopfox-badpods');
  const rows = [];
  for (const f of fs.readdirSync(dir, { recursive: true }).map(String).sort()) {
    const full = path.join(dir, f);
    if (!fs.statSync(full).isFile() || !/\.ya?ml$/i.test(f)) continue;
    rows.push({ id: f.replaceAll('\\', '/'), label: !f.startsWith('nothing-allowed'), text: fs.readFileSync(full, 'utf8') });
  }
  datasets[`S01 BadPods (${rows.length})`] = rows;
}

const LABEL_WORDS = /(^|[^a-z])(tp\d*|tn\d*|true-?pos\w*|true-?neg\w*|positive|negative|vuln\w*|safe\w*|benign|malicious|exploit\w*|bad|good|pass|fail\w*|neg|pos|insecure|secure|hardened|control)([^a-z]|$)/;

function tokens(t) {
  const words = new Set((t.toLowerCase().match(/[a-z0-9_.:/*@-]{2,}/g) ?? []));
  const lines = new Set(t.split(/\r?\n/).map((l) => l.trim().toLowerCase().replace(/\s+/g, ' ')).filter((l) => l && !l.startsWith('#') && l !== '---'));
  return { words, lines, all: new Set([...words, ...[...lines].map((l) => `line:${l}`)]) };
}
function jaccard(a, b) {
  let inter = 0;
  for (const x of a) if (b.has(x)) inter++;
  return inter / (a.size + b.size - inter || 1);
}

const summary = [];
const details = {};
for (const [name, rows] of Object.entries(datasets)) {
  const toks = rows.map((r) => tokens(r.text));
  const pos = rows.filter((r) => r.label).length;
  const neg = rows.length - pos;
  // (1) label leakage: label-spelling identifiers that differ between classes
  const leakTokens = new Map();
  rows.forEach((r, i) => {
    for (const w of toks[i].words) if (LABEL_WORDS.test(w)) {
      const e = leakTokens.get(w) ?? { pos: 0, neg: 0 };
      r.label ? e.pos++ : e.neg++;
      leakTokens.set(w, e);
    }
  });
  const casesWithLabelWords = rows.filter((r, i) => [...toks[i].words].some((w) => LABEL_WORDS.test(w))).length;
  const idLeak = rows.filter((r) => LABEL_WORDS.test(r.id.toLowerCase())).length;
  // (2) perfect single-token separators
  const vocab = new Map();
  rows.forEach((r, i) => { for (const t of toks[i].all) { const e = vocab.get(t) ?? { pos: 0, neg: 0 }; r.label ? e.pos++ : e.neg++; vocab.set(t, e); } });
  const separators = [...vocab.entries()]
    .filter(([, c]) => (c.pos === pos && c.neg === 0) || (c.neg === neg && c.pos === 0))
    .map(([t, c]) => ({ token: t, direction: c.pos === pos ? 'present<=>positive' : 'present<=>negative', labelSpelling: LABEL_WORDS.test(t) }));
  // Best single-token accuracy (presence or absence rule)
  let bestSingle = { token: null, accuracy: Math.max(pos, neg) / rows.length, rule: 'constant majority' };
  for (const [t, c] of vocab.entries()) {
    const accPresentPos = (c.pos + (neg - c.neg)) / rows.length;
    const accPresentNeg = (c.neg + (pos - c.pos)) / rows.length;
    if (accPresentPos > bestSingle.accuracy) bestSingle = { token: t, accuracy: accPresentPos, rule: 'present=>positive' };
    if (accPresentNeg > bestSingle.accuracy) bestSingle = { token: t, accuracy: accPresentNeg, rule: 'present=>negative' };
  }
  // (3) redundancy
  const nearDupPairs = [];
  const parent = rows.map((_, i) => i);
  const find = (i) => (parent[i] === i ? i : (parent[i] = find(parent[i])));
  for (let i = 0; i < rows.length; i++) for (let j = i + 1; j < rows.length; j++) {
    const jac = jaccard(toks[i].lines, toks[j].lines);
    if (jac >= 0.9) {
      nearDupPairs.push({ a: rows[i].id, b: rows[j].id, jaccard: Number(jac.toFixed(3)), sameLabel: rows[i].label === rows[j].label });
      if (jac >= 0.95 && rows[i].label === rows[j].label) parent[find(i)] = find(j);
    }
  }
  const clusters = new Set(rows.map((_, i) => find(i))).size;
  const exact = new Set(rows.map((r) => r.text.replace(/\s+/g, ' ').trim())).size;
  summary.push({
    dataset: name, n: rows.length, positives: pos, negatives: neg,
    exactDistinctInputs: exact,
    effectiveDistinctAt095: clusters,
    nearDuplicatePairsAt090: nearDupPairs.length,
    sameLabelNearDuplicatesAt090: nearDupPairs.filter((p) => p.sameLabel).length,
    crossLabelMinimalPairsAt090: nearDupPairs.filter((p) => !p.sameLabel).length,
    caseIdsSpellingLabel: idLeak,
    casesWhoseInputsContainLabelWords: casesWithLabelWords,
    perfectSingleTokenSeparators: separators.length,
    labelSpellingSeparators: separators.filter((s) => s.labelSpelling).length,
    bestSingleTokenAccuracy: Number(bestSingle.accuracy.toFixed(4)),
    bestSingleToken: bestSingle.token,
    bestSingleTokenRule: bestSingle.rule,
  });
  details[name] = {
    separators: separators.slice(0, 60),
    labelWordTokensByClass: Object.fromEntries([...leakTokens.entries()].filter(([, c]) => (c.pos === 0) !== (c.neg === 0)).slice(0, 40)),
    nearDuplicatePairs: nearDupPairs.slice(0, 80),
  };
}
fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, 'dataset-construction-audit.json'), JSON.stringify({ generatedAt: new Date().toISOString(), summary, details }, null, 2) + '\n');
const cols = Object.keys(summary[0]);
const esc = (v) => { const s = String(v ?? ''); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
fs.writeFileSync(path.join(OUT, 'dataset-construction-audit.csv'), [cols.join(','), ...summary.map((r) => cols.map((c) => esc(r[c])).join(','))].join('\n') + '\n');
console.table(summary.map((s) => ({ dataset: s.dataset, n: s.n, eff: s.effectiveDistinctAt095, sep: s.perfectSingleTokenSeparators, leakSep: s.labelSpellingSeparators, idLeak: s.caseIdsSpellingLabel, best1: s.bestSingleTokenAccuracy, token: String(s.bestSingleToken).slice(0, 50) })));
