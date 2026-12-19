#!/usr/bin/env node
// Full metric set (accuracy, precision, recall, F1, specificity, balanced accuracy, MCC, coverage, abstention,
// conditional accuracy, Wilson and Clopper-Pearson intervals) for every audit result that has case-level rows.
// Rows come only from the generated audit artifacts; nothing is typed in by hand.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { metrics, wilson, clopperPearson } from './comparative/stats.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const CA = process.env.SHEAR_AUDIT_OUT ?? path.join(ROOT, 'benchmarks/results/complete-audit');
const read = (p) => JSON.parse(fs.readFileSync(path.join(CA, p), 'utf8'));
const readRoot = (p) => JSON.parse(fs.readFileSync(path.join(ROOT, p), 'utf8'));

const sets = [];
{
  const c = read('cyclonus/cyclonus-investigation.json');
  for (const [name, key] of [['original contract', 'originalOutcome'], ['policy-consistent coverage (diagnostic)', 'oracleConsistentAuxiliaryCoverageOutcome']]) {
    sets.push({ benchmark: 'C-Cyclonus', variant: name, official: name === 'original contract', rows: c.rows.map((r) => ({ label: r.label, outcome: r[key] })) });
  }
}
{
  const f = read('f6a/f6a-investigation.json');
  for (const [name, key] of [['original contract', 'originalStrict'], ['attested source inventory (diagnostic contract)', 'attestedInventoryStrict']]) {
    sets.push({ benchmark: 'S19/F6a', variant: name, official: name === 'original contract', rows: f.rows.map((r) => ({ label: r.expectedReachable ? 'positive' : 'negative', outcome: r[key] })) });
  }
}
{
  const f = read('f7a/f7a-deconfound.json');
  const outcomeAny = (r) => (r.expectedReachable ? r.originalOutcome : r.deconfoundedOutcome) === 'positive' ? 'positive' : 'negative';
  const outcomeNet = (r) => (r.expectedReachable ? r.originalInternetEntryPath : r.deconfoundedInternetEntryPath) ? 'positive' : 'negative';
  sets.push({ benchmark: 'S20/F7a', variant: 'original (confounded) fixtures, shear-path', official: false, rows: f.rows.map((r) => ({ label: r.expectedReachable ? 'positive' : 'negative', outcome: r.originalOutcome })) });
  sets.push({ benchmark: 'S20/F7a', variant: 'deconfounded, any Tier-Zero path rule', official: true, rows: f.rows.map((r) => ({ label: r.expectedReachable ? 'positive' : 'negative', outcome: outcomeAny(r) })) });
  sets.push({ benchmark: 'S20/F7a', variant: 'deconfounded, internet-entry rule', official: false, rows: f.rows.map((r) => ({ label: r.expectedReachable ? 'positive' : 'negative', outcome: outcomeNet(r) })) });
  const undisputed = f.rows.filter((r) => r.independentBlocked !== 'disputed');
  sets.push({ benchmark: 'S20/F7a', variant: 'deconfounded, internet-entry rule, undisputed labels only', official: false, rows: undisputed.map((r) => ({ label: r.expectedReachable ? 'positive' : 'negative', outcome: outcomeNet(r) })) });
}
{
  const s = readRoot('benchmarks/results/math-and-protocols-reconstructed/f7b-f7c-protocols-summary.json');
  const rows = s.S23_F9.report.cases.filter((x) => x.tool === 'shear').map((x) => ({ label: x.label, outcome: x.outcome }));
  sets.push({ benchmark: 'S23/F9', variant: 'authored labels', official: true, rows });
  const alt = rows.map((x, i) => (s.S23_F9.report.cases.filter((y) => y.tool === 'shear')[i].caseId === 'f9-tn11-gcp-deny-owner-setiampolicy' ? { ...x, label: 'positive' } : x));
  sets.push({ benchmark: 'S23/F9', variant: 'disputed GCP label re-read as positive (sensitivity bound)', official: false, rows: alt });
}

const out = sets.map(({ benchmark, variant, official, rows }) => {
  const m = metrics(rows);
  const w = wilson(m.tp + m.tn, m.n);
  const wc = m.decided ? wilson(m.tp + m.tn, m.decided) : [null, null];
  const cp = clopperPearson(m.tp + m.tn, m.n);
  return { benchmark, variant, official, ...m, allCaseAccuracyWilson: w, conditionalAccuracyWilson: wc, allCaseAccuracyClopperPearson: cp };
});
fs.mkdirSync(CA, { recursive: true });
fs.writeFileSync(path.join(CA, 'audit-metrics.json'), JSON.stringify({ generatedAt: new Date().toISOString(), sets: out }, null, 2) + '\n');
const cols = ['benchmark', 'variant', 'official', 'n', 'decided', 'tp', 'tn', 'fp', 'fn', 'nondecided', 'coverage', 'abstentionRate', 'allCaseAccuracy', 'conditionalAccuracy', 'precision', 'recall', 'recallAllCase', 'specificity', 'specificityAllCase', 'f1', 'balancedAccuracy', 'mcc', 'allCaseAccuracyWilson', 'conditionalAccuracyWilson'];
const esc = (v) => { const s = Array.isArray(v) ? v.map((x) => (x == null ? '' : x.toFixed(4))).join('–') : typeof v === 'number' ? String(Number(v.toFixed(6))) : String(v ?? ''); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
fs.writeFileSync(path.join(CA, 'audit-metrics.csv'), [cols.join(','), ...out.map((r) => cols.map((c) => esc(r[c])).join(','))].join('\n') + '\n');
const pct = (x) => (x == null ? '—' : (100 * x).toFixed(1));
console.table(out.map((r) => ({ b: r.benchmark, v: r.variant.slice(0, 44), n: r.n, cov: pct(r.coverage), acc: pct(r.allCaseAccuracy), cond: pct(r.conditionalAccuracy), P: pct(r.precision), R: pct(r.recall), Sp: pct(r.specificity), F1: pct(r.f1), BA: pct(r.balancedAccuracy), MCC: r.mcc?.toFixed(3) ?? '—', wilson: r.allCaseAccuracyWilson.map(pct).join('–') })));
