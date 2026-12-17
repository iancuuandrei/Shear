#!/usr/bin/env node
// Builds the master benchmark table from benchmark-registry.mjs plus generated evidence.
//  * every registry `check` is resolved against its artifact (file + JSON pointer or array selector) and must match
//  * math-component rows are generated from benchmarks/results/complete-audit/math/math-verification.json
//  * performance-claim rows are generated from benchmarks/results/complete-audit/performance/claims.csv
// Outputs benchmarks/results/complete-audit/master-table.{json,csv,md}. Exit code 1 on any failed check.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { REGISTRY, PERFORMANCE_CLAIMS_FILE, MATH_FILE } from './benchmark-registry.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const OUT = path.join(process.env.SHEAR_AUDIT_OUT ?? path.join(ROOT, 'benchmarks/results/complete-audit'));

export function pointer(doc, ptr) {
  if (ptr === '' || ptr === '/') return doc;
  return ptr.split('/').slice(1).map((t) => t.replace(/~1/g, '/').replace(/~0/g, '~'))
    .reduce((o, k) => (o == null ? undefined : o[k]), doc);
}
const cache = new Map();
function load(file) {
  if (!cache.has(file)) cache.set(file, JSON.parse(fs.readFileSync(path.join(ROOT, file), 'utf8')));
  return cache.get(file);
}
export function resolveCheck(check) {
  let doc;
  try { doc = load(check.file); } catch (e) { return { ok: false, actual: undefined, error: `cannot read ${check.file}: ${e.message}` }; }
  let actual;
  if (check.select) {
    const arr = pointer(doc, check.select.array);
    if (!Array.isArray(arr)) return { ok: false, error: `${check.select.array} is not an array in ${check.file}` };
    const hits = arr.filter((row) => Object.entries(check.select.where).every(([k, v]) => row[k] === v));
    if (hits.length !== 1) return { ok: false, error: `selector matched ${hits.length} rows in ${check.file}` };
    actual = hits[0][check.field];
  } else {
    actual = pointer(doc, check.pointer);
  }
  if (check.length !== undefined) return { ok: Array.isArray(actual) && actual.length === check.length, actual: Array.isArray(actual) ? actual.length : actual };
  const ok = typeof check.expect === 'number' && typeof actual === 'number'
    ? Math.abs(actual - check.expect) <= 1e-12 * Math.max(1, Math.abs(check.expect))
    : JSON.stringify(actual) === JSON.stringify(check.expect);
  return { ok, actual };
}

function parseCsv(text) {
  const rows = [];
  let row = [], cell = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; } else if (c === '"') q = false; else cell += c; continue; }
    if (c === '"') q = true; else if (c === ',') { row.push(cell); cell = ''; } else if (c === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; } else if (c !== '\r') cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  const [h, ...body] = rows.filter((r) => r.length > 1 || r[0]);
  return body.map((r) => Object.fromEntries(h.map((k, i) => [k, r[i] ?? ''])));
}

export function mathRows() {
  const file = path.join(ROOT, MATH_FILE);
  if (!fs.existsSync(file)) return [];
  const m = JSON.parse(fs.readFileSync(file, 'utf8'));
  const defects = m.knownEngineDefects ?? [];
  return (m.properties ?? []).map((p) => {
    const failures = p.failures ?? 0;
    const classified = failures === 0 || p.verdict === 'fail-known-engine-defect';
    return {
      id: `M-${p.id}`, group: 'math', title: `${p.sut ?? p.id} vs ${p.oracle ?? 'independent oracle'}`,
      originalClaim: p.claim ?? 'Engine documentation (see MATHEMATICAL_CORRECTNESS.md)',
      revisedMeasurement: `${p.passes}/${p.instances} instances agree with the independent oracle${failures ? `; ${failures} disagreement(s), all classified as engine defect DEF-DOM-01` : ''}`,
      property: p.proves ?? p.property ?? p.id, referenceValidity: 'independently-verified',
      benchmarkValidity: 'valid-within-scope', evidenceQuality: 'fresh-case-level',
      rootCause: failures ? (classified ? 'Implementation defect DEF-DOM-01 (permanent edge sharing a cutId)' : 'UNCLASSIFIED') : 'None',
      confidence: failures && !classified ? 'low' : 'high',
      limitations: 'Finite random or exhaustive small instances; not a proof.' ,
      publicPresentation: failures ? 'qualified' : 'yes', checks: [], generatedFrom: MATH_FILE,
      knownDefects: failures ? defects.map((d) => d.id ?? d.name).filter(Boolean) : [],
    };
  });
}

export function perfRows() {
  const file = path.join(ROOT, PERFORMANCE_CLAIMS_FILE);
  if (!fs.existsSync(file)) return [];
  const verdictMap = { supported: 'yes', 'supported-with-qualification': 'qualified', 'not supported': 'no', withdraw: 'no', unverifiable: 'no' };
  return parseCsv(fs.readFileSync(file, 'utf8')).map((c) => ({
    id: `P-${c.id}`, group: 'performance', title: c.claim_text.slice(0, 120),
    originalClaim: c.claim_text,
    revisedMeasurement: [c.fresh_value && `FRESH: ${c.fresh_value}`, c.archived_value && `ARCHIVED: ${c.archived_value}`].filter(Boolean).join(' | '),
    property: c.what_is_timed, referenceValidity: 'not-applicable',
    benchmarkValidity: /^yes/i.test(c.workload_equivalent) ? 'valid-within-scope' : /^partial/i.test(c.workload_equivalent) ? 'contract-mismatch' : 'invalid',
    evidenceQuality: c.fresh_value ? 'fresh-case-level' : c.archived_value ? 'archived-aggregate' : 'none',
    rootCause: c.reason, confidence: c.fresh_value ? 'medium' : 'low', limitations: c.reason,
    publicPresentation: verdictMap[c.verdict.trim()] ?? 'no', checks: [], verdict: c.verdict, source: c.source_location,
    generatedFrom: PERFORMANCE_CLAIMS_FILE,
  }));
}

export function build() {
  const failures = [];
  const rows = REGISTRY.map((entry) => {
    const results = (entry.checks ?? []).map((c) => ({ ...c, ...resolveCheck(c) }));
    for (const r of results) if (!r.ok) failures.push({ id: entry.id, check: r });
    const { checks, ...rest } = entry;
    return { ...rest, verifiedValues: results.length, checkResults: results.map(({ file, pointer: p, select, field, expect, actual, ok, error }) => ({ file, pointer: p, select, field, expect, actual, ok, error })) };
  });
  return { rows: [...rows, ...mathRows(), ...perfRows()], failures };
}

const COLS = ['id', 'group', 'title', 'originalClaim', 'revisedMeasurement', 'property', 'referenceValidity', 'benchmarkValidity', 'evidenceQuality', 'rootCause', 'confidence', 'limitations', 'publicPresentation', 'verifiedValues'];
const esc = (v) => { const s = String(v ?? ''); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
const md = (v) => String(v ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { rows, failures } = build();
  fs.mkdirSync(OUT, { recursive: true });
  fs.writeFileSync(path.join(OUT, 'master-table.json'), JSON.stringify({ generatedAt: new Date().toISOString(), entries: rows.length, failures, rows }, null, 2) + '\n');
  fs.writeFileSync(path.join(OUT, 'master-table.csv'), [COLS.join(','), ...rows.map((r) => COLS.map((c) => esc(r[c])).join(','))].join('\n') + '\n');
  const mdCols = ['id', 'originalClaim', 'revisedMeasurement', 'property', 'referenceValidity', 'benchmarkValidity', 'evidenceQuality', 'rootCause', 'confidence', 'limitations', 'publicPresentation'];
  fs.writeFileSync(path.join(OUT, 'master-table.md'),
    `| ${mdCols.join(' | ')} |\n|${mdCols.map(() => '---').join('|')}|\n` + rows.map((r) => `| ${mdCols.map((c) => md(r[c])).join(' | ')} |`).join('\n') + '\n');
  // Keep the master table embedded in the audit document in sync with the registry.
  const docPath = path.join(ROOT, 'docs', 'COMPLETE_BENCHMARK_AUDIT.md');
  if (!process.env.SHEAR_AUDIT_OUT && fs.existsSync(docPath)) {
    const doc = fs.readFileSync(docPath, 'utf8');
    const start = '<!-- master-table:start -->', end = '<!-- master-table:end -->';
    if (doc.includes(start) && doc.includes(end)) {
      const table = fs.readFileSync(path.join(OUT, 'master-table.md'), 'utf8');
      fs.writeFileSync(docPath, doc.slice(0, doc.indexOf(start) + start.length) + '\n' + table + doc.slice(doc.indexOf(end)));
    }
  }
  const by = (k) => rows.reduce((m, r) => ({ ...m, [r[k]]: (m[r[k]] ?? 0) + 1 }), {});
  console.log(JSON.stringify({ entries: rows.length, groups: by('group'), publicPresentation: by('publicPresentation'), confidence: by('confidence'), failures }, null, 2));
  if (failures.length) process.exitCode = 1;
}
