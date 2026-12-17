#!/usr/bin/env node
// Comparative re-analysis from recorded CASE-LEVEL observations only.
//
// Inputs (read-only): benchmarks/results/head-to-head-reconstructed/*/cases.csv + case-map.json,
//   benchmarks/results/math-and-protocols-reconstructed/f7b-f7c-protocols-summary.json (internal protocol case rows),
//   benchmarks/results/deduplicated-analysis/* (prior results, used ONLY for cross-checking),
//   archived *-head-to-head.json (aggregate-only historical records; never used for case-level inference),
//   benchmarks/corpora/* (to re-derive raw / canonical / spec-family fingerprints and verify every inputSha256).
// Outputs: benchmarks/results/complete-audit/comparative/{comparative.json, all-metrics.csv, pairwise-tests.csv,
//   protocol-competitor-matrix.csv, sensitivity.csv}
//
// Pre-registered analysis rules (fixed before looking at outcomes of this script):
//  * Correct = definitive outcome equal to label. Abstention/unverified/error/timeout are never correct.
//  * Primary paired test: exact two-sided McNemar on all-case correctness.
//  * PRIMARY Holm family (revision 2, 2026-12-18) = variant `canonicalDedup` (one observation per distinct canonical
//    input: the pool's 257 recorded rows contain 4 byte-identical inputs scored under two upstream rules each, so 253
//    independent inputs), primary Shear variant vs every task-aligned (yes/partial) competitor configuration, every
//    scope. Revision 1 used variant `original` (257); it is retained as `holmOriginalFamily` and reported as a
//    sensitivity analysis. The revision was made after revision-1 results were known and is disclosed as such.
//    GLOBAL Holm = every Shear-vs-competitor McNemar test computed. BH = secondary.
//  * Practical threshold = 5 percentage points of all-case accuracy. Equivalence ONLY via TOST (90% Newcombe paired
//    CI inside ±5pp). A non-significant p is reported as inconclusive, never as equivalence.
//  * Competitors whose task does not match (alignment 'no') or whose coverage < 50% are "not comparable"; their
//    coverage is reported separately and they are never ranked as accuracy losers.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import {
  metrics, confusion, metricsFromConfusion, pairTable, mcnemarExact, holm, benjaminiHochberg, newcombePaired,
  discordantOddsRatio, cohensH, tostEquivalent, clusterBootstrapPaired, wilson, DEFINITIVE,
} from './stats.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const RES = path.join(ROOT, 'benchmarks', 'results');
const H2H = path.join(RES, 'head-to-head-reconstructed');
const OUT = path.join(RES, 'complete-audit', 'comparative');
const CORPORA = path.join(ROOT, 'benchmarks', 'corpora');
const B = Number(process.env.BOOTSTRAP_B ?? 10000);
const SEED = 20261218;
const PRACTICAL = 0.05;
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

// ------------------------------------------------------------------------------------------------ CSV
function parseCsv(text) {
  const rows = []; let row = [], field = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) { if (ch === '"') { if (text[i + 1] === '"') { field += '"'; i++; } else q = false; } else field += ch; }
    else if (ch === '"') q = true;
    else if (ch === ',') { row.push(field); field = ''; }
    else if (ch === '\n' || ch === '\r') { if (ch === '\r' && text[i + 1] === '\n') i++; row.push(field); rows.push(row); row = []; field = ''; }
    else field += ch;
  }
  if (field.length || row.length) { row.push(field); rows.push(row); }
  const [head, ...rest] = rows.filter((r) => r.length > 1);
  return rest.map((r) => Object.fromEntries(head.map((h, i) => [h, r[i]])));
}
const esc = (v) => { if (v === null || v === undefined) return ''; const s = typeof v === 'number' ? (Number.isInteger(v) ? String(v) : v.toFixed(6)) : Array.isArray(v) ? v.join(';') : String(v); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
const toCsv = (rows, cols) => [cols.join(','), ...rows.map((r) => cols.map((c) => esc(r[c])).join(','))].join('\n') + '\n';

// ------------------------------------------------------------------------------------------------ fingerprints
function canonical(v) {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === 'object') return Object.fromEntries(Object.keys(v).sort().map((k) => [k, canonical(v[k])]));
  return v;
}
const META_IDENTITY = ['name', 'namespace', 'labels', 'annotations', 'generateName', 'uid', 'resourceVersion', 'creationTimestamp'];
const CONTAINER_IDENTITY = ['name', 'image', 'command', 'args'];
// Spec family: identity-only fields removed; security-relevant fields (roleRef, subjects, rules, securityContext,
// volumes, host* flags, serviceAccountName ...) are KEPT. This is deliberately narrower than "drop every `name` key".
function stripIdentity(v, parentKey = '') {
  if (Array.isArray(v)) return v.map((x) => stripIdentity(x, parentKey));
  if (!v || typeof v !== 'object') return v;
  const out = {};
  for (const [k, val] of Object.entries(v)) {
    if (parentKey === 'metadata' && META_IDENTITY.includes(k)) continue;
    if ((parentKey === 'containers' || parentKey === 'initContainers' || parentKey === 'ephemeralContainers') && CONTAINER_IDENTITY.includes(k)) continue;
    out[k] = stripIdentity(val, k);
  }
  return out;
}
function fingerprint(content) {
  let docs;
  try { docs = YAML.parseAllDocuments(content).map((d) => d.toJS()).filter((d) => d !== null && d !== undefined); }
  catch { return { canonical: sha256(content), family: sha256(content), parseOk: false }; }
  const canon = sha256(JSON.stringify(docs.map((d) => JSON.stringify(canonical(d))).sort()));
  const fam = sha256(JSON.stringify(docs.map((d) => JSON.stringify(canonical(stripIdentity(d)))).sort()));
  return { canonical: canon, family: fam, parseOk: true };
}

// ------------------------------------------------------------------------------------------------ corpus content by sha
function walk(dir) { return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)]); }
function contentIndex() {
  const idx = new Map();
  const add = (c) => idx.set(sha256(c), c);
  for (const f of walk(path.join(CORPORA, 'bishopfox-badpods')).filter((f) => f.endsWith('.yaml'))) add(fs.readFileSync(f, 'utf8'));
  for (const f of walk(path.join(CORPORA, 'checkov-k8s')).filter((f) => /\.ya?ml$/i.test(f))) add(fs.readFileSync(f, 'utf8'));
  const tdir = path.join(CORPORA, 'trivy-k8s');
  for (const f of fs.readdirSync(tdir).filter((f) => f.endsWith('.yaml'))) {
    const k8s = YAML.parse(fs.readFileSync(path.join(tdir, f), 'utf8'))?.kubernetes ?? {};
    for (const grp of ['good', 'bad']) for (const doc of k8s[grp] ?? []) add(String(doc));
  }
  const kdir = path.join(CORPORA, 'kubescape-regolibrary');
  for (const rule of fs.readdirSync(kdir)) {
    const testDir = path.join(kdir, rule, 'test');
    if (!fs.existsSync(testDir)) continue;
    for (const tc of fs.readdirSync(testDir)) {
      const inp = path.join(testDir, tc, 'input');
      if (!fs.existsSync(inp)) continue;
      const files = fs.readdirSync(inp).filter((f) => /\.ya?ml$/i.test(f) && fs.statSync(path.join(inp, f)).isFile()).sort();
      if (!files.length) continue;
      add(files.map((f) => fs.readFileSync(path.join(inp, f), 'utf8').trim()).filter(Boolean).join('\n---\n') + '\n');
    }
  }
  return idx;
}

// ------------------------------------------------------------------------------------------------ load observations
const EXTERNAL = ['S01-badpods', 'S04-checkov-k8s', 'S05-trivy-k8s', 'S06-kubescape-rego'];
const H2H_DATASETS = [...EXTERNAL, 'S11-k8s-30', 'S11-k8s-26-unscoped', 'F4a-terraform-60', 'F4a-terraform-24-unique', 'F7a-mesh-l7'];
function ruleFamily(datasetId, ref, cm) {
  if (!ref) return `${datasetId}:${cm?.caseId}`;
  switch (datasetId) {
    case 'S01-badpods': return `S01:${ref.split('/')[0]}`;
    case 'S04-checkov-k8s': return `S04:${ref.split('/')[0]}`;
    case 'S05-trivy-k8s': return `S05:${ref.split('#')[0]}`;
    case 'S06-kubescape-rego': return `S06:${ref.split('/')[0]}`;
    case 'S11-k8s-30': case 'S11-k8s-26-unscoped': return `S11:${cm?.category ?? ref}`;
    case 'F7a-mesh-l7': return `F7a:${ref.split('-')[1]}`;
    default: return `${datasetId}:${ref}`;
  }
}
const obs = []; // {datasetId, caseId, key, inputSha256, label, tool, outcome, originalRef, ruleFamily}
const caseInfo = new Map(); // key -> {datasetId, caseId, inputSha256, label, originalRef, ruleFamily, canonical, family}
const content = contentIndex();
const provenanceChecks = { verifiedContent: 0, missingContent: [], saltedHashesInRecordedEvidence: [], labelMismatchWithCaseMap: [] };
// The legacy runner prepended `# opaque-unit: <caseId>\n` to colliding S06 inputs and re-hashed them. Detect that form
// so that the recorded (salted) digest is resolved to its true upstream bytes instead of silently counting as unique.
function resolveSalted(caseId, digest) {
  for (const c of content.values()) if (sha256(`# opaque-unit: ${caseId}\n${c}`) === digest) return c;
  return undefined;
}
for (const ds of H2H_DATASETS) {
  const rows = parseCsv(fs.readFileSync(path.join(H2H, ds, 'cases.csv'), 'utf8'));
  const cmPath = path.join(H2H, ds, 'case-map.json');
  const cmap = fs.existsSync(cmPath) ? new Map(JSON.parse(fs.readFileSync(cmPath, 'utf8')).map((c) => [c.caseId, c])) : new Map();
  for (const r of rows) {
    const key = `${ds}::${r.caseId}`;
    const cm = cmap.get(r.caseId);
    if (!caseInfo.has(key)) {
      let canon = r.inputSha256, fam = r.inputSha256;
      if (EXTERNAL.includes(ds)) {
        let c = content.get(r.inputSha256);
        if (c === undefined) { c = resolveSalted(r.caseId, r.inputSha256); if (c !== undefined) provenanceChecks.saltedHashesInRecordedEvidence.push({ key, recordedSha256: r.inputSha256, trueRawSha256: sha256(c) }); }
        if (c === undefined) provenanceChecks.missingContent.push(key);
        else { provenanceChecks.verifiedContent++; const fp = fingerprint(c); canon = fp.canonical; fam = fp.family; }
      }
      if (ds === 'F4a-terraform-60' || ds === 'F4a-terraform-24-unique') {
        // Template family re-derived from the documented generation order (benchmarks/independent/head-to-head.mjs
        // loadF4aTerraform60): blocks of 20 cases for gcp, azure, aws; tp/tn alternate; templates cycle mod 5 (gcp, azure)
        // or mod 2 (aws). The 24-unique subset keeps original case IDs, so the same mapping applies.
        const n = Number(r.caseId.slice(5)); const block = Math.floor((n - 1) / 20), k = (n - 1) % 20;
        fam = `F4a:${['gcp', 'azure', 'aws'][block]}-${k % 2 ? 'tn' : 'tp'}-${Math.floor(k / 2) % (block < 2 ? 5 : 2)}`;
      }
      if (cm && cm.label !== r.label) provenanceChecks.labelMismatchWithCaseMap.push(key);
      caseInfo.set(key, { datasetId: ds, caseId: r.caseId, inputSha256: r.inputSha256, label: r.label, originalRef: cm?.originalRef ?? null,
        ruleFamily: ds.startsWith('F4a') ? fam : ruleFamily(ds, cm?.originalRef, cm ?? { caseId: r.caseId }), canonical: canon, family: fam, scope: cm?.scope ?? null });
    }
    obs.push({ datasetId: ds, caseId: r.caseId, key, inputSha256: r.inputSha256, label: r.label, tool: r.tool, outcome: r.outcome });
  }
}
// Internal protocol datasets with case rows (competitor rows are capability abstentions; versions "n/a" = not executed).
const summary = JSON.parse(fs.readFileSync(path.join(RES, 'math-and-protocols-reconstructed', 'f7b-f7c-protocols-summary.json'), 'utf8'));
const INTERNAL_PROTOCOL = { S15_F3b: summary.S15_F3b, S18_F4b: summary.S18_F4b, S19_F6a: summary.S19_F6a.report, S23_F9: summary.S23_F9.report };
const notExecuted = {};
for (const [, rep] of Object.entries(INTERNAL_PROTOCOL)) {
  for (const res of rep.results) if (res.version === 'n/a') (notExecuted[rep.datasets[0].id] ??= []).push(res.tool);
  for (const r of rep.cases) {
    const key = `${r.datasetId}::${r.caseId}`;
    if (!caseInfo.has(key)) caseInfo.set(key, { datasetId: r.datasetId, caseId: r.caseId, inputSha256: r.inputSha256, label: r.label, originalRef: r.caseId,
      ruleFamily: `${r.datasetId}:${r.caseId}`, canonical: r.inputSha256, family: r.inputSha256 });
    obs.push({ datasetId: r.datasetId, caseId: r.caseId, key, inputSha256: r.inputSha256, label: r.label, tool: r.tool, outcome: r.outcome });
  }
}
const DATASETS = [...new Set(obs.map((o) => o.datasetId))];

// ------------------------------------------------------------------------------------------------ tool roles
const isShear = (t) => t.startsWith('shear');
const competitorFamily = (t) => t.startsWith('trivy') ? 'Trivy' : t.startsWith('kubescape') ? 'Kubescape' : t.startsWith('kube-linter') ? 'KubeLinter'
  : t.startsWith('polaris') ? 'Polaris' : t === 'grype' ? 'Grype' : t === 'flat-baseline' || t.startsWith('ablation') ? 'Internal ablation' : 'Other';
function primaryShear(ds, tools) {
  if (tools.includes('shear-path')) return 'shear-path';
  if (tools.includes('shear-strict-evidence')) return 'shear-strict-evidence';
  return tools.find(isShear);
}
const K8S_MANIFEST = new Set(EXTERNAL);
function alignment(ds, tool) {
  const fam = competitorFamily(tool);
  const internalProtocol = ['S15-F3b-cross-plane-cicd', 'S18-F4b-cross-cloud-pivots', 'S19-F6a-call-graph-40', 'S23-F9-idp-guardrails'].includes(ds);
  if (fam === 'Internal ablation') return { level: 'yes', reason: 'Internal ablation baseline on the same inputs (same task by construction)' };
  if (internalProtocol) return { level: 'no', reason: `Competitor not executed (version n/a); capability abstention recorded for ${ds}` };
  if (fam === 'Grype') return { level: 'no', reason: 'Image/SBOM CVE matcher; does not evaluate Kubernetes/Terraform/mesh configuration' };
  if (ds.startsWith('F4a')) {
    if (fam === 'Trivy') return { level: 'partial', reason: 'Trivy Terraform misconfiguration checks vs Shear privilege-escalation path labels' };
    return { level: 'no', reason: `${fam} does not scan Terraform HCL (all abstentions)` };
  }
  if (fam === 'KubeLinter' || fam === 'Polaris') return { level: 'partial', reason: 'Best-practice linter; security subset overlaps the labelled misconfiguration/attack-path objective only partially' };
  if (K8S_MANIFEST.has(ds) || ds === 'external-k8s-pool') return { level: 'yes', reason: 'Single-manifest K8s security misconfiguration task matching the upstream labels' };
  if (ds.startsWith('S11')) return { level: 'partial', reason: 'Multi-resource cluster attack-path labels vs per-object misconfiguration findings' };
  if (ds === 'F7a-mesh-l7') return { level: 'partial', reason: 'Mesh L7 (Istio/Cilium) policy posture; generic K8s checks do not model mesh semantics' };
  return { level: 'partial', reason: 'Unclassified' };
}

// ------------------------------------------------------------------------------------------------ scopes and variants
const disputed = new Set(['S04-checkov-k8s::case-0029', 'S06-kubescape-rego::case-0002', 'S06-kubescape-rego::case-0042',
  'S06-kubescape-rego::case-0050', 'S06-kubescape-rego::case-0075', 'S06-kubescape-rego::case-0076']);

function byTool(rows) { const m = new Map(); for (const r of rows) { if (!m.has(r.tool)) m.set(r.tool, []); m.get(r.tool).push(r); } return m; }
function keepKeys(rows, keys) { return rows.filter((r) => keys.has(r.key)); }
function caseKeys(rows) { return [...new Set(rows.map((r) => r.key))].sort(); }

// Representative selection: first key (lexicographic) per group; groups with conflicting labels handled by `conflict`.
function dedupKeys(keys, groupFn, conflict = 'drop') {
  const groups = new Map();
  for (const k of keys) { const g = groupFn(caseInfo.get(k)); if (!groups.has(g)) groups.set(g, []); groups.get(g).push(k); }
  const kept = new Set(); const relabel = new Map(); let conflicts = 0, conflictCases = 0;
  for (const members of groups.values()) {
    members.sort();
    const labels = new Set(members.map((k) => caseInfo.get(k).label));
    if (labels.size > 1) {
      conflicts++; conflictCases += members.length;
      if (conflict === 'drop') continue;
      const pos = members.filter((k) => caseInfo.get(k).label === 'positive').length;
      const lab = pos * 2 > members.length ? 'positive' : pos * 2 < members.length ? 'negative' : 'positive'; // tie -> any-positive
      kept.add(members[0]); relabel.set(members[0], lab); continue;
    }
    kept.add(members[0]);
  }
  return { kept, relabel, groups: groups.size, conflicts, conflictCases };
}
// Within-group prediction disagreement (duplicates should be predicted identically).
function withinGroupDisagreements(rows, groupFn) {
  const m = new Map();
  for (const r of rows) { const g = `${r.tool}|${groupFn(caseInfo.get(r.key))}`; if (!m.has(g)) m.set(g, new Set()); m.get(g).add(r.outcome); }
  let n = 0; const tools = {};
  for (const [g, s] of m) if (s.size > 1) { n++; const t = g.split('|')[0]; tools[t] = (tools[t] ?? 0) + 1; }
  return { groupsWithDisagreement: n, byTool: tools };
}

const scopes = []; // {scopeId, datasets, rows}
for (const ds of DATASETS) scopes.push({ scopeId: ds, datasets: [ds], rows: obs.filter((o) => o.datasetId === ds) });
const poolRows = obs.filter((o) => EXTERNAL.includes(o.datasetId));
scopes.push({ scopeId: 'external-k8s-pool', datasets: EXTERNAL, rows: poolRows });

const variantRecords = []; // {scopeId, variant, rows, weights?, note, stats}
for (const sc of scopes) {
  const keys = caseKeys(sc.rows);
  const add = (variant, rows, extra = {}) => variantRecords.push({ scopeId: sc.scopeId, datasets: sc.datasets, variant, rows, ...extra });
  add('original', sc.rows, { note: 'All recorded observations' });
  const cd = dedupKeys(keys, (c) => c.canonical, 'drop');
  add('canonicalDedup', keepKeys(sc.rows, cd.kept), { note: `Exact canonical YAML dedup: ${keys.length} -> ${cd.kept.size} (${cd.conflicts} label-conflict groups dropped)`,
    disagreement: withinGroupDisagreements(sc.rows, (c) => c.canonical) });
  const fd = dedupKeys(keys, (c) => c.family, 'drop');
  add('familyDedupDrop', keepKeys(sc.rows, fd.kept), { note: `Spec-family dedup, conflicting families dropped: ${keys.length} -> ${fd.kept.size} (${fd.groups} families, ${fd.conflicts} conflicting, ${fd.conflictCases} cases)`,
    disagreement: withinGroupDisagreements(sc.rows, (c) => c.family) });
  const fm = dedupKeys(keys, (c) => c.family, 'majority');
  add('familyDedupMajority', keepKeys(sc.rows, fm.kept).map((r) => fm.relabel.has(r.key) ? { ...r, label: fm.relabel.get(r.key) } : r),
    { note: `Spec-family dedup, conflicting families kept with majority label (ties -> any-positive): ${fm.kept.size}` });
  if (keys.some((k) => disputed.has(k))) {
    add('gtExcludeDisputed', sc.rows.filter((r) => !disputed.has(r.key)), { note: 'Six disputed single-rule negatives (docs/DUPLICATE_AUDIT.md) excluded' });
    add('gtFlipDisputed', sc.rows.map((r) => disputed.has(r.key) ? { ...r, label: r.label === 'negative' ? 'positive' : 'negative' } : r), { note: 'Six disputed single-rule negatives relabelled positive' });
    // Same ground-truth sensitivities on the canonical-dedup population, so both populations are reported for each.
    const dedupRows = keepKeys(sc.rows, cd.kept);
    add('canonicalDedup+gtExcludeDisputed', dedupRows.filter((r) => !disputed.has(r.key)), { note: 'Canonical dedup, disputed single-rule negatives excluded' });
    add('canonicalDedup+gtFlipDisputed', dedupRows.map((r) => disputed.has(r.key) ? { ...r, label: r.label === 'negative' ? 'positive' : 'negative' } : r), { note: 'Canonical dedup, disputed single-rule negatives relabelled positive' });
  }
  // family-balanced: every upstream rule/category family weight 1 (cases weighted 1/familySize, canonical-dedup base)
  const base = keepKeys(sc.rows, cd.kept);
  const famSize = new Map();
  for (const k of cd.kept) { const f = caseInfo.get(k).ruleFamily; famSize.set(f, (famSize.get(f) ?? 0) + 1); }
  if (famSize.size < cd.kept.size) add('familyBalanced', base.map((r) => ({ ...r, weight: 1 / famSize.get(caseInfo.get(r.key).ruleFamily) })),
    { note: `Canonical-dedup base, ${famSize.size} rule families weighted equally`, weighted: true });
  if (sc.scopeId === 'external-k8s-pool') {
    for (const drop of EXTERNAL) add(`LODO-without-${drop}`, keepKeys(sc.rows, new Set([...cd.kept].filter((k) => caseInfo.get(k).datasetId !== drop))),
      { note: `Canonical dedup, leave out ${drop}` });
    add('datasetBalanced', base, { note: 'Canonical dedup, macro average over the four datasets (each 25%)', macro: true });
    // Leave-one-dataset-out and dataset balancing on the ORIGINAL 257-row population as well.
    for (const drop of EXTERNAL) add(`original+LODO-without-${drop}`, sc.rows.filter((r) => caseInfo.get(r.key).datasetId !== drop),
      { note: `All recorded observations, leave out ${drop}` });
    add('original+datasetBalanced', sc.rows, { note: 'All recorded observations, macro average over the four datasets', macro: true });
    // Family balancing on the original population.
    const famSizeO = new Map();
    for (const r of sc.rows) if (r.tool === sc.rows[0].tool) { const f = caseInfo.get(r.key).ruleFamily; famSizeO.set(f, (famSizeO.get(f) ?? 0) + 1); }
    add('original+familyBalanced', sc.rows.map((r) => ({ ...r, weight: 1 / famSizeO.get(caseInfo.get(r.key).ruleFamily) })),
      { note: `All recorded observations, ${famSizeO.size} rule families weighted equally`, weighted: true });
  }
}

// ------------------------------------------------------------------------------------------------ per-tool metrics
function macroMetrics(rows, datasets) {
  const per = datasets.map((d) => metrics(rows.filter((r) => r.datasetId === d)));
  const keysM = ['allCaseAccuracy', 'conditionalAccuracy', 'coverage', 'precision', 'recall', 'specificity', 'f1', 'balancedAccuracy', 'mcc'];
  const out = { n: rows.length, macroOver: datasets.length };
  for (const k of keysM) { const vals = per.map((p) => p[k]).filter((v) => v !== null); out[k] = vals.length === per.length ? vals.reduce((a, b) => a + b, 0) / vals.length : null; }
  return out;
}
const metricRows = [];
for (const v of variantRecords) {
  for (const [tool, rows] of byTool(v.rows)) {
    const m = v.macro ? macroMetrics(rows, v.datasets) : metrics(rows);
    const unweighted = v.weighted ? metrics(rows.map(({ weight, ...r }) => r)) : null;
    const al = isShear(tool) ? { level: 'self', reason: '' } : alignment(v.scopeId, tool);
    const ci = !v.weighted && !v.macro ? wilson(m.tp + m.tn, m.n) : [null, null];
    metricRows.push({ scopeId: v.scopeId, variant: v.variant, tool, role: isShear(tool) ? 'shear' : 'competitor', competitorFamily: isShear(tool) ? 'Shear' : competitorFamily(tool),
      taskAlignment: al.level, ...m, allCaseAccuracyCiLow: ci[0], allCaseAccuracyCiHigh: ci[1], unweightedN: unweighted?.n ?? null });
  }
}

// ------------------------------------------------------------------------------------------------ pairwise tests
const pairRows = [];
const CONFIG_PAIRS = [['trivy-security', 'trivy-default-hc'], ['kubescape-security', 'kubescape-default-hc'], ['kube-linter-security', 'kube-linter-default'],
  ['polaris-security', 'polaris-default-danger'], ['shear-path', 'shear-edge'], ['shear-path', 'shear-scoped-path'], ['shear-strict-evidence', 'shear-proven-finding-binary'],
  ['trivy-default-hc', 'trivy-all-fails']];
const BOOT_VARIANTS = new Set(['original', 'canonicalDedup', 'familyDedupDrop']);
function comparePair(v, left, right, type) {
  const bt = byTool(v.rows);
  const L = bt.get(left), R = bt.get(right);
  if (!L || !R) return null;
  const row = { scopeId: v.scopeId, variant: v.variant, comparisonType: type, left, right };
  if (v.macro) {
    const per = v.datasets.map((d) => { const l = metrics(L.filter((r) => r.datasetId === d)), r = metrics(R.filter((x) => x.datasetId === d)); return l.allCaseAccuracy - r.allCaseAccuracy; });
    row.accDiff = per.reduce((a, b) => a + b, 0) / per.length; row.note = 'Macro (dataset-balanced) difference; no paired test';
    return row;
  }
  if (v.weighted) {
    const lm = metrics(L), rm = metrics(R);
    row.accDiff = lm.allCaseAccuracy - rm.allCaseAccuracy; row.mccDiff = lm.mcc !== null && rm.mcc !== null ? lm.mcc - rm.mcc : null;
    const rmap = new Map(R.map((r) => [r.key, r]));
    // Weighted family bootstrap is equivalent to resampling rule families with case weights; approximate via cluster bootstrap of families on unweighted items.
    row.note = 'Family-weighted point estimate; inference via rule-family cluster bootstrap of the unweighted canonical-dedup variant';
    return row;
  }
  const t = pairTable(L, R);
  Object.assign(row, { n: t.n, bothCorrect: t.a, leftOnly: t.b, rightOnly: t.c, neitherCorrect: t.d, missingPairs: t.missing });
  const lm = metrics(L), rm = metrics(R);
  Object.assign(row, { leftAcc: lm.allCaseAccuracy, rightAcc: rm.allCaseAccuracy, leftCoverage: lm.coverage, rightCoverage: rm.coverage,
    leftMcc: lm.mcc, rightMcc: rm.mcc, leftPrecision: lm.precision, rightPrecision: rm.precision, leftRecall: lm.recall, rightRecall: rm.recall,
    leftSpecificity: lm.specificity, rightSpecificity: rm.specificity, leftF1: lm.f1, rightF1: rm.f1 });
  row.mcnemarP = mcnemarExact(t.b, t.c);
  const nc = newcombePaired(t.a, t.b, t.c, t.d);
  Object.assign(row, { accDiff: nc.diff, accDiffCiLow: nc.lower, accDiffCiHigh: nc.upper, cohensH: cohensH(lm.allCaseAccuracy, rm.allCaseAccuracy) });
  const or = discordantOddsRatio(t.b, t.c); Object.assign(row, { discordantOR: or.or, discordantOrLow: or.lower, discordantOrHigh: or.upper });
  const tost = tostEquivalent(t.a, t.b, t.c, t.d, PRACTICAL); Object.assign(row, { tostEquivalent5pp: tost.equivalent, ci90Low: tost.ci90[0], ci90High: tost.ci90[1] });
  row.mccDiff = lm.mcc !== null && rm.mcc !== null ? lm.mcc - rm.mcc : null;
  // strictly comparable: both definitive
  const rmap = new Map(R.map((r) => [r.key, r]));
  const both = L.filter((l) => DEFINITIVE.has(l.outcome) && DEFINITIVE.has(rmap.get(l.key)?.outcome));
  const sc = pairTable(both, both.map((l) => rmap.get(l.key)));
  Object.assign(row, { strictN: sc.n, strictLeftOnly: sc.b, strictRightOnly: sc.c, strictMcnemarP: sc.n ? mcnemarExact(sc.b, sc.c) : null,
    strictAccDiff: sc.n ? (sc.b - sc.c) / sc.n : null });
  if (BOOT_VARIANTS.has(v.variant) && (type === 'shear-vs-competitor' || type === 'configuration')) {
    const items = L.filter((l) => rmap.has(l.key)).map((l) => ({ left: l, right: rmap.get(l.key), info: caseInfo.get(l.key) }));
    const fam = clusterBootstrapPaired(items.map((i) => ({ ...i, cluster: i.info.family })), { B, seed: SEED });
    const rule = clusterBootstrapPaired(items.map((i) => ({ ...i, cluster: i.info.ruleFamily })), { B, seed: SEED + 1 });
    Object.assign(row, { bootSpecFamilyK: fam.clusters, bootSpecFamilyAccLow: fam.accDiff[0], bootSpecFamilyAccHigh: fam.accDiff[1],
      bootSpecFamilyMccLow: fam.mccDiff[0], bootSpecFamilyMccHigh: fam.mccDiff[1],
      bootRuleFamilyK: rule.clusters, bootRuleFamilyAccLow: rule.accDiff[0], bootRuleFamilyAccHigh: rule.accDiff[1],
      bootRuleFamilyMccLow: rule.mccDiff[0], bootRuleFamilyMccHigh: rule.mccDiff[1] });
    if (v.scopeId === 'external-k8s-pool') {
      const ds = clusterBootstrapPaired(items.map((i) => ({ ...i, cluster: i.info.datasetId })), { B, seed: SEED + 2 });
      Object.assign(row, { bootDatasetK: ds.clusters, bootDatasetAccLow: ds.accDiff[0], bootDatasetAccHigh: ds.accDiff[1] });
    }
  }
  return row;
}
for (const v of variantRecords) {
  const tools = [...new Set(v.rows.map((r) => r.tool))].sort();
  const shearTools = tools.filter(isShear);
  const competitors = tools.filter((t) => !isShear(t));
  const primary = primaryShear(v.scopeId, tools);
  for (const s of shearTools) for (const c of competitors) {
    const r = comparePair(v, s, c, 'shear-vs-competitor');
    if (!r) continue;
    const al = alignment(v.scopeId, c);
    Object.assign(r, { primaryShear: s === primary, competitorFamily: competitorFamily(c), taskAlignment: al.level, alignmentReason: al.reason });
    pairRows.push(r);
  }
  for (const [a, b] of CONFIG_PAIRS) { const r = comparePair(v, a, b, 'configuration'); if (r) pairRows.push(r); }
}

// Multiple-comparison corrections.
const tested = pairRows.filter((r) => r.mcnemarP !== undefined && r.comparisonType === 'shear-vs-competitor');
const globalHolm = holm(tested.map((r) => r.mcnemarP)); const globalBh = benjaminiHochberg(tested.map((r) => r.mcnemarP));
tested.forEach((r, i) => { r.holmGlobal = globalHolm[i]; r.bhGlobal = globalBh[i]; });
// F4a-terraform-60 is 24 templates replicated to 60 rows (pseudo-replication); its unique-template counterpart
// F4a-terraform-24-unique represents it in the primary family.
const PSEUDO_REPLICATED = new Set(['F4a-terraform-60']);
const PRIMARY_VARIANT = 'canonicalDedup';
const primaryFamily = tested.filter((r) => r.variant === PRIMARY_VARIANT && r.primaryShear && r.taskAlignment !== 'no' && !PSEUDO_REPLICATED.has(r.scopeId));
const originalFamily = tested.filter((r) => r.variant === 'original' && r.primaryShear && r.taskAlignment !== 'no' && !PSEUDO_REPLICATED.has(r.scopeId));
const oh = holm(originalFamily.map((r) => r.mcnemarP));
originalFamily.forEach((r, i) => { r.holmOriginalFamily = oh[i]; });
tested.filter((r) => PSEUDO_REPLICATED.has(r.scopeId)).forEach((r) => { r.note = 'Pseudo-replicated: 60 rows from 24 templates; use F4a-terraform-24-unique or familyDedupDrop for inference'; });
const ph = holm(primaryFamily.map((r) => r.mcnemarP)); const pbh = benjaminiHochberg(primaryFamily.map((r) => r.mcnemarP));
primaryFamily.forEach((r, i) => { r.holmPrimary = ph[i]; r.bhPrimary = pbh[i]; });
const cfg = pairRows.filter((r) => r.mcnemarP !== undefined && r.comparisonType === 'configuration');
const ch = holm(cfg.map((r) => r.mcnemarP)); cfg.forEach((r, i) => { r.holmConfiguration = ch[i]; });

function verdict(r, adjKey) {
  if (r.comparisonType !== 'shear-vs-competitor') return null;
  if (r.taskAlignment === 'no' || (r.rightCoverage ?? 1) < 0.5) return 'not comparable (different task / competitor abstains)';
  if (r.mcnemarP === undefined) return 'descriptive only (weighted/macro)';
  const p = r[adjKey];
  if (p !== undefined && p !== null && p < 0.05) {
    if (r.accDiff >= PRACTICAL) return 'Shear better (significant + practical)';
    if (r.accDiff <= -PRACTICAL) return 'competitor better (significant + practical)';
    return 'significant but below 5pp practical threshold';
  }
  if (r.tostEquivalent5pp) return 'practically equivalent (TOST ±5pp)';
  return 'inconclusive';
}
for (const r of pairRows) {
  r.verdictGlobalHolm = PSEUDO_REPLICATED.has(r.scopeId) && !['familyDedupDrop', 'familyDedupMajority'].includes(r.variant) && r.comparisonType === 'shear-vs-competitor'
    ? 'not valid for inference (pseudo-replicated)' : verdict(r, 'holmGlobal');
  r.verdictPrimaryHolm = r.holmPrimary !== undefined ? verdict(r, 'holmPrimary') : null;
  r.verdictOriginalFamilyHolm = r.holmOriginalFamily !== undefined ? verdict(r, 'holmOriginalFamily') : null;
  r.verdictUnadjusted = verdict(r, 'mcnemarP');
}

// ------------------------------------------------------------------------------------------------ cross-check with prior results
const crossCheck = [];
{
  const prior = parseCsv(fs.readFileSync(path.join(RES, 'deduplicated-analysis', 'ALL_TOOLS_BY_VARIANT.csv'), 'utf8'));
  const map = { A_original_257: 'original', C_canonical_dedup_253: 'canonicalDedup', B_byte_dedup_253: 'canonicalDedup' };
  for (const p of prior) {
    let variant = map[p.variantId];
    if (!variant && /^G1/.test(p.variantId)) variant = 'LODO-without-S01-badpods';
    if (!variant && /^G2/.test(p.variantId)) variant = 'LODO-without-S04-checkov-k8s';
    if (!variant && /^G3/.test(p.variantId)) variant = 'LODO-without-S05-trivy-k8s';
    if (!variant && /^G4/.test(p.variantId)) variant = 'LODO-without-S06-kubescape-rego';
    if (!variant && /^C2/.test(p.variantId)) variant = 'familyDedupDrop';
    if (!variant) continue;
    const mine = metricRows.find((m) => m.scopeId === 'external-k8s-pool' && m.variant === variant && m.tool === p.tool);
    if (!mine) continue;
    const same = ['tp', 'tn', 'fp', 'fn'].every((k) => Number(p[k]) === mine[k]);
    crossCheck.push({ source: 'deduplicated-analysis/ALL_TOOLS_BY_VARIANT.csv', priorVariant: p.variantId, myVariant: variant, tool: p.tool,
      prior: `${p.tp}/${p.tn}/${p.fp}/${p.fn} n=${p.nEvaluated}`, mine: `${mine.tp}/${mine.tn}/${mine.fp}/${mine.fn} n=${mine.n}`, agree: same });
  }
  // Per-dataset reconstructed report.json counts (parse-fidelity check)
  for (const ds of H2H_DATASETS) {
    const rep = JSON.parse(fs.readFileSync(path.join(H2H, ds, 'report.json'), 'utf8'));
    for (const res of rep.results ?? []) {
      const c = res.counts ?? res.micro?.counts; if (!c) continue;
      const mine = metricRows.find((m) => m.scopeId === ds && m.variant === 'original' && m.tool === res.tool);
      if (!mine) continue;
      crossCheck.push({ source: `${ds}/report.json`, priorVariant: 'recorded', myVariant: 'original', tool: res.tool,
        prior: `${c.tp}/${c.tn}/${c.fp}/${c.fn}`, mine: `${mine.tp}/${mine.tn}/${mine.fp}/${mine.fn}`, agree: c.tp === mine.tp && c.tn === mine.tn && c.fp === mine.fp && c.fn === mine.fn });
    }
  }
  // Pooled cases.csv recorded by the prior run vs pool assembled here
  const pooled = parseCsv(fs.readFileSync(path.join(H2H, 'external-k8s-pooled', 'cases.csv'), 'utf8'));
  const sig = (rows) => rows.map((r) => `${r.datasetId}|${r.inputSha256}|${r.label}|${r.tool}|${r.outcome}`).sort().join('\n');
  crossCheck.push({ source: 'external-k8s-pooled/cases.csv', priorVariant: 'recorded pool', myVariant: 'original', tool: '*',
    prior: `${pooled.length} rows`, mine: `${poolRows.length} rows`, agree: sig(pooled) === sig(poolRows) });
}

// ------------------------------------------------------------------------------------------------ 45-cell protocol x competitor matrix
const v2 = JSON.parse(fs.readFileSync(path.join(RES, 'v2-head-to-head.json'), 'utf8'));
const v3 = JSON.parse(fs.readFileSync(path.join(RES, 'v3-head-to-head.json'), 'utf8'));
const COMPETITORS = ['Trivy', 'Kubescape', 'KubeLinter', 'Polaris', 'Grype'];
const PROTOCOLS = {
  F1: { name: 'CVE reachability', caseLevel: null, archived: (c) => ({ Trivy: 'v2 F1: threshold policies applied to Trivy findings (rule emulation), aggregate confusion only; graph side receives VEX/context the policies lack',
    Kubescape: 'v2 F1: "Kubescape --only-fixable / --fail-on-kev" emulated as policy rules, aggregate only', Grype: 'v2 F1/F5: raw Grype match counts (different unit), no labels', KubeLinter: null, Polaris: null })[c],
    task: (c) => ['KubeLinter', 'Polaris'].includes(c) ? ['no', 'No CVE capability'] : ['partial', 'Scanner CVE lists vs reachability-prioritised CVE pairs; comparator rows are emulated policies over scanner output'] },
  F2: { name: 'Unpatched containment (virtual patch)', caseLevel: null, archived: (c) => ({ Trivy: 'v2 F2: literal 0/12 (hardcoded, not executed)', Kubescape: 'v2 F2: literal 0/12 (hardcoded)', Grype: 'v2 F2: literal 0/12 (hardcoded)', KubeLinter: null, Polaris: null })[c],
    task: () => ['no', 'Scanners do not synthesise topology cut plans'] },
  F3: { name: 'CI/CD supply chain', caseLevel: 'S15-F3b-cross-plane-cicd', archived: () => null, task: () => ['no', 'Comparators for F3 were zizmor/actionlint; the five listed tools were not executed (capability abstention)'] },
  F4: { name: 'IaC and cross-cloud pivots', caseLevel: 'F4a-terraform-24-unique', alt: ['F4a-terraform-60', 'S18-F4b-cross-cloud-pivots'], archived: (c) => c === 'Trivy' ? 'v3 F4a: 60 cases, 38/60 aggregate' : c === 'Kubescape' ? 'v3 F4a: N/A (Terraform unsupported)' : null,
    task: (c) => c === 'Trivy' ? ['partial', 'Terraform misconfiguration checks vs privilege-escalation path labels'] : ['no', `${c} does not evaluate Terraform HCL`] },
  F5: { name: 'Pipeline latency', caseLevel: null, archived: (c) => ['Trivy', 'Grype'].includes(c) ? 'v2 F5: single timing sums, unchecked exits; measures composed pipeline overhead, not a competition' : null,
    task: () => ['no', 'Latency of Shear added on top of a scanner (composition), not a same-task comparison'] },
  F6: { name: 'Call-graph CVE reachability', caseLevel: 'S19-F6a-call-graph-40', archived: (c) => ['Trivy', 'Grype'].includes(c) ? 'v3 F6b: raw finding/match counts on 45 images (different unit, no labels)' : null,
    task: () => ['no', 'Function-level reachability labels; scanners report package-level matches; competitors not executed on F6a'] },
  F7: { name: 'Mesh L7, traffic, resilience', caseLevel: 'F7a-mesh-l7', archived: (c) => c === 'Trivy' ? 'v3 F7a: 12/24 aggregate' : c === 'Kubescape' ? 'v3 F7b: N/A' : null,
    task: (c) => c === 'Grype' ? ['no', 'Image CVE matcher'] : ['partial', 'F7a only: generic K8s checks vs mesh policy posture labels; F7b/F7c have no competitor'] },
  F8: { name: 'Temporal fault attribution', caseLevel: null, archived: (c) => ['Trivy', 'Kubescape', 'KubeLinter', 'Polaris'].includes(c) ? 'v3 F8: linear-scan cost model only (assumed scan policy), no competitor executions' : null,
    task: () => ['no', 'No competitor performs commit bisection'] },
  F9: { name: 'Identity guardrails', caseLevel: 'S23-F9-idp-guardrails', archived: (c) => ['Trivy', 'Kubescape'].includes(c) ? 'v3 F9: "N/A" capability statement' : null,
    task: () => ['no', 'No Okta/Entra/SCP/Deny intersection in any listed competitor; competitors not executed'] },
};
const matrix = [];
for (const [pid, P] of Object.entries(PROTOCOLS)) {
  for (const comp of COMPETITORS) {
    const [taskLevel, taskReason] = P.task(comp);
    const cell = { protocol: pid, protocolName: P.name, competitor: comp, sameTask: taskLevel, sameTaskReason: taskReason };
    const ds = P.caseLevel;
    const caseRows = ds ? pairRows.filter((r) => r.scopeId === ds && r.variant === PRIMARY_VARIANT && r.primaryShear && r.competitorFamily === comp && r.mcnemarP !== undefined) : [];
    const executed = caseRows.filter((r) => !(notExecuted[ds] ?? []).includes(r.right));
    if (executed.length) {
      const best = executed.slice().sort((a, b) => b.rightAcc - a.rightAcc)[0];
      const dedupBest = pairRows.find((r) => r.scopeId === ds && r.variant === 'canonicalDedup' && r.left === best.left && r.right === best.right);
      Object.assign(cell, { evidence: (best.rightCoverage ?? 0) === 0 ? 'case-level record; competitor abstained on every case' : 'case-level reconstructed', dataset: ds, competitorConfig: best.right, configsAvailable: executed.map((r) => r.right).join(';'),
        n: best.n, shearAcc: best.leftAcc, competitorAcc: best.rightAcc, competitorCoverage: best.rightCoverage, accDiff: best.accDiff,
        accDiffCi: `[${best.accDiffCiLow?.toFixed(3)}, ${best.accDiffCiHigh?.toFixed(3)}]`, mcnemarP: best.mcnemarP, holmPrimary: best.holmPrimary ?? null, holmGlobal: best.holmGlobal,
        dedupN: dedupBest?.n ?? null, dedupAccDiff: dedupBest?.accDiff ?? null, dedupMcnemarP: dedupBest?.mcnemarP ?? null });
      cell.verdict = taskLevel === 'no' || (best.rightCoverage ?? 0) < 0.5 ? 'not comparable (different task)' : (best.verdictPrimaryHolm ?? best.verdictGlobalHolm);
      if (cell.verdict === 'Shear better (significant + practical)' && taskLevel === 'partial') cell.verdict = 'Shear better (significant + practical) on a partially aligned task';
    } else if (P.archived(comp)) {
      Object.assign(cell, { evidence: ds ? 'capability abstention record (not executed) + aggregate-only archived' : 'aggregate-only archived', archivedRecord: P.archived(comp) });
      cell.verdict = taskLevel === 'no' ? 'not comparable (different task)' : 'no evidence (aggregate-only, no case-level inference)';
    } else if (ds) {
      Object.assign(cell, { evidence: 'capability abstention record (competitor not executed)', dataset: ds });
      cell.verdict = 'not comparable (different task)';
    } else {
      cell.evidence = 'none';
      cell.verdict = taskLevel === 'no' ? 'not comparable (different task)' : 'no evidence';
    }
    matrix.push(cell);
  }
}
const matrixCounts = matrix.reduce((acc, c) => { acc[c.verdict] = (acc[c.verdict] ?? 0) + 1; return acc; }, {});
const evidenceCounts = matrix.reduce((acc, c) => { acc[c.evidence] = (acc[c.evidence] ?? 0) + 1; return acc; }, {});

// ------------------------------------------------------------------------------------------------ headlines and sensitivity table
const headline = [];
for (const v of variantRecords) {
  const tools = [...new Set(v.rows.map((r) => r.tool))];
  const primary = primaryShear(v.scopeId, tools);
  const cands = pairRows.filter((r) => r.scopeId === v.scopeId && r.variant === v.variant && r.left === primary && r.comparisonType === 'shear-vs-competitor' && r.taskAlignment !== 'no' && (r.rightCoverage ?? 1) >= 0.5);
  if (!cands.length) continue;
  const rightAcc = (r) => r.rightAcc ?? metricRows.find((m) => m.scopeId === r.scopeId && m.variant === r.variant && m.tool === r.right)?.allCaseAccuracy;
  const best = cands.slice().sort((a, b) => rightAcc(b) - rightAcc(a))[0];
  const sm = metricRows.find((m) => m.scopeId === v.scopeId && m.variant === v.variant && m.tool === primary);
  headline.push({ scopeId: v.scopeId, variant: v.variant, n: sm.n, primaryShear: primary, shearAcc: sm.allCaseAccuracy, shearMcc: sm.mcc,
    bestCompetitor: best.right, bestCompetitorAcc: rightAcc(best), accDiff: best.accDiff, accDiffCiLow: best.accDiffCiLow ?? null, accDiffCiHigh: best.accDiffCiHigh ?? null,
    mcnemarP: best.mcnemarP ?? null, holmGlobal: best.holmGlobal ?? null, holmPrimary: best.holmPrimary ?? null,
    bootRuleFamilyAcc: best.bootRuleFamilyAccLow !== undefined ? `[${best.bootRuleFamilyAccLow.toFixed(3)}, ${best.bootRuleFamilyAccHigh.toFixed(3)}]` : null,
    verdict: best.verdictPrimaryHolm ?? best.verdictGlobalHolm, note: v.note });
}

const surviving = pairRows.filter((r) => r.comparisonType === 'shear-vs-competitor' && /better/.test(r.verdictGlobalHolm ?? ''));
const survivingPrimary = pairRows.filter((r) => /better/.test(r.verdictPrimaryHolm ?? ''));

fs.mkdirSync(OUT, { recursive: true });
const report = {
  generatedAt: new Date().toISOString(),
  method: { practicalThresholdPp: PRACTICAL * 100, bootstrapResamples: B, seed: SEED, equivalence: 'TOST via 90% Newcombe paired CI within ±5pp',
    primaryHolmFamily: 'revision 2: variant=canonicalDedup, primary Shear variant vs task-aligned (yes/partial) competitor configurations, all scopes', primaryFamilySize: primaryFamily.length,
    originalHolmFamily: 'revision 1 (sensitivity): variant=original', originalFamilySize: originalFamily.length,
    globalHolmFamilySize: tested.length, configurationHolmFamilySize: cfg.length,
    specFamilyDefinition: 'canonical YAML with metadata identity fields and container name/image/command/args removed (security fields retained)' },
  provenanceChecks: { ...provenanceChecks, missingContent: provenanceChecks.missingContent.length, missingContentKeys: provenanceChecks.missingContent },
  notExecutedCompetitors: notExecuted,
  variants: variantRecords.map((v) => ({ scopeId: v.scopeId, variant: v.variant, cases: new Set(v.rows.map((r) => r.key)).size, note: v.note, withinGroupPredictionDisagreement: v.disagreement ?? null })),
  headline, survivingAdvantagesGlobalHolm: surviving.map((r) => ({ scopeId: r.scopeId, variant: r.variant, left: r.left, right: r.right, accDiff: r.accDiff, holmGlobal: r.holmGlobal, taskAlignment: r.taskAlignment, verdict: r.verdictGlobalHolm })),
  survivingAdvantagesPrimaryHolm: survivingPrimary.map((r) => ({ scopeId: r.scopeId, left: r.left, right: r.right, accDiff: r.accDiff, holmPrimary: r.holmPrimary, taskAlignment: r.taskAlignment, verdict: r.verdictPrimaryHolm })),
  matrixCounts, evidenceCounts, matrix, crossCheck: { total: crossCheck.length, disagreements: crossCheck.filter((c) => !c.agree), rows: crossCheck },
};
fs.writeFileSync(path.join(OUT, 'comparative.json'), JSON.stringify({ ...report, metrics: metricRows, pairwise: pairRows }, null, 2) + '\n');
const metricCols = ['scopeId', 'variant', 'tool', 'role', 'competitorFamily', 'taskAlignment', 'n', 'decided', 'tp', 'tn', 'fp', 'fn', 'nondecided', 'coverage', 'abstentionRate',
  'allCaseAccuracy', 'allCaseAccuracyCiLow', 'allCaseAccuracyCiHigh', 'conditionalAccuracy', 'precision', 'recall', 'recallAllCase', 'specificity', 'specificityAllCase', 'f1', 'balancedAccuracy', 'mcc', 'macroOver', 'unweightedN'];
fs.writeFileSync(path.join(OUT, 'all-metrics.csv'), toCsv(metricRows, metricCols));
const pairCols = ['scopeId', 'variant', 'comparisonType', 'left', 'right', 'primaryShear', 'competitorFamily', 'taskAlignment', 'n', 'bothCorrect', 'leftOnly', 'rightOnly', 'neitherCorrect',
  'leftAcc', 'rightAcc', 'leftCoverage', 'rightCoverage', 'accDiff', 'accDiffCiLow', 'accDiffCiHigh', 'ci90Low', 'ci90High', 'tostEquivalent5pp', 'cohensH', 'discordantOR', 'discordantOrLow', 'discordantOrHigh',
  'mcnemarP', 'holmPrimary', 'holmOriginalFamily', 'holmGlobal', 'bhPrimary', 'bhGlobal', 'holmConfiguration', 'leftMcc', 'rightMcc', 'mccDiff', 'leftPrecision', 'rightPrecision', 'leftRecall', 'rightRecall', 'leftSpecificity', 'rightSpecificity', 'leftF1', 'rightF1',
  'strictN', 'strictLeftOnly', 'strictRightOnly', 'strictAccDiff', 'strictMcnemarP',
  'bootSpecFamilyK', 'bootSpecFamilyAccLow', 'bootSpecFamilyAccHigh', 'bootSpecFamilyMccLow', 'bootSpecFamilyMccHigh', 'bootRuleFamilyK', 'bootRuleFamilyAccLow', 'bootRuleFamilyAccHigh', 'bootRuleFamilyMccLow', 'bootRuleFamilyMccHigh',
  'bootDatasetK', 'bootDatasetAccLow', 'bootDatasetAccHigh', 'verdictPrimaryHolm', 'verdictGlobalHolm', 'verdictUnadjusted', 'alignmentReason', 'note'];
fs.writeFileSync(path.join(OUT, 'pairwise-tests.csv'), toCsv(pairRows, pairCols));
fs.writeFileSync(path.join(OUT, 'protocol-competitor-matrix.csv'), toCsv(matrix, ['protocol', 'protocolName', 'competitor', 'sameTask', 'sameTaskReason', 'evidence', 'dataset', 'competitorConfig', 'configsAvailable',
  'n', 'shearAcc', 'competitorAcc', 'competitorCoverage', 'accDiff', 'accDiffCi', 'mcnemarP', 'holmPrimary', 'holmGlobal', 'dedupN', 'dedupAccDiff', 'dedupMcnemarP', 'archivedRecord', 'verdict']));
fs.writeFileSync(path.join(OUT, 'sensitivity.csv'), toCsv(headline, ['scopeId', 'variant', 'n', 'primaryShear', 'shearAcc', 'shearMcc', 'bestCompetitor', 'bestCompetitorAcc', 'accDiff', 'accDiffCiLow', 'accDiffCiHigh',
  'mcnemarP', 'holmPrimary', 'holmGlobal', 'bootRuleFamilyAcc', 'verdict', 'note']));
console.log(JSON.stringify({ provenance: report.provenanceChecks, families: report.method, matrixCounts, evidenceCounts,
  crossCheckDisagreements: report.crossCheck.disagreements.length, crossCheckTotal: crossCheck.length,
  survivingGlobal: report.survivingAdvantagesGlobalHolm.length, survivingPrimary: report.survivingAdvantagesPrimaryHolm.length }, null, 2));
