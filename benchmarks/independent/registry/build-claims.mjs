#!/usr/bin/env node
// Headline-claim evidence map.
//
// Every number quoted in README.md, docs/benchmarks.md and the web app is computed here from a machine-readable
// artifact, never typed by hand. Output: benchmarks/results/complete-audit/headline-claims.json
//   { claims: [{ id, statement, display, value, source: { file, pointer|select }, usedIn: [files] }] }
// registry.test.mjs checks that each claim resolves and that its `display` string appears in every file in `usedIn`.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const CA = 'benchmarks/results/complete-audit';
const J = (rel) => JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
const pct = (x, d = 1) => `${(100 * x).toFixed(d)}%`;
const pp = (x) => `${x >= 0 ? '+' : '−'}${Math.abs(100 * x).toFixed(1)} pp`;
const int = (n) => n.toLocaleString('en-US');

const COMP = `${CA}/comparative/comparative.json`;
const comp = J(COMP);
const metric = (tool, variant = 'canonicalDedup', scope = 'external-k8s-pool') =>
  comp.metrics.find((m) => m.scopeId === scope && m.variant === variant && m.tool === tool);
const pair = (right, variant = 'canonicalDedup', scope = 'external-k8s-pool', left = 'shear-path') =>
  comp.pairwise.find((p) => p.scopeId === scope && p.variant === variant && p.left === left && p.right === right);
const shear = metric('shear-path');
const trivy = metric('trivy-security');
const tPair = pair('trivy-security');
const ksPair = pair('kubescape-security');
const pool = comp.metrics.filter((m) => m.scopeId === 'external-k8s-pool' && m.variant === 'canonicalDedup' && m.coverage > 0.5);
const best = (k) => pool.reduce((a, b) => ((b[k] ?? -1) > (a[k] ?? -1) ? b : a));
const mathPost = J(`${CA}/math-post-fix/math-verification.json`);
const mathInstances = mathPost.properties.reduce((a, p) => a + p.instances, 0);
const mathFailures = mathPost.properties.reduce((a, p) => a + p.failures, 0);
const dom = mathPost.properties.find((p) => p.id === 'P04-dominator-tree');
const repair = J('benchmarks/results/repair-choices.json');
const repairCases = repair.syntheticAndExample.cases + repair.manifestPairsWithSyntheticContracts.cases;
const repairSubsets = repair.syntheticAndExample.enumeratedSubsets + repair.manifestPairsWithSyntheticContracts.enumeratedSubsets;
const repairInfeasible = repair.syntheticAndExample.infeasible + repair.manifestPairsWithSyntheticContracts.infeasible;
const cyc = J(`${CA}/cyclonus/cyclonus-investigation.json`).contracts.original;
const nw = mathPost.nativeWasm;
const nwExec = Object.values(nw.dimensions).reduce((a, d) => a + d.executed, 0);
const nwMatch = Object.values(nw.dimensions).reduce((a, d) => a + d.nativeWasmMatch, 0);
const s22d = J('benchmarks/results/math-and-protocols-reconstructed/s22d-parity-fresh.json');
const s22dApplicable = s22d.reduce((a, t) => a + Object.values(t.dimensions).filter((v) => v !== 'unmeasured').length, 0);
const s22dMatch = s22d.reduce((a, t) => a + Object.values(t.dimensions).filter((v) => v === 'match').length, 0);
const f7 = J(`${CA}/math/f7-f9-independent.json`);
const k8s = J('benchmarks/results/rbac-kubernetes-oracle.json');
const perf = J(`${CA}/performance/performance-audit.json`);
const defdom = J(`${CA}/def-dom-01/def-dom-01-validation.json`);

const README = 'README.md', BENCH = 'docs/benchmarks.md';
const claims = [
  { id: 'pool-n', statement: 'Distinct external Kubernetes inputs in the primary comparison', value: shear.n, display: `${shear.n} distinct`, usedIn: [README, BENCH],
    source: { file: COMP, select: { array: '/metrics', where: { scopeId: 'external-k8s-pool', variant: 'canonicalDedup', tool: 'shear-path' } }, field: 'n' } },
  { id: 'pool-precision', statement: 'Shear precision on the primary external corpus (highest of all configurations)', value: shear.precision, display: pct(shear.precision), usedIn: [README, BENCH],
    source: { file: COMP, select: { array: '/metrics', where: { scopeId: 'external-k8s-pool', variant: 'canonicalDedup', tool: 'shear-path' } }, field: 'precision' },
    check: best('precision').tool === 'shear-path' },
  { id: 'pool-fp', statement: 'Shear false positives on the primary external corpus', value: shear.fp, display: `${shear.fp} false positives`, usedIn: [README, BENCH],
    source: { file: COMP, select: { array: '/metrics', where: { scopeId: 'external-k8s-pool', variant: 'canonicalDedup', tool: 'shear-path' } }, field: 'fp' } },
  { id: 'pool-accuracy', statement: 'Shear accuracy on the primary external corpus', value: shear.allCaseAccuracy, display: pct(shear.allCaseAccuracy), usedIn: [README, BENCH],
    source: { file: COMP, select: { array: '/metrics', where: { scopeId: 'external-k8s-pool', variant: 'canonicalDedup', tool: 'shear-path' } }, field: 'allCaseAccuracy' } },
  { id: 'pool-mcc', statement: 'Shear MCC on the primary external corpus (highest of all configurations)', value: shear.mcc, display: shear.mcc.toFixed(3), usedIn: [BENCH],
    source: { file: COMP, select: { array: '/metrics', where: { scopeId: 'external-k8s-pool', variant: 'canonicalDedup', tool: 'shear-path' } }, field: 'mcc' },
    check: best('mcc').tool === 'shear-path' },
  { id: 'pool-specificity', statement: 'Shear specificity on the primary external corpus (highest of all configurations)', value: shear.specificity, display: pct(shear.specificity), usedIn: [BENCH],
    source: { file: COMP, select: { array: '/metrics', where: { scopeId: 'external-k8s-pool', variant: 'canonicalDedup', tool: 'shear-path' } }, field: 'specificity' },
    check: best('specificity').tool === 'shear-path' },
  { id: 'trivy-accuracy', statement: 'Trivy (security configuration) accuracy on the same corpus', value: trivy.allCaseAccuracy, display: pct(trivy.allCaseAccuracy), usedIn: [BENCH],
    source: { file: COMP, select: { array: '/metrics', where: { scopeId: 'external-k8s-pool', variant: 'canonicalDedup', tool: 'trivy-security' } }, field: 'allCaseAccuracy' } },
  { id: 'trivy-precision', statement: 'Trivy (security configuration) precision', value: trivy.precision, display: pct(trivy.precision), usedIn: [README, BENCH],
    source: { file: COMP, select: { array: '/metrics', where: { scopeId: 'external-k8s-pool', variant: 'canonicalDedup', tool: 'trivy-security' } }, field: 'precision' } },
  { id: 'trivy-equivalence', statement: 'Shear vs Trivy-security accuracy is practically equivalent (TOST, ±5 pp); 90% CI of the difference', value: [tPair.ci90Low, tPair.ci90High],
    display: `${pp(tPair.ci90Low)} to ${pp(tPair.ci90High)}`.replace('−0.0', '0.0'), usedIn: [BENCH],
    source: { file: COMP, select: { array: '/pairwise', where: { scopeId: 'external-k8s-pool', variant: 'canonicalDedup', left: 'shear-path', right: 'trivy-security' } }, field: 'tostEquivalent5pp' },
    check: tPair.tostEquivalent5pp === true },
  { id: 'kubescape-advantage', statement: 'Shear accuracy advantage over Kubescape (security configuration), Holm-adjusted significant', value: ksPair.accDiff, display: pp(ksPair.accDiff), usedIn: [README, BENCH],
    source: { file: COMP, select: { array: '/pairwise', where: { scopeId: 'external-k8s-pool', variant: 'canonicalDedup', left: 'shear-path', right: 'kubescape-security' } }, field: 'accDiff' },
    check: ksPair.holmPrimary < 0.05 },
  { id: 'math-instances', statement: 'Instances on which engine graph algorithms agree with independent oracles (after the DEF-DOM-01 fix)', value: mathInstances, display: int(mathInstances), usedIn: [README, BENCH],
    source: { file: `${CA}/math-post-fix/math-verification.json`, pointer: '/properties' }, check: mathFailures === 0 },
  { id: 'dominator-exhaustive', statement: 'Dominator trees validated on every labelled 4-vertex digraph', value: 4096, display: '4,096', usedIn: [README, BENCH],
    source: { file: `${CA}/math-post-fix/math-verification.json`, pointer: '/properties' }, check: dom.failures === 0 && dom.instances >= 4096 },
  { id: 'defdom-exhaustive', statement: 'Mixed-remediability multigraphs enumerated exhaustively for bridge certification', value: defdom.exhaustiveGraphs, display: int(defdom.exhaustiveGraphs), usedIn: [BENCH],
    source: { file: `${CA}/def-dom-01/def-dom-01-validation.json`, pointer: '/exhaustiveGraphs' }, check: defdom.postFix.violations === 0 },
  { id: 'repair-contracts', statement: 'Protected-repair contracts matched against exhaustive enumeration', value: repairCases, display: `${repairCases}`, usedIn: [README, BENCH],
    source: { file: 'benchmarks/results/repair-choices.json', pointer: '/syntheticAndExample/cases' } },
  { id: 'repair-subsets', statement: 'Edit subsets enumerated by the repair oracle', value: repairSubsets, display: int(repairSubsets), usedIn: [README, BENCH],
    source: { file: 'benchmarks/results/repair-choices.json', pointer: '/syntheticAndExample/enumeratedSubsets' } },
  { id: 'repair-infeasible', statement: 'Infeasible repair contracts correctly reported infeasible', value: repairInfeasible, display: `${repairInfeasible}`, usedIn: [BENCH],
    source: { file: 'benchmarks/results/repair-choices.json', pointer: '/syntheticAndExample/infeasible' } },
  { id: 'k8s-apiserver', statement: 'RBAC authorization decisions matched against a real Kubernetes v1.32.0 API server (original stage)', value: k8s.result.reduce((a, s) => a + s.queries, 0),
    display: int(k8s.result.reduce((a, s) => a + s.queries, 0)), usedIn: [README, BENCH],
    source: { file: 'benchmarks/results/rbac-kubernetes-oracle.json', pointer: '/result' }, check: k8s.result.every((s) => s.mismatches === 0) },
  { id: 'cyclonus-decided', statement: 'Cyclonus cells decided, all correct', value: cyc.decided, display: `${cyc.decided}/${cyc.total}`, usedIn: [README, BENCH],
    source: { file: `${CA}/cyclonus/cyclonus-investigation.json`, pointer: '/contracts/original/decided' }, check: cyc.fp === 0 && cyc.fn === 0 },
  { id: 'cyclonus-coverage', statement: 'Cyclonus coverage (abstentions are not counted as correct)', value: cyc.coverage, display: pct(cyc.coverage), usedIn: [README, BENCH],
    source: { file: `${CA}/cyclonus/cyclonus-investigation.json`, pointer: '/contracts/original/coverage' } },
  { id: 'native-wasm-random', statement: 'Native vs WASM Cypher result sets identical on random graphs', value: [nwMatch, nwExec], display: `${nwMatch}/${nwExec}`, usedIn: [README, BENCH],
    source: { file: `${CA}/math-post-fix/math-verification.json`, pointer: '/nativeWasm/dimensions' }, check: nwMatch === nwExec },
  { id: 'native-wasm-tiers', statement: 'Applicable native vs WASM parity checks across 9 product-sized tiers', value: [s22dMatch, s22dApplicable], display: `${s22dMatch}/${s22dApplicable}`, usedIn: [README, BENCH],
    source: { file: 'benchmarks/results/math-and-protocols-reconstructed/s22d-parity-fresh.json', pointer: '' }, check: s22dMatch === s22dApplicable },
  { id: 'f7b-optimal', statement: 'F7b: plans reach the best achievable residual with minimum cuts under strict zero disruption', value: f7.f7b.summary.shearMatchesStrictOptimumResidual,
    display: `${f7.f7b.summary.shearMatchesStrictOptimumResidual}/${f7.f7b.summary.topologies}`, usedIn: [BENCH],
    source: { file: `${CA}/math/f7-f9-independent.json`, pointer: '/f7b/summary/shearMatchesStrictOptimumResidual' } },
  { id: 'admission-ms', statement: 'In-process speculative admission check, median latency (fresh)', value: perf.fresh.admission.selfReportedInProcessMs.median,
    display: `${perf.fresh.admission.selfReportedInProcessMs.median.toFixed(2)} ms`, usedIn: [BENCH],
    source: { file: `${CA}/performance/performance-audit.json`, pointer: '/fresh/admission/selfReportedInProcessMs/median' } },
];
const failed = claims.filter((c) => c.check === false).map((c) => c.id);
const out = { generatedAt: new Date().toISOString(), primaryPopulation: 'external-k8s-pool / canonicalDedup', claims: claims.map(({ check, ...c }) => ({ ...c, verified: check !== false })) };
fs.writeFileSync(path.join(ROOT, CA, 'headline-claims.json'), JSON.stringify(out, null, 2) + '\n');
console.table(out.claims.map((c) => ({ id: c.id, display: c.display, verified: c.verified })));
if (failed.length) { console.error('Unverified claims:', failed); process.exitCode = 1; }
