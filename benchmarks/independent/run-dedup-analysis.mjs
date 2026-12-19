#!/usr/bin/env node
/**
 * Recomputes all comparative benchmark evaluations (A–G + sensitivity variants)
 * from preserved original corpora and recorded case-level predictions, with
 * full duplicate inventory, exact paired McNemar tests, paired difference CIs,
 * and deterministic cluster-aware bootstrap 95% confidence intervals.
 */

import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parse as parseYaml } from 'yaml';

import { deduplicateObservations, fingerprintYaml } from './deduplicate.mjs';
import { pairedCorrectness, sha256 } from './score.mjs';
import { emptyMatrix, summarizeMatrix } from '../../packages/core/src/benchmarks/metrics.js';
import { csv } from './report.mjs';

const REPO_ROOT = process.cwd();
const H2H_ROOT = resolve(REPO_ROOT, 'benchmarks/results/head-to-head-reconstructed');
const CORPORA_ROOT = resolve(REPO_ROOT, 'benchmarks/corpora');
const OUT_DIR = resolve(REPO_ROOT, process.argv[2] || 'benchmarks/results/deduplicated-analysis');

const SUITES = ['S01-badpods', 'S04-checkov-k8s', 'S05-trivy-k8s', 'S06-kubescape-rego'];
const TOOLS = [
  'shear-path',
  'shear-edge',
  'trivy-security',
  'trivy-default-hc',
  'polaris-security',
  'polaris-default-danger',
  'kube-linter-security',
  'kube-linter-default',
  'kubescape-security',
  'kubescape-default-hc',
  'grype',
];

// Single-rule negative fixtures that contain unrelated severe security vulnerabilities
// (explicitly audited and traced; excluded ONLY in strict general-security sensitivity variants).
const SINGLE_RULE_OBJECTIVE_CONFLICTS = new Set([
  'S04-checkov-k8s::example_ShareHost/privilegedPod-PASS.yaml',
  'S06-kubescape-rego::cluster-admin-role/clusterrole-rolebinding',
  'S06-kubescape-rego::rule-can-create-service-account-token/clusterrole-clusterrolebinding',
  'S06-kubescape-rego::rule-can-modify-admission-webhooks/clusterrole-clusterrolebinding',
  'S06-kubescape-rego::workload-with-cluster-takeover-roles/pass-wl-limited-permissions',
  'S06-kubescape-rego::workload-with-cluster-takeover-roles/pass-wl-not-mount-sa-token',
]);

// ---------------------------------------------------------------------------
// Deterministic PRNG (Mulberry32) for reproducible cluster-aware bootstrap
// ---------------------------------------------------------------------------

function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function getOriginalContent(suiteId, originalRef) {
  if (suiteId === 'S01-badpods') {
    return readFileSync(join(CORPORA_ROOT, 'bishopfox-badpods', originalRef), 'utf8');
  }
  if (suiteId === 'S04-checkov-k8s') {
    return readFileSync(join(CORPORA_ROOT, 'checkov-k8s', originalRef), 'utf8');
  }
  if (suiteId === 'S05-trivy-k8s') {
    const [file, rest] = originalRef.split('#');
    const m = rest.match(/^(good|bad)\[(\d+)\]$/);
    const parsed = parseYaml(readFileSync(join(CORPORA_ROOT, 'trivy-k8s', file), 'utf8'));
    return String(parsed.kubernetes[m[1]][Number(m[2])]);
  }
  if (suiteId === 'S06-kubescape-rego') {
    const [rule, tc] = originalRef.split('/');
    const inpDir = join(CORPORA_ROOT, 'kubescape-regolibrary', rule, 'test', tc, 'input');
    const inpFiles = readdirSync(inpDir)
      .filter((f) => statSync(join(inpDir, f)).isFile() && /\.ya?ml$/i.test(f))
      .sort();
    return (
      inpFiles
        .map((f) => readFileSync(join(inpDir, f), 'utf8').trim())
        .filter(Boolean)
        .join('\n---\n') + '\n'
    );
  }
  throw new Error('Unknown suite: ' + suiteId);
}

function deriveObjectiveAndFamilies(suiteId, originalRef, fp) {
  if (suiteId === 'S01-badpods') {
    const parts = originalRef.split('/');
    const category = parts[0]; // 8 categories
    const kind = parts[1]; // 8 workload kinds
    return {
      objective: `badpods:${category}`,
      ruleFamily: `S01:${category}`,
      templateCluster: `S01:${category}/${kind}`, // pairs exec + revshell (64 clusters)
    };
  }
  if (suiteId === 'S04-checkov-k8s') {
    const rule = originalRef.split('/')[0]; // 9 rules
    return {
      objective: `checkov:${rule}`,
      ruleFamily: `S04:${rule}`,
      templateCluster: `S04:${fp.specFamilySha256.slice(0, 12)}`,
    };
  }
  if (suiteId === 'S05-trivy-k8s') {
    const file = originalRef.split('#')[0]; // 8 check files
    return {
      objective: `trivy:${file}`,
      ruleFamily: `S05:${file}`,
      templateCluster: `S05:${file}`, // pairs good + bad for the same check (8 clusters)
    };
  }
  if (suiteId === 'S06-kubescape-rego') {
    const rule = originalRef.split('/')[0]; // 14 rules
    return {
      objective: `kubescape:${rule}`,
      ruleFamily: `S06:${rule}`,
      templateCluster: `S06:${fp.specFamilySha256.slice(0, 12)}`,
    };
  }
  throw new Error('Unknown suite: ' + suiteId);
}

// ---------------------------------------------------------------------------
// Load all 257 preserved recorded observations + provenance
// ---------------------------------------------------------------------------

function loadAllObservations() {
  const pooledManifest = JSON.parse(readFileSync(join(H2H_ROOT, 'external-k8s-pooled/manifest.json'), 'utf8'));
  const pooledHashById = new Map();
  for (const ds of pooledManifest.datasets) {
    for (const c of ds.cases) pooledHashById.set(c.caseId, c.inputSha256);
  }

  const all = [];
  for (const suiteId of SUITES) {
    const cmap = JSON.parse(readFileSync(join(H2H_ROOT, suiteId, 'case-map.json'), 'utf8'));
    const rep = JSON.parse(readFileSync(join(H2H_ROOT, suiteId, 'report.json'), 'utf8'));
    const predMap = new Map();
    for (const row of rep.cases) {
      if (!predMap.has(row.caseId)) predMap.set(row.caseId, {});
      predMap.get(row.caseId)[row.tool] = row.outcome;
    }

    for (const c of cmap) {
      const content = getOriginalContent(suiteId, c.originalRef);
      const fp = fingerprintYaml(content);
      const { objective, ruleFamily, templateCluster } = deriveObjectiveAndFamilies(suiteId, c.originalRef, fp);
      const globalId = `${suiteId}::${c.caseId}`;
      const refKey = `${suiteId}::${c.originalRef}`;
      all.push({
        globalId,
        datasetId: suiteId,
        caseId: c.caseId,
        originalRef: c.originalRef,
        refKey,
        objective,
        ruleFamily,
        templateCluster,
        label: c.label,
        content,
        recordedInputSha256: c.inputSha256,
        commentSaltedInLegacyH2H: fp.rawSha256 !== c.inputSha256,
        pooledSaltedInLegacyH2H: pooledHashById.get(globalId) !== c.inputSha256,
        singleRuleObjectiveConflict: SINGLE_RULE_OBJECTIVE_CONFLICTS.has(refKey),
        ...fp,
        predictions: predMap.get(c.caseId),
      });
    }
  }
  return all;
}

// ---------------------------------------------------------------------------
// Metric & Paired Comparison Calculators (including Weighted & Cluster Bootstrap)
// ---------------------------------------------------------------------------

function computeMatrixFromObs(obsList, tool) {
  const matrix = emptyMatrix();
  for (const o of obsList) {
    matrix[o.label][o.predictions[tool]]++;
  }
  return summarizeMatrix(matrix);
}

function weightedCountsMetrics(obsList, tool, weightFn) {
  let tp = 0, tn = 0, fp = 0, fn = 0, total = 0, covered = 0;
  for (const o of obsList) {
    const w = weightFn(o);
    total += w;
    const out = o.predictions[tool];
    if (out === 'positive' || out === 'negative') {
      covered += w;
      if (o.label === 'positive' && out === 'positive') tp += w;
      else if (o.label === 'negative' && out === 'negative') tn += w;
      else if (o.label === 'negative' && out === 'positive') fp += w;
      else if (o.label === 'positive' && out === 'negative') fn += w;
    }
  }
  const safe = (n, d) => (d > 0 ? n / d : null);
  const precision = safe(tp, tp + fp);
  const recall = safe(tp, tp + fn);
  const specificity = safe(tn, tn + fp);
  const f1 = safe(2 * tp, 2 * tp + fp + fn);
  const balAcc = recall != null && specificity != null ? (recall + specificity) / 2 : null;
  const mccDen = Math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn));
  const mcc = mccDen > 0 ? (tp * tn - fp * fn) / mccDen : null;
  return {
    allCaseAccuracy: safe(tp + tn, total),
    accuracy: safe(tp + tn, covered),
    precision,
    recall,
    f1,
    mcc,
    balancedAccuracy: balAcc,
    specificity,
    coverage: safe(covered, total),
  };
}

function quickMetricsFromObs(obsList, tool) {
  let tp = 0, tn = 0, fp = 0, fn = 0, covered = 0;
  const total = obsList.length;
  for (const o of obsList) {
    const out = o.predictions[tool];
    if (out === 'positive' || out === 'negative') {
      covered++;
      if (o.label === 'positive' && out === 'positive') tp++;
      else if (o.label === 'negative' && out === 'negative') tn++;
      else if (o.label === 'negative' && out === 'positive') fp++;
      else if (o.label === 'positive' && out === 'negative') fn++;
    }
  }
  const safe = (n, d) => (d > 0 ? n / d : null);
  const recall = safe(tp, tp + fn);
  const spec = safe(tn, tn + fp);
  const mccDen = Math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn));
  return {
    allCaseAccuracy: safe(tp + tn, total),
    precision: safe(tp, tp + fp),
    recall,
    f1: safe(2 * tp, 2 * tp + fp + fn),
    mcc: mccDen > 0 ? (tp * tn - fp * fn) / mccDen : null,
    balancedAccuracy: recall != null && spec != null ? (recall + spec) / 2 : null,
    specificity: spec,
    coverage: safe(covered, total),
  };
}

function pairedWaldAccDiffCI(bothCorrect, leftOnly, rightOnly, neitherCorrect) {
  const n = bothCorrect + leftOnly + rightOnly + neitherCorrect;
  if (n === 0) return null;
  const p10 = leftOnly / n;
  const p01 = rightOnly / n;
  const diff = p10 - p01;
  // Standard paired variance of difference in proportions: (p10 + p01 - (p10 - p01)^2) / n
  const se = Math.sqrt(Math.max(0, (p10 + p01 - diff * diff) / n));
  const z = 1.95996398454;
  return [Math.max(-1, diff - z * se), Math.min(1, diff + z * se)];
}

/**
 * Cluster-aware percentile bootstrap 95% CIs (B = 4,000 deterministic resamples)
 * resampling clusters with replacement so repeated input families (e.g., BadPods
 * exec+revshell pairs or rule families) are sampled together as correlated units.
 */
function clusterBootstrapPairedDiffs(obsList, leftTool, rightTool, clusterKey = 'templateCluster', B = 4000, seed = 20261218) {
  const clusterMap = new Map();
  for (const o of obsList) {
    const ck = o[clusterKey];
    if (!clusterMap.has(ck)) clusterMap.set(ck, []);
    clusterMap.get(ck).push(o);
  }
  const clusters = [...clusterMap.entries()].sort(([a], [b]) => (a < b ? -1 : Number(a > b))).map(([, v]) => v);
  const K = clusters.length;
  if (K < 2) return null;

  const rng = mulberry32(seed);
  const metricsKeys = ['allCaseAccuracy', 'precision', 'recall', 'f1', 'mcc', 'balancedAccuracy', 'specificity'];
  const diffs = Object.fromEntries(metricsKeys.map((k) => [k, []]));
  const leftDist = Object.fromEntries(metricsKeys.map((k) => [k, []]));
  const rightDist = Object.fromEntries(metricsKeys.map((k) => [k, []]));

  for (let b = 0; b < B; b++) {
    const sample = [];
    for (let i = 0; i < K; i++) {
      const pick = clusters[Math.floor(rng() * K)];
      for (const item of pick) sample.push(item);
    }
    const lm = quickMetricsFromObs(sample, leftTool);
    const rm = quickMetricsFromObs(sample, rightTool);
    for (const k of metricsKeys) {
      if (lm[k] != null) leftDist[k].push(lm[k]);
      if (rm[k] != null) rightDist[k].push(rm[k]);
      if (lm[k] != null && rm[k] != null) diffs[k].push(lm[k] - rm[k]);
    }
  }

  const pctCI = (arr) => {
    if (arr.length < 20) return null;
    arr.sort((a, b) => a - b);
    return [arr[Math.floor(0.025 * arr.length)], arr[Math.min(arr.length - 1, Math.floor(0.975 * arr.length))]];
  };

  return {
    clusterKey,
    clusterCount: K,
    resamples: B,
    diffCI95: Object.fromEntries(metricsKeys.map((k) => [k, pctCI(diffs[k])])),
    leftCI95: Object.fromEntries(metricsKeys.map((k) => [k, pctCI(leftDist[k])])),
    rightCI95: Object.fromEntries(metricsKeys.map((k) => [k, pctCI(rightDist[k])])),
  };
}

function comparePair(obsList, leftTool, rightTool, { clusterKey = 'templateCluster', weightFn = null, macroBySuite = false } = {}) {
  const leftSummary = computeMatrixFromObs(obsList, leftTool);
  const rightSummary = computeMatrixFromObs(obsList, rightTool);

  let leftM = Object.fromEntries(Object.entries(leftSummary.metrics).map(([k, v]) => [k, v.value]));
  let rightM = Object.fromEntries(Object.entries(rightSummary.metrics).map(([k, v]) => [k, v.value]));

  if (macroBySuite) {
    const suiteIds = [...new Set(obsList.map((o) => o.datasetId))].sort();
    const avgMetrics = (tool) => {
      const perSuite = suiteIds.map((sid) => computeMatrixFromObs(obsList.filter((o) => o.datasetId === sid), tool));
      const out = {};
      for (const k of ['allCaseAccuracy', 'accuracy', 'precision', 'recall', 'f1', 'mcc', 'balancedAccuracy', 'specificity', 'coverage']) {
        const vals = perSuite.map((s) => s.metrics[k].value);
        out[k] = vals.some((v) => v == null) ? null : vals.reduce((a, b) => a + b, 0) / vals.length;
      }
      return out;
    };
    leftM = avgMetrics(leftTool);
    rightM = avgMetrics(rightTool);
  } else if (weightFn) {
    leftM = weightedCountsMetrics(obsList, leftTool, weightFn);
    rightM = weightedCountsMetrics(obsList, rightTool, weightFn);
  }

  const pairs = obsList.map((o) => [o.predictions[leftTool] === o.label, o.predictions[rightTool] === o.label]);
  const mc = pairedCorrectness(pairs);
  const pairedWaldCI = pairedWaldAccDiffCI(mc.bothCorrect, mc.leftOnly, mc.rightOnly, mc.neitherCorrect);

  const absDiff = {};
  const relDiffPct = {};
  for (const k of ['allCaseAccuracy', 'precision', 'recall', 'f1', 'mcc', 'balancedAccuracy', 'specificity', 'coverage']) {
    if (leftM[k] != null && rightM[k] != null) {
      absDiff[k] = leftM[k] - rightM[k];
      relDiffPct[k] = Math.abs(rightM[k]) > 1e-12 ? ((leftM[k] - rightM[k]) / Math.abs(rightM[k])) * 100 : null;
    } else {
      absDiff[k] = null;
      relDiffPct[k] = null;
    }
  }

  // Run cluster-aware bootstrap on BOTH fine template clusters AND coarse rule families (unweighted micro sets)
  const templateBoot = !macroBySuite && !weightFn ? clusterBootstrapPairedDiffs(obsList, leftTool, rightTool, clusterKey, 4000, 20261218) : null;
  const ruleFamilyBoot = !macroBySuite && !weightFn ? clusterBootstrapPairedDiffs(obsList, leftTool, rightTool, 'ruleFamily', 4000, 20261219) : null;

  return {
    leftTool,
    rightTool,
    n: obsList.length,
    leftCounts: leftSummary.counts,
    rightCounts: rightSummary.counts,
    leftMetrics: leftM,
    rightMetrics: rightM,
    absDiff,
    relDiffPct,
    paired: {
      bothCorrect: mc.bothCorrect,
      bothIncorrect: mc.neitherCorrect,
      onlyLeftCorrect: mc.leftOnly,
      onlyRightCorrect: mc.rightOnly,
      mcnemarPValue: mc.pValue,
      accDiffWilsonBonfCI95: mc.accuracyDifferenceInterval,
      accDiffPairedWaldCI95: pairedWaldCI,
    },
    clusterBootstrapTemplate: templateBoot,
    clusterBootstrapRuleFamily: ruleFamilyBoot,
  };
}

// ---------------------------------------------------------------------------
// Main analysis pipeline
// ---------------------------------------------------------------------------

const allObs = loadAllObservations();
console.log(`Loaded ${allObs.length} preserved recorded external K8s observations.`);

const dedupByte = deduplicateObservations(allObs, 'rawSha256');
const dedupStripped = deduplicateObservations(allObs, 'strippedSha256');
const dedupCanonical = deduplicateObservations(allObs, 'canonicalSha256');
const dedupSpec = deduplicateObservations(allObs, 'specFamilySha256');

console.log('Deduplication counts:', {
  original: allObs.length,
  byteUnique: dedupByte.uniqueCount,
  strippedUnique: dedupStripped.uniqueCount,
  canonicalUnique: dedupCanonical.uniqueCount,
  canonicalConsistent: dedupCanonical.consistentUniqueCount,
  specFamilyUnique: dedupSpec.uniqueCount,
  specFamilyConsistent: dedupSpec.consistentUniqueCount,
  specConflicts: dedupSpec.conflictGroupCount,
});

// Build complete DUPLICATE_INVENTORY.csv covering:
//  1. All exact byte / comment / canonical duplicate pairs
//  2. The 1 pre-excluded Checkov byte-identical duplicate (role-failed-2.yaml) + 2 mixed multi-object Checkov files
//  3. Spec-family near-duplicates (including BadPods exec/revshell & conflicting-label S06 pairs)
//  4. Single-rule objective conflicts (globally insecure manifests labeled negative under narrow upstream rules)
const inventoryRows = [];

// 1. Canonical/Byte duplicates inside the 257 corpus
for (const g of dedupCanonical.groups.filter((x) => x.size > 1)) {
  const members = allObs.filter((o) => g.memberGlobalIds.includes(o.globalId));
  for (const m of members) {
    inventoryRows.push({
      category: 'exact_canonical_duplicate',
      groupHash: g.groupHash.slice(0, 16),
      groupSize: g.size,
      roleInGroup: m.globalId === g.primaryGlobalId ? 'primary_retained' : 'duplicate_consolidated',
      globalId: m.globalId,
      datasetId: m.datasetId,
      originalRef: m.originalRef,
      objective: m.objective,
      label: m.label,
      matchType: g.matchType,
      isCrossDataset: g.isCrossDataset,
      hasLabelConflict: g.hasLabelConflict,
      hasDistinctObjectives: g.hasDistinctObjectives,
      commentSaltedInLegacyH2H: m.commentSaltedInLegacyH2H,
      pooledSaltedInLegacyH2H: m.pooledSaltedInLegacyH2H,
      shearPathOutcome: m.predictions['shear-path'],
      trivySecurityOutcome: m.predictions['trivy-security'],
      trivyDefaultHcOutcome: m.predictions['trivy-default-hc'],
      rawSha256: m.rawSha256,
      canonicalSha256: m.canonicalSha256,
      notes: g.hasDistinctObjectives
        ? 'Same bytes evaluated under distinct upstream rules; consolidated in pooled unique-input corpus and tracked separately by objective.'
        : 'Exact duplicate within same upstream rule (including identical sa.json in upstream regolibrary).',
    });
  }
}

// 2. Pre-excluded Checkov files (for complete upstream traceability across all 37 raw Checkov files)
{
  const ckRoleA = readFileSync(join(CORPORA_ROOT, 'checkov-k8s/example_RbacBindRoleBindings/role-failed-2.yaml'), 'utf8');
  const ckRoleB = readFileSync(join(CORPORA_ROOT, 'checkov-k8s/example_RbacEscalateRoles/role-failed-2.yaml'), 'utf8');
  const fpA = fingerprintYaml(ckRoleA);
  const fpB = fingerprintYaml(ckRoleB);
  inventoryRows.push({
    category: 'pre_excluded_upstream_duplicate',
    groupHash: fpB.canonicalSha256.slice(0, 16),
    groupSize: 2,
    roleInGroup: 'pre_excluded_before_scoring',
    globalId: 'S04-checkov-k8s::pre-excluded-dup',
    datasetId: 'S04-checkov-k8s',
    originalRef: 'example_RbacEscalateRoles/role-failed-2.yaml',
    objective: 'checkov:example_RbacEscalateRoles',
    label: 'positive',
    matchType: fpA.rawSha256 === fpB.rawSha256 ? 'byte_identical' : 'canonical_yaml_equivalent',
    isCrossDataset: false,
    hasLabelConflict: false,
    hasDistinctObjectives: true,
    commentSaltedInLegacyH2H: false,
    pooledSaltedInLegacyH2H: false,
    shearPathOutcome: 'pre_excluded',
    trivySecurityOutcome: 'pre_excluded',
    trivyDefaultHcOutcome: 'pre_excluded',
    rawSha256: fpB.rawSha256,
    canonicalSha256: fpB.canonicalSha256,
    notes: 'Byte-identical duplicate of example_RbacBindRoleBindings/role-failed-2.yaml; pre-excluded before head-to-head run.',
  });
}

// 3. Spec-family near-duplicates (excluding those already listed as exact canonical duplicates)
const exactDupIds = new Set(dedupCanonical.groups.filter((x) => x.size > 1).flatMap((x) => x.memberGlobalIds));
for (const g of dedupSpec.groups.filter((x) => x.size > 1)) {
  const members = allObs.filter((o) => g.memberGlobalIds.includes(o.globalId));
  // Skip pure exact-canonical groups already logged above unless they have extra spec-family members
  if (members.every((m) => exactDupIds.has(m.globalId)) && new Set(members.map((m) => m.canonicalSha256)).size === 1) continue;
  for (const m of members) {
    inventoryRows.push({
      category: g.hasLabelConflict ? 'spec_family_label_conflict' : 'spec_family_near_duplicate',
      groupHash: g.groupHash.slice(0, 16),
      groupSize: g.size,
      roleInGroup: m.globalId === g.primaryGlobalId ? 'primary_retained' : 'near_duplicate_member',
      globalId: m.globalId,
      datasetId: m.datasetId,
      originalRef: m.originalRef,
      objective: m.objective,
      label: m.label,
      matchType: g.matchType,
      isCrossDataset: g.isCrossDataset,
      hasLabelConflict: g.hasLabelConflict,
      hasDistinctObjectives: g.hasDistinctObjectives,
      commentSaltedInLegacyH2H: m.commentSaltedInLegacyH2H,
      pooledSaltedInLegacyH2H: m.pooledSaltedInLegacyH2H,
      shearPathOutcome: m.predictions['shear-path'],
      trivySecurityOutcome: m.predictions['trivy-security'],
      trivyDefaultHcOutcome: m.predictions['trivy-default-hc'],
      rawSha256: m.rawSha256,
      canonicalSha256: m.canonicalSha256,
      notes: g.hasLabelConflict
        ? 'Structurally identical spec (differs only in metadata name/namespace) with conflicting upstream labels.'
        : 'Structurally identical security spec (e.g. BadPods exec vs revshell differing only in name/image/args).',
    });
  }
}

// 4. Single-rule objective conflicts (globally insecure manifests labeled negative under narrow upstream check)
for (const o of allObs.filter((x) => x.singleRuleObjectiveConflict)) {
  inventoryRows.push({
    category: 'single_rule_objective_conflict',
    groupHash: o.canonicalSha256.slice(0, 16),
    groupSize: 1,
    roleInGroup: 'flagged_for_strict_sensitivity',
    globalId: o.globalId,
    datasetId: o.datasetId,
    originalRef: o.originalRef,
    objective: o.objective,
    label: o.label,
    matchType: 'narrow_rule_negative_on_insecure_manifest',
    isCrossDataset: false,
    hasLabelConflict: false,
    hasDistinctObjectives: true,
    commentSaltedInLegacyH2H: o.commentSaltedInLegacyH2H,
    pooledSaltedInLegacyH2H: o.pooledSaltedInLegacyH2H,
    shearPathOutcome: o.predictions['shear-path'],
    trivySecurityOutcome: o.predictions['trivy-security'],
    trivyDefaultHcOutcome: o.predictions['trivy-default-hc'],
    rawSha256: o.rawSha256,
    canonicalSha256: o.canonicalSha256,
    notes: 'Upstream single-rule fixture labeled negative for one narrow check while containing a severe unrelated K8s vulnerability (privileged/hostPath/wildcard ClusterRole/cluster rolebindings create).',
  });
}

// ---------------------------------------------------------------------------
// Define ALL evaluation variants (A–G + sensitivity controls)
// ---------------------------------------------------------------------------

const canonicalDedupObs = dedupCanonical.unique; // 253
const canonicalConsistentObs = dedupCanonical.consistentUnique; // 253 (0 exact canonical label conflicts)
const specConsistentObs = dedupSpec.consistentUnique; // unique spec families without label conflict
const strictGeneralSecurityObs = canonicalConsistentObs.filter((o) => !o.singleRuleObjectiveConflict); // 249

// Equal-family weights on the 253 deduplicated corpus (39 rule/category families)
const familyCounts = new Map();
for (const o of canonicalDedupObs) familyCounts.set(o.ruleFamily, (familyCounts.get(o.ruleFamily) || 0) + 1);
const equalFamilyWeight = (o) => 1 / (familyCounts.get(o.ruleFamily) * familyCounts.size);

// Equal-dataset weights on the 253 deduplicated corpus (4 datasets)
const datasetCounts = new Map();
for (const o of canonicalDedupObs) datasetCounts.set(o.datasetId, (datasetCounts.get(o.datasetId) || 0) + 1);
const equalDatasetWeight = (o) => 1 / (datasetCounts.get(o.datasetId) * datasetCounts.size);

const variants = [
  {
    id: 'A_original_257',
    label: 'A. Original 257-case corpus (with 4 S06 comment-salted duplicates)',
    obs: allObs,
    opts: {},
  },
  {
    id: 'B_byte_dedup_253',
    label: 'B. Byte-level deduplicated corpus (unique rawSha256)',
    obs: dedupByte.unique,
    opts: {},
  },
  {
    id: 'C_canonical_yaml_dedup_253',
    label: 'C. Canonical YAML deduplicated corpus (unique parsed YAML structure)',
    obs: canonicalDedupObs,
    opts: {},
  },
  {
    id: 'C2_spec_family_dedup_consistent',
    label: 'C2. Spec-family deduplicated (collapsing BadPods exec/revshell & identity-only duplicates, consistent labels only)',
    obs: specConsistentObs,
    opts: {},
  },
  {
    id: 'D_cross_dataset_dedup_253',
    label: 'D. Cross-dataset deduplicated corpus (unique across all 4 suites; 0 cross-suite + 4 within-S06 consolidated)',
    obs: canonicalDedupObs,
    opts: {},
  },
  {
    id: 'E_unique_consistent_gt_253',
    label: 'E. Unique canonical inputs with consistent ground truth (0 exact label conflicts)',
    obs: canonicalConsistentObs,
    opts: {},
  },
  {
    id: 'E2_strict_general_security_249',
    label: 'E2. Strictly comparable general-security unique corpus (excludes 4 single-rule-negative conflicts)',
    obs: strictGeneralSecurityObs,
    opts: {},
  },
  {
    id: 'F_dataset_balanced_macro',
    label: 'F. Dataset-balanced macro evaluation (unweighted mean of 4 deduplicated datasets, 25% each)',
    obs: canonicalDedupObs,
    opts: { macroBySuite: true },
  },
  {
    id: 'F2_dataset_balanced_weighted',
    label: 'F2. Dataset-balanced micro-weighted evaluation (each dataset total weight = 1/4)',
    obs: canonicalDedupObs,
    opts: { weightFn: equalDatasetWeight },
  },
  {
    id: 'H_equal_family_weight_39',
    label: 'H. Equal-weight per upstream rule/category family (39 families, weight = 1/39 each)',
    obs: canonicalDedupObs,
    opts: { weightFn: equalFamilyWeight },
  },
  {
    id: 'G1_lodo_exclude_S01_badpods',
    label: 'G1. Leave-one-out: Exclude S01 BadPods (S04+S05+S06 deduplicated, N=125)',
    obs: canonicalDedupObs.filter((o) => o.datasetId !== 'S01-badpods'),
    opts: {},
  },
  {
    id: 'G2_lodo_exclude_S04_checkov',
    label: 'G2. Leave-one-out: Exclude S04 Checkov K8s (S01+S05+S06 deduplicated, N=219)',
    obs: canonicalDedupObs.filter((o) => o.datasetId !== 'S04-checkov-k8s'),
    opts: {},
  },
  {
    id: 'G3_lodo_exclude_S05_trivy',
    label: 'G3. Leave-one-out: Exclude S05 Trivy K8s (S01+S04+S06 deduplicated, N=237)',
    obs: canonicalDedupObs.filter((o) => o.datasetId !== 'S05-trivy-k8s'),
    opts: {},
  },
  {
    id: 'G4_lodo_exclude_S06_kubescape',
    label: 'G4. Leave-one-out: Exclude S06 Kubescape Rego (S01+S04+S05 deduplicated, N=178)',
    obs: canonicalDedupObs.filter((o) => o.datasetId !== 'S06-kubescape-rego'),
    opts: {},
  },
  {
    id: 'I_no_badpods_strict_121',
    label: 'I. Exclude S01 BadPods AND exclude 4 single-rule-negative conflicts (N=121)',
    obs: strictGeneralSecurityObs.filter((o) => o.datasetId !== 'S01-badpods'),
    opts: {},
  },
];

const variantResults = [];
const sensitivityCsvRows = [];
const allToolsCsvRows = [];

for (const v of variants) {
  const byTool = {};
  for (const t of TOOLS) {
    const raw = computeMatrixFromObs(v.obs, t);
    let metrics = Object.fromEntries(Object.entries(raw.metrics).map(([k, val]) => [k, val.value]));
    if (v.opts.macroBySuite) {
      const suiteIds = [...new Set(v.obs.map((o) => o.datasetId))].sort();
      const perS = suiteIds.map((sid) => computeMatrixFromObs(v.obs.filter((o) => o.datasetId === sid), t));
      metrics = {};
      for (const k of ['allCaseAccuracy', 'accuracy', 'precision', 'recall', 'f1', 'mcc', 'balancedAccuracy', 'specificity', 'coverage']) {
        const vals = perS.map((s) => s.metrics[k].value);
        metrics[k] = vals.some((x) => x == null) ? null : vals.reduce((a, b) => a + b, 0) / vals.length;
      }
    } else if (v.opts.weightFn) {
      metrics = weightedCountsMetrics(v.obs, t, v.opts.weightFn);
    }
    byTool[t] = { counts: raw.counts, metrics, intervals: Object.fromEntries(Object.entries(raw.metrics).map(([k, val]) => [k, val.interval])) };
    allToolsCsvRows.push({
      variantId: v.id,
      variantLabel: v.label,
      nOriginal: allObs.length,
      nEvaluated: v.obs.length,
      tool: t,
      tp: raw.counts.tp,
      tn: raw.counts.tn,
      fp: raw.counts.fp,
      fn: raw.counts.fn,
      abstention: raw.counts.abstention,
      error: raw.counts.error,
      allCaseAccuracy: metrics.allCaseAccuracy,
      precision: metrics.precision,
      recall: metrics.recall,
      f1: metrics.f1,
      mcc: metrics.mcc,
      balancedAccuracy: metrics.balancedAccuracy,
      specificity: metrics.specificity,
      coverage: metrics.coverage,
    });
  }

  const shearVsTrivySec = comparePair(v.obs, 'shear-path', 'trivy-security', v.opts);
  const shearVsTrivyDef = comparePair(v.obs, 'shear-path', 'trivy-default-hc', v.opts);
  const shearEdgeVsTrivySec = comparePair(v.obs, 'shear-edge', 'trivy-security', v.opts);

  variantResults.push({
    id: v.id,
    label: v.label,
    nOriginal: allObs.length,
    nEvaluated: v.obs.length,
    byTool,
    comparisons: {
      shearPathVsTrivySecurity: shearVsTrivySec,
      shearPathVsTrivyDefaultHc: shearVsTrivyDef,
      shearEdgeVsTrivySecurity: shearEdgeVsTrivySec,
    },
  });

  for (const comp of [shearVsTrivySec, shearVsTrivyDef]) {
    const tb = comp.clusterBootstrapTemplate?.diffCI95;
    const rb = comp.clusterBootstrapRuleFamily?.diffCI95;
    sensitivityCsvRows.push({
      variantId: v.id,
      variantLabel: v.label,
      nOriginal: allObs.length,
      nUniqueOrEvaluated: v.obs.length,
      leftTool: comp.leftTool,
      rightTool: comp.rightTool,
      leftTP: comp.leftCounts.tp,
      leftTN: comp.leftCounts.tn,
      leftFP: comp.leftCounts.fp,
      leftFN: comp.leftCounts.fn,
      rightTP: comp.rightCounts.tp,
      rightTN: comp.rightCounts.tn,
      rightFP: comp.rightCounts.fp,
      rightFN: comp.rightCounts.fn,
      leftAcc: comp.leftMetrics.allCaseAccuracy,
      rightAcc: comp.rightMetrics.allCaseAccuracy,
      absDiffAcc: comp.absDiff.allCaseAccuracy,
      relDiffAccPct: comp.relDiffPct.allCaseAccuracy,
      leftPrec: comp.leftMetrics.precision,
      rightPrec: comp.rightMetrics.precision,
      absDiffPrec: comp.absDiff.precision,
      leftRec: comp.leftMetrics.recall,
      rightRec: comp.rightMetrics.recall,
      absDiffRec: comp.absDiff.recall,
      leftF1: comp.leftMetrics.f1,
      rightF1: comp.rightMetrics.f1,
      absDiffF1: comp.absDiff.f1,
      leftMCC: comp.leftMetrics.mcc,
      rightMCC: comp.rightMetrics.mcc,
      absDiffMCC: comp.absDiff.mcc,
      leftBalAcc: comp.leftMetrics.balancedAccuracy,
      rightBalAcc: comp.rightMetrics.balancedAccuracy,
      leftSpec: comp.leftMetrics.specificity,
      rightSpec: comp.rightMetrics.specificity,
      leftCov: comp.leftMetrics.coverage,
      rightCov: comp.rightMetrics.coverage,
      bothCorrect: comp.paired.bothCorrect,
      bothIncorrect: comp.paired.bothIncorrect,
      onlyShearCorrect: comp.paired.onlyLeftCorrect,
      onlyTrivyCorrect: comp.paired.onlyRightCorrect,
      mcnemarPValue: comp.paired.mcnemarPValue,
      pairedWaldAccDiffLow95: comp.paired.accDiffPairedWaldCI95?.[0] ?? null,
      pairedWaldAccDiffHigh95: comp.paired.accDiffPairedWaldCI95?.[1] ?? null,
      bootTemplateDiffAccLow95: tb?.allCaseAccuracy?.[0] ?? null,
      bootTemplateDiffAccHigh95: tb?.allCaseAccuracy?.[1] ?? null,
      bootTemplateDiffPrecLow95: tb?.precision?.[0] ?? null,
      bootTemplateDiffPrecHigh95: tb?.precision?.[1] ?? null,
      bootTemplateDiffRecLow95: tb?.recall?.[0] ?? null,
      bootTemplateDiffRecHigh95: tb?.recall?.[1] ?? null,
      bootTemplateDiffF1Low95: tb?.f1?.[0] ?? null,
      bootTemplateDiffF1High95: tb?.f1?.[1] ?? null,
      bootTemplateDiffMccLow95: tb?.mcc?.[0] ?? null,
      bootTemplateDiffMccHigh95: tb?.mcc?.[1] ?? null,
      bootRuleFamDiffAccLow95: rb?.allCaseAccuracy?.[0] ?? null,
      bootRuleFamDiffAccHigh95: rb?.allCaseAccuracy?.[1] ?? null,
      bootRuleFamDiffMccLow95: rb?.mcc?.[0] ?? null,
      bootRuleFamDiffMccHigh95: rb?.mcc?.[1] ?? null,
    });
  }
}

// Compute per-dataset deduplicated breakdown (S01=128, S04=34, S05=16, S06=75)
const perDatasetDedup = {};
for (const sid of SUITES) {
  const sub = canonicalDedupObs.filter((o) => o.datasetId === sid);
  perDatasetDedup[sid] = {
    nOriginal: allObs.filter((o) => o.datasetId === sid).length,
    nDeduplicated: sub.length,
    shearPathVsTrivySecurity: comparePair(sub, 'shear-path', 'trivy-security'),
    shearPathVsTrivyDefaultHc: comparePair(sub, 'shear-path', 'trivy-default-hc'),
  };
}

// Persist all outputs
mkdirSync(OUT_DIR, { recursive: true });
writeFileSync(
  join(OUT_DIR, 'DUPLICATE_INVENTORY.csv'),
  csv(inventoryRows, Object.keys(inventoryRows[0])),
  'utf8'
);
writeFileSync(
  join(OUT_DIR, 'SHEAR_VS_TRIVY_SENSITIVITY.csv'),
  csv(sensitivityCsvRows, Object.keys(sensitivityCsvRows[0])),
  'utf8'
);
writeFileSync(
  join(OUT_DIR, 'ALL_TOOLS_BY_VARIANT.csv'),
  csv(allToolsCsvRows, Object.keys(allToolsCsvRows[0])),
  'utf8'
);
writeFileSync(
  join(OUT_DIR, 'deduplicated-metrics.json'),
  JSON.stringify(
    {
      generatedAt: new Date().toISOString(),
      sourceResultsDir: 'benchmarks/results/head-to-head-reconstructed',
      duplicateSummary: {
        originalRecordedCount: allObs.length,
        commentSaltedInLegacyH2H: allObs.filter((o) => o.commentSaltedInLegacyH2H).length,
        pooledSaltedInLegacyH2H: allObs.filter((o) => o.pooledSaltedInLegacyH2H).length,
        byteUniqueCount: dedupByte.uniqueCount,
        strippedUniqueCount: dedupStripped.uniqueCount,
        canonicalUniqueCount: dedupCanonical.uniqueCount,
        canonicalConsistentCount: dedupCanonical.consistentUniqueCount,
        canonicalConflictGroups: dedupCanonical.conflictGroupCount,
        canonicalDistinctObjectiveGroups: dedupCanonical.distinctObjectiveGroupCount,
        specFamilyUniqueCount: dedupSpec.uniqueCount,
        specFamilyConsistentCount: dedupSpec.consistentUniqueCount,
        specFamilyConflictGroups: dedupSpec.conflictGroupCount,
        singleRuleObjectiveConflicts: allObs.filter((o) => o.singleRuleObjectiveConflict).length,
        ruleFamilyCount: familyCounts.size,
      },
      perDatasetDedup,
      variants: variantResults,
    },
    null,
    2
  ),
  'utf8'
);

// Print concise executive summary to stdout
const pct = (v) => (v == null ? '—' : (v * 100).toFixed(1) + '%');
const dpp = (v) => (v == null ? '—' : (v >= 0 ? '+' : '') + (v * 100).toFixed(1) + 'pp');
const mcc = (v) => (v == null ? '—' : v.toFixed(3));

console.log('\n=== SHEAR-PATH vs TRIVY-SECURITY ACROSS ALL EVALUATION VARIANTS ===');
for (const v of variantResults) {
  const c = v.comparisons.shearPathVsTrivySecurity;
  const tb = c.clusterBootstrapTemplate?.diffCI95;
  const accBoot = tb?.allCaseAccuracy ? `[${(tb.allCaseAccuracy[0]*100).toFixed(1)}, ${(tb.allCaseAccuracy[1]*100).toFixed(1)}]pp` : 'n/a';
  const mccBoot = tb?.mcc ? `[${tb.mcc[0].toFixed(3)}, ${tb.mcc[1].toFixed(3)}]` : 'n/a';
  console.log(
    `${v.id.padEnd(32)} N=${String(v.nEvaluated).padStart(3)} | ` +
    `Acc ${pct(c.leftMetrics.allCaseAccuracy)} vs ${pct(c.rightMetrics.allCaseAccuracy)} (${dpp(c.absDiff.allCaseAccuracy)}, boot=${accBoot}) | ` +
    `P ${pct(c.leftMetrics.precision)} vs ${pct(c.rightMetrics.precision)} | ` +
    `R ${pct(c.leftMetrics.recall)} vs ${pct(c.rightMetrics.recall)} | ` +
    `F1 ${pct(c.leftMetrics.f1)} vs ${pct(c.rightMetrics.f1)} | ` +
    `MCC ${mcc(c.leftMetrics.mcc)} vs ${mcc(c.rightMetrics.mcc)} (boot=${mccBoot}) | ` +
    `pair=(${c.paired.bothCorrect}/${c.paired.onlyLeftCorrect}/${c.paired.onlyRightCorrect}/${c.paired.bothIncorrect}) p=${c.paired.mcnemarPValue?.toExponential(2)}`
  );
}

console.log('\n=== SHEAR-PATH vs TRIVY-DEFAULT-HC ACROSS ALL EVALUATION VARIANTS ===');
for (const v of variantResults) {
  const c = v.comparisons.shearPathVsTrivyDefaultHc;
  const tb = c.clusterBootstrapTemplate?.diffCI95;
  const accBoot = tb?.allCaseAccuracy ? `[${(tb.allCaseAccuracy[0]*100).toFixed(1)}, ${(tb.allCaseAccuracy[1]*100).toFixed(1)}]pp` : 'n/a';
  console.log(
    `${v.id.padEnd(32)} N=${String(v.nEvaluated).padStart(3)} | ` +
    `Acc ${pct(c.leftMetrics.allCaseAccuracy)} vs ${pct(c.rightMetrics.allCaseAccuracy)} (${dpp(c.absDiff.allCaseAccuracy)}, boot=${accBoot}) | ` +
    `P ${pct(c.leftMetrics.precision)} vs ${pct(c.rightMetrics.precision)} | ` +
    `R ${pct(c.leftMetrics.recall)} vs ${pct(c.rightMetrics.recall)} | ` +
    `F1 ${pct(c.leftMetrics.f1)} vs ${pct(c.rightMetrics.f1)} | ` +
    `MCC ${mcc(c.leftMetrics.mcc)} vs ${mcc(c.rightMetrics.mcc)} | ` +
    `pair=(${c.paired.bothCorrect}/${c.paired.onlyLeftCorrect}/${c.paired.onlyRightCorrect}/${c.paired.bothIncorrect}) p=${c.paired.mcnemarPValue?.toExponential(2)}`
  );
}
console.log('\nWrote deliverables to:', OUT_DIR);
