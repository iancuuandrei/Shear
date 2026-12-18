/**
 * Regression tests for canonical YAML deduplication and duplicate-inflation immunity.
 * Proves that:
 *  1. Duplicating an observation (byte-identical, comment/whitespace-altered, or
 *     key-reordered YAML) CANNOT improve or alter deduplicated accuracy, precision,
 *     recall, F1, MCC, or paired McNemar discordant counts.
 *  2. Identical inputs with conflicting ground-truth labels are explicitly flagged
 *     and excluded from consistentUnique (never silently merged or artificially salted).
 *  3. Identical inputs evaluated against distinct objectives are recorded separately
 *     in distinctObjectives without double-counting in the unique-input pool.
 *  4. head-to-head.mjs no longer injects artificial YAML comments or salted hashes.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { deduplicateObservations, fingerprintYaml } from './deduplicate.mjs';
import { pairedCorrectness } from './score.mjs';
import { emptyMatrix, summarizeMatrix } from '../../packages/core/src/benchmarks/metrics.js';

function scoreSet(obsList, tool) {
  const m = emptyMatrix();
  for (const o of obsList) m[o.label][o.predictions[tool]]++;
  return summarizeMatrix(m);
}

test('Duplicating a favorable observation (byte, comment, or key-reordered YAML) cannot improve deduplicated scores', () => {
  const baseYamlPos = `apiVersion: v1\nkind: Pod\nmetadata:\n  name: bad-pod\nspec:\n  containers:\n    - name: c\n      image: busybox\n      securityContext:\n        privileged: true\n`;
  const baseYamlNeg = `apiVersion: v1\nkind: Pod\nmetadata:\n  name: safe-pod\nspec:\n  containers:\n    - name: c\n      image: busybox\n`;
  const baseYamlMiss = `apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: unbound-admin\nrules:\n  - apiGroups: ["*"]\n    resources: ["*"]\n    verbs: ["*"]\n`;

  const baseObs = [
    {
      globalId: 'ds1::c1', datasetId: 'ds1', caseId: 'c1', originalRef: 'bad.yaml',
      objective: 'rule-a', label: 'positive', content: baseYamlPos,
      predictions: { shear: 'positive', trivy: 'negative' },
    },
    {
      globalId: 'ds1::c2', datasetId: 'ds1', caseId: 'c2', originalRef: 'safe.yaml',
      objective: 'rule-a', label: 'negative', content: baseYamlNeg,
      predictions: { shear: 'negative', trivy: 'positive' },
    },
    {
      globalId: 'ds1::c3', datasetId: 'ds1', caseId: 'c3', originalRef: 'unbound.yaml',
      objective: 'rule-b', label: 'positive', content: baseYamlMiss,
      predictions: { shear: 'negative', trivy: 'positive' },
    },
  ];

  // Inflate the dataset with 10 duplicate copies of cases where Shear wins:
  //  - exact byte-identical copies
  //  - comment-salted & trailing-whitespace copies (simulating `# opaque-unit:` injection!)
  //  - key-reordered structurally identical YAML copies
  const commentVariant = `# opaque-unit: fake-dup-1\n` + baseYamlPos.replace(/\n/g, '   \n') + '\n# trailing comment\n';
  const reorderedVariant = `kind: Pod\napiVersion: v1\nspec:\n  containers:\n    - securityContext:\n        privileged: true\n      image: busybox\n      name: c\nmetadata:\n  name: bad-pod\n`;

  const inflatedObs = [
    ...baseObs,
    // 5 exact byte duplicates of c1 (where Shear wins, Trivy loses)
    ...Array.from({ length: 5 }, (_, i) => ({
      ...baseObs[0],
      globalId: `ds1::byte-dup-${i}`,
      caseId: `byte-dup-${i}`,
      originalRef: `dup-byte-${i}.yaml`,
    })),
    // 3 comment/whitespace-salted copies of c1
    ...Array.from({ length: 3 }, (_, i) => ({
      ...baseObs[0],
      globalId: `ds2::comment-dup-${i}`,
      datasetId: 'ds2',
      caseId: `comment-dup-${i}`,
      originalRef: `dup-comment-${i}.yaml`,
      objective: 'rule-c',
      content: `# opaque-unit: fake-${i}\n` + commentVariant,
    })),
    // 2 key-reordered canonical YAML copies of c1
    ...Array.from({ length: 2 }, (_, i) => ({
      ...baseObs[0],
      globalId: `ds2::reordered-dup-${i}`,
      datasetId: 'ds2',
      caseId: `reordered-dup-${i}`,
      originalRef: `dup-reordered-${i}.yaml`,
      objective: 'rule-d',
      content: reorderedVariant,
    })),
  ];

  // Raw (undeduplicated) score WOULD be artificially inflated for Shear (12/13 = 92.3% vs 2/3 = 66.7%)
  const rawBaseShear = scoreSet(baseObs, 'shear');
  const rawInflatedShear = scoreSet(inflatedObs, 'shear');
  assert.ok(rawInflatedShear.metrics.allCaseAccuracy.value > rawBaseShear.metrics.allCaseAccuracy.value);

  // Canonical deduplication MUST collapse all 10 duplicates and yield IDENTICAL metrics and McNemar pairs!
  const dedupBase = deduplicateObservations(baseObs, 'canonicalSha256');
  const dedupInflated = deduplicateObservations(inflatedObs, 'canonicalSha256');

  assert.equal(dedupBase.uniqueCount, 3);
  assert.equal(dedupInflated.uniqueCount, 3);
  assert.equal(dedupInflated.duplicateCount, 10);
  assert.equal(dedupInflated.distinctObjectiveGroupCount, 1);

  for (const tool of ['shear', 'trivy']) {
    const sBase = scoreSet(dedupBase.consistentUnique, tool);
    const sInf = scoreSet(dedupInflated.consistentUnique, tool);
    assert.deepEqual(sInf.counts, sBase.counts);
    assert.equal(sInf.metrics.allCaseAccuracy.value, sBase.metrics.allCaseAccuracy.value);
    assert.equal(sInf.metrics.precision.value, sBase.metrics.precision.value);
    assert.equal(sInf.metrics.recall.value, sBase.metrics.recall.value);
    assert.equal(sInf.metrics.f1.value, sBase.metrics.f1.value);
    assert.equal(sInf.metrics.mcc.value, sBase.metrics.mcc.value);
  }

  const mcBase = pairedCorrectness(dedupBase.consistentUnique.map((o) => [o.predictions.shear === o.label, o.predictions.trivy === o.label]));
  const mcInf = pairedCorrectness(dedupInflated.consistentUnique.map((o) => [o.predictions.shear === o.label, o.predictions.trivy === o.label]));
  assert.deepEqual(mcInf, mcBase);
});

test('Conflicting ground-truth labels on identical canonical YAML are flagged and excluded from consistentUnique', () => {
  const docA = `apiVersion: v1\nkind: Pod\nmetadata:\n  name: dual\nspec:\n  hostPID: true\n`;
  const docB = `kind: Pod\napiVersion: v1\nspec:\n  hostPID: true\nmetadata:\n  name: dual\n`;
  assert.equal(fingerprintYaml(docA).canonicalSha256, fingerprintYaml(docB).canonicalSha256);

  const res = deduplicateObservations([
    { globalId: 'a::1', datasetId: 'a', caseId: '1', originalRef: 'a.yaml', objective: 'obj-1', label: 'positive', content: docA },
    { globalId: 'b::1', datasetId: 'b', caseId: '1', originalRef: 'b.yaml', objective: 'obj-2', label: 'negative', content: docB },
  ], 'canonicalSha256');

  assert.equal(res.uniqueCount, 1);
  assert.equal(res.conflictGroupCount, 1);
  assert.equal(res.consistentUniqueCount, 0);
  assert.equal(res.distinctObjectiveGroupCount, 1);
  assert.equal(res.conflicts[0].isCrossDataset, true);
  assert.equal(res.conflicts[0].hasLabelConflict, true);
});

test('head-to-head.mjs contains no artificial comment salting or cross-dataset hash salting', () => {
  const src = readFileSync(new URL('./head-to-head.mjs', import.meta.url), 'utf8');
  assert.ok(!src.includes('# opaque-unit:'), 'Found forbidden artificial YAML comment injection in head-to-head.mjs');
  assert.ok(!src.includes('sha256(`${gid}:${c.inputSha256}`)'), 'Found forbidden cross-dataset hash salting in head-to-head.mjs');
});
