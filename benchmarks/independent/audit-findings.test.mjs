// Regression tests for the complete benchmark audit.
//  1. The independent NetworkPolicy oracle reproduces textbook Kubernetes semantics on hand-built cases.
//  2. Each investigation re-runs live (into a temp dir) and its recorded findings still hold, so any engine or
//     fixture change that alters a finding fails loudly instead of silently changing the published numbers.
//  3. Internal consistency: every summary count is recomputed from the per-case rows.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { evaluateNetworkPolicies } from './netpol-oracle.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..');
const OUT = fs.mkdtempSync(path.join(os.tmpdir(), 'shear-audit-'));
function run(script) {
  const r = spawnSync(process.execPath, [path.join(HERE, script)], { cwd: ROOT, env: { ...process.env, SHEAR_AUDIT_OUT: OUT }, encoding: 'utf8', maxBuffer: 64 << 20 });
  return r;
}
const read = (p) => JSON.parse(fs.readFileSync(path.join(OUT, p), 'utf8'));

// ---------------------------------------------------------------- 1. oracle semantics
const cluster = { namespaces: { a: { team: 'a' }, b: { team: 'b' } }, pods: [] };
const pod = (namespace, name, labels, ip = '10.0.0.1') => ({ namespace, name, labels, ip, containers: [{ port: 8080, portName: 'http' }] });
const np = (namespace, spec) => ({ metadata: { name: 'p', namespace }, spec });
const A1 = pod('a', 'a1', { app: 'web' }, '10.0.0.1');
const A2 = pod('a', 'a2', { app: 'db' }, '10.0.0.2');
const B1 = pod('b', 'b1', { app: 'web' }, '10.1.0.1');

test('netpol oracle: no policy allows everything; empty ingress list isolates selected pods', () => {
  assert.equal(evaluateNetworkPolicies([], cluster, A1, A2).allowed, true);
  const deny = [np('a', { podSelector: {}, policyTypes: ['Ingress'], ingress: [] })];
  assert.equal(evaluateNetworkPolicies(deny, cluster, B1, A2).allowed, false);
  assert.equal(evaluateNetworkPolicies(deny, cluster, A2, B1).allowed, true, 'ingress policy in a does not restrict ingress to b');
});
test('netpol oracle: policies are additive (union of allows)', () => {
  const pols = [np('a', { podSelector: {}, policyTypes: ['Ingress'], ingress: [] }),
    np('a', { podSelector: { matchLabels: { app: 'db' } }, policyTypes: ['Ingress'], ingress: [{ from: [{ podSelector: { matchLabels: { app: 'web' } } }] }] })];
  assert.equal(evaluateNetworkPolicies(pols, cluster, A1, A2).allowed, true);
  assert.equal(evaluateNetworkPolicies(pols, cluster, B1, A2).allowed, false, 'podSelector alone is namespace-local');
});
test('netpol oracle: namespaceSelector, matchExpressions, ipBlock except, ports and policyTypes defaulting', () => {
  const nsSel = [np('a', { podSelector: { matchLabels: { app: 'db' } }, ingress: [{ from: [{ namespaceSelector: { matchExpressions: [{ key: 'team', operator: 'In', values: ['b'] }] } }] }] })];
  assert.equal(evaluateNetworkPolicies(nsSel, cluster, B1, A2).allowed, true);
  assert.equal(evaluateNetworkPolicies(nsSel, cluster, A1, A2).allowed, false);
  const ip = [np('a', { podSelector: {}, ingress: [{ from: [{ ipBlock: { cidr: '10.1.0.0/16', except: ['10.1.0.0/24'] } }] }] })];
  assert.equal(evaluateNetworkPolicies(ip, cluster, B1, A2).allowed, false, 'except carves out 10.1.0.0/24');
  const ports = [np('a', { podSelector: {}, ingress: [{ ports: [{ port: 'http' }] }] })];
  assert.equal(evaluateNetworkPolicies(ports, cluster, B1, A2, 8080).allowed, true, 'named port resolves on the destination');
  assert.equal(evaluateNetworkPolicies(ports, cluster, B1, A2, 9090).allowed, false);
  const egressDefault = [np('a', { podSelector: {}, egress: [] })];
  assert.equal(evaluateNetworkPolicies(egressDefault, cluster, A1, B1).allowed, false, 'spec.egress present => Egress type');
  assert.equal(evaluateNetworkPolicies(egressDefault, cluster, B1, A1).allowed, false, 'and Ingress is always defaulted');
});

// ---------------------------------------------------------------- 2. live re-runs
test('Cyclonus: reference independently reproduced; all 80 UNVERIFIED share one cause; abstentions hide no errors', { timeout: 300_000 }, () => {
  const r = run('cyclonus-investigation.mjs');
  assert.equal(r.status, 0, r.stderr);
  const rep = read('cyclonus/cyclonus-investigation.json');
  assert.equal(rep.reference.cellsCompared, 243);
  assert.equal(rep.reference.disagreements, 0);
  const o = rep.contracts.original;
  assert.deepEqual([o.tp, o.tn, o.fp, o.fn, o.unverifiedAllow, o.unverifiedDeny], [112, 51, 0, 0, 80, 0]);
  const reasons = Object.keys(rep.unverifiedRootCause.byVerifierReason);
  assert.ok(reasons.every((k) => /lack complete .*Hubble coverage; NetworkPolicy availability is unverified/.test(k)), reasons.join('\n'));
  const aux = rep.contracts.oracleConsistentAuxiliaryCoverage;
  assert.deepEqual([aux.tp, aux.tn, aux.fp, aux.fn, aux.unverifiedAllow], [169, 51, 0, 0, 23]);
  const stillUnverified = rep.rows.filter((x) => x.oracleConsistentAuxiliaryCoverageStatus === 'UNVERIFIED');
  assert.ok(stillUnverified.every((x) => x.auxCoverageUnanswerable), 'remaining UNVERIFIED cells are exactly the structurally unanswerable ones');
  assert.equal(rep.rows.filter((x) => x.originalStatus !== 'UNVERIFIED' && x.originalStatus !== x.oracleConsistentAuxiliaryCoverageStatus).length, 0, 'decided cells are stable');
  // recompute summary from rows
  const fromRows = rep.rows.filter((x) => x.originalOutcome === 'unverified').length;
  assert.equal(fromRows, 80);
});

test('F6a: 16 abstentions are the missing source-inventory attestation; attested contract decides all 40 correctly', { timeout: 300_000 }, () => {
  const r = run('f6a-investigation.mjs');
  assert.equal(r.status, 0, r.stderr);
  const rep = read('f6a/f6a-investigation.json');
  const o = rep.summary.original.strict, a = rep.summary.attestedInventory.strict;
  assert.deepEqual([o.tp, o.tn, o.fp, o.fn, o.unverifiedNeg], [20, 4, 0, 0, 16]);
  assert.deepEqual([a.tp, a.tn, a.fp, a.fn, a.unverifiedNeg], [20, 20, 0, 0, 0]);
  assert.deepEqual(rep.transitions, {
    'pos: CALL_GRAPH_PROVEN -> CALL_GRAPH_PROVEN': 20,
    'neg: UNCERTAIN_DYNAMIC -> UNREACHABLE_DEAD_CODE': 16,
    'neg: CALL_GRAPH_PROVEN -> CALL_GRAPH_PROVEN': 4,
  });
  // the reconstructed harness mapping cannot score an absence proof as negative
  assert.equal(rep.summary.attestedInventory.reconstructedMapping.unverifiedNeg, 16);
});

test('F7a: original labels are perfectly confounded; deconfounded results differ by decision predicate', { timeout: 300_000 }, () => {
  const r = run('f7a-deconfound.mjs');
  assert.equal(r.status, 0, r.stderr);
  const rep = read('f7a/f7a-deconfound.json');
  assert.deepEqual(rep.confounder, { positivesWithClusterAdmin: 12, negativesWithClusterAdmin: 0, negativesWithAutomountOptOut: 12, positivesWithAutomountOptOut: 0 });
  const any = rep.predicates['anyTierZeroPath (head-to-head shear-path rule)'];
  const inet = rep.predicates['internetEntryPath (mesh-exposure rule)'];
  assert.deepEqual([any.tp, any.tn, any.fp, any.fn], [12, 0, 12, 0]);
  assert.deepEqual([inet.tp, inet.tn, inet.fp, inet.fn], [10, 9, 3, 2]);
  assert.deepEqual(inet.falsePositiveIds.sort(), ['f7-istio-tn2', 'f7-istio-tn4', 'f7-istio-tn6']);
});

test('S03: residual is a fixed step budget, not infeasibility; both archived and fresh residuals describe 2 pairs', { timeout: 300_000 }, () => {
  const r = run('s03-investigation.mjs');
  assert.equal(r.status, 0, r.stderr);
  const rep = read('s03/s03-investigation.json');
  assert.equal(rep.initialPairs, 6);
  assert.equal(rep.minimumAchievableResidual, 0);
  assert.equal(rep.remainingAfterShearPlan, 2);
  assert.equal(rep.engineObjectives.default.planFeasibility.stopReason, 'budget-limited');
  assert.equal(rep.engineObjectives.default.planSteps, 20);
  assert.equal(rep.engineObjectives.default.lastStepExposurePct, 14.3);
  assert.equal(rep.rows.filter((x) => x.remainsAfterShearPlan).length, rep.engineObjectives.default.planFeasibility.residualReachablePairs);
});

test('S14 and F8 authored references match independent exhaustive / transition oracles', { timeout: 600_000 }, () => {
  const r = run('fixture-oracles.mjs');
  assert.equal(r.status, 0, r.stderr);
  const rep = read('fixture-oracles/fixture-oracles.json');
  assert.deepEqual([rep.s14Summary.cases, rep.s14Summary.authoredMatchesOracle, rep.s14Summary.shearOptimal], [12, 12, 12]);
  assert.deepEqual([rep.f8Summary.timelines, rep.f8Summary.authoredMatchesOracle], [4, 4]);
  assert.ok(rep.f8.some((t) => t.cleanToExposedTransitions.includes(';')), 'flapping timeline keeps its earlier transition on record');
});

test('Perfect-score datasets: label-bearing identifiers do not influence engine output', { timeout: 900_000 }, () => {
  const r = run('metamorphic-label-leakage.mjs');
  assert.equal(r.status, 0, r.stderr + r.stdout);
  const rep = read('perfect-scores/metamorphic-label-leakage.json');
  for (const s of rep.results) assert.equal(s.outputInvariant, s.cases, s.suite);
  const c = run('perfect-score-audit.mjs');
  assert.equal(c.status, 0, c.stderr);
  const audit = read('perfect-scores/dataset-construction-audit.json');
  const f7a = audit.summary.find((s) => s.dataset.startsWith('S20/F7a'));
  assert.equal(f7a.bestSingleTokenAccuracy, 1, 'F7a remains single-token separable (cluster-admin confounder) until the fixture is replaced');
});

test.after(() => fs.rmSync(OUT, { recursive: true, force: true }));
