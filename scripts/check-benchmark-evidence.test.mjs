import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, sep } from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { main, readEvidence, renderEvidence } from './check-benchmark-evidence.mjs';

const script = fileURLToPath(new URL('./check-benchmark-evidence.mjs', import.meta.url));
const [s, h] = readEvidence();
const failed = !s.qualification.passed || !h.qualification.passed;

test('CLI validates recorded evidence from another directory and enforces the requested gate', () => {
  function run(...args) {
    return spawnSync(process.execPath, [script, ...args], { cwd: tmpdir(), encoding: 'utf8' });
  }
  const check = run('--source-sha', s.sourceSha);
  assert.equal(check.status, 0, check.stderr);
  assert.match(check.stdout, /Checked v3 evidence/);
  const gate = run('--strict');
  assert.equal(gate.status, failed ? 1 : 0);
  if (failed) assert.match(gate.stderr, /Qualification failed/);
  assert.match(run('--source-sha', 'invalid').stderr, /Unexpected source SHA/);
  assert.equal(run('--unknown').status, 1);
  assert.equal(run('--require-head', '--source-sha', s.sourceSha).status, 1);
  assert.equal(run('--check', '--write').status, 1);
});

test('write is reproducible and check detects document and source drift', t => {
  const dir = mkdtempSync(join(tmpdir(), 'shear-evidence-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const base = pathToFileURL(dir + sep);
  const file = new URL('docs/benchmark-evidence.md', base);
  mkdirSync(new URL('docs/', base));
  mkdirSync(new URL('benchmarks/results/', base), { recursive: true });
  const names = ['v3-latest', 'v3-head-to-head', 'v3-wasm-parity'];
  const inputs = readEvidence();
  const save = () => inputs.forEach((v, i) => writeFileSync(
    new URL('benchmarks/results/' + names[i] + '.json', base), JSON.stringify(v)));
  save();
  main(['--write'], base);
  const expected = readFileSync(file, 'utf8');
  assert.equal(expected, renderEvidence(readEvidence()));
  writeFileSync(file, expected.replace(/\n/g, '\r\n'));
  main(['--check'], base);
  writeFileSync(file, expected + 'stale');
  assert.throws(() => main([], base), /Stale/);
  main(['--write'], base);
  inputs[1].elapsedSeconds++;
  save();
  assert.throws(() => main([], base), /Stale/);
  inputs[0].qualification.passed = !inputs[0].qualification.passed;
  save();
  assert.throws(() => main(['--write'], base), /qualification/);
  assert.equal(readFileSync(file, 'utf8'), expected);
});

const mesh = s => s.suite20MeshEbpfGameTheory;
const funnel = h => h.protocolF6SevenLayerCallGraph.f6bFortyFiveImageFunnel;
const scenarios = [
  ['mixed revisions', (_, h) => { h.sourceSha = h.provenance.sourceSha = 'a'.repeat(40); }, /sourceSha/],
  ['mismatched provenance', s => { s.provenance.engineVersion = 'wrong'; }, /engineVersion/],
  ['missing case', s => { s.suite19CallGraph.f6aFortyCaseMatrix.details.pop(); }, /row count/],
  ['duplicate case', s => {
    const rows = mesh(s).f7aMeshL7.details;
    rows[1].id = rows[0].id;
  }, /Duplicate/],
  ['contradictory label', s => {
    const row = s.suite23IdpGuardrailsAndCollectors.f9IdpAndGuardrails.details[0];
    row.detected = !row.detected;
  }, /pass/],
  ['inaccurate F9 aggregate', (_, h) => { h.protocolF9IdpGuardrailsAndLiveCollectors.kubecutV31.correct++; }, /correct/],
  ['inaccurate F9 lower bound', s => {
    const r = s.suite23IdpGuardrailsAndCollectors.f9IdpAndGuardrails.details.find(r => r.marginPass !== null);
    r.marginPass = !r.marginPass;
  }, /marginPass/],
  ['invented remediation', s => { mesh(s).f7bZeroDowntime.rows[0].residualPairCount++; }, /residualPairCount/],
  ['inconsistent traffic', s => { mesh(s).f7bZeroDowntime.rows[0].liveRpsPreservedPct = -1; }, /liveRpsPreservedPct/],
  ['invented bridge match', s => {
    const r = mesh(s).f7cGameTheoryResilience.details[0];
    r.domExact = !r.domExact;
  }, /domExact/],
  ['mismatched timeline IDs', (_, h) => { h.protocolF8TemporalBisect.kubecutV3.results[0].id = 'extra'; }, /timeline/],
  ['incorrect stage 2 total', (_, h) => { funnel(h).perWorkloadDisposition[0].callGraphProven++; }, /callGraphProven/],
  ['misattributed reference', (_, h) => {
    funnel(h).perWorkloadDisposition.find(r => r.constructedReference).constructedReference = false;
  }, /constructedReference/],
  ['invalid timing', (_, h) => { funnel(h).stage2SevenLayerCallGraph.relateQueryMs = null; }, /timing/],
  ['missing coverage', (_, h) => { funnel(h).coverageDenominators.mappedSourceWorkloadIds.pop(); }, /equal/],
  ['standalone parity drift', (_, __, p) => { p.totalDiffs++; }, /Standalone/],
  ['overstated parity in both reports', (s, _, p) => {
    p.fullExactTiers++;
    s.suite22ScaleAblationParity.nativeVsWasmParity22d.fullExactTiers++;
  }, /fullExactTiers/],
  ['forged qualification', s => { s.qualification.passed = !s.qualification.passed; }, /qualification/],
  ['hidden qualification failure', s => { s.qualification.failures = []; s.qualification.passed = true;
    s.suite19CallGraph.f6aFortyCaseMatrix.hasCartesianProduct = true;
  }, /qualification/]
];

for (const [name, mutate, reason] of scenarios) {
  test('rejects ' + name, () => {
    const reports = readEvidence();
    mutate(...reports);
    assert.throws(() => renderEvidence(reports), reason);
  });
}
