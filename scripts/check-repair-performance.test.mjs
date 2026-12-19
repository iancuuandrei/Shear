import assert from 'node:assert/strict';
import test from 'node:test';
import { checkReports, readReports } from './check-repair-performance.mjs';

test('full archived reports agree without a timing or RSS threshold', () => {
  const reports = readReports();
  reports[3].memoryBytes.batches[0].rss *= 10;
  checkReports(reports);
});

for (const [label, report, mutate] of [
  ['quick latency run', 0, r => { r.quick = true; }],
  ['missing latency scenario', 0, r => { delete r.workloads[0].runs.repeatCompare; }],
  ['missing latency pair', 0, r => { r.workloads[0].runs.review.pairsMs.pop(); }],
  ['incorrect paired bootstrap', 0, r => { r.workloads[0].runs.review.bootstrap95[0]++; }],
  ['incorrect latency median', 0, r => { r.workloads[0].runs.review.candidateMs.p50++; }],
  ['mixed core builds', 2, r => { r.builds.candidate.coreSha256 = 'a'.repeat(64); }],
  ['mixed browser inputs', 1, r => { r.sourceContractCandidateDigests.split[0] = 'sha256:' + 'b'.repeat(64); }],
  ['smoke browser run', 1, r => { r.smoke = true; }],
  ['wrong browser sample order', 1, r => { r.pairs[1].order.reverse(); }],
  ['incorrect browser paired savings', 1, r => { r.summary.cold.domMs.pairedSavedMs.p95++; }],
  ['negative browser observation', 1, r => { r.pairs[3].after.splitReview.domMs = -1; }],
  ['missing process trial', 2, r => { r.results[3].profiled.pop(); }],
  ['wrong process delta', 2, r => { r.results[4].summary.cold.wallMs.pairedDelta.p50++; }],
  ['inconsistent CPU time', 2, r => { r.results[1].profiled[2].baseline.userUs++; }],
  ['duplicate sequence', 2, r => { r.results[1].cold[0].sequence = 1; }],
  ['partial endurance run', 3, r => { r.memoryBytes.batches.pop(); }],
  ['wrong outcome count', 3, r => { r.outcomes.fail++; }],
  ['uncleared retention', 3, r => { r.memoryBytes.afterClear.entries = 1; }],
  ['changed input mix', 3, r => { r.inputSequenceSha256 = 'a'.repeat(64); }],
  ['unpaired parity', 4, r => { r.paired = false; }],
  ['missing proof replay', 4, r => { delete r.rows[0].verification; }],
  ['different verification digest', 4, r => { r.rows[0].verification = 'f'.repeat(64); }],
  ['changed restored result', 4, r => { r.rows.find(x => x.id === 'restored').review = 'a'.repeat(64); }],
  ['duplicate parity case', 4, r => { r.rows[1].id = r.rows[0].id; }],
  ['unexpected parity mismatch', 4, r => { r.mismatches++; }],
  ['changed fixture', 4, r => { r.rows.at(-1).source = '0'.repeat(64); }],
  ['different engine', 4, r => { r.currentEngineSha256 = 'a'.repeat(64); }]
]) {
  test('rejects ' + label, () => {
    const reports = readReports();
    mutate(reports[report]);
    assert.throws(() => checkReports(reports));
  });
}
