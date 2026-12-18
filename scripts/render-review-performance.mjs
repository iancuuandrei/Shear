// Render only after the independent raw-sample checks in npm run performance:check.
import { readFileSync, writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const args = process.argv.slice(2);
assert(args.length === 1 && ['--check', '--write'].includes(args[0]), 'Use --check or --write');
const read = name => JSON.parse(readFileSync(new URL('../benchmarks/results/' + name + '.json', import.meta.url), 'utf8'));
const warm = read('policy-latency');
const cli = read('repair-process');
const web = read('repair-browser-latency');
const graph = read('relate-review-history');
const chrome = read('history-browser');
const parity = read('policy-parity');
const endurance = read('review-endurance');
const output = new URL('../docs/performance-results.md', import.meta.url);
const lines = [];
const write = (...text) => lines.push(...text, '');
function table(columns, rows) {
  const row = cells => '| ' + cells.join(' | ') + ' |';
  write(row(columns), row(columns.map(() => '---')), ...rows.map(row));
}
const ms = n => n == null ? '—' : n.toFixed(2);
const pct = r => ms(r.p50) + ' / ' + ms(r.p95);
const pair = (a, b) => [pct(a), pct(b)];
write('# Recorded policy review timings',
  '', 'See [methods and reproduction](performance.md). Each pair of times is **median / p95 in milliseconds** unless stated otherwise. A dash means the sample is too small to report p95.',
  '', cli.cpu.trim() + ', ' + cli.platform + ' ' + cli.arch + ', Node ' + cli.node + ', Chrome ' + web.environment.chrome + '. The reference is the saved local prototype. All results are machine-specific.');
write('## Cold command line',
  '', 'Fresh Node processes including I/O and exit. The empty process is a control. CPU and peak RSS are medians from a separate four-pair run.');
table(['Task', 'Pairs', 'Earlier ms', 'Current ms', 'CPU ms earlier → current', 'Peak MiB earlier → current'], cli.results.map(r => {
  const { cold, profiled } = r.summary;
  const change = (v, divisor = 1) => ms(v.baseline.p50 / divisor) + ' → ' + ms(v.candidate.p50 / divisor);
  return [r.name, r.cold.length, ...pair(cold.wallMs.baseline, cold.wallMs.candidate), change(profiled.cpuMs), change(profiled.peakRssKiB, 1024)];
}));
write('## Warm policy API',
  '', warm.trials + ' pairs per row. The first four operations are stateless on both sides. Remaining rows compare earlier stateless calls with the current review session. The last column gives the median of paired earlier/current time ratios and the paired bootstrap 95% interval. A value above one favors the current version. This can differ from a ratio of column medians.');
const names = { review: 'Review', compare: 'Compare', verifyProof: 'Verify proof', verifyReview: 'Verify review',
  changingContract: 'Change contract', changingCandidate: 'Change candidate', repeatReview: 'Repeat review',
  repeatCompare: 'Repeat comparison', changingSource: 'Change source' };
for (const [i, w] of warm.workloads.entries()) {
  write('### ' + ['Small example', 'Kubernetes Dashboard release', 'Generated 48-document manifest'][i] + ' · ' + w.bytes + ' bytes');
  table(['Operation', 'Earlier ms', 'Current ms', 'Paired ratio [95% interval]'],
    Object.entries(w.runs).map(([key, r]) => [names[key], ...pair(r.referenceMs, r.candidateMs),
      ms(r.pairedSpeedup) + '× [' + r.bootstrap95.map(ms).join(', ') + ']']));
}
write('## Standalone browser',
  '', 'Twenty paired offline Chrome contexts. The earlier file was ' + web.builds.before.bytes + ' bytes and the current file is ' + web.builds.after.bytes + ' bytes. The latter includes compressed Relate WASM. The frame proxy waits for the second animation frame after the result DOM appears.');
const titles = { cold: 'Navigation to initial result', splitReview: 'Small review', splitReplay: 'Small replay',
  splitCompare: 'Small comparison', ingressFirstReview: 'Ingress first review', ingressReview: 'Ingress repeated review',
  ingressReplay: 'Ingress replay', ingressCompare: 'Ingress comparison' };
table(['Action', 'Earlier DOM', 'Current DOM', 'Earlier frame proxy', 'Current frame proxy'],
  Object.entries(web.summary).map(([key, r]) => [titles[key], ...pair(r.domMs.before, r.domMs.after), ...pair(r.paintMs.before, r.paintMs.after)]));
write('## Relate review history',
  '', 'Native ' + graph.nativeVersion + ' and WASM ' + graph.wasmVersion + ' in Node. Each insert includes independent replay. Each query has ' + graph.samples + ' warm samples per engine. Result equality and graph cardinalities were checked at every depth.');
const final = graph.snapshots.at(-1);
table(['Action', 'Reviews', 'Native ms', 'WASM ms'], [
  ['Record including replay', graph.records.length, ...pair(graph.summary.nativeRecordMs, graph.summary.wasmRecordMs)],
  ...graph.snapshots.flatMap(s => Object.entries(s.measurements).map(([key, r]) =>
    [({ list: 'List', trace: 'Trace first review', compare: 'Compare', traceParents: 'Trace last review' })[key], s.depth, ...pair(r.nativeMs, r.wasmMs)])),
]);
write('The last graph had ' + final.graph.totalNodes + ' nodes and ' + final.graph.totalRelationships +
  ' relationships. A separate native file measured ' + graph.disk.fileBytes + ' bytes. Inserts with checkpoint took ' + pct(graph.disk.summaryMs) +
  ' ms. Read-only reopen and query replay left the file digest unchanged.');
write('### Real browser actions',
  '', 'Click to result DOM in ' + chrome.count + ' offline Chrome contexts. First record includes worker creation, decompression, WebAssembly initialization, proof replay and the first graph write. Later actions use that worker.');
const labels = { first: 'First record', duplicate: 'Duplicate replay', second: 'Record next revision', compare: 'Compare reviews', trace: 'Trace review' };
table(['Action', 'Median ms', 'p95 ms'], Object.entries(chrome.summaryMs).map(([k, r]) => [labels[k], ms(r.median), ms(r.p95)]));
write('## Correctness controls',
  '', 'The paired suite covered ' + parity.cases + ' cases, with ' + parity.verified + ' verified reports, ' + parity.rejectedReviews +
  ' matched review rejections and ' + parity.rejectedComparisons + ' matched proposal rejections. Mismatches across builds totaled ' + parity.mismatches + '. The rejection counts can overlap.',
  '', 'Session endurance covered ' + endurance.batchCount * endurance.cyclesPerBatch + ' cycles. These observations cannot establish production capacity, availability or worst-case latency.');
const markdown = lines.join('\n');
if (args[0] === '--write') writeFileSync(output, markdown);
else assert.equal(readFileSync(output, 'utf8').replaceAll('\r\n', '\n'), markdown, 'Recorded performance tables are stale');
console.log('Performance tables', args[0] === '--write' ? 'written' : 'checked');
