import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import assert from 'node:assert/strict';
import { csv, writeReports } from './report.mjs';
import { sha256 } from './score.mjs';

const [root, output] = process.argv.slice(2);
const ledger = {};
function read(relative, expected) {
  const bytes = readFileSync(join(root,relative));
  ledger[relative] = sha256(bytes);
  if (expected) assert.equal(ledger[relative], expected);
  return JSON.parse(bytes);
}

const rows = [];
function add(id, endpoint, observed, total, unit, file, limitation) {
  rows.push({ id, endpoint, observed, total, unit, file, limitation });
}
for (const wave of ['full','v2','v3']) {
  const base = 'final-' + wave + '/';
  for (const item of read(base + 'manifest.json')) {
    const file = base + item.file;
    const id = item.suite;
    if (item.status === 'error') {
      add(id,item.endpoint,null,null,'error',base + 'manifest.json',item.error);
      continue;
    }
    const data = read(file,item.sha256);
    switch (item.endpoint) {
      case 'parser':
        add(id,'Parser completion',data.complete,data.rows.length,'input groups',file,
          data.files + ' files or extracted inputs. No classification oracle.');
        break;
      case 'decisions':
        for (const [tool,run] of Object.entries(data.observations)) {
          add(id,tool + ' correct',run.summary.counts.correct,run.rows.length,'decisions',file,'Internal labels');
        }
        add(id,'Agreement',data.matched,data.pairs.length,'pairs',file,'Categorical outputs only');
        break;
      case 'traps':
        add(id,'Trap runs',data.results.length,data.totalTraps,'diagnostics',file,'Engine-derived reference');
        break;
      case 'modeled-residuals':
        add(id,'Empty modeled residual',data.filter(r => r.initial > 0 && r.cutIds.length && r.residual === 0).length,
          data.length,'fixtures',file,'No independent plan replay');
        break;
      case 'modeled-traffic':
        add(id,'Empty modeled residual',data.filter(r => r.residualPairIds.length === 0).length,
          data.length,'fixtures',file,'Modeled traffic and remediation are separate');
        break;
      case 'math':
        for (const metric of data.metrics) add(id,metric.name,metric.correct,metric.total,'graphs',file,'Authored references');
        break;
      case 'timelines':
        add(id,'Attribution',data.filter(row => row.status === 'match').length,data.length,'timelines',file,'Authored references');
        break;
      case 'ablation':
        add(id,'Same ordered plan as baseline',data.runs.filter(r => JSON.stringify(r.orderedCutIds) ===
          JSON.stringify(data.runs[0].orderedCutIds)).length,data.runs.length,'runs',file,'One timing per configuration');
        break;
      case 'provider-replay':
        add(id,'Provider replay',data.report.accountsOk,data.report.statuses.length,'accounts',file,'Offline replay');
        break;
      default: throw new Error('Unregistered endpoint ' + item.endpoint);
    }
  }
  const scale = read(base + 'scale/runs.json');
  for (const [suite,n] of Object.entries(({full:{S12:7},v2:{S16:3,S17:4},v3:{S22b:1,S22c:2,S22d:9}})[wave])) {
    const selected = scale.filter(row => row.suite === suite);
    assert.equal(selected.length,n);
    assert.equal(new Set(selected.map(r => r.name)).size,n);
    for (const row of selected) if (row.sha256) read(base + 'scale/' + row.file,row.sha256);
    add(suite,suite === 'S22d' ? 'All dimensions matched' : 'Completed workload',
      selected.filter(row => row.status === 'completed').length,n,'tiers',base + 'scale/runs.json',
      'Wall time covers both backends where paired. Individual query times exclude setup.');
    if (suite === 'S22d') for (const dimension of ['bfs','cut','cve']) {
      add(suite,dimension,selected.filter(row => row[dimension] === 'match').length,n,'tiers',
        base + 'scale/runs.json','Unmeasured dimensions receive no credit');
    }
  }
}
const paired = read('F8/pairs.json').rows;
assert.equal(paired.length,32);
const durations = [];
for (let index = 0; index < 4; index++) {
  for (let repeat = 0; repeat < 4; repeat++) {
    const pair = paired.filter(r => r.index === index && r.repeat === repeat);
    assert.equal(pair.length,2);
    assert.equal(pair[0].inputSha256,pair[1].inputSha256);
    assert.equal(pair[0].expected,pair[1].expected);
    assert.notEqual(pair[0].algorithm,pair[1].algorithm);
    assert.equal(pair[0].inputSha256,sha256(readFileSync(join(root,'F8/timeline-' + index + '.json'))));
  }
  const record = { index };
  for (const method of ['indexed','linear']) {
    const group = paired.filter(r => r.index === index && r.algorithm === method);
    const times = group.map(row => row.wallMs).sort((a,b) => a-b);
    record[method] = group.every(r => r.exit === 0 && r.actual === r.expected) ? (times[1]+times[2])/2 : null;
  }
  durations.push(record);
}
const limits = {
  F1:'Different context, label leakage and count units',
  F2:'Package filtering and modeled remediation are different tasks',
  F3:'Diagnostics and cross-plane outcomes have different objectives',
  F4:'Per-resource rule failures and graph outcomes require a shared oracle',
  F5:'Different stages and missing common pipeline inputs',
  F6:'Raw findings lack an equivalent labeled call-graph endpoint',
  F7:'No common policy, traffic or graph oracle',
  F8:'Only the two internal history algorithms were compared',
  F9:'No paired guardrail or live provider receipts',
};
const comparison = Object.entries(limits).flatMap(([protocol,reason]) =>
  ['Trivy','Kubescape','KubeLinter','Polaris','Grype'].map(tool =>
    ({ protocol, tool, status:'unmeasured', score:null, reason })));
const md = ['# Fresh local measurements', '',
  'All values below come from new local observations. Parser checks measure input handling. Classification accuracy needs a separate oracle.',
  '', '| Suite | Endpoint | Observed | Unit | Limitation |','|---|---|---:|---|---|',
  ...rows.map(r => '| ' + [r.id,r.endpoint,r.observed == null ? 'Unavailable' : r.observed+'/'+r.total,r.unit,r.limitation].join(' | ') + ' |'),
  '', '## F8 paired end-to-end trials','',
  'Four alternating cold-process pairs per authored timeline. Each process reads the same input bytes, builds and ingests its own ledger, solves the same attribution task and exits. Wall time includes output validation. Shared-host timings are descriptive. Other workloads overlapped part of the run.',
  '', '| Timeline | Indexed median ms | Linear median ms |','|---|---:|---:|',
  ...durations.map(r => '| ' + [r.index+1,r.indexed?.toFixed(2) ?? '—',r.linear?.toFixed(2) ?? '—'].join(' | ') + ' |'),
  '', '## Cross-tool gaps','',
  'No fresh scanner detection results were collected. None of the 45 protocol and tool combinations has a new comparative score.',
  '', ...Object.entries(limits).map(([id,limit]) => '- **' + id + '** ' + limit), ''].join('\n');
writeReports(output, { 'fresh.md': md, 'fresh.json': JSON.stringify({rows,durations,comparison,ledger},null,2),
  'fresh.csv': csv(rows,Object.keys(rows[0])), 'comparisons.csv': csv(comparison,Object.keys(comparison[0])) });
