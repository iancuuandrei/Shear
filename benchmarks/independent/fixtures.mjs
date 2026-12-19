import { readFileSync, readdirSync, statSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { join } from 'node:path';
import { parse as yaml } from 'yaml';
import * as core from '../../packages/core/dist/index.js';
import { NativeRelateDriver } from '../../packages/cli/dist/driver.js';
import { NodeWasmRelateDriver } from './wasm.mjs';
import { sha256 } from './score.mjs';
import { summarizeOutcomes } from '../../packages/core/src/benchmarks/metrics.js';

const root = 'benchmarks/corpora';
const sources = {
  S01: ['bishopfox-badpods'], S02: ['datadog-kubehound'], S03: ['kubernetes-goat'],
  S04: ['checkov-k8s'], S05: ['trivy-k8s'], S06: ['kubescape-regolibrary'],
  S07: ['bishopfox-iam-vulnerable'], S08: ['cloudgoat-aws','cloud-iam-production'],
  S09: ['cncf-production'], S10: ['cncf-production'],
  S13: ['cyclonedx-vex','trivy-sbom-fixtures','sbom-snapshots'],
  S15: ['gitops-flux/flux2-multi-tenancy','github-actions-goat'],
  S18: ['terragoat','stratus-red-team','gcpgoat','azuregoat','cloudgoat-azure'],
  S19: ['otel-demo','polyglot-callgraph-src'],
};

function inputs(suite) {
  const cases = [];
  for (const dir of sources[suite]) {
    const base = join(root, dir);
    const files = readdirSync(base, { recursive: true }).sort();
    for (const file of files) {
      const path = join(base, file);
      if (!statSync(path).isFile()) continue;
      const name = dir + '/' + file.replaceAll('\\', '/');
      if (dir === 'sbom-snapshots' && !name.endsWith('.spdx.json.gz')) continue;
      if (suite === 'S06' && !name.includes('/input/')) continue;
      if (suite === 'S18' && !name.endsWith('.tf')) continue;
      if (suite === 'S19' && !/\.(go|py|java|ts|tsx|js)$/.test(name)) continue;
      const bytes = readFileSync(path);
      const content = (name.endsWith('.gz') ? gunzipSync(bytes) : bytes).toString('utf8');
      if (suite === 'S05') {
        const bundle = yaml(content).kubernetes;
        const docs = [...(bundle.good ?? []), ...(bundle.bad ?? [])];
        if (!docs.length) throw new Error('Empty fixture ' + name);
        docs.forEach((value,i) => cases.push({ filename: name + '#' + i, content: String(value) }));
      } else cases.push({ filename: name.replace(/\.gz$/, ''), content });
    }
  }
  if (!cases.length) throw new Error('No fixtures found');
  return cases;
}

function parse(suite, group) {
  const input = group[0];
  if (suite === 'S13') {
    const data = core.parseSupplyChainInputs(group);
    return { scans: data.scans.length, overlays: data.vexOverlays.length, warnings: data.warnings.length,
      status: data.warnings.length || !(data.scans.length || data.vexOverlays.length) ? 'incomplete' : 'parsed' };
  }
  if (suite === 'S19') {
    const data = core.buildServiceCallGraph('fixture', group, []);
    return { status: 'parsed', symbols: data.symbolsExtracted, routes: data.routesExtracted };
  }
  if (input.filename.endsWith('.tf')) {
    const parsed = core.parseHcl(input.content, 'input.tf');
    return { blocks: parsed.blocks.length, diagnostics: parsed.diagnostics.length,
      status: parsed.diagnostics.length ? 'incomplete' : 'parsed' };
  }
  if (input.filename.endsWith('.json')) {
    JSON.parse(input.content);
    return { status: 'parsed', format: 'JSON syntax only' };
  }
  if (!/\.ya?ml(#\d+)?$/.test(input.filename)) return { status: 'unsupported' };
  const { coverage } = core.parseManifests(group);
  return { status: coverage.complete && coverage.acceptedDocuments > 0 ? 'parsed' : 'incomplete',
    documents: coverage.totalDocumentsSeen, accepted: coverage.acceptedDocuments,
    malformed: coverage.malformedDocuments, unsupported: coverage.unsupportedDocuments };
}

export function parseCorpus(suite) {
  const files = inputs(suite);
  const groups = ['S10','S19'].includes(suite) ? [files] : files.map(file => [file]);
  const rows = groups.map(group => {
    const inputHashes = group.map(row => ({ filename: row.filename, sha256: sha256(row.content) }));
    const start = performance.now();
    try {
      return { inputHashes, ...parse(suite, group), ms: performance.now() - start };
    } catch (error) {
      return { inputHashes, status: 'error', error: error.message, ms: performance.now() - start };
    }
  });
  return { suite, endpoint: 'parser observations only', files: files.length, rows,
    complete: rows.filter(r => r.status === 'parsed').length };
}

export async function nativeWasmDecisions() {
  const observations = {};
  for (const [backend, Driver] of [['native',NativeRelateDriver],['wasm',NodeWasmRelateDriver]]) {
    const result = await core.runAccuracyBenchmark(async () => new Driver(':memory:'));
    const rows = result.results;
    if (rows.length !== core.ACCURACY_SCENARIOS.length || new Set(rows.map(r => r.id)).size !== rows.length) {
      throw new Error('Invalid case inventory');
    }
    const summary = summarizeOutcomes(rows.map(row => [row.expected ? 'positive' : 'negative', row.outcome]));
    observations[backend] = { rows, summary };
  }
  const pairs = observations.native.rows.map(row => {
    const peer = observations.wasm.rows.find(other => other.id === row.id);
    return { id: row.id, match: ['positive','negative'].includes(row.outcome) &&
      row.outcome === peer?.outcome && row.expected === peer.expected };
  });
  return { observations, pairs, matched: pairs.filter(r => r.match).length };
}

export async function timelines() {
  const rows = [];
  for (const item of core.generateF8TemporalTimelines()) {
    const db = new NativeRelateDriver(':memory:');
    try {
      const start = performance.now();
      const ledger = core.buildTemporalLedger(item.snapshots, { clusterName: 'fixture' });
      await core.ingestTemporalLedger(db, ledger);
      const ready = performance.now();
      const result = await core.bisectTemporalAttackPath(db, { mode: 'exposure' });
      const actual = result.guiltyCommit?.seq ?? null;
      rows.push({ id: item.id, commits: item.commitCount, buildAndLoadMs: ready - start,
        queryMs: performance.now() - ready, actual, expected: item.expectedGuiltySeq,
        status: actual === null ? 'unverified' : actual === item.expectedGuiltySeq ? 'match' : 'mismatch' });
    } catch (error) {
      rows.push({ id: item.id, status: 'error', error: error.message });
    } finally { await db.close(); }
  }
  return rows;
}
