// Integrity tests for the master benchmark registry and the published audit documents.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { REGISTRY } from './benchmark-registry.mjs';
import { build, resolveCheck } from './build-registry.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const V = {
  referenceValidity: ['independently-verified', 'authored-plausible', 'disputed', 'invalid', 'not-applicable', 'absent'],
  benchmarkValidity: ['valid', 'valid-within-scope', 'trivial', 'confounded', 'leaked', 'contract-mismatch', 'invalid'],
  evidenceQuality: ['fresh-case-level', 'reconstructed-case-level', 'archived-case-level', 'archived-aggregate', 'none'],
  confidence: ['high', 'medium', 'low'],
  publicPresentation: ['yes', 'qualified', 'no'],
};

test('registry covers every numbered suite, protocol and conformance suite exactly once', () => {
  const ids = REGISTRY.map((e) => e.id);
  assert.equal(new Set(ids).size, ids.length, 'duplicate ids');
  const required = [
    ...Array.from({ length: 23 }, (_, i) => `S${String(i + 1).padStart(2, '0')}`),
    'F1', 'F2', 'F3a', 'F3b', 'F4a', 'F4b', 'F5', 'F6a', 'F6b', 'F7a', 'F7b', 'F7c-bridges', 'F7c-margins', 'F8', 'F9',
    'K8S-POOL', 'C-Cyclonus', 'C-Datadog', 'C-k8sio', 'C-CiliumIstio', 'C-live',
  ];
  for (const id of required) assert.ok(ids.some((x) => x === id || (x.startsWith(id) && /^S1[23]|^S22/.test(id))), `missing ${id}`);
  for (const sub of ['S13a', 'S13b', 'S13c', 'S22a', 'S22b', 'S22c', 'S22d']) assert.ok(ids.includes(sub), `missing ${sub}`);
});

test('every registry entry uses the controlled vocabularies and fills every field', () => {
  for (const e of REGISTRY) {
    for (const [k, allowed] of Object.entries(V)) assert.ok(allowed.includes(e[k]), `${e.id}.${k} = ${e[k]}`);
    for (const k of ['title', 'originalClaim', 'revisedMeasurement', 'property']) assert.ok(String(e[k] ?? '').trim(), `${e.id}.${k} empty`);
  }
});

test('presentation policy: compromised benchmarks are never presented; "yes" requires high confidence and a sound reference', () => {
  for (const e of REGISTRY) {
    if (['leaked', 'confounded', 'invalid'].includes(e.benchmarkValidity)) assert.equal(e.publicPresentation, 'no', e.id);
    if (e.referenceValidity === 'invalid' && e.publicPresentation !== 'no') assert.ok(/infeasib|artefact|artifact/i.test(e.rootCause), `${e.id}: invalid reference must explain its use`);
    if (e.publicPresentation === 'yes') {
      assert.equal(e.confidence, 'high', e.id);
      assert.ok(['independently-verified', 'not-applicable'].includes(e.referenceValidity), e.id);
      assert.ok(['valid', 'valid-within-scope'].includes(e.benchmarkValidity), e.id);
    }
    if (e.evidenceQuality === 'none') assert.equal(e.publicPresentation, 'no', e.id);
  }
});

test('every quoted number with a check matches its artifact (no hardcoded drift)', () => {
  const { failures, rows } = build();
  assert.deepEqual(failures, []);
  assert.ok(rows.filter((r) => r.group === 'math').length >= 15, 'math rows generated from evidence');
  assert.ok(rows.filter((r) => r.group === 'performance').length >= 20, 'performance rows generated from evidence');
});

test('the resolver rejects wrong values, missing files and ambiguous selectors', () => {
  const file = 'benchmarks/results/complete-audit/cyclonus/cyclonus-investigation.json';
  assert.equal(resolveCheck({ file, pointer: '/contracts/original/tp', expect: 113 }).ok, false);
  assert.equal(resolveCheck({ file: 'benchmarks/results/does-not-exist.json', pointer: '/x', expect: 1 }).ok, false);
  assert.equal(resolveCheck({ file, select: { array: '/rows', where: { section: 'Ingress' } }, field: 'label', expect: 'positive' }).ok, false);
});

test('abstaining results report coverage and never fold abstentions into accuracy', () => {
  const c = JSON.parse(fs.readFileSync(path.join(ROOT, 'benchmarks/results/complete-audit/cyclonus/cyclonus-investigation.json'), 'utf8')).contracts.original;
  assert.equal(c.allCaseAccuracy, (c.tp + c.tn) / c.total);
  assert.ok(c.conditionalAccuracy === 1 && c.coverage < 1);
  const e = REGISTRY.find((x) => x.id === 'C-Cyclonus');
  assert.match(e.revisedMeasurement, /coverage 67\.1%/);
  assert.match(e.revisedMeasurement, /all-case accuracy 67\.1%/);
});

test('original evidence is byte-identical to the pre-audit manifest', () => {
  const manifest = fs.readFileSync(path.join(ROOT, 'benchmarks/results/complete-audit/evidence-manifest.sha256'), 'utf8').trim().split('\n');
  assert.ok(manifest.length > 1000);
  const bad = [];
  for (const line of manifest) {
    const [hash, rel] = line.split(/\s+\*?/);
    const bytes = fs.readFileSync(path.join(ROOT, rel));
    if (crypto.createHash('sha256').update(bytes).digest('hex') !== hash) bad.push(rel);
  }
  assert.deepEqual(bad, []);
});

test('audit documents avoid inferring equivalence or ties from non-significance', () => {
  const docs = ['README.md', 'docs/COMPLETE_BENCHMARK_AUDIT.md', 'docs/COMPETITIVE_POSITIONING.md', 'docs/PUBLICATION_READY_BENCHMARKS.md', 'docs/BENCHMARK_COMPARISON.md'];
  for (const d of docs) {
    const p = path.join(ROOT, d);
    if (!fs.existsSync(p)) continue;
    const text = fs.readFileSync(p, 'utf8');
    assert.ok(!/statistically tied/i.test(text), `${d} infers a tie from a non-significant test`);
    // Sentences end at ". " or a line break (decimal points do not split a sentence).
    for (const sentence of text.split(/(?<=[.!?])\s+|\n/)) {
      if (!/\bequivalen(t|ce)\b/i.test(sentence)) continue;
      const claim = /(statistical(ly)?|practical(ly)?)\s+equivalen|equivalen\w*\s+(accuracy|performance)|accuracy\b.{0,60}\bequivalen/i.test(sentence);
      if (claim && !/TOST|not (established|shown|claimed)|cannot|does not|no claim|never/i.test(sentence)) {
        assert.fail(`${d}: equivalence claim without TOST qualification: "${sentence.trim()}"`);
      }
    }
  }
});

test('the master table embedded in COMPLETE_BENCHMARK_AUDIT.md is in sync with the registry', () => {
  const doc = fs.readFileSync(path.join(ROOT, 'docs/COMPLETE_BENCHMARK_AUDIT.md'), 'utf8');
  const start = '<!-- master-table:start -->', end = '<!-- master-table:end -->';
  const embedded = doc.slice(doc.indexOf(start) + start.length, doc.indexOf(end)).trim();
  const generated = fs.readFileSync(path.join(ROOT, 'benchmarks/results/complete-audit/master-table.md'), 'utf8').trim();
  assert.equal(embedded, generated, 'run npm run benchmark:master-table');
  const ids = REGISTRY.map((e) => e.id);
  for (const id of ids) assert.ok(embedded.includes(`| ${id} |`), `${id} missing from the embedded table`);
});

test('every headline claim resolves to verified evidence and is quoted verbatim where it is used', () => {
  const claims = JSON.parse(fs.readFileSync(path.join(ROOT, 'benchmarks/results/complete-audit/headline-claims.json'), 'utf8')).claims;
  assert.ok(claims.length >= 20);
  for (const c of claims) {
    assert.equal(c.verified, true, `${c.id} failed its evidence check`);
    const r = c.source.select || c.source.pointer !== undefined ? resolveCheck({ ...c.source, expect: undefined }) : null;
    assert.ok(r === null || r.error === undefined, `${c.id}: ${r?.error}`);
    for (const f of c.usedIn) {
      const text = fs.readFileSync(path.join(ROOT, f), 'utf8');
      assert.ok(text.includes(c.display), `${c.id}: "${c.display}" not found in ${f}`);
    }
  }
});

test('public documents contain no withdrawn headline figures', () => {
  const PUBLIC = ['README.md', 'docs/benchmarks.md', 'docs/conformance.md', 'docs/architecture.md', 'docs/getting-started.md', 'docs/mcp-and-agents.md', 'AGENTS.md', 'CONTRIBUTING.md', 'packages/web/public/llms.txt'];
  const WITHDRAWN = [/243\/243\s+(cells|truth|conformance)/i, /298\/298/, /statistically tied/i, /30\.8\s*[x×]/i, /14\.4\s*[x×]/i, /5\.63\s*[x×]/i, /2,133\s*req/i, /20\s*[x×] faster/i, /\bsub-5\s*ms\b(?![^.\n]*in[- ]process)/i, /10M assets(?! as a model| \(modelled| is a model)/i];
  for (const f of PUBLIC) {
    const p = path.join(ROOT, f);
    if (!fs.existsSync(p)) continue;
    const text = fs.readFileSync(p, 'utf8');
    for (const re of WITHDRAWN) assert.ok(!re.test(text), `${f} contains withdrawn claim ${re}`);
  }
});
