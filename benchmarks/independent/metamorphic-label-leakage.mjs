#!/usr/bin/env node
// Metamorphic label-leakage test.
//
// Several authored fixture sets embed the label in input identifiers (namespace "mesh-tn3", app
// "f6-js-tp1-vm2", "tenant-safe", "hardened-aks"). A detector that keyed on names could score 100% without
// any semantic analysis. This test renames every label-bearing identifier to a neutral, label-independent
// token and requires the engine's complete output (reachable entry->TierZero pairs and, for call graphs, the
// per-workload CVE reachability state) to be identical modulo the same renaming.
// A pass shows the engine's decisions do not depend on those identifiers on these fixtures; it does not show
// the fixtures are free of other construction artefacts.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const core = await import(pathToFileURL(path.join(ROOT, 'packages/core/dist/index.js')).href);
const { NativeRelateDriver } = await import(pathToFileURL(path.join(ROOT, 'packages/cli/dist/driver.js')).href);
const OUT = path.join(process.env.SHEAR_AUDIT_OUT ?? path.join(ROOT, 'benchmarks', 'results', 'complete-audit'), 'perfect-scores');

// Label-bearing fragments: tpN / tnN segments and explicit outcome words inside identifiers.
const LEAK = /(?<=^|[-_./:"'\s=>,;{}\[\]()])(tp\d+|tn\d+|safe|hardened|secure|insecure|vuln|benign|malicious)(?=$|[-_./:"'\s=>,;{}\[\]()])/gi;
function neutralizer(caseId) {
  const map = new Map();
  const neutral = (frag) => {
    const k = frag.toLowerCase();
    if (!map.has(k)) map.set(k, 'x' + crypto.createHash('sha256').update(`${caseId}:${k}`).digest('hex').slice(0, 6));
    return map.get(k);
  };
  return { apply: (s) => s.replace(LEAK, (m) => neutral(m)), map };
}

async function graphOutput(id, inputs, callGraphOptions) {
  const g = core.compileClusterGraph(id, inputs, callGraphOptions ? { callGraphOptions } : undefined);
  const db = new NativeRelateDriver(':memory:');
  try {
    await core.ingestGraphToRelate(db, g, { includeFulltext: false, slim: true });
    const audit = await new core.RelateAttackAnalyzer(db, g).runAudit({ computeMinimalCut: false, maxChokeCandidates: 0 });
    const pairs = [...new Set(audit.paths.map((p) => `${p.entryId}=>${p.targetId}`))].sort();
    const cg = Object.entries(g.callGraph?.reachabilityByWorkloadCve ?? {}).map(([k, v]) => `${k}:${v.state}`).sort();
    return { pairs, cg };
  } finally {
    await db.close();
  }
}

const suites = {
  'S20/F7a': core.generateF7MeshEbpfScenarios().meshL7Cases.map((s) => ({ id: s.id, inputs: s.inputs })),
  'S19/F6a': core.generateF6CallGraphScenarios().map((s) => ({ id: s.id, inputs: s.inputs })),
  'S19/F6a (attested inventory)': core.generateF6CallGraphScenarios().map((s) => ({ id: s.id, inputs: s.inputs, cg: { sourceInventoryComplete: true } })),
  'S18/F4b': core.generateF4CrossCloudScenarios().map((s) => ({ id: s.id, inputs: s.inputs })),
  'S15/F3b': core.CICD_CROSS_PLANE_SCENARIOS.map((s) => ({ id: s.id, inputs: s.inputs })),
  'S23/F9': core.generateF9IdpGuardrailScenarios().map((s) => ({ id: s.id, inputs: s.inputs })),
  'S11': core.ACCURACY_SCENARIOS.map((s) => ({ id: s.id, inputs: [{ filename: 'cluster.yaml', content: s.yaml }] })),
};

const results = [];
for (const [suite, cases] of Object.entries(suites)) {
  let changedInputs = 0, invariant = 0, differing = [];
  for (const c of cases) {
    const n = neutralizer(c.id);
    const renamed = c.inputs.map((i) => ({ filename: n.apply(i.filename), content: n.apply(i.content) }));
    if (renamed.some((r, k) => r.content !== c.inputs[k].content)) changedInputs++;
    const a = await graphOutput(c.id, c.inputs, c.cg);
    const b = await graphOutput(n.apply(c.id), renamed, c.cg);
    const aMapped = { pairs: a.pairs.map(n.apply).sort(), cg: a.cg.map(n.apply).sort() };
    const same = JSON.stringify(aMapped) === JSON.stringify(b);
    if (same) invariant++; else differing.push({ id: c.id, original: aMapped, renamed: b });
  }
  results.push({ suite, cases: cases.length, casesWithRenamedIdentifiers: changedInputs, outputInvariant: invariant, differing });
}
fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, 'metamorphic-label-leakage.json'), JSON.stringify({ generatedAt: new Date().toISOString(), results }, null, 2) + '\n');
console.table(results.map(({ differing, ...r }) => ({ ...r, differing: differing.map((d) => d.id).join(' ') })));
if (results.some((r) => r.differing.length)) process.exitCode = 1;
