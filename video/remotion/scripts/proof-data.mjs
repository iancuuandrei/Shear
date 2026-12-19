// Numbers for the "proof" beat, read only from the verified post-audit artifacts:
// benchmarks/results/complete-audit/headline-claims.json (each claim re-checked by
// benchmarks/independent/registry/registry.test.mjs) and the primary comparative run.
//   node scripts/proof-data.mjs   -> patches src/data/numbers.json in place
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '../../..');
const audit = (f) => JSON.parse(fs.readFileSync(path.join(root, 'benchmarks/results/complete-audit', f), 'utf8'));

export function proofNumbers() {
  const h = audit('headline-claims.json');
  const list = Array.isArray(h.claims) ? h.claims : Array.isArray(h) ? h : Object.values(h.claims ?? h);
  const claim = (id) => {
    const c = list.find((x) => x.id === id);
    if (!c || c.verified !== true) throw new Error(`headline claim ${id} missing or unverified`);
    return c;
  };
  const comparative = audit('comparative/comparative.json');
  const pool = (tool) => {
    const m = comparative.metrics.find((x) => x.scopeId === 'external-k8s-pool' && x.variant === 'canonicalDedup' && x.tool === tool);
    if (!m) throw new Error(`comparative metrics for ${tool} missing`);
    return m.fp;
  };
  const pair = (id) => claim(id).value.join('/');
  return {
    mathInstances: claim('math-instances').value,
    dominatorGraphs: claim('dominator-exhaustive').value,
    repairContracts: claim('repair-contracts').value,
    repairSubsets: claim('repair-subsets').value,
    repairInfeasible: claim('repair-infeasible').value,
    apiServer: claim('k8s-apiserver').value,
    poolN: comparative.metrics.find((x) => x.scopeId === 'external-k8s-pool' && x.variant === 'canonicalDedup' && x.tool === 'shear-path').n,
    precision: claim('pool-precision').display,
    falseAlarms: [
      { key: 'shear', name: 'Shear', fp: pool('shear-path') },
      { key: 'trivy', name: 'Trivy', fp: pool('trivy-security') },
      { key: 'kubescape', name: 'Kubescape', fp: pool('kubescape-security') },
    ],
    cyclonusDecided: claim('cyclonus-decided').display,
    parityRandom: pair('native-wasm-random'),
    parityTiers: pair('native-wasm-tiers'),
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const file = path.resolve(here, '../src/data/numbers.json');
  const numbers = JSON.parse(fs.readFileSync(file, 'utf8'));
  numbers.proof = proofNumbers();
  fs.writeFileSync(file, JSON.stringify(numbers, null, 2));
  console.log(numbers.proof);
}
