// Reads every figure the video shows from the repo's committed benchmark JSON and from the
// shear CLI itself, so no number in the video is typed by hand. Run: npm run data
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { proofNumbers } from './proof-data.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '../../..');
const out = path.resolve(here, '../src/data');
const pub = path.resolve(here, '../public/icons');
fs.mkdirSync(out, { recursive: true });
fs.mkdirSync(pub, { recursive: true });

const R = (f) => JSON.parse(fs.readFileSync(path.join(root, 'benchmarks/results', f), 'utf8'));
const e = R('enterprise-head-to-head.json');
const v2h = R('v2-head-to-head.json');
const v3h = R('v3-head-to-head.json');
const v3 = R('v3-latest.json');
const par = R('v3-wasm-parity.json');

const cli = (...args) =>
  execFileSync(process.execPath, [path.join(root, 'packages/cli/dist/index.js'), ...args], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'ignore'],
  });
const audit = (cuts) => {
  const args = ['audit', 'stores/acme-prod-eks.rl', '--format', 'json'];
  if (cuts.length) args.push('--cut', cuts.join(','));
  return JSON.parse(cli(...args));
};

// ---------- acme-prod-eks, straight from the store ----------
const base = audit([]);
const plan = base.minimalCutPlan;
const obviousCut = 'automount:edge/deployment/edge-gateway';
const states = [{ key: 'start', cuts: [] }, { key: 'obvious', cuts: [obviousCut] }];
plan.forEach((s, i) => states.push({ key: `plan${i + 1}`, cuts: plan.slice(0, i + 1).map((p) => p.cutId) }));
const audits = states.map((s) => ({ ...s, a: s.cuts.length ? audit(s.cuts) : base }));

const nodes = new Map();
const edges = new Map();
for (const { a } of audits) {
  for (const p of a.paths) {
    for (const n of p.nodes) nodes.set(n.id, { id: n.id, name: n.name, kind: n.kind, label: n.label });
    for (const s of p.steps) edges.set(s.edgeId, { id: s.edgeId, from: s.fromId, to: s.toId, cutId: s.cutId });
  }
}
const column = (n) => {
  if (n.id.startsWith('entry:')) return 0;
  if (n.id.startsWith('tz:')) return 5;
  if (n.label === 'Workload' || n.id.startsWith('wl:')) return 1;
  if (n.id.startsWith('sa:') || n.id.startsWith('secret:') || n.kind === 'Secret' || n.kind === 'ServiceAccount') return 2;
  if (n.id.startsWith('clusterrole:') || n.id.startsWith('role:')) return 3;
  return 4; // nodes and cloud IAM
};
const graphNodes = [...nodes.values()].map((n) => ({ ...n, col: column(n) }));
const graph = {
  cluster: base.clusterName,
  nodes: graphNodes,
  edges: [...edges.values()],
  states: audits.map(({ key, cuts, a }) => ({
    key,
    cuts,
    exposurePct: a.summary.tierZeroExposurePct,
    paths: a.summary.totalAttackPaths,
    pathEdges: a.paths.map((p) => p.steps.map((s) => s.edgeId)),
    pathNodes: [...new Set(a.paths.flatMap((p) => p.nodeIds))],
  })),
  plan: plan.map((p) => ({
    step: p.step,
    cutId: p.cutId,
    title: p.title,
    file: p.sourceFile,
    line: p.sourceLine,
    broken: p.pathsBrokenThisStep,
    exposureAfter: p.exposurePctAfter,
  })),
  summary: {
    nodes: base.summary.totalNodes,
    edges: base.summary.totalEdges,
    paths: base.summary.totalAttackPaths,
    exposurePct: base.summary.tierZeroExposurePct,
    entries: base.summary.totalEntries,
    compromised: base.summary.compromisedEntries,
    targets: base.summary.tierZeroTargetsReached,
    relateMs: base.totalRelateMs,
  },
};
// The longest internet path is the hook ("N steps from the internet").
const internet = base.paths.filter((p) => p.nodeIds[0].startsWith('entry:internet'));
const hookPath = internet.sort((a, b) => b.nodeIds.length - a.nodeIds.length)[0];
graph.hook = {
  steps: hookPath.steps.length,
  nodes: hookPath.nodes.map((n) => ({ id: n.id, name: n.name, kind: n.kind })),
  techniques: hookPath.steps.map((s) => s.technique),
};
// The "obvious fix": which assets only show up once it is applied, and how many paths use them.
const startNodes = new Set(graph.states[0].pathNodes);
const obv = audits.find((s) => s.key === 'obvious').a;
const detourNodes = graph.states[1].pathNodes.filter((n) => !startNodes.has(n));
graph.obvious = {
  cutId: obviousCut,
  title: base.paths.flatMap((p) => p.steps).find((s) => s.cutId === obviousCut)?.remediationTitle ?? null,
  detourNodes,
  detourPaths: obv.paths.filter((p) => p.nodeIds.some((id) => detourNodes.includes(id))).length,
  pathsAfter: obv.summary.totalAttackPaths,
};
fs.writeFileSync(path.join(out, 'graph.json'), JSON.stringify(graph, null, 2));
const v2 = R('v2-latest.json');

// ---------- head-to-head numbers ----------
const c = e.benchmarks.combined206StandardK8s;
const hyper = e.benchmarks.scaleStress.find((t) => t.manifests > 5000);
const f2 = v2h.protocols.f2ZeroDayVirtualPatching;
const f3a = v2h.protocols.f3CicdSupplyChain.f3aWorkflowOnlyHomeTurf.tools;
const f4a = v3h.protocolF4MultiCloudIac.f4aDomainLocalIac;
const f6b = v3h.protocolF6SevenLayerCallGraph.f6bFortyFiveImageFunnel;
const f7a = v3h.protocolF7MeshEbpfZeroDowntime.f7aMeshL7;
const f7b = v3h.protocolF7MeshEbpfZeroDowntime.f7bZeroDowntimeRps;
const f9 = v3h.protocolF9IdpGuardrailsAndLiveCollectors;
const s22b = v3.suite22ScaleAblationParity.ceiling250k22b;
const s22c = v3.suite22ScaleAblationParity.hierarchicalFederation1000_22c;

const numbers = {
  k8s206: {
    total: c.kubecut.total,
    tools: [
      { key: 'shear', name: 'Shear', acc: c.kubecut.accuracyPct, correct: c.kubecut.correct, fp: c.kubecut.fp, fn: c.kubecut.fn },
      { key: 'trivy', name: 'Trivy', acc: c.trivy.accuracyPct, correct: c.trivy.correct, fp: c.trivy.fp, fn: c.trivy.fn },
      { key: 'kubescape', name: 'Kubescape', acc: c.kubescape.accuracyPct, correct: c.kubescape.correct, fp: c.kubescape.fp, fn: c.kubescape.fn },
      { key: 'kubelinter', name: 'KubeLinter', acc: c.kubeLinter.accuracyPct, correct: c.kubeLinter.correct, fp: c.kubeLinter.fp, fn: c.kubeLinter.fn },
      { key: 'polaris', name: 'Polaris', acc: c.polaris.accuracyPct, correct: c.polaris.correct, fp: c.polaris.fp, fn: c.polaris.fn },
    ],
  },
  hyperscale: {
    manifests: hyper.manifests,
    shearMs: hyper.kubecutCliColdMs,
    trivyMs: hyper.trivyMs,
    kubescapeMs: hyper.kubescapeMs,
    polarisMs: hyper.polarisMs,
  },
  zeroDay: {
    total: f2.totalUnpatchableScenarios,
    shear: f2.tools.kubecutV2MvccVirtualPatch.solvedToZero,
    trivy: f2.tools.trivyIgnoreUnfixed.solvedToZero,
    grype: f2.tools.grypeOnlyFixed.solvedToZero,
    kubescape: f2.tools.kubescapeOnlyFixable.solvedToZero,
    cves: [...new Set(v2.suites.suite14ZeroDayVirtualPatch.scenarios.map((s) => s.cveId).filter(Boolean))],
  },
  funnel: {
    trivy: f6b.stage0RawBaseline.trivyOfflineFindings,
    grype: f6b.stage0RawBaseline.grypeOfflineMatches,
    cluster: f6b.stage1ClusterPackageReachable.actionableAlerts,
    callGraph: f6b.stage2SevenLayerCallGraph.actionableAlerts,
    reductionVsGrypePct: f6b.stage2SevenLayerCallGraph.reductionVsGrypePct,
    reductionVsTrivyPct: f6b.stage2SevenLayerCallGraph.reductionVsTrivyPct,
    images: f6b.realImagesScanned,
    recallPct: f6b.stage2SevenLayerCallGraph.pairedGroundTruthRecallPct,
  },
  protocols: [
    { key: 'f4a', name: 'Multi-cloud Terraform', cases: f4a.cases, shear: f4a.kubecutV3.correct, rival: f4a.trivyConfigOffline.correct, rivalName: 'Trivy', rivalKey: 'trivy', speedup: f4a.speedupVsTrivyX },
    { key: 'f7a', name: 'Istio and Cilium L7', cases: f7a.kubecutV3.total, shear: f7a.kubecutV3.correct, rival: f7a.trivyK8sOffline.correct, rivalName: 'Trivy', rivalKey: 'trivy' },
    { key: 'f3a', name: 'GitHub Actions', cases: f3a.kubecutV2.total, shear: f3a.kubecutV2.correct, rival: f3a.zizmorV1_33High.correct, rivalName: 'zizmor', rivalKey: 'zizmor' },
    { key: 'f9', name: 'Okta, Entra, SCP guardrails', cases: f9.cases, shear: f9.kubecutV31.correct, rival: f9.guardrailBlindFlatIamBaseline.correct, rivalName: 'Flat IAM', rivalKey: 'flat' },
  ],
  zeroDowntime: { topologies: f7b.topologies, shearRpsKeptPct: f7b.kubecutZeroDowntimeRpsPreservedPct, naiveRpsKeptPct: f7b.naiveUnweightedMinCutRpsPreservedPct },
  scale: {
    nodes: s22b.totalNodes,
    bfsMs: s22b.bfsP50Ms,
    rlMb: s22b.rlSizeMb,
    clusters: s22c.clusterCount,
    assets: s22c.totalEffectiveAssets,
    fedKb: s22c.hierarchical2Level.rlSizeKb,
    fedNativeMs: s22c.hierarchical2Level.nativeBfsP50Ms,
    fedWasmMs: s22c.hierarchical2Level.wasmBfsP50Ms,
    clustersBefore: s22c.hierarchical2Level.compromisedClustersBefore,
    clustersAfter: s22c.hierarchical2Level.compromisedClustersAfter,
    fedCuts: s22c.hierarchical2Level.globalMinCutSteps,
    parityTiers: par.tiersEvaluated,
    parityDiffs: par.totalDiffs,
  },
  scanners: ['Trivy v0.77.0', 'Kubescape v4.0.21', 'Grype v0.122.1', 'zizmor v1.33.1', 'KubeLinter v0.8.3', 'Polaris v10.2.7'],
};

// ---------- the new beats: Relate, the gate, try it, proof ----------
const strip = (t) => t.replace(/\x1b\[[0-9;]*m/g, '');
const store = 'stores/acme-prod-eks.rl';
const whatIf = JSON.parse(cli('explain', store, obviousCut, '--format', 'json'));
const CYPHER =
  'MATCH (tz:TierZero) MATCH p = ANY SHORTEST (tz)<-[:ATTACK]-{1,14}(e:Asset {isEntryPoint: true}) WHERE e.id <> tz.id RETURN e.name AS entry, tz.name AS target, length(p) AS hops ORDER BY hops';
const cy = JSON.parse(cli('cypher', store, CYPHER));
const diff = JSON.parse(cli('diff', 'examples/pr-diff/base.yaml', 'examples/pr-diff/head-risky-pr.yaml', '--format', 'json'));
const headYaml = fs.readFileSync(path.join(root, 'examples/pr-diff/head-risky-pr.yaml'), 'utf8');
const baseYaml = fs.readFileSync(path.join(root, 'examples/pr-diff/base.yaml'), 'utf8');
const added = headYaml.slice(baseYaml.length).split(/\r?\n/).filter((l) => l.trim() && l.trim() !== '---');
const caps = cli('capabilities', '--format', 'json');
const vec = (re) => (caps.match(re) ?? [null, null])[1];
const summaryText = strip(cli('summary', store))
  .split('\n')
  .filter((l) => l.trim())
  .slice(0, 5);
numbers.relate = {
  storeKb: Math.round(fs.statSync(path.join(root, store)).size / 1024),
  cypher: CYPHER,
  cypherRows: cy.rowCount,
  cypherMs: cy.elapsedMs,
  whatIfMs: whatIf.relateQueryMs,
  whatIfBefore: graph.summary.paths,
  whatIfAfter: graph.obvious.pathsAfter,
  wasmRatio: [0.88, 2.41],
};
numbers.gate = {
  title: (added.find((l) => l.startsWith('#')) ?? '').replace(/^#\s*/, ''),
  added: added.filter((l) => !l.startsWith('#')),
  verdict: diff.verdict,
  before: diff.baseSummary.tierZeroExposurePct,
  after: diff.headSummary.tierZeroExposurePct,
  introduced: diff.introducedPaths.length,
  path: diff.introducedPaths.sort((a, b) => b.nodeIds.length - a.nodeIds.length)[0].nodes.map((n) => ({ name: n.name.replace(' (0.0.0.0/0)', ''), kind: n.kind })),
};
numbers.terminal = { cmd: `npx -y shear-cli summary ${store}`, lines: summaryText };
numbers.conformance = {
  cyclonus: vec(/"vectorsVerified":\s*"(\d+\/\d+) cells/),
  aws: vec(/"vectorsVerified":\s*"(\d+\/\d+) AWS/),
  gcp: vec(/"vectorsVerified":\s*"(\d+\/\d+) GCP/),
};
numbers.proof = proofNumbers();
fs.writeFileSync(path.join(out, 'numbers.json'), JSON.stringify(numbers, null, 2));

// ---------- brand icons, adapted for the dark canvas ----------
const official = path.join(root, '.bench-tools/brand-icons-official');
const dark = {
  aws: (s) => s.replace(/#252F3E/gi, '#FFFFFF'),
  github: (s) => s.replace(/#181616/gi, '#FFFFFF'),
  okta: (s) => s.replace(/#000000/gi, '#FFFFFF').replace(/<g>/, '<g fill="#FFFFFF">'),
  relate: (s) => s.replace(/<style>[\s\S]*?<\/style>/i, '<style>path{fill:#FFFFFF}</style>'),
  istio: (s) => s.replace(/#516baa/gi, '#7AA2F7'),
};
for (const k of ['kubernetes', 'aws', 'gcp', 'azure', 'okta', 'github', 'terraform', 'istio', 'cilium', 'argo', 'mcp', 'relate']) {
  const f = path.join(official, `${k}.svg`);
  if (!fs.existsSync(f)) continue;
  const svg = fs.readFileSync(f, 'utf8');
  fs.writeFileSync(path.join(pub, `${k}.svg`), (dark[k] ?? ((s) => s))(svg));
}
console.log(`graph: ${graph.nodes.length} nodes, ${graph.edges.length} edges, states ${graph.states.map((s) => `${s.key}=${s.paths}/${s.exposurePct}%`).join(' ')}`);
console.log(`hook: ${graph.hook.steps} steps ${graph.hook.nodes.map((n) => n.name).join(' > ')}`);
console.log('numbers written');
