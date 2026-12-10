#!/usr/bin/env node
/**
 * Builds packages/web/src/landing/story.json, the data behind the landing page's
 * animated attack graph, from a real audit of stores/acme-prod-eks.rl.
 * Nothing on the landing graph is drawn by hand: every node, hop, cut, exposure
 * and grade comes from the CLI's JSON output for that store.
 *
 * Run after `npm run build:core && npm run build:cli`:
 *   node scripts/build-site-story.mjs
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { computeRiskGrade } from '../packages/core/dist/index.js';

const STORE = 'stores/acme-prod-eks.rl';
const DECOY = 'automount:edge/deployment/edge-gateway';
const CLI = path.resolve('packages/cli/dist/index.js');
const OUT = path.resolve('packages/web/src/landing/story.json');

function cli(args) {
  const out = execFileSync(process.execPath, [CLI, ...args], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  return JSON.parse(out.slice(out.indexOf('{')));
}

function audit(cuts = []) {
  const args = ['audit', STORE, '--format', 'json'];
  if (cuts.length) args.push('--cut', cuts.join(','));
  return cli(args);
}

const COLUMN = {
  EntryPoint: 0,
  Workload: 1,
  Principal: 2,
  Secret: 2,
  Role: 3,
  Node: 4,
  CloudRole: 4,
  CrownJewel: 5,
};

const base = audit();
const nodes = new Map();
const edges = new Map();
function addPath(p) {
  p.nodes.forEach((n) => {
    if (!nodes.has(n.id)) {
      nodes.set(n.id, {
        id: n.id,
        name: n.id === 'entry:internet' ? 'Internet' : n.name,
        kind: n.kind,
        col: n.tierZero ? 5 : (COLUMN[n.label] ?? 2),
        tz: Boolean(n.tierZero),
      });
    }
  });
  p.steps.forEach((s, i) => {
    if (!edges.has(s.edgeId)) {
      edges.set(s.edgeId, { id: s.edgeId, from: p.nodeIds[i], to: p.nodeIds[i + 1], cut: s.cutId, technique: s.technique });
    }
  });
}
base.paths.forEach(addPath);

const story =
  base.paths
    .filter((p) => p.entryId === 'entry:internet' && p.targetName === 'cluster-admin')
    .sort((a, b) => b.hops - a.hops)[0] ?? base.paths[0];

// The decoy: the fix most people reach for first. Relate re-runs every path with it applied.
const decoyAudit = audit([DECOY]);
const baseById = new Map(base.paths.map((p) => [p.id, p]));
const detours = decoyAudit.paths.filter((p) => {
  const b = baseById.get(p.id);
  return b && b.nodeIds.join('>') !== p.nodeIds.join('>');
});
detours.forEach(addPath);
const detour = detours.find((p) => p.entryId === 'entry:internet' && p.targetName === 'cluster-admin') ?? detours[0];
const baseNodeIds = new Set(base.paths.flatMap((p) => p.nodeIds));
const decoyTitle = base.chokePoints.find((c) => c.cutId === DECOY)?.title ?? DECOY;

// The plan, applied one change at a time.
const plan = [];
const applied = [];
for (const step of base.minimalCutPlan) {
  applied.push(step.cutId);
  const a = audit(applied);
  plan.push({
    cutId: step.cutId,
    title: step.title.replace(/\s*\([^()]*->[^()]*\)\s*$/, ''),
    file: `${step.sourceFile}:${step.sourceLine}`,
    edges: [...edges.values()].filter((e) => e.cut === step.cutId).map((e) => e.id),
    pathsAfter: a.summary.totalAttackPaths,
    exposureAfter: a.summary.tierZeroExposurePct,
    grade: computeRiskGrade(a).grade,
    livePaths: a.paths.map((p) => p.steps.map((s) => s.edgeId)),
  });
}

const out = {
  source: STORE,
  cluster: base.clusterName,
  baseline: {
    assets: base.summary.totalNodes,
    attackSteps: base.summary.totalEdges,
    paths: base.summary.totalAttackPaths,
    exposure: base.summary.tierZeroExposurePct,
    grade: computeRiskGrade(base).grade,
    footholds: `${base.summary.compromisedEntries}/${base.summary.totalEntries}`,
    relateMs: Number(base.totalRelateMs.toFixed(2)),
  },
  nodes: [...nodes.values()],
  edges: [...edges.values()].map(({ technique, ...e }) => ({ ...e, technique })),
  livePaths: base.paths.map((p) => p.steps.map((s) => s.edgeId)),
  story: {
    nodes: story.nodeIds,
    edges: story.steps.map((s) => s.edgeId),
    hops: story.hops,
    target: story.targetName,
  },
  decoy: {
    cutId: DECOY,
    title: decoyTitle,
    edges: [...edges.values()].filter((e) => e.cut === DECOY).map((e) => e.id),
    pathsAfter: decoyAudit.summary.totalAttackPaths,
    exposureAfter: decoyAudit.summary.tierZeroExposurePct,
    grade: computeRiskGrade(decoyAudit).grade,
    detourCount: detours.length,
    detourNodes: detour ? detour.nodeIds : [],
    detourEdges: detour ? detour.steps.map((s) => s.edgeId) : [],
    newNodes: detour ? detour.nodeIds.filter((id) => !baseNodeIds.has(id)) : [],
    livePaths: decoyAudit.paths.map((p) => p.steps.map((s) => s.edgeId)),
  },
  plan,
};

fs.mkdirSync(path.dirname(OUT), { recursive: true });
fs.writeFileSync(OUT, JSON.stringify(out, null, 1) + '\n');
console.log(
  `Wrote ${path.relative(process.cwd(), OUT)}: ${out.nodes.length} nodes, ${out.edges.length} edges, ` +
    `story ${out.story.hops} hops, decoy ${out.decoy.pathsAfter} paths / ${out.decoy.detourCount} detours, ` +
    `plan ${plan.map((p) => `${p.exposureAfter}%`).join(' > ')}`
);
