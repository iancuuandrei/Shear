import fs from 'node:fs';
import path from 'node:path';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import {
  analyzeFederatedSuperGraph,
  analyzeHierarchicalFederation,
  analyzeSecurityMargin,
  bisectTemporalAttackPath,
  buildFederatedSuperGraph,
  buildHierarchicalSuperGraph,
  buildSeparationPartitionCertificate,
  buildTemporalLedger,
  compareRbacChangeFromStrings,
  compileClusterGraph,
  compileMeshPolicies,
  compileMultiCloudGraph,
  computeAttackDominators,
  computeExactUnboundedReachability,
  computeRiskGrade,
  computeZeroDowntimePlanSummary,
  detectGlobalPortalIds,
  diffManifestsWithRelate,
  extractLatentGuards,
  extractShardPortalSummary,
  foldRegionSuperShard,
  formatDiffAsMarkdown,
  formatRemediationScript,
  formatRemediationYamlPlan,
  ingestGraphToRelate,
  ingestTemporalLedger,
  isExecutablePatchCommand,
  parseIdpAndGuardrails,
  parseManifests,
  parseMultiCloudTerraform,
  parseRuntimeTelemetry,
  queryHistoryTimeline,
  querySevenLayerReachability,
  queryToxicReachableCves,
  RelateAttackAnalyzer,
  RelateSpeculativeBorrowChecker,
  reviewRbacRepairFromStrings,
  runCostAwareMinimalCut,
  sequenceAnytimeRiskIntegral,
  simulateZeroDayVirtualPatch,
  solveFederatedMinimalCut,
  verifyCounterfactualAvailability,
  verifyPathWitness,
  verifyRbacReviewFromStrings,
  verifySecurityCertificate,
  verifySeparationCertificate,
  type AuditReport,
  type AvailabilityRequirement,
  type ClusterRegistryEntry,
  type CollectorSourceKind,
  type CompiledGraph,
  type GraphEdge,
  type GraphNode,
  type RbacReview,
  type RegionSuperShard,
  type RelateDriver,
  type RemediationOptimalityCertificate,
  type RuntimeTelemetrySummary,
  type ShardPortalSummary,
  type SourceInput,
  type TemporalSnapshotInput,
} from '@shear/core';
import { compileCollectedSnapshot, runMultiCloudCollection } from './collectors/orchestrator.js';
import {
  createNativeMemoryDriver,
  NativeRelateDriver,
  publishRelateStoreAtomically,
} from './driver.js';
import { runRbacRepairFromStrings, verifyRbacRepairFromStrings } from './rbacRepair.js';

export interface McpServerAuthorityOptions {
  /** Allow live remote cloud/K8s/IdP collection egress and custom TLS/proxy settings (default: false). */
  allowLiveCollect?: boolean;
  /** Allow persisting .rl stores or writing LKG shard caches to disk (default: false). */
  allowWriteExport?: boolean;
  /** Restrict disk writes (and optionally fixture roots) to these allowed root directories. */
  allowedOutputRoots?: string[];
  /** Workspace root used to confine offline replayFixturesDir reads in default read-only mode (default: process.cwd()). */
  workspaceRoot?: string;
}

function resolveCanonicalPathForContainment(targetPath: string): string {
  const abs = path.resolve(targetPath);
  try {
    return fs.realpathSync(abs);
  } catch {
    // Target does not yet exist: canonicalize the nearest existing ancestor to defeat symlink escapes
    const missingSegments: string[] = [];
    let cur = abs;
    while (true) {
      const parent = path.dirname(cur);
      missingSegments.unshift(path.basename(cur));
      if (parent === cur) {
        return abs;
      }
      cur = parent;
      try {
        const realParent = fs.realpathSync(cur);
        return path.join(realParent, ...missingSegments);
      } catch {
        // continue walking up
      }
    }
  }
}

export function isPathWithinRoot(targetPath: string, rootDir: string): boolean {
  const canonicalTarget = resolveCanonicalPathForContainment(targetPath);
  const canonicalRoot = resolveCanonicalPathForContainment(rootDir);
  const rel = path.relative(canonicalRoot, canonicalTarget);
  if (rel === '') return true;
  if (path.isAbsolute(rel)) return false;
  return rel !== '..' && !rel.startsWith(`..${path.sep}`);
}

export function validateCollectSnapshotAuthority(
  args: {
    replayFixturesDir?: string;
    cacheDir?: string;
    caBundlePath?: string;
    proxyUrl?: string;
    noProxy?: string;
    outStorePath?: string;
  },
  authority: Required<Pick<McpServerAuthorityOptions, 'allowLiveCollect' | 'allowWriteExport' | 'workspaceRoot'>> & {
    allowedOutputRoots: string[];
  }
): { allowed: true } | { allowed: false; error: string; hint: string } {
  if (!args.replayFixturesDir && !authority.allowLiveCollect) {
    return {
      allowed: false,
      error: 'Live remote collection is disabled in default read-only MCP mode.',
      hint: 'Pass replayFixturesDir inside the workspace for deterministic offline replay, or start `shear mcp --allow-live-collect` to authorize live remote egress.',
    };
  }

  if ((args.caBundlePath || args.proxyUrl || args.noProxy) && !authority.allowLiveCollect) {
    return {
      allowed: false,
      error: 'Custom TLS CA bundle or HTTP proxy overrides are disabled in default read-only MCP mode.',
      hint: 'Start `shear mcp --allow-live-collect` to authorize custom transport/egress parameters.',
    };
  }

  if (args.replayFixturesDir && !authority.allowLiveCollect) {
    const allowedReadRoots = [authority.workspaceRoot, ...authority.allowedOutputRoots];
    const withinAllowed = allowedReadRoots.some((root) => isPathWithinRoot(args.replayFixturesDir!, root));
    if (!withinAllowed) {
      return {
        allowed: false,
        error: `replayFixturesDir "${args.replayFixturesDir}" is outside the authorized workspace root.`,
        hint: `Place offline fixtures inside ${authority.workspaceRoot} or start the MCP server with --allowed-output-root / --allow-live-collect.`,
      };
    }
  }

  if ((args.outStorePath || args.cacheDir) && !authority.allowWriteExport) {
    return {
      allowed: false,
      error: 'Filesystem writes (outStorePath / cacheDir) are disabled in default read-only MCP mode.',
      hint: 'Omit outStorePath and cacheDir for zero-disk in-memory auditing, or start `shear mcp --allow-write` (optionally with --allowed-output-root <dir>).',
    };
  }

  if (authority.allowWriteExport && authority.allowedOutputRoots.length > 0) {
    for (const [label, target] of [
      ['outStorePath', args.outStorePath],
      ['cacheDir', args.cacheDir],
    ] as const) {
      if (!target) continue;
      const within = authority.allowedOutputRoots.some((root) => isPathWithinRoot(target, root));
      if (!within) {
        return {
          allowed: false,
          error: `${label} "${target}" is outside configured --allowed-output-root boundaries.`,
          hint: `Write within one of: ${authority.allowedOutputRoots.join(', ')}`,
        };
      }
    }
  }

  return { allowed: true };
}

function jsonOk(payload: unknown) {
  return {
    content: [{ type: 'text' as const, text: JSON.stringify(payload, null, 2) }],
  };
}

function jsonErr(message: string, hint?: string, extra?: Record<string, unknown>) {
  return {
    isError: true,
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify({ error: message, ...(hint ? { hint } : {}), ...(extra ?? {}) }, null, 2),
      },
    ],
  };
}

function buildCompiledGraphFromCache(
  cache: { clusterName: string; nodes: GraphNode[]; edges: GraphEdge[] },
  runtimeTelemetry?: RuntimeTelemetrySummary
): CompiledGraph {
  return {
    name: cache.clusterName,
    nodes: cache.nodes,
    edges: cache.edges,
    stats: {
      resourcesParsed: 0,
      namespaces: new Set(cache.nodes.map((n) => n.namespace)).size,
      workloads: cache.nodes.filter((n) => n.label === 'Workload').length,
      principals: cache.nodes.filter((n) => n.label === 'Principal').length,
      roles: cache.nodes.filter((n) => n.label === 'Role').length,
      secrets: cache.nodes.filter((n) => n.label === 'Secret').length,
      cloudRoles: cache.nodes.filter((n) => n.label === 'CloudRole').length,
      tierZeroCount: cache.nodes.filter((n) => n.tierZero).length,
      internetExposedCount: cache.nodes.filter((n) => n.internetExposed).length,
      parseMs: 0,
      compileMs: 0,
    },
    warnings: [],
    ...(runtimeTelemetry ? { runtimeTelemetry } : {}),
  };
}

function computeMcpRemediationVerification(
  compiledGraph: CompiledGraph,
  appliedCutIds: string[],
  optimalityCertificate?: RemediationOptimalityCertificate
): {
  residualPairs: string[];
  residualPairCount: number;
  totalEntries: number;
  totalEntryPairs: number;
  targetExposurePct: number;
  separationCertified: boolean;
  certificateValid: boolean | null;
  kernelVerified: boolean;
  kernelErrors: string[];
} {
  const exactAfter = computeExactUnboundedReachability(
    compiledGraph.nodes,
    compiledGraph.edges,
    appliedCutIds
  );
  const totalEntries = compiledGraph.nodes.filter((n) => n.isEntryPoint).length;
  const totalTierZero = compiledGraph.nodes.filter((n) => n.tierZero).length;
  const totalEntryPairs = totalEntries * totalTierZero;
  const residualPairs = [
    ...new Set(exactAfter.witnesses.map((w) => `${w.entryId}=>${w.targetId}`)),
  ].sort();
  const residualEntryIds = new Set(
    exactAfter.reachedEntryIds ?? exactAfter.witnesses.map((w) => w.entryId)
  );
  const targetExposurePct =
    totalEntries > 0 ? Number(((residualEntryIds.size / totalEntries) * 100).toFixed(1)) : 0;

  let separationCertified = false;
  let certificateValid: boolean | null = null;
  const kernelErrors: string[] = [...(exactAfter.invalidGraphErrors ?? [])];

  if (optimalityCertificate) {
    const certRes = verifySecurityCertificate(compiledGraph, optimalityCertificate);
    certificateValid = certRes.valid;
    separationCertified = certRes.separationValid;
    kernelErrors.push(...certRes.errors);
  } else {
    const sepCert = buildSeparationPartitionCertificate(compiledGraph, appliedCutIds, 'active');
    const sepRes = verifySeparationCertificate(compiledGraph, appliedCutIds, sepCert);
    separationCertified = sepRes.valid;
    if (exactAfter.reachablePairs === 0) {
      kernelErrors.push(...sepRes.errors);
    }
  }

  let witnessesValid = true;
  if (exactAfter.witnesses.length > 0) {
    const nodeById = new Map(compiledGraph.nodes.map((n) => [n.id, n]));
    const edgeById = new Map(compiledGraph.edges.map((e) => [e.id, e]));
    const appliedSet = new Set(appliedCutIds);
    for (const w of exactAfter.witnesses) {
      const wRes = verifyPathWitness(compiledGraph, w, 'active', { nodeById, edgeById });
      if (!wRes.valid || wRes.actualCutIds.some((cid) => appliedSet.has(cid))) {
        witnessesValid = false;
        kernelErrors.push(...wRes.errors);
        break;
      }
    }
  }

  const graphIntegrityValid = (exactAfter.invalidGraphErrors?.length ?? 0) === 0;
  const kernelVerified =
    graphIntegrityValid &&
    (certificateValid !== null
      ? certificateValid
      : exactAfter.reachablePairs === 0
        ? separationCertified
        : witnessesValid);

  return {
    residualPairs,
    residualPairCount: exactAfter.reachablePairs,
    totalEntries,
    totalEntryPairs,
    targetExposurePct,
    separationCertified,
    certificateValid,
    kernelVerified,
    kernelErrors,
  };
}

export async function createShearMcpServer(
  storePath?: string,
  authorityOptions: McpServerAuthorityOptions = {}
): Promise<{ server: McpServer; close: () => Promise<void> }> {
  const authority = {
    allowLiveCollect: Boolean(authorityOptions.allowLiveCollect),
    allowWriteExport: Boolean(authorityOptions.allowWriteExport),
    allowedOutputRoots: (authorityOptions.allowedOutputRoots ?? []).map((r) => path.resolve(r)),
    workspaceRoot: path.resolve(authorityOptions.workspaceRoot ?? process.cwd()),
  };
  let analyzer: RelateAttackAnalyzer | null = null;
  let storeDriver: NativeRelateDriver | null = null;
  let cachedNamespaces: string[] = [];

  if (storePath) {
    storeDriver = new NativeRelateDriver(storePath, { readOnly: true });
    analyzer = new RelateAttackAnalyzer(storeDriver);
    const cache = await analyzer.loadCache();
    cachedNamespaces = [
      ...new Set(cache.nodes.map((n) => n.namespace).filter((ns) => ns && ns !== 'cluster' && ns !== 'external')),
    ].sort();
  }

  const requireStore = (): RelateAttackAnalyzer => {
    if (!analyzer) {
      throw new Error(
        'No .rl store loaded in this MCP session. Restart with `shear mcp <store.rl>` or use stateless tools (`audit_inline_yaml`, `check_manifest_diff`, `generate_remediation_plan`, `audit_cve_reachability`, `simulate_zero_day_virtual_patch`, `audit_cicd_supply_chain`, `speculative_admit_check`, `federate_clusters`, `cost_aware_remediation_plan`, `audit_idp_sso_graph`, `collect_live_snapshot`).'
      );
    }
    return analyzer;
  };

  const requireStoreDriver = (): { analyzer: RelateAttackAnalyzer; driver: NativeRelateDriver } => {
    if (!analyzer || !storeDriver) {
      requireStore();
    }
    return { analyzer: analyzer!, driver: storeDriver! };
  };

  const server = new McpServer({
    name: 'shear-relate',
    version: '1.0.0',
  });

  // 1. cluster_summary
  server.tool(
    'cluster_summary',
    'Get Risk Grade (A-F), Tier Zero exposure percentage, toxic combination counts, top choke points, and Relate query latency from the loaded .rl store.',
    {},
    async () => {
      try {
        const a = requireStore();
        const report = await a.runAudit({ computeMinimalCut: false, maxChokeCandidates: 25 });
        const riskGrade = computeRiskGrade(report);
        const topCut = report.chokePoints[0]?.cutId ?? null;
        return jsonOk({
          clusterName: report.clusterName,
          riskGrade,
          summary: report.summary,
          availableNamespaces: cachedNamespaces,
          topChokePoints: report.chokePoints.slice(0, 5),
          nextSuggestedAction: topCut
            ? `Call explain_choke_point({ cutId: "${topCut}" }) or generate_remediation_plan({}) to reach 0% Tier Zero exposure.`
            : 'Cluster has 0% Tier Zero exposure.',
          totalRelateMs: report.totalRelateMs,
        });
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 2. find_attack_paths
  server.tool(
    'find_attack_paths',
    'Find shortest multi-hop privilege escalation paths to Tier Zero (cluster-admin, node-root, cloud-admin, cluster-secrets) using Relate reverse-anchored O(V+E) shortestPath BFS.',
    {
      target: z.string().optional().describe('Optional Tier Zero target filter, e.g. cluster-admin, cloud-admin, node-root'),
      namespace: z.string().optional().describe('Optional entry namespace filter'),
      toxicOnly: z.boolean().optional().describe('Only return internet-exposed toxic combinations'),
      cutIds: z.array(z.string()).optional().describe('Optional list of cutIds to simulate as remediated'),
      limit: z.number().int().min(1).max(100).optional(),
    },
    async ({ target, namespace, toxicOnly, cutIds, limit }) => {
      try {
        const a = requireStore();
        const report = await a.runAudit({
          cutIds: cutIds ?? [],
          computeMinimalCut: false,
          maxChokeCandidates: 0,
        });
        let paths = report.paths;
        if (target) {
          const t = target.toLowerCase();
          paths = paths.filter((p) => p.targetName.toLowerCase().includes(t));
        }
        if (namespace) {
          paths = paths.filter((p) => p.entryNamespace === namespace);
        }
        if (toxicOnly) {
          paths = paths.filter((p) => p.isToxicCombination);
        }
        const sliced = paths.slice(0, limit ?? 20).map((p) => ({
          id: p.id,
          severity: p.severity,
          isToxicCombination: p.isToxicCombination,
          hops: p.hops,
          chain: p.nodes.map((n) => `${n.kind}/${n.namespace}/${n.name}`),
          steps: p.steps.map((s) => ({
            kind: s.kind,
            technique: s.technique,
            mitreId: s.mitreId,
            cutId: s.cutId,
            reason: s.reason,
            source: `${s.sourceFile}:${s.sourceLine}`,
          })),
        }));

        return jsonOk({
          totalMatching: paths.length,
          relateQueryMs: report.totalRelateMs,
          paths: sliced,
        });
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 3. analyze_choke_points
  server.tool(
    'analyze_choke_points',
    'Compute BloodHound-style empirical choke points and the Safe-CELF minimal-cut remediation plan to reach 0% Tier Zero exposure, verified via Relate MVCC rollback.',
    {
      cutIds: z.array(z.string()).optional().describe('Already-applied cutIds'),
    },
    async ({ cutIds }) => {
      try {
        const a = requireStore();
        const report = await a.runAudit({
          cutIds: cutIds ?? [],
          computeMinimalCut: true,
        });
        return jsonOk({
          riskGrade: computeRiskGrade(report),
          summary: report.summary,
          chokePoints: report.chokePoints.slice(0, 10),
          minimalCutPlan: report.minimalCutPlan,
          totalRelateMs: report.totalRelateMs,
        });
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 4. simulate_remediation
  server.tool(
    'simulate_remediation',
    'Counterfactually simulate applying one or more remediation cutIds in Relate MVCC rollback to verify exact paths collapsed AND reveal any surviving fallback detour routes.',
    {
      cutIds: z.array(z.string()).min(1).describe('cutIds to disable in the Relate MVCC What-If simulation'),
    },
    async ({ cutIds }) => {
      try {
        const a = requireStore();
        const before = await a.runAudit({ cutIds: [], computeMinimalCut: false, maxChokeCandidates: 0 });
        const after = await a.runAudit({ cutIds, computeMinimalCut: false, maxChokeCandidates: 5 });
        const beforeById = new Map(before.paths.map((p) => [p.id, p]));
        const fallbackDetoursRevealed = after.paths
          .filter((ap) => {
            const bp = beforeById.get(ap.id);
            return bp && bp.nodeIds.join('>') !== ap.nodeIds.join('>');
          })
          .slice(0, 10)
          .map((ap) => {
            const bp = beforeById.get(ap.id)!;
            return {
              pathId: ap.id,
              beforeHops: bp.hops,
              afterHops: ap.hops,
              hopDelta: ap.hops - bp.hops,
              afterChain: ap.nodes.map((n) => `${n.kind}/${n.name}`).join(' -> '),
              companionCutId: ap.steps.find((s) => s.remediable && !cutIds.includes(s.cutId))?.cutId ?? null,
            };
          });

        return jsonOk({
          cutIdsSimulated: cutIds,
          before: {
            totalAttackPaths: before.summary.totalAttackPaths,
            toxicCombinations: before.summary.toxicCombinations,
            tierZeroExposurePct: before.summary.tierZeroExposurePct,
          },
          after: {
            totalAttackPaths: after.summary.totalAttackPaths,
            toxicCombinations: after.summary.toxicCombinations,
            tierZeroExposurePct: after.summary.tierZeroExposurePct,
          },
          pathsEliminated: before.summary.totalAttackPaths - after.summary.totalAttackPaths,
          fallbackDetoursRevealed,
          survivingFallbackPaths: after.paths.slice(0, 10).map((p) => ({
            hops: p.hops,
            chain: p.nodes.map((n) => `${n.kind}/${n.name}`).join(' -> '),
            nextRecommendedCut: p.steps.find((s) => s.remediable)?.cutId ?? null,
          })),
          relateQueryMs: after.totalRelateMs,
        });
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 5. explain_choke_point (NEW!)
  server.tool(
    'explain_choke_point',
    'Explain one remediation cutId in full detail: eliminated paths, rerouted fallback detours with before/after chains, MITRE ATT&CK context, and recommended companion cutId.',
    {
      cutId: z.string().min(1).describe('Remediation cutId to inspect'),
      existingCutIds: z.array(z.string()).optional().describe('Already-applied cutIds'),
    },
    async ({ cutId, existingCutIds }) => {
      try {
        const a = requireStore();
        const exp = await a.explainChokePoint(cutId, existingCutIds ?? []);
        return jsonOk({
          cutId: exp.cutId,
          title: exp.title,
          summary: exp.summary,
          severity: exp.severity,
          remediationKind: exp.remediationKind,
          isAutomatedPatch: exp.isAutomatedPatch,
          patch: exp.patch,
          source: `${exp.sourceFile}:${exp.sourceLine}`,
          resourceRef: exp.resourceRef,
          edgeCount: exp.edgeCount,
          mitreContext: exp.mitreContext,
          impact: exp.impact,
          eliminatedPaths: exp.eliminatedPaths.slice(0, 25).map((p) => ({
            id: p.id,
            severity: p.severity,
            isToxicCombination: p.isToxicCombination,
            hops: p.hops,
            chain: p.nodes.map((n) => `${n.kind}/${n.name}`).join(' -> '),
          })),
          fallbackDetours: exp.fallbackDetours.slice(0, 20),
          recommendedCompanionCutId: exp.recommendedCompanionCutId,
          relateQueryMs: exp.relateQueryMs,
        });
      } catch (err) {
        return jsonErr(
          err instanceof Error ? err.message : String(err),
          'Call analyze_choke_points or cluster_summary to list valid cutIds.'
        );
      }
    }
  );

  // 6. generate_remediation_plan (NEW! Works both with .rl store AND stateless inlineYaml!)
  server.tool(
    'generate_remediation_plan',
    'Generate an ordered minimal-cut remediation plan with safe dry-run-by-default bash script or YAML plan plus offline & live verification commands. Works on loaded .rl store OR stateless inlineYaml.',
    {
      cutIds: z.array(z.string()).optional().describe('Already-applied cutIds'),
      inlineYaml: z.string().optional().describe('Optional raw K8s YAML/JSON to audit statelessly without a .rl store'),
      format: z.enum(['structured', 'shell', 'yaml']).optional().describe('Output format preference (default: structured)'),
    },
    async ({ cutIds, inlineYaml, format }) => {
      try {
        let report: AuditReport;
        let compiledGraph: CompiledGraph;
        if (inlineYaml) {
          const compiled = compileClusterGraph('inline-cluster', [
            { filename: 'inline.yaml', content: inlineYaml },
          ]);
          compiledGraph = compiled;
          const drv = await createNativeMemoryDriver();
          try {
            await ingestGraphToRelate(drv, compiled, { includeFulltext: false, slim: true });
            const tempAnalyzer = new RelateAttackAnalyzer(drv, compiled);
            report = await tempAnalyzer.runAudit({ cutIds: cutIds ?? [], computeMinimalCut: true });
          } finally {
            await drv.close();
          }
        } else {
          const a = requireStore();
          const cache = await a.loadCache();
          compiledGraph = buildCompiledGraphFromCache(cache);
          report = await a.runAudit({ cutIds: cutIds ?? [], computeMinimalCut: true });
        }

        const enrichedSteps = report.minimalCutPlan.map((st) => ({
          ...st,
          automated: isExecutablePatchCommand(st.patch),
        }));
        const appliedCutIds = [
          ...new Set([...(cutIds ?? []), ...enrichedSteps.map((st) => st.cutId)]),
        ];
        const verification = computeMcpRemediationVerification(
          compiledGraph,
          appliedCutIds,
          report.optimalityCertificate
        );
        const unremediablePairIds = [
          ...new Set([
            ...(report.planFeasibility?.unremediablePairIds ?? []),
            ...verification.residualPairs,
          ]),
        ];
        const planFeasibility = report.planFeasibility ?? {
          feasible: verification.residualPairCount === 0,
          zeroResidualAchieved: verification.residualPairCount === 0,
          residualReachablePairs: verification.residualPairCount,
          unremediablePairIds,
          stopReason:
            report.paths.length === 0 && verification.residualPairCount === 0
              ? ('zero-exposure' as const)
              : verification.residualPairCount === 0
                ? ('remediated' as const)
                : ('partial-unremediable' as const),
        };
        const allCuts = enrichedSteps.map((st) => st.cutId).join(',');
        return jsonOk({
          clusterName: report.clusterName,
          riskGrade: computeRiskGrade(report),
          beforeExposurePct: report.summary.tierZeroExposurePct,
          targetExposurePct: verification.targetExposurePct,
          residualPairs: verification.residualPairs,
          totalEntryPairs: verification.totalEntryPairs,
          unremediablePairIds,
          planFeasibility,
          kernelVerified: verification.kernelVerified,
          separationCertified: verification.separationCertified,
          totalSteps: enrichedSteps.length,
          automatedSteps: enrichedSteps.filter((s) => s.automated).length,
          manualSteps: enrichedSteps.filter((s) => !s.automated).length,
          steps: enrichedSteps,
          ...(format === 'yaml'
            ? { yamlPlan: formatRemediationYamlPlan(report) }
            : { shellScript: formatRemediationScript(report, { storePath: storePath ?? 'cluster.rl' }) }),
          verificationCommands: {
            counterfactualCheck: `kubecut audit ${storePath ?? 'cluster.rl'} --cut ${allCuts}`,
            liveRescan:
              'kubectl get ns,sa,pod,deploy,ds,sts,cronjob,svc,ing,netpol,secret,role,rolebinding,clusterrole,clusterrolebinding -A -o json | kubecut scan - --audit --fail-on-toxic',
          },
        });
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 7. audit_inline_yaml (NEW! Zero-.rl stateless agent audit for K8s YAML + AWS IAM JSON!)
  server.tool(
    'audit_inline_yaml',
    'Audit raw Kubernetes YAML, kubectl JSON, or AWS IAM JSON directly in an ephemeral Relate engine without pre-building a .rl store. Supports single yaml string or multi-file arrays (e.g., K8s + AWS IAM together).',
    {
      yaml: z.string().optional().describe('Multi-doc Kubernetes YAML, kubectl JSON, or AWS IAM JSON'),
      files: z
        .array(z.object({ filename: z.string(), content: z.string() }))
        .optional()
        .describe('Optional array of named files to combine in one graph (e.g., K8s YAML + AWS IAM JSON)'),
      clusterName: z.string().optional(),
      cutIds: z.array(z.string()).optional(),
      includeRemediationScript: z.boolean().optional(),
      pathLimit: z.number().int().min(1).max(50).optional(),
    },
    async ({ yaml, files, clusterName, cutIds, includeRemediationScript, pathLimit }) => {
      try {
        const inputs: SourceInput[] = [];
        if (yaml && yaml.trim()) inputs.push({ filename: 'inline.yaml', content: yaml });
        if (files && files.length > 0) inputs.push(...files);
        if (inputs.length === 0) {
          return jsonErr('Provide either `yaml` or non-empty `files` array.');
        }

        const compiled = compileClusterGraph(clusterName ?? 'inline-audit', inputs);
        const drv = await createNativeMemoryDriver();
        try {
          const { ingestMs } = await ingestGraphToRelate(drv, compiled, {
            includeFulltext: false,
            slim: true,
          });
          const tempAnalyzer = new RelateAttackAnalyzer(drv, compiled);
          const report = await tempAnalyzer.runAudit({
            cutIds: cutIds ?? [],
            computeMinimalCut: true,
          });
          return jsonOk({
            clusterName: report.clusterName,
            riskGrade: computeRiskGrade(report),
            summary: report.summary,
            warnings: compiled.warnings,
            timings: {
              parseMs: compiled.stats.parseMs,
              compileMs: compiled.stats.compileMs,
              ingestMs,
              relateMs: report.totalRelateMs,
            },
            paths: report.paths.slice(0, pathLimit ?? 15).map((p) => ({
              id: p.id,
              severity: p.severity,
              isToxicCombination: p.isToxicCombination,
              hops: p.hops,
              chain: p.nodes.map((n) => `${n.kind}/${n.name}`).join(' -> '),
              topCutId: p.steps.find((s) => s.remediable)?.cutId ?? null,
            })),
            chokePoints: report.chokePoints.slice(0, 10),
            minimalCutPlan: report.minimalCutPlan,
            ...(includeRemediationScript
              ? { remediationScript: formatRemediationScript(report) }
              : {}),
          });
        } finally {
          await drv.close();
        }
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 8. blast_radius
  server.tool(
    'blast_radius',
    'Compute the full blast radius if a specific Workload, ServiceAccount, User, Node, or CloudRole is compromised.',
    {
      asset: z.string().describe('Asset id (e.g. wl:edge/deployment/edge-gateway) or name (e.g. edge-gateway, ci-runner-sa)'),
      cutIds: z.array(z.string()).optional(),
    },
    async ({ asset, cutIds }) => {
      try {
        const a = requireStore();
        const report = await a.analyzeBlastRadius(asset, cutIds ?? []);
        return jsonOk({
          source: report.sourceNode,
          reachableCount: report.reachableCount,
          tierZeroReachable: report.tierZeroReachable.map((n) => n.name),
          reachableSecrets: report.reachableSecrets.map((n) => `${n.namespace}/${n.name}`),
          reachableCloudRoles: report.reachableCloudRoles.map((n) => n.name),
          reachableWorkloads: report.reachableWorkloads.map((n) => `${n.namespace}/${n.name}`),
          relateQueryMs: report.telemetry.elapsedMs,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (analyzer && msg.includes('Asset not found')) {
          try {
            const suggestions = (await analyzer.searchAssets(asset)).results.slice(0, 5);
            return jsonErr(msg, 'Try one of the closest matching assets from full-text search.', {
              suggestions,
            });
          } catch {
            // fall through
          }
        }
        return jsonErr(msg);
      }
    }
  );

  // 9. search_assets
  server.tool(
    'search_assets',
    'Full-text search across cluster nodes using Relate native FULLTEXT INDEX SEARCH.',
    {
      term: z.string().min(1).describe('Search keyword (e.g. checkout, irsa, fluent-bit, exec)'),
    },
    async ({ term }) => {
      try {
        const a = requireStore();
        const res = await a.searchAssets(term);
        return jsonOk(res);
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 10. check_manifest_diff
  server.tool(
    'check_manifest_diff',
    'Compare base Kubernetes/IAM YAML against a proposed PR manifest in two isolated Relate graphs and block newly introduced multi-hop escalation paths.',
    {
      baseYaml: z.string().describe('Baseline cluster YAML/JSON'),
      headYaml: z.string().describe('Proposed PR cluster YAML/JSON'),
    },
    async ({ baseYaml, headYaml }) => {
      try {
        const diff = await diffManifestsWithRelate(
          createNativeMemoryDriver,
          [{ filename: 'base.yaml', content: baseYaml }],
          [{ filename: 'head.yaml', content: headYaml }]
        );
        return jsonOk({
          verdict: diff.verdict,
          riskDeltaPct: diff.riskDeltaPct,
          baseSummary: diff.baseSummary,
          headSummary: diff.headSummary,
          persistingPaths: diff.persistingPaths,
          introducedPaths: diff.introducedPaths.map((p) => ({
            id: p.id,
            severity: p.severity,
            isToxicCombination: p.isToxicCombination,
            hops: p.hops,
            chain: p.nodes.map((n) => `${n.kind}/${n.name}`).join(' -> '),
            topRemediableCutId: p.steps.find((s) => s.remediable)?.cutId ?? null,
          })),
          resolvedPaths: diff.resolvedPaths.map((p) => ({
            id: p.id,
            hops: p.hops,
            chain: p.nodes.map((n) => `${n.kind}/${n.name}`).join(' -> '),
          })),
          topNewChokePoints: diff.topNewChokePoints,
          markdownSummary: formatDiffAsMarkdown(diff),
        });
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 11. run_cypher
  server.tool(
    'run_cypher',
    'Run a read-only Cypher 25 query directly against the embedded Relate .rl graph store.',
    {
      cypher: z.string().min(1).describe('Cypher query to execute'),
    },
    async ({ cypher }) => {
      try {
        const a = requireStore();
        const res = await a.runRawCypher(cypher);
        return jsonOk({
          columns: res.columns,
          rowCount: res.rows.length,
          elapsedMs: res.elapsedMs,
          rows: res.rows.slice(0, 100),
        });
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 12. audit_cve_reachability (v2 Dual-Layer Plane-B SBOM/CVE -> Plane-A Tier Zero)
  server.tool(
    'audit_cve_reachability',
    'Query CVE-to-Tier-Zero attack-graph reachability joining Plane-B SBOM/CVE inventory (:Image -> :Package -> :CVE) to Plane-A :ATTACK escalation paths, reporting raw vs actionable alert reduction. Works on a loaded .rl store OR statelessly via k8sYaml + sbomJson.',
    {
      k8sYaml: z.string().optional().describe('Optional raw K8s/IAM YAML for stateless audit without a .rl store'),
      sbomJson: z.string().optional().describe('Optional CycloneDX/SPDX/Trivy/Grype JSON for stateless audit'),
      vexJson: z.string().optional().describe('Optional OpenVEX JSON overlay'),
      epssCsv: z.string().optional().describe('Optional FIRST EPSS CSV overlay'),
      exposureModel: z.enum(['cve-gated', 'assumed-breach']).optional(),
      minEpss: z.number().min(0).max(1).optional().describe('Minimum EPSS probability threshold (default: 0.1)'),
      minCvss: z.number().min(0).max(10).optional().describe('Minimum CVSS score threshold (default: 7.0)'),
      limit: z.number().int().min(1).max(200).optional(),
    },
    async ({ k8sYaml, sbomJson, vexJson, epssCsv, exposureModel, minEpss, minCvss, limit }) => {
      try {
        if (k8sYaml || sbomJson) {
          const inputs: SourceInput[] = [];
          if (k8sYaml?.trim()) inputs.push({ filename: 'cluster.yaml', content: k8sYaml });
          if (sbomJson?.trim()) inputs.push({ filename: 'sbom.json', content: sbomJson });
          if (vexJson?.trim()) inputs.push({ filename: 'vex.json', content: vexJson });
          if (epssCsv?.trim()) inputs.push({ filename: 'epss.csv', content: epssCsv });
          const compiled = compileClusterGraph('inline-cve-audit', inputs, { exposureModel });
          const drv = await createNativeMemoryDriver();
          try {
            await ingestGraphToRelate(drv, compiled, {
              includeFulltext: false,
              slim: true,
              includeSbom: true,
            });
            const report = await queryToxicReachableCves(drv, { minEpss, minCvss, limit });
            return jsonOk(report);
          } finally {
            await drv.close();
          }
        }

        const { driver } = requireStoreDriver();
        const report = await queryToxicReachableCves(driver, { minEpss, minCvss, limit });
        return jsonOk(report);
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 13. simulate_zero_day_virtual_patch (v2 MVCC Rollback Zero-Day Virtual Patching)
  server.tool(
    'simulate_zero_day_virtual_patch',
    'Simulate an unpatched zero-day CVE (patchAvailable=false) inside a rollback-only Relate MVCC speculative transaction and synthesize minimal-cost compensating virtual patches (NetworkPolicy, WAF/Ingress, Seccomp/MAC) without mutating the .rl store.',
    {
      cveId: z.string().optional().describe('Zero-day CVE identifier (e.g. CVE-2025-1974)'),
      purlPrefix: z.string().optional().describe('Package URL prefix to match in Plane-B SBOM (e.g. pkg:golang/k8s.io/ingress-nginx)'),
      pkgName: z.string().optional().describe('Package or workload name substring to match'),
      exploitClass: z
        .enum(['RCE', 'CONTAINER_ESCAPE', 'K8S_CLUSTER_NET_RCE'])
        .optional()
        .describe('Zero-day exploit class (default: RCE)'),
      virtualPatchOnly: z.boolean().optional().describe('Restrict solver to virtual patches only (default: true)'),
      workloadIds: z.array(z.string()).optional().describe('Explicit target workload asset IDs'),
      costOverrides: z.record(z.string(), z.number()).optional().describe('Optional cutId -> cost overrides'),
      inlineYaml: z.string().optional().describe('Optional stateless K8s/IAM YAML'),
      sbomJson: z.string().optional().describe('Optional stateless SBOM JSON paired with inlineYaml'),
    },
    async ({
      cveId,
      purlPrefix,
      pkgName,
      exploitClass,
      virtualPatchOnly,
      workloadIds,
      costOverrides,
      inlineYaml,
      sbomJson,
    }) => {
      try {
        const query = {
          cveId,
          purlPrefix,
          pkgName,
          exploitClass: exploitClass ?? ('RCE' as const),
          virtualPatchOnly: virtualPatchOnly ?? true,
          workloadIds,
          costOverrides,
        };

        if (inlineYaml) {
          const inputs: SourceInput[] = [{ filename: 'cluster.yaml', content: inlineYaml }];
          if (sbomJson?.trim()) inputs.push({ filename: 'sbom.json', content: sbomJson });
          const compiled = compileClusterGraph('inline-zero-day', inputs);
          const drv = await createNativeMemoryDriver();
          try {
            await ingestGraphToRelate(drv, compiled, {
              includeFulltext: false,
              slim: true,
              includeSbom: Boolean(sbomJson?.trim()),
            });
            const nodeCache = new Map<string, GraphNode>(compiled.nodes.map((n) => [n.id, n]));
            const edgeCache = new Map<string, GraphEdge>(compiled.edges.map((e) => [e.id, e]));
            const report = await simulateZeroDayVirtualPatch(drv, nodeCache, edgeCache, query);
            return jsonOk(report);
          } finally {
            await drv.close();
          }
        }

        const { analyzer: a, driver } = requireStoreDriver();
        const { nodeCache, edgeCache } = await a.getCacheMaps();
        const report = await simulateZeroDayVirtualPatch(driver, nodeCache, edgeCache, query);
        return jsonOk(report);
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 14. audit_cicd_supply_chain (v2 CI/CD + GitOps + Cloud OIDC Supply Chain)
  server.tool(
    'audit_cicd_supply_chain',
    'Audit GitHub Actions / GitLab CI workflows, Argo CD / Flux GitOps controllers, and Cloud OIDC/IAM trust policies in an ephemeral Relate graph to detect PR-to-Tier-Zero and GitOps-to-cluster-admin escalation paths plus minimal-cut fixes.',
    {
      files: z
        .array(z.object({ filename: z.string(), content: z.string() }))
        .optional()
        .describe('Named repository/manifest files (e.g. .github/workflows/ci.yml, iam-trust.json, argocd-app.yaml)'),
      workflowYaml: z.string().optional().describe('Shorthand GitHub Actions workflow YAML'),
      iamJson: z.string().optional().describe('Shorthand AWS/Cloud IAM JSON trust policy'),
      k8sYaml: z.string().optional().describe('Shorthand Kubernetes / Argo CD / Flux manifests YAML'),
      repoName: z.string().optional().describe('Canonical owner/repo name for OIDC sub matching'),
      cutIds: z.array(z.string()).optional(),
      objective: z.enum(['triage', 'min-cost', 'unweighted']).optional(),
      pathLimit: z.number().int().min(1).max(50).optional(),
    },
    async ({ files, workflowYaml, iamJson, k8sYaml, repoName, cutIds, objective, pathLimit }) => {
      try {
        const inputs: SourceInput[] = [];
        if (files && files.length > 0) inputs.push(...files);
        if (workflowYaml?.trim()) inputs.push({ filename: '.github/workflows/ci.yml', content: workflowYaml });
        if (iamJson?.trim()) inputs.push({ filename: 'iam-trust.json', content: iamJson });
        if (k8sYaml?.trim()) inputs.push({ filename: 'cluster.yaml', content: k8sYaml });
        if (inputs.length === 0) {
          return jsonErr('Provide `files` or at least one of `workflowYaml`, `iamJson`, or `k8sYaml`.');
        }

        const compiled = compileClusterGraph('cicd-supply-chain', inputs, { repoName });
        const drv = await createNativeMemoryDriver();
        try {
          const { ingestMs } = await ingestGraphToRelate(drv, compiled, {
            includeFulltext: false,
            slim: true,
          });
          const tempAnalyzer = new RelateAttackAnalyzer(drv, compiled);
          const report = await tempAnalyzer.runAudit({
            cutIds: cutIds ?? [],
            computeMinimalCut: true,
            objective,
          });
          return jsonOk({
            clusterName: report.clusterName,
            riskGrade: computeRiskGrade(report),
            summary: report.summary,
            warnings: compiled.warnings,
            timings: {
              parseMs: compiled.stats.parseMs,
              compileMs: compiled.stats.compileMs,
              ingestMs,
              relateMs: report.totalRelateMs,
            },
            paths: report.paths.slice(0, pathLimit ?? 20).map((p) => ({
              id: p.id,
              severity: p.severity,
              isToxicCombination: p.isToxicCombination,
              hops: p.hops,
              chain: p.nodes.map((n) => `${n.kind}/${n.name}`).join(' -> '),
              topCutId: p.steps.find((s) => s.remediable)?.cutId ?? null,
            })),
            chokePoints: report.chokePoints.slice(0, 10),
            minimalCutPlan: report.minimalCutPlan,
          });
        } finally {
          await drv.close();
        }
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 15. speculative_admit_check (v2 Sub-10ms MVCC Admission / PR Borrow-Checker)
  server.tool(
    'speculative_admit_check',
    'Run the Speculative MVCC Admission Borrow-Checker on a proposed Kubernetes/IAM manifest change, rolling back atomically via Relate MVCC and returning PASS/FAIL, newly introduced Tier-Zero paths, and an immediate lowest-cost remediation patch.',
    {
      proposedYaml: z.string().min(1).describe('Proposed manifest YAML/JSON to test'),
      baselineYaml: z
        .string()
        .optional()
        .describe('Optional baseline cluster YAML/JSON when running statelessly without a .rl store'),
      deletedKeys: z
        .array(z.string())
        .optional()
        .describe('Optional resource keys deleted by this change (e.g. NetworkPolicy/prod/deny-all)'),
      timeoutMs: z.number().int().min(5).max(5000).optional().describe('Statement timeout in ms (default: 50)'),
    },
    async ({ proposedYaml, baselineYaml, deletedKeys, timeoutMs }) => {
      try {
        const formatVerdict = (v: Awaited<ReturnType<RelateSpeculativeBorrowChecker['checkManifests']>>) => ({
          verdict: v.verdict,
          introducedToxicCount: v.introducedToxicCount,
          shortCircuited: v.shortCircuited,
          baselineComplete: v.baselineComplete ?? true,
          ...(v.incompleteReason ? { incompleteReason: v.incompleteReason } : {}),
          statementTimeoutHit: v.statementTimeoutHit,
          elapsedMs: v.elapsedMs,
          suggestedImmediateFix: v.suggestedImmediateFix,
          introducedPaths: v.introducedPaths.slice(0, 20).map((p) => ({
            id: p.id,
            severity: p.severity,
            isToxicCombination: p.isToxicCombination,
            hops: p.hops,
            chain: p.nodes.map((n) => `${n.kind}/${n.name}`).join(' -> '),
            topCutId: p.steps.find((s) => s.remediable)?.cutId ?? null,
          })),
        });

        if (baselineYaml) {
          const baseInputs: SourceInput[] = [{ filename: 'baseline.yaml', content: baselineYaml }];
          const compiled = compileClusterGraph('borrow-baseline', baseInputs);
          const drv = await createNativeMemoryDriver();
          try {
            await ingestGraphToRelate(drv, compiled, { includeFulltext: false, slim: true });
            const checker = new RelateSpeculativeBorrowChecker(drv, compiled, baseInputs, { timeoutMs });
            const verdict = await checker.checkManifests(
              [{ filename: 'proposed.yaml', content: proposedYaml }],
              { deletedKeys, timeoutMs }
            );
            return jsonOk(formatVerdict(verdict));
          } finally {
            await drv.close();
          }
        }

        const { analyzer: a, driver } = requireStoreDriver();
        const cache = await a.loadCache();
        const hydratedBaseline: CompiledGraph = {
          name: cache.clusterName,
          nodes: cache.nodes,
          edges: cache.edges,
          stats: {
            resourcesParsed: 0,
            namespaces: 0,
            workloads: 0,
            principals: 0,
            roles: 0,
            secrets: 0,
            cloudRoles: 0,
            tierZeroCount: 0,
            internetExposedCount: 0,
            parseMs: 0,
            compileMs: 0,
          },
          warnings: [],
        };
        const checker = new RelateSpeculativeBorrowChecker(driver, hydratedBaseline, undefined, { timeoutMs });
        const verdict = await checker.checkManifests(
          [{ filename: 'proposed.yaml', content: proposedYaml }],
          { deletedKeys, timeoutMs }
        );
        return jsonOk(formatVerdict(verdict));
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 16. federate_clusters (v2 Federated .rl Portal Super-Graph)
  server.tool(
    'federate_clusters',
    'Compress multiple cluster .rl shards or inline cluster manifests into boundary Portal Summaries (CloudRole ARNs, OCI registries, GitOps repos, DataAssets) and analyze cross-cluster Tier-Zero attack paths and global choke points in a federated Relate super-graph.',
    {
      shardPaths: z.array(z.string()).optional().describe('Paths to .rl cluster shards on disk'),
      clusters: z
        .array(z.object({ shardId: z.string(), yaml: z.string() }))
        .optional()
        .describe('Optional stateless inline clusters for zero-disk multi-cluster federation'),
      globalIamYaml: z
        .string()
        .optional()
        .describe('Optional cross-account Cloud IAM YAML/JSON for GLOBAL_TRUST edges'),
      cutIds: z.array(z.string()).optional(),
      includeIntraShardPaths: z.boolean().optional(),
    },
    async ({ shardPaths, clusters, globalIamYaml, cutIds, includeIntraShardPaths }) => {
      const openedDrivers: RelateDriver[] = [];
      try {
        const summaries: ShardPortalSummary[] = [];
        const shardDrivers = new Map<string, RelateDriver>();
        const shardGraphs = new Map<string, CompiledGraph>();

        for (const sp of shardPaths ?? []) {
          const abs = path.resolve(sp);
          const shardId = path.basename(abs, path.extname(abs));
          const drv = new NativeRelateDriver(abs, { readOnly: true });
          openedDrivers.push(drv);
          const summary = await extractShardPortalSummary(drv, shardId, abs);
          summaries.push(summary);
          shardDrivers.set(shardId, drv);
        }

        for (const cl of clusters ?? []) {
          const compiled = compileClusterGraph(cl.shardId, [{ filename: `${cl.shardId}.yaml`, content: cl.yaml }]);
          const drv = await createNativeMemoryDriver();
          openedDrivers.push(drv);
          await ingestGraphToRelate(drv, compiled, { includeFulltext: false, slim: true });
          const summary = await extractShardPortalSummary(drv, cl.shardId, ':memory:', {
            preloadedGraph: compiled,
          });
          summaries.push(summary);
          shardDrivers.set(cl.shardId, drv);
          shardGraphs.set(cl.shardId, compiled);
        }

        if (summaries.length === 0) {
          return jsonErr('Provide `shardPaths` (paths to .rl shards) and/or `clusters` (inline cluster manifests).');
        }

        const globalEdges: GraphEdge[] = [];
        if (globalIamYaml?.trim()) {
          const gCompiled = compileClusterGraph('global-iam', [
            { filename: 'global-iam.yaml', content: globalIamYaml },
          ]);
          for (const e of gCompiled.edges) {
            if (
              e.kind === 'CLOUD_IAM_ASSUME_ROLE' ||
              e.kind === 'CLOUD_IAM_ESCALATE' ||
              e.kind === 'CLOUD_ADMIN_TAKEOVER' ||
              e.kind === 'GLOBAL_TRUST'
            ) {
              globalEdges.push(e);
            }
          }
        }

        const superGraph = buildFederatedSuperGraph(summaries, globalEdges);
        const superDrv = await createNativeMemoryDriver();
        openedDrivers.push(superDrv);
        await ingestGraphToRelate(superDrv, superGraph, { includeFulltext: false, slim: true });

        const report = await analyzeFederatedSuperGraph(superDrv, superGraph, {
          shardDrivers,
          shardGraphs,
          cutIds: cutIds ?? [],
          includeIntraShardPaths,
        });
        return jsonOk(report);
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      } finally {
        for (const drv of openedDrivers) {
          try {
            await drv.close();
          } catch {
            // ignore close error
          }
        }
      }
    }
  );

  // 17. cost_aware_remediation_plan (v2 Dual-Objective Cost-Aware Minimal-Cut)
  server.tool(
    'cost_aware_remediation_plan',
    'Compute a Cost-Aware Cross-Plane Minimal-Cut remediation plan separating immediate low-friction virtual patches (`triage`) from inclusion-minimal permanent structural cuts (`min-cost`) via Dinic min-cut guidance and Relate MVCC verification.',
    {
      objective: z
        .enum(['triage', 'min-cost', 'unweighted'])
        .optional()
        .describe('Solver objective (default: triage)'),
      virtualPatchOnly: z.boolean().optional().describe('Restrict cuts to fast virtual patches only'),
      cutIds: z.array(z.string()).optional().describe('Already-applied cutIds'),
      costOverrides: z.record(z.string(), z.number()).optional().describe('Optional cutId -> cost overrides'),
      inlineYaml: z.string().optional().describe('Optional stateless K8s/IAM YAML'),
    },
    async ({ objective, virtualPatchOnly, cutIds, costOverrides, inlineYaml }) => {
      try {
        if (inlineYaml) {
          const compiled = compileClusterGraph('inline-cost-plan', [
            { filename: 'inline.yaml', content: inlineYaml },
          ]);
          const drv = await createNativeMemoryDriver();
          try {
            await ingestGraphToRelate(drv, compiled, { includeFulltext: false, slim: true });
            const tempAnalyzer = new RelateAttackAnalyzer(drv, compiled);
            const { nodeCache, edgeCache, cutFromMap } = await tempAnalyzer.getCacheMaps();
            const result = await runCostAwareMinimalCut(drv, nodeCache, edgeCache, cutFromMap, null, {
              objective: objective ?? 'triage',
              virtualPatchOnly,
              cutIds: cutIds ?? [],
              costOverrides,
            });
            return jsonOk(result);
          } finally {
            await drv.close();
          }
        }

        const { analyzer: a, driver } = requireStoreDriver();
        const { nodeCache, edgeCache, cutFromMap } = await a.getCacheMaps();
        const result = await runCostAwareMinimalCut(driver, nodeCache, edgeCache, cutFromMap, null, {
          objective: objective ?? 'triage',
          virtualPatchOnly,
          cutIds: cutIds ?? [],
          costOverrides,
        });
        return jsonOk(result);
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 18. temporal_history (v3 Bitemporal Attack-Graph Ledger Timeline)
  server.tool(
    'temporal_history',
    'Inspect chronological commit-level Tier-Zero exposure, toxic combinations, Security Margin (M*), and regression commits from a temporal .rl ledger OR stateless inline commit snapshots.',
    {
      ledgerPath: z.string().optional().describe('Optional path to a temporal .rl ledger file on disk'),
      commits: z
        .array(
          z.object({
            seq: z.number().int(),
            sha: z.string(),
            author: z.string(),
            timestamp: z.string(),
            message: z.string(),
            yaml: z.string(),
          })
        )
        .optional()
        .describe('Optional stateless commit snapshots to compile into an ephemeral temporal ledger'),
    },
    async ({ ledgerPath, commits }) => {
      try {
        if (commits && commits.length > 0) {
          const snaps: TemporalSnapshotInput[] = commits.map((c) => ({
            seq: c.seq,
            sha: c.sha,
            author: c.author,
            timestamp: c.timestamp,
            message: c.message,
            inputs: [{ filename: `commit-${c.seq}.yaml`, content: c.yaml }],
          }));
          const ledger = buildTemporalLedger(snaps, { clusterName: 'inline-temporal' });
          const drv = await createNativeMemoryDriver();
          try {
            await ingestTemporalLedger(drv, ledger, { includeFulltext: false });
            return jsonOk(await queryHistoryTimeline(drv));
          } finally {
            await drv.close();
          }
        }
        if (ledgerPath) {
          const drv = new NativeRelateDriver(path.resolve(ledgerPath), { readOnly: true });
          try {
            return jsonOk(await queryHistoryTimeline(drv));
          } finally {
            await drv.close();
          }
        }
        const { driver } = requireStoreDriver();
        return jsonOk(await queryHistoryTimeline(driver));
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 19. temporal_bisect (v3 Witness-Birth Jump / O(log T) Bisect & Surgical Revert)
  server.tool(
    'temporal_bisect',
    'Pinpoint the exact regression commit SHA, earlier defense-in-depth precursor decay commits (M*=2->1->0), and an MVCC-verified Minimal Surgical Revert preserving benign collateral files.',
    {
      ledgerPath: z.string().optional().describe('Optional path to a temporal .rl ledger file on disk'),
      mode: z.enum(['exposure', 'path', 'margin']).optional(),
      entryId: z.string().optional(),
      targetId: z.string().optional(),
      preferFirstIntroduction: z.boolean().optional(),
      computeSurgicalRevert: z.boolean().optional(),
      allowPrecursorRevert: z.boolean().optional(),
      commits: z
        .array(
          z.object({
            seq: z.number().int(),
            sha: z.string(),
            author: z.string(),
            timestamp: z.string(),
            message: z.string(),
            yaml: z.string(),
          })
        )
        .optional(),
    },
    async ({
      ledgerPath,
      mode,
      entryId,
      targetId,
      preferFirstIntroduction,
      computeSurgicalRevert,
      allowPrecursorRevert,
      commits,
    }) => {
      try {
        const opts = {
          mode,
          entryId,
          targetId,
          preferFirstIntroduction,
          computeSurgicalRevert,
          allowPrecursorRevert,
        };
        if (commits && commits.length > 0) {
          const snaps: TemporalSnapshotInput[] = commits.map((c) => ({
            seq: c.seq,
            sha: c.sha,
            author: c.author,
            timestamp: c.timestamp,
            message: c.message,
            inputs: [{ filename: `commit-${c.seq}.yaml`, content: c.yaml }],
          }));
          const ledger = buildTemporalLedger(snaps, { clusterName: 'inline-temporal' });
          const drv = await createNativeMemoryDriver();
          try {
            await ingestTemporalLedger(drv, ledger, { includeFulltext: false });
            return jsonOk(await bisectTemporalAttackPath(drv, opts));
          } finally {
            await drv.close();
          }
        }
        if (ledgerPath) {
          const drv = new NativeRelateDriver(path.resolve(ledgerPath), { readOnly: true });
          try {
            return jsonOk(await bisectTemporalAttackPath(drv, opts));
          } finally {
            await drv.close();
          }
        }
        const { driver } = requireStoreDriver();
        return jsonOk(await bisectTemporalAttackPath(driver, opts));
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 20. audit_mesh_l7_policies (v3 Istio + Cilium L7 Service Mesh Policy Evaluator)
  server.tool(
    'audit_mesh_l7_policies',
    'Evaluate Istio PeerAuthentication/AuthorizationPolicy/Gateway/VirtualService and Cilium CiliumNetworkPolicy/CCNP L3/L4/L7 enforcement, hidden VirtualService exposure, PERMISSIVE bypasses, and L7 virtual patches.',
    {
      yaml: z.string().min(1).describe('Kubernetes + Istio + Cilium YAML manifests'),
      hubbleJsonl: z.string().optional().describe('Optional Cilium Hubble JSONL flows to synthesize zero-downtime L7 allowlists'),
    },
    async ({ yaml, hubbleJsonl }) => {
      try {
        const inputs: SourceInput[] = [{ filename: 'mesh.yaml', content: yaml }];
        const parsed = parseManifests(inputs);
        const telemetry = hubbleJsonl?.trim()
          ? parseRuntimeTelemetry([{ filename: 'hubble.jsonl', content: hubbleJsonl }])
          : undefined;
        const compiled = compileClusterGraph('mesh-audit', inputs, { runtimeTelemetry: telemetry });
        const meshRes = compileMeshPolicies(compiled, parsed.documents, telemetry);
        return jsonOk({
          postures: compiled.meshPostures ?? meshRes.postures,
          warnings: compiled.warnings,
          meshEdges: compiled.edges
            .filter((e) => e.layer === 'mesh')
            .map((e) => ({
              id: e.id,
              kind: e.kind,
              from: e.from,
              to: e.to,
              cutId: e.cutId,
              remediationTitle: e.remediationTitle,
              remediationPatch: e.remediationPatch,
            })),
        });
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 21. zero_downtime_remediation_plan (v3 Hubble/Tetragon/Falco Traffic-Safe Minimal Cut)
  server.tool(
    'zero_downtime_remediation_plan',
    'Compute a Zero-Downtime Traffic-Safe minimal-cut remediation plan fusing Cilium Hubble RPS, Tetragon SA-token/process observations, and Falco active-incident alerts to reach 0% Tier Zero while preserving live production RPS.',
    {
      inlineYaml: z.string().optional().describe('Optional K8s/IAM/Mesh YAML (omit to use loaded .rl store)'),
      hubbleJsonl: z.string().optional().describe('Cilium Hubble flow JSONL'),
      tetragonJsonl: z.string().optional().describe('Cilium Tetragon exec/kprobe JSONL'),
      falcoJsonl: z.string().optional().describe('CNCF Falco JSONL alerts'),
      windowSeconds: z.number().positive().optional(),
      maxDisruptedRps: z.number().min(0).optional().describe('Hard live-RPS disruption SLA (0 = strictly zero-downtime)'),
      zeroDowntime: z.boolean().optional().describe('Require zero-downtime counterfactual availability verification'),
      strictZeroDisruption: z
        .boolean()
        .optional()
        .describe('Enforce strict zero-disruption verification rejecting UNVERIFIED/DISRUPTIVE cuts (defaults true when maxDisruptedRps is omitted or 0)'),
      anytimeSequence: z.boolean().optional().describe('Order cuts to minimize cumulative Risk-Exposure Hours'),
    },
    async ({
      inlineYaml,
      hubbleJsonl,
      tetragonJsonl,
      falcoJsonl,
      windowSeconds,
      maxDisruptedRps,
      zeroDowntime,
      strictZeroDisruption,
      anytimeSequence,
    }) => {
      try {
        const telInputs: SourceInput[] = [];
        if (hubbleJsonl?.trim()) telInputs.push({ filename: 'hubble.jsonl', content: hubbleJsonl });
        if (tetragonJsonl?.trim()) telInputs.push({ filename: 'tetragon.jsonl', content: tetragonJsonl });
        if (falcoJsonl?.trim()) telInputs.push({ filename: 'falco.jsonl', content: falcoJsonl });

        const effectiveStrictZero =
          strictZeroDisruption ??
          (zeroDowntime === true || maxDisruptedRps === undefined || maxDisruptedRps === 0);
        const effectiveMaxRps =
          maxDisruptedRps !== undefined
            ? maxDisruptedRps
            : effectiveStrictZero || zeroDowntime
              ? 0
              : undefined;
        const availabilityRequirement: AvailabilityRequirement = {
          maxDisruptedRps: effectiveMaxRps ?? 0,
          strictZeroDisruption: effectiveStrictZero,
        };

        if (inlineYaml) {
          const compiled = compileClusterGraph('zero-downtime', [{ filename: 'cluster.yaml', content: inlineYaml }]);
          const wlHints = compiled.nodes
            .filter((n) => n.label === 'Workload')
            .map((n) => ({ id: n.id, namespace: n.namespace, name: n.name, kind: n.kind }));
          const telemetry =
            telInputs.length > 0
              ? parseRuntimeTelemetry(telInputs, { windowSeconds, workloads: wlHints })
              : undefined;
          if (telemetry) {
            compiled.runtimeTelemetry = telemetry;
          }
          const drv = await createNativeMemoryDriver();
          try {
            await ingestGraphToRelate(drv, compiled, { includeFulltext: false, slim: true });
            const tempAnalyzer = new RelateAttackAnalyzer(drv, compiled);
            const baselineAudit = await tempAnalyzer.runAudit({
              computeMinimalCut: false,
              maxChokeCandidates: 0,
            });
            const { nodeCache, edgeCache, cutFromMap } = await tempAnalyzer.getCacheMaps();
            const plan = await runCostAwareMinimalCut(drv, nodeCache, edgeCache, cutFromMap, null, {
              objective: 'triage',
              runtimeTelemetry: telemetry,
              maxDisruptedRps: effectiveMaxRps,
              strictZeroDisruption: effectiveStrictZero,
              availabilityRequirement,
              sequenceObjective: anytimeSequence ? 'anytime-risk-integral' : 'default',
            });
            const selectedCutIds = plan.steps.map((s) => s.cutId);
            const verification = computeMcpRemediationVerification(compiled, selectedCutIds);
            const unremediablePairIds = [
              ...new Set([...plan.unremediablePairIds, ...verification.residualPairs]),
            ];
            const availabilityVerification = verifyCounterfactualAvailability(
              compiled,
              selectedCutIds,
              telemetry,
              {
                maxDisruptedRps: effectiveMaxRps,
                strictZeroDisruption: effectiveStrictZero,
                availabilityRequirement,
              }
            );
            const zeroDowntimeSummary = computeZeroDowntimePlanSummary(
              plan.steps,
              compiled.edges,
              telemetry,
              unremediablePairIds,
              baselineAudit.paths,
              {
                graph: compiled,
                meshPostures: compiled.meshPostures,
                availabilityVerification,
                strictZeroDisruption: effectiveStrictZero,
                maxDisruptedRps: effectiveMaxRps,
              }
            );
            return jsonOk({
              plan,
              availabilityRequirement,
              availabilityVerification,
              zeroDowntimeSummary,
              residualPairs: verification.residualPairs,
              totalEntryPairs: verification.totalEntryPairs,
              targetExposurePct: verification.targetExposurePct,
              unremediablePairIds,
              kernelVerified: verification.kernelVerified,
              separationCertified: verification.separationCertified,
            });
          } finally {
            await drv.close();
          }
        }

        const { analyzer: a, driver } = requireStoreDriver();
        const cache = await a.loadCache();
        const wlHints = cache.nodes
          .filter((n) => n.label === 'Workload')
          .map((n) => ({ id: n.id, namespace: n.namespace, name: n.name, kind: n.kind }));
        const telemetry =
          telInputs.length > 0
            ? parseRuntimeTelemetry(telInputs, { windowSeconds, workloads: wlHints })
            : undefined;
        const compiledSnap = buildCompiledGraphFromCache(cache, telemetry);
        const baselineAudit = await a.runAudit({
          computeMinimalCut: false,
          maxChokeCandidates: 0,
        });
        const { nodeCache, edgeCache, cutFromMap } = await a.getCacheMaps();
        const plan = await runCostAwareMinimalCut(driver, nodeCache, edgeCache, cutFromMap, null, {
          objective: 'triage',
          runtimeTelemetry: telemetry,
          maxDisruptedRps: effectiveMaxRps,
          strictZeroDisruption: effectiveStrictZero,
          availabilityRequirement,
          sequenceObjective: anytimeSequence ? 'anytime-risk-integral' : 'default',
        });
        const selectedCutIds = plan.steps.map((s) => s.cutId);
        const verification = computeMcpRemediationVerification(compiledSnap, selectedCutIds);
        const unremediablePairIds = [
          ...new Set([...plan.unremediablePairIds, ...verification.residualPairs]),
        ];
        const availabilityVerification = verifyCounterfactualAvailability(
          compiledSnap,
          selectedCutIds,
          telemetry,
          {
            maxDisruptedRps: effectiveMaxRps,
            strictZeroDisruption: effectiveStrictZero,
            availabilityRequirement,
          }
        );
        const zeroDowntimeSummary = computeZeroDowntimePlanSummary(
          plan.steps,
          compiledSnap.edges,
          telemetry,
          unremediablePairIds,
          baselineAudit.paths,
          {
            graph: compiledSnap,
            meshPostures: compiledSnap.meshPostures,
            availabilityVerification,
            strictZeroDisruption: effectiveStrictZero,
            maxDisruptedRps: effectiveMaxRps,
          }
        );
        return jsonOk({
          plan,
          availabilityRequirement,
          availabilityVerification,
          zeroDowntimeSummary,
          residualPairs: verification.residualPairs,
          totalEntryPairs: verification.totalEntryPairs,
          targetExposurePct: verification.targetExposurePct,
          unremediablePairIds,
          kernelVerified: verification.kernelVerified,
          separationCertified: verification.separationCertified,
        });
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 22. analyze_resilience_margin (v3 Lengauer-Tarjan Dominators, Security Margin M*, Anytime Integral)
  server.tool(
    'analyze_resilience_margin',
    'Compute Lengauer-Tarjan certified 0-detour Dominator bridges, Security Margin (M*=0/1/2+) with 1-Edge Latent Fragility hotspots, and Anytime Risk-Integral optimal remediation sequencing.',
    {
      inlineYaml: z.string().optional().describe('Optional K8s/IAM YAML (omit to analyze loaded .rl store)'),
    },
    async ({ inlineYaml }) => {
      try {
        if (inlineYaml) {
          const inputs: SourceInput[] = [{ filename: 'cluster.yaml', content: inlineYaml }];
          const parsed = parseManifests(inputs);
          const compiled = compileClusterGraph('resilience-inline', inputs);
          const drv = await createNativeMemoryDriver();
          try {
            await ingestGraphToRelate(drv, compiled, { includeFulltext: false, slim: true });
            const tempAnalyzer = new RelateAttackAnalyzer(drv, compiled);
            const audit = await tempAnalyzer.runAudit({ computeMinimalCut: true, objective: 'triage' });
            const dominators = computeAttackDominators(compiled.nodes, compiled.edges, audit.paths);
            const guards = extractLatentGuards(compiled, parsed.documents);
            const securityMargin = analyzeSecurityMargin(compiled, audit.paths, guards);
            const anytimeSequence = sequenceAnytimeRiskIntegral(
              audit.minimalCutPlan,
              Math.max(audit.summary.totalAttackPaths, 1)
            );
            return jsonOk({
              clusterName: compiled.name,
              riskGrade: computeRiskGrade(audit),
              securityMargin,
              dominators: {
                certifiedBridgesCount: dominators.certifiedBridges.length,
                dominatedCutIdsCount: dominators.dominatedCutIds.length,
                certifiedBridges: dominators.certifiedBridges.slice(0, 15),
                elapsedMs: dominators.elapsedMs,
              },
              anytimeSequence,
            });
          } finally {
            await drv.close();
          }
        }

        const { analyzer: a } = requireStoreDriver();
        const cache = await a.loadCache();
        const audit = await a.runAudit({ computeMinimalCut: true, objective: 'triage' });
        const compiledSnap: CompiledGraph = {
          name: cache.clusterName,
          nodes: cache.nodes,
          edges: cache.edges,
          stats: {
            resourcesParsed: 0,
            namespaces: 0,
            workloads: cache.nodes.filter((n) => n.label === 'Workload').length,
            principals: cache.nodes.filter((n) => n.label === 'Principal').length,
            roles: cache.nodes.filter((n) => n.label === 'Role').length,
            secrets: cache.nodes.filter((n) => n.label === 'Secret').length,
            cloudRoles: cache.nodes.filter((n) => n.label === 'CloudRole').length,
            tierZeroCount: cache.nodes.filter((n) => n.tierZero).length,
            internetExposedCount: cache.nodes.filter((n) => n.internetExposed).length,
            parseMs: 0,
            compileMs: 0,
          },
          warnings: [],
        };
        const dominators = computeAttackDominators(cache.nodes, cache.edges, audit.paths);
        const guards = extractLatentGuards(compiledSnap);
        const securityMargin = analyzeSecurityMargin(compiledSnap, audit.paths, guards);
        const anytimeSequence = sequenceAnytimeRiskIntegral(
          audit.minimalCutPlan,
          Math.max(audit.summary.totalAttackPaths, 1)
        );
        return jsonOk({
          clusterName: cache.clusterName,
          riskGrade: computeRiskGrade(audit),
          securityMargin,
          dominators: {
            certifiedBridgesCount: dominators.certifiedBridges.length,
            dominatedCutIdsCount: dominators.dominatedCutIds.length,
            certifiedBridges: dominators.certifiedBridges.slice(0, 15),
            elapsedMs: dominators.elapsedMs,
          },
          anytimeSequence,
        });
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 23. audit_callgraph_reachability (7-Layer Function-Level AST, SCIP, govulncheck & Runtime Reachability)
  server.tool(
    'audit_callgraph_reachability',
    'Execute 7-Layer Function-Level Call-Graph CVE Reachability across JS/TS, Python, Go, Java, and Rust — fusing static AST, SCIP compiler indexes (JSON/base64 protobuf), Go govulncheck -json SSA traces, and runtime symbol traces with fail-safe coverage soundness and auto-OpenVEX.',
    {
      k8sYaml: z.string().min(1).describe('Kubernetes/IAM YAML manifests'),
      sbomJson: z.string().min(1).describe('CycloneDX/SPDX/Trivy/Grype SBOM/scan JSON'),
      sourceFiles: z
        .array(z.object({ filename: z.string(), content: z.string() }))
        .optional()
        .describe('Application source files (*.ts, *.js, *.py, *.go, *.java, *.rs)'),
      scipIndex: z
        .string()
        .optional()
        .describe('Optional SCIP compiler index (SCIP JSON or base64:<protobuf> from index.scip)'),
      govulncheckJson: z
        .string()
        .optional()
        .describe('Optional Go govulncheck -json NDJSON SSA reachability output'),
      runtimeTraceJson: z
        .string()
        .optional()
        .describe('Optional runtime symbol/coverage/eBPF trace JSON (V8, Python coverage.py, JVM, eBPF)'),
      minEpss: z.number().min(0).max(1).optional(),
      minCvss: z.number().min(0).max(10).optional(),
    },
    async ({ k8sYaml, sbomJson, sourceFiles, scipIndex, govulncheckJson, runtimeTraceJson, minEpss, minCvss }) => {
      try {
        const inputs: SourceInput[] = [
          { filename: 'cluster.yaml', content: k8sYaml },
          { filename: 'sbom.json', content: sbomJson },
        ];
        if (scipIndex) {
          inputs.push({
            filename: scipIndex.trim().startsWith('{') ? 'index.scip.json' : 'index.scip',
            content: scipIndex,
          });
        }
        if (govulncheckJson) {
          inputs.push({ filename: 'govulncheck.json', content: govulncheckJson });
        }
        if (runtimeTraceJson) {
          inputs.push({ filename: 'runtime-trace.json', content: runtimeTraceJson });
        }
        const compiled = compileClusterGraph('callgraph-mcp', inputs, { sourceFiles: sourceFiles ?? [] });
        const drv = await createNativeMemoryDriver();
        try {
          await ingestGraphToRelate(drv, compiled, {
            includeFulltext: false,
            slim: false,
            includeSbom: Boolean(compiled.sbomGraph && compiled.sbomGraph.nodes.length > 0),
            includeCallGraph: Boolean(compiled.callGraph && compiled.callGraph.nodes.length > 0),
          });
          const report = await querySevenLayerReachability(drv, {
            minEpss: minEpss ?? 0,
            minCvss: minCvss ?? 7.0,
            callGraphSummary: compiled.callGraph,
          });
          return jsonOk({
            report,
            evidenceSourcesUsed: compiled.callGraph?.evidenceSourcesUsed ?? [],
            coverageByWorkload: compiled.callGraph?.coverageByWorkload ?? {},
            dynamicBarriers: compiled.callGraph?.dynamicBarriers ?? [],
            vexSuppressionsBlockedByCoverage: compiled.callGraph?.vexSuppressionsBlockedByCoverage ?? 0,
            autoVexAssertions: compiled.callGraph?.autoVexAssertions ?? [],
          });
        } finally {
          await drv.close();
        }
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 24. audit_multicloud_iac (Pure-TS HCL2 + Terraform Plan JSON / .tfstate v4 AWS + GCP/GKE + Azure/AKS + Cross-Cloud WIF + tz:cloud-data)
  server.tool(
    'audit_multicloud_iac',
    'Parse and audit multi-cloud Terraform HCL2 (.tf/.tfvars), resolved Terraform Plan JSON (terraform show -json), or terraform.tfstate v4 + optional Kubernetes & GitHub Actions manifests across AWS, GCP/GKE/WIF, Azure/AKS/Entra FIC, AWS SCPs, GCP Deny, AWS SSO Permission Sets, and Cloud Data Crown Jewels (tz:cloud-data).',
    {
      files: z
        .array(z.object({ filename: z.string(), content: z.string() }))
        .min(1)
        .describe('Named Terraform (.tf/.tfvars), Plan JSON / .tfstate, Kubernetes (.yaml), and/or GitHub Actions files'),
      cutIds: z.array(z.string()).optional(),
    },
    async ({ files, cutIds }) => {
      try {
        const compiled = compileClusterGraph('multicloud-iac', files);
        const drv = await createNativeMemoryDriver();
        try {
          await ingestGraphToRelate(drv, compiled, { includeFulltext: false, slim: true });
          const tempAnalyzer = new RelateAttackAnalyzer(drv, compiled);
          const report = await tempAnalyzer.runAudit({
            cutIds: cutIds ?? [],
            computeMinimalCut: true,
            objective: 'triage',
          });
          return jsonOk({
            riskGrade: computeRiskGrade(report),
            summary: report.summary,
            idpGuardrailSummary: compiled.idpGuardrailSummary ?? null,
            paths: report.paths.slice(0, 20).map((p) => ({
              id: p.id,
              severity: p.severity,
              hops: p.hops,
              chain: p.nodes.map((n) => `${n.kind}/${n.name}`).join(' -> '),
            })),
            minimalCutPlan: report.minimalCutPlan,
          });
        } finally {
          await drv.close();
        }
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 25. federate_global_min_cut (v3 2-Level Hierarchical Federation & Bitmask Global Minimal-Cut)
  server.tool(
    'federate_global_min_cut',
    'Fold multi-region Kubernetes/Cloud cluster shards into a 2-Level Hierarchical Tropical-Semiring Super-Graph and solve the exact ClusterBitmask Global Minimal-Cut verified via Relate MVCC.',
    {
      clusters: z
        .array(
          z.object({
            shardId: z.string(),
            regionId: z.string().optional(),
            yaml: z.string(),
          })
        )
        .optional()
        .describe('Inline cluster manifests to federate'),
      shardPaths: z
        .array(z.object({ path: z.string(), regionId: z.string().optional() }))
        .optional()
        .describe('On-disk .rl shard paths to federate'),
      globalIamYaml: z.string().optional(),
    },
    async ({ clusters, shardPaths, globalIamYaml }) => {
      const openedDrivers: RelateDriver[] = [];
      try {
        const byRegion = new Map<string, ShardPortalSummary[]>();
        const registry: ClusterRegistryEntry[] = [];
        let bitIdx = 0;

        for (const sp of shardPaths ?? []) {
          const abs = path.resolve(sp.path);
          const shardId = path.basename(abs, '.rl');
          const regionId = sp.regionId ?? 'region-default';
          const drv = new NativeRelateDriver(abs, { readOnly: true });
          openedDrivers.push(drv);
          const summary = await extractShardPortalSummary(drv, shardId, abs);
          registry.push({
            clusterBitIndex: bitIdx++,
            shardId,
            regionId,
            effectiveNodes: summary.effectiveNodes,
            effectiveEdges: summary.effectiveEdges,
          });
          const list = byRegion.get(regionId) ?? [];
          list.push(summary);
          byRegion.set(regionId, list);
        }

        for (const cl of clusters ?? []) {
          const regionId = cl.regionId ?? 'region-default';
          const compiled = compileClusterGraph(cl.shardId, [{ filename: `${cl.shardId}.yaml`, content: cl.yaml }]);
          const drv = await createNativeMemoryDriver();
          openedDrivers.push(drv);
          await ingestGraphToRelate(drv, compiled, { includeFulltext: false, slim: true });
          const summary = await extractShardPortalSummary(drv, cl.shardId, ':memory:', {
            preloadedGraph: compiled,
          });
          registry.push({
            clusterBitIndex: bitIdx++,
            shardId: cl.shardId,
            regionId,
            effectiveNodes: summary.effectiveNodes,
            effectiveEdges: summary.effectiveEdges,
          });
          const list = byRegion.get(regionId) ?? [];
          list.push(summary);
          byRegion.set(regionId, list);
        }

        if (registry.length === 0) {
          return jsonErr('Provide `clusters` and/or `shardPaths` to federate.');
        }

        const globalEdges: GraphEdge[] = [];
        if (globalIamYaml?.trim()) {
          const gCompiled = compileClusterGraph('global-iam', [
            { filename: 'global-iam.yaml', content: globalIamYaml },
          ]);
          for (const e of gCompiled.edges) {
            if (e.layer === 'cloud' || e.layer === 'supply-chain') {
              globalEdges.push({ ...e, kind: 'GLOBAL_TRUST', layer: 'federation' });
            }
          }
        }

        const globalPortalIds = detectGlobalPortalIds(byRegion, globalEdges);
        const regionShards: RegionSuperShard[] = [];
        for (const [regionId, rShards] of byRegion.entries()) {
          regionShards.push(foldRegionSuperShard(regionId, rShards, [], globalPortalIds, registry));
        }

        const superGraph = buildHierarchicalSuperGraph(regionShards, globalEdges, [], registry);
        const superDrv = await createNativeMemoryDriver();
        openedDrivers.push(superDrv);
        await ingestGraphToRelate(superDrv, superGraph, { includeFulltext: false, slim: true });

        const report = await analyzeHierarchicalFederation(superDrv, superGraph, registry);
        report.minimalCutPlan = await solveFederatedMinimalCut(superDrv, superGraph, registry, {
          allowPortalVertexCuts: true,
        });
        return jsonOk(report);
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      } finally {
        for (const drv of openedDrivers) {
          try {
            await drv.close();
          } catch {
            // ignore
          }
        }
      }
    }
  );

  // 26. audit_idp_sso_graph (stateless Enterprise IdP/SSO + AWS SCP/Permission Boundary + GCP Deny audit)
  server.tool(
    'audit_idp_sso_graph',
    'Audit Okta / Microsoft Entra ID SSO, Conditional Access, PIM, AWS Organization SCPs, IAM Permission Boundaries, and GCP IAM Deny Policies alongside K8s/Cloud manifests, computing live Tier-Zero paths, zero-false-positive guardrail suppressions, and exact Security Margin M*.',
    {
      clusterName: z.string().optional().describe('Optional estate name (default: idp-sso-audit)'),
      inputs: z
        .array(
          z.object({
            filename: z.string().describe('Logical filename, e.g. okta-idp.json, aws-guardrails.json, cluster.yaml, iam.tf'),
            content: z.string().describe('Raw JSON, YAML, or Terraform HCL2 content'),
          })
        )
        .min(1)
        .describe('Inline IdP, Cloud Guardrail, Terraform, and/or K8s manifest files'),
    },
    async ({ clusterName, inputs }) => {
      const memDriver = await createNativeMemoryDriver();
      try {
        const parsedPreview = parseIdpAndGuardrails(inputs as SourceInput[]);
        const compiled = compileClusterGraph(clusterName ?? 'idp-sso-audit', inputs as SourceInput[]);
        await ingestGraphToRelate(memDriver, compiled, { includeFulltext: false, slim: true });
        const analyzerLocal = new RelateAttackAnalyzer(memDriver, compiled);
        const audit = await analyzerLocal.runAudit({ computeMinimalCut: true, objective: 'triage' });
        const securityMargin = analyzeSecurityMargin(compiled, audit.paths);
        return jsonOk({
          clusterName: audit.clusterName,
          riskGrade: computeRiskGrade(audit),
          parsedInventory: {
            idpUsers: parsedPreview.idp.users.length,
            idpGroups: parsedPreview.idp.groups.length,
            idpApps: parsedPreview.idp.apps.length,
            conditionalAccessPolicies: parsedPreview.idp.conditionalAccessPolicies.length,
            awsScps: parsedPreview.guardrails.awsScps.length,
            awsPermissionBoundaries: parsedPreview.guardrails.awsPermissionBoundaries.length,
            gcpDenyPolicies: parsedPreview.guardrails.gcpDenyPolicies.length,
          },
          idpGuardrailSummary: compiled.idpGuardrailSummary ?? null,
          securityMargin,
          summary: audit.summary,
          paths: audit.paths.slice(0, 25),
          minimalCutPlan: audit.minimalCutPlan,
          totalRelateMs: audit.totalRelateMs,
        });
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      } finally {
        await memDriver.close();
      }
    }
  );

  // 27. collect_live_snapshot (read-only live multi-cloud/K8s/GitHub/Okta collector + optional offline replay & audit)
  server.tool(
    'collect_live_snapshot',
    'Run Shear read-only multi-cloud & IdP collectors across Kubernetes, AWS (multi-account + SCP/Permission Boundaries), GCP (Asset Inventory + Deny), Azure (Resource Graph + Entra ID/PIM/CA), GitHub Org, and Okta — live or deterministically from --replay-fixtures with LKG cache resilience.',
    {
      clusterName: z.string().optional().describe('Estate name for compiled graph (default: live-collected-estate)'),
      providers: z
        .array(z.enum(['k8s', 'aws', 'gcp', 'azure', 'github', 'okta']))
        .optional()
        .describe('Providers to collect; omit to auto-detect from replayFixturesDir'),
      replayFixturesDir: z
        .string()
        .optional()
        .describe('Optional path to offline recorded fixtures directory (0 network calls)'),
      cacheDir: z
        .string()
        .optional()
        .describe('Optional Last-Known-Good (LKG) shard cache directory for partial-failure resilience'),
      caBundlePath: z.string().optional().describe('Optional enterprise CA bundle PEM path for custom TLS roots'),
      proxyUrl: z.string().optional().describe('Optional HTTP/HTTPS enterprise proxy URL'),
      noProxy: z.string().optional().describe('Optional comma-separated NO_PROXY host/domain/CIDR bypass list'),
      outStorePath: z
        .string()
        .optional()
        .describe('Optional .rl output path to persist the collected Relate store'),
      runAudit: z.boolean().optional().describe('Run full Tier-Zero attack-path + M* audit after collection (default: true)'),
    },
    async ({ clusterName, providers, replayFixturesDir, cacheDir, caBundlePath, proxyUrl, noProxy, outStorePath, runAudit }) => {
      try {
        const authCheck = validateCollectSnapshotAuthority(
          {
            replayFixturesDir,
            cacheDir,
            caBundlePath,
            proxyUrl,
            noProxy,
            outStorePath,
          },
          authority
        );
        if (!authCheck.allowed) {
          return jsonErr(authCheck.error, authCheck.hint, {
            authorityProfile: {
              allowLiveCollect: authority.allowLiveCollect,
              allowWriteExport: authority.allowWriteExport,
            },
          });
        }

        const { inputs, report: collection } = await runMultiCloudCollection({
          providers: providers as CollectorSourceKind[] | undefined,
          replayDir: replayFixturesDir ? path.resolve(replayFixturesDir) : undefined,
          cacheDir: cacheDir ? path.resolve(cacheDir) : undefined,
          transportOptions:
            caBundlePath || proxyUrl || noProxy
              ? { caBundlePath, proxyUrl, noProxy }
              : undefined,
        });

        if (inputs.length === 0) {
          return jsonErr('Collection produced 0 manifests.', 'Check credentials or pass replayFixturesDir.', {
            collection,
          });
        }

        const compiled = compileCollectedSnapshot(clusterName ?? 'live-collected-estate', inputs, collection);
        const shouldAudit = runAudit !== false;
        let auditSummary = null;
        let securityMargin = null;
        let riskGrade = null;
        let minimalCutPlan = null;
        let savedStorePath: string | null = null;

        const runIngestAndAudit = async (driver: RelateDriver): Promise<void> => {
          await ingestGraphToRelate(driver, compiled, {
            includeFulltext: Boolean(outStorePath),
            slim: !outStorePath,
          });
          if (shouldAudit) {
            const analyzerLocal = new RelateAttackAnalyzer(driver, compiled);
            const audit = await analyzerLocal.runAudit({ computeMinimalCut: true, objective: 'triage' });
            auditSummary = audit.summary;
            riskGrade = computeRiskGrade(audit);
            minimalCutPlan = audit.minimalCutPlan;
            securityMargin = analyzeSecurityMargin(compiled, audit.paths);
          }
        };

        if (outStorePath) {
          const absOut = path.resolve(outStorePath);
          await publishRelateStoreAtomically(absOut, runIngestAndAudit, { tag: 'mcp-collect-tmp' });
          savedStorePath = absOut;
        } else {
          const memDriver = await createNativeMemoryDriver();
          try {
            await runIngestAndAudit(memDriver);
          } finally {
            await memDriver.close();
          }
        }

        return jsonOk({
          collection,
          savedStorePath,
          idpGuardrailSummary: compiled.idpGuardrailSummary ?? null,
          riskGrade,
          securityMargin,
          summary: auditSummary,
          minimalCutPlan,
        });
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 28. rbac_repair (Certified minimum-cost protected Kubernetes RBAC repair, 100% in-memory)
  server.tool(
    'rbac_repair',
    'Compute a certified minimum-cost protected Kubernetes RBAC repair on inline YAML (supporting both supplied-namespaced-rbac and full mixed-manifest supplied-kubernetes-rbac with ClusterRole/ClusterRoleBinding, subresources, nonResourceURLs, remove-rule-resource, and data-driven preserveOtherSupportedAccess). Runs 100% in memory with zero disk writes.',
    {
      yaml: z.string().min(1).describe('Multi-document Kubernetes YAML manifest stream'),
      contract: z
        .union([z.string().min(1), z.record(z.unknown())])
        .describe('Protected RBAC repair contract as JSON string or object'),
      timeBudgetMs: z
        .number()
        .int()
        .min(0)
        .optional()
        .describe('Optional solver time budget in milliseconds'),
    },
    async ({ yaml, contract, timeBudgetMs }) => {
      try {
        const contractStr = typeof contract === 'string' ? contract : JSON.stringify(contract);
        const bundle = runRbacRepairFromStrings(yaml, contractStr, { timeBudgetMs });
        return jsonOk({
          format: bundle.format,
          scope: bundle.scope,
          status: bundle.plan.status,
          hasCandidate: bundle.patchedSource !== null,
          bundle,
        });
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // 29. verify_rbac_repair (Independent receipt & candidate YAML verifier, 100% in-memory)
  server.tool(
    'verify_rbac_repair',
    'Independently verify a shear-rbac-repair-v1 receipt (and optional candidate YAML bytes) against the original Kubernetes YAML and contract, replaying the optimality proof and re-evaluating every forbidden and preserved request.',
    {
      yaml: z.string().min(1).describe('Original multi-document Kubernetes YAML manifest stream'),
      contract: z
        .union([z.string().min(1), z.record(z.unknown())])
        .describe('Original protected RBAC repair contract as JSON string or object'),
      bundle: z
        .union([z.string().min(1), z.record(z.unknown())])
        .describe('shear-rbac-repair-v1 receipt bundle as JSON string or object'),
      candidateYaml: z
        .string()
        .optional()
        .describe('Optional candidate patched YAML bytes to verify exact equality against the receipt'),
    },
    async ({ yaml, contract, bundle, candidateYaml }) => {
      try {
        const contractStr = typeof contract === 'string' ? contract : JSON.stringify(contract);
        const parsedBundle = typeof bundle === 'string' ? JSON.parse(bundle) : bundle;
        const verdict = verifyRbacRepairFromStrings(yaml, contractStr, parsedBundle);
        if (
          candidateYaml !== undefined &&
          (typeof (parsedBundle as { patchedSource?: unknown })?.patchedSource !== 'string' ||
            candidateYaml !== (parsedBundle as { patchedSource?: string }).patchedSource)
        ) {
          verdict.valid = false;
          verdict.errors.push('Candidate manifest differs from the verified bytes');
        }
        const planStatus =
          verdict.valid && parsedBundle && typeof parsedBundle === 'object'
            ? ((parsedBundle as { plan?: { status?: string } }).plan?.status ?? null)
            : null;
        const hasCandidate =
          verdict.valid &&
          Boolean(parsedBundle && typeof parsedBundle === 'object' && (parsedBundle as { patchedSource?: unknown }).patchedSource !== null);
        return jsonOk({ ...verdict, status: planStatus, hasCandidate });
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  // Keep the original text, including whitespace and line endings, for CLI receipt digests.
  const inlineRbac = {
    yaml: z.string().min(1).describe('Exact original Kubernetes YAML text'),
    contract: z.string().min(1).describe('Exact original contract JSON text, including whitespace'),
  };
  const reviewLimits = {
    timeBudgetMs: z.number().int().safe().nonnegative().optional().describe('Time budget in milliseconds'),
    maxStates: z.number().int().safe().nonnegative().optional().describe('Choice analysis state budget'),
  };
  server.tool(
    'rbac_review',
    'Review minimum-cost repairs, alternatives and conflicts for supplied RBAC only. Offline, in memory. A budget result is incomplete.',
    { ...inlineRbac, ...reviewLimits },
    async ({ yaml, contract, timeBudgetMs, maxStates }) => {
      try {
        const review = reviewRbacRepairFromStrings(yaml, contract, { timeBudgetMs, maxStates });
        const planStatus = review.bundle.plan.status;
        const incomplete = planStatus === 'budget' || review.choices.status === 'budget' || review.conflict?.minimal === false;
        return jsonOk({
          status: incomplete ? 'budget' : planStatus,
          planStatus,
          hasCandidate: review.bundle.patchedSource !== null,
          review,
        });
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );
  server.tool(
    'verify_rbac_review',
    'Replay an inline RBAC review offline and optionally compare the primary candidate exactly. A valid infeasibility proof has no candidate.',
    {
      ...inlineRbac, ...reviewLimits,
      review: z.union([z.string().min(1), z.record(z.unknown())]).describe('shear-rbac-review-v1 object or JSON text'),
      candidateYaml: z.string().optional().describe('Exact primary candidate YAML text to check'),
    },
    async ({ yaml, contract, review, candidateYaml, timeBudgetMs, maxStates }) => {
      try {
        const report = (typeof review === 'string' ? JSON.parse(review) : review) as RbacReview;
        const verdict = verifyRbacReviewFromStrings(yaml, contract, report, { timeBudgetMs, maxStates });
        const candidateCompared = candidateYaml !== undefined && verdict.valid;
        if (candidateCompared && candidateYaml !== report.bundle.patchedSource) {
          verdict.valid = false;
          verdict.errors.push('Candidate manifest differs from the verified bytes');
        }
        const status = verdict.valid ? report.bundle.plan.status : null;
        const hasCandidate = verdict.valid && report.bundle.patchedSource !== null;
        return jsonOk({ ...verdict, status, hasCandidate, candidateCompared, optimalCandidate: status === 'optimal' && hasCandidate });
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );
  server.tool(
    'compare_rbac_change',
    'Compare supplied baseline and candidate RBAC against an inline contract offline. Reports access changes within supported scope only. No optimality or live cluster guarantee.',
    { ...inlineRbac, candidateYaml: z.string().min(1).describe('Proposed Kubernetes YAML text') },
    async ({ yaml, contract, candidateYaml }) => {
      try {
        return jsonOk(compareRbacChangeFromStrings(yaml, contract, candidateYaml));
      } catch (err) {
        return jsonErr(err instanceof Error ? err.message : String(err));
      }
    }
  );

  return {
    server,
    close: async () => {
      await server.close();
      if (storeDriver) {
        await storeDriver.close();
      }
    },
  };
}

export async function startMcpServer(
  storePath?: string,
  authorityOptions: McpServerAuthorityOptions = {}
): Promise<void> {
  const { server } = await createShearMcpServer(storePath, authorityOptions);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
