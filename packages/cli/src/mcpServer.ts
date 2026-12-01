import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import {
  compileClusterGraph,
  computeRiskGrade,
  diffManifestsWithRelate,
  formatDiffAsMarkdown,
  formatRemediationScript,
  formatRemediationYamlPlan,
  ingestGraphToRelate,
  isExecutablePatchCommand,
  RelateAttackAnalyzer,
  type SourceInput,
} from '@kubecut/core';
import { createNativeMemoryDriver, NativeRelateDriver } from './driver.js';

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

export async function startMcpServer(storePath?: string): Promise<void> {
  let analyzer: RelateAttackAnalyzer | null = null;
  let cachedNamespaces: string[] = [];

  if (storePath) {
    const driver = new NativeRelateDriver(storePath, { readOnly: true });
    analyzer = new RelateAttackAnalyzer(driver);
    const cache = await analyzer.loadCache();
    cachedNamespaces = [
      ...new Set(cache.nodes.map((n) => n.namespace).filter((ns) => ns && ns !== 'cluster' && ns !== 'external')),
    ].sort();
  }

  const requireStore = (): RelateAttackAnalyzer => {
    if (!analyzer) {
      throw new Error(
        'No .rl store loaded in this MCP session. Restart with `kubecut mcp <store.rl>` or use stateless tools (`audit_inline_yaml`, `check_manifest_diff`, `generate_remediation_plan` with `inlineYaml`).'
      );
    }
    return analyzer;
  };

  const server = new McpServer({
    name: 'kubecut-relate',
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
        let report;
        if (inlineYaml) {
          const compiled = compileClusterGraph('inline-cluster', [
            { filename: 'inline.yaml', content: inlineYaml },
          ]);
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
          report = await a.runAudit({ cutIds: cutIds ?? [], computeMinimalCut: true });
        }

        const enrichedSteps = report.minimalCutPlan.map((st) => ({
          ...st,
          automated: isExecutablePatchCommand(st.patch),
        }));
        const allCuts = enrichedSteps.map((st) => st.cutId).join(',');
        return jsonOk({
          clusterName: report.clusterName,
          riskGrade: computeRiskGrade(report),
          beforeExposurePct: report.summary.tierZeroExposurePct,
          targetExposurePct:
            enrichedSteps.length > 0 ? enrichedSteps[enrichedSteps.length - 1].exposurePctAfter : 0,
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

  const transport = new StdioServerTransport();
  await server.connect(transport);
}
