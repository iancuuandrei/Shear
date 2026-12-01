import type { AuditReport, ManifestDiffReport, RiskGrade } from '../model/types.js';

export function computeRiskGrade(report: AuditReport): { grade: RiskGrade; label: string } {
  const s = report.summary;
  if (s.totalAttackPaths === 0) return { grade: 'A', label: 'Zero Exposure' };
  if (s.toxicCombinations > 0 || s.tierZeroExposurePct >= 70) {
    return { grade: 'F', label: 'Critical Exposure' };
  }
  if (s.tierZeroExposurePct >= 40 || s.criticalPaths > 0) {
    return { grade: 'D', label: 'High Exposure' };
  }
  if (s.tierZeroExposurePct >= 15) {
    return { grade: 'C', label: 'Moderate Exposure' };
  }
  return { grade: 'B', label: 'Low Exposure' };
}

const SHELL_UNSAFE_RE = /[;|&$`<>()\\\r\n]/;

function shellSingleQuote(s: string): string {
  return `'${s.replace(/'/g, "'\\''")}'`;
}

/**
 * Distinguishes safe, direct executable CLI commands (`kubectl`, `aws`, `gcloud`, `az`)
 * from multi-line YAML/JSON manifest patches or unsafe shell metacharacters so
 * generated remediation scripts are always 100% bash-syntax-valid and injection-safe.
 */
export function isExecutablePatchCommand(patch: string): boolean {
  const lines = patch
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith('#'));
  if (lines.length === 0) return false;
  return lines.every((l) => /^(kubectl|aws|gcloud|az)\s+/.test(l) && !SHELL_UNSAFE_RE.test(l));
}

export function formatRemediationScript(
  report: AuditReport,
  options?: { storePath?: string; applyByDefault?: boolean }
): string {
  const s = report.summary;
  const grade = computeRiskGrade(report);
  const storePath = options?.storePath ?? 'stores/cluster.rl';
  const defaultDryRun = options?.applyByDefault ? '0' : '1';
  const lines: string[] = [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    '',
    '# =============================================================================',
    `# KubeCut Minimal-Cut Remediation Plan — ${report.clusterName}`,
    `# Baseline : Grade ${grade.grade} (${grade.label}) | ${s.tierZeroExposurePct}% Tier Zero exposure | ${s.totalAttackPaths} paths (${s.toxicCombinations} toxic)`,
    `# Plan     : ${report.minimalCutPlan.length} verified Relate MVCC minimal-cut step(s) -> 0% exposure`,
    `# Generated: ${new Date().toISOString()}`,
    '#',
    '# Safe-by-default: previews commands without modifying the cluster.',
    '# Run live with:   DRY_RUN=0 ./remediation.sh',
    '# =============================================================================',
    '',
    `DRY_RUN="\${DRY_RUN:-${defaultDryRun}}"`,
    '',
    'run_cmd() {',
    '  if [[ "$DRY_RUN" == "1" ]]; then',
    '    printf "[DRY-RUN] %s\\n" "$*"',
    '  else',
    '    printf "[APPLY]   %s\\n" "$*"',
    '    "$@"',
    '  fi',
    '}',
    '',
  ];

  if (report.minimalCutPlan.length === 0) {
    lines.push('echo "Cluster is already at 0% Tier Zero exposure — no remediation steps required."');
    return lines.join('\n') + '\n';
  }

  for (const step of report.minimalCutPlan) {
    lines.push(
      `# -----------------------------------------------------------------------------`,
      `# Step ${step.step}/${report.minimalCutPlan.length}: ${step.title}`,
      `# cutId  : ${step.cutId} (${step.remediationKind})`,
      `# Source : ${step.sourceFile}:${step.sourceLine}`,
      `# Impact : -${step.pathsBrokenThisStep} path(s) -> ${step.pathsRemainingAfter} remaining (${step.exposurePctAfter}% exposure)`,
      `# -----------------------------------------------------------------------------`
    );

    if (isExecutablePatchCommand(step.patch)) {
      const cmdLines = step.patch
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.length > 0 && !l.startsWith('#'));
      for (const cmd of cmdLines) {
        lines.push(`run_cmd ${cmd}`);
      }
    } else {
      const msg = `[MANUAL PATCH — Step ${step.step}] ${step.title} (${step.sourceFile}:${step.sourceLine})`;
      lines.push(`echo ${shellSingleQuote(msg)}`);
      for (const rawLine of step.patch.split(/\r?\n/)) {
        const trimmed = rawLine.trim();
        if (!trimmed) continue;
        lines.push(trimmed.startsWith('#') ? rawLine : `#   ${rawLine}`);
      }
    }
    lines.push('');
  }

  const allCuts = report.minimalCutPlan.map((st) => st.cutId).join(',');
  lines.push(
    '# =============================================================================',
    '# Verification Commands',
    '# =============================================================================',
    'echo ""',
    'echo "Verify counterfactual collapse offline against Relate store:"',
    `echo "  kubecut audit ${storePath} --cut ${allCuts}"`,
    'echo "Verify live cluster after applying fixes:"',
    'echo "  kubectl get ns,sa,pod,deploy,ds,sts,cronjob,svc,ing,netpol,secret,role,rolebinding,clusterrole,clusterrolebinding -A -o json | kubecut scan - --audit --fail-on-toxic"'
  );

  return lines.join('\n') + '\n';
}

export function formatRemediationYamlPlan(report: AuditReport): string {
  const grade = computeRiskGrade(report);
  const lines: string[] = [
    `# KubeCut Minimal-Cut Remediation Plan (${report.clusterName})`,
    `apiVersion: kubecut.io/v1`,
    `kind: RemediationPlan`,
    `metadata:`,
    `  cluster: ${JSON.stringify(report.clusterName)}`,
    `  riskGrade: ${grade.grade}`,
    `  baselineExposurePct: ${report.summary.tierZeroExposurePct}`,
    `  baselinePaths: ${report.summary.totalAttackPaths}`,
    `  toxicCombinations: ${report.summary.toxicCombinations}`,
    `steps:`,
  ];

  if (report.minimalCutPlan.length === 0) {
    lines.push('  []');
  } else {
    for (const step of report.minimalCutPlan) {
      lines.push(
        `  - step: ${step.step}`,
        `    cutId: ${JSON.stringify(step.cutId)}`,
        `    title: ${JSON.stringify(step.title)}`,
        `    remediationKind: ${JSON.stringify(step.remediationKind)}`,
        `    automated: ${isExecutablePatchCommand(step.patch)}`,
        `    source: ${JSON.stringify(`${step.sourceFile}:${step.sourceLine}`)}`,
        `    pathsBrokenThisStep: ${step.pathsBrokenThisStep}`,
        `    pathsRemainingAfter: ${step.pathsRemainingAfter}`,
        `    exposurePctAfter: ${step.exposurePctAfter}`,
        `    patch: |`,
        ...step.patch.split(/\r?\n/).map((l) => `      ${l}`)
      );
    }
  }

  return lines.join('\n') + '\n';
}

export function formatAuditAsSarif(report: AuditReport): Record<string, unknown> {
  const rulesMap = new Map<string, Record<string, unknown>>();
  const results: Record<string, unknown>[] = [];

  for (const path of report.paths) {
    const primaryStep = path.steps[path.steps.length - 1] ?? path.steps[0];
    const ruleId = `KUBECUT-${primaryStep.kind}`;

    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: primaryStep.technique,
        shortDescription: { text: primaryStep.technique },
        fullDescription: {
          text: `Multi-hop Kubernetes/Cloud privilege escalation path reaching Tier Zero (${path.targetName}). MITRE ATT&CK: ${primaryStep.mitreId}.`,
        },
        properties: {
          tags: ['security', 'kubernetes', 'attack-path', primaryStep.mitreId],
          precision: 'very-high',
        },
      });
    }

    const chainText = path.nodes.map((n) => `${n.kind}/${n.name}`).join(' -> ');
    const firstFile = path.steps.find((s) => s.sourceFile && s.sourceFile !== 'implicit');
    const remediableSteps = path.steps.filter((s) => s.remediable);

    const threadFlowLocations = path.steps.map((step, idx) => ({
      executionOrder: idx + 1,
      location: {
        physicalLocation: {
          artifactLocation: {
            uri:
              step.sourceFile && step.sourceFile !== 'implicit'
                ? step.sourceFile
                : (firstFile?.sourceFile ?? 'cluster.yaml'),
          },
          region: { startLine: Math.max(1, step.sourceLine || 1) },
        },
        message: {
          text: `Hop ${idx + 1}/${path.steps.length}: ${step.technique} (${step.mitreId}) — ${step.reason}`,
        },
      },
    }));

    results.push({
      ruleId,
      level: path.severity === 'CRITICAL' || path.severity === 'HIGH' ? 'error' : 'warning',
      message: {
        text: `${path.isToxicCombination ? '[TOXIC COMBINATION] ' : ''}${path.hops}-hop path to Tier Zero (${path.targetName}): ${chainText}. Primary step: ${primaryStep.reason}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: firstFile?.sourceFile ?? 'cluster.yaml' },
            region: { startLine: Math.max(1, firstFile?.sourceLine ?? 1) },
          },
        },
      ],
      codeFlows: [
        {
          message: { text: `Attack trail (${path.hops} hops): ${chainText}` },
          threadFlows: [{ locations: threadFlowLocations }],
        },
      ],
      properties: {
        hops: path.hops,
        mitreIds: [...new Set(path.steps.map((s) => s.mitreId))],
        targetTierZero: path.targetName,
        isToxicCombination: path.isToxicCombination,
        cutIds: [...new Set(remediableSteps.map((s) => s.cutId))],
        topRemediation: remediableSteps[0]?.remediationTitle ?? null,
      },
    });
  }

  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'KubeCut (Relate by Neo4j)',
            version: '1.0.0',
            informationUri: 'https://github.com/iancuuandrei/kubecut',
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };
}

export function formatAuditAsMarkdown(report: AuditReport): string {
  const s = report.summary;
  const grade = computeRiskGrade(report);
  const lines: string[] = [
    `## KubeCut Attack-Path Audit: \`${report.clusterName}\` — Grade **${grade.grade}** (${grade.label})`,
    '',
    `| Metric | Value |`,
    `|---|---|`,
    `| Risk Grade | **${grade.grade}** (${grade.label}) |`,
    `| Tier Zero Exposure | **${s.tierZeroExposurePct}%** (${s.compromisedEntries}/${s.totalEntries} entry points) |`,
    `| Toxic Combinations (Internet -> Tier Zero) | **${s.toxicCombinations}** |`,
    `| Total Shortest Attack Paths | **${s.totalAttackPaths}** (${s.criticalPaths} CRITICAL, ${s.highPaths} HIGH) |`,
    `| Tier Zero Targets Reached | ${s.tierZeroTargetsReached.length ? s.tierZeroTargetsReached.map((t) => `\`${t}\``).join(', ') : 'None (0% exposure)'} |`,
    `| Graph Size | ${s.totalNodes} nodes, ${s.totalEdges} attack edges |`,
    `| Relate Engine Query Time | **${report.totalRelateMs} ms** |`,
    '',
  ];

  if (report.chokePoints.length > 0) {
    lines.push('### Top Remediation Choke Points (Verified in Relate)', '');
    lines.push('| Rank | Remediation | Paths Broken | Risk Reduction | Source |');
    lines.push('|---:|---|---:|---:|---|');
    for (const [idx, cp] of report.chokePoints.slice(0, 8).entries()) {
      lines.push(
        `| ${idx + 1} | ${cp.title} | **${cp.pathsBroken}/${cp.totalPathsBefore}** | ${cp.riskReductionPct}% | \`${cp.sourceFile}:${cp.sourceLine}\` |`
      );
    }
    lines.push('');
  }

  if (report.minimalCutPlan.length > 0) {
    lines.push('### Minimal-Cut Plan to 0% Tier Zero Exposure', '');
    for (const step of report.minimalCutPlan) {
      lines.push(
        `${step.step}. **${step.title}** — breaks ${step.pathsBrokenThisStep} paths (${step.pathsRemainingAfter} remaining, exposure ${step.exposurePctAfter}%)`
      );
      lines.push('```yaml', step.patch, '```');
    }
    lines.push('');
  }

  if (report.paths.length > 0) {
    lines.push('### Shortest Attack Paths (Top 10)', '');
    for (const p of report.paths.slice(0, 10)) {
      const badge = p.isToxicCombination ? '[TOXIC]' : `[${p.severity}]`;
      const chain = p.nodes.map((n) => `\`${n.kind}/${n.name}\``).join(' -> ');
      lines.push(`- **${badge} (${p.hops} hops)** ${chain}`);
    }
  }

  return lines.join('\n');
}

export function formatDiffAsMarkdown(diff: ManifestDiffReport): string {
  const icon = diff.verdict === 'FAIL' ? 'FAIL' : 'PASS';
  const lines: string[] = [
    `## KubeCut PR Security Gate: **${icon}**`,
    '',
    `- **Tier Zero Exposure Delta:** ${diff.baseSummary.tierZeroExposurePct}% -> ${diff.headSummary.tierZeroExposurePct}% (${diff.riskDeltaPct >= 0 ? '+' : ''}${diff.riskDeltaPct}%)`,
    `- **Newly Introduced Attack Paths:** **${diff.introducedPaths.length}**`,
    `- **Resolved Attack Paths:** ${diff.resolvedPaths.length}`,
    `- **Persisting Attack Paths:** ${diff.persistingPaths}`,
    '',
  ];

  if (diff.introducedPaths.length > 0) {
    lines.push('### Newly Introduced Paths (Blocking)', '');
    for (const p of diff.introducedPaths.slice(0, 10)) {
      const chain = p.nodes.map((n) => `\`${n.kind}/${n.name}\``).join(' -> ');
      lines.push(`- **[${p.isToxicCombination ? 'TOXIC' : p.severity}] (${p.hops} hops)** ${chain}`);
    }
    lines.push('');
  }

  if (diff.topNewChokePoints.length > 0) {
    lines.push('### Recommended Fixes Before Merge', '');
    for (const cp of diff.topNewChokePoints) {
      lines.push(`- **${cp.title}** (breaks ${cp.pathsBroken} paths) — \`${cp.sourceFile}:${cp.sourceLine}\``);
      lines.push('```yaml', cp.patch, '```');
    }
  }

  return lines.join('\n');
}
