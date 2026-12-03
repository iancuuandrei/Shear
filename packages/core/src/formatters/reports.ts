import type { AuditReport, ManifestDiffReport, RiskGrade } from '../model/types.js';

export interface RiskGradeResult {
  grade: RiskGrade;
  label: string;
  gradeQualified: boolean;
  gradeQualificationReason?: string;
}

export function computeRiskGrade(report: AuditReport): RiskGradeResult {
  const s = report.summary;
  let base: { grade: RiskGrade; label: string };
  if (s.totalAttackPaths === 0) {
    base = { grade: 'A', label: 'Zero Exposure' };
  } else if (s.toxicCombinations > 0 || s.tierZeroExposurePct >= 70) {
    base = { grade: 'F', label: 'Critical Exposure' };
  } else if (s.tierZeroExposurePct >= 40 || s.criticalPaths > 0) {
    base = { grade: 'D', label: 'High Exposure' };
  } else if (s.tierZeroExposurePct >= 15) {
    base = { grade: 'C', label: 'Moderate Exposure' };
  } else {
    base = { grade: 'B', label: 'Low Exposure' };
  }

  const pc = report.parseCoverage;
  if (pc && !pc.complete) {
    const reason =
      `Incomplete input coverage: ${pc.malformedDocuments} malformed, ${pc.unsupportedDocuments} unsupported ` +
      `out of ${pc.totalDocumentsSeen} document(s) (${pc.acceptedDocuments} accepted).`;

    if (pc.malformedDocuments > 0) {
      if (pc.acceptedDocuments === 0) {
        return {
          grade: 'F',
          label: 'Incomplete Input (Malformed Manifests)',
          gradeQualified: false,
          gradeQualificationReason: reason,
        };
      }
      if (base.grade === 'A' || base.grade === 'B') {
        return {
          grade: 'C',
          label: 'Incomplete Input (Malformed Manifests)',
          gradeQualified: false,
          gradeQualificationReason: reason,
        };
      }
      return {
        grade: base.grade,
        label: `${base.label} — Incomplete Input (Malformed Manifests)`,
        gradeQualified: false,
        gradeQualificationReason: reason,
      };
    }

    if (pc.acceptedDocuments === 0 && pc.totalDocumentsSeen > 0) {
      return {
        grade: 'C',
        label: 'Incomplete Input (Unsupported Manifests)',
        gradeQualified: false,
        gradeQualificationReason: reason,
      };
    }

    return {
      grade: base.grade,
      label: base.grade === 'A' ? 'Zero Exposure (Partial Input Coverage)' : base.label,
      gradeQualified: false,
      gradeQualificationReason: reason,
    };
  }

  return { ...base, gradeQualified: true };
}

const SHELL_SAFE_TOKEN_RE = /^[A-Za-z0-9._:/=@,+-]+$/;
const EXECUTABLE_BINARIES = new Set(['kubectl', 'aws', 'gcloud', 'az']);

/**
 * Unified POSIX single-quote escaping helper safe against single quotes,
 * command substitutions (`$()`, backticks), variable expansion, globs, and newlines.
 */
export function shellQuote(value: string): string {
  const cleaned = String(value ?? '').replace(/\0/g, '');
  return `'${cleaned.replace(/'/g, "'\\''")}'`;
}

function sanitizeShellComment(value: string): string {
  return String(value ?? '')
    .replace(/\0/g, '')
    .replace(/[\r\n\u2028\u2029]+/g, ' ')
    .replace(/[\x00-\x1f\x7f]/g, ' ')
    .trim();
}

/**
 * Distinguishes strictly validated, direct executable CLI commands (`kubectl`, `aws`, `gcloud`, `az`)
 * from multi-line YAML/JSON manifest patches or unsafe shell metacharacters so
 * generated remediation scripts are always 100% bash-syntax-valid and injection-safe.
 */
export function isExecutablePatchCommand(patch: string): boolean {
  const lines = String(patch ?? '')
    .split(/\r?\n|\u2028|\u2029/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith('#'));
  if (lines.length === 0) return false;
  return lines.every((line) => {
    const tokens = line.split(/\s+/).filter(Boolean);
    if (tokens.length < 2) return false;
    if (!EXECUTABLE_BINARIES.has(tokens[0])) return false;
    return tokens.every((tok) => SHELL_SAFE_TOKEN_RE.test(tok));
  });
}

function resolvePlanFeasibilityState(report: AuditReport): {
  baselineHasExposure: boolean;
  residualPairs: number;
  finalExposurePct: number;
  stopReason: string;
  zeroResidualAchieved: boolean;
  unremediablePairIds: string[];
} {
  const s = report.summary;
  const lastStep = report.minimalCutPlan[report.minimalCutPlan.length - 1];
  const baselinePairCount = Math.max(
    s.reachablePairs ?? 0,
    s.totalAttackPaths,
    report.paths.length
  );
  const baselineHasExposure = baselinePairCount > 0 || s.tierZeroExposurePct > 0;
  const residualPairs =
    report.planFeasibility?.residualReachablePairs ??
    (lastStep
      ? (lastStep.reachablePairsAfter ?? lastStep.pathsRemainingAfter)
      : baselinePairCount);
  const finalExposurePct = lastStep
    ? lastStep.exposurePctAfter
    : baselineHasExposure
      ? s.tierZeroExposurePct
      : 0;
  const zeroResidualAchieved =
    report.planFeasibility?.zeroResidualAchieved ??
    (residualPairs === 0 && finalExposurePct === 0);
  const stopReason =
    report.planFeasibility?.stopReason ??
    (!baselineHasExposure && residualPairs === 0
      ? 'zero-exposure'
      : zeroResidualAchieved && report.minimalCutPlan.length > 0
        ? 'remediated'
        : report.availabilityVerification && !report.availabilityVerification.zeroDowntimeCertified
          ? 'infeasible-availability'
          : 'partial-unremediable');
  const unremediablePairIds = report.planFeasibility?.unremediablePairIds ?? [];

  return {
    baselineHasExposure,
    residualPairs,
    finalExposurePct,
    stopReason,
    zeroResidualAchieved,
    unremediablePairIds,
  };
}

export function formatRemediationScript(
  report: AuditReport,
  options?: { storePath?: string; applyByDefault?: boolean }
): string {
  const s = report.summary;
  const grade = computeRiskGrade(report);
  const planState = resolvePlanFeasibilityState(report);
  const storePath = options?.storePath ?? 'stores/cluster.rl';
  const defaultDryRun = options?.applyByDefault ? '0' : '1';
  const safeCluster = sanitizeShellComment(report.clusterName);
  const safeGradeLabel = sanitizeShellComment(grade.label);
  const safeStopReason = sanitizeShellComment(planState.stopReason);

  const planHeaderLine =
    planState.zeroResidualAchieved && report.minimalCutPlan.length > 0
      ? `# Plan     : ${report.minimalCutPlan.length} verified Relate MVCC minimal-cut step(s) -> 0% exposure`
      : !planState.baselineHasExposure && planState.residualPairs === 0
        ? `# Plan     : 0 step(s) required (baseline already at 0% Tier Zero exposure)`
        : `# Plan     : ${report.minimalCutPlan.length} step(s) | RESIDUAL EXPOSURE REMAINS (${planState.finalExposurePct}% exposure, ${planState.residualPairs} residual pair(s), stopReason=${safeStopReason})`;

  const lines: string[] = [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    '',
    '# =============================================================================',
    `# Shear Minimal-Cut Remediation Plan — ${safeCluster}`,
    `# Baseline : Grade ${grade.grade} (${safeGradeLabel}) | ${s.tierZeroExposurePct}% Tier Zero exposure | ${Math.max(s.totalAttackPaths, report.paths.length)} paths (${s.toxicCombinations} toxic)`,
    planHeaderLine,
    ...(grade.gradeQualificationReason
      ? [`# Coverage : UNQUALIFIED GRADE — ${sanitizeShellComment(grade.gradeQualificationReason)}`]
      : []),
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
    if (
      !planState.baselineHasExposure &&
      planState.residualPairs === 0 &&
      report.planFeasibility?.feasible !== false
    ) {
      lines.push(
        `printf '%s\\n' ${shellQuote('Cluster is already at 0% Tier Zero exposure — no remediation steps required.')}`
      );
      return lines.join('\n') + '\n';
    }

    lines.push(
      '# =============================================================================',
      '# WARNING: REVIEW REQUIRED — No feasible automated remediation steps selected!',
      `# Baseline Exposure       : ${s.tierZeroExposurePct}% (${Math.max(s.totalAttackPaths, report.paths.length)} attack path(s))`,
      `# Residual Reachable Pairs: ${planState.residualPairs}`,
      `# Stop Reason             : ${safeStopReason}`,
      ...(planState.unremediablePairIds.length > 0
        ? [
            `# Unremediable Pairs      : ${sanitizeShellComment(planState.unremediablePairIds.slice(0, 10).join(', '))}`,
          ]
        : []),
      '# =============================================================================',
      `printf '%s\\n' ${shellQuote(
        `WARNING: Remediation plan is empty/infeasible (${s.tierZeroExposurePct}% baseline exposure, ${planState.residualPairs} residual reachable pair(s), stopReason=${planState.stopReason}). Manual review / maintenance window required.`
      )}`
    );
    return lines.join('\n') + '\n';
  }

  for (const step of report.minimalCutPlan) {
    const safeTitle = sanitizeShellComment(step.title);
    const safeCutId = sanitizeShellComment(step.cutId);
    const safeKind = sanitizeShellComment(step.remediationKind);
    const safeSource = sanitizeShellComment(`${step.sourceFile}:${step.sourceLine}`);

    lines.push(
      `# -----------------------------------------------------------------------------`,
      `# Step ${step.step}/${report.minimalCutPlan.length}: ${safeTitle}`,
      `# cutId  : ${safeCutId} (${safeKind})`,
      `# Source : ${safeSource}`,
      `# Impact : -${step.pathsBrokenThisStep} path(s) -> ${step.pathsRemainingAfter} remaining (${step.exposurePctAfter}% exposure)`,
      `# -----------------------------------------------------------------------------`
    );

    if (isExecutablePatchCommand(step.patch)) {
      const cmdLines = step.patch
        .split(/\r?\n|\u2028|\u2029/)
        .map((l) => l.trim())
        .filter((l) => l.length > 0 && !l.startsWith('#'));
      for (const cmd of cmdLines) {
        const tokens = cmd.split(/\s+/).filter(Boolean);
        lines.push(`run_cmd ${tokens.join(' ')}`);
      }
    } else {
      const msg = `[MANUAL PATCH — REVIEW REQUIRED — Step ${step.step}] ${safeTitle} (${safeSource})`;
      lines.push('# REVIEW REQUIRED: Free-form / non-structured patch; inspect and apply manually.');
      lines.push(`printf '%s\\n' ${shellQuote(msg)}`);
      for (const rawLine of String(step.patch ?? '').split(/\r?\n|\u2028|\u2029/)) {
        const cleanedLine = rawLine.replace(/\0/g, '').replace(/[\x00-\x08\x0b-\x1f\x7f]/g, ' ');
        const trimmed = cleanedLine.trim();
        if (!trimmed) continue;
        lines.push(trimmed.startsWith('#') ? `# ${trimmed.slice(1).trimStart()}` : `#   ${cleanedLine}`);
      }
    }
    lines.push('');
  }

  if (!planState.zeroResidualAchieved) {
    lines.push(
      '# =============================================================================',
      `# WARNING: REVIEW REQUIRED — Residual exposure remains after applying ${report.minimalCutPlan.length} step(s)!`,
      `# Residual Exposure       : ${planState.finalExposurePct}% (${planState.residualPairs} residual reachable pair(s))`,
      `# Stop Reason             : ${safeStopReason}`,
      '# =============================================================================',
      `printf '%s\\n' ${shellQuote(
        `WARNING: ${planState.residualPairs} residual reachable pair(s) (${planState.finalExposurePct}% exposure) remain after these steps (stopReason=${planState.stopReason}).`
      )}`,
      ''
    );
  }

  const allCuts = report.minimalCutPlan.map((st) => st.cutId).join(',');
  const verifyOfflineCmd = `  shear audit ${shellQuote(storePath)} --cut ${shellQuote(allCuts)}`;
  const verifyLiveCmd =
    '  kubectl get ns,sa,pod,deploy,ds,sts,cronjob,svc,ing,netpol,secret,role,rolebinding,clusterrole,clusterrolebinding -A -o json | shear scan - --audit --fail-on-toxic';

  lines.push(
    '# =============================================================================',
    '# Verification Commands',
    '# =============================================================================',
    `printf '%s\\n' ''`,
    `printf '%s\\n' ${shellQuote('Verify counterfactual collapse offline against Relate store:')}`,
    `printf '%s\\n' ${shellQuote(verifyOfflineCmd)}`,
    `printf '%s\\n' ${shellQuote('Verify live cluster after applying fixes:')}`,
    `printf '%s\\n' ${shellQuote(verifyLiveCmd)}`
  );

  return lines.join('\n') + '\n';
}

export function formatRemediationYamlPlan(report: AuditReport): string {
  const grade = computeRiskGrade(report);
  const planState = resolvePlanFeasibilityState(report);
  const lines: string[] = [
    `# Shear Minimal-Cut Remediation Plan (${sanitizeShellComment(report.clusterName)})`,
    `apiVersion: shear.io/v1`,
    `kind: RemediationPlan`,
    `metadata:`,
    `  cluster: ${JSON.stringify(report.clusterName)}`,
    `  riskGrade: ${grade.grade}`,
    `  gradeQualified: ${grade.gradeQualified}`,
    ...(grade.gradeQualificationReason
      ? [`  gradeQualificationReason: ${JSON.stringify(grade.gradeQualificationReason)}`]
      : []),
    `  baselineExposurePct: ${report.summary.tierZeroExposurePct}`,
    `  baselinePaths: ${report.summary.totalAttackPaths}`,
    `  toxicCombinations: ${report.summary.toxicCombinations}`,
    `  zeroResidualAchieved: ${planState.zeroResidualAchieved}`,
    `  residualReachablePairs: ${planState.residualPairs}`,
    `  stopReason: ${JSON.stringify(planState.stopReason)}`,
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
        `    reviewRequired: ${!isExecutablePatchCommand(step.patch)}`,
        `    source: ${JSON.stringify(`${step.sourceFile}:${step.sourceLine}`)}`,
        `    pathsBrokenThisStep: ${step.pathsBrokenThisStep}`,
        `    pathsRemainingAfter: ${step.pathsRemainingAfter}`,
        `    exposurePctAfter: ${step.exposurePctAfter}`,
        `    patch: |`,
        ...String(step.patch ?? '').split(/\r?\n/).map((l) => `      ${l}`)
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
    const ruleId = `SHEAR-${primaryStep.kind}`;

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
            name: 'Shear (Relate by Neo4j)',
            version: '3.1.0',
            informationUri: 'https://github.com/iancuuandrei/Shear',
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
  const planState = resolvePlanFeasibilityState(report);
  const lines: string[] = [
    `## Shear Attack-Path Audit: \`${report.clusterName}\` — Grade **${grade.grade}** (${grade.label})`,
    '',
    ...(grade.gradeQualificationReason
      ? [`> **Input Coverage Warning:** ${grade.gradeQualificationReason}`, '']
      : []),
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
    lines.push(
      planState.zeroResidualAchieved
        ? '### Minimal-Cut Plan to 0% Tier Zero Exposure'
        : `### Partial Remediation Plan (${planState.residualPairs} Residual Pair(s) Remaining — ${planState.stopReason})`,
      ''
    );
    for (const step of report.minimalCutPlan) {
      lines.push(
        `${step.step}. **${step.title}** — breaks ${step.pathsBrokenThisStep} paths (${step.pathsRemainingAfter} remaining, exposure ${step.exposurePctAfter}%)`
      );
      lines.push('```yaml', step.patch, '```');
    }
    lines.push('');
  } else if (planState.baselineHasExposure || planState.residualPairs > 0) {
    lines.push(
      '### Remediation Plan Status (Action Required)',
      '',
      `> **Warning:** No feasible automated remediation steps were selected (` +
        `baseline exposure **${s.tierZeroExposurePct}%**, residual reachable pairs **${planState.residualPairs}**, ` +
        `stopReason: \`${planState.stopReason}\`). Manual review or maintenance window required.`,
      ''
    );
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
    `## Shear PR Security Gate: **${icon}**`,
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
