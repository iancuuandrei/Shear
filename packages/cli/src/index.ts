#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  compileClusterGraph,
  computeRiskGrade,
  diffManifestsWithRelate,
  formatAuditAsMarkdown,
  formatAuditAsSarif,
  formatDiffAsMarkdown,
  formatRemediationScript,
  formatRemediationYamlPlan,
  generateEnterpriseClusterYaml,
  ingestGraphToRelate,
  PRESET_CLUSTERS,
  RelateAttackAnalyzer,
  runAccuracyBenchmark,
  type AuditReport,
} from '@kubecut/core';
import { createColors, shouldUseColor } from './ansi.js';
import { createNativeMemoryDriver, NativeRelateDriver } from './driver.js';
import { loadManifestInputs, loadManifestInputsWithStdin } from './fsLoader.js';

const BOOLEAN_FLAGS = new Set([
  'audit',
  'no-out',
  'fail-on-new',
  'fail-on-toxic',
  'fail-on-critical',
  'no-color',
  'help',
  'version',
  'apply',
  'write',
]);

const SHORT_ALIASES: Record<string, string> = {
  '-o': 'out',
  '-f': 'format',
  '-h': 'help',
  '-v': 'version',
};

function parseFlags(args: string[]): { positional: string[]; flags: Record<string, string | boolean> } {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-') {
      positional.push(a);
      continue;
    }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq > 2) {
        flags[a.slice(2, eq)] = a.slice(eq + 1);
        continue;
      }
      const key = a.slice(2);
      if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = true;
        continue;
      }
      const next = args[i + 1];
      if (next && (next === '-' || !next.startsWith('-'))) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else if (SHORT_ALIASES[a]) {
      const key = SHORT_ALIASES[a];
      if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = true;
      } else if (args[i + 1] && !args[i + 1].startsWith('-')) {
        flags[key] = args[i + 1];
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

function parseCutIdsFlag(val: string | boolean | undefined): string[] {
  if (typeof val !== 'string') return [];
  return val
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function writeOutputOrStdout(content: string, outFlag: string | boolean | undefined, chmodExec = false): void {
  if (typeof outFlag === 'string' && outFlag.trim()) {
    const absOut = path.resolve(outFlag);
    fs.mkdirSync(path.dirname(absOut), { recursive: true });
    fs.writeFileSync(absOut, content, 'utf-8');
    if (chmodExec && process.platform !== 'win32') {
      try {
        fs.chmodSync(absOut, 0o755);
      } catch {
        // ignore chmod errors on filesystems without POSIX bits
      }
    }
    return;
  }
  process.stdout.write(content.endsWith('\n') ? content : `${content}\n`);
}

function evaluatePolicyGates(
  report: AuditReport,
  flags: Record<string, string | boolean>,
  colors: ReturnType<typeof createColors>
): void {
  const failures: string[] = [];
  if (flags['fail-on-toxic'] && report.summary.toxicCombinations > 0) {
    failures.push(`toxicCombinations=${report.summary.toxicCombinations} (policy: 0)`);
  }
  if (flags['fail-on-critical'] && report.summary.criticalPaths > 0) {
    failures.push(`criticalPaths=${report.summary.criticalPaths} (policy: 0)`);
  }
  if (typeof flags['fail-on-exposure'] === 'string') {
    const threshold = Number(flags['fail-on-exposure']);
    if (Number.isNaN(threshold) || threshold < 0 || threshold > 100) {
      console.error('Invalid --fail-on-exposure value (expected number 0..100).');
      process.exit(1);
    }
    if (report.summary.tierZeroExposurePct > threshold) {
      failures.push(
        `tierZeroExposurePct=${report.summary.tierZeroExposurePct}% exceeds threshold ${threshold}%`
      );
    }
  }
  if (failures.length > 0) {
    console.error(colors.red(`\n[POLICY GATE FAILED] ${failures.join(' | ')}`));
    process.exit(2);
  }
}

function printHelp(): void {
  console.log(`KubeCut v1.0.0 — Zero-Server Kubernetes & Cloud IAM Attack-Path Graph (Relate by Neo4j)

Commands:
  kubecut scan <paths... | -> [--out <file.rl>] [--audit] [--name <cluster>]
               [--format terminal|json|sarif|markdown] [--fail-on-toxic] [--fail-on-critical] [--fail-on-exposure <pct>]
      Parse K8s YAML/JSON, stdin (-), & AWS IAM exports; optionally save a single-file Relate .rl store.
      Example: kubectl get ns,sa,pod,deploy,ds,role,rolebinding,clusterrole,clusterrolebinding,svc,ing,secret -A -o json | kubecut scan - --audit --fail-on-toxic

  kubecut audit <file.rl> [--format terminal|json|sarif|markdown] [--out <file>] [--cut id1,id2]
                [--fail-on-toxic] [--fail-on-critical] [--fail-on-exposure <pct>]
      Run Tier Zero shortest-path analysis, MVCC choke-point verification, and Safe-CELF minimal-cut remediation.

  kubecut summary <file.rl> [--cut id1,id2] [--format terminal|json]
      Ultra-fast executive Risk Grade (A-F) scorecard, exposure bar, and top 3 verified choke points.

  kubecut explain <file.rl> <cutId> [--cut id1,id2] [--format terminal|json|markdown]
      Show exact paths eliminated, surviving fallback detours (+hop deltas), MITRE context, and companion cut.

  kubecut fix <file.rl> [--out remediation.sh] [--format shell|yaml|markdown] [--cut id1,id2] [--apply]
      Generate an executable, dry-run-by-default bash script or YAML plan to reach 0% Tier Zero exposure.

  kubecut blast-radius <file.rl> <asset-id-or-name> [--cut id1,id2] [--format terminal|json]
      Trace everything reachable if a Workload, ServiceAccount, Node, or CloudRole is compromised.

  kubecut diff <base-path> <head-path> [--format terminal|markdown|json] [--out <file>] [--fail-on-new]
      Compare baseline vs proposed manifests in isolated Relate graphs and fail CI if new Tier Zero paths open.

  kubecut cypher <file.rl> "<CYPHER>"
      Execute ad-hoc Cypher 25 directly against a persistent .rl store.

  kubecut mcp [file.rl]
      Launch a stdio MCP server exposing 11 attack-path & remediation tools (works with or without a .rl store).

  kubecut init-mcp [file.rl] [--client claude|cursor|codex] [--write]
      Print (or write with --write) ready-to-use MCP client config for Claude Code, Cursor, or Codex/Antigravity.

  kubecut benchmark [--scale-ns 16 --scale-svc 10]
      Run the 30-scenario Security Accuracy Benchmark (Flat Linter vs Relate) + Enterprise Scale test.

  kubecut generate-stores
      Build the pre-populated .rl stores in ./stores/ and example manifests in ./examples/.

Global Flags:
  --no-color   Disable ANSI color output (also honors NO_COLOR environment variable)
  -h, --help   Show this help message
  -v, --version Show version

Exit Codes:
  0  Success / policy gates passed
  1  Usage/runtime error or PR diff introduced new paths (--fail-on-new)
  2  CI policy gate breached (--fail-on-toxic / --fail-on-critical / --fail-on-exposure)
`);
}

function printTerminalAudit(
  report: AuditReport,
  c: ReturnType<typeof createColors>
): void {
  const s = report.summary;
  const grade = computeRiskGrade(report);
  console.log(`\n${c.bold(`=== KubeCut Audit: ${report.clusterName} ===`)}  ${c.gradeBadge(grade.grade)} ${c.dim(grade.label)}`);
  if (report.cutIdsApplied.length > 0) {
    console.log(`${c.cyan('Simulated Cuts Applied')}: ${report.cutIdsApplied.join(', ')}`);
  }
  console.log(`Graph Size             : ${s.totalNodes} nodes, ${s.totalEdges} attack edges`);
  console.log(
    `Tier Zero Exposure     : ${c.exposureBar(s.tierZeroExposurePct)} ${c.bold(`${s.tierZeroExposurePct}%`)} (${s.compromisedEntries}/${s.totalEntries} entries)`
  );
  console.log(
    `Toxic Combinations     : ${s.toxicCombinations > 0 ? c.red(String(s.toxicCombinations)) : c.green('0')} (Internet -> Tier Zero)`
  );
  console.log(`Shortest Attack Paths  : ${s.totalAttackPaths} (${s.criticalPaths} CRITICAL, ${s.highPaths} HIGH)`);
  console.log(`Tier Zero Reached      : ${s.tierZeroTargetsReached.join(', ') || c.green('None')}`);
  console.log(`Relate Engine Time     : ${c.cyan(`${report.totalRelateMs} ms`)}`);

  if (report.chokePoints.length > 0) {
    console.log(`\n${c.bold('--- Top Verified Choke Points (Counterfactual Relate MVCC Cuts) ---')}`);
    for (const [idx, cp] of report.chokePoints.slice(0, 6).entries()) {
      console.log(
        `  #${idx + 1} [${c.severity(cp.severity)}] ${cp.title}\n` +
          `      ${c.dim(`cutId=${cp.cutId}`)} | breaks ${c.green(`${cp.pathsBroken}/${cp.totalPathsBefore}`)} paths (${cp.riskReductionPct}% risk drop, ${cp.toxicBroken} toxic) | ${c.dim(`${cp.sourceFile}:${cp.sourceLine}`)}`
      );
    }
  }

  if (report.minimalCutPlan.length > 0) {
    console.log(`\n${c.bold('--- Minimal-Cut Remediation Plan (to 0% Tier Zero Exposure) ---')}`);
    for (const step of report.minimalCutPlan) {
      console.log(
        `  Step ${step.step}: ${step.title} -> ${c.green(`-${step.pathsBrokenThisStep} paths`)} (${step.pathsRemainingAfter} left, ${step.exposurePctAfter}% exposure)`
      );
      console.log(`          ${c.dim(`Fix: ${step.patch.split('\n')[0]}`)}`);
    }
  }

  if (report.paths.length > 0) {
    console.log(`\n${c.bold('--- Shortest Attack Paths (Top 8) ---')}`);
    for (const p of report.paths.slice(0, 8)) {
      const tag = p.isToxicCombination ? c.severity('TOXIC') : c.severity(p.severity);
      const chain = p.nodes.map((n) => `${n.kind}/${n.name}`).join(' -> ');
      console.log(`  [${tag} | ${p.hops} hops] ${chain}`);
    }
  }
  console.log('');
}

async function main(): Promise<void> {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === '--help' || cmd === '-h') {
    printHelp();
    return;
  }
  if (cmd === '--version' || cmd === '-v') {
    console.log('kubecut 1.0.0');
    return;
  }

  const { positional, flags } = parseFlags(rest);
  if (flags.help) {
    printHelp();
    return;
  }

  const colors = createColors(shouldUseColor(Boolean(flags['no-color'])));

  switch (cmd) {
    case 'scan': {
      if (positional.length === 0) {
        console.error('Usage: kubecut scan <paths... | -> [--out <file.rl>] [--audit] [--format terminal|json|sarif|markdown]');
        process.exit(1);
      }
      const inputs = await loadManifestInputsWithStdin(positional);
      if (inputs.length === 0) {
        console.error('No YAML or JSON manifest files found in target path(s) or stdin.');
        process.exit(1);
      }

      const fmt = typeof flags.format === 'string' ? flags.format : 'terminal';
      const isMachineFmt = fmt === 'json' || fmt === 'sarif' || fmt === 'markdown';
      const explicitOut = typeof flags.out === 'string' ? flags.out : undefined;
      const reportOutPath =
        explicitOut && Boolean(flags.audit) && isMachineFmt && !explicitOut.toLowerCase().endsWith('.rl')
          ? explicitOut
          : undefined;
      const storeOutPath = reportOutPath ? undefined : explicitOut;
      const ephemeralAuditOnly = Boolean(flags.audit) && !storeOutPath;
      const outPath = storeOutPath ?? 'kubecut-audit.rl';
      const clusterName =
        typeof flags.name === 'string'
          ? flags.name
          : ephemeralAuditOnly
            ? path.basename(positional[0] === '-' ? 'stdin-cluster' : positional[0]).replace(/\.(ya?ml|json|tf)$/i, '')
            : path.basename(outPath, '.rl');

      const compiled = compileClusterGraph(clusterName, inputs);
      const logInfo = (msg: string) => (isMachineFmt && !reportOutPath ? console.error(msg) : console.log(msg));

      let audit: AuditReport;
      let ingestMs: number;
      if (ephemeralAuditOnly) {
        const memDriver = await createNativeMemoryDriver();
        try {
          const res = await ingestGraphToRelate(memDriver, compiled, {
            includeFulltext: false,
            slim: true,
          });
          ingestMs = res.ingestMs;
          const analyzer = new RelateAttackAnalyzer(memDriver, compiled);
          audit = await analyzer.runAudit({ cutIds: parseCutIdsFlag(flags.cut) });
        } finally {
          await memDriver.close();
        }
        logInfo(
          `Scanned ${compiled.stats.resourcesParsed} resources in memory (${compiled.stats.parseMs}ms parse, ${compiled.stats.compileMs}ms compile, ${ingestMs}ms Relate ingest)`
        );
      } else {
        const absOut = path.resolve(outPath);
        fs.mkdirSync(path.dirname(absOut), { recursive: true });
        if (fs.existsSync(absOut)) fs.unlinkSync(absOut);

        const driver = new NativeRelateDriver(absOut);
        try {
          const res = await ingestGraphToRelate(driver, compiled);
          ingestMs = res.ingestMs;
          const analyzer = new RelateAttackAnalyzer(driver, compiled);
          audit = await analyzer.runAudit({ cutIds: parseCutIdsFlag(flags.cut) });
        } finally {
          await driver.close();
        }

        const sizeKb = (fs.statSync(absOut).size / 1024).toFixed(1);
        logInfo(
          `Scanned ${compiled.stats.resourcesParsed} resources (${compiled.stats.parseMs}ms parse, ${compiled.stats.compileMs}ms compile, ${ingestMs}ms Relate ingest)`
        );
        logInfo(`Saved single-file Relate store: ${absOut} (${sizeKb} KB)`);
      }

      if (fmt === 'json') {
        writeOutputOrStdout(JSON.stringify(audit, null, 2), reportOutPath);
      } else if (fmt === 'sarif') {
        writeOutputOrStdout(JSON.stringify(formatAuditAsSarif(audit), null, 2), reportOutPath);
      } else if (fmt === 'markdown') {
        writeOutputOrStdout(formatAuditAsMarkdown(audit), reportOutPath);
      } else {
        printTerminalAudit(audit, colors);
      }

      evaluatePolicyGates(audit, flags, colors);
      return;
    }

    case 'audit': {
      const storePath = positional[0];
      if (!storePath) {
        console.error('Usage: kubecut audit <file.rl> [--format terminal|json|sarif|markdown] [--out <file>] [--cut id1,id2]');
        process.exit(1);
      }
      const cutIds = parseCutIdsFlag(flags.cut);
      const driver = new NativeRelateDriver(path.resolve(storePath), { readOnly: true });
      const analyzer = new RelateAttackAnalyzer(driver);
      const report = await analyzer.runAudit({ cutIds });
      await driver.close();

      const fmt = typeof flags.format === 'string' ? flags.format : 'terminal';
      if (fmt === 'json') {
        writeOutputOrStdout(JSON.stringify(report, null, 2), flags.out);
      } else if (fmt === 'sarif') {
        writeOutputOrStdout(JSON.stringify(formatAuditAsSarif(report), null, 2), flags.out);
      } else if (fmt === 'markdown') {
        writeOutputOrStdout(formatAuditAsMarkdown(report), flags.out);
      } else {
        printTerminalAudit(report, colors);
      }

      evaluatePolicyGates(report, flags, colors);
      return;
    }

    case 'summary': {
      const storePath = positional[0];
      if (!storePath) {
        console.error('Usage: kubecut summary <file.rl> [--cut id1,id2] [--format terminal|json]');
        process.exit(1);
      }
      const cutIds = parseCutIdsFlag(flags.cut);
      const driver = new NativeRelateDriver(path.resolve(storePath), { readOnly: true });
      let report: AuditReport;
      try {
        const analyzer = new RelateAttackAnalyzer(driver);
        // Evaluate top 25 counterfactual candidates before slicing top 3 so fallback-bypass traps
        // never displace true high-impact choke points in summary output!
        report = await analyzer.runAudit({ cutIds, computeMinimalCut: false, maxChokeCandidates: 25 });
      } finally {
        await driver.close();
      }

      const grade = computeRiskGrade(report);
      const mitreCounts = new Map<string, number>();
      for (const p of report.paths) {
        for (const st of p.steps) {
          const k = `${st.mitreId} (${st.technique})`;
          mitreCounts.set(k, (mitreCounts.get(k) ?? 0) + 1);
        }
      }
      const topMitre = [...mitreCounts.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 3)
        .map(([technique, count]) => ({ technique, count }));

      if (flags.format === 'json') {
        console.log(
          JSON.stringify(
            {
              clusterName: report.clusterName,
              riskGrade: grade,
              summary: report.summary,
              topMitre,
              topChokePoints: report.chokePoints.slice(0, 3),
              relateMs: report.totalRelateMs,
            },
            null,
            2
          )
        );
        return;
      }

      const s = report.summary;
      console.log(`\n${colors.bold(report.clusterName)}  ${colors.gradeBadge(grade.grade)} ${colors.dim(grade.label)}`);
      console.log(
        `Exposure : ${colors.exposureBar(s.tierZeroExposurePct)} ${colors.bold(`${s.tierZeroExposurePct}%`)} (${s.compromisedEntries}/${s.totalEntries} footholds -> Tier Zero)`
      );
      console.log(
        `Risk     : ${s.toxicCombinations > 0 ? colors.red(`${s.toxicCombinations} toxic`) : colors.green('0 toxic')} · ${s.totalAttackPaths} paths (${s.criticalPaths} CRIT, ${s.highPaths} HIGH) · Targets: ${s.tierZeroTargetsReached.join(', ') || 'None'}`
      );
      console.log(`Engine   : ${s.totalNodes} nodes, ${s.totalEdges} edges · Relate ${colors.cyan(`${report.totalRelateMs} ms`)}`);
      if (topMitre.length > 0) {
        console.log(`MITRE    : ${topMitre.map((m) => `${m.technique} x${m.count}`).join(' | ')}`);
      }
      if (report.chokePoints.length > 0) {
        console.log(`\n${colors.bold('Top 3 Choke Points:')}`);
        for (const [i, cp] of report.chokePoints.slice(0, 3).entries()) {
          console.log(
            `  #${i + 1} ${cp.cutId} -> ${colors.green(`-${cp.pathsBroken} paths (-${cp.riskReductionPct}%)`)}  ${colors.dim(cp.title)}`
          );
        }
        console.log(`\n${colors.dim(`Next: kubecut fix ${storePath}  |  kubecut explain ${storePath} ${report.chokePoints[0].cutId}`)}\n`);
      } else {
        console.log('');
      }
      return;
    }

    case 'explain': {
      const [storePath, cutId] = positional;
      if (!storePath || !cutId) {
        console.error('Usage: kubecut explain <file.rl> <cutId> [--cut id1,id2] [--format terminal|json|markdown]');
        process.exit(1);
      }
      const existingCutIds = parseCutIdsFlag(flags.cut);
      const driver = new NativeRelateDriver(path.resolve(storePath), { readOnly: true });
      const analyzer = new RelateAttackAnalyzer(driver);
      const exp = await analyzer.explainChokePoint(cutId, existingCutIds);
      await driver.close();

      const fmt = typeof flags.format === 'string' ? flags.format : 'terminal';
      if (fmt === 'json') {
        console.log(JSON.stringify(exp, null, 2));
        return;
      }
      if (fmt === 'markdown') {
        const md = [
          `## Choke-Point Explanation: \`${exp.cutId}\``,
          `- **Remediation:** ${exp.title} (\`${exp.severity}\`, \`${exp.sourceFile}:${exp.sourceLine}\`)`,
          `- **Impact:** ${exp.impact.pathsBefore} -> ${exp.impact.pathsAfter} paths (**-${exp.impact.pathsEliminated} eliminated**, **${exp.impact.reroutedDetoursCount} fallback detours**) | Exposure **${exp.impact.exposureBeforePct}% -> ${exp.impact.exposureAfterPct}%**`,
          `- **Recommended Companion Cut:** ${exp.recommendedCompanionCutId ? `\`${exp.recommendedCompanionCutId}\`` : 'None needed'}`,
          '',
          '```yaml',
          exp.patch,
          '```',
        ].join('\n');
        console.log(md);
        return;
      }

      console.log(`\n${colors.bold(`=== Choke-Point Explain: ${exp.cutId} ===`)} [${colors.severity(exp.severity)}]`);
      console.log(`Title        : ${exp.title}`);
      console.log(`Location     : ${exp.sourceFile}:${exp.sourceLine} (${exp.resourceRef}, ${exp.edgeCount} edge(s))`);
      console.log(
        `MITRE ATT&CK : ${exp.mitreContext.map((m) => `${m.mitreId} ${m.technique} [${m.layer}]`).join(' | ')}`
      );
      console.log(
        `Impact       : Paths ${exp.impact.pathsBefore} -> ${exp.impact.pathsAfter} (${colors.green(`-${exp.impact.pathsEliminated} eliminated`)}, ${exp.impact.reroutedDetoursCount > 0 ? colors.yellow(`${exp.impact.reroutedDetoursCount} fallback detours`) : colors.green('0 detours')})`
      );
      console.log(
        `Exposure     : ${exp.impact.exposureBeforePct}% -> ${exp.impact.exposureAfterPct}% | Toxic ${exp.impact.toxicBefore} -> ${exp.impact.toxicAfter} | Relate ${colors.cyan(`${exp.relateQueryMs} ms`)}`
      );

      if (exp.eliminatedPaths.length > 0) {
        console.log(`\n${colors.bold(`Eliminated Paths (${exp.eliminatedPaths.length}):`)}`);
        for (const p of exp.eliminatedPaths.slice(0, 10)) {
          console.log(`  ${colors.green('-')} [${p.hops}h] ${p.nodes.map((n) => `${n.kind}/${n.name}`).join(' -> ')}`);
        }
      }
      if (exp.fallbackDetours.length > 0) {
        console.log(`\n${colors.bold(`Surviving Fallback Detours Revealed (${exp.fallbackDetours.length}):`)}`);
        for (const d of exp.fallbackDetours.slice(0, 10)) {
          console.log(
            `  ${colors.yellow('~')} ${d.entryName} -> ${d.targetName} (${d.beforeHops}h -> ${d.afterHops}h, ${d.hopDelta >= 0 ? `+${d.hopDelta}` : d.hopDelta}h)`
          );
          console.log(`      BEFORE: ${colors.dim(d.beforeChain.join(' -> '))}`);
          console.log(`      AFTER : ${d.afterChain.join(' -> ')}`);
        }
        if (exp.recommendedCompanionCutId) {
          console.log(
            `\n  ${colors.yellow('Recommended companion cut to seal bypasses:')} ${colors.bold(exp.recommendedCompanionCutId)}`
          );
        }
      }
      console.log(`\n${colors.bold('Remediation Patch:')}\n${exp.patch}\n`);
      return;
    }

    case 'fix': {
      const storePath = positional[0];
      if (!storePath) {
        console.error('Usage: kubecut fix <file.rl> [--out remediation.sh] [--format shell|yaml|markdown] [--apply]');
        process.exit(1);
      }
      const cutIds = parseCutIdsFlag(flags.cut);
      const driver = new NativeRelateDriver(path.resolve(storePath), { readOnly: true });
      const analyzer = new RelateAttackAnalyzer(driver);
      const report = await analyzer.runAudit({ cutIds, computeMinimalCut: true });
      await driver.close();

      const fmt = typeof flags.format === 'string' ? flags.format : 'shell';
      let content: string;
      if (fmt === 'yaml') {
        content = formatRemediationYamlPlan(report);
      } else if (fmt === 'markdown') {
        content = formatAuditAsMarkdown(report);
      } else {
        content = formatRemediationScript(report, {
          storePath,
          applyByDefault: Boolean(flags.apply),
        });
      }

      writeOutputOrStdout(content, flags.out, fmt === 'shell');
      if (typeof flags.out === 'string') {
        const finalExp =
          report.minimalCutPlan.length > 0
            ? report.minimalCutPlan[report.minimalCutPlan.length - 1].exposurePctAfter
            : report.summary.tierZeroExposurePct;
        console.error(
          `Wrote ${report.minimalCutPlan.length}-step remediation plan to ${path.resolve(flags.out)} (${report.summary.tierZeroExposurePct}% -> ${finalExp}% exposure).`
        );
        if (fmt === 'shell') {
          console.error(`Preview: bash ${flags.out}  |  Apply live: DRY_RUN=0 bash ${flags.out}`);
        }
      }
      return;
    }

    case 'blast-radius': {
      const [storePath, asset] = positional;
      if (!storePath || !asset) {
        console.error('Usage: kubecut blast-radius <file.rl> <asset-id-or-name> [--cut id1,id2] [--format terminal|json]');
        process.exit(1);
      }
      const driver = new NativeRelateDriver(path.resolve(storePath), { readOnly: true });
      const analyzer = new RelateAttackAnalyzer(driver);
      const report = await analyzer.analyzeBlastRadius(asset, parseCutIdsFlag(flags.cut));
      await driver.close();

      if (flags.format === 'json') {
        console.log(JSON.stringify(report, null, 2));
        return;
      }
      console.log(`\n${colors.bold(`=== Blast Radius: ${report.sourceNode.kind}/${report.sourceNode.namespace}/${report.sourceNode.name} ===`)}`);
      console.log(`Relate Query Time  : ${colors.cyan(`${report.telemetry.elapsedMs} ms`)}`);
      console.log(`Reachable Assets   : ${report.reachableCount}`);
      console.log(`Tier Zero Reached  : ${report.tierZeroReachable.map((n) => n.name).join(', ') || colors.green('None')}`);
      console.log(`Reachable Secrets  : ${report.reachableSecrets.map((n) => `${n.namespace}/${n.name}`).join(', ') || 'None'}`);
      console.log(`Reachable CloudIAM : ${report.reachableCloudRoles.map((n) => n.name).join(', ') || 'None'}`);
      console.log(`Reachable Workloads: ${report.reachableWorkloads.map((n) => `${n.namespace}/${n.name}`).join(', ') || 'None'}`);
      for (const p of report.paths.slice(0, 10)) {
        console.log(`  [${p.hops} hops] ${p.nodes.map((n) => `${n.kind}/${n.name}`).join(' -> ')}`);
      }
      console.log('');
      return;
    }

    case 'diff': {
      const [basePath, headPath] = positional;
      if (!basePath || !headPath) {
        console.error('Usage: kubecut diff <base-path> <head-path> [--format terminal|markdown|json] [--out <file>] [--fail-on-new]');
        process.exit(1);
      }
      const baseInputs = loadManifestInputs([basePath]);
      const headInputs = loadManifestInputs([headPath]);
      const diff = await diffManifestsWithRelate(createNativeMemoryDriver, baseInputs, headInputs);

      const fmt = typeof flags.format === 'string' ? flags.format : 'terminal';
      if (fmt === 'json') {
        writeOutputOrStdout(JSON.stringify(diff, null, 2), flags.out);
      } else if (fmt === 'markdown') {
        writeOutputOrStdout(formatDiffAsMarkdown(diff), flags.out);
      } else {
        const verdictStr = diff.verdict === 'FAIL' ? colors.red('FAIL') : colors.green('PASS');
        console.log(`\n${colors.bold('=== KubeCut PR Security Diff:')} ${verdictStr} ${colors.bold('===')}`);
        console.log(
          `Tier Zero Exposure: ${diff.baseSummary.tierZeroExposurePct}% -> ${diff.headSummary.tierZeroExposurePct}% (${diff.riskDeltaPct >= 0 ? '+' : ''}${diff.riskDeltaPct}%)`
        );
        console.log(
          `Introduced Paths: ${diff.introducedPaths.length} | Resolved: ${diff.resolvedPaths.length} | Persisting: ${diff.persistingPaths}`
        );
        for (const p of diff.introducedPaths) {
          console.log(
            `  ${colors.red(`[NEW ${p.hops} hops]`)} ${p.nodes.map((n) => `${n.kind}/${n.name}`).join(' -> ')}`
          );
        }
        console.log('');
      }
      if (flags['fail-on-new'] && diff.verdict === 'FAIL') {
        process.exit(1);
      }
      return;
    }

    case 'cypher': {
      const [storePath, query] = positional;
      if (!storePath || !query) {
        console.error('Usage: kubecut cypher <file.rl> "<CYPHER>"');
        process.exit(1);
      }
      const driver = new NativeRelateDriver(path.resolve(storePath), { readOnly: true });
      const res = await driver.query(query);
      await driver.close();
      console.log(
        JSON.stringify(
          { columns: res.columns, rowCount: res.rows.length, elapsedMs: res.elapsedMs, rows: res.rows },
          null,
          2
        )
      );
      return;
    }

    case 'mcp': {
      const storePath = positional[0] ? path.resolve(positional[0]) : undefined;
      // Lazy-load @modelcontextprotocol/sdk + zod only for `kubecut mcp` (~240ms faster cold CLI!)
      const { startMcpServer } = await import('./mcpServer.js');
      await startMcpServer(storePath);
      return;
    }

    case 'init-mcp': {
      const client = typeof flags.client === 'string' ? flags.client.toLowerCase() : 'claude';
      const storeArg = positional[0];
      const cliEntry = fileURLToPath(import.meta.url).replace(/\\/g, '/');
      const args = storeArg
        ? [cliEntry, 'mcp', path.resolve(storeArg).replace(/\\/g, '/')]
        : [cliEntry, 'mcp'];
      const kubecutEntry = {
        command: 'node',
        args,
      };
      if (client === 'codex') {
        console.log(`codex mcp add kubecut -- node ${args.map((a) => JSON.stringify(a)).join(' ')}`);
        return;
      }
      const targetFile = client === 'cursor' ? '.cursor/mcp.json' : '.mcp.json';
      if (flags.write) {
        const abs = path.resolve(targetFile);
        fs.mkdirSync(path.dirname(abs), { recursive: true });
        let merged: Record<string, unknown> = { mcpServers: { kubecut: kubecutEntry } };
        if (fs.existsSync(abs)) {
          try {
            const existing = JSON.parse(fs.readFileSync(abs, 'utf-8')) as Record<string, unknown>;
            const existingServers =
              existing && typeof existing.mcpServers === 'object' && existing.mcpServers !== null
                ? (existing.mcpServers as Record<string, unknown>)
                : {};
            merged = {
              ...existing,
              mcpServers: { ...existingServers, kubecut: kubecutEntry },
            };
          } catch {
            // If existing file is malformed JSON, overwrite cleanly
          }
        }
        fs.writeFileSync(abs, `${JSON.stringify(merged, null, 2)}\n`, 'utf-8');
        console.log(`Wrote MCP configuration for ${client} to ${abs}`);
      } else {
        const jsonText = `${JSON.stringify({ mcpServers: { kubecut: kubecutEntry } }, null, 2)}\n`;
        console.log(`# Save as ${targetFile} (or run with --write):\n${jsonText}`);
      }
      return;
    }

    case 'benchmark': {
      console.log('\n=== Part 1: 30-Scenario Security Accuracy Benchmark (Flat Single-Hop Linter vs KubeCut on Relate) ===');
      const acc = await runAccuracyBenchmark(createNativeMemoryDriver);
      console.log(
        `KubeCut (Relate Graph) : ${acc.relate.correct}/${acc.totalScenarios} (${acc.relate.accuracyPct}% accuracy | Precision ${acc.relate.precisionPct}% | Recall ${acc.relate.recallPct}% | FP=${acc.relate.fp}, FN=${acc.relate.fn} | Median Query=${acc.relate.medianQueryMs} ms)`
      );
      console.log(
        `Flat Single-Hop Linter : ${acc.flatBaseline.correct}/${acc.totalScenarios} (${acc.flatBaseline.accuracyPct}% accuracy | Precision ${acc.flatBaseline.precisionPct}% | Recall ${acc.flatBaseline.recallPct}% | FP=${acc.flatBaseline.fp}, FN=${acc.flatBaseline.fn})`
      );
      console.log('\nScenario Breakdown:');
      for (const r of acc.results) {
        const relMark = r.relateCorrect ? 'PASS' : 'FAIL';
        const flatMark = r.flatCorrect ? 'PASS' : 'MISS';
        console.log(
          `  ${r.id.padEnd(6)} | ${r.category.padEnd(16)} | Relate=${relMark} (${String(r.shortestHops ?? '-').padStart(2)} hops, ${r.relateQueryMs.toFixed(2)}ms) | Flat=${flatMark} | ${r.name}`
        );
      }

      const scaleNs = Number(flags['scale-ns'] ?? 16);
      const scaleSvc = Number(flags['scale-svc'] ?? 10);
      console.log(`\n=== Part 2: Enterprise-Scale Performance Benchmark (${scaleNs} namespaces x ${scaleSvc} services) ===`);
      const entInputs = generateEnterpriseClusterYaml(scaleNs, scaleSvc);
      const compiled = compileClusterGraph('enterprise-scale', entInputs);
      const memDriver = await createNativeMemoryDriver();
      const { ingestMs } = await ingestGraphToRelate(memDriver, compiled, { includeFulltext: false, slim: true });
      const analyzer = new RelateAttackAnalyzer(memDriver, compiled);
      const audit = await analyzer.runAudit({ computeMinimalCut: true });
      await memDriver.close();

      console.log(`Resources Parsed       : ${compiled.stats.resourcesParsed} K8s + Cloud IAM manifests`);
      console.log(`Relate Graph Size      : ${audit.summary.totalNodes} nodes, ${audit.summary.totalEdges} attack edges`);
      console.log(`YAML Parse Time        : ${compiled.stats.parseMs} ms`);
      console.log(`Graph Compile Time     : ${compiled.stats.compileMs} ms`);
      console.log(`Relate Bulk Ingest     : ${ingestMs} ms`);
      console.log(`Shortest-Path Query    : ${audit.telemetry[0]?.elapsedMs ?? 0} ms (${audit.summary.totalAttackPaths} paths found)`);
      console.log(`Full Audit + Min-Cut   : ${audit.totalRelateMs} ms total across all Relate queries`);
      if (audit.minimalCutPlan.length > 0) {
        console.log(
          `Minimal-Cut Solution   : ${audit.minimalCutPlan.length} remediation(s) drop Tier Zero exposure from ${audit.summary.tierZeroExposurePct}% -> ${audit.minimalCutPlan[audit.minimalCutPlan.length - 1].exposurePctAfter}%`
        );
      }
      console.log('');
      if (acc.relate.correct < acc.totalScenarios) {
        console.error(
          `Accuracy regression detected: ${acc.relate.correct}/${acc.totalScenarios} (${acc.relate.accuracyPct}%)`
        );
        process.exit(1);
      }
      return;
    }

    case 'generate-stores': {
      const rootDir = process.cwd();
      const storesDir = path.join(rootDir, 'stores');
      const examplesDir = path.join(rootDir, 'examples');
      fs.mkdirSync(storesDir, { recursive: true });
      fs.mkdirSync(examplesDir, { recursive: true });

      for (const preset of PRESET_CLUSTERS) {
        for (const inp of preset.inputs) {
          fs.writeFileSync(path.join(examplesDir, inp.filename), inp.content, 'utf-8');
        }

        const rlPath = path.join(rootDir, preset.storeFile);
        if (fs.existsSync(rlPath)) fs.unlinkSync(rlPath);

        const compiled = compileClusterGraph(preset.id, preset.inputs);
        const driver = new NativeRelateDriver(rlPath);
        const { ingestMs } = await ingestGraphToRelate(driver, compiled);
        const analyzer = new RelateAttackAnalyzer(driver, compiled);
        const audit = await analyzer.runAudit();
        await driver.close();

        const kb = (fs.statSync(rlPath).size / 1024).toFixed(1);
        console.log(
          `Generated ${preset.storeFile} (${kb} KB) — ${audit.summary.totalNodes} nodes, ${audit.summary.totalEdges} edges, ${audit.summary.totalAttackPaths} paths (${audit.summary.toxicCombinations} toxic), ${audit.minimalCutPlan.length} minimal-cut fixes | ingest ${ingestMs}ms, audit ${audit.totalRelateMs}ms`
        );
      }

      const prDir = path.join(examplesDir, 'pr-diff');
      fs.mkdirSync(prDir, { recursive: true });
      const baseYaml = `apiVersion: v1
kind: Namespace
metadata:
  name: prod
  labels:
    pod-security.kubernetes.io/enforce: restricted
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: api-sa, namespace: prod }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: release-sa, namespace: prod }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: public-api
  namespace: prod
  labels: { app: public-api }
spec:
  template:
    metadata: { labels: { app: public-api } }
    spec:
      serviceAccountName: api-sa
      containers: [{ name: api, image: acme/api:1.2 }]
---
apiVersion: v1
kind: Service
metadata: { name: public-api-lb, namespace: prod }
spec:
  type: LoadBalancer
  selector: { app: public-api }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: release-bot
  namespace: prod
  labels: { app: release-bot }
spec:
  template:
    metadata: { labels: { app: release-bot } }
    spec:
      serviceAccountName: release-sa
      containers: [{ name: bot, image: acme/release-bot:2.0 }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: release-bot-admin }
subjects: [{ kind: ServiceAccount, name: release-sa, namespace: prod }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin }
`;
      const headYaml = `${baseYaml}---
# PR #412 accidentally adds pods/exec for "quick debugging"
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: api-debug-helper, namespace: prod }
rules:
  - apiGroups: [""]
    resources: ["pods/exec"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: api-debug-binding, namespace: prod }
subjects: [{ kind: ServiceAccount, name: api-sa, namespace: prod }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: api-debug-helper }
`;
      fs.writeFileSync(path.join(prDir, 'base.yaml'), baseYaml, 'utf-8');
      fs.writeFileSync(path.join(prDir, 'head-risky-pr.yaml'), headYaml, 'utf-8');
      console.log('Generated examples/pr-diff/{base.yaml,head-risky-pr.yaml}');
      return;
    }

    default:
      console.error(`Unknown command: ${cmd}`);
      printHelp();
      process.exit(1);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
