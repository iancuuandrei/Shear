#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  type AuditReport,
  type AvailabilityRequirement,
  type AvailabilityVerificationResult,
  type BisectMode,
  type ClusterRegistryEntry,
  type CollectorSourceKind,
  type CompiledGraph,
  type CostAwareAuditOptions,
  type GraphEdge,
  type RegionSuperShard,
  type RelateDriver,
  type RemediationOptimalityCertificate,
  type RuntimeTelemetrySummary,
  type ShardPortalSummary,
  type VexAssertion,
  type ZeroDowntimePlanSummary,
} from '@shear/core';
import { createColors, shouldUseColor } from './ansi.js';
import type { CollectOptions } from './collectors/orchestrator.js';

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
  'virtual-patch-only',
  'zero-downtime',
  'strict-zero-disruption',
  'anytime-sequence',
  'surgical-revert',
  'allow-precursor-revert',
  'prefer-first-introduction',
  'hierarchical',
  'min-cut',
  'k8s',
  'aws',
  'gcp',
  'azure',
  'all-providers',
  'fail-on-drift',
  'allow-live-collect',
  'allow-write',
  'source-inventory-complete',
  'require-optimal',
]);

/** Flags that accept either an optional value (`--github org`) or bare boolean presence (`--github --replay-fixtures`). */
const OPTIONAL_VALUE_FLAGS = new Set(['github', 'okta']);

/** Flags that strictly require a non-empty value (missing value MUST fail with exit code 1). */
const VALUE_FLAGS = new Set([
  'out',
  'format',
  'name',
  'sbom',
  'kev',
  'epss',
  'vex',
  'source-dir',
  'scip',
  'govulncheck',
  'runtime-trace',
  'vex-out',
  'hubble',
  'tetragon',
  'falco',
  'window-seconds',
  'exposure-model',
  'objective',
  'max-disrupted-rps',
  'repo',
  'cut',
  'fail-on-exposure',
  'concurrency',
  'account-timeout',
  'replay-fixtures',
  'record-fixtures',
  'cache-dir',
  'max-cache-age-ms',
  'ca-bundle',
  'proxy',
  'no-proxy',
  'kubeconfig',
  'contexts',
  'aws-accounts',
  'aws-role-arn',
  'aws-role-name',
  'aws-external-id',
  'aws-region',
  'gcp-projects',
  'gcp-org',
  'azure-subscriptions',
  'ledger',
  'interval',
  'iterations',
  'replay-sequence',
  'webhook',
  'min-epss',
  'min-cvss',
  'limit',
  'purl',
  'pkg',
  'cve',
  'class',
  'timeout-ms',
  'preserve',
  'reuse',
  'max-subproblems',
  'max-states',
  'max-representatives',
  'patched-out',
  'patched-overlay-out',
  'baseline',
  'baseline-manifests',
  'regions',
  'global-iam',
  'mode',
  'entry',
  'target',
  'client',
  'scale-ns',
  'scale-svc',
  'allowed-output-root',
]);

const SHORT_ALIASES: Record<string, string> = {
  '-o': 'out',
  '-f': 'format',
  '-h': 'help',
  '-v': 'version',
};

function parseFlags(args: string[], valueFlags = VALUE_FLAGS): { positional: string[]; flags: Record<string, string | boolean> } {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  let afterDoubleDash = false;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (afterDoubleDash) {
      positional.push(a);
      continue;
    }
    if (a === '--') {
      afterDoubleDash = true;
      continue;
    }
    if (a === '-') {
      positional.push(a);
      continue;
    }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq > 2) {
        const key = a.slice(2, eq);
        const val = a.slice(eq + 1);
        if (!BOOLEAN_FLAGS.has(key) && !OPTIONAL_VALUE_FLAGS.has(key) && !valueFlags.has(key)) {
          throw new Error(`Unknown flag: --${key}`);
        }
        if (BOOLEAN_FLAGS.has(key)) {
          const lower = val.toLowerCase();
          if (lower === 'true' || lower === '1') {
            flags[key] = true;
          } else if (lower === 'false' || lower === '0') {
            flags[key] = false;
          } else {
            throw new Error(`Invalid boolean value for --${key}: "${val}" (expected true|false)`);
          }
          continue;
        }
        if (val.trim() === '') {
          throw new Error(`Flag --${key} requires a non-empty value.`);
        }
        flags[key] = val;
        continue;
      }

      const key = a.slice(2);
      if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = true;
        continue;
      }
      if (OPTIONAL_VALUE_FLAGS.has(key)) {
        const next = args[i + 1];
        if (next !== undefined && next !== '' && !next.startsWith('-')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
        continue;
      }
      if (valueFlags.has(key)) {
        const next = args[i + 1];
        if (next === undefined || next === '' || (next !== '-' && next.startsWith('-'))) {
          throw new Error(`Missing value for flag --${key}.`);
        }
        flags[key] = next;
        i++;
        continue;
      }
      throw new Error(`Unknown flag: --${key}`);
    } else if (SHORT_ALIASES[a]) {
      const key = SHORT_ALIASES[a];
      if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = true;
      } else {
        const next = args[i + 1];
        if (next === undefined || next === '' || (next !== '-' && next.startsWith('-'))) {
          throw new Error(`Missing value for flag ${a} (--${key}).`);
        }
        flags[key] = next;
        i++;
      }
    } else if (a.startsWith('-')) {
      throw new Error(`Unknown flag: ${a}`);
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

function parseOptionalNumberFlag(
  flags: Record<string, string | boolean>,
  name: string,
  bounds?: { min?: number; max?: number }
): number | undefined {
  const raw = flags[name];
  if (raw === undefined) return undefined;
  if (typeof raw !== 'string' || raw.trim() === '') {
    throw new Error(`Flag --${name} requires a numeric value.`);
  }
  const num = Number(raw);
  if (!Number.isFinite(num)) {
    throw new Error(`Invalid numeric value for --${name}: "${raw}".`);
  }
  if (bounds?.min !== undefined && num < bounds.min) {
    throw new Error(`Invalid value for --${name}: ${num} (must be >= ${bounds.min}).`);
  }
  if (bounds?.max !== undefined && num > bounds.max) {
    throw new Error(`Invalid value for --${name}: ${num} (must be <= ${bounds.max}).`);
  }
  return num;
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
  console.log(`Shear v1.0.0 — Zero-Server Kubernetes, Multi-Cloud IaC, Enterprise IdP/SCP, Live Collectors, L7 Mesh/eBPF, Polyglot Call-Graph & Temporal Attack-Path Engine (Relate by Neo4j)

Commands:
  shear scan <paths... | -> [--out <file.rl>] [--audit] [--name <cluster>]
               [--sbom <paths>] [--kev <file>] [--epss <file>] [--vex <file>] [--source-dir <dir>]
               [--hubble <ndjson>] [--tetragon <ndjson>] [--falco <ndjson>] [--window-seconds <sec>]
               [--exposure-model cve-gated|assumed-breach] [--objective unweighted|triage|min-cost]
               [--zero-downtime] [--max-disrupted-rps <n>] [--anytime-sequence] [--repo <owner/repo>]
               [--format terminal|json|sarif|markdown] [--fail-on-toxic] [--fail-on-critical] [--fail-on-exposure <pct>]
      Parse K8s YAML/JSON, Istio/Cilium L7 mesh, Multi-Cloud Terraform/HCL (.tf/.tfvars), Okta/Entra IdP & AWS SCP/GCP Deny JSON,
      SBOM/VEX/KEV/EPSS, eBPF telemetry (Hubble/Tetragon/Falco), source code, GitHub Actions/ArgoCD/Flux, stdin (-), & Cloud IAM exports.

  shear collect [--k8s] [--aws] [--gcp] [--azure] [--github <org>] [--okta <domain>] [--all-providers]
                  [--aws-accounts id1,id2] [--aws-role-arn <arn>] [--aws-external-id <id>] [--aws-region <region>]
                  [--gcp-projects p1,p2] [--gcp-org <orgId>] [--azure-subscriptions s1,s2] [--kubeconfig <path>]
                  [--replay-fixtures <dir>] [--record-fixtures <dir>] [--cache-dir <dir>] [--concurrency <n>]
                  [--out <file.rl>] [--audit] [--name <estate>] [--format terminal|json|sarif|markdown]
                  [--fail-on-toxic] [--fail-on-critical] [--fail-on-exposure <pct>]
      Read-only live multi-cloud / K8s / GitHub / Okta / Entra ID collector (zero extra deps; supports offline --replay-fixtures & LKG cache).

  shear watch --ledger <file.rl> [--interval <sec>] [--iterations <n>] [--replay-sequence <dir>]
                [--cache-dir <dir>] [--webhook <url>] [--fail-on-drift] [--name <estate>] [--format terminal|json]
                [--k8s] [--aws] [--gcp] [--azure] [--github <org>] [--okta <domain>] [--all-providers]
      Continuous read-only drift monitor that appends snapshots to a Bitemporal .rl Ledger and fires M* decay / new Tier-Zero alerts.

  shear audit <file.rl> [--format terminal|json|sarif|markdown] [--out <file>] [--cut id1,id2]
                [--objective unweighted|triage|min-cost] [--fail-on-toxic] [--fail-on-critical] [--fail-on-exposure <pct>]
      Run Tier Zero shortest-path analysis, MVCC choke-point verification, and Safe-CELF minimal-cut remediation.

  shear resilience <file.rl> [--cut id1,id2] [--objective unweighted|triage|min-cost] [--format terminal|json]
      Compute Exact Structural Security Margin (Dinic Min-Cut), Lengauer-Tarjan Dominator Tree, and Anytime Risk-Integral Plan.

  shear callgraph-audit <manifests...> --sbom <path> --source-dir <dir> [--vex-out <file.json>]
                          [--min-epss <0..1>] [--min-cvss <0..10>] [--format terminal|json]
      Polyglot (JS/TS/Python/Go/Java) static call-graph CVE reachability audit + auto-generated OpenVEX suppression document.

  shear history <ledger.rl> [--format terminal|json]
      Inspect Temporal Attack-Graph Ledger commits, blast-radius diffs, and Tier-Zero path timeline across Git history.

  shear bisect <ledger.rl> [--mode path|exposure] [--entry <id>] [--target <id>] [--threshold <pct>]
                 [--surgical-revert] [--allow-precursor-revert] [--prefer-first-introduction] [--format terminal|json]
      O(log T) Relate Temporal Bisection to pinpoint the exact guilty commit + MVCC-verified surgical revert plan.

  shear cve-audit <file.rl> [--min-epss <0..1>] [--min-cvss <0..10>] [--limit <n>] [--format terminal|json]
      Reverse-anchored Tier-Zero CVE reachability audit across Plane-B SBOM/KEV/EPSS/VEX inventory.

  shear zero-day <file.rl> --purl <prefix> [--pkg <name>] [--cve <id>] [--class RCE|CONTAINER_ESCAPE|K8S_CLUSTER_NET_RCE]
                   [--virtual-patch-only] [--format terminal|json|shell]
      Simulate an unpatched zero-day CVE in a rollback-only MVCC transaction and prove architectural virtual-patch cuts.

  shear admit-check <baseline.rl> <proposed-manifest... | -> [--timeout-ms 50] [--format terminal|json]
      Sub-10 ms speculative MVCC Admission / PR Borrow-Checker (exits 0 on ALLOW, 2 on REJECT).

  shear federate <shard1.rl> <shard2.rl...> [--global-iam <file>] [--out federation.rl] [--audit]
                   [--hierarchical] [--regions <n>] [--min-cut] [--format terminal|json]
      Compress N cluster .rl shards into a Flat or 2-Level Hierarchical Portal Super-Graph + Global Minimal-Cut remediation.

  shear summary <file.rl> [--cut id1,id2] [--format terminal|json]
      Ultra-fast executive Risk Grade (A-F) scorecard, exposure bar, and top 3 verified choke points.

  shear explain <file.rl> <cutId> [--cut id1,id2] [--format terminal|json|markdown]
      Show exact paths eliminated, surviving fallback detours (+hop deltas), MITRE context, and companion cut.

  shear fix <file.rl> --preserve <service-contract.json> [--reuse prior-receipt.json] [--out receipt.json] [--timeout-ms n] [--max-subproblems n]
      Compute the minimum-cost modeled deletion plan preserving every declared service operation. Emits JSON.
  shear rbac-repair <roles.yaml> <contract.json> [--patched-out candidate.yaml] [--out receipt.json]
      Plan, render and verify scoped Kubernetes RBAC edits. Both outputs must be new files.
  shear compare-rbac-change <original.yaml> <contract.json> <proposed.yaml> [--out report.json] [--max-representatives n]
      Compare supplied authorizations for an independently authored change. Fails on new grants or broken requirements.
  shear rbac-review <roles.yaml> <contract.json> [--patched-out candidate.yaml] [--out review.json] [--max-states n] [--timeout-ms n]
      Count cheapest repairs, show conditional costs and return a second verified candidate when tied.
  shear verify-rbac-review <roles.yaml> <contract.json> <review.json> [candidate.yaml] [--require-optimal]
      Recheck candidate proofs and recompute the choices. --require-optimal also requires the candidate file.
  shear review-record <history.rl> <manifest.yaml> <contract.json> <review.json>
      Verify a supplied offline RBAC review and record it once in a dedicated local Relate store.
  shear review-history <history.rl> [--left id --right id | --trace id]
      List reviews, compare two IDs, or trace a review's parents, children and edit impacts.
  shear verify-rbac-repair <roles.yaml> <contract.json> <receipt.json> [candidate.yaml] [--require-optimal]
      Replay the proof and check the exact candidate manifest bytes when supplied.
  shear source-repair <kustomize-overlay-dir> <contract.json> [--patched-overlay-out dir] [--out receipt.json] [--timeout-ms n]
      Render a Kustomize overlay, solve protected RBAC repair, synthesize idiomatic RFC 6902 overlay patches, re-render, and independently verify.
  shear verify-source-repair <kustomize-overlay-dir> <contract.json> <receipt.json> [patched-workspace-dir] [--require-optimal]
      Replay Kustomize render, protected RBAC proof, overlay patches, re-render equivalence, and untouched base-file bytes.
  shear verify-repair <file.rl> <service-contract.json> <receipt.json>
      Independently replay the incumbent and search proof against the original inputs.
  shear fix <file.rl> [--out remediation.sh] [--format shell|yaml|markdown] [--cut id1,id2]
              [--objective unweighted|triage|min-cost] [--zero-downtime] [--max-disrupted-rps <n>] [--anytime-sequence] [--apply]
      Generate an executable, dry-run-by-default bash script or YAML plan to reach 0% Tier Zero exposure.

  shear blast-radius <file.rl> <asset-id-or-name> [--cut id1,id2] [--format terminal|json]
      Trace everything reachable if a Workload, ServiceAccount, Node, or CloudRole is compromised.

  shear diff <base-path> <head-path> [--format terminal|markdown|json] [--out <file>] [--fail-on-new]
      Compare baseline vs proposed manifests in isolated Relate graphs and fail CI if new Tier Zero paths open.

  shear cypher <file.rl> "<CYPHER>"
      Execute ad-hoc Cypher 25 directly against a persistent .rl store.

  shear mcp [file.rl]
      Launch the 32-tool stdio MCP server, including local RBAC change comparison, repair review and proof replay.

  shear init-mcp [file.rl] [--client claude|cursor|codex] [--write]
      Print (or write with --write) ready-to-use MCP client config for Claude Code, Cursor, or Codex/Antigravity.

  shear benchmark [--scale-ns 16 --scale-svc 10]
      Run the 30-scenario Security Accuracy Benchmark (Flat Linter vs Relate) + Enterprise Scale test.

  shear capabilities [providerId] [--format terminal|json] [--out <file>]
      Print Shear's machine-readable provider capability matrix, explicit unmodeled fail-closed gaps, and verified third-party conformance vectors.

  shear generate-stores
      Build the pre-populated .rl stores in ./stores/ and example manifests in ./examples/.

Global Flags:
  --no-color   Disable ANSI color output (also honors NO_COLOR environment variable)
  -h, --help   Show this help message
  -v, --version Show version

Exit Codes:
  0  Success / policy gates passed / admit-check ALLOW
  1  Usage/runtime error or PR diff introduced new paths (--fail-on-new)
  2  CI policy gate breached, admit-check REJECT, or watch drift alert (--fail-on-drift)
`);
}

function printTerminalAudit(
  computeRiskGrade: typeof import('@shear/core').computeRiskGrade,
  report: AuditReport,
  c: ReturnType<typeof createColors>
): void {
  const s = report.summary;
  const grade = computeRiskGrade(report);
  console.log(`\n${c.bold(`=== Shear Audit: ${report.clusterName} ===`)}  ${c.gradeBadge(grade.grade)} ${c.dim(grade.label)}`);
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

function parseObjectiveFlag(val: string | boolean | undefined): CostAwareAuditOptions['objective'] {
  if (val === undefined) return 'unweighted';
  if (val === 'triage' || val === 'min-cost' || val === 'unweighted') return val;
  throw new Error(`Invalid --objective value: "${String(val)}" (expected unweighted|triage|min-cost).`);
}

function buildAvailabilityAuditOptions(
  flags: Record<string, string | boolean>,
  objective: CostAwareAuditOptions['objective'],
  runtimeTelemetry?: RuntimeTelemetrySummary
): {
  objective: CostAwareAuditOptions['objective'];
  maxDisruptedRps?: number;
  strictZeroDisruption?: boolean;
  availabilityRequirement?: AvailabilityRequirement;
} {
  const zeroDowntime = Boolean(flags['zero-downtime']);
  const strictFlag = Boolean(flags['strict-zero-disruption']);
  const explicitMaxRps = parseOptionalNumberFlag(flags, 'max-disrupted-rps', { min: 0 });
  // Preserve explicit --max-disrupted-rps even when --zero-downtime is also supplied;
  // default maxDisruptedRps = 0 only when --zero-downtime is passed without an explicit budget.
  const maxDisruptedRps = explicitMaxRps !== undefined ? explicitMaxRps : zeroDowntime ? 0 : undefined;
  const strictZeroDisruption = zeroDowntime || strictFlag || maxDisruptedRps === 0;
  const hasAvailabilityConstraint = zeroDowntime || strictFlag || maxDisruptedRps !== undefined;
  const availabilityRequirement: AvailabilityRequirement | undefined = hasAvailabilityConstraint
    ? {
        maxDisruptedRps: maxDisruptedRps ?? 0,
        strictZeroDisruption,
      }
    : undefined;

  // Always route --zero-downtime / --strict-zero-disruption / --max-disrupted-rps / runtimeTelemetry through the cost/availability-aware solver
  const effectiveObjective: CostAwareAuditOptions['objective'] =
    (hasAvailabilityConstraint || runtimeTelemetry) && objective === 'unweighted'
      ? 'triage'
      : objective;

  return {
    objective: effectiveObjective,
    maxDisruptedRps,
    strictZeroDisruption: hasAvailabilityConstraint ? strictZeroDisruption : undefined,
    availabilityRequirement,
  };
}

function computeIndependentRemediationVerification(
  core: typeof import('@shear/core'),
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
  const exactAfter = core.computeExactUnboundedReachability(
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
    const certRes = core.verifySecurityCertificate(compiledGraph, optimalityCertificate);
    certificateValid = certRes.valid;
    separationCertified = certRes.separationValid;
    kernelErrors.push(...certRes.errors);
  } else {
    const sepCert = core.buildSeparationPartitionCertificate(compiledGraph, appliedCutIds, 'active');
    const sepRes = core.verifySeparationCertificate(compiledGraph, appliedCutIds, sepCert);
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
      const wRes = core.verifyPathWitness(compiledGraph, w, 'active', { nodeById, edgeById });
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

function buildOpenVexExportDocument(assertions: VexAssertion[]): {
  document: Record<string, unknown>;
  warnings: string[];
} {
  const warnings: string[] = [];
  const statements = assertions.map((a) => {
    const products: Array<{ '@id': string; subcomponents?: Array<{ '@id': string }> }> = [];
    const seenProductIds = new Set<string>();
    const fallbackSubs = [...new Set((a.subcomponentPurls ?? []).map((s) => s.trim()).filter(Boolean))];

    if (Array.isArray(a.productScopes) && a.productScopes.length > 0) {
      for (const scope of a.productScopes) {
        const prodId = String(scope.productRef ?? '').trim();
        if (!prodId || seenProductIds.has(prodId)) continue;
        seenProductIds.add(prodId);
        const scopeSubs =
          Array.isArray(scope.subcomponentPurls)
            ? [...new Set(scope.subcomponentPurls.map((s) => s.trim()).filter(Boolean))]
            : fallbackSubs;
        products.push({
          '@id': prodId,
          ...(scopeSubs.length > 0
            ? { subcomponents: scopeSubs.map((subId) => ({ '@id': subId })) }
            : {}),
        });
      }
    } else {
      const refs = [...new Set((a.productRefs ?? []).map((r) => r.trim()).filter(Boolean))];
      for (const ref of refs) {
        if (seenProductIds.has(ref)) continue;
        seenProductIds.add(ref);
        products.push({
          '@id': ref,
          ...(fallbackSubs.length > 0
            ? { subcomponents: fallbackSubs.map((subId) => ({ '@id': subId })) }
            : {}),
        });
      }
    }

    const aliases = [
      ...new Set(
        (a.aliases ?? [])
          .map((al) => String(al).trim())
          .filter((al) => Boolean(al) && al !== a.vulnerabilityId)
      ),
    ];

    let effectiveStatus = a.status;
    let impactStatement = a.impactStatement ?? '';
    const isUnbound = products.length === 0 || a.scopeBound === false;
    if (isUnbound && effectiveStatus === 'not_affected') {
      effectiveStatus = 'under_investigation';
      const downgradeNote =
        'Downgraded from not_affected to under_investigation because no immutable product identifier was bound.';
      impactStatement = impactStatement ? `${impactStatement} ${downgradeNote}` : downgradeNote;
      warnings.push(
        `[OpenVEX] Downgraded unbound not_affected statement for ${a.vulnerabilityId} (workload=${a.workloadId ?? 'unknown'}) to under_investigation: 0 product identifiers.`
      );
    }

    return {
      vulnerability: {
        name: a.vulnerabilityId,
        ...(aliases.length > 0 ? { aliases } : {}),
      },
      aliases,
      products,
      status: effectiveStatus,
      ...(effectiveStatus === 'not_affected'
        ? { justification: a.justification ?? 'vulnerable_code_not_in_execute_path' }
        : {}),
      impact_statement: impactStatement,
      shear_provenance: {
        workloadId: a.workloadId ?? null,
        artifactDigest: a.artifactDigest ?? null,
        inventoryDigest: a.inventoryDigest ?? null,
        entryPointSet: Array.isArray(a.entryPointSet) ? [...a.entryPointSet] : [],
        analysisScope: a.analysisScope ?? null,
      },
    };
  });

  return {
    document: {
      '@context': 'https://openvex.dev/ns/v0.2.0',
      '@id': `https://shear.security/vex/${Date.now()}`,
      author: 'Shear v1.0 Static Call-Graph Reachability Engine',
      timestamp: new Date().toISOString(),
      version: 1,
      statements,
    },
    warnings,
  };
}

function parsePathListFlag(val: string | boolean | undefined): string[] {
  if (typeof val !== 'string') return [];
  return val
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function buildCollectOptionsFromFlags(flags: Record<string, string | boolean>, allProviders: readonly CollectorSourceKind[]): CollectOptions {
  const providers: CollectorSourceKind[] = [];
  if (flags['all-providers']) {
    providers.push(...allProviders);
  } else {
    if (flags.k8s || flags.kubeconfig || flags.contexts) providers.push('k8s');
    if (flags.aws || flags['aws-accounts'] || flags['aws-role-arn']) providers.push('aws');
    if (flags.gcp || flags['gcp-projects'] || flags['gcp-org']) providers.push('gcp');
    if (flags.azure || flags['azure-subscriptions']) providers.push('azure');
    if (flags.github) providers.push('github');
    if (flags.okta) providers.push('okta');
  }

  const opts: CollectOptions = {
    providers: providers.length > 0 ? [...new Set(providers)] : undefined,
    concurrency: parseOptionalNumberFlag(flags, 'concurrency', { min: 1 }),
    accountTimeoutMs: parseOptionalNumberFlag(flags, 'account-timeout', { min: 1 }),
    replayDir: typeof flags['replay-fixtures'] === 'string' ? flags['replay-fixtures'] : undefined,
    recordDir: typeof flags['record-fixtures'] === 'string' ? flags['record-fixtures'] : undefined,
    cacheDir: typeof flags['cache-dir'] === 'string' ? flags['cache-dir'] : undefined,
    maxCacheAgeMs: parseOptionalNumberFlag(flags, 'max-cache-age-ms', { min: 0 }),
  };

  if (
    typeof flags['ca-bundle'] === 'string' ||
    typeof flags.proxy === 'string' ||
    typeof flags['no-proxy'] === 'string'
  ) {
    opts.transportOptions = {
      caBundlePath: typeof flags['ca-bundle'] === 'string' ? flags['ca-bundle'] : undefined,
      proxyUrl: typeof flags.proxy === 'string' ? flags.proxy : undefined,
      noProxy: typeof flags['no-proxy'] === 'string' ? flags['no-proxy'] : undefined,
    };
  }

  const contexts = parsePathListFlag(flags.contexts);
  if (contexts.length > 0 || typeof flags.kubeconfig === 'string') {
    opts.k8s = {
      contexts: contexts.length > 0 ? contexts : undefined,
      kubeconfigPath: typeof flags.kubeconfig === 'string' ? flags.kubeconfig : undefined,
    };
  }

  const awsAccounts = parsePathListFlag(flags['aws-accounts']);
  const awsRoleArn = typeof flags['aws-role-arn'] === 'string' ? flags['aws-role-arn'] : undefined;
  const awsRoleName = typeof flags['aws-role-name'] === 'string' ? flags['aws-role-name'] : undefined;
  const awsExternalId = typeof flags['aws-external-id'] === 'string' ? flags['aws-external-id'] : undefined;
  const awsRegion = typeof flags['aws-region'] === 'string' ? flags['aws-region'] : undefined;
  if (awsAccounts.length > 0 || awsRoleArn || awsRegion) {
    opts.aws = {
      region: awsRegion,
      accounts:
        awsAccounts.length > 0
          ? awsAccounts.map((accountId) => ({
              accountId,
              roleArn:
                awsAccounts.length === 1 && awsRoleArn
                  ? awsRoleArn
                  : awsRoleName
                    ? `arn:aws:iam::${accountId}:role/${awsRoleName}`
                    : awsRoleArn,
              externalId: awsExternalId,
              region: awsRegion,
            }))
          : awsRoleArn
            ? [{ accountId: 'default', roleArn: awsRoleArn, externalId: awsExternalId, region: awsRegion }]
            : undefined,
    };
  }

  const gcpProjects = parsePathListFlag(flags['gcp-projects']);
  const gcpOrg = typeof flags['gcp-org'] === 'string' ? flags['gcp-org'] : undefined;
  if (gcpProjects.length > 0 || gcpOrg) {
    opts.gcp = {
      projects: gcpProjects.length > 0 ? gcpProjects : undefined,
      organizationId: gcpOrg,
    };
  }

  const azureSubs = parsePathListFlag(flags['azure-subscriptions']);
  if (azureSubs.length > 0) {
    opts.azure = { subscriptions: azureSubs };
  }

  if (typeof flags.github === 'string' && flags.github.trim()) {
    const orgs = parsePathListFlag(flags.github);
    opts.github = orgs.length > 1 ? { orgs } : { org: orgs[0] };
  }

  if (typeof flags.okta === 'string' && flags.okta.trim()) {
    const domains = parsePathListFlag(flags.okta);
    opts.okta = domains.length > 1 ? { domains } : { domain: domains[0] };
  }

  return opts;
}

async function main(): Promise<void> {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === '--help' || cmd === '-h') {
    printHelp();
    return;
  }
  if (cmd === '--version' || cmd === '-v') {
    console.log('shear 1.0.0');
    return;
  }

  const { positional, flags } = parseFlags(rest, cmd === 'review-history'
    ? new Set([...VALUE_FLAGS, 'left', 'right', 'trace']) : VALUE_FLAGS);
  if (flags.help) {
    printHelp();
    return;
  }

  const colors = createColors(shouldUseColor(Boolean(flags['no-color'])));
  if ('require-optimal' in flags && !['verify-rbac-review', 'verify-rbac-repair', 'verify-source-repair'].includes(cmd))
    throw new Error('--require-optimal is only available for verification of candidate files');
  if ('max-states' in flags && !['rbac-review', 'verify-rbac-review'].includes(cmd))
    throw new Error('--max-states is only available for RBAC review and replay');
  if ('max-representatives' in flags && cmd !== 'compare-rbac-change')
    throw new Error('--max-representatives is only available for RBAC proposal comparisons');

  // Load only the runtime needed by each offline policy command.
  switch (cmd) {
    case 'review-record': {
      if (positional.length !== 4 || Object.keys(flags).some(f => f !== 'no-color')) {
        throw new Error('Usage: shear review-record <history.rl> <manifest.yaml> <contract.json> <review.json>');
      }
      const { recordReview } = await import('./reviewHistory.js');
      const [store, source, contract, report] = positional;
      process.stdout.write(JSON.stringify(await recordReview(store, source, contract, report), null, 2) + '\n');
      return;
    }

    case 'review-history': {
      if (positional.length !== 1 || Object.keys(flags).some(f => !['no-color', 'left', 'right', 'trace'].includes(f))
          || ('left' in flags) !== ('right' in flags) || ('trace' in flags && 'left' in flags)) {
        throw new Error('Usage: shear review-history <history.rl> [--left id --right id | --trace id]');
      }
      const { readReviewHistory } = await import('./reviewHistory.js');
      const query = typeof flags.trace === 'string' ? { trace: flags.trace }
        : typeof flags.left === 'string' && typeof flags.right === 'string'
          ? { left: flags.left, right: flags.right } : undefined;
      process.stdout.write(JSON.stringify(await readReviewHistory(positional[0], query), null, 2) + '\n');
      return;
    }

    case 'compare-rbac-change': {
      if (positional.length !== 3 || Object.keys(flags).some(f => !['out', 'no-color', 'max-representatives'].includes(f))) {
        throw new Error('Usage: shear compare-rbac-change <original.yaml> <contract.json> <proposed.yaml> [--out report.json] [--max-representatives n]');
      }
      const { readRbacFile, compareRbacChangeFromStrings } = await import('./repairCli.js');
      const [source, contract, candidate] = positional.map(readRbacFile);
      const result = compareRbacChangeFromStrings(source, contract, candidate, {
        maxRepresentatives: parseOptionalNumberFlag(flags, 'max-representatives', { min: 1 }),
      });
      const json = JSON.stringify(result, null, 2) + '\n';
      if (typeof flags.out === 'string') fs.writeFileSync(flags.out, json, { flag: 'wx' });
      else process.stdout.write(json);
      if (result.status !== 'pass') process.exitCode = 2;
      return;
    }

    case 'rbac-review':
    case 'rbac-repair': {
      const reviewMode = cmd === 'rbac-review';
      const allowed = ['out', 'patched-out', 'timeout-ms', 'no-color'];
      if (reviewMode) allowed.push('max-states');
      if (positional.length !== 2 || Object.keys(flags).some(f => !allowed.includes(f))) {
        throw new Error('Usage: shear ' + cmd + ' <roles.yaml> <contract.json> [--out report.json] [--patched-out candidate.yaml] [--timeout-ms n]' + (reviewMode ? ' [--max-states n]' : ''));
      }
      const [source, contract] = positional;
      const output = typeof flags.out === 'string' ? flags.out : undefined;
      const candidate = typeof flags['patched-out'] === 'string' ? flags['patched-out'] : undefined;
      const paths = [output, candidate].filter((p): p is string => Boolean(p)).map(p => path.resolve(p));
      if (paths.some(p => fs.existsSync(p)) || new Set(paths).size !== paths.length) throw new Error('Choose distinct new output files');
      const timeBudgetMs = parseOptionalNumberFlag(flags, 'timeout-ms', { min: 0 });
      const { readRbacFile, reviewRbacRepairFromStrings, runRbacRepair } = await import('./repairCli.js');
      const review = reviewMode ? reviewRbacRepairFromStrings(readRbacFile(source), readRbacFile(contract), {
        timeBudgetMs, maxStates: parseOptionalNumberFlag(flags, 'max-states', { min: 0 }),
      }) : null;
      const bundle = review?.bundle ?? runRbacRepair(source, contract, { timeBudgetMs });
      const json = JSON.stringify(review ?? bundle, null, 2) + '\n';
      if (candidate && bundle.patchedSource !== null) fs.writeFileSync(candidate, bundle.patchedSource, { flag: 'wx' });
      if (output) fs.writeFileSync(output, json, { flag: 'wx' });
      else process.stdout.write(json);
      if (bundle.plan.status !== 'optimal' || review?.choices.status === 'budget') process.exitCode = 2;
      return;
    }

    case 'verify-rbac-review':
    case 'verify-rbac-repair': {
      const reviewMode = cmd === 'verify-rbac-review';
      const allowed = ['no-color', 'out', 'require-optimal'];
      if (reviewMode) allowed.push('timeout-ms', 'max-states');
      if (positional.length < 3 || positional.length > 4 || Object.keys(flags).some(f => !allowed.includes(f))) {
        throw new Error('Usage: shear ' + cmd + ' <roles.yaml> <contract.json> <receipt.json> [candidate.yaml] [--require-optimal]');
      }
      const [source, contract, receiptPath, candidate] = positional;
      if (flags['require-optimal'] && !candidate) throw new Error('--require-optimal requires a candidate file');
      const data = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
      const bundle = reviewMode ? data?.bundle : data;
      const { readRbacFile, verifyRbacReviewFromStrings, verifyRbacRepair } = await import('./repairCli.js');
      const verdict = reviewMode ? verifyRbacReviewFromStrings(readRbacFile(source), readRbacFile(contract), data, {
        timeBudgetMs: parseOptionalNumberFlag(flags, 'timeout-ms', { min: 0 }),
        maxStates: parseOptionalNumberFlag(flags, 'max-states', { min: 0 }),
      }) : verifyRbacRepair(source, contract, bundle);
      if (candidate && (typeof bundle?.patchedSource !== 'string' || !fs.readFileSync(candidate).equals(Buffer.from(bundle.patchedSource)))) {
        verdict.valid = false;
        verdict.errors.push('Candidate manifest differs from the verified bytes');
      }
      const optimalCandidate = verdict.valid && bundle.plan.status === 'optimal' && bundle.patchedSource !== null;
      const output = JSON.stringify({ ...verdict, status: verdict.valid ? bundle.plan.status : null,
        hasCandidate: verdict.valid && bundle.patchedSource !== null, candidateCompared: Boolean(candidate),
        optimalCandidate, ...(reviewMode && verdict.valid && { optimalSets: data.choices.count ?? null }) }, null, 2) + '\n';
      if (typeof flags.out === 'string') fs.writeFileSync(flags.out, output, { flag: 'wx' });
      else process.stdout.write(output);
      if (!verdict.valid || (flags['require-optimal'] && !optimalCandidate)) process.exitCode = 2;
      return;
    }

    case 'source-repair': {
      if (
        positional.length !== 2 ||
        Object.keys(flags).some((f) => !['out', 'patched-overlay-out', 'timeout-ms', 'no-color'].includes(f))
      ) {
        throw new Error(
          'Usage: shear source-repair <kustomize-overlay-dir> <contract.json> [--out receipt.json] [--patched-overlay-out dir] [--timeout-ms n]'
        );
      }
      const [overlayDir, contract] = positional;
      const output = typeof flags.out === 'string' ? flags.out : undefined;
      const patchedOverlayOut =
        typeof flags['patched-overlay-out'] === 'string' ? flags['patched-overlay-out'] : undefined;
      const targets = [output, patchedOverlayOut].filter((p): p is string => Boolean(p)).map((p) => path.resolve(p));
      if (targets.some((p) => fs.existsSync(p)) || new Set(targets).size !== targets.length) {
        throw new Error('Choose distinct new output paths');
      }
      const { runKustomizeSourceRepair } = await import('./sourceRepair.js');
      const receipt = runKustomizeSourceRepair(overlayDir, contract, {
        timeBudgetMs: parseOptionalNumberFlag(flags, 'timeout-ms', { min: 0 }),
        patchedOverlayOut,
      });
      const json = JSON.stringify(receipt, null, 2) + '\n';
      if (output) fs.writeFileSync(output, json, { flag: 'wx' });
      else process.stdout.write(json);
      if (receipt.rbacRepair.plan.status !== 'optimal') process.exitCode = 2;
      return;
    }

    case 'verify-source-repair': {
      if (positional.length < 3 || positional.length > 4) {
        throw new Error(
          'Usage: shear verify-source-repair <kustomize-overlay-dir> <contract.json> <receipt.json> [patched-workspace-dir]'
        );
      }
      const [overlayDir, contract, receiptPath, patchedWorkspace] = positional;
      if (flags['require-optimal'] && !patchedWorkspace) throw new Error('--require-optimal requires a patched workspace');
      const receipt = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
      const { verifyKustomizeSourceRepair } = await import('./sourceRepair.js');
      const verdict = verifyKustomizeSourceRepair(overlayDir, contract, receipt, patchedWorkspace);
      const status = verdict.valid ? receipt.rbacRepair?.plan?.status ?? null : null;
      const hasCandidate = verdict.valid && receipt.overlayEdits !== null;
      const optimalCandidate = status === 'optimal' && hasCandidate;
      const json = JSON.stringify({ ...verdict, status, hasCandidate, optimalCandidate,
        candidateCompared: Boolean(patchedWorkspace) }, null, 2) + '\n';
      if (typeof flags.out === 'string') fs.writeFileSync(flags.out, json, { flag: 'wx' });
      else process.stdout.write(json);
      if (!verdict.valid || (flags['require-optimal'] && !optimalCandidate)) process.exitCode = 2;
      return;
    }
  }

  const [core, collectors, driverModule, loaders] = await Promise.all([
    import('@shear/core'),
    import('./collectors/orchestrator.js'),
    import('./driver.js'),
    import('./fsLoader.js'),
  ]);
  const {
    analyzeFederatedSuperGraph,
    analyzeHierarchicalFederation,
    analyzeSecurityMargin,
    bisectTemporalAttackPath,
    buildFederatedSuperGraph,
    buildHierarchicalSuperGraph,
    buildTemporalLedger,
    compileClusterGraph,
    computeAttackDominators,
    computeRiskGrade,
    computeZeroDowntimePlanSummary,
    detectGlobalPortalIds,
    diffManifestsWithRelate,
    extractLatentGuards,
    extractShardPortalSummary,
    foldRegionSuperShard,
    formatAuditAsMarkdown,
    formatAuditAsSarif,
    formatDiffAsMarkdown,
    formatRemediationScript,
    formatRemediationYamlPlan,
    generateEnterpriseClusterYaml,
    generateF8TemporalTimelines,
    generateHierarchicalFleet1000,
    getProviderCapabilities,
    ingestGraphToRelate,
    ingestTemporalLedger,
    parseRuntimeTelemetry,
    PRESET_CLUSTERS,
    queryHistoryTimeline,
    querySevenLayerReachability,
    queryToxicReachableCves,
    RelateAttackAnalyzer,
    RelateSpeculativeBorrowChecker,
    runAccuracyBenchmark,
    sequenceAnytimeRiskIntegral,
    simulateZeroDayVirtualPatch,
    solveFederatedMinimalCut,
    solveProtectedRepair,
    verifyProtectedRepair,
    verifyCounterfactualAvailability,
  } = core;
  const { ALL_COLLECTOR_PROVIDERS, compileCollectedSnapshot, runContinuousWatch, runMultiCloudCollection } = collectors;
  const { createNativeMemoryDriver, NativeRelateDriver, publishRelateStoreAtomically } = driverModule;
  const { loadManifestInputs, loadManifestInputsWithStdin, loadSourceCodeInputs } = loaders;

  switch (cmd) {
    case 'scan': {
      if (positional.length === 0) {
        console.error(
          'Usage: shear scan <paths... | -> [--out <file.rl>] [--audit] [--sbom <paths>] [--kev <file>] [--epss <file>] [--vex <file>] [--exposure-model cve-gated|assumed-breach] [--objective unweighted|triage|min-cost] [--repo <owner/repo>]'
        );
        process.exit(1);
      }
      const extraTargets = [
        ...parsePathListFlag(flags.sbom),
        ...parsePathListFlag(flags.kev),
        ...parsePathListFlag(flags.epss),
        ...parsePathListFlag(flags.vex),
        ...parsePathListFlag(flags.hubble),
        ...parsePathListFlag(flags.tetragon),
        ...parsePathListFlag(flags.falco),
      ];
      const sourceDirTargets = parsePathListFlag(flags['source-dir']);
      const sourceFiles = sourceDirTargets.length > 0 ? loadSourceCodeInputs(sourceDirTargets) : [];
      const inputs = [
        ...(await loadManifestInputsWithStdin(positional)),
        ...(extraTargets.length > 0 ? loadManifestInputs(extraTargets) : []),
      ];
      if (inputs.length === 0) {
        console.error('No YAML, JSON, Terraform, or SBOM files found in target path(s) or stdin.');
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
      const outPath = storeOutPath ?? 'shear-audit.rl';
      const clusterName =
        typeof flags.name === 'string'
          ? flags.name
          : ephemeralAuditOnly
            ? path.basename(positional[0] === '-' ? 'stdin-cluster' : positional[0]).replace(/\.(ya?ml|json|tf)$/i, '')
            : path.basename(outPath, '.rl');

      const exposureModel =
        flags['exposure-model'] === 'assumed-breach' || flags['exposure-model'] === 'cve-gated'
          ? flags['exposure-model']
          : undefined;
      if (flags['exposure-model'] !== undefined && !exposureModel) {
        throw new Error(
          `Invalid --exposure-model value: "${String(flags['exposure-model'])}" (expected cve-gated|assumed-breach).`
        );
      }
      const repoName = typeof flags.repo === 'string' ? flags.repo : undefined;
      const objective = parseObjectiveFlag(flags.objective);
      const windowSeconds = parseOptionalNumberFlag(flags, 'window-seconds', { min: 1 });
      const sequenceObjective = flags['anytime-sequence'] ? ('anytime-risk-integral' as const) : undefined;

      const compiled = compileClusterGraph(clusterName, inputs, {
        exposureModel,
        repoName,
        windowSeconds,
        sourceFiles: sourceFiles.length > 0 ? sourceFiles : undefined,
      });
      const hasSbom = Boolean(compiled.sbomGraph && compiled.sbomGraph.nodes.length > 0);
      const hasCallGraph = Boolean(compiled.callGraph && compiled.callGraph.nodes.length > 0);
      const availabilityOpts = buildAvailabilityAuditOptions(
        flags,
        objective,
        compiled.runtimeTelemetry
      );
      const auditOpts: CostAwareAuditOptions = {
        cutIds: parseCutIdsFlag(flags.cut),
        objective: availabilityOpts.objective,
        runtimeTelemetry: compiled.runtimeTelemetry,
        maxDisruptedRps: availabilityOpts.maxDisruptedRps,
        strictZeroDisruption: availabilityOpts.strictZeroDisruption,
        availabilityRequirement: availabilityOpts.availabilityRequirement,
        sequenceObjective,
      };
      const logInfo = (msg: string) => (isMachineFmt && !reportOutPath ? console.error(msg) : console.log(msg));

      let audit!: AuditReport;
      let ingestMs = 0;
      if (ephemeralAuditOnly) {
        const memDriver = await createNativeMemoryDriver();
        try {
          const res = await ingestGraphToRelate(memDriver, compiled, {
            includeFulltext: false,
            slim: true,
            includeSbom: hasSbom,
            includeCallGraph: hasCallGraph,
          });
          ingestMs = res.ingestMs;
          const analyzer = new RelateAttackAnalyzer(memDriver, compiled);
          audit = await analyzer.runAudit(auditOpts);
        } finally {
          await memDriver.close();
        }
        logInfo(
          `Scanned ${compiled.stats.resourcesParsed} resources in memory (${compiled.stats.parseMs}ms parse, ${compiled.stats.compileMs}ms compile, ${ingestMs}ms Relate ingest${hasSbom ? `, ${compiled.sbomGraph!.stats.packages} SBOM pkgs, ${compiled.sbomGraph!.stats.cves} CVEs` : ''}${hasCallGraph ? `, ${compiled.callGraph!.routesExtracted} routes` : ''})`
        );
      } else {
        const absOut = path.resolve(outPath);
        await publishRelateStoreAtomically(
          absOut,
          async (driver) => {
            const res = await ingestGraphToRelate(driver, compiled, {
              deduplicateCutSpecs: true,
              includeSbom: hasSbom,
              includeCallGraph: hasCallGraph,
            });
            ingestMs = res.ingestMs;
            const analyzer = new RelateAttackAnalyzer(driver, compiled);
            audit = await analyzer.runAudit(auditOpts);
          },
          { tag: 'scan-tmp' }
        );

        const sizeKb = (fs.statSync(absOut).size / 1024).toFixed(1);
        logInfo(
          `Scanned ${compiled.stats.resourcesParsed} resources (${compiled.stats.parseMs}ms parse, ${compiled.stats.compileMs}ms compile, ${ingestMs}ms Relate ingest${hasSbom ? `, ${compiled.sbomGraph!.stats.packages} SBOM pkgs, ${compiled.sbomGraph!.stats.cves} CVEs` : ''}${hasCallGraph ? `, ${compiled.callGraph!.routesExtracted} routes` : ''})`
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
        printTerminalAudit(computeRiskGrade, audit, colors);
      }

      evaluatePolicyGates(audit, flags, colors);
      return;
    }

    case 'collect': {
      const collectOpts = buildCollectOptionsFromFlags(flags, ALL_COLLECTOR_PROVIDERS);
      const fmt = typeof flags.format === 'string' ? flags.format : 'terminal';
      const isMachineFmt = fmt === 'json' || fmt === 'sarif' || fmt === 'markdown';
      const explicitOut = typeof flags.out === 'string' ? flags.out : undefined;
      const reportOutPath =
        explicitOut && Boolean(flags.audit) && isMachineFmt && !explicitOut.toLowerCase().endsWith('.rl')
          ? explicitOut
          : undefined;
      const storeOutPath = reportOutPath ? undefined : explicitOut;
      const clusterName =
        typeof flags.name === 'string'
          ? flags.name
          : storeOutPath
            ? path.basename(storeOutPath, '.rl')
            : 'shear-collected-estate';
      const logInfo = (msg: string) => (isMachineFmt && !reportOutPath ? console.error(msg) : console.log(msg));

      const { inputs, report: collection } = await runMultiCloudCollection(collectOpts);
      if (inputs.length === 0) {
        console.error(
          `Collection produced 0 manifests (${collection.accountsFailed} failed, ${collection.accountsOk} ok). Check credentials or pass --replay-fixtures <dir>.`
        );
        if (fmt === 'json') {
          writeOutputOrStdout(JSON.stringify({ collection, audit: null }, null, 2), reportOutPath);
        }
        process.exit(1);
      }

      const compiled = compileCollectedSnapshot(clusterName, inputs, collection);
      const objective = parseObjectiveFlag(flags.objective);
      const auditOpts: CostAwareAuditOptions = {
        cutIds: parseCutIdsFlag(flags.cut),
        objective,
      };

      const shouldPersistStore = Boolean(storeOutPath);
      const shouldAudit = Boolean(flags.audit) || !shouldPersistStore;

      let audit: AuditReport | null = null;
      let securityMargin = null;
      let ingestMs = 0;

      if (shouldPersistStore && storeOutPath) {
        const absOut = path.resolve(storeOutPath);
        await publishRelateStoreAtomically(
          absOut,
          async (driver) => {
            const res = await ingestGraphToRelate(driver, compiled, { deduplicateCutSpecs: true });
            ingestMs = res.ingestMs;
            if (shouldAudit) {
              const analyzer = new RelateAttackAnalyzer(driver, compiled);
              audit = await analyzer.runAudit(auditOpts);
              securityMargin = analyzeSecurityMargin(compiled, audit.paths);
            }
          },
          { tag: 'collect-tmp' }
        );
        const sizeKb = (fs.statSync(absOut).size / 1024).toFixed(1);
        logInfo(
          `Collected ${collection.totalDocuments} live document(s) across [${collection.providers.join(', ')}] in ${collection.elapsedMs}ms (${collection.mode}) -> ${absOut} (${sizeKb} KB, ${ingestMs}ms Relate ingest)`
        );
      } else {
        const memDriver = await createNativeMemoryDriver();
        try {
          const res = await ingestGraphToRelate(memDriver, compiled, {
            includeFulltext: false,
            slim: true,
          });
          ingestMs = res.ingestMs;
          const analyzer = new RelateAttackAnalyzer(memDriver, compiled);
          audit = await analyzer.runAudit(auditOpts);
          securityMargin = analyzeSecurityMargin(compiled, audit.paths);
        } finally {
          await memDriver.close();
        }
        logInfo(
          `Collected ${collection.totalDocuments} document(s) across [${collection.providers.join(', ')}] in ${collection.elapsedMs}ms (${collection.mode}, ${ingestMs}ms Relate ingest)`
        );
      }

      if (fmt === 'json') {
        writeOutputOrStdout(
          JSON.stringify(
            {
              collection,
              idpGuardrailSummary: compiled.idpGuardrailSummary ?? null,
              securityMargin,
              audit,
            },
            null,
            2
          ),
          reportOutPath
        );
      } else if (fmt === 'sarif' && audit) {
        writeOutputOrStdout(JSON.stringify(formatAuditAsSarif(audit), null, 2), reportOutPath);
      } else if (fmt === 'markdown' && audit) {
        writeOutputOrStdout(formatAuditAsMarkdown(audit), reportOutPath);
      } else {
        console.log(`\n${colors.bold('=== Shear Live Multi-Cloud Collection Summary ===')}`);
        console.log(
          `Mode / Providers : ${colors.cyan(collection.mode)} | [${collection.providers.join(', ')}] | ${collection.accountsOk} ok, ${collection.accountsDegradedCached} cached, ${collection.accountsFailed} failed (${collection.elapsedMs} ms)`
        );
        if (compiled.idpGuardrailSummary) {
          const g = compiled.idpGuardrailSummary;
          console.log(
            `IdP & Guardrails : ${g.idpUsersParsed} users, ${g.idpGroupsParsed} groups, ${g.idpAppsParsed} apps | Guardrails: ${g.awsScpsParsed} SCP, ${g.awsPermissionBoundariesParsed} Boundary, ${g.gcpDenyPoliciesParsed} GCP Deny | ${colors.green(`${g.edgesSuppressedByGuardrails} edge(s) suppressed`)}, ${g.latentGuardsAdded.length} certified latent guard(s)`
          );
        }
        if (securityMargin) {
          console.log(
            `Security Margin  : M*=${colors.bold(String(securityMargin.clusterMargin))} (${securityMargin.resilienceGrade}) | ${securityMargin.latentFragilityCount} 1-edge fragility hotspot(s)`
          );
        }
        if (audit) {
          printTerminalAudit(computeRiskGrade, audit, colors);
        }
      }

      if (audit) {
        evaluatePolicyGates(audit, flags, colors);
      }
      return;
    }

    case 'watch': {
      const ledgerPath = typeof flags.ledger === 'string' ? flags.ledger : positional[0];
      if (!ledgerPath) {
        console.error(
          'Usage: shear watch --ledger <file.rl> [--interval <sec>] [--iterations <n>] [--replay-sequence <dir>] [--cache-dir <dir>] [--webhook <url>] [--fail-on-drift] [--format terminal|json]'
        );
        process.exit(1);
      }

      const fmt = typeof flags.format === 'string' ? flags.format : 'terminal';
      const collectOpts = buildCollectOptionsFromFlags(flags, ALL_COLLECTOR_PROVIDERS);
      const { replayDir: _unusedReplayDir, ...watchCollectOpts } = collectOpts;
      const intervalSeconds = parseOptionalNumberFlag(flags, 'interval', { min: 0 }) ?? 60;
      const iterations = parseOptionalNumberFlag(flags, 'iterations', { min: 1 });
      const replaySequenceDir = typeof flags['replay-sequence'] === 'string' ? flags['replay-sequence'] : undefined;
      const webhookUrl = typeof flags.webhook === 'string' ? flags.webhook : undefined;
      const clusterName =
        typeof flags.name === 'string' ? flags.name : path.basename(ledgerPath, '.rl') || 'shear-live-watch';

      const summary = await runContinuousWatch({
        clusterName,
        ledgerPath,
        intervalSeconds,
        iterations,
        replaySequenceDir,
        cacheDir: collectOpts.cacheDir,
        maxCacheAgeMs: collectOpts.maxCacheAgeMs,
        collectOptions: watchCollectOpts,
        webhookUrl,
        onEpoch:
          fmt === 'terminal'
            ? (ev) => {
                const alertTag =
                  ev.alerts.length > 0
                    ? colors.red(`${ev.alerts.map((a) => a.kind).join(', ')}`)
                    : colors.green('CLEAN');
                console.log(
                  `  [Epoch #${ev.seq}] ${ev.timestamp} | Exposure=${ev.exposurePct}% | M*=${ev.securityMargin} (${ev.resilienceGrade}) | Paths=${ev.totalPaths} | ${alertTag}`
                );
              }
            : undefined,
      });

      if (fmt === 'json') {
        writeOutputOrStdout(JSON.stringify(summary, null, 2), flags.out);
      } else {
        console.log(`\n${colors.bold('=== Shear Continuous Drift Watch Summary ===')}`);
        console.log(`Bitemporal Ledger: ${colors.cyan(summary.ledgerPath)}`);
        console.log(`Epochs Recorded  : ${summary.epochsRecorded} (${summary.totalElapsedMs} ms)`);
        console.log(
          `Latest Posture   : Exposure=${summary.latestExposurePct}% | M*=${summary.latestSecurityMargin} (${summary.latestResilienceGrade})`
        );
        console.log(
          `Alerts Fired     : ${summary.alertsFired.length > 0 ? colors.red(String(summary.alertsFired.length)) : colors.green('0')}`
        );
        for (const a of summary.alertsFired) {
          console.log(`  - [Epoch #${a.seq} | ${colors.severity(a.severity)} | ${a.kind}] ${a.summary}`);
        }
        console.log(
          `\n${colors.dim(`Next: shear history ${summary.ledgerPath}  |  shear bisect ${summary.ledgerPath} --mode path --surgical-revert`)}\n`
        );
      }

      if (flags['fail-on-drift'] && summary.alertsFired.length > 0) {
        console.error(
          colors.red(`\n[DRIFT GATE FAILED] ${summary.alertsFired.length} security drift alert(s) fired during watch.`)
        );
        process.exit(2);
      }
      return;
    }

    case 'audit': {
      const storePath = positional[0];
      if (!storePath) {
        console.error('Usage: shear audit <file.rl> [--format terminal|json|sarif|markdown] [--out <file>] [--cut id1,id2] [--objective unweighted|triage|min-cost]');
        process.exit(1);
      }
      const cutIds = parseCutIdsFlag(flags.cut);
      const objective = parseObjectiveFlag(flags.objective);
      const driver = new NativeRelateDriver(path.resolve(storePath), { readOnly: true });
      const analyzer = new RelateAttackAnalyzer(driver);
      const report = await analyzer.runAudit({ cutIds, objective });
      await driver.close();

      const fmt = typeof flags.format === 'string' ? flags.format : 'terminal';
      if (fmt === 'json') {
        writeOutputOrStdout(JSON.stringify(report, null, 2), flags.out);
      } else if (fmt === 'sarif') {
        writeOutputOrStdout(JSON.stringify(formatAuditAsSarif(report), null, 2), flags.out);
      } else if (fmt === 'markdown') {
        writeOutputOrStdout(formatAuditAsMarkdown(report), flags.out);
      } else {
        printTerminalAudit(computeRiskGrade, report, colors);
      }

      evaluatePolicyGates(report, flags, colors);
      return;
    }

    case 'cve-audit': {
      const storePath = positional[0];
      if (!storePath) {
        console.error('Usage: shear cve-audit <file.rl> [--min-epss <0..1>] [--min-cvss <0..10>] [--limit <n>] [--format terminal|json]');
        process.exit(1);
      }
      const minEpss = typeof flags['min-epss'] === 'string' ? Number(flags['min-epss']) : 0.1;
      const minCvss = typeof flags['min-cvss'] === 'string' ? Number(flags['min-cvss']) : 7.0;
      const limit = typeof flags.limit === 'string' ? Number(flags.limit) : 200;
      const driver = new NativeRelateDriver(path.resolve(storePath), { readOnly: true });
      let cveReport;
      try {
        cveReport = await queryToxicReachableCves(driver, { minEpss, minCvss, limit });
      } finally {
        await driver.close();
      }
      if (flags.format === 'json') {
        writeOutputOrStdout(JSON.stringify(cveReport, null, 2), flags.out);
        return;
      }
      console.log(`\n${colors.bold(`=== Shear CVE-to-Tier-Zero Reachability Audit: ${path.basename(storePath)} ===`)}`);
      console.log(`Raw SBOM Findings    : ${cveReport.totalRawFindings} (${cveReport.vexSuppressedCount} VEX-suppressed)`);
      console.log(`Reachable Tier-Zero  : ${colors.red(String(cveReport.reachableTierZeroCves.length))} paths (${cveReport.uniqueActionableCves} unique CVEs)`);
      console.log(`Alert Noise Reduction: ${colors.green(`${cveReport.alertReductionPct}%`)}`);
      console.log(`Relate Query Time    : ${colors.cyan(`${cveReport.relateQueryMs} ms`)}`);
      if (cveReport.reachableTierZeroCves.length > 0) {
        console.log(`\n${colors.bold('Top Actionable CVEs Reaching Tier Zero:')}`);
        for (const e of cveReport.reachableTierZeroCves.slice(0, 15)) {
          const kevTag = e.inKev ? colors.red('[KEV]') : colors.dim('[---]');
          const fixTag = e.patchAvailable ? colors.green(`fix:${e.fixedVersion}`) : colors.yellow('ZERO-DAY');
          console.log(
            `  ${kevTag} ${colors.bold(e.cveId)} (CVSS ${e.cvss.toFixed(1)}, EPSS ${(e.epss * 100).toFixed(1)}%) ${fixTag} | ${e.workloadNamespace}/${e.workloadName} -> ${e.targetName} (${e.hopsToTierZero}h)`
          );
        }
      }
      console.log('');
      return;
    }

    case 'zero-day': {
      const storePath = positional[0];
      const purlPrefix = typeof flags.purl === 'string' ? flags.purl : undefined;
      const pkgName = typeof flags.pkg === 'string' ? flags.pkg : undefined;
      if (!storePath || (!purlPrefix && !pkgName)) {
        console.error(
          'Usage: shear zero-day <file.rl> --purl <prefix> [--pkg <name>] [--cve <id>] [--class RCE|CONTAINER_ESCAPE|K8S_CLUSTER_NET_RCE] [--virtual-patch-only] [--format terminal|json|shell]'
        );
        process.exit(1);
      }
      const cveId = typeof flags.cve === 'string' ? flags.cve : 'CVE-0DAY-SIMULATED';
      const rawClass = typeof flags.class === 'string' ? flags.class.toUpperCase() : 'RCE';
      const exploitClass: 'RCE' | 'CONTAINER_ESCAPE' | 'K8S_CLUSTER_NET_RCE' =
        rawClass === 'CONTAINER_ESCAPE' || rawClass === 'K8S_CLUSTER_NET_RCE' ? rawClass : 'RCE';
      const virtualPatchOnly = Boolean(flags['virtual-patch-only']);

      const driver = new NativeRelateDriver(path.resolve(storePath), { readOnly: true });
      let report;
      try {
        const analyzer = new RelateAttackAnalyzer(driver);
        const { nodeCache, edgeCache } = await analyzer.getCacheMaps();
        report = await simulateZeroDayVirtualPatch(driver, nodeCache, edgeCache, {
          cveId,
          purlPrefix,
          pkgName,
          exploitClass,
          virtualPatchOnly,
        });
      } finally {
        await driver.close();
      }

      const fmt = typeof flags.format === 'string' ? flags.format : 'terminal';
      if (fmt === 'json') {
        writeOutputOrStdout(JSON.stringify(report, null, 2), flags.out);
        return;
      }
      if (fmt === 'shell') {
        const lines = [
          '#!/usr/bin/env bash',
          'set -euo pipefail',
          'DRY_RUN="${DRY_RUN:-1}"',
          `# Shear Zero-Day Virtual Patching Plan for ${report.cveId} (${report.exploitClass})`,
          `# Exposure: ${report.exposureBeforePct}% -> ${report.exposureAfterPct}% (${report.exposedPathsBefore} -> ${report.exposedPathsAfter} paths)`,
          '',
        ];
        for (const st of report.virtualPatchSteps) {
          lines.push(`# Step ${st.step}: ${st.title} (cost=${st.effectiveCost}, -${st.pathsBrokenThisStep} paths)`);
          if (st.patch.trim().startsWith('kubectl ') || st.patch.trim().startsWith('aws ')) {
            lines.push(`if [ "$DRY_RUN" = "1" ]; then echo "[DRY-RUN] ${st.patch.replace(/"/g, '\\"')}"; else ${st.patch}; fi`);
          } else {
            for (const pl of st.patch.split('\n')) lines.push(`# ${pl}`);
          }
          lines.push('');
        }
        writeOutputOrStdout(lines.join('\n'), flags.out, true);
        return;
      }

      console.log(`\n${colors.bold(`=== Shear Zero-Day Virtual Patching: ${report.cveId} (${report.exploitClass}) ===`)}`);
      console.log(`Affected Workloads : ${report.affectedWorkloadIds.length} (${report.affectedWorkloadIds.slice(0, 5).join(', ') || 'none'})`);
      console.log(
        `Tier Zero Exposure : ${report.exposureBeforePct}% -> ${colors.green(`${report.exposureAfterPct}%`)} (${report.exposedPathsBefore} -> ${report.exposedPathsAfter} paths)`
      );
      console.log(`Confidence         : ${report.mitigationConfidence} | MVCC Rollback Time: ${colors.cyan(`${report.elapsedMs} ms`)}`);
      if (report.virtualPatchSteps.length > 0) {
        console.log(`\n${colors.bold('Verified Virtual-Patch Cuts (0 software upgrades required):')}`);
        for (const st of report.virtualPatchSteps) {
          console.log(
            `  Step ${st.step} [${st.phase} | cost=${st.effectiveCost}]: ${st.title} -> ${colors.green(`-${st.pathsBrokenThisStep} paths`)} (${st.exposurePctAfter}% left)`
          );
          console.log(`          ${colors.dim(`cutId=${st.cutId} | ${st.patch.split('\n')[0]}`)}`);
        }
      }
      console.log('');
      return;
    }

    case 'admit-check': {
      const [baselineStore, ...proposedTargets] = positional;
      if (!baselineStore || proposedTargets.length === 0) {
        console.error(
          'Usage: shear admit-check <baseline.rl> <proposed-manifest... | -> [--baseline <manifests>] [--timeout-ms 50] [--format terminal|json]'
        );
        process.exit(1);
      }
      const timeoutMs = parseOptionalNumberFlag(flags, 'timeout-ms', { min: 1 }) ?? 50;
      const baselineTargets = [
        ...parsePathListFlag(flags.baseline),
        ...parsePathListFlag(flags['baseline-manifests']),
      ];
      const baselineInputs = baselineTargets.length > 0 ? loadManifestInputs(baselineTargets) : undefined;
      if (baselineTargets.length > 0 && (!baselineInputs || baselineInputs.length === 0)) {
        console.error('No baseline manifest files found in --baseline path(s).');
        process.exit(1);
      }
      const proposedInputs = await loadManifestInputsWithStdin(proposedTargets);
      if (proposedInputs.length === 0) {
        console.error('No proposed manifest files provided.');
        process.exit(1);
      }

      const driver = new NativeRelateDriver(path.resolve(baselineStore), { readOnly: true });
      let verdict;
      try {
        const analyzer = new RelateAttackAnalyzer(driver);
        const cache = await analyzer.loadCache();
        const hydratedBaseline = {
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
        const checker = new RelateSpeculativeBorrowChecker(
          driver,
          hydratedBaseline,
          baselineInputs,
          { timeoutMs }
        );
        await checker.initialize();
        verdict = await checker.checkManifests(proposedInputs);
      } finally {
        await driver.close();
      }

      if (flags.format === 'json') {
        writeOutputOrStdout(JSON.stringify(verdict, null, 2), flags.out);
      } else {
        const label =
          verdict.verdict === 'PASS'
            ? colors.green('ALLOW (PASS)')
            : verdict.verdict === 'INCOMPLETE_BASELINE'
              ? colors.yellow('INCOMPLETE_BASELINE (REQUIRES --baseline)')
              : colors.red('REJECT (FAIL)');
        console.log(`\n${colors.bold('=== Shear Speculative Admission Borrow-Checker:')} ${label} ${colors.bold('===')}`);
        console.log(
          `Introduced Paths : ${verdict.introducedPaths.length} (${verdict.introducedToxicCount} toxic) | Short-Circuited: ${verdict.shortCircuited} | Baseline Complete: ${verdict.baselineComplete ?? true} | Latency: ${colors.cyan(`${verdict.elapsedMs} ms`)}`
        );
        if (verdict.incompleteReason) {
          console.log(`${colors.yellow('Baseline Warning :')} ${verdict.incompleteReason}`);
          console.log(
            `${colors.dim('Hint: Supply baseline cluster manifests via --baseline <dir-or-file> for exact cross-resource admission verification.')}`
          );
        }
        for (const p of verdict.introducedPaths.slice(0, 10)) {
          console.log(`  ${colors.red(`[NEW ${p.hops}h]`)} ${p.nodes.map((n) => `${n.kind}/${n.name}`).join(' -> ')}`);
        }
        if (verdict.suggestedImmediateFix) {
          console.log(`Suggested Fix    : ${verdict.suggestedImmediateFix.title} (${verdict.suggestedImmediateFix.cutId})`);
        }
        console.log('');
      }
      if (verdict.verdict === 'FAIL' || verdict.verdict === 'INCOMPLETE_BASELINE') {
        process.exit(2);
      }
      return;
    }

    case 'federate': {
      if (positional.length === 0) {
        console.error(
          'Usage: shear federate <shard1.rl> <shard2.rl...> [--hierarchical] [--regions <map.json>] [--min-cut] [--global-iam <file>] [--out federation.rl] [--audit] [--format terminal|json]'
        );
        process.exit(1);
      }
      const shardDrivers = new Map<string, RelateDriver>();
      const shards: ShardPortalSummary[] = [];
      const isHierarchical = Boolean(flags.hierarchical);
      const computeMinCut = Boolean(flags['min-cut']);
      try {
        for (const sp of positional) {
          const abs = path.resolve(sp);
          const shardId = path.basename(abs, '.rl');
          const drv = new NativeRelateDriver(abs, { readOnly: true });
          shardDrivers.set(shardId, drv);
          const summary = await extractShardPortalSummary(drv, shardId, abs);
          shards.push(summary);
        }

        const globalEdges: GraphEdge[] = [];
        if (typeof flags['global-iam'] === 'string') {
          const iamInputs = loadManifestInputs([flags['global-iam']]);
          const iamCompiled = compileClusterGraph('global-iam', iamInputs);
          for (const e of iamCompiled.edges) {
            if (e.layer === 'cloud' || e.layer === 'supply-chain') {
              globalEdges.push({ ...e, kind: 'GLOBAL_TRUST', layer: 'federation' });
            }
          }
        }

        const explicitOut = typeof flags.out === 'string' ? flags.out : undefined;
        const runWithFedDriver = async <T>(fn: (fedDriver: RelateDriver) => Promise<T>): Promise<T> => {
          if (explicitOut) {
            const absOut = path.resolve(explicitOut);
            const published = await publishRelateStoreAtomically(absOut, fn, { tag: 'federate-tmp' });
            return published.result;
          }
          const memDriver = await createNativeMemoryDriver();
          try {
            return await fn(memDriver);
          } finally {
            await memDriver.close();
          }
        };

        if (isHierarchical) {
          let regionMap: Record<string, string> = {};
          if (typeof flags.regions === 'string') {
            regionMap = JSON.parse(fs.readFileSync(path.resolve(flags.regions), 'utf-8')) as Record<string, string>;
          }
          const byRegion = new Map<string, ShardPortalSummary[]>();
          const registry: ClusterRegistryEntry[] = [];
          shards.forEach((s, idx) => {
            const regionId = regionMap[s.shardId] ?? (s.shardId.includes('-') ? s.shardId.split('-')[0] : 'region-default');
            registry.push({
              clusterBitIndex: idx,
              shardId: s.shardId,
              regionId,
              effectiveNodes: s.effectiveNodes,
              effectiveEdges: s.effectiveEdges,
            });
            const list = byRegion.get(regionId) ?? [];
            list.push(s);
            byRegion.set(regionId, list);
          });

          const globalPortalIds = detectGlobalPortalIds(byRegion, globalEdges);
          const regionShards: RegionSuperShard[] = [];
          for (const [regionId, rShards] of byRegion.entries()) {
            regionShards.push(
              foldRegionSuperShard(regionId, rShards, [], globalPortalIds, registry)
            );
          }
          const superGraph = buildHierarchicalSuperGraph(regionShards, globalEdges, [], registry);

          const hierReport = await runWithFedDriver(async (fedDriver) => {
            await ingestGraphToRelate(fedDriver, superGraph, {
              includeFulltext: Boolean(explicitOut),
              deduplicateCutSpecs: Boolean(explicitOut),
              slim: !explicitOut,
            });
            const hr = await analyzeHierarchicalFederation(fedDriver, superGraph, registry);
            if (computeMinCut) {
              hr.minimalCutPlan = await solveFederatedMinimalCut(fedDriver, superGraph, registry, {
                allowPortalVertexCuts: true,
              });
            }
            return hr;
          });

          if (flags.format === 'json') {
            writeOutputOrStdout(JSON.stringify(hierReport, null, 2), undefined);
            return;
          }
          console.log(`\n${colors.bold('=== Shear 2-Level Hierarchical Federated Super-Graph ===')}`);
          console.log(
            `Estate           : ${hierReport.clusterCount} clusters across ${hierReport.regionCount} region(s) (${hierReport.totalEffectiveAssets.toLocaleString()} effective assets -> ${hierReport.globalSuperNodes} global super-nodes, ${hierReport.compressionRatio}x compression)`
          );
          console.log(
            `Compromised      : ${hierReport.compromisedClusterCount}/${hierReport.clusterCount} clusters | ${hierReport.crossRegionPaths.length} cross-region paths | Relate ${colors.cyan(`${hierReport.relateQueryMs} ms`)}`
          );
          if (hierReport.minimalCutPlan) {
            const mc = hierReport.minimalCutPlan;
            console.log(
              `Global Min-Cut   : ${mc.steps.length} cut(s) drop compromised clusters ${mc.compromisedClustersBefore} -> ${colors.green(String(mc.compromisedClustersAfter))} (cost=${mc.totalCost}, MVCC verified=${mc.verifiedViaRelateMvcc})`
            );
            for (const st of mc.steps) {
              console.log(
                `  Step ${st.step} [${st.scope}]: ${st.cutId} -> protects ${colors.green(`${st.clustersProtectedThisStep} cluster(s)`)} (${st.clustersRemainingAfter} left)`
              );
            }
          }
          console.log('');
          return;
        }

        const superGraph = buildFederatedSuperGraph(shards, globalEdges);
        const { report, minCutPlan } = await runWithFedDriver(async (fedDriver) => {
          await ingestGraphToRelate(fedDriver, superGraph, {
            includeFulltext: Boolean(explicitOut),
            deduplicateCutSpecs: Boolean(explicitOut),
            slim: !explicitOut,
          });
          const rep = await analyzeFederatedSuperGraph(fedDriver, superGraph, { shardDrivers });
          const mc = computeMinCut
            ? await solveFederatedMinimalCut(fedDriver, superGraph, undefined, {
                allowPortalVertexCuts: true,
              })
            : undefined;
          return { report: rep, minCutPlan: mc };
        });

        if (flags.format === 'json') {
          writeOutputOrStdout(
            JSON.stringify(minCutPlan ? { ...report, minimalCutPlan: minCutPlan } : report, null, 2),
            undefined
          );
          return;
        }
        console.log(`\n${colors.bold('=== Shear Federated Portal Super-Graph ===')}`);
        console.log(
          `Shards Federated : ${report.shardCount} (${report.totalEffectiveAssets.toLocaleString()} effective assets -> ${report.superNodes} super-nodes, ${report.compressionRatio}x compression)`
        );
        console.log(
          `Cross-Cluster    : ${report.crossClusterPaths.length} takeover paths | Relate ${colors.cyan(`${report.relateQueryMs} ms`)} + Dijkstra ${colors.cyan(`${report.dijkstraMs} ms`)}`
        );
        if (explicitOut) {
          const kb = (fs.statSync(path.resolve(explicitOut)).size / 1024).toFixed(1);
          console.log(`Saved Store      : ${path.resolve(explicitOut)} (${kb} KB)`);
        }
        if (report.globalChokePoints.length > 0) {
          console.log(`\n${colors.bold('Top Global Cross-Cluster Choke Points:')}`);
          for (const cp of report.globalChokePoints.slice(0, 8)) {
            console.log(
              `  [${cp.scope}] ${cp.cutId} -> breaks ${colors.green(`${cp.pathsBroken} paths`)}, protects ${cp.clustersProtected} clusters`
            );
          }
        }
        console.log('');
      } finally {
        for (const drv of shardDrivers.values()) {
          await drv.close();
        }
      }
      return;
    }

    case 'history': {
      const storePath = positional[0];
      if (!storePath) {
        console.error('Usage: shear history <ledger.rl> [--format terminal|json]');
        process.exit(1);
      }
      const driver = new NativeRelateDriver(path.resolve(storePath), { readOnly: true });
      let summary;
      try {
        summary = await queryHistoryTimeline(driver);
      } finally {
        await driver.close();
      }
      if (flags.format === 'json') {
        writeOutputOrStdout(JSON.stringify(summary, null, 2), flags.out);
        return;
      }
      console.log(`\n${colors.bold(`=== Shear Temporal Attack-Graph Ledger: ${summary.clusterName} ===`)}`);
      console.log(
        `Commits          : ${summary.commitCount} (HEAD seq=${summary.headSeq} sha=${summary.headSha}) | Live ${summary.liveNodes}n/${summary.liveEdges}e, Hist ${summary.retiredNodes}n/${summary.historicalEdges}e | Relate ${colors.cyan(`${summary.relateQueryMs} ms`)}`
      );
      for (const c of summary.commits.slice(-15)) {
        const marginBadge = c.securityMargin === 0 ? colors.red('M*=0') : c.securityMargin === 1 ? colors.yellow('M*=1') : colors.green(`M*=${c.securityMargin}`);
        console.log(
          `  #${String(c.seq).padStart(3)} ${colors.dim(c.sha.slice(0, 10))} | ${marginBadge} | ${String(c.tierZeroExposurePct).padStart(5)}% exp | ${c.totalPaths} paths (${c.toxicCount} toxic) | ${c.author}: ${c.message}`
        );
      }
      console.log('');
      return;
    }

    case 'bisect': {
      const storePath = positional[0];
      if (!storePath) {
        console.error(
          'Usage: shear bisect <ledger.rl> [--mode exposure|path|margin] [--entry <id>] [--target <id>] [--surgical-revert] [--allow-precursor-revert] [--prefer-first-introduction] [--format terminal|json]'
        );
        process.exit(1);
      }
      const rawMode = typeof flags.mode === 'string' ? flags.mode.toLowerCase() : undefined;
      const mode: BisectMode | undefined =
        rawMode === 'exposure' || rawMode === 'path' || rawMode === 'margin' ? rawMode : undefined;
      const entryId = typeof flags.entry === 'string' ? flags.entry : undefined;
      const targetId = typeof flags.target === 'string' ? flags.target : undefined;

      const driver = new NativeRelateDriver(path.resolve(storePath), { readOnly: true });
      let result;
      try {
        result = await bisectTemporalAttackPath(driver, {
          mode,
          entryId,
          targetId,
          preferFirstIntroduction: Boolean(flags['prefer-first-introduction']),
          computeSurgicalRevert: Boolean(flags['surgical-revert']) || true,
          allowPrecursorRevert: Boolean(flags['allow-precursor-revert']),
        });
      } finally {
        await driver.close();
      }
      if (flags.format === 'json') {
        writeOutputOrStdout(JSON.stringify(result, null, 2), flags.out);
        return;
      }
      console.log(`\n${colors.bold('=== Shear Temporal Attack-Path Bisect ===')}`);
      if (!result.found || !result.guiltyCommit) {
        console.log(`${colors.green('No regression commit found')} (${result.relateQueriesExecuted} Relate queries, ${result.elapsedMs} ms)\n`);
        return;
      }
      console.log(
        `Guilty Commit    : ${colors.red(`#${result.guiltyCommit.seq} (${result.guiltyCommit.sha})`)} by ${result.guiltyCommit.author} — ${result.guiltyCommit.message}`
      );
      console.log(
        `Algorithm        : ${result.algorithm} (${result.relateQueriesExecuted} Relate queries in ${colors.cyan(`${result.elapsedMs} ms`)})`
      );
      if (result.precursorDecayCommits.length > 0) {
        console.log(`\n${colors.bold('Defense-in-Depth Precursor Decay Commits:')}`);
        for (const p of result.precursorDecayCommits) {
          console.log(`  #${p.seq} (${p.sha}) [${p.decayKind}]: ${p.explanation}`);
        }
      }
      if (result.surgicalRevert) {
        const sr = result.surgicalRevert;
        console.log(
          `\n${colors.bold('MVCC-Verified Minimal Surgical Revert:')} revert ${sr.resourcesToRevertCount}/${sr.totalResourcesInCommit} resource(s) (${colors.green(`${sr.collateralResourcesPreservedPct}% benign collateral preserved`)}, verified=${sr.verifiedViaRelateMvcc})`
        );
        for (const st of sr.steps) {
          console.log(`  - ${st.resourceKey} (${st.sourceFile}): ${st.gitCommand}`);
        }
      }
      console.log('');
      return;
    }

    case 'resilience': {
      const storePath = positional[0];
      if (!storePath) {
        console.error('Usage: shear resilience <store.rl> [--format terminal|json]');
        process.exit(1);
      }
      const driver = new NativeRelateDriver(path.resolve(storePath), { readOnly: true });
      let payload;
      try {
        const analyzer = new RelateAttackAnalyzer(driver);
        const cache = await analyzer.loadCache();
        const audit = await analyzer.runAudit({ computeMinimalCut: true, objective: 'triage' });
        const compiledSnap = {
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
        const latentGuards = extractLatentGuards(compiledSnap);
        const securityMargin = analyzeSecurityMargin(compiledSnap, audit.paths, latentGuards);
        const anytimeSequence = sequenceAnytimeRiskIntegral(
          audit.minimalCutPlan,
          Math.max(audit.summary.totalAttackPaths, 1)
        );
        payload = {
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
        };
      } finally {
        await driver.close();
      }
      if (flags.format === 'json') {
        writeOutputOrStdout(JSON.stringify(payload, null, 2), flags.out);
        return;
      }
      console.log(`\n${colors.bold(`=== Shear Structural Resilience & Game-Theory Analysis: ${payload.clusterName} ===`)}`);
      console.log(
        `Security Margin  : M*=${colors.bold(String(payload.securityMargin.clusterMargin))} (${payload.securityMargin.resilienceGrade}) | ${payload.securityMargin.latentFragilityCount} 1-edge latent fragility hotspot(s) across ${payload.securityMargin.totalGuardsAudited} guards`
      );
      console.log(
        `Dominator Cuts   : ${payload.dominators.certifiedBridgesCount} certified 0-detour bridges, ${payload.dominators.dominatedCutIdsCount} dominated serial cuts pruned (${payload.dominators.elapsedMs} ms)`
      );
      console.log(
        `Anytime Integral : ${colors.green(`-${payload.anytimeSequence.riskHoursSavedPct}%`)} Risk-Exposure Hours saved vs naive CVSS (${payload.anytimeSequence.optimalRiskHours.toFixed(1)} vs ${payload.anytimeSequence.naiveCvssRiskHours.toFixed(1)} R-h, ${payload.anytimeSequence.algorithm})`
      );
      console.log('');
      return;
    }

    case 'callgraph-audit': {
      if (positional.length === 0) {
        console.error(
          'Usage: shear callgraph-audit <manifests-and-src...> [--source-dir <dir>] [--sbom <files>] [--scip <files>] [--govulncheck <files>] [--runtime-trace <files>] [--vex-out <file>] [--min-epss <0..1>] [--min-cvss <0..10>] [--format terminal|json]'
        );
        process.exit(1);
      }
      const sbomTargets = [
        ...parsePathListFlag(flags.sbom),
        ...parsePathListFlag(flags.kev),
        ...parsePathListFlag(flags.epss),
        ...parsePathListFlag(flags.vex),
        ...parsePathListFlag(flags.scip),
        ...parsePathListFlag(flags.govulncheck),
        ...parsePathListFlag(flags['runtime-trace']),
      ];
      const sourceDirTargets = parsePathListFlag(flags['source-dir']);
      const manifestInputs = [
        ...(await loadManifestInputsWithStdin(positional)),
        ...(sbomTargets.length > 0 ? loadManifestInputs(sbomTargets) : []),
      ];
      const sourceFiles = [
        ...loadSourceCodeInputs(positional.filter((p) => p !== '-')),
        ...(sourceDirTargets.length > 0 ? loadSourceCodeInputs(sourceDirTargets) : []),
      ];
      const minEpss = typeof flags['min-epss'] === 'string' ? Number(flags['min-epss']) : 0.0;
      const minCvss = typeof flags['min-cvss'] === 'string' ? Number(flags['min-cvss']) : 7.0;

      const compiled = compileClusterGraph('callgraph-audit', manifestInputs, {
        sourceFiles,
        callGraphOptions: flags['source-inventory-complete']
          ? { sourceInventoryComplete: true }
          : undefined,
      });
      const memDrv = await createNativeMemoryDriver();
      let report;
      try {
        await ingestGraphToRelate(memDrv, compiled, {
          includeFulltext: false,
          slim: false,
          includeSbom: Boolean(compiled.sbomGraph && compiled.sbomGraph.nodes.length > 0),
          includeCallGraph: Boolean(compiled.callGraph && compiled.callGraph.nodes.length > 0),
        });
        report = await querySevenLayerReachability(memDrv, {
          minEpss,
          minCvss,
          callGraphSummary: compiled.callGraph,
        });
      } finally {
        await memDrv.close();
      }

      if (typeof flags['vex-out'] === 'string' && compiled.callGraph) {
        const { document: openVexDoc, warnings: vexWarnings } = buildOpenVexExportDocument(
          compiled.callGraph.autoVexAssertions
        );
        for (const w of vexWarnings) {
          console.error(w);
        }
        writeOutputOrStdout(JSON.stringify(openVexDoc, null, 2), flags['vex-out']);
      }

      if (flags.format === 'json') {
        writeOutputOrStdout(JSON.stringify(report, null, 2), flags.out);
        return;
      }
      console.log(`\n${colors.bold('=== Shear 7-Layer Function-Level Call-Graph CVE Reachability ===')}`);
      console.log(
        `Alert Funnel     : ${report.totalRawFindings} raw -> ${report.clusterReachableCount} cluster-reachable -> ${colors.bold(String(report.callGraphProvenCount))} call-graph-proven (${colors.green(`-${report.alertReductionPct}% reduction`)}, ${report.autoVexSuppressedCount} auto-VEX suppressed)`
      );
      console.log(`Relate 7-Layer   : ${colors.cyan(`${report.relateQueryMs} ms`)}`);
      for (const e of report.entries.slice(0, 15)) {
        console.log(
          `  ${colors.red(e.cveId)} [${e.codeReachable}] ${e.routeMethod ?? 'HTTP'} ${e.routePath ?? '/'} -> ${e.callChain.join(' -> ')} -> ${e.packageName} -> ${e.targetId} (${e.hopsToTierZero} K8s hops)`
        );
      }
      console.log('');
      return;
    }

    case 'summary': {
      const storePath = positional[0];
      if (!storePath) {
        console.error('Usage: shear summary <file.rl> [--cut id1,id2] [--format terminal|json]');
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
        console.log(`\n${colors.dim(`Next: shear fix ${storePath}  |  shear explain ${storePath} ${report.chokePoints[0].cutId}`)}\n`);
      } else {
        console.log('');
      }
      return;
    }

    case 'explain': {
      const [storePath, cutId] = positional;
      if (!storePath || !cutId) {
        console.error('Usage: shear explain <file.rl> <cutId> [--cut id1,id2] [--format terminal|json|markdown]');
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

    case 'verify-repair': {
      if (positional.length !== 3) throw new Error('Usage: shear verify-repair <store.rl> <contract.json> <receipt.json>');
      const [storePath, contractPath, receiptPath] = positional;
      const contract = JSON.parse(fs.readFileSync(contractPath, 'utf8'));
      const receipt = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
      const driver = new NativeRelateDriver(path.resolve(storePath), { readOnly: true });
      try {
        const graph = await new RelateAttackAnalyzer(driver).loadCache();
        const verdict = verifyProtectedRepair(graph, contract, receipt);
        writeOutputOrStdout(JSON.stringify({ ...verdict, status: verdict.valid ? receipt.status : null,
          hasCandidate: verdict.valid && receipt.selectedCutIds !== null }, null, 2) + '\n', flags.out);
        if (!verdict.valid) process.exitCode = 2;
      } finally {
        await driver.close();
      }
      break;
    }

    case 'fix': {
      const storePath = positional[0];
      if (!storePath) {
        console.error(
          'Usage: shear fix <file.rl> [--out remediation.sh] [--format shell|yaml|markdown|json] [--apply] [--hubble <file>] [--tetragon <file>] [--falco <file>] [--zero-downtime] [--strict-zero-disruption] [--max-disrupted-rps <n>] [--anytime-sequence]'
        );
        process.exit(1);
      }
      if (flags.reuse && !flags.preserve) throw new Error('--reuse requires a protected repair contract via --preserve');
      if (typeof flags.preserve === 'string') {
        const allowed = new Set(['preserve', 'reuse', 'format', 'objective', 'out', 'timeout-ms', 'max-subproblems', 'no-color']);
        const unsupported = Object.keys(flags).filter(flag => !allowed.has(flag));
        if (positional.length !== 1 || unsupported.length || (flags.format && flags.format !== 'json')
            || (flags.objective && flags.objective !== 'min-cost')) {
          throw new Error('Protected planning requires one store, JSON output and the min-cost objective; unsupported flags: ' + unsupported.join(', '));
        }
        const contract = JSON.parse(fs.readFileSync(flags.preserve, 'utf8'));
        const driver = new NativeRelateDriver(path.resolve(storePath), { readOnly: true });
        try {
          const graph = await new RelateAttackAnalyzer(driver).loadCache();
          const result = solveProtectedRepair(graph, contract, {
            previous: typeof flags.reuse === 'string' ? JSON.parse(fs.readFileSync(flags.reuse, 'utf8')) : undefined,
            timeBudgetMs: parseOptionalNumberFlag(flags, 'timeout-ms', { min: 0 }),
            maxSubproblems: parseOptionalNumberFlag(flags, 'max-subproblems', { min: 0 }),
          });
          const checked = verifyProtectedRepair(graph, contract, result);
          if (!checked.valid) throw new Error('Internal repair verification failed: ' + checked.errors.join('; '));
          writeOutputOrStdout(JSON.stringify(result, null, 2) + '\n', flags.out);
          if (result.status !== 'optimal') process.exitCode = 2;
        } finally {
          await driver.close();
        }
        break;
      }
      const cutIds = parseCutIdsFlag(flags.cut);
      const objective = parseObjectiveFlag(flags.objective);
      const telemetryTargets = [
        ...parsePathListFlag(flags.hubble),
        ...parsePathListFlag(flags.tetragon),
        ...parsePathListFlag(flags.falco),
      ];
      const windowSeconds = parseOptionalNumberFlag(flags, 'window-seconds', { min: 1 });
      const sequenceObjective = flags['anytime-sequence'] ? ('anytime-risk-integral' as const) : undefined;

      const driver = new NativeRelateDriver(path.resolve(storePath), { readOnly: true });
      let report!: AuditReport;
      let unremediablePairIds: string[] = [];
      let zeroDowntimeSummary: ZeroDowntimePlanSummary | null = null;
      let availabilityRequirement: AvailabilityRequirement | undefined;
      let availabilityVerification: AvailabilityVerificationResult | undefined;
      let kernelVerification!: ReturnType<typeof computeIndependentRemediationVerification>;
      try {
        const analyzer = new RelateAttackAnalyzer(driver);
        const cache = await analyzer.loadCache();
        let runtimeTelemetry: RuntimeTelemetrySummary | undefined;
        if (telemetryTargets.length > 0) {
          const wlHints = cache.nodes
            .filter((n) => n.label === 'Workload')
            .map((n) => ({ id: n.id, namespace: n.namespace, name: n.name, kind: n.kind }));
          runtimeTelemetry = parseRuntimeTelemetry(loadManifestInputs(telemetryTargets), {
            windowSeconds,
            workloads: wlHints,
          });
        }
        const availabilityOpts = buildAvailabilityAuditOptions(flags, objective, runtimeTelemetry);
        availabilityRequirement = availabilityOpts.availabilityRequirement;

        report = await analyzer.runAudit({
          cutIds,
          computeMinimalCut: true,
          objective: availabilityOpts.objective,
          runtimeTelemetry,
          maxDisruptedRps: availabilityOpts.maxDisruptedRps,
          strictZeroDisruption: availabilityOpts.strictZeroDisruption,
          availabilityRequirement,
          sequenceObjective,
        });

        const compiledSnap: CompiledGraph = {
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
          warnings: [...(cache.parseCoverage?.warnings ?? [])],
          parseCoverage: cache.parseCoverage,
          blockedEdges: cache.blockedEdges,
          ...(runtimeTelemetry ? { runtimeTelemetry } : {}),
        };

        const selectedCutIds = report.minimalCutPlan.map((s) => s.cutId);
        const appliedCuts = [...new Set([...cutIds, ...selectedCutIds])];
        kernelVerification = computeIndependentRemediationVerification(
          core,
          compiledSnap,
          appliedCuts,
          report.optimalityCertificate
        );

        if (report.planFeasibility) {
          unremediablePairIds = [
            ...new Set([...report.planFeasibility.unremediablePairIds, ...kernelVerification.residualPairs]),
          ];
        } else {
          unremediablePairIds = [...kernelVerification.residualPairs];
        }

        const shouldVerifyAvailability = Boolean(
          flags['zero-downtime'] ||
            flags['strict-zero-disruption'] ||
            flags['max-disrupted-rps'] !== undefined ||
            runtimeTelemetry
        );
        if (shouldVerifyAvailability) {
          availabilityVerification = verifyCounterfactualAvailability(
            compiledSnap,
            appliedCuts,
            runtimeTelemetry,
            {
              maxDisruptedRps: availabilityOpts.maxDisruptedRps,
              strictZeroDisruption: availabilityOpts.strictZeroDisruption,
              availabilityRequirement,
            }
          );
          report.availabilityVerification = availabilityVerification;
          zeroDowntimeSummary = computeZeroDowntimePlanSummary(
            report.minimalCutPlan,
            compiledSnap.edges,
            runtimeTelemetry,
            unremediablePairIds,
            report.paths,
            {
              graph: compiledSnap,
              meshPostures: compiledSnap.meshPostures,
              availabilityVerification,
              strictZeroDisruption: Boolean(availabilityOpts.strictZeroDisruption),
              maxDisruptedRps: availabilityOpts.maxDisruptedRps,
            }
          );
        }
      } finally {
        await driver.close();
      }

      const fmt = typeof flags.format === 'string' ? flags.format : 'shell';
      if (fmt === 'json') {
        writeOutputOrStdout(
          JSON.stringify(
            {
              report,
              unremediablePairIds,
              residualPairs: kernelVerification.residualPairs,
              totalEntryPairs: kernelVerification.totalEntryPairs,
              targetExposurePct: kernelVerification.targetExposurePct,
              kernelVerified: kernelVerification.kernelVerified,
              separationCertified: kernelVerification.separationCertified,
              availabilityRequirement: availabilityRequirement ?? null,
              availabilityVerification: availabilityVerification ?? null,
              zeroDowntimeSummary,
            },
            null,
            2
          ),
          flags.out
        );
        return;
      }

      let content: string;
      if (fmt === 'yaml') {
        content = formatRemediationYamlPlan(report);
      } else if (fmt === 'markdown') {
        content = formatAuditAsMarkdown(report);
      } else if (fmt === 'shell') {
        content = formatRemediationScript(report, {
          storePath,
          applyByDefault: Boolean(flags.apply),
        });
      } else {
        throw new Error(`Invalid --format value for fix: "${fmt}" (expected shell|yaml|markdown|json).`);
      }

      writeOutputOrStdout(content, flags.out, fmt === 'shell');
      if (typeof flags.out === 'string') {
        const finalExp = kernelVerification.targetExposurePct;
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
        console.error('Usage: shear blast-radius <file.rl> <asset-id-or-name> [--cut id1,id2] [--format terminal|json]');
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
        console.error('Usage: shear diff <base-path> <head-path> [--format terminal|markdown|json] [--out <file>] [--fail-on-new]');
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
        console.log(`\n${colors.bold('=== Shear PR Security Diff:')} ${verdictStr} ${colors.bold('===')}`);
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
        console.error('Usage: shear cypher <file.rl> "<CYPHER>"');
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
      const allowLiveCollect = Boolean(flags['allow-live-collect']);
      const allowWriteExport = Boolean(flags['allow-write']);
      const allowedOutputRoots = parsePathListFlag(flags['allowed-output-root']).map((p) =>
        path.resolve(p)
      );
      // Lazy-load @modelcontextprotocol/sdk + zod only for `shear mcp` (~240ms faster cold CLI!)
      const { startMcpServer } = await import('./mcpServer.js');
      await startMcpServer(storePath, {
        allowLiveCollect,
        allowWriteExport,
        allowedOutputRoots: allowedOutputRoots.length > 0 ? allowedOutputRoots : undefined,
      });
      return;
    }

    case 'init-mcp': {
      const client = typeof flags.client === 'string' ? flags.client.toLowerCase() : 'claude';
      const storeArg = positional[0];
      const cliEntry = fileURLToPath(import.meta.url).replace(/\\/g, '/');
      const args = storeArg
        ? [cliEntry, 'mcp', path.resolve(storeArg).replace(/\\/g, '/')]
        : [cliEntry, 'mcp'];
      const shearEntry = {
        command: 'node',
        args,
      };
      if (client === 'codex') {
        console.log(`codex mcp add shear -- node ${args.map((a) => JSON.stringify(a)).join(' ')}`);
        return;
      }
      const targetFile = client === 'cursor' ? '.cursor/mcp.json' : '.mcp.json';
      if (flags.write) {
        const abs = path.resolve(targetFile);
        fs.mkdirSync(path.dirname(abs), { recursive: true });
        let merged: Record<string, unknown> = { mcpServers: { shear: shearEntry } };
        if (fs.existsSync(abs)) {
          try {
            const existing = JSON.parse(fs.readFileSync(abs, 'utf-8')) as Record<string, unknown>;
            const existingServers =
              existing && typeof existing.mcpServers === 'object' && existing.mcpServers !== null
                ? (existing.mcpServers as Record<string, unknown>)
                : {};
            merged = {
              ...existing,
              mcpServers: { ...existingServers, shear: shearEntry },
            };
          } catch {
            // If existing file is malformed JSON, overwrite cleanly
          }
        }
        fs.writeFileSync(abs, `${JSON.stringify(merged, null, 2)}\n`, 'utf-8');
        console.log(`Wrote MCP configuration for ${client} to ${abs}`);
      } else {
        const jsonText = `${JSON.stringify({ mcpServers: { shear: shearEntry } }, null, 2)}\n`;
        console.log(`# Save as ${targetFile} (or run with --write):\n${jsonText}`);
      }
      return;
    }

    case 'benchmark': {
      const acc = await runAccuracyBenchmark(createNativeMemoryDriver);
      if (flags.format === 'json') {
        console.log(JSON.stringify(acc, null, 2));
        if (acc.relate.covered !== acc.totalScenarios) process.exitCode = 1;
        return;
      }
      console.log('Internal fixture decisions', acc.relate);
      for (const row of acc.results) {
        console.log(row.id, row.outcome, row.relateCorrect ? 'correct' : 'unsuccessful', row.name);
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
      console.log(`Shortest-Path Query    : ${audit.telemetry[0]?.elapsedMs ?? 'unavailable'} ms (${audit.summary.totalAttackPaths} paths found)`);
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

    case 'capabilities': {
      const manifest = getProviderCapabilities();
      const filterId = positional[0]?.trim().toLowerCase();
      const filteredProviders = filterId
        ? manifest.providers.filter((p) => p.id.toLowerCase() === filterId)
        : manifest.providers;
      if (filterId && filteredProviders.length === 0) {
        console.error(
          `Unknown provider "${positional[0]}". Available providers: ${manifest.providers.map((p) => p.id).join(', ')}`
        );
        process.exit(1);
      }
      const payload = filterId ? { ...manifest, providers: filteredProviders } : manifest;
      const fmt = String(flags.format ?? 'terminal').toLowerCase();
      if (fmt === 'json') {
        writeOutputOrStdout(`${JSON.stringify(payload, null, 2)}\n`, flags.out);
        return;
      }
      const lines: string[] = [];
      lines.push(
        colors.bold(
          `Shear v${payload.engineVersion} — Provider Capability & Conformance Contract (rule=${payload.ruleVersion}, schema=${payload.schemaVersion}, model=${payload.threatModelVersion})`
        )
      );
      lines.push(
        colors.dim(
          `Epistemic Model: states=${payload.epistemicModel.edgeEvidenceStates.join('|')} | missingEdge=${payload.epistemicModel.missingEdgeEvidenceDefault} | missingCoverage=${payload.epistemicModel.missingParseCoverageDefault}`
        )
      );
      lines.push('');
      for (const p of payload.providers) {
        lines.push(`${colors.cyan(colors.bold(p.id))} — ${p.displayName}`);
        lines.push(`  Supported Inputs : ${p.supportedInputs.join(' | ')}`);
        lines.push(`  Key Semantics    : ${p.supportedSemantics.slice(0, 3).join('; ')}`);
        lines.push(`  Unmodeled Gaps   : ${colors.yellow(p.explicitUnmodeledGaps.join('; '))}`);
        lines.push(`  Fail-Closed Rule : ${p.failClosedBehavior}`);
        if (p.liveOracleCli) {
          lines.push(`  Live Oracle CLI  : ${p.liveOracleCli}`);
        }
        for (const c of p.externalConformance) {
          lines.push(`  Conformance      : ${colors.green(c.name)} (${c.repo}@${c.commitSha.slice(0, 12)}) -> ${c.vectorsVerified}`);
        }
        lines.push('');
      }
      writeOutputOrStdout(lines.join('\n'), flags.out);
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
        const compiled = compileClusterGraph(preset.id, preset.inputs);
        let ingestMs = 0;
        let audit!: AuditReport;
        await publishRelateStoreAtomically(
          rlPath,
          async (driver) => {
            const res = await ingestGraphToRelate(driver, compiled);
            ingestMs = res.ingestMs;
            const analyzer = new RelateAttackAnalyzer(driver, compiled);
            audit = await analyzer.runAudit();
          },
          { tag: 'preset-tmp' }
        );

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

      // Showcase v3 Store #1: 1,000-Cluster / 10,000,000-Asset 2-Level Hierarchical Federation Super-Graph (~332 KB)
      {
        const fedPath = path.join(storesDir, 'federation-1000-clusters.rl');
        const fleet = generateHierarchicalFleet1000(1000, 25);
        const regionShards: RegionSuperShard[] = [];
        for (const [regionId, shards] of Object.entries(fleet.shardsByRegion)) {
          regionShards.push(
            foldRegionSuperShard(
              regionId,
              shards,
              fleet.regionLocalGlobalEdges[regionId] ?? [],
              fleet.globalPortalIds,
              fleet.clusterRegistry
            )
          );
        }
        const hierGraph = buildHierarchicalSuperGraph(
          regionShards,
          fleet.crossRegionGlobalEdges,
          fleet.orgCrownJewels.map((j) => j.id),
          fleet.clusterRegistry
        );
        let ingestMs = 0;
        await publishRelateStoreAtomically(
          fedPath,
          async (fedDrv) => {
            const res = await ingestGraphToRelate(fedDrv, hierGraph, {
              includeFulltext: false,
              deduplicateCutSpecs: false,
            });
            ingestMs = res.ingestMs;
          },
          { tag: 'fed-preset-tmp' }
        );
        const kb = (fs.statSync(fedPath).size / 1024).toFixed(1);
        console.log(
          `Generated stores/federation-1000-clusters.rl (${kb} KB) — 1,000 clusters / 10,000,000 effective assets -> ${hierGraph.nodes.length} super-nodes, ${hierGraph.edges.length} super-edges | ingest ${ingestMs}ms`
        );
      }

      // Showcase v3 Store #2: Multi-Commit Bitemporal Attack-Graph Ledger (ready for `shear history` & `shear bisect --surgical-revert`)
      {
        const tempPath = path.join(storesDir, 'temporal-ingress-history.rl');
        const timelines = generateF8TemporalTimelines();
        const directTl = timelines[0];
        const ledger = buildTemporalLedger(directTl.snapshots, {
          clusterName: 'temporal-ingress-history',
        });
        let ingestMs = 0;
        await publishRelateStoreAtomically(
          tempPath,
          async (tempDrv) => {
            const res = await ingestTemporalLedger(tempDrv, ledger, {
              includeFulltext: false,
            });
            ingestMs = res.ingestMs;
          },
          { tag: 'temporal-preset-tmp' }
        );
        const kb = (fs.statSync(tempPath).size / 1024).toFixed(1);
        console.log(
          `Generated stores/temporal-ingress-history.rl (${kb} KB) — ${ledger.commits.length} commits (guilty #${directTl.expectedGuiltySeq}), ${ledger.liveNodes.length} live nodes, ${ledger.historicalEdges.length} historical edges | ingest ${ingestMs}ms`
        );
      }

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
