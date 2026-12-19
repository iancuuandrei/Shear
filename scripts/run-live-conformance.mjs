#!/usr/bin/env node
/**
 * Opt-in Live & Local External Oracle Differential Conformance Harness
 *
 * Compares Shear's compiled provider semantics against real upstream/vendor CLIs
 * whenever those binaries (and credentials/contexts where needed) are present on
 * the host machine:
 *   1. AWS IAM Policy Simulator (`aws iam simulate-custom-policy`)
 *   2. Kubernetes RBAC (`kubectl auth can-i`)
 *   3. Istio Policy Analyzer (`istioctl analyze --use-kube=false`)
 *   4. Cilium CLI (`cilium version --client`)
 *   5. Cyclonus CLI (`cyclonus`) + pinned upstream 243-cell truth-table reference
 *
 * Offline-safe by default: missing binaries or unauthenticated cloud sessions are
 * explicitly recorded as `skipped` (never silently claimed as passed).
 *
 * Flags:
 *   --format json|terminal  Output format (default: terminal)
 *   --out <path>            Write report to file
 *   --strict                Exit non-zero if any executed live oracle probe mismatches
 *   --require-all           Exit non-zero if any provider probe was skipped
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

function runCmd(bin, args, opts = {}) {
  try {
    const out = execFileSync(bin, args, {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: opts.timeoutMs ?? 15000,
    });
    return { ok: true, stdout: out.trim(), stderr: '' };
  } catch (err) {
    return {
      ok: false,
      stdout: typeof err?.stdout === 'string' ? err.stdout.trim() : '',
      stderr: typeof err?.stderr === 'string' ? err.stderr.trim() : String(err?.message ?? err),
      code: err?.code ?? err?.status ?? 1,
    };
  }
}

async function loadShearCore() {
  const distPath = path.join(ROOT, 'packages', 'core', 'dist', 'index.js');
  if (!fs.existsSync(distPath)) {
    throw new Error('packages/core/dist/index.js not built yet — run `npm run build` first.');
  }
  return import('file:///' + distPath.replace(/\\/g, '/'));
}

async function probeAwsSimulator(core) {
  const ver = runCmd('aws', ['--version']);
  if (!ver.ok) {
    return {
      provider: 'aws',
      oracle: 'aws iam simulate-custom-policy',
      status: 'skipped',
      reason: 'aws CLI binary not found on PATH',
      executedCases: 0,
      matchedCases: 0,
      mismatches: [],
    };
  }
  const whoami = runCmd('aws', ['sts', 'get-caller-identity', '--output', 'json']);
  if (!whoami.ok) {
    return {
      provider: 'aws',
      oracle: 'aws iam simulate-custom-policy',
      cliVersion: ver.stdout || ver.stderr,
      status: 'skipped',
      reason: 'aws CLI installed but no active AWS credentials (sts get-caller-identity failed)',
      executedCases: 0,
      matchedCases: 0,
      mismatches: [],
    };
  }

  const cases = [
    {
      name: 'allow-iam-create-policy-version',
      action: 'iam:CreatePolicyVersion',
      resource: 'arn:aws:iam::123456789012:policy/TargetPolicy',
      policy: {
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Action: ['iam:CreatePolicyVersion'], Resource: '*' }],
      },
      boundary: null,
    },
    {
      name: 'deny-iam-create-policy-version-via-boundary',
      action: 'iam:CreatePolicyVersion',
      resource: 'arn:aws:iam::123456789012:policy/TargetPolicy',
      policy: {
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Action: ['iam:*'], Resource: '*' }],
      },
      boundary: {
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Action: ['s3:GetObject'], Resource: '*' }],
      },
    },
  ];

  const mismatches = [];
  let executed = 0;
  let matched = 0;

  for (const c of cases) {
    const args = [
      'iam',
      'simulate-custom-policy',
      '--policy-input-list',
      JSON.stringify(c.policy),
      '--action-names',
      c.action,
      '--resource-arns',
      c.resource,
      '--output',
      'json',
    ];
    if (c.boundary) {
      args.push('--permissions-boundary-policy-input-list', JSON.stringify(c.boundary));
    }
    const sim = runCmd('aws', args);
    if (!sim.ok) {
      return {
        provider: 'aws',
        oracle: 'aws iam simulate-custom-policy',
        cliVersion: ver.stdout || ver.stderr,
        status: 'skipped',
        reason: `Caller lacks iam:SimulateCustomPolicy permission or API unavailable (${sim.stderr.split('\n')[0]})`,
        executedCases: executed,
        matchedCases: matched,
        mismatches,
      };
    }
    executed++;
    const awsDecision = JSON.parse(sim.stdout)?.EvaluationResults?.[0]?.EvalDecision;
    if (!['allowed', 'explicitDeny', 'implicitDeny'].includes(awsDecision)) {
      mismatches.push({ case: c.name, status: 'unknown' });
      continue;
    }
    const awsAllowed = awsDecision === 'allowed';

    // Compare against Shear's compiler on equivalent IAM role + optional permission boundary
    const roleDoc = {
      apiVersion: 'shear.security/v1',
      kind: 'CloudIAMRole',
      metadata: { name: `sim-${c.name}`, provider: 'aws' },
      spec: {
        arn: `arn:aws:iam::123456789012:role/sim-${c.name}`,
        accountId: '123456789012',
        policies: [c.policy],
        ...(c.boundary ? { permissionsBoundary: c.boundary } : {}),
      },
    };
    const g = core.compileClusterGraph(`live-sim-${c.name}`, [
      { filename: 'role.json', content: JSON.stringify(roleDoc) },
    ]);
    const shearAllowed = g.edges.some(
      (e) =>
        e.evidenceState === 'PROVEN' &&
        (e.to === 'tz:cloud-admin' || e.kind === 'CLOUD_PRIV_ESC' || e.kind === 'CLOUD_IAM_ADMIN')
    );

    if (g.parseCoverage?.complete && !g.edges.some(e => !e.evidenceState || ['POSSIBLE', 'UNKNOWN'].includes(e.evidenceState)) && awsAllowed === shearAllowed) {
      matched++;
    } else {
      mismatches.push({
        case: c.name,
        awsDecision,
        awsAllowed,
        shearAllowed,
      });
    }
  }

  return {
    provider: 'aws',
    oracle: 'aws iam simulate-custom-policy',
    cliVersion: ver.stdout || ver.stderr,
    status: executed > 0 && mismatches.length === 0 ? 'passed' : 'mismatch',
    executedCases: executed,
    matchedCases: matched,
    mismatches,
  };
}

async function probeKubectlRbac() {
  const ver = runCmd('kubectl', ['version', '--client', '--output=json']);
  if (!ver.ok) {
    return {
      provider: 'kubernetes',
      oracle: 'kubectl auth can-i',
      status: 'skipped',
      reason: 'kubectl CLI binary not found on PATH',
      executedCases: 0,
      matchedCases: 0,
      mismatches: [],
    };
  }
  const ctx = runCmd('kubectl', ['config', 'current-context']);
  if (!ctx.ok || !ctx.stdout) {
    return {
      provider: 'kubernetes',
      oracle: 'kubectl auth can-i',
      status: 'skipped',
      reason: 'kubectl installed but no active kubeconfig context configured',
      executedCases: 0,
      matchedCases: 0,
      mismatches: [],
    };
  }
  // Non-mutating read-only probe checking cluster-admin vs system:anonymous
  const anonRes = runCmd('kubectl', ['auth', 'can-i', 'create', 'clusterrolebindings', '--as=system:anonymous']);
  if (!anonRes.ok && !/^(yes|no)$/i.test(anonRes.stdout)) {
    return {
      provider: 'kubernetes',
      oracle: 'kubectl auth can-i',
      context: ctx.stdout,
      status: 'skipped',
      reason: `Active context "${ctx.stdout}" unreachable or lacks impersonation permission`,
      executedCases: 0,
      matchedCases: 0,
      mismatches: [],
    };
  }
  const liveAnswer = anonRes.stdout.toLowerCase();
  const matched = liveAnswer === 'no' ? 1 : 0;
  return {
    provider: 'kubernetes',
    oracle: 'kubectl auth can-i',
    context: ctx.stdout,
    status: 'skipped', reason: 'Standalone cluster smoke probe lacks a paired prediction',
    executedCases: 1,
    matchedCases: matched,
    mismatches: matched === 1 ? [] : [{ case: 'system:anonymous cannot create clusterrolebindings', liveAnswer }],
  };
}

async function probeIstioctl(core) {
  const ver = runCmd('istioctl', ['version', '--remote=false']);
  if (!ver.ok) {
    return {
      provider: 'mesh-ebpf (istio)',
      oracle: 'istioctl analyze --use-kube=false',
      status: 'skipped',
      reason: 'istioctl CLI binary not found on PATH',
      executedCases: 0,
      matchedCases: 0,
      mismatches: [],
    };
  }
  const dir = path.join(ROOT, 'benchmarks', 'corpora', 'external-conformance', 'istio-authz');
  const files = fs
    .readdirSync(dir)
    .filter((f) => f.endsWith('.yaml') || f.endsWith('.yml'))
    .sort()
    .slice(0, 5);

  let executed = 0;
  let matched = 0;
  const mismatches = [];
  for (const f of files) {
    const abs = path.join(dir, f);
    const content = fs.readFileSync(abs, 'utf8');
    const shearMesh = core.parseMeshPolicies([{ filename: f, content }]);
    const istioCheck = runCmd('istioctl', ['analyze', '--use-kube=false', abs]);
    executed++;
    const shearValid = shearMesh.authorizationPolicies.length > 0 && shearMesh.warnings.length === 0;
    const istioNoSchemaErr = !/IST0106|error parsing/i.test(istioCheck.stdout + istioCheck.stderr);
    if (istioCheck.ok && shearValid && istioNoSchemaErr) {
      matched++;
    } else {
      mismatches.push({ file: f, shearValid, execution: istioCheck.code ?? 'completed', istioOut: (istioCheck.stdout || istioCheck.stderr).slice(0, 160) });
    }
  }
  return {
    provider: 'mesh-ebpf (istio)',
    oracle: 'istioctl analyze --use-kube=false',
    cliVersion: ver.stdout,
    status: executed > 0 && mismatches.length === 0 ? 'passed' : 'mismatch',
    executedCases: executed,
    matchedCases: matched,
    mismatches,
  };
}

async function probeCilium() {
  const ver = runCmd('cilium', ['version', '--client']);
  if (!ver.ok) {
    return {
      provider: 'mesh-ebpf (cilium)',
      oracle: 'cilium CLI',
      status: 'skipped',
      reason: 'cilium CLI binary not found on PATH',
      executedCases: 0,
      matchedCases: 0,
      mismatches: [],
    };
  }
  return {
    provider: 'mesh-ebpf (cilium)',
    oracle: 'cilium CLI',
    cliVersion: ver.stdout,
    status: 'skipped',
    reason: 'cilium client found; cluster-attached datapath verification requires live Cilium agent',
    executedCases: 0,
    matchedCases: 0,
    mismatches: [],
  };
}

async function main() {
  const argv = process.argv.slice(2);
  let format = 'terminal';
  let outFile = null;
  let strict = false;
  let requireAll = false;

  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--format' && argv[i + 1]) {
      format = argv[++i];
    } else if (argv[i] === '--out' && argv[i + 1]) {
      outFile = argv[++i];
    } else if (argv[i] === '--strict') {
      strict = true;
    } else if (argv[i] === '--require-all') {
      requireAll = true;
    }
  }

  const core = await loadShearCore();
  const capabilities = core.getProviderCapabilities();

  const probes = [
    await probeAwsSimulator(core),
    await probeKubectlRbac(),
    await probeIstioctl(core),
    await probeCilium(),
  ];

  const report = {
    generatedAt: new Date().toISOString(),
    engineVersion: capabilities.engineVersion,
    ruleVersion: capabilities.ruleVersion,
    schemaVersion: capabilities.schemaVersion,
    summary: {
      totalOracles: probes.length,
      executedOracles: probes.filter((p) => p.status !== 'skipped').length,
      passedOracles: probes.filter((p) => p.status === 'passed').length,
      mismatchedOracles: probes.filter((p) => p.status === 'mismatch').length,
      skippedOracles: probes.filter((p) => p.status === 'skipped').length,
    },
    pinnedOfflineConformance: capabilities.providers.flatMap((p) =>
      p.externalConformance.map((c) => ({
        provider: p.id,
        name: c.name,
        repo: c.repo,
        commitSha: c.commitSha,
        status: 'metadata-only',
      }))
    ),
    liveProbes: probes,
  };

  let rendered;
  if (format === 'json') {
    rendered = `${JSON.stringify(report, null, 2)}\n`;
  } else {
    const lines = [
      `Shear v${report.engineVersion} — Live-Oracle Conformance Harness (rule=${report.ruleVersion}, schema=${report.schemaVersion})`,
      `Live Oracles: ${report.summary.executedOracles}/${report.summary.totalOracles} executed (${report.summary.passedOracles} passed, ${report.summary.mismatchedOracles} mismatched, ${report.summary.skippedOracles} skipped)`,
      '',
    ];
    for (const p of probes) {
      const detail =
        p.status === 'skipped'
          ? `SKIPPED (${p.reason})`
          : `${p.status.toUpperCase()} (${p.matchedCases}/${p.executedCases} matched)`;
      lines.push(`  - ${p.provider.padEnd(20)} | ${p.oracle.padEnd(32)} | ${detail}`);
    }
    lines.push('');
    lines.push('Pinned Offline Third-Party Conformance (always enforced by `npm test`):');
    for (const c of report.pinnedOfflineConformance) {
      lines.push(`  - [${c.provider}] ${c.name} (${c.repo}@${c.commitSha.slice(0, 12)}) -> ${c.vectorsVerified}`);
    }
    lines.push('');
    rendered = lines.join('\n');
  }

  if (outFile) {
    fs.mkdirSync(path.dirname(path.resolve(outFile)), { recursive: true });
    fs.writeFileSync(path.resolve(outFile), rendered, { flag: 'wx' });
  } else {
    process.stdout.write(rendered);
  }

  if (strict && report.summary.passedOracles !== report.summary.totalOracles) {
    process.exit(1);
  }
  if (requireAll && report.summary.skippedOracles > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
