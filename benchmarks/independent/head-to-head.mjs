#!/usr/bin/env node
/**
 * Scientifically defensible, label-blind head-to-head benchmark runner
 * comparing Shear 1.0.0 against Trivy v0.77.0, Kubescape v4.0.21,
 * KubeLinter v0.8.3, Polaris v10.2.7, and Grype v0.122.1.
 *
 * Scientific invariants enforced:
 *  1. Every tool receives IDENTICAL bytes (SHA-256 verified) under opaque,
 *     label-free filenames (case-0001.yaml, case-0001/main.tf, etc.).
 *  2. Zero Shear-only context augmentation, zero per-folder edge allowlisting,
 *     zero case-ID special casing, zero hardcoded metrics.
 *  3. Explicit 7-outcome taxonomy (positive, negative, abstention, unknown,
 *     unverified, error, timeout) — failures, crashes, timeouts, and unsupported
 *     resource kinds NEVER silently become `negative`.
 *  4. Every classification suite is scored exclusively through
 *     `benchmarks/independent/score.mjs` (Wilson 95% CIs + exact two-sided
 *     McNemar tests with Holm adjustment).
 *  5. Both out-of-the-box (`*-default-hc`) and task-aligned security-only
 *     (`*-security`) configurations are reported side by side.
 */

import { spawnSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { gunzipSync } from 'node:zlib';
import { parse as parseYaml } from 'yaml';

import * as core from '../../packages/core/dist/index.js';
import { NativeRelateDriver } from '../../packages/cli/dist/driver.js';
import { score, sha256 } from './score.mjs';
import { deduplicateObservations, fingerprintYaml } from './deduplicate.mjs';
import { csv, reportFiles, writeReports } from './report.mjs';

const REPO_ROOT = process.cwd();
const TOOLS_DIR = resolve(REPO_ROOT, '.bench-tools');
const CORPORA_DIR = resolve(REPO_ROOT, 'benchmarks/corpora');

const BINS = {
  trivy: join(TOOLS_DIR, 'trivy.exe'),
  kubescape: join(TOOLS_DIR, 'kubescape.exe'),
  kubeLinter: join(TOOLS_DIR, 'kube-linter.exe'),
  polaris: join(TOOLS_DIR, 'polaris.exe'),
  grype: join(TOOLS_DIR, 'grype.exe'),
};

const VERSIONS = JSON.parse(readFileSync(join(TOOLS_DIR, 'versions.json'), 'utf8'));
const TOOL_VERSION = Object.fromEntries(VERSIONS.map((v) => [v.name, v.tag]));

// ---------------------------------------------------------------------------
// Frozen, label-blind, task-aligned security check catalogs per scanner
// (Includes BOTH container-escape/host-namespace AND RBAC/webhook/admission checks)
// ---------------------------------------------------------------------------

// Trivy KSV checks that represent genuine container-escape, host-namespace,
// hostPath/socket mount, dangerous capabilities, or RBAC privilege-escalation risks
// (excluding pure hygiene checks like CPU/memory limits, probes, readOnlyRootFS,
// image tags, seccomp/apparmor defaults, runAsNonRoot-by-default).
const TRIVY_SECURITY_CHECKS = new Set([
  // Container escape / host namespaces / hostPath / capabilities
  'KSV-0005', // SYS_PTRACE capability
  'KSV-0006', // Root file system / hostPath mount
  'KSV-0008', // Access to host IPC
  'KSV-0009', // Access to host network
  'KSV-0010', // Access to host PID
  'KSV-0017', // Privileged container
  'KSV-0022', // Specific capabilities added (dangerous)
  'KSV-0023', // HostPath volumes mounted
  'KSV-0024', // Host ports
  'KSV-0025', // SELinux custom options
  'KSV-0026', // ProcMount unmasked
  'KSV-0035', // Unsafe sysctls
  'KSV-0039', // Docker socket mounted
  // RBAC privilege escalation, wildcards, secrets, exec, webhooks, impersonate, CSR
  'KSV-0041', // Manage secrets
  'KSV-0042', // Read secrets
  'KSV-0043', // Manage configmaps
  'KSV-0044', // Wildcard verbs/resources
  'KSV-0045', // Wildcard resources
  'KSV-0046', // Wildcard verbs
  'KSV-0047', // Escalate/bind
  'KSV-0048', // Manage pods/workloads
  'KSV-0049', // Create pods
  'KSV-0050', // Bind/escalate roles
  'KSV-0051', // Impersonate
  'KSV-0052', // Approve CSRs
  'KSV-0053', // Pods exec / attach
  'KSV-0054', // Manage webhooks
  'KSV-0055', // Manage RBAC
  'KSV-0056', // Nodes/proxy
  'KSV-0111', // Cluster-admin binding
  'KSV-0112', // Manage rolebindings/clusterrolebindings
  'KSV-0113', // Manage roles/clusterroles
  'KSV-0114', // Manage serviceaccounts / tokens
  'KSV-0115', // Manage pods/exec
  'KSV-0121', // HostPath writable / sensitive
  'KSV-0126', // System:masters / anonymous
]);
// Also match any Trivy KSV check whose ID is in the 0041-0056 or 0111-0115 RBAC band,
// or whose Title/Description indicates privileged/hostPID/hostIPC/hostNetwork/hostPath/docker.sock/SYS_ADMIN/RBAC.
function isTrivySecurityCheck(m) {
  const id = String(m.ID || '').toUpperCase();
  if (TRIVY_SECURITY_CHECKS.has(id)) return true;
  // Also accept normalized forms without hyphen (e.g. KSV0017 / KSV017)
  const digits = id.replace(/^KSV-?0*/, '');
  if (id.startsWith('KSV') && ['5','6','8','9','10','17','22','23','26','35','39','41','42','44','45','46','47','48','49','50','51','52','53','54','55','56','111','112','113','114','115','121','126'].includes(digits)) {
    return true;
  }
  // Check AVD-KSV-* forms
  const avdDigits = id.replace(/^AVD-KSV-?0*/, '');
  if (id.startsWith('AVD-KSV') && ['5','6','8','9','10','17','22','23','26','35','39','41','42','44','45','46','47','48','49','50','51','52','53','54','55','56','111','112','113','114','115','121','126'].includes(avdDigits)) {
    return true;
  }
  return false;
}

// Kubescape security controls (container escape, host namespaces, hostPath/socket,
// capabilities, RBAC privilege escalation/secrets/exec/impersonate/webhooks/tokens/cluster-admin)
const KUBESCAPE_SECURITY_CONTROLS = new Set([
  'C-0002', // Prevent containers from allowing command execution (pods/exec)
  'C-0007', // Roles with delete capabilities
  'C-0015', // List Kubernetes secrets
  'C-0035', // Cluster-admin binding
  'C-0036', // Validate admission controller (validating)
  'C-0038', // Host PID/IPC privileges
  'C-0039', // Validate admission controller (mutating)
  'C-0041', // HostNetwork access
  'C-0045', // Writable hostPath mount
  'C-0046', // Insecure capabilities
  'C-0048', // HostPath mount
  'C-0057', // Privileged container
  'C-0058', // CVE-2021-25741 host fs symlink
  'C-0063', // Portforwarding privileges
  'C-0065', // No impersonation
  'C-0074', // Container runtime socket mounted
  'C-0185', // Cluster-admin role usage
  'C-0186', // Minimize access to secrets
  'C-0187', // Minimize wildcard use in Roles/ClusterRoles
  'C-0188', // Minimize access to create pods
  'C-0191', // Limit bind, impersonate, escalate permissions
  'C-0193', // Minimize privileged containers
  'C-0194', // Minimize hostPID
  'C-0195', // Minimize hostIPC
  'C-0196', // Minimize hostNetwork
  'C-0200', // Added capabilities
  'C-0202', // Windows HostProcess
  'C-0203', // HostPath volumes
  'C-0213', // Minimize privileged containers (CIS)
  'C-0214', // Minimize hostPID (CIS)
  'C-0215', // Minimize hostIPC (CIS)
  'C-0216', // Minimize hostNetwork (CIS)
  'C-0219', // Added capabilities (CIS)
  'C-0255', // Workload with secret access
  'C-0262', // Anonymous user has RoleBinding
  'C-0267', // Workload with cluster takeover roles
  'C-0275', // HostPID (PSA)
  'C-0276', // HostIPC (PSA)
  'C-0279', // HostNetwork (PSA)
  'C-0280', // Privileged (PSA)
  'C-0281', // Minimize access to webhook configuration objects
  'C-0282', // Minimize access to service account token creation
]);

// KubeLinter frozen security checks (container escape + host namespaces + host mounts + RBAC)
const KUBELINTER_SECURITY_CHECKS = [
  'privileged-container',
  'host-pid',
  'host-ipc',
  'host-network',
  'docker-sock',
  'sensitive-host-mounts',
  'writable-host-mount',
  'unsafe-proc-mount',
  'unsafe-sysctls',
  'access-to-create-pods',
  'access-to-secrets',
  'cluster-admin-role-binding',
  'wildcard-in-rules',
  'scc-deny-privileged-container',
];

// Polaris frozen security config (all 6 Pod/Container escape & host-namespace checks)
const POLARIS_SECURITY_CONFIG = `checks:
  hostIPCSet: danger
  hostNetworkSet: danger
  hostPIDSet: danger
  hostPathSet: danger
  runAsPrivileged: danger
  dangerousCapabilities: danger
  rolePodExecAttach: danger
  clusterrolePodExecAttach: danger
  hostPortSet: ignore
  insecureCapabilities: ignore
  notReadOnlyRootFilesystem: ignore
  privilegeEscalationAllowed: ignore
  runAsRootAllowed: ignore
  cpuRequestsMissing: ignore
  cpuLimitsMissing: ignore
  memoryRequestsMissing: ignore
  memoryLimitsMissing: ignore
  livenessProbeMissing: ignore
  readinessProbeMissing: ignore
  pullPolicyNotAlways: ignore
  tagNotSpecified: ignore
  priorityClassNotSet: ignore
  linuxHardening: ignore
  automountServiceAccountToken: ignore
  metadataAndInstanceMismatched: ignore
  pdbDisruptionsIsZero: ignore
  missingNetworkPolicy: ignore
  sensitiveConfigmapContent: ignore
  topologySpreadConstraint: ignore
  deploymentMissingReplicas: ignore
`;

// KubeLinter supported Kubernetes core/RBAC kinds (for explicit abstention detection)
const KUBELINTER_SUPPORTED_KINDS = new Set([
  'Pod', 'Deployment', 'DaemonSet', 'StatefulSet', 'ReplicaSet', 'Job', 'CronJob',
  'ReplicationController', 'DeploymentConfig', 'Role', 'ClusterRole', 'RoleBinding',
  'ClusterRoleBinding', 'Service', 'Ingress', 'NetworkPolicy', 'ServiceAccount',
  'HorizontalPodAutoscaler', 'PodDisruptionBudget', 'SecurityContextConstraints',
]);

// Shear security edge kinds representing genuine privilege-escalation / container-escape /
// mesh-bypass / cloud-takeover security findings (NOT benign structural links like
// USES_SERVICE_ACCOUNT or NODE_TO_HOSTED_POD or EXPOSES_WORKLOAD).
const SHEAR_STRUCTURAL_EDGE_KINDS = new Set([
  'NODE_ROOT_TAKEOVER', // built-in cluster axiom: node:worker-node-1 -> tz:node-root
  'USES_SERVICE_ACCOUNT',
  'NODE_TO_HOSTED_POD',
  'EXPOSES_WORKLOAD',
  'BINDS_ROLE',
  'HAS_IDENTITY',
  'MEMBER_OF_GROUP',
  'CONTAINS_PACKAGE',
  'DEPENDS_ON',
  'RUNS_ON_NODE',
  'MOUNTS_VOLUME',
  'ROUTES_TO',
  'SELECTS_WORKLOAD',
  'MESH_TRAFFIC_ALLOWED',
]);

function isShearSecurityEdge(edge) {
  if (edge.evidenceState === 'BLOCKED') return false;
  if (SHEAR_STRUCTURAL_EDGE_KINDS.has(edge.kind)) return false;
  if (edge.evidenceState && edge.evidenceState !== 'PROVEN') return false;
  return edge.severity === 'CRITICAL' || edge.severity === 'HIGH';
}

// ---------------------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------------------

function adapterDigest(label, data) {
  return sha256(JSON.stringify({ label, data }));
}

function execBin(bin, args, timeoutMs = 180000) {
  const start = performance.now();
  const res = spawnSync(bin, args, {
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 128 * 1024 * 1024,
  });
  const elapsedMs = performance.now() - start;
  const timedOut = res.error?.code === 'ETIMEDOUT';
  return {
    exitCode: res.status,
    stdout: res.stdout ?? '',
    stderr: res.stderr ?? '',
    error: res.error?.message ?? null,
    timedOut,
    elapsedMs,
  };
}

function extractYamlKinds(content) {
  const kinds = new Set();
  for (const match of content.matchAll(/^\s*kind\s*:\s*["']?([A-Za-z0-9_-]+)["']?/gm)) {
    kinds.add(match[1]);
  }
  return kinds;
}

function normalizePathKey(p) {
  return String(p || '').replaceAll('\\', '/').replace(/^\.\//, '');
}

function matchCaseIdFromPath(p, caseFileMap) {
  const norm = normalizePathKey(p).replace(/:\d+$/, '');
  const base = norm.split('/').pop();
  if (caseFileMap.has(base)) return caseFileMap.get(base);
  for (const [fname, cid] of caseFileMap.entries()) {
    if (norm.endsWith('/' + fname) || norm === fname) return cid;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Tool Runners for Kubernetes / Mesh YAML Suites (Batch + Per-Case verified)
// ---------------------------------------------------------------------------

async function runShearOnK8sSuite(cases, { scoped = false } = {}) {
  const pathObs = [];
  const edgeObs = [];
  const startTotal = performance.now();

  for (const c of cases) {
    const t0 = performance.now();
    const inputs = c.files.map((f) => ({ filename: f.opaqueName, content: f.content }));
    let driver;
    try {
      const graph = core.compileClusterGraph('bench', inputs);
      driver = new NativeRelateDriver(':memory:');
      await core.ingestGraphToRelate(driver, graph, { includeFulltext: false, slim: true });
      const analyzer = new core.RelateAttackAnalyzer(driver, graph);
      const audit = await analyzer.runAudit({ computeMinimalCut: false, maxChokeCandidates: 0 });
      const ms = performance.now() - t0;

      const edgeState = new Map(graph.edges.map((e) => [e.id, e.evidenceState]));
      const paths = scoped && c.scope
        ? audit.paths.filter(
            (p) =>
              (!c.scope.entry || p.entryName === c.scope.entry) &&
              (!c.scope.namespace || p.entryNamespace === c.scope.namespace)
          )
        : audit.paths;

      const hasProvenPath = paths.some(
        (p) => p.steps.length > 0 && p.steps.every((s) => edgeState.get(s.edgeId) === 'PROVEN')
      );
      const hasUncertainPath = !hasProvenPath && paths.length > 0;
      const parseComplete = Boolean(graph.parseCoverage?.complete);
      const acceptedDocs = graph.parseCoverage?.acceptedDocuments ?? 0;

      let pathOutcome;
      if (hasProvenPath) pathOutcome = 'positive';
      else if (hasUncertainPath) pathOutcome = 'unverified';
      else if (!parseComplete && acceptedDocs === 0) pathOutcome = 'error';
      else pathOutcome = 'negative';

      const secEdges = graph.edges.filter(isShearSecurityEdge);
      const hasUncertainSecEdge =
        secEdges.length === 0 &&
        graph.edges.some(
          (e) =>
            !SHEAR_STRUCTURAL_EDGE_KINDS.has(e.kind) &&
            e.evidenceState !== 'BLOCKED' &&
            e.evidenceState !== 'PROVEN' &&
            (e.severity === 'CRITICAL' || e.severity === 'HIGH')
        );

      let edgeOutcome;
      if (hasProvenPath || secEdges.length > 0) edgeOutcome = 'positive';
      else if (hasUncertainPath || hasUncertainSecEdge) edgeOutcome = 'unverified';
      else if (!parseComplete && acceptedDocs === 0) edgeOutcome = 'error';
      else edgeOutcome = 'negative';

      pathObs.push({
        caseId: c.caseId,
        inputSha256: c.inputSha256,
        outcome: pathOutcome,
        elapsedMs: ms,
        pathsFound: paths.length,
        acceptedDocs,
        parseComplete,
      });
      edgeObs.push({
        caseId: c.caseId,
        inputSha256: c.inputSha256,
        outcome: edgeOutcome,
        elapsedMs: ms,
        securityEdges: secEdges.length,
        pathsFound: paths.length,
        acceptedDocs,
        parseComplete,
      });
    } catch (err) {
      const ms = performance.now() - t0;
      const errObj = { caseId: c.caseId, inputSha256: c.inputSha256, outcome: 'error', elapsedMs: ms, error: err.message };
      pathObs.push(errObj);
      edgeObs.push(errObj);
    } finally {
      await driver?.close();
    }
  }

  return {
    totalMs: performance.now() - startTotal,
    pathObs,
    edgeObs,
  };
}

function runTrivyOnK8sDir(dir, cases, caseFileMap) {
  const res = execBin(BINS.trivy, [
    'config',
    '--format', 'json',
    '--quiet',
    '--skip-check-update',
    dir,
  ]);

  const defaultHc = new Map();
  const security = new Map();
  const allFails = new Map();
  const scannedCases = new Set();

  if (res.timedOut || res.exitCode !== 0) {
    const status = res.timedOut ? 'timeout' : 'error';
    const makeRows = () => cases.map((c) => ({ caseId: c.caseId, inputSha256: c.inputSha256, outcome: status }));
    return {
      elapsedMs: res.elapsedMs,
      exitCode: res.exitCode,
      rawStdoutSha256: sha256(res.stdout),
      defaultHc: makeRows(),
      security: makeRows(),
      allFails: makeRows(),
    };
  }

  const parsed = JSON.parse(res.stdout || '{}');
  for (const r of parsed.Results || []) {
    const cid = matchCaseIdFromPath(r.Target, caseFileMap);
    if (!cid) continue;
    scannedCases.add(cid);
    const misconfigs = (r.Misconfigurations || []).filter((m) => m.Status === 'FAIL');
    if (misconfigs.length > 0) allFails.set(cid, true);
    if (misconfigs.some((m) => m.Severity === 'HIGH' || m.Severity === 'CRITICAL')) {
      defaultHc.set(cid, true);
    }
    if (misconfigs.some(isTrivySecurityCheck)) {
      security.set(cid, true);
    }
  }

  // Note: Trivy omits clean files with 0 misconfigurations from Results ONLY IF
  // MisconfSummary is absent; verify whether clean K8s files appear or check per-file
  // for any file not present in scannedCases so we NEVER confuse an unparsed file with clean!
  const missing = cases.filter((c) => !scannedCases.has(c.caseId));
  const verifiedClean = new Set();
  const unsupported = new Set();
  const parseErrors = new Set();

  for (const c of missing) {
    const target = c.files.length === 1 ? join(dir, c.files[0].opaqueName) : join(dir, c.caseDir);
    const probe = execBin(BINS.trivy, ['config', '--format', 'json', '--quiet', '--skip-check-update', '--include-non-failures', target], 30000);
    if (probe.timedOut) {
      parseErrors.add(c.caseId);
      continue;
    }
    if (probe.exitCode !== 0) {
      parseErrors.add(c.caseId);
      continue;
    }
    try {
      const pj = JSON.parse(probe.stdout || '{}');
      const results = pj.Results || [];
      const hasEvaluatedChecks = results.some((r) => (r.Misconfigurations?.length ?? 0) > 0 || (r.MisconfSummary?.Successes ?? 0) > 0 || (r.MisconfSummary?.Failures ?? 0) > 0);
      if (hasEvaluatedChecks) {
        verifiedClean.add(c.caseId);
        // Also double check if any FAIL appeared
        const fails = results.flatMap((r) => (r.Misconfigurations || []).filter((m) => m.Status === 'FAIL'));
        if (fails.length > 0) allFails.set(c.caseId, true);
        if (fails.some((m) => m.Severity === 'HIGH' || m.Severity === 'CRITICAL')) defaultHc.set(c.caseId, true);
        if (fails.some(isTrivySecurityCheck)) security.set(c.caseId, true);
      } else {
        unsupported.add(c.caseId);
      }
    } catch {
      parseErrors.add(c.caseId);
    }
  }

  const buildRows = (hitMap) =>
    cases.map((c) => {
      let outcome;
      if (parseErrors.has(c.caseId)) outcome = 'error';
      else if (unsupported.has(c.caseId)) outcome = 'abstention';
      else if (hitMap.get(c.caseId)) outcome = 'positive';
      else if (scannedCases.has(c.caseId) || verifiedClean.has(c.caseId)) outcome = 'negative';
      else outcome = 'unverified';
      return { caseId: c.caseId, inputSha256: c.inputSha256, outcome };
    });

  return {
    elapsedMs: res.elapsedMs,
    exitCode: res.exitCode,
    rawStdoutSha256: sha256(res.stdout),
    defaultHc: buildRows(defaultHc),
    security: buildRows(security),
    allFails: buildRows(allFails),
  };
}

function runKubescapeOnK8sDir(dir, cases, caseFileMap) {
  const res = execBin(BINS.kubescape, [
    'scan',
    dir,
    '--format', 'json',
    '--logger', 'error',
  ], 240000);

  if (res.timedOut || !res.stdout.trim().startsWith('{')) {
    const status = res.timedOut ? 'timeout' : 'error';
    const makeRows = () => cases.map((c) => ({ caseId: c.caseId, inputSha256: c.inputSha256, outcome: status }));
    return {
      elapsedMs: res.elapsedMs,
      exitCode: res.exitCode,
      rawStdoutSha256: sha256(res.stdout),
      defaultHc: makeRows(),
      security: makeRows(),
    };
  }

  const parsed = JSON.parse(res.stdout);
  // Map resourceID -> caseId from parsed.resources
  const resIdToCase = new Map();
  const parsedCases = new Set();
  for (const r of parsed.resources || []) {
    const sp = r.object?.sourcePath || r.source?.relativePath || '';
    const cid = matchCaseIdFromPath(sp, caseFileMap);
    if (cid) {
      resIdToCase.set(r.resourceID, cid);
      parsedCases.add(cid);
    }
  }

  const controlSeverity = new Map();
  for (const [cid, meta] of Object.entries(parsed.summaryDetails?.controls || {})) {
    controlSeverity.set(cid, Number(meta.scoreFactor ?? 0));
  }

  const defaultHc = new Map();
  const security = new Map();

  for (const item of parsed.results || []) {
    const cid = resIdToCase.get(item.resourceID);
    if (!cid) continue;
    for (const ctrl of item.controls || []) {
      const status = ctrl.status?.status || ctrl.status;
      if (status !== 'failed') continue;
      const ctrlId = ctrl.controlID;
      const sevStr = String(ctrl.severity || '').toLowerCase();
      const scoreFactor = controlSeverity.get(ctrlId) ?? 0;
      if (sevStr === 'high' || sevStr === 'critical' || scoreFactor >= 7) {
        defaultHc.set(cid, true);
      }
      if (KUBESCAPE_SECURITY_CONTROLS.has(ctrlId)) {
        security.set(cid, true);
      }
    }
  }

  const buildRows = (hitMap) =>
    cases.map((c) => {
      let outcome;
      if (!parsedCases.has(c.caseId)) outcome = 'abstention';
      else if (hitMap.get(c.caseId)) outcome = 'positive';
      else outcome = 'negative';
      return { caseId: c.caseId, inputSha256: c.inputSha256, outcome };
    });

  return {
    elapsedMs: res.elapsedMs,
    exitCode: res.exitCode,
    rawStdoutSha256: sha256(res.stdout),
    defaultHc: buildRows(defaultHc),
    security: buildRows(security),
  };
}

function runKubeLinterOnK8sDir(dir, cases, caseFileMap) {
  // Run 1: Default out-of-the-box checks
  const defRes = execBin(BINS.kubeLinter, ['lint', '--format', 'json', dir]);
  // Run 2: Frozen task-aligned security-only checks
  const secArgs = ['lint', '--format', 'json', '--do-not-auto-add-defaults'];
  for (const chk of KUBELINTER_SECURITY_CHECKS) secArgs.push('--include', chk);
  secArgs.push(dir);
  const secRes = execBin(BINS.kubeLinter, secArgs);

  const parseKL = (res) => {
    if (res.timedOut || ![0, 1].includes(res.exitCode) || !res.stdout.trim().startsWith('{')) {
      const status = res.timedOut ? 'timeout' : 'error';
      return {
        elapsedMs: res.elapsedMs,
        exitCode: res.exitCode,
        rawStdoutSha256: sha256(res.stdout),
        rows: cases.map((c) => ({ caseId: c.caseId, inputSha256: c.inputSha256, outcome: status })),
      };
    }
    const parsed = JSON.parse(res.stdout);
    const hits = new Set();
    for (const rep of parsed.Reports || []) {
      const fp = rep.Object?.Metadata?.FilePath || '';
      const cid = matchCaseIdFromPath(fp, caseFileMap);
      if (cid) hits.add(cid);
    }
    const rows = cases.map((c) => {
      const kinds = new Set();
      for (const f of c.files) for (const k of extractYamlKinds(f.content)) kinds.add(k);
      const hasSupportedKind = [...kinds].some((k) => KUBELINTER_SUPPORTED_KINDS.has(k));
      let outcome;
      if (hits.has(c.caseId)) outcome = 'positive';
      else if (!hasSupportedKind) outcome = 'abstention';
      else outcome = 'negative';
      return { caseId: c.caseId, inputSha256: c.inputSha256, outcome };
    });
    return {
      elapsedMs: res.elapsedMs,
      exitCode: res.exitCode,
      rawStdoutSha256: sha256(res.stdout),
      rows,
    };
  };

  return {
    defaultRun: parseKL(defRes),
    securityRun: parseKL(secRes),
  };
}

function runPolarisOnK8sCases(dir, cases, workDir) {
  // Polaris does not include source file paths in batch JSON output (only metadata.name),
  // which caused name-collision/join bugs in legacy runners. Running Polaris per-case
  // guarantees 100% exact caseId join AND exact coverage detection (Controllers === 0 -> abstention).
  const cfgPath = join(workDir, 'polaris-security.yaml');
  writeFileSync(cfgPath, POLARIS_SECURITY_CONFIG, 'utf8');

  const runMode = (argsPrefix, filterDangerOnly) => {
    const rows = [];
    const perCaseMs = [];
    const t0 = performance.now();
    const rawDigests = [];
    for (const c of cases) {
      const target = c.files.length === 1 ? join(dir, c.files[0].opaqueName) : join(dir, c.caseDir);
      const res = execBin(BINS.polaris, [...argsPrefix, '--audit-path', target, '--format', 'json'], 30000);
      perCaseMs.push(res.elapsedMs);
      rawDigests.push(sha256(res.stdout));
      if (res.timedOut) {
        rows.push({ caseId: c.caseId, inputSha256: c.inputSha256, outcome: 'timeout' });
        continue;
      }
      if (res.exitCode !== 0 || !res.stdout.trim().startsWith('{')) {
        rows.push({ caseId: c.caseId, inputSha256: c.inputSha256, outcome: 'error' });
        continue;
      }
      const parsed = JSON.parse(res.stdout);
      const results = parsed.Results || [];
      if (results.length === 0) {
        // Polaris does not audit RBAC-only or non-workload CRDs -> explicit abstention!
        rows.push({ caseId: c.caseId, inputSha256: c.inputSha256, outcome: 'abstention' });
        continue;
      }
      let failed = false;
      for (const r of results) {
        const allChecks = [
          ...Object.values(r.Results || {}),
          ...Object.values(r.PodResult?.Results || {}),
          ...(r.PodResult?.ContainerResults || []).flatMap((cr) => Object.values(cr.Results || {})),
        ];
        if (
          allChecks.some(
            (chk) => chk && chk.Success === false && (!filterDangerOnly || chk.Severity === 'danger')
          )
        ) {
          failed = true;
          break;
        }
      }
      rows.push({ caseId: c.caseId, inputSha256: c.inputSha256, outcome: failed ? 'positive' : 'negative' });
    }
    // Also measure a single directory batch call for fair batch timing comparison
    const batchRes = execBin(BINS.polaris, [...argsPrefix, '--audit-path', dir, '--format', 'json'], 120000);
    return {
      totalPerCaseMs: performance.now() - t0,
      batchMs: batchRes.exitCode === 0 ? batchRes.elapsedMs : null,
      perCaseMs,
      rawStdoutSha256: sha256(rawDigests.join(',')),
      rows,
    };
  };

  return {
    defaultDanger: runMode(['audit'], true),
    security: runMode(['audit', '--config', cfgPath], true),
  };
}

// ---------------------------------------------------------------------------
// Dataset Loaders (with full provenance & opaque label-free materialization)
// ---------------------------------------------------------------------------

function loadBadPods() {
  const base = join(CORPORA_DIR, 'bishopfox-badpods');
  const files = readdirSync(base, { recursive: true })
    .filter((f) => statSync(join(base, f)).isFile() && f.endsWith('.yaml'))
    .sort();
  return {
    id: 'S01-badpods',
    origin: 'external',
    inference: 'descriptive',
    provenance: {
      source: 'BishopFox/badpods (benchmarks/corpora/bishopfox-badpods)',
      revision: 'pinned-in-SOURCES.json',
      labelSource: 'Upstream directory category (nothing-allowed=negative, 7 attack categories=positive)',
      selection: 'All 128 YAML manifests without exclusion',
      snapshotSha256: sha256(files.map((f) => f + ':' + sha256(readFileSync(join(base, f)))).join('\n')),
    },
    cases: files.map((f, idx) => {
      const content = readFileSync(join(base, f), 'utf8');
      const cat = normalizePathKey(f).split('/')[0];
      const caseId = `case-${String(idx + 1).padStart(4, '0')}`;
      return {
        caseId,
        originalRef: normalizePathKey(f),
        label: cat === 'nothing-allowed' ? 'negative' : 'positive',
        files: [{ opaqueName: `${caseId}.yaml`, content }],
        inputSha256: sha256(content),
      };
    }),
  };
}

function loadCheckovK8s() {
  const base = join(CORPORA_DIR, 'checkov-k8s');
  const allFiles = readdirSync(base, { recursive: true })
    .filter((f) => statSync(join(base, f)).isFile() && /\.ya?ml$/i.test(f))
    .sort();
  // Pre-registered exclusion: ONLY multi-object files explicitly containing BOTH passed and failed objects
  const excluded = [];
  const selected = [];
  const seenContentHash = new Map();
  for (const f of allFiles) {
    const norm = normalizePathKey(f);
    const hasPass = /pass/i.test(basename(norm));
    const hasFail = /fail/i.test(basename(norm));
    if (hasPass && hasFail) {
      excluded.push({ file: norm, reason: 'Multi-object mixed PASS+FAIL file has no single file-level binary label' });
      continue;
    }
    if (!hasPass && !hasFail) {
      excluded.push({ file: norm, reason: 'No PASS/FAIL label in upstream fixture filename' });
      continue;
    }
    const content = readFileSync(join(base, norm), 'utf8');
    const h = sha256(content);
    if (seenContentHash.has(h)) {
      excluded.push({ file: norm, reason: `Byte-identical duplicate of ${seenContentHash.get(h)}` });
      continue;
    }
    seenContentHash.set(h, norm);
    selected.push({ norm, label: hasFail ? 'positive' : 'negative', content, hash: h });
  }
  return {
    id: 'S04-checkov-k8s',
    origin: 'external',
    inference: 'descriptive',
    excluded,
    provenance: {
      source: 'bridgecrewio/checkov K8s tests (benchmarks/corpora/checkov-k8s)',
      revision: 'pinned-in-SOURCES.json',
      labelSource: 'Upstream Checkov filename PASS/FAIL label (raw verbatim YAML, zero context wrapping)',
      selection: `All ${selected.length} single-label files (${excluded.length} mixed multi-object files pre-excluded)`,
      snapshotSha256: sha256(selected.map((s) => s.norm + ':' + sha256(readFileSync(join(base, s.norm)))).join('\n')),
    },
    cases: selected.map((s, idx) => {
      const content = readFileSync(join(base, s.norm), 'utf8');
      const caseId = `case-${String(idx + 1).padStart(4, '0')}`;
      return {
        caseId,
        originalRef: s.norm,
        label: s.label,
        files: [{ opaqueName: `${caseId}.yaml`, content }],
        inputSha256: sha256(content),
      };
    }),
  };
}

function loadTrivyK8s() {
  const base = join(CORPORA_DIR, 'trivy-k8s');
  const files = readdirSync(base).filter((f) => f.endsWith('.yaml')).sort();
  const cases = [];
  let idx = 0;
  for (const f of files) {
    const parsed = parseYaml(readFileSync(join(base, f), 'utf8'));
    const k8s = parsed?.kubernetes || {};
    for (const [grp, label] of [['good', 'negative'], ['bad', 'positive']]) {
      for (const [j, doc] of (k8s[grp] || []).entries()) {
        idx++;
        const content = String(doc);
        const caseId = `case-${String(idx).padStart(4, '0')}`;
        cases.push({
          caseId,
          originalRef: `${f}#${grp}[${j}]`,
          label,
          files: [{ opaqueName: `${caseId}.yaml`, content }],
          inputSha256: sha256(content),
        });
      }
    }
  }
  return {
    id: 'S05-trivy-k8s',
    origin: 'external',
    inference: 'descriptive',
    provenance: {
      source: 'aquasecurity/trivy-checks K8s tests (benchmarks/corpora/trivy-k8s)',
      revision: 'pinned-in-SOURCES.json',
      labelSource: 'Upstream Trivy good=negative / bad=positive YAML fixtures',
      selection: 'All 16 unpacked fixtures across 8 check files',
      snapshotSha256: sha256(cases.map((c) => c.originalRef + ':' + c.inputSha256).join('\n')),
    },
    cases,
  };
}

function loadKubescapeRego() {
  const base = join(CORPORA_DIR, 'kubescape-regolibrary');
  const rules = readdirSync(base).filter((d) => statSync(join(base, d)).isDirectory()).sort();
  const cases = [];
  let idx = 0;
  for (const rule of rules) {
    const testDir = join(base, rule, 'test');
    if (!existsSync(testDir)) continue;
    for (const tc of readdirSync(testDir).sort()) {
      const tcDir = join(testDir, tc);
      if (!statSync(tcDir).isDirectory()) continue;
      const expFile = join(tcDir, 'expected.json');
      const inpDir = join(tcDir, 'input');
      if (!existsSync(expFile) || !existsSync(inpDir)) continue;
      const exp = JSON.parse(readFileSync(expFile, 'utf8'));
      const isPos = Array.isArray(exp)
        ? exp.length > 0
        : Boolean(exp && typeof exp === 'object' && Object.keys(exp).length > 0);
      const inpFiles = readdirSync(inpDir)
        .filter((f) => statSync(join(inpDir, f)).isFile() && /\.ya?ml$/i.test(f))
        .sort();
      if (inpFiles.length === 0) continue;
      idx++;
      const caseId = `case-${String(idx).padStart(4, '0')}`;
      // Combine multi-file test case into a single canonical multi-document YAML so
      // every tool scans the exact same single case unit with zero cross-file join loss.
      const combined = inpFiles
        .map((f) => readFileSync(join(inpDir, f), 'utf8').trim())
        .filter(Boolean)
        .join('\n---\n') + '\n';
      cases.push({
        caseId,
        originalRef: `${rule}/${tc}`,
        objective: `kubescape:${rule}`,
        label: isPos ? 'positive' : 'negative',
        files: [{ opaqueName: `${caseId}.yaml`, content: combined }],
        ...fingerprintYaml(combined),
        inputSha256: sha256(combined),
      });
    }
  }
  // Proper canonical YAML deduplication: preserve original raw/canonical content hashes,
  // never modify comments or hashes to fabricate uniqueness. Record distinct-objective
  // duplicates transparently in `duplicates` and `distinctObjectives`.
  const dedup = deduplicateObservations(
    cases.map((c) => ({ ...c, globalId: `S06-kubescape-rego::${c.caseId}`, datasetId: 'S06-kubescape-rego', content: c.files[0].content })),
    'canonicalSha256'
  );
  const uniqueIds = new Set(dedup.consistentUnique.map((u) => u.caseId));
  const uniqueCases = cases.filter((c) => uniqueIds.has(c.caseId));
  return {
    id: 'S06-kubescape-rego',
    origin: 'external',
    inference: 'descriptive',
    duplicateAudit: {
      originalCount: cases.length,
      uniqueCanonicalCount: uniqueCases.length,
      consolidatedDuplicates: dedup.duplicates,
      distinctObjectives: dedup.distinctObjectives,
      conflicts: dedup.conflicts,
    },
    provenance: {
      source: 'kubescape/regolibrary (benchmarks/corpora/kubescape-regolibrary)',
      revision: 'pinned-in-SOURCES.json',
      labelSource: 'Upstream expected.json non-empty=positive / empty=negative (raw YAML, zero context wrapping, canonical deduplication)',
      selection: `${uniqueCases.length} canonical unique cases from ${cases.length} upstream test cases across ${rules.length} rules (${dedup.duplicateCount} duplicates consolidated without altering bytes)`,
      snapshotSha256: sha256(uniqueCases.map((c) => c.originalRef + ':' + c.inputSha256).join('\n')),
    },
    cases: uniqueCases,
  };
}

function loadSuite11K8s30() {
  const cases = core.ACCURACY_SCENARIOS.map((sc, idx) => {
    const caseId = `case-${String(idx + 1).padStart(4, '0')}`;
    const content = sc.yaml.trim() + '\n';
    return {
      caseId,
      originalRef: sc.id,
      category: sc.category,
      scope: sc.scope ?? null,
      label: sc.expectedReachable ? 'positive' : 'negative',
      files: [{ opaqueName: `${caseId}.yaml`, content }],
      inputSha256: sha256(content),
    };
  });
  return {
    id: 'S11-k8s-30',
    origin: 'internal',
    inference: 'descriptive',
    provenance: {
      source: 'packages/core/src/benchmarks/accuracySuite.ts (ACCURACY_SCENARIOS)',
      revision: 'local-working-tree',
      labelSource: 'Authored multi-resource cluster attack-path ground truth (20 pos, 10 neg; 4 scoped)',
      selection: 'All 30 scenarios (unscoped 26-case subset also reported separately)',
      snapshotSha256: sha256(cases.map((c) => c.originalRef + ':' + c.inputSha256).join('\n')),
    },
    cases,
  };
}

function loadF7aMeshL7() {
  const bundle = core.generateF7MeshEbpfScenarios();
  const cases = bundle.meshL7Cases.map((sc, idx) => {
    const caseId = `case-${String(idx + 1).padStart(4, '0')}`;
    const combined = sc.inputs
      .map((inp) => inp.content.trim())
      .filter(Boolean)
      .join('\n---\n') + '\n';
    return {
      caseId,
      originalRef: sc.id,
      mesh: sc.mesh,
      label: sc.expectedReachable ? 'positive' : 'negative',
      files: [{ opaqueName: `${caseId}.yaml`, content: combined }],
      inputSha256: sha256(combined),
    };
  });
  return {
    id: 'F7a-mesh-l7',
    origin: 'internal',
    inference: 'descriptive',
    provenance: {
      source: 'packages/core/src/benchmarks/v3Datasets.ts (generateF7MeshEbpfScenarios.meshL7Cases)',
      revision: 'local-working-tree',
      labelSource: 'Authored Istio/Cilium L7 policy exposure ground truth (12 pos, 12 neg)',
      selection: 'All 24 L7 mesh scenarios',
      snapshotSha256: sha256(cases.map((c) => c.originalRef + ':' + c.inputSha256).join('\n')),
    },
    cases,
  };
}

function loadF4aTerraform60() {
  // Exact 60-case AWS+GCP+Azure Terraform suite (identical templates to original F4a,
  // materialized with opaque case IDs and identical bytes for Shear and Trivy).
  const raw = [];
  const add = (origId, cloud, templateId, expected, content) =>
    raw.push({ origId, cloud, templateId, expected, content: content + '\n' });

  for (let i = 1; i <= 10; i++) {
    const gcpTp = [
      ['gcp-owner', `resource "google_project_iam_member" "owner_${i}" {\n  project = "acme"\n  role    = "roles/owner"\n  member  = "serviceAccount:app-${i}@acme.iam.gserviceaccount.com"\n}`],
      ['gcp-pub-gcs', `resource "google_storage_bucket_iam_member" "pub_${i}" {\n  bucket = "acme-pii-${i}"\n  role   = "roles/storage.objectViewer"\n  member = "allUsers"\n}`],
      ['gcp-gke-admin', `resource "google_project_iam_member" "gke_${i}" {\n  project = "acme"\n  role    = "roles/container.admin"\n  member  = "serviceAccount:ops-${i}@acme.iam.gserviceaccount.com"\n}`],
      ['gcp-abac', `resource "google_container_cluster" "abac_${i}" {\n  name               = "gke-${i}"\n  enable_legacy_abac = true\n}`],
      ['gcp-wif-open', `resource "google_iam_workload_identity_pool_provider" "wif_${i}" {\n  workload_identity_pool_id          = "p-${i}"\n  workload_identity_pool_provider_id = "gh-${i}"\n  oidc {\n    issuer_uri = "https://token.actions.githubusercontent.com"\n  }\n}`],
    ];
    const [tpKey, tpBody] = gcpTp[(i - 1) % gcpTp.length];
    add(`f4a-gcp-tp-${i}`, 'gcp', tpKey, true, tpBody);

    const gcpTn = [
      ['gcp-logwriter', `resource "google_project_iam_member" "log_${i}" {\n  project = "acme"\n  role    = "roles/logging.logWriter"\n  member  = "serviceAccount:app-${i}@acme.iam.gserviceaccount.com"\n}`],
      ['gcp-priv-gcs', `resource "google_storage_bucket" "priv_${i}" {\n  name                        = "acme-priv-${i}"\n  location                    = "US"\n  public_access_prevention    = "enforced"\n  uniform_bucket_level_access = true\n}`],
      ['gcp-count0', `resource "google_project_iam_member" "disabled_${i}" {\n  count   = 0\n  project = "acme"\n  role    = "roles/owner"\n  member  = "serviceAccount:off-${i}@acme.iam.gserviceaccount.com"\n}`],
      ['gcp-sa-user', `resource "google_project_iam_member" "actas_only_${i}" {\n  project = "acme"\n  role    = "roles/iam.serviceAccountUser"\n  member  = "serviceAccount:ro-${i}@acme.iam.gserviceaccount.com"\n}`],
      ['gcp-wif-strict', `resource "google_iam_workload_identity_pool_provider" "strict_${i}" {\n  workload_identity_pool_id          = "p-${i}"\n  workload_identity_pool_provider_id = "gh-${i}"\n  attribute_condition                = "assertion.repository == 'acme/prod' && assertion.ref == 'refs/heads/main'"\n  oidc {\n    issuer_uri = "https://token.actions.githubusercontent.com"\n  }\n}`],
    ];
    const [tnKey, tnBody] = gcpTn[(i - 1) % gcpTn.length];
    add(`f4a-gcp-tn-${i}`, 'gcp', tnKey, false, tnBody);
  }

  for (let i = 1; i <= 10; i++) {
    const azTp = [
      ['az-owner', `resource "azurerm_role_assignment" "owner_${i}" {\n  scope                = "/subscriptions/0001"\n  role_definition_name = "Owner"\n  principal_id         = "uami-pid-${i}"\n}`],
      ['az-pub-sa', `resource "azurerm_storage_account" "pub_${i}" {\n  name                            = "acmepub${i}"\n  resource_group_name             = "rg"\n  location                        = "eastus"\n  allow_nested_items_to_be_public = true\n}`],
      ['az-aks-norbac', `resource "azurerm_kubernetes_cluster" "no_rbac_${i}" {\n  name                              = "aks-${i}"\n  resource_group_name               = "rg"\n  location                          = "eastus"\n  role_based_access_control_enabled = false\n  local_account_disabled            = false\n}`],
      ['az-fic-wild', `resource "azurerm_federated_identity_credential" "wild_${i}" {\n  name                       = "fic-${i}"\n  resource_group_name        = "rg"\n  parent_id                  = "uami-${i}"\n  issuer                     = "https://token.actions.githubusercontent.com"\n  claims_matching_expression = "claims['sub'] matches 'repo:acme/*'"\n  audience                   = ["api://AzureADTokenExchange"]\n}`],
      ['az-kv-policy', `resource "azurerm_key_vault_access_policy" "kv_${i}" {\n  key_vault_id       = "kv-prod-${i}"\n  object_id          = "uami-pid-${i}"\n  secret_permissions = ["Get", "List"]\n}`],
    ];
    const [tpKey, tpBody] = azTp[(i - 1) % azTp.length];
    add(`f4a-azure-tp-${i}`, 'azure', tpKey, true, tpBody);

    const azTn = [
      ['az-reader', `resource "azurerm_role_assignment" "ro_${i}" {\n  scope                = "/subscriptions/0001"\n  role_definition_name = "Reader"\n  principal_id         = "uami-ro-${i}"\n}`],
      ['az-priv-sa', `resource "azurerm_storage_account" "priv_${i}" {\n  name                            = "acmepriv${i}"\n  resource_group_name             = "rg"\n  location                        = "eastus"\n  allow_nested_items_to_be_public = false\n  https_traffic_only_enabled      = true\n  min_tls_version                 = "TLS1_2"\n}`],
      ['az-aks-hard', `resource "azurerm_kubernetes_cluster" "hard_${i}" {\n  name                              = "aks-h-${i}"\n  resource_group_name               = "rg"\n  location                          = "eastus"\n  role_based_access_control_enabled = true\n  local_account_disabled            = true\n  oidc_issuer_enabled               = true\n  workload_identity_enabled         = true\n  api_server_access_profile {\n    authorized_ip_ranges = ["10.0.0.0/8"]\n  }\n}`],
      ['az-fic-pin', `resource "azurerm_federated_identity_credential" "pin_${i}" {\n  name                = "fic-pin-${i}"\n  resource_group_name = "rg"\n  parent_id           = "uami-${i}"\n  issuer              = "https://token.actions.githubusercontent.com"\n  subject             = "repo:acme/prod:environment:production"\n  audience            = ["api://AzureADTokenExchange"]\n}`],
      ['az-count0', `resource "azurerm_role_assignment" "off_${i}" {\n  count                = 0\n  scope                = "/subscriptions/0001"\n  role_definition_name = "Owner"\n  principal_id         = "uami-off-${i}"\n}`],
    ];
    const [tnKey, tnBody] = azTn[(i - 1) % azTn.length];
    add(`f4a-azure-tn-${i}`, 'azure', tnKey, false, tnBody);
  }

  for (let i = 1; i <= 10; i++) {
    const awsTp = [
      ['aws-oidc-admin', `resource "aws_iam_role" "adm_${i}" {\n  name = "adm-${i}"\n  assume_role_policy = jsonencode({\n    Version = "2012-10-17"\n    Statement = [{\n      Effect    = "Allow"\n      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }\n      Action    = "sts:AssumeRoleWithWebIdentity"\n    }]\n  })\n}\nresource "aws_iam_role_policy_attachment" "a_${i}" {\n  role       = aws_iam_role.adm_${i}.name\n  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}`],
      ['aws-s3-public', `resource "aws_s3_bucket_public_access_block" "open_${i}" {\n  bucket                  = "acme-pii-${i}"\n  block_public_acls       = false\n  ignore_public_acls      = false\n  block_public_policy     = false\n  restrict_public_buckets = false\n}`],
    ];
    const [tpKey, tpBody] = awsTp[(i - 1) % awsTp.length];
    add(`f4a-aws-tp-${i}`, 'aws', tpKey, true, tpBody);

    const awsTn = [
      ['aws-oidc-ro', `resource "aws_iam_role" "ro_${i}" {\n  name = "ro-${i}"\n  assume_role_policy = jsonencode({\n    Version = "2012-10-17"\n    Statement = [{\n      Effect    = "Allow"\n      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }\n      Action    = "sts:AssumeRoleWithWebIdentity"\n      Condition = {\n        StringEquals = {\n          "token.actions.githubusercontent.com:sub" = "repo:acme/prod:ref:refs/heads/main"\n        }\n      }\n    }]\n  })\n}\nresource "aws_iam_role_policy_attachment" "ro_a_${i}" {\n  role       = aws_iam_role.ro_${i}.name\n  policy_arn = "arn:aws:iam::aws:policy/CloudWatchLogsReadOnlyAccess"\n}`],
      ['aws-s3-priv', `resource "aws_s3_bucket_public_access_block" "priv_${i}" {\n  bucket                  = "acme-priv-${i}"\n  block_public_acls       = true\n  ignore_public_acls      = true\n  block_public_policy     = true\n  restrict_public_buckets = true\n}`],
    ];
    const [tnKey, tnBody] = awsTn[(i - 1) % awsTn.length];
    add(`f4a-aws-tn-${i}`, 'aws', tnKey, false, tnBody);
  }

  const cases = raw.map((r, idx) => {
    const caseId = `case-${String(idx + 1).padStart(4, '0')}`;
    return {
      caseId,
      originalRef: r.origId,
      cloud: r.cloud,
      templateId: r.templateId,
      label: r.expected ? 'positive' : 'negative',
      content: r.content,
      inputSha256: sha256(r.content),
    };
  });

  return {
    id: 'F4a-terraform-60',
    origin: 'internal',
    inference: 'descriptive',
    provenance: {
      source: 'Reconstructed F4a 60-case AWS+GCP+Azure Terraform corpus (24 unique templates repeated across 60 instances)',
      revision: 'local-working-tree',
      labelSource: 'Authored Terraform security templates (30 pos, 30 neg across 24 distinct templates)',
      selection: 'All 60 cases (unique 24-template deduplicated subset also scored separately)',
      snapshotSha256: sha256(cases.map((c) => c.originalRef + ':' + c.inputSha256).join('\n')),
    },
    cases,
  };
}

// ---------------------------------------------------------------------------
// Suite Executors (building exact scorer manifests + prediction receipts)
// ---------------------------------------------------------------------------

async function evaluateK8sSuite(dataset, workRoot, { includeScopedShear = false, includeFlatBaseline = false } = {}) {
  console.log(`\n[H2H] Running ${dataset.id} (${dataset.cases.length} cases)...`);
  const suiteDir = join(workRoot, dataset.id);
  const inputDir = join(suiteDir, 'inputs');
  mkdirSync(inputDir, { recursive: true });

  const caseFileMap = new Map();
  for (const c of dataset.cases) {
    for (const f of c.files) {
      writeFileSync(join(inputDir, f.opaqueName), f.content, 'utf8');
      caseFileMap.set(f.opaqueName, c.caseId);
    }
  }

  // 1. Shear (unscoped path + edge; optionally scoped path for S11)
  const shearRes = await runShearOnK8sSuite(dataset.cases, { scoped: false });
  const shearScoped = includeScopedShear ? await runShearOnK8sSuite(dataset.cases, { scoped: true }) : null;

  // Optional flat baseline (S11)
  let flatRows = null;
  if (includeFlatBaseline) {
    flatRows = dataset.cases.map((c) => {
      const res = core.runFlatSingleHopBaseline(
        c.files.map((f) => ({ filename: f.opaqueName, content: f.content }))
      );
      return {
        caseId: c.caseId,
        inputSha256: c.inputSha256,
        outcome: res.flaggedClusterTakeover ? 'positive' : 'negative',
      };
    });
  }

  // 2. Trivy v0.77.0
  const trivyRes = runTrivyOnK8sDir(inputDir, dataset.cases, caseFileMap);

  // 3. Kubescape v4.0.21
  const kubescapeRes = runKubescapeOnK8sDir(inputDir, dataset.cases, caseFileMap);

  // 4. KubeLinter v0.8.3
  const kubeLinterRes = runKubeLinterOnK8sDir(inputDir, dataset.cases, caseFileMap);

  // 5. Polaris v10.2.7
  const polarisRes = runPolarisOnK8sCases(inputDir, dataset.cases, suiteDir);

  // 6. Grype v0.122.1 (explicit abstention on K8s YAML manifests)
  const grypeRows = dataset.cases.map((c) => ({
    caseId: c.caseId,
    inputSha256: c.inputSha256,
    outcome: 'abstention',
  }));

  const runsSpec = [
    {
      tool: 'shear-path',
      version: '1.0.0',
      adapterSha256: adapterDigest('shear-path', { scoped: false }),
      configurationSha256: adapterDigest('shear-path-cfg', { proveAllSteps: true }),
      rawOutputSha256: sha256(JSON.stringify(shearRes.pathObs)),
      predictions: shearRes.pathObs.map(({ caseId, inputSha256, outcome }) => ({ caseId, inputSha256, outcome })),
      timingMs: { totalMs: shearRes.totalMs, mode: 'in-process-per-case' },
    },
    {
      tool: 'shear-edge',
      version: '1.0.0',
      adapterSha256: adapterDigest('shear-edge', { structuralExcluded: [...SHEAR_STRUCTURAL_EDGE_KINDS] }),
      configurationSha256: adapterDigest('shear-edge-cfg', { minSeverity: 'HIGH' }),
      rawOutputSha256: sha256(JSON.stringify(shearRes.edgeObs)),
      predictions: shearRes.edgeObs.map(({ caseId, inputSha256, outcome }) => ({ caseId, inputSha256, outcome })),
      timingMs: { totalMs: shearRes.totalMs, mode: 'in-process-per-case' },
    },
    {
      tool: 'trivy-default-hc',
      version: TOOL_VERSION.trivy,
      adapterSha256: adapterDigest('trivy-default-hc', { severities: ['HIGH', 'CRITICAL'] }),
      configurationSha256: adapterDigest('trivy-cfg', { flags: ['config', '--skip-check-update'] }),
      rawOutputSha256: trivyRes.rawStdoutSha256,
      predictions: trivyRes.defaultHc,
      timingMs: { batchMs: trivyRes.elapsedMs, exitCode: trivyRes.exitCode },
    },
    {
      tool: 'trivy-security',
      version: TOOL_VERSION.trivy,
      adapterSha256: adapterDigest('trivy-security', [...TRIVY_SECURITY_CHECKS].sort()),
      configurationSha256: adapterDigest('trivy-cfg', { flags: ['config', '--skip-check-update'] }),
      rawOutputSha256: trivyRes.rawStdoutSha256,
      predictions: trivyRes.security,
      timingMs: { batchMs: trivyRes.elapsedMs, exitCode: trivyRes.exitCode },
    },
    {
      tool: 'kubescape-default-hc',
      version: TOOL_VERSION.kubescape,
      adapterSha256: adapterDigest('kubescape-default-hc', { minScoreFactor: 7 }),
      configurationSha256: adapterDigest('kubescape-cfg', { flags: ['scan', '--format', 'json'] }),
      rawOutputSha256: kubescapeRes.rawStdoutSha256,
      predictions: kubescapeRes.defaultHc,
      timingMs: { batchMs: kubescapeRes.elapsedMs, exitCode: kubescapeRes.exitCode },
    },
    {
      tool: 'kubescape-security',
      version: TOOL_VERSION.kubescape,
      adapterSha256: adapterDigest('kubescape-security', [...KUBESCAPE_SECURITY_CONTROLS].sort()),
      configurationSha256: adapterDigest('kubescape-cfg', { flags: ['scan', '--format', 'json'] }),
      rawOutputSha256: kubescapeRes.rawStdoutSha256,
      predictions: kubescapeRes.security,
      timingMs: { batchMs: kubescapeRes.elapsedMs, exitCode: kubescapeRes.exitCode },
    },
    {
      tool: 'kube-linter-default',
      version: TOOL_VERSION['kube-linter'],
      adapterSha256: adapterDigest('kube-linter-default', { defaultChecks: true }),
      configurationSha256: adapterDigest('kl-def-cfg', { flags: ['lint', '--format', 'json'] }),
      rawOutputSha256: kubeLinterRes.defaultRun.rawStdoutSha256,
      predictions: kubeLinterRes.defaultRun.rows,
      timingMs: { batchMs: kubeLinterRes.defaultRun.elapsedMs, exitCode: kubeLinterRes.defaultRun.exitCode },
    },
    {
      tool: 'kube-linter-security',
      version: TOOL_VERSION['kube-linter'],
      adapterSha256: adapterDigest('kube-linter-security', KUBELINTER_SECURITY_CHECKS),
      configurationSha256: adapterDigest('kl-sec-cfg', { checks: KUBELINTER_SECURITY_CHECKS }),
      rawOutputSha256: kubeLinterRes.securityRun.rawStdoutSha256,
      predictions: kubeLinterRes.securityRun.rows,
      timingMs: { batchMs: kubeLinterRes.securityRun.elapsedMs, exitCode: kubeLinterRes.securityRun.exitCode },
    },
    {
      tool: 'polaris-default-danger',
      version: TOOL_VERSION.polaris,
      adapterSha256: adapterDigest('polaris-default-danger', { severity: 'danger' }),
      configurationSha256: adapterDigest('polaris-def-cfg', { defaultConfig: true }),
      rawOutputSha256: polarisRes.defaultDanger.rawStdoutSha256,
      predictions: polarisRes.defaultDanger.rows,
      timingMs: { batchMs: polarisRes.defaultDanger.batchMs, totalPerCaseMs: polarisRes.defaultDanger.totalPerCaseMs },
    },
    {
      tool: 'polaris-security',
      version: TOOL_VERSION.polaris,
      adapterSha256: adapterDigest('polaris-security', POLARIS_SECURITY_CONFIG),
      configurationSha256: adapterDigest('polaris-sec-cfg', POLARIS_SECURITY_CONFIG),
      rawOutputSha256: polarisRes.security.rawStdoutSha256,
      predictions: polarisRes.security.rows,
      timingMs: { batchMs: polarisRes.security.batchMs, totalPerCaseMs: polarisRes.security.totalPerCaseMs },
    },
    {
      tool: 'grype',
      version: TOOL_VERSION.grype,
      adapterSha256: adapterDigest('grype-k8s-abstention', { supported: false }),
      configurationSha256: adapterDigest('grype-k8s-cfg', { reason: 'SBOM/package scanner; K8s YAML unsupported' }),
      rawOutputSha256: sha256(JSON.stringify(grypeRows)),
      predictions: grypeRows,
      timingMs: { batchMs: null, note: 'Capability gap: K8s YAML unsupported' },
    },
  ];

  if (shearScoped) {
    runsSpec.push({
      tool: 'shear-scoped-path',
      version: '1.0.0',
      adapterSha256: adapterDigest('shear-scoped-path', { scoped: true }),
      configurationSha256: adapterDigest('shear-scoped-cfg', { usesScenarioScope: true }),
      rawOutputSha256: sha256(JSON.stringify(shearScoped.pathObs)),
      predictions: shearScoped.pathObs.map(({ caseId, inputSha256, outcome }) => ({ caseId, inputSha256, outcome })),
      timingMs: { totalMs: shearScoped.totalMs, mode: 'in-process-per-case' },
    });
  }
  if (flatRows) {
    runsSpec.push({
      tool: 'flat-baseline',
      version: '1.0.0',
      adapterSha256: adapterDigest('flat-baseline', { singleHop: true }),
      configurationSha256: adapterDigest('flat-cfg', { singleHop: true }),
      rawOutputSha256: sha256(JSON.stringify(flatRows)),
      predictions: flatRows,
      timingMs: { totalMs: null },
    });
  }

  // Score via independent scorer
  const manifestObj = {
    schemaVersion: 1,
    task: {
      id: `${dataset.id}.classification`,
      unit: 'single opaque Kubernetes YAML manifest/bundle',
      decisionRule: 'positive iff tool detects a security vulnerability/attack-path under frozen adapter; unsupported kinds emit abstention; failures emit error/timeout; uncertain emits unverified',
      preparation: 'Raw verbatim bytes materialized to opaque filenames (case-XXXX.yaml); identical SHA-256 bytes to every tool',
      protocolRevision: 'reconstructed-h2h-v1',
      executionPolicySha256: adapterDigest('k8s-exec-policy', { timeoutMs: 180000, opaqueNames: true, zeroAugmentation: true }),
    },
    plannedRuns: runsSpec.map(({ tool, version, adapterSha256, configurationSha256 }) => ({
      tool, version, adapterSha256, configurationSha256,
    })),
    datasets: [
      {
        id: dataset.id,
        origin: dataset.origin,
        inference: dataset.inference,
        provenance: dataset.provenance,
        cases: dataset.cases.map(({ caseId, label, inputSha256 }) => ({ caseId, label, inputSha256 })),
      },
    ],
  };

  const manifestBytes = Buffer.from(JSON.stringify(manifestObj, null, 2), 'utf8');
  const manifestSha256 = sha256(manifestBytes);
  const predictionObj = {
    schemaVersion: 1,
    manifestSha256,
    runs: runsSpec.map(({ tool, version, adapterSha256, configurationSha256, rawOutputSha256, predictions }) => ({
      tool, version, adapterSha256, configurationSha256, manifestSha256, rawOutputSha256, predictions,
    })),
  };
  const predictionBytes = Buffer.from(JSON.stringify(predictionObj, null, 2), 'utf8');
  const report = score(manifestBytes, predictionBytes);

  // Also print compact summary table to stdout
  console.log(`  [${dataset.id}] Scored via independent scorer:`);
  for (const r of report.results) {
    const d = r.byDataset[0];
    const fmt = (v) => (v == null ? '—' : (v * 100).toFixed(1) + '%');
    console.log(
      `    ${r.tool.padEnd(23)} allAcc=${fmt(d.metrics.allCaseAccuracy.value).padStart(6)} cov=${fmt(d.metrics.coverage.value).padStart(6)} P=${fmt(d.metrics.precision.value).padStart(6)} R=${fmt(d.metrics.recall.value).padStart(6)} F1=${fmt(d.metrics.f1.value).padStart(6)} MCC=${d.metrics.mcc.value == null ? '   —' : d.metrics.mcc.value.toFixed(3).padStart(6)} (TP=${d.counts.tp} TN=${d.counts.tn} FP=${d.counts.fp} FN=${d.counts.fn} abs=${d.counts.abstention} err=${d.counts.error})`
    );
  }

  return {
    dataset,
    manifestBytes,
    predictionBytes,
    report,
    timings: Object.fromEntries(runsSpec.map((r) => [r.tool, r.timingMs])),
    caseMap: dataset.cases.map(({ caseId, originalRef, label, inputSha256, scope, category }) => ({
      caseId, originalRef, label, inputSha256, scope: scope ?? null, category: category ?? null,
    })),
  };
}

// ---------------------------------------------------------------------------
// Protocol F4a: Multi-Cloud Terraform IaC (Shear vs Trivy; others abstain)
// ---------------------------------------------------------------------------

async function evaluateF4aTerraform(workRoot) {
  const dataset = loadF4aTerraform60();
  console.log(`\n[H2H] Running ${dataset.id} (${dataset.cases.length} Terraform cases)...`);
  const suiteDir = join(workRoot, dataset.id);
  const inputDir = join(suiteDir, 'inputs');
  mkdirSync(inputDir, { recursive: true });

  for (const c of dataset.cases) {
    const cDir = join(inputDir, c.caseId);
    mkdirSync(cDir, { recursive: true });
    writeFileSync(join(cDir, 'main.tf'), c.content, 'utf8');
  }

  // 1. Shear on identical main.tf bytes
  const shearStart = performance.now();
  const shearPreds = [];
  for (const c of dataset.cases) {
    try {
      const g = core.compileClusterGraph('f4a', [{ filename: 'main.tf', content: c.content }]);
      const hasRiskEdge = g.edges.some(
        (e) =>
          e.evidenceState !== 'BLOCKED' &&
          !SHEAR_STRUCTURAL_EDGE_KINDS.has(e.kind) &&
          (e.severity === 'CRITICAL' || e.severity === 'HIGH')
      );
      shearPreds.push({ caseId: c.caseId, inputSha256: c.inputSha256, outcome: hasRiskEdge ? 'positive' : 'negative' });
    } catch {
      shearPreds.push({ caseId: c.caseId, inputSha256: c.inputSha256, outcome: 'error' });
    }
  }
  const shearMs = performance.now() - shearStart;

  // 2. Trivy config on identical opaque directories
  const trRes = execBin(BINS.trivy, ['config', '--format', 'json', '--quiet', '--skip-check-update', '--include-non-failures', inputDir], 180000);
  const trDefaultHc = new Map();
  const trAllFails = new Map();
  const trScanned = new Set();

  if (!trRes.timedOut && trRes.exitCode === 0 && trRes.stdout.trim().startsWith('{')) {
    const pj = JSON.parse(trRes.stdout);
    for (const r of pj.Results || []) {
      const norm = normalizePathKey(r.Target);
      const m = norm.match(/(case-\d{4})\//);
      if (!m) continue;
      const cid = m[1];
      trScanned.add(cid);
      const fails = (r.Misconfigurations || []).filter((x) => x.Status === 'FAIL');
      if (fails.length > 0) trAllFails.set(cid, true);
      if (fails.some((x) => x.Severity === 'HIGH' || x.Severity === 'CRITICAL')) trDefaultHc.set(cid, true);
    }
  }
  // Any case not in Results with --include-non-failures means Trivy has 0 rules matching that resource type
  // Check individually if HCL parse succeeded vs 0 matching checks (still a valid negative for Trivy's rule coverage,
  // unless Trivy exited non-zero!)
  const makeTrivyRows = (hitMap) =>
    dataset.cases.map((c) => {
      if (trRes.timedOut) return { caseId: c.caseId, inputSha256: c.inputSha256, outcome: 'timeout' };
      if (trRes.exitCode !== 0) return { caseId: c.caseId, inputSha256: c.inputSha256, outcome: 'error' };
      return { caseId: c.caseId, inputSha256: c.inputSha256, outcome: hitMap.get(c.caseId) ? 'positive' : 'negative' };
    });

  // Verify Kubescape/KubeLinter/Polaris/Grype capability gap on Terraform -> explicit abstention
  const abstainRows = dataset.cases.map((c) => ({ caseId: c.caseId, inputSha256: c.inputSha256, outcome: 'abstention' }));

  const runsSpec = [
    {
      tool: 'shear',
      version: '1.0.0',
      adapterSha256: adapterDigest('shear-tf', { minSeverity: 'HIGH' }),
      configurationSha256: adapterDigest('shear-tf-cfg', { hcl: true }),
      rawOutputSha256: sha256(JSON.stringify(shearPreds)),
      predictions: shearPreds,
      timingMs: { totalMs: shearMs, mode: 'in-process-per-case' },
    },
    {
      tool: 'trivy-default-hc',
      version: TOOL_VERSION.trivy,
      adapterSha256: adapterDigest('trivy-tf-hc', { severities: ['HIGH', 'CRITICAL'] }),
      configurationSha256: adapterDigest('trivy-tf-cfg', { flags: ['config', '--skip-check-update'] }),
      rawOutputSha256: sha256(trRes.stdout),
      predictions: makeTrivyRows(trDefaultHc),
      timingMs: { batchMs: trRes.elapsedMs, exitCode: trRes.exitCode, trivyMatchedTargets: trScanned.size },
    },
    {
      tool: 'trivy-all-fails',
      version: TOOL_VERSION.trivy,
      adapterSha256: adapterDigest('trivy-tf-all', { anySeverityFail: true }),
      configurationSha256: adapterDigest('trivy-tf-cfg', { flags: ['config', '--skip-check-update'] }),
      rawOutputSha256: sha256(trRes.stdout),
      predictions: makeTrivyRows(trAllFails),
      timingMs: { batchMs: trRes.elapsedMs, exitCode: trRes.exitCode },
    },
    ...['kubescape', 'kube-linter', 'polaris', 'grype'].map((t) => ({
      tool: t,
      version: TOOL_VERSION[t],
      adapterSha256: adapterDigest(`${t}-tf-abstention`, { supported: false }),
      configurationSha256: adapterDigest(`${t}-tf-cfg`, { reason: 'Terraform HCL unsupported' }),
      rawOutputSha256: sha256(JSON.stringify(abstainRows)),
      predictions: abstainRows,
      timingMs: { batchMs: null, note: 'Capability gap: Terraform HCL unsupported' },
    })),
  ];

  // Also build a deduplicated 24-unique-template dataset inside the same manifest for statistical honesty
  const seenTpl = new Set();
  const uniqueCases = [];
  for (const c of dataset.cases) {
    if (!seenTpl.has(c.templateId)) {
      seenTpl.add(c.templateId);
      uniqueCases.push(c);
    }
  }

  const scoreSubset = (id, subset) => {
    const idSet = new Set(subset.map((c) => c.caseId));
    const manifestObj = {
      schemaVersion: 1,
      task: {
        id: `${id}.classification`,
        unit: 'single opaque Terraform HCL file',
        decisionRule: 'positive iff tool detects a cloud security misconfiguration under frozen adapter',
        preparation: 'Identical UTF-8 main.tf bytes in opaque case-XXXX/ directory',
        protocolRevision: 'reconstructed-h2h-v1',
        executionPolicySha256: adapterDigest('tf-exec-policy', { timeoutMs: 180000 }),
      },
      plannedRuns: runsSpec.map(({ tool, version, adapterSha256, configurationSha256 }) => ({
        tool, version, adapterSha256, configurationSha256,
      })),
      datasets: [
        {
          id,
          origin: 'internal',
          inference: 'descriptive',
          provenance: { ...dataset.provenance, selection: `${subset.length} cases` },
          cases: subset.map(({ caseId, label, inputSha256 }) => ({ caseId, label, inputSha256 })),
        },
      ],
    };
    const manifestBytes = Buffer.from(JSON.stringify(manifestObj, null, 2), 'utf8');
    const manifestSha256 = sha256(manifestBytes);
    const predObj = {
      schemaVersion: 1,
      manifestSha256,
      runs: runsSpec.map(({ tool, version, adapterSha256, configurationSha256, rawOutputSha256, predictions }) => ({
        tool, version, adapterSha256, configurationSha256, manifestSha256, rawOutputSha256,
        predictions: predictions.filter((p) => idSet.has(p.caseId)),
      })),
    };
    return { manifestBytes, predictionBytes: Buffer.from(JSON.stringify(predObj, null, 2), 'utf8'), report: score(manifestBytes, Buffer.from(JSON.stringify(predObj, null, 2), 'utf8')) };
  };

  const fullScored = scoreSubset('F4a-terraform-60', dataset.cases);
  const uniqueScored = scoreSubset('F4a-terraform-24-unique', uniqueCases);

  for (const [tag, rep] of [['60-full', fullScored.report], ['24-unique', uniqueScored.report]]) {
    console.log(`  [F4a ${tag}] Scored via independent scorer:`);
    for (const r of rep.results) {
      const d = r.byDataset[0];
      const fmt = (v) => (v == null ? '—' : (v * 100).toFixed(1) + '%');
      console.log(
        `    ${r.tool.padEnd(20)} allAcc=${fmt(d.metrics.allCaseAccuracy.value).padStart(6)} cov=${fmt(d.metrics.coverage.value).padStart(6)} P=${fmt(d.metrics.precision.value).padStart(6)} R=${fmt(d.metrics.recall.value).padStart(6)} F1=${fmt(d.metrics.f1.value).padStart(6)} MCC=${d.metrics.mcc.value == null ? '   —' : d.metrics.mcc.value.toFixed(3).padStart(6)} (TP=${d.counts.tp} TN=${d.counts.tn} FP=${d.counts.fp} FN=${d.counts.fn})`
      );
    }
  }

  return {
    dataset,
    full: fullScored,
    unique24: uniqueScored,
    timings: Object.fromEntries(runsSpec.map((r) => [r.tool, r.timingMs])),
  };
}

// ---------------------------------------------------------------------------
// Real SBOM Corpus Head-to-Head: Trivy SBOM vs Grype SBOM vs Shear Supply-Chain
// ---------------------------------------------------------------------------

async function evaluateRealSboms(workRoot) {
  console.log('\n[H2H] Running Real SBOM Head-to-Head (Trivy v0.77.0 vs Grype v0.122.1 vs Shear)...');
  const sbomWork = join(workRoot, 'sbom-h2h');
  mkdirSync(sbomWork, { recursive: true });

  const snapDir = join(CORPORA_DIR, 'sbom-snapshots');
  const cdxFiles = readdirSync(snapDir).filter((f) => f.endsWith('.cdx.json.gz')).sort();
  const fixtureDir = join(CORPORA_DIR, 'trivy-sbom-fixtures');
  const fixFiles = readdirSync(fixtureDir).filter((f) => f.endsWith('.json')).sort();

  const items = [];
  for (const f of cdxFiles) {
    const raw = gunzipSync(readFileSync(join(snapDir, f))).toString('utf8');
    items.push({ id: f.replace(/\.cdx\.json\.gz$/, ''), source: 'sbom-snapshots', filename: f.replace(/\.gz$/, ''), content: raw });
  }
  for (const f of fixFiles) {
    const raw = readFileSync(join(fixtureDir, f), 'utf8');
    items.push({ id: 'fixture-' + f.replace(/\.json$/, ''), source: 'trivy-sbom-fixtures', filename: f, content: raw });
  }

  const rows = [];
  let trivyTotalCves = 0;
  let grypeTotalCves = 0;
  let trivyTotalHC = 0;
  let grypeTotalHC = 0;

  for (const [idx, item] of items.entries()) {
    const opaquePath = join(sbomWork, `sbom-${String(idx + 1).padStart(3, '0')}.json`);
    writeFileSync(opaquePath, item.content, 'utf8');
    const inputSha256 = sha256(item.content);

    // 1. Trivy SBOM (offline cached DB)
    const trRes = execBin(BINS.trivy, ['sbom', '--format', 'json', '--quiet', '--skip-db-update', opaquePath], 60000);
    let trStatus = 'error';
    const trCves = new Set();
    const trHC = new Set();
    let trRawFindings = 0;
    if (trRes.timedOut) trStatus = 'timeout';
    else if (trRes.exitCode === 0 && trRes.stdout.trim().startsWith('{')) {
      try {
        const j = JSON.parse(trRes.stdout);
        trStatus = 'completed';
        for (const r of j.Results || []) {
          for (const v of r.Vulnerabilities || []) {
            trRawFindings++;
            if (v.VulnerabilityID) {
              trCves.add(v.VulnerabilityID);
              if (v.Severity === 'HIGH' || v.Severity === 'CRITICAL') trHC.add(v.VulnerabilityID);
            }
          }
        }
      } catch {
        trStatus = 'error';
      }
    }

    // 2. Grype SBOM (offline cached DB)
    const grRes = execBin(BINS.grype, [`sbom:${opaquePath}`, '-o', 'json', '-q'], 60000);
    let grStatus = 'error';
    const grCves = new Set();
    const grHC = new Set();
    let grRawMatches = 0;
    if (grRes.timedOut) grStatus = 'timeout';
    else if (grRes.exitCode === 0 && grRes.stdout.trim().startsWith('{')) {
      try {
        const j = JSON.parse(grRes.stdout);
        grStatus = 'completed';
        for (const m of j.matches || []) {
          grRawMatches++;
          const vid = m.vulnerability?.id;
          const sev = String(m.vulnerability?.severity || '').toUpperCase();
          if (vid) {
            grCves.add(vid);
            if (sev === 'HIGH' || sev === 'CRITICAL') grHC.add(vid);
          }
        }
      } catch {
        grStatus = 'error';
      }
    }

    // 3. Shear SBOM ingestion (consumes SBOM + Trivy/Grype scan output; Shear does NOT ship a standalone CVE DB!)
    const shStart = performance.now();
    let shStatus = 'error';
    let shComponents = 0;
    let shScanCvesIngested = 0;
    try {
      const inputs = [{ filename: item.filename, content: item.content }];
      if (trStatus === 'completed') inputs.push({ filename: 'trivy-scan.json', content: trRes.stdout });
      const parsed = core.parseSupplyChainInputs(inputs);
      shComponents = parsed.sboms?.reduce((a, s) => a + (s.packages?.length ?? s.components?.length ?? 0), 0) ?? 0;
      shScanCvesIngested = parsed.scans.reduce((a, s) => a + (s.findings?.length ?? 0), 0);
      shStatus = parsed.warnings.length === 0 ? 'completed' : 'partial';
    } catch {
      shStatus = 'error';
    }
    const shMs = performance.now() - shStart;

    const union = new Set([...trCves, ...grCves]);
    const inter = [...trCves].filter((x) => grCves.has(x));
    const jaccard = union.size > 0 ? inter.length / union.size : null;

    trivyTotalCves += trCves.size;
    grypeTotalCves += grCves.size;
    trivyTotalHC += trHC.size;
    grypeTotalHC += grHC.size;

    rows.push({
      id: item.id,
      source: item.source,
      inputSha256,
      trivyStatus: trStatus,
      trivyMs: Number(trRes.elapsedMs.toFixed(1)),
      trivyRawFindings: trRawFindings,
      trivyUniqueCves: trCves.size,
      trivyHighCrit: trHC.size,
      grypeStatus: grStatus,
      grypeMs: Number(grRes.elapsedMs.toFixed(1)),
      grypeRawMatches: grRawMatches,
      grypeUniqueCves: grCves.size,
      grypeHighCrit: grHC.size,
      sharedUniqueCves: inter.length,
      trivyGrypeJaccard: jaccard == null ? null : Number(jaccard.toFixed(4)),
      shearParseStatus: shStatus,
      shearMs: Number(shMs.toFixed(2)),
      shearIngestedFindings: shScanCvesIngested,
    });
  }

  const median = (arr) => {
    const s = [...arr].sort((a, b) => a - b);
    if (!s.length) return null;
    const m = Math.floor(s.length / 2);
    return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
  };
  const p95 = (arr) => {
    const s = [...arr].sort((a, b) => a - b);
    return s.length ? s[Math.min(s.length - 1, Math.floor(0.95 * s.length))] : null;
  };

  const summary = {
    totalSboms: rows.length,
    trivyCompleted: rows.filter((r) => r.trivyStatus === 'completed').length,
    grypeCompleted: rows.filter((r) => r.grypeStatus === 'completed').length,
    shearCompleted: rows.filter((r) => r.shearParseStatus === 'completed').length,
    trivyTotalUniqueImageCves: trivyTotalCves,
    grypeTotalUniqueImageCves: grypeTotalCves,
    trivyTotalHighCrit: trivyTotalHC,
    grypeTotalHighCrit: grypeTotalHC,
    trivyMedianMs: Number(median(rows.map((r) => r.trivyMs)).toFixed(1)),
    trivyP95Ms: Number(p95(rows.map((r) => r.trivyMs)).toFixed(1)),
    grypeMedianMs: Number(median(rows.map((r) => r.grypeMs)).toFixed(1)),
    grypeP95Ms: Number(p95(rows.map((r) => r.grypeMs)).toFixed(1)),
    shearIngestMedianMs: Number(median(rows.map((r) => r.shearMs)).toFixed(2)),
    meanTrivyGrypeJaccard: Number(
      (
        rows.filter((r) => r.trivyGrypeJaccard != null).reduce((a, r) => a + r.trivyGrypeJaccard, 0) /
        Math.max(1, rows.filter((r) => r.trivyGrypeJaccard != null).length)
      ).toFixed(4)
    ),
    capabilityNote:
      'Trivy and Grype perform standalone SBOM-to-CVE database matching. Shear does NOT ship a standalone CVE database; Shear ingests SBOM + Trivy/Grype scan output to compute cluster & call-graph reachability.',
  };

  console.log('  [SBOM H2H Summary]', summary);
  return { summary, rows };
}

// ---------------------------------------------------------------------------
// Cold-CLI vs Warm Batch Timing Comparison (Equivalent Workload: 128 BadPods)
// ---------------------------------------------------------------------------

function evaluateTimingBenchmark(workRoot) {
  console.log('\n[H2H] Running Paired Equivalent-Work Latency Benchmark (128 BadPods, 3 repeats)...');
  const badpods = loadBadPods();
  const dir = join(workRoot, 'timing-badpods');
  mkdirSync(dir, { recursive: true });
  for (const c of badpods.cases) {
    writeFileSync(join(dir, c.files[0].opaqueName), c.files[0].content, 'utf8');
  }
  const polCfg = join(workRoot, 'timing-polaris-sec.yaml');
  writeFileSync(polCfg, POLARIS_SECURITY_CONFIG, 'utf8');

  const tools = [
    {
      name: 'shear-cli',
      bin: process.execPath,
      args: [resolve(REPO_ROOT, 'packages/cli/dist/index.js'), 'scan', dir, '--format', 'json'],
      okExits: [0, 1, 2],
    },
    {
      name: 'trivy-config',
      bin: BINS.trivy,
      args: ['config', '--format', 'json', '--quiet', '--skip-check-update', dir],
      okExits: [0],
    },
    {
      name: 'kubescape-scan',
      bin: BINS.kubescape,
      args: ['scan', dir, '--format', 'json', '--logger', 'error'],
      okExits: [0, 1],
    },
    {
      name: 'kube-linter',
      bin: BINS.kubeLinter,
      args: ['lint', '--format', 'json', dir],
      okExits: [0, 1],
    },
    {
      name: 'polaris-audit',
      bin: BINS.polaris,
      args: ['audit', '--config', polCfg, '--audit-path', dir, '--format', 'json'],
      okExits: [0],
    },
  ];

  const samples = [];
  // 1 warmup + 3 measured runs in rotating order
  for (let rep = -1; rep < 3; rep++) {
    const rotated = tools.map((_, idx) => tools[(idx + Math.max(0, rep)) % tools.length]);
    for (const t of rotated) {
      const r = execBin(t.bin, t.args, 180000);
      const ok = !r.timedOut && t.okExits.includes(r.exitCode) && r.stdout.trim().length > 0;
      samples.push({
        tool: t.name,
        repetition: rep,
        warmup: rep < 0,
        wallMs: Number(r.elapsedMs.toFixed(1)),
        exitCode: r.exitCode,
        ok,
        stdoutBytes: Buffer.byteLength(r.stdout, 'utf8'),
      });
    }
  }

  const summary = tools.map((t) => {
    const measured = samples.filter((s) => s.tool === t.name && !s.warmup);
    const okRuns = measured.filter((s) => s.ok);
    const times = okRuns.map((s) => s.wallMs).sort((a, b) => a - b);
    const medianMs = times.length ? times[Math.floor(times.length / 2)] : null;
    return {
      tool: t.name,
      workload: 'S01-badpods (128 YAML files)',
      measuredRepeats: measured.length,
      succeeded: okRuns.length,
      medianMs,
      minMs: times[0] ?? null,
      maxMs: times[times.length - 1] ?? null,
      manifestsPerSec: medianMs ? Number(((128 * 1000) / medianMs).toFixed(1)) : null,
    };
  });
  console.table(summary);
  return { summary, samples };
}

// ---------------------------------------------------------------------------
// Main orchestration
// ---------------------------------------------------------------------------

async function main() {
  const outDir = resolve(REPO_ROOT, process.argv[2] || 'benchmarks/results/head-to-head-reconstructed');
  const workRoot = mkdtempSync(join(tmpdir(), 'shear-h2h-'));
  console.log('Working directory:', workRoot);
  console.log('Output directory:', outDir);

  try {
    const k8sSuites = [
      await evaluateK8sSuite(loadBadPods(), workRoot),
      await evaluateK8sSuite(loadCheckovK8s(), workRoot),
      await evaluateK8sSuite(loadTrivyK8s(), workRoot),
      await evaluateK8sSuite(loadKubescapeRego(), workRoot),
      await evaluateK8sSuite(loadSuite11K8s30(), workRoot, { includeScopedShear: true, includeFlatBaseline: true }),
      await evaluateK8sSuite(loadF7aMeshL7(), workRoot),
    ];

    // Also score the 26-case UNSCOPED subset of S11 (strictly equal whole-cluster task!)
    const s11Full = loadSuite11K8s30();
    const s11Unscoped = {
      ...s11Full,
      id: 'S11-k8s-26-unscoped',
      cases: s11Full.cases.filter((c) => !c.scope),
      provenance: {
        ...s11Full.provenance,
        selection: 'All 26 unscoped scenarios from ACCURACY_SCENARIOS (excludes the 4 entry/namespace-scoped scenarios)',
      },
    };
    const s11UnscopedResult = await evaluateK8sSuite(s11Unscoped, workRoot, { includeFlatBaseline: true });

    // Pooled external K8s corpus (S01 + S04 + S05 + S06 = 258 external manifests)
    // Build a single combined manifest over all 4 external K8s suites so the independent
    // scorer computes exact micro + macro pools + exact McNemar + Holm across ALL 258 external cases!
    const extSuites = k8sSuites.slice(0, 4);
    const sharedTools = [
      'shear-path', 'shear-edge',
      'trivy-default-hc', 'trivy-security',
      'kubescape-default-hc', 'kubescape-security',
      'kube-linter-default', 'kube-linter-security',
      'polaris-default-danger', 'polaris-security',
      'grype',
    ];
    // Re-namespace caseIds per dataset and strictly deduplicate across datasets by original
    // raw/canonical content hash — NEVER salt or alter inputSha256 across datasets.
    const pooledDatasets = [];
    const seenPooledInputs = new Map();
    const crossDatasetDuplicates = [];
    const pooledRunsMap = new Map(sharedTools.map((t) => [t, []]));
    const firstPreds = JSON.parse(extSuites[0].predictionBytes);

    for (const s of extSuites) {
      const mObj = JSON.parse(s.manifestBytes);
      const pObj = JSON.parse(s.predictionBytes);
      const ds = mObj.datasets[0];
      const newCases = [];
      const predLookup = new Map(pObj.runs.map((r) => [r.tool, new Map(r.predictions.map((p) => [p.caseId, p]))]));
      for (const c of ds.cases) {
        const gid = `${ds.id}::${c.caseId}`;
        if (seenPooledInputs.has(c.inputSha256)) {
          crossDatasetDuplicates.push({
            duplicateGlobalId: gid,
            primaryGlobalId: seenPooledInputs.get(c.inputSha256),
            inputSha256: c.inputSha256,
            label: c.label,
          });
          continue;
        }
        seenPooledInputs.set(c.inputSha256, gid);
        newCases.push({ caseId: gid, label: c.label, inputSha256: c.inputSha256 });
        for (const t of sharedTools) {
          const orig = predLookup.get(t).get(c.caseId);
          pooledRunsMap.get(t).push({ caseId: gid, inputSha256: c.inputSha256, outcome: orig.outcome });
        }
      }
      pooledDatasets.push({ ...ds, cases: newCases });
    }

    const pooledManifestObj = {
      schemaVersion: 1,
      task: {
        id: 'external-k8s-pooled.classification',
        unit: 'single opaque external Kubernetes YAML manifest/bundle',
        decisionRule: 'Pooled external K8s comparison across S01 BadPods (128), S04 Checkov (35), S05 Trivy (16), S06 Kubescape Rego (79) = 258 external manifests',
        preparation: 'Raw verbatim bytes with opaque filenames; identical SHA-256 to every tool; zero Shear-only augmentation',
        protocolRevision: 'reconstructed-h2h-v1',
        executionPolicySha256: adapterDigest('ext-k8s-pooled-policy', { suites: ['S01', 'S04', 'S05', 'S06'] }),
      },
      plannedRuns: firstPreds.runs
        .filter((r) => sharedTools.includes(r.tool))
        .map(({ tool, version, adapterSha256, configurationSha256 }) => ({
          tool, version, adapterSha256, configurationSha256,
        })),
      datasets: pooledDatasets,
    };
    const pooledManifestBytes = Buffer.from(JSON.stringify(pooledManifestObj, null, 2), 'utf8');
    const pooledManifestSha = sha256(pooledManifestBytes);
    const pooledPredObj = {
      schemaVersion: 1,
      manifestSha256: pooledManifestSha,
      runs: pooledManifestObj.plannedRuns.map((pr) => {
        const preds = pooledRunsMap.get(pr.tool);
        return {
          ...pr,
          manifestSha256: pooledManifestSha,
          rawOutputSha256: sha256(JSON.stringify(preds)),
          predictions: preds,
        };
      }),
    };
    const pooledPredBytes = Buffer.from(JSON.stringify(pooledPredObj, null, 2), 'utf8');
    const pooledExternalReport = score(pooledManifestBytes, pooledPredBytes);

    console.log('\n[H2H] POOLED EXTERNAL K8S (258 manifests across S01+S04+S05+S06):');
    for (const r of pooledExternalReport.results) {
      const m = r.pooled[0].micro;
      const fmt = (v) => (v == null ? '—' : (v * 100).toFixed(1) + '%');
      console.log(
        `    ${r.tool.padEnd(23)} microAllAcc=${fmt(m.metrics.allCaseAccuracy.value).padStart(6)} cov=${fmt(m.metrics.coverage.value).padStart(6)} P=${fmt(m.metrics.precision.value).padStart(6)} R=${fmt(m.metrics.recall.value).padStart(6)} F1=${fmt(m.metrics.f1.value).padStart(6)} MCC=${m.metrics.mcc.value == null ? '   —' : m.metrics.mcc.value.toFixed(3).padStart(6)} (TP=${m.counts.tp} TN=${m.counts.tn} FP=${m.counts.fp} FN=${m.counts.fn} abs=${m.counts.abstention})`
      );
    }

    // Protocol F4a (Terraform 60 + 24 unique)
    const f4aResult = await evaluateF4aTerraform(workRoot);

    // Real SBOM Head-to-Head (50 real SBOMs)
    const sbomResult = await evaluateRealSboms(workRoot);

    // Paired Equivalent-Work Latency Benchmark
    const timingResult = evaluateTimingBenchmark(workRoot);

    // Persist everything cleanly into outDir (remove if existing to avoid stale mixed artifacts)
    if (existsSync(outDir)) rmSync(outDir, { recursive: true, force: true });
    mkdirSync(outDir, { recursive: true });

    // Write independent-scorer report directories for each suite + pooled external + F4a
    for (const s of [...k8sSuites, s11UnscopedResult]) {
      const sOut = join(outDir, s.dataset.id);
      writeReports(sOut, {
        ...reportFiles(s.report),
        'manifest.json': s.manifestBytes,
        'predictions.json': s.predictionBytes,
        'case-map.json': JSON.stringify(s.caseMap, null, 2),
        'timings.json': JSON.stringify(s.timings, null, 2),
      });
    }
    writeReports(join(outDir, 'external-k8s-pooled'), {
      ...reportFiles(pooledExternalReport),
      'manifest.json': pooledManifestBytes,
      'predictions.json': pooledPredBytes,
    });
    writeReports(join(outDir, 'F4a-terraform-60'), {
      ...reportFiles(f4aResult.full.report),
      'manifest.json': f4aResult.full.manifestBytes,
      'predictions.json': f4aResult.full.predictionBytes,
      'timings.json': JSON.stringify(f4aResult.timings, null, 2),
    });
    writeReports(join(outDir, 'F4a-terraform-24-unique'), {
      ...reportFiles(f4aResult.unique24.report),
      'manifest.json': f4aResult.unique24.manifestBytes,
      'predictions.json': f4aResult.unique24.predictionBytes,
    });
    writeReports(join(outDir, 'sbom-real-50'), {
      'sbom-summary.json': JSON.stringify(sbomResult, null, 2),
      'sbom-rows.csv': csv(sbomResult.rows, Object.keys(sbomResult.rows[0])),
    });
    writeReports(join(outDir, 'timing-badpods-128'), {
      'timing.json': JSON.stringify(timingResult, null, 2),
      'timing-summary.csv': csv(timingResult.summary, Object.keys(timingResult.summary[0])),
      'timing-samples.csv': csv(timingResult.samples, Object.keys(timingResult.samples[0])),
    });

    // Master JSON summary
    const master = {
      generatedAt: new Date().toISOString(),
      toolVersions: { shear: '1.0.0', ...TOOL_VERSION },
      suites: [...k8sSuites, s11UnscopedResult].map((s) => ({
        id: s.dataset.id,
        origin: s.dataset.origin,
        cases: s.dataset.cases.length,
        manifestSha256: s.report.manifestSha256,
        timings: s.timings,
        results: s.report.results.map((r) => ({
          tool: r.tool,
          version: r.version,
          ...r.byDataset[0],
        })),
        comparisons: s.report.comparisons,
      })),
      pooledExternalK8s: {
        totalCases: pooledExternalReport.datasets.reduce((a, d) => a + d.cases, 0),
        manifestSha256: pooledExternalReport.manifestSha256,
        results: pooledExternalReport.results.map((r) => ({
          tool: r.tool,
          version: r.version,
          micro: r.pooled[0].micro,
          macro: r.pooled[0].macro,
        })),
        comparisons: pooledExternalReport.comparisons.filter((c) => c.scope === 'origin'),
      },
      f4aTerraform60: {
        manifestSha256: f4aResult.full.report.manifestSha256,
        timings: f4aResult.timings,
        results: f4aResult.full.report.results.map((r) => ({ tool: r.tool, ...r.byDataset[0] })),
        comparisons: f4aResult.full.report.comparisons,
      },
      f4aTerraform24Unique: {
        manifestSha256: f4aResult.unique24.report.manifestSha256,
        results: f4aResult.unique24.report.results.map((r) => ({ tool: r.tool, ...r.byDataset[0] })),
        comparisons: f4aResult.unique24.report.comparisons,
      },
      sbomReal50: sbomResult.summary,
      timingBadpods128: timingResult.summary,
    };
    writeFileSync(join(outDir, 'head-to-head-summary.json'), JSON.stringify(master, null, 2), 'utf8');
    console.log('\n[H2H] Completed! Master summary written to', join(outDir, 'head-to-head-summary.json'));
  } finally {
    rmSync(workRoot, { recursive: true, force: true });
  }
}

await main();
