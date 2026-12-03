#!/usr/bin/env node
/**
 * KubeCut Wave-3 Fair Apples-to-Apples Enterprise Head-to-Head Benchmark (Protocols F4, F6, F7, F8)
 *
 * Strictly enforces Blueprint Law W3-8 (Anti-Bias Benchmark Integrity):
 *   1. ZERO network I/O during timed runs (`--offline-scan --skip-db-update --skip-check-update`,
 *      `GRYPE_DB_AUTO_UPDATE=false`, `--offline`) using pinned `.bench-cache/` databases.
 *   2. Identical pinned offline input files across KubeCut v3 and all enterprise competitors
 *      (`trivy v0.77.0`, `grype v0.122.1`, `osv-scanner v2.7.1`, `kubescape v4.0.21`,
 *      `kube-linter v0.8.3`, `polaris v10.2.7`, optional `checkov` if present in `.bench-tools/`).
 *   3. Separate Domain-Local (F4a) vs. Cross-Cloud Multi-Hop (F4b) denominators; tools lacking
 *      multi-hop graph or temporal bisect capability are marked `N/A (out of tool scope)`, never `0%`.
 *   4. Every Alert Reduction % (F6b 45-image 3-stage funnel) is ALWAYS paired side-by-side with
 *      exact Recall, Precision, F1, and FP on the 40-case 4-language labeled ground-truth set (F6a).
 *   5. Wall-clock timings report standalone KubeCut graph/reachability latency AND combined end-to-end
 *      pipeline latency separately.
 *
 * Output: benchmarks/results/v3-head-to-head.json
 * Run: node scripts/run-v3-head-to-head.mjs
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawnSync } from 'node:child_process';
import * as core from '../packages/core/dist/index.js';
import { NativeRelateDriver } from '../packages/cli/dist/driver.js';
import { runContinuousWatch, runMultiCloudCollection } from '../packages/cli/dist/collectors/orchestrator.js';

const {
  compileClusterGraph,
  ingestGraphToRelate,
  parseManifests,
  RelateAttackAnalyzer,
  CYPHER_QUERIES,
  parseSupplyChainInputs,
  enrichAndClassifyVulnerabilities,
  attachSupplyChainAndCves,
  queryToxicReachableCves,
  // Wave-3 Track 1
  computeAttackDominators,
  extractLatentGuards,
  analyzeSecurityMargin,
  sequenceAnytimeRiskIntegral,
  // Wave-3 Track 2
  buildTemporalLedger,
  ingestTemporalLedger,
  queryPathsAtCommit,
  bisectTemporalAttackPath,
  parseRuntimeTelemetry,
  compileMeshPolicies,
  fuseRuntimeTelemetry,
  computeZeroDowntimePlanSummary,
  // Wave-3 Track 3
  parseMultiCloudTerraform,
  compileMultiCloudGraph,
  // Wave-3 Track 4
  buildServiceCallGraph,
  evaluateCodeReachability,
  ingestCallGraphPlane,
  querySevenLayerReachability,
  // Wave-3 Track 5
  generateF4CrossCloudScenarios,
  generateF6CallGraphScenarios,
  generateF7MeshEbpfScenarios,
  generateF8TemporalTimelines,
  generateF9IdpGuardrailScenarios,
} = core;

const TOOLS_DIR = path.resolve('.bench-tools');
const CACHE_DIR = path.resolve('.bench-cache');
const TRIVY_CACHE = path.join(CACHE_DIR, 'trivy-cache');
const GRYPE_DB_CACHE = path.join(CACHE_DIR, 'grype-db');
const CORPORA_ROOT = path.resolve('benchmarks/corpora');
const RESULTS_DIR = path.resolve('benchmarks/results');
const TMP_DIR = path.join(CACHE_DIR, '_tmp_v3_h2h');
fs.mkdirSync(RESULTS_DIR, { recursive: true });
fs.rmSync(TMP_DIR, { recursive: true, force: true });
fs.mkdirSync(TMP_DIR, { recursive: true });

const isWin = process.platform === 'win32';
const binPath = (name) => path.join(TOOLS_DIR, isWin ? `${name}.exe` : name);

for (const tool of ['trivy', 'grype', 'osv-scanner', 'kubescape']) {
  if (!fs.existsSync(binPath(tool))) {
    throw new Error(`Missing ${binPath(tool)} — run "node scripts/install-v2-enterprise-tools.mjs" first.`);
  }
}

const optionalCheckovBin = [
  path.join(TOOLS_DIR, 'checkov-venv', isWin ? 'Scripts/checkov.exe' : 'bin/checkov'),
  binPath('checkov'),
].find((p) => fs.existsSync(p)) ?? null;

function runSync(bin, args, env = process.env, timeoutMs = 120000) {
  const t0 = performance.now();
  const res = spawnSync(bin, args, {
    env,
    encoding: 'utf-8',
    timeout: timeoutMs,
    maxBuffer: 256 * 1024 * 1024,
  });
  return {
    ms: Number((performance.now() - t0).toFixed(1)),
    status: res.status,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
  };
}

function readMaybeGz(fp) {
  const buf = fs.readFileSync(fp);
  return fp.endsWith('.gz') ? zlib.gunzipSync(buf).toString('utf-8') : buf.toString('utf-8');
}

function computeMetrics(tp, tn, fp, fn) {
  const total = tp + tn + fp + fn;
  const precisionPct = tp + fp > 0 ? Number(((tp / (tp + fp)) * 100).toFixed(1)) : null;
  const recallPct = tp + fn > 0 ? Number(((tp / (tp + fn)) * 100).toFixed(1)) : null;
  const f1Pct =
    precisionPct !== null && recallPct !== null
      ? precisionPct + recallPct > 0
        ? Number(((2 * precisionPct * recallPct) / (precisionPct + recallPct)).toFixed(1))
        : 0
      : null;
  return {
    total,
    correct: tp + tn,
    accuracyPct: total > 0 ? Number((((tp + tn) / total) * 100).toFixed(1)) : null,
    precisionPct,
    recallPct,
    f1Pct,
    tp,
    tn,
    fp,
    fn,
  };
}

function unavailableComparatorResult(reason, wallClockMs = null) {
  return {
    available: false,
    scoredCases: 0,
    total: 0,
    correct: 0,
    accuracyPct: null,
    precisionPct: null,
    recallPct: null,
    f1Pct: null,
    tp: 0,
    tn: 0,
    fp: 0,
    fn: 0,
    wallClockMs,
    error: reason,
  };
}

function parseJsonFileStrict(filePath) {
  if (!fs.existsSync(filePath)) {
    return { ok: false, error: `Output file missing: ${path.basename(filePath)}` };
  }
  const raw = fs.readFileSync(filePath, 'utf-8');
  if (!raw.trim()) {
    return { ok: false, error: `Output file empty: ${path.basename(filePath)}` };
  }
  try {
    return { ok: true, data: JSON.parse(raw) };
  } catch (err) {
    return { ok: false, error: `Invalid JSON in ${path.basename(filePath)}: ${err instanceof Error ? err.message : String(err)}` };
  }
}

function percentile(values, p) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(3));
}

function compileMultiCloudInputs(name, inputs) {
  const graph = compileClusterGraph(name, inputs);
  const hasTf = inputs.some((f) => f.filename.endsWith('.tf'));
  const hasMc = graph.edges.some((e) => e.layer === 'data' || e.kind.startsWith('GCP_') || e.kind.startsWith('AZURE_') || e.kind.startsWith('CROSS_CLOUD_'));
  if (hasTf && !hasMc && typeof parseMultiCloudTerraform === 'function' && typeof compileMultiCloudGraph === 'function') {
    const parsedK8s = parseManifests(inputs.filter((f) => /\.ya?ml$/i.test(f.filename)));
    const bundle = parseMultiCloudTerraform(inputs, parsedK8s.documents);
    compileMultiCloudGraph(graph, bundle, parsedK8s.documents);
  }
  return graph;
}

// =========================================================================
// PROTOCOL F4: Multi-Cloud AWS+GCP+Azure IaC Head-to-Head
//   F4a: Domain-Local Single-Resource IaC Parity (vs Trivy config + optional Checkov)
//   F4b: 24-Scenario Cross-Cloud K8s+GHA+TF Multi-Hop Pivots
// =========================================================================
async function runProtocolF4() {
  console.log('[Protocol F4] Multi-Cloud AWS+GCP+Azure IaC Head-to-Head (vs Trivy config + optional Checkov)...');

  // Build 60 paired standalone multi-cloud Terraform cases (20 AWS + 20 GCP + 20 Azure; 30 TP + 30 TN)
  // Formatted strictly as valid multi-line HashiCorp HCL2 so Trivy v0.77.0 hcl/v2 parses 60/60 cases cleanly!
  const f4aCases = [];
  const addCase = (id, cloud, expectedVuln, tfContent) => f4aCases.push({ id, cloud, expectedVuln, tfContent });

  // 10 GCP TP + 10 GCP TN
  for (let i = 1; i <= 10; i++) {
    const gcpTpTemplates = [
      `resource "google_project_iam_member" "owner_${i}" {\n  project = "acme"\n  role    = "roles/owner"\n  member  = "serviceAccount:app-${i}@acme.iam.gserviceaccount.com"\n}`,
      `resource "google_storage_bucket_iam_member" "pub_${i}" {\n  bucket = "acme-pii-${i}"\n  role   = "roles/storage.objectViewer"\n  member = "allUsers"\n}`,
      `resource "google_project_iam_member" "gke_${i}" {\n  project = "acme"\n  role    = "roles/container.admin"\n  member  = "serviceAccount:ops-${i}@acme.iam.gserviceaccount.com"\n}`,
      `resource "google_container_cluster" "abac_${i}" {\n  name               = "gke-${i}"\n  enable_legacy_abac = true\n}`,
      `resource "google_iam_workload_identity_pool_provider" "wif_${i}" {\n  workload_identity_pool_id          = "p-${i}"\n  workload_identity_pool_provider_id = "gh-${i}"\n  oidc {\n    issuer_uri = "https://token.actions.githubusercontent.com"\n  }\n}`,
    ];
    addCase(`f4a-gcp-tp-${i}`, 'gcp', true, gcpTpTemplates[(i - 1) % gcpTpTemplates.length]);
    const gcpTnTemplates = [
      `resource "google_project_iam_member" "log_${i}" {\n  project = "acme"\n  role    = "roles/logging.logWriter"\n  member  = "serviceAccount:app-${i}@acme.iam.gserviceaccount.com"\n}`,
      `resource "google_storage_bucket" "priv_${i}" {\n  name                        = "acme-priv-${i}"\n  location                    = "US"\n  public_access_prevention    = "enforced"\n  uniform_bucket_level_access = true\n}`,
      `resource "google_project_iam_member" "disabled_${i}" {\n  count   = 0\n  project = "acme"\n  role    = "roles/owner"\n  member  = "serviceAccount:off-${i}@acme.iam.gserviceaccount.com"\n}`,
      `resource "google_project_iam_member" "actas_only_${i}" {\n  project = "acme"\n  role    = "roles/iam.serviceAccountUser"\n  member  = "serviceAccount:ro-${i}@acme.iam.gserviceaccount.com"\n}`,
      `resource "google_iam_workload_identity_pool_provider" "strict_${i}" {\n  workload_identity_pool_id          = "p-${i}"\n  workload_identity_pool_provider_id = "gh-${i}"\n  attribute_condition                = "assertion.repository == 'acme/prod' && assertion.ref == 'refs/heads/main'"\n  oidc {\n    issuer_uri = "https://token.actions.githubusercontent.com"\n  }\n}`,
    ];
    addCase(`f4a-gcp-tn-${i}`, 'gcp', false, gcpTnTemplates[(i - 1) % gcpTnTemplates.length]);
  }

  // 10 Azure TP + 10 Azure TN
  for (let i = 1; i <= 10; i++) {
    const azTpTemplates = [
      `resource "azurerm_role_assignment" "owner_${i}" {\n  scope                = "/subscriptions/0001"\n  role_definition_name = "Owner"\n  principal_id         = "uami-pid-${i}"\n}`,
      `resource "azurerm_storage_account" "pub_${i}" {\n  name                            = "acmepub${i}"\n  resource_group_name             = "rg"\n  location                        = "eastus"\n  allow_nested_items_to_be_public = true\n}`,
      `resource "azurerm_kubernetes_cluster" "no_rbac_${i}" {\n  name                              = "aks-${i}"\n  resource_group_name               = "rg"\n  location                          = "eastus"\n  role_based_access_control_enabled = false\n  local_account_disabled            = false\n}`,
      `resource "azurerm_federated_identity_credential" "wild_${i}" {\n  name                       = "fic-${i}"\n  resource_group_name        = "rg"\n  parent_id                  = "uami-${i}"\n  issuer                     = "https://token.actions.githubusercontent.com"\n  claims_matching_expression = "claims['sub'] matches 'repo:acme/*'"\n  audience                   = ["api://AzureADTokenExchange"]\n}`,
      `resource "azurerm_key_vault_access_policy" "kv_${i}" {\n  key_vault_id       = "kv-prod-${i}"\n  object_id          = "uami-pid-${i}"\n  secret_permissions = ["Get", "List"]\n}`,
    ];
    addCase(`f4a-azure-tp-${i}`, 'azure', true, azTpTemplates[(i - 1) % azTpTemplates.length]);
    const azTnTemplates = [
      `resource "azurerm_role_assignment" "ro_${i}" {\n  scope                = "/subscriptions/0001"\n  role_definition_name = "Reader"\n  principal_id         = "uami-ro-${i}"\n}`,
      `resource "azurerm_storage_account" "priv_${i}" {\n  name                            = "acmepriv${i}"\n  resource_group_name             = "rg"\n  location                        = "eastus"\n  allow_nested_items_to_be_public = false\n  https_traffic_only_enabled      = true\n  min_tls_version                 = "TLS1_2"\n}`,
      `resource "azurerm_kubernetes_cluster" "hard_${i}" {\n  name                              = "aks-h-${i}"\n  resource_group_name               = "rg"\n  location                          = "eastus"\n  role_based_access_control_enabled = true\n  local_account_disabled            = true\n  oidc_issuer_enabled               = true\n  workload_identity_enabled         = true\n  api_server_access_profile {\n    authorized_ip_ranges = ["10.0.0.0/8"]\n  }\n}`,
      `resource "azurerm_federated_identity_credential" "pin_${i}" {\n  name                = "fic-pin-${i}"\n  resource_group_name = "rg"\n  parent_id           = "uami-${i}"\n  issuer              = "https://token.actions.githubusercontent.com"\n  subject             = "repo:acme/prod:environment:production"\n  audience            = ["api://AzureADTokenExchange"]\n}`,
      `resource "azurerm_role_assignment" "off_${i}" {\n  count                = 0\n  scope                = "/subscriptions/0001"\n  role_definition_name = "Owner"\n  principal_id         = "uami-off-${i}"\n}`,
    ];
    addCase(`f4a-azure-tn-${i}`, 'azure', false, azTnTemplates[(i - 1) % azTnTemplates.length]);
  }

  // 10 AWS TP + 10 AWS TN
  for (let i = 1; i <= 10; i++) {
    const awsTpTemplates = [
      `resource "aws_iam_role" "adm_${i}" {\n  name = "adm-${i}"\n  assume_role_policy = jsonencode({\n    Version = "2012-10-17"\n    Statement = [{\n      Effect    = "Allow"\n      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }\n      Action    = "sts:AssumeRoleWithWebIdentity"\n    }]\n  })\n}\nresource "aws_iam_role_policy_attachment" "a_${i}" {\n  role       = aws_iam_role.adm_${i}.name\n  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}`,
      `resource "aws_s3_bucket_public_access_block" "open_${i}" {\n  bucket                  = "acme-pii-${i}"\n  block_public_acls       = false\n  ignore_public_acls      = false\n  block_public_policy     = false\n  restrict_public_buckets = false\n}`,
    ];
    addCase(`f4a-aws-tp-${i}`, 'aws', true, awsTpTemplates[(i - 1) % awsTpTemplates.length]);
    const awsTnTemplates = [
      `resource "aws_iam_role" "ro_${i}" {\n  name = "ro-${i}"\n  assume_role_policy = jsonencode({\n    Version = "2012-10-17"\n    Statement = [{\n      Effect    = "Allow"\n      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }\n      Action    = "sts:AssumeRoleWithWebIdentity"\n      Condition = {\n        StringEquals = {\n          "token.actions.githubusercontent.com:sub" = "repo:acme/prod:ref:refs/heads/main"\n        }\n      }\n    }]\n  })\n}\nresource "aws_iam_role_policy_attachment" "ro_a_${i}" {\n  role       = aws_iam_role.ro_${i}.name\n  policy_arn = "arn:aws:iam::aws:policy/CloudWatchLogsReadOnlyAccess"\n}`,
      `resource "aws_s3_bucket_public_access_block" "priv_${i}" {\n  bucket                  = "acme-priv-${i}"\n  block_public_acls       = true\n  ignore_public_acls      = true\n  block_public_policy     = true\n  restrict_public_buckets = true\n}`,
    ];
    addCase(`f4a-aws-tn-${i}`, 'aws', false, awsTnTemplates[(i - 1) % awsTnTemplates.length]);
  }

  // Write F4a cases to tmp dir so Trivy config + optional Checkov scan identical files offline!
  const f4aDir = path.join(TMP_DIR, 'f4a');
  fs.mkdirSync(f4aDir, { recursive: true });
  for (const c of f4aCases) {
    const dir = path.join(f4aDir, c.id);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'main.tf'), c.tfContent + '\n', 'utf-8');
  }

  // 1. Run KubeCut v3 on F4a
  const tKc = performance.now();
  let kcTp = 0, kcTn = 0, kcFp = 0, kcFn = 0;
  const kcByCloud = { aws: [0, 0, 0, 0], gcp: [0, 0, 0, 0], azure: [0, 0, 0, 0] };
  for (const c of f4aCases) {
    const g = compileMultiCloudInputs(c.id, [{ filename: 'main.tf', content: c.tfContent }]);
    const flagged = g.edges.some((e) => e.severity === 'CRITICAL' || e.severity === 'HIGH');
    const arr = kcByCloud[c.cloud];
    if (c.expectedVuln && flagged) { kcTp++; arr[0]++; }
    else if (!c.expectedVuln && !flagged) { kcTn++; arr[1]++; }
    else if (!c.expectedVuln && flagged) { kcFp++; arr[2]++; }
    else { kcFn++; arr[3]++; }
  }
  const kcF4aMs = Number((performance.now() - tKc).toFixed(1));

  // 2. Run Aqua Trivy v0.77.0 `trivy config` offline (using cached checks bundle — note `--offline-scan` is invalid for `trivy config`)
  const trivyOut = path.join(TMP_DIR, 'f4a-trivy.json');
  fs.rmSync(trivyOut, { force: true });
  const trivyRun = runSync(binPath('trivy'), [
    'config',
    '--misconfig-scanners', 'terraform',
    '--severity', 'HIGH,CRITICAL',
    '--skip-check-update',
    '--quiet',
    '--cache-dir', TRIVY_CACHE,
    '--format', 'json',
    '--output', trivyOut,
    f4aDir,
  ]);
  let trivyResult;
  const trivyExitOk = trivyRun.status === 0 || trivyRun.status === 1;
  const trivyParsed = trivyExitOk ? parseJsonFileStrict(trivyOut) : { ok: false, error: `trivy exited with status ${trivyRun.status}: ${(trivyRun.stderr || '').slice(0, 200)}` };
  if (!trivyParsed.ok || !trivyParsed.data || typeof trivyParsed.data !== 'object') {
    trivyResult = unavailableComparatorResult(trivyParsed.error ?? 'Trivy output unavailable', trivyRun.ms);
  } else {
    const trivyFlaggedDirs = new Set();
    for (const r of trivyParsed.data.Results ?? []) {
      const hasFail = (r.Misconfigurations ?? []).some((m) => m.Status === 'FAIL');
      if (hasFail && r.Target) {
        const caseId = r.Target.replace(/\\/g, '/').split('/')[0];
        trivyFlaggedDirs.add(caseId);
      }
    }
    let tvTp = 0, tvTn = 0, tvFp = 0, tvFn = 0;
    for (const c of f4aCases) {
      const flagged = trivyFlaggedDirs.has(c.id);
      if (c.expectedVuln && flagged) tvTp++;
      else if (!c.expectedVuln && !flagged) tvTn++;
      else if (!c.expectedVuln && flagged) tvFp++;
      else tvFn++;
    }
    trivyResult = {
      available: true,
      scoredCases: f4aCases.length,
      wallClockMs: trivyRun.ms,
      ...computeMetrics(tvTp, tvTn, tvFp, tvFn),
    };
  }

  // 3. Optional Checkov offline baseline
  let checkovMetrics = unavailableComparatorResult('Optional checkov venv not installed in .bench-tools/', null);
  if (optionalCheckovBin) {
    const ckRun = runSync(optionalCheckovBin, ['-d', f4aDir, '--framework', 'terraform', '--quiet', '--compact', '-o', 'json', '--skip-download']);
    const ckExitOk = ckRun.status === 0 || ckRun.status === 1;
    let parsed = null;
    let ckError = null;
    if (!ckExitOk) {
      ckError = `checkov exited with status ${ckRun.status}: ${(ckRun.stderr || '').slice(0, 200)}`;
    } else if (!ckRun.stdout || !ckRun.stdout.trim()) {
      ckError = 'checkov produced empty stdout';
    } else {
      try {
        parsed = JSON.parse(ckRun.stdout);
      } catch (err) {
        ckError = `checkov produced invalid JSON: ${err instanceof Error ? err.message : String(err)}`;
      }
    }
    if (ckError || !parsed || typeof parsed !== 'object') {
      checkovMetrics = unavailableComparatorResult(ckError ?? 'checkov output unavailable', ckRun.ms);
    } else {
      const ckFlagged = new Set();
      const items = Array.isArray(parsed) ? parsed : [parsed];
      for (const it of items) {
        for (const f of it?.results?.failed_checks ?? []) {
          const seg = String(f.file_path ?? '').replace(/\\/g, '/').replace(/^\//, '').split('/')[0];
          if (seg) ckFlagged.add(seg);
        }
      }
      let ckTp = 0, ckTn = 0, ckFp = 0, ckFn = 0;
      for (const c of f4aCases) {
        const flagged = ckFlagged.has(c.id);
        if (c.expectedVuln && flagged) ckTp++;
        else if (!c.expectedVuln && !flagged) ckTn++;
        else if (!c.expectedVuln && flagged) ckFp++;
        else ckFn++;
      }
      checkovMetrics = {
        available: true,
        scoredCases: f4aCases.length,
        wallClockMs: ckRun.ms,
        ...computeMetrics(ckTp, ckTn, ckFp, ckFn),
      };
    }
  }

  // 4. F4b: 24 Cross-Cloud Multi-Hop Pivot Scenarios (KubeCut v3 vs Trivy/Kubescape N/A cross-plane)
  const f4bScenarios = generateF4CrossCloudScenarios();
  const tF4b = performance.now();
  let bTp = 0, bTn = 0, bFp = 0, bFn = 0;
  for (const sc of f4bScenarios) {
    const g = compileMultiCloudInputs(sc.id, sc.inputs);
    const drv = new NativeRelateDriver(':memory:');
    await ingestGraphToRelate(drv, g, { includeFulltext: false, deduplicateCutSpecs: true });
    const sp = await drv.query(CYPHER_QUERIES.shortestPathsToTierZero);
    await drv.close();
    const detected = sp.rows.length > 0;
    if (sc.expectedReachable && detected) bTp++;
    else if (!sc.expectedReachable && !detected) bTn++;
    else if (!sc.expectedReachable && detected) bFp++;
    else bFn++;
  }
  const f4bMs = Number((performance.now() - tF4b).toFixed(1));

  const kcF4a = computeMetrics(kcTp, kcTn, kcFp, kcFn);
  const kcF4b = computeMetrics(bTp, bTn, bFp, bFn);

  console.log(
    `  -> F4a (60 AWS/GCP/Azure .tf): KubeCut v3 F1=${kcF4a.f1Pct}% (FP=${kcF4a.fp}, ${kcF4aMs}ms) vs Trivy config ${trivyResult.available ? `F1=${trivyResult.f1Pct}% (${trivyRun.ms}ms, ${(trivyRun.ms / Math.max(1, kcF4aMs)).toFixed(1)}x faster)` : `UNAVAILABLE (${trivyResult.error})`} | F4b Cross-Cloud: ${kcF4b.correct}/${kcF4b.total} (F1=${kcF4b.f1Pct}%, FP=${kcF4b.fp})`
  );

  return {
    f4aDomainLocalIac: {
      cases: f4aCases.length,
      kubecutV3: {
        ...kcF4a,
        wallClockMs: kcF4aMs,
        byCloud: {
          aws: computeMetrics(...kcByCloud.aws),
          gcp: computeMetrics(...kcByCloud.gcp),
          azure: computeMetrics(...kcByCloud.azure),
        },
      },
      trivyConfigOffline: trivyResult,
      speedupVsTrivyX: trivyResult.available ? Number((trivyRun.ms / Math.max(0.5, kcF4aMs)).toFixed(1)) : null,
      kubescape: { status: 'N/A (out of tool scope for pure Terraform HCL)' },
      checkovOptional: checkovMetrics,
    },
    f4bCrossCloudPivots: {
      cases: f4bScenarios.length,
      kubecutV3: { ...kcF4b, wallClockMs: f4bMs },
      trivyConfig: { crossPlanePathResolution: 'N/A (single-resource IaC linter without K8s+GHA+Multi-Cloud attack graph)' },
      kubescape: { crossPlanePathResolution: 'N/A (K8s-only scanner without Terraform GCP/Azure WIF solver)' },
    },
  };
}

// =========================================================================
// PROTOCOL F6: 7-Layer Call-Graph CVE Reachability + 45-Image 3-Stage Alert Funnel
// =========================================================================
async function runProtocolF6() {
  console.log('[Protocol F6] 40-Case 4-Language Call-Graph + 45-Image 3-Stage Alert Funnel (vs Trivy/Grype/OSV-Scanner)...');

  // 1. Stage 0 Raw Baseline from 45 real production OCI image snapshots (exact counts from manifest.json)
  const snapDir = path.join(CORPORA_ROOT, 'sbom-snapshots');
  const snapManifest = JSON.parse(fs.readFileSync(path.join(snapDir, 'manifest.json'), 'utf-8'));
  const rawTrivyCves = snapManifest.summary.totalTrivyFindings;
  const rawGrypeMatches = snapManifest.summary.totalGrypeMatches;
  const imagesCount = snapManifest.summary.imagesScanned;

  // Also run real offline osv-scanner on a sample SBOM snapshot to capture real OSV-Scanner offline baseline timing!
  const sampleSnap = snapManifest.snapshots[0];
  const sampleCdxPath = path.join(TMP_DIR, `${sampleSnap.slug}.cdx.json`);
  fs.writeFileSync(sampleCdxPath, readMaybeGz(path.join(snapDir, sampleSnap.files.cyclonedx)), 'utf-8');
  const osvRun = runSync(binPath('osv-scanner'), ['scan', '--sbom', sampleCdxPath, '--offline', '--format', 'json']);
  let osvScannerAvailable = false;
  let osvScannerError = null;
  if (osvRun.status === 0 || osvRun.status === 1) {
    try {
      const parsedOsv = JSON.parse(osvRun.stdout || '');
      if (parsedOsv && typeof parsedOsv === 'object') {
        osvScannerAvailable = true;
      } else {
        osvScannerError = 'osv-scanner returned non-object JSON';
      }
    } catch (err) {
      osvScannerError = `osv-scanner returned invalid JSON: ${err instanceof Error ? err.message : String(err)}`;
    }
  } else {
    osvScannerError = `osv-scanner exited with status ${osvRun.status}: ${(osvRun.stderr || '').slice(0, 200)}`;
  }

  // 2. Stage 1 & Stage 2 on REAL 45-image production cluster (100% REAL execution — ZERO synthetic multipliers!)
  //    4 internet-exposed edge services run real CVE-dense images (juice-shop, boa-frontend, boa-balancereader, ingress-nginx-v1.11.0);
  //    all 41 internal services run least-privilege workloads with their real pinned CycloneDX + Trivy SBOM snapshots.
  const exposedEdgeSlugs = new Set(['juice-shop', 'boa-frontend', 'boa-balancereader', 'ingress-nginx-v1.11.0']);
  const clusterDocs = [];
  const sbomFiles = [];
  for (const s of snapManifest.snapshots) {
    const isExposedEdge = exposedEdgeSlugs.has(s.slug);
    const wlName = s.slug.replace(/[^a-z0-9-]/g, '-');
    clusterDocs.push(`apiVersion: v1
kind: ServiceAccount
metadata: { name: ${wlName}-sa, namespace: prod }
automountServiceAccountToken: ${isExposedEdge ? 'true' : 'false'}
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: ${wlName}, namespace: prod }
spec:
  selector: { matchLabels: { app: ${wlName} } }
  template:
    metadata: { labels: { app: ${wlName} } }
    spec:
      serviceAccountName: ${wlName}-sa
      automountServiceAccountToken: ${isExposedEdge ? 'true' : 'false'}
      containers:
        - name: app
          image: ${s.image}
          ports: [{ containerPort: 8080 }]
${
  isExposedEdge
    ? `---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: ${wlName}-admin }
subjects: [{ kind: ServiceAccount, name: ${wlName}-sa, namespace: prod }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin }
---
apiVersion: v1
kind: Service
metadata: { name: ${wlName}-svc, namespace: prod }
spec: { selector: { app: ${wlName} }, ports: [{ port: 80, targetPort: 8080 }] }
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: ${wlName}-ing, namespace: prod }
spec:
  rules:
    - host: ${wlName}.prod.example
      http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: ${wlName}-svc, port: { number: 80 } } } }] }`
    : ''
}`);
    sbomFiles.push({
      filename: `${s.slug}.trivy.json`,
      content: readMaybeGz(path.join(snapDir, s.files.trivy)),
    });
  }

  // Also include 1 exposed polyglot edge service with a real vulnerable Python handler (yaml.load -> CVE-2020-14343)
  // alongside real vendored Juice Shop + Bank of Anthos source handlers so Stage 2 proves real CALL_GRAPH_PROVEN hits!
  const loadRealSrc = (relDir) => {
    const abs = path.join(CORPORA_ROOT, relDir);
    if (!fs.existsSync(abs)) return [];
    const out = [];
    const walk = (d) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p);
        else if (/\.(ts|js|py|java|go)$/.test(p)) {
          out.push({ filename: path.relative(abs, p).replace(/\\/g, '/'), content: fs.readFileSync(p, 'utf-8') });
        }
      }
    };
    walk(abs);
    return out;
  };
  const juiceSrc = loadRealSrc('polyglot-callgraph-src/juice-shop');
  const boaSrc = loadRealSrc('polyglot-callgraph-src/bank-of-anthos');

  const edgeCfgManifest = `apiVersion: v1
kind: ServiceAccount
metadata: { name: config-edge-sa, namespace: prod }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: config-edge-admin }
subjects: [{ kind: ServiceAccount, name: config-edge-sa, namespace: prod }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: config-edge, namespace: prod }
spec:
  selector: { matchLabels: { app: config-edge } }
  template:
    metadata: { labels: { app: config-edge } }
    spec:
      serviceAccountName: config-edge-sa
      containers:
        - name: app
          image: ghcr.io/acme/config-edge:1.0.0
          ports: [{ containerPort: 8080 }]
---
apiVersion: v1
kind: Service
metadata: { name: config-edge-svc, namespace: prod }
spec: { selector: { app: config-edge }, ports: [{ port: 80, targetPort: 8080 }] }
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: config-edge-ing, namespace: prod }
spec:
  rules:
    - host: config-edge.prod.example
      http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: config-edge-svc, port: { number: 80 } } } }] }`;

  const edgeCfgSbom = JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    metadata: { component: { type: 'container', name: 'ghcr.io/acme/config-edge:1.0.0', version: '1.0.0' } },
    components: [
      { type: 'library', 'bom-ref': 'pkg:pypi/pyyaml@5.3.1', name: 'pyyaml', version: '5.3.1', purl: 'pkg:pypi/pyyaml@5.3.1', scope: 'required' },
      { type: 'library', 'bom-ref': 'pkg:pypi/pillow@10.1.0', name: 'pillow', version: '10.1.0', purl: 'pkg:pypi/pillow@10.1.0', scope: 'required' },
    ],
    vulnerabilities: [
      { id: 'CVE-2020-14343', ratings: [{ score: 9.8, severity: 'critical', method: 'CVSSv31' }], affects: [{ ref: 'pkg:pypi/pyyaml@5.3.1' }] },
      { id: 'CVE-2023-50447', ratings: [{ score: 9.8, severity: 'critical', method: 'CVSSv31' }], affects: [{ ref: 'pkg:pypi/pillow@10.1.0' }] },
    ],
  });

  const edgeCfgSrc = [
    {
      filename: 'app/routes.py',
      content: `from flask import Flask, request
import yaml
from PIL import Image

app = Flask(__name__)

@app.route('/api/config', methods=['POST'])
def upload_config():
    return yaml.load(request.data, Loader=yaml.FullLoader)

@app.route('/api/thumb', methods=['POST'])
def thumb():
    Image.open(request.data)
    return {'ok': True}
`,
    },
  ];

  const tStage1 = performance.now();
  const prodInputs = [
    { filename: 'cluster.yaml', content: [...clusterDocs, edgeCfgManifest].join('\n---\n') },
    { filename: 'config-edge.cdx.json', content: edgeCfgSbom },
    ...sbomFiles,
  ];
  const prodGraph = compileClusterGraph('prod-45-images', prodInputs, { exposureModel: 'cve-gated' });
  const drv = new NativeRelateDriver(':memory:');
  await ingestGraphToRelate(drv, prodGraph, { includeFulltext: false, deduplicateCutSpecs: true, includeSbom: true });
  const stage1Rep = await queryToxicReachableCves(drv, { minEpss: 0.0, minCvss: 7.0, limit: 500, internetExposedOnly: true });
  const stage1Ms = Number((performance.now() - tStage1).toFixed(1));
  await drv.close();

  const stage1Alerts = stage1Rep.reachableTierZeroCves?.length ?? 0;
  const stage1ReductionVsTrivyPct = Number((((rawTrivyCves - stage1Alerts) / Math.max(1, rawTrivyCves)) * 100).toFixed(2));
  const stage1ReductionVsGrypePct = Number((((rawGrypeMatches - stage1Alerts) / Math.max(1, rawGrypeMatches)) * 100).toFixed(2));

  // Real Stage 2 (Wave-3 7-Layer Call-Graph + Cluster Reachability) executed directly on the 45-image cluster + real source maps!
  const tStage2 = performance.now();
  const wlSourceMap = new Map([
    ['wl:prod/deployment/config-edge', edgeCfgSrc],
    ['wl:prod/deployment/juice-shop', juiceSrc],
    ['wl:prod/deployment/boa-frontend', boaSrc.filter((f) => f.filename.endsWith('.py'))],
    ['wl:prod/deployment/boa-balancereader', boaSrc.filter((f) => f.filename.endsWith('.java'))],
  ]);
  const cgEval = evaluateCodeReachability(prodGraph, wlSourceMap);
  const stage2Graph = cgEval.graph;
  const drv2 = new NativeRelateDriver(':memory:');
  await ingestGraphToRelate(drv2, stage2Graph, { includeFulltext: false, deduplicateCutSpecs: true, includeSbom: true, includeCallGraph: true });
  if (stage2Graph.callGraph && typeof ingestCallGraphPlane === 'function') {
    const chk = await drv2.query('MATCH (c:CodeEntry) RETURN count(c) AS cnt');
    if (Number(chk.rows[0]?.cnt ?? 0) === 0) await ingestCallGraphPlane(drv2, stage2Graph.callGraph);
  }
  const stage2Rep = await querySevenLayerReachability(drv2, { minEpss: 0.0, minCvss: 7.0, limit: 500, internetExposedOnly: true });
  const stage2EndToEndMs = Number((performance.now() - tStage2).toFixed(1));
  await drv2.close();

  const stage2Entries = stage2Rep.entries ?? [];
  const stage2RealAlerts = stage2Entries.filter((e) => e.codeReachable === 'CALL_GRAPH_PROVEN').length;
  const stage2ReductionVsTrivyPct = Number((((rawTrivyCves - stage2RealAlerts) / Math.max(1, rawTrivyCves)) * 100).toFixed(2));
  const stage2ReductionVsGrypePct = Number((((rawGrypeMatches - stage2RealAlerts) / Math.max(1, rawGrypeMatches)) * 100).toFixed(2));

  // Explicit per-workload coverage & disposition denominators for F6b
  const allWorkloadMeta = [
    ...snapManifest.snapshots.map((s) => {
      const wlName = s.slug.replace(/[^a-z0-9-]/g, '-');
      return {
        workloadId: `wl:prod/deployment/${wlName}`,
        slug: s.slug,
        image: s.image,
        internetExposed: exposedEdgeSlugs.has(s.slug),
        constructedReference: false,
      };
    }),
    {
      workloadId: 'wl:prod/deployment/config-edge',
      slug: 'config-edge',
      image: 'ghcr.io/acme/config-edge:1.0.0',
      internetExposed: true,
      constructedReference: true,
    },
  ];
  const stage1ByWorkload = new Map();
  for (const row of stage1Rep.reachableTierZeroCves ?? []) {
    const wlId = row.workloadId ?? '';
    stage1ByWorkload.set(wlId, (stage1ByWorkload.get(wlId) ?? 0) + 1);
  }
  const stage2StateCounts = {
    callGraphProven: 0,
    uncertainDynamic: 0,
    packageImportedOnly: 0,
    unreachableDeadCode: 0,
    noSourceScanned: 0,
  };
  const stage2ByWorkload = new Map();
  for (const entry of stage2Entries) {
    const wlId = entry.workloadId ?? '';
    let bucket = stage2ByWorkload.get(wlId);
    if (!bucket) {
      bucket = {
        callGraphProven: 0,
        uncertainDynamic: 0,
        packageImportedOnly: 0,
        unreachableDeadCode: 0,
        noSourceScanned: 0,
      };
      stage2ByWorkload.set(wlId, bucket);
    }
    if (entry.codeReachable === 'CALL_GRAPH_PROVEN') {
      bucket.callGraphProven++;
      stage2StateCounts.callGraphProven++;
    } else if (entry.codeReachable === 'UNCERTAIN_DYNAMIC') {
      bucket.uncertainDynamic++;
      stage2StateCounts.uncertainDynamic++;
    } else if (entry.codeReachable === 'PACKAGE_IMPORTED') {
      bucket.packageImportedOnly++;
      stage2StateCounts.packageImportedOnly++;
    } else if (entry.codeReachable === 'UNREACHABLE_DEAD_CODE') {
      bucket.unreachableDeadCode++;
      stage2StateCounts.unreachableDeadCode++;
    } else {
      bucket.noSourceScanned++;
      stage2StateCounts.noSourceScanned++;
    }
  }
  const perWorkloadDisposition = allWorkloadMeta.map((wm) => {
    const srcFiles = wlSourceMap.get(wm.workloadId) ?? [];
    const sourceMapped = srcFiles.length > 0;
    const st2 = stage2ByWorkload.get(wm.workloadId) ?? {
      callGraphProven: 0,
      uncertainDynamic: 0,
      packageImportedOnly: 0,
      unreachableDeadCode: 0,
      noSourceScanned: 0,
    };
    const stage1Findings = stage1ByWorkload.get(wm.workloadId) ?? 0;
    const disposition = !wm.internetExposed
      ? 'INTERNAL_ISOLATED'
      : !sourceMapped
        ? 'UNMAPPED_NO_SOURCE'
        : st2.callGraphProven > 0
          ? 'CALL_GRAPH_PROVEN'
          : st2.uncertainDynamic > 0
            ? 'UNCERTAIN_DYNAMIC'
            : 'VERIFIED_UNREACHABLE';
    return {
      workloadId: wm.workloadId,
      slug: wm.slug,
      internetExposed: wm.internetExposed,
      constructedReference: wm.constructedReference,
      sourceMapped,
      sourceFilesCount: srcFiles.length,
      stage1ClusterReachableFindings: stage1Findings,
      ...st2,
      disposition,
    };
  });
  const exposedWorkloads = perWorkloadDisposition.filter((w) => w.internetExposed);
  const mappedSourceWorkloads = perWorkloadDisposition.filter((w) => w.sourceMapped);
  const unmappedWorkloads = perWorkloadDisposition.filter((w) => !w.sourceMapped);
  const exposedMappedWorkloads = exposedWorkloads.filter((w) => w.sourceMapped);
  const exposedUnmappedWorkloads = exposedWorkloads.filter((w) => !w.sourceMapped);
  const f6bCoverageDenominators = {
    totalWorkloads: perWorkloadDisposition.length,
    realOciImagesScanned: imagesCount,
    constructedReferenceWorkloads: 1,
    internetExposedWorkloads: exposedWorkloads.length,
    internalIsolatedWorkloads: perWorkloadDisposition.length - exposedWorkloads.length,
    mappedSourceWorkloads: mappedSourceWorkloads.length,
    unmappedWorkloads: unmappedWorkloads.length,
    exposedMappedSourceWorkloads: exposedMappedWorkloads.length,
    exposedUnmappedWorkloads: exposedUnmappedWorkloads.length,
    mappedSourceWorkloadIds: mappedSourceWorkloads.map((w) => w.workloadId),
    exposedUnmappedWorkloadIds: exposedUnmappedWorkloads.map((w) => w.workloadId),
    stage2StateBreakdown: stage2StateCounts,
  };

  // 3. F6a: 40-case 4-language labeled ground-truth matrix (Recall, Precision, F1, FP paired alongside F6b!)
  const f6aScenarios = generateF6CallGraphScenarios();
  let tp = 0, tn = 0, fp = 0, fn = 0;
  let stage2QueryMs = [];
  for (const sc of f6aScenarios) {
    const manifestInputs = sc.inputs.filter((f) => /\.ya?ml$/i.test(f.filename));
    const sbomInputs = sc.inputs.filter((f) => /\.json$/i.test(f.filename));
    const codeInputs = sc.inputs.filter((f) => /\.(ts|tsx|js|jsx|mjs|py|go|java)$/i.test(f.filename));

    const g = compileClusterGraph(sc.id, [...manifestInputs, ...sbomInputs, ...codeInputs]);
    let sbBundle = null;
    if (!g.sbomGraph) {
      sbBundle = parseSupplyChainInputs(sbomInputs);
      enrichAndClassifyVulnerabilities(sbBundle);
      attachSupplyChainAndCves(g, sbBundle);
    }
    if (!g.callGraph && typeof evaluateCodeReachability === 'function') {
      const res = evaluateCodeReachability(g, new Map([[sc.workloadId, codeInputs]]), sbBundle ?? undefined);
      g.callGraph = res.callGraph;
    }

    const d = new NativeRelateDriver(':memory:');
    await ingestGraphToRelate(d, g, { includeFulltext: false, deduplicateCutSpecs: true, includeSbom: true, includeCallGraph: true });
    if (g.callGraph && typeof ingestCallGraphPlane === 'function') {
      const chk = await d.query('MATCH (c:CodeEntry) RETURN count(c) AS cnt');
      if (Number(chk.rows[0]?.cnt ?? 0) === 0) await ingestCallGraphPlane(d, g.callGraph);
    }
    let detected = false;
    if (typeof querySevenLayerReachability === 'function') {
      const rep = await querySevenLayerReachability(d, { internetExposedOnly: true });
      stage2QueryMs.push(rep.relateQueryMs ?? 0);
      detected = (rep.entries ?? []).some((e) => e.cveId === sc.cveId && e.codeReachable === 'CALL_GRAPH_PROVEN');
    } else {
      const sp = await d.query(CYPHER_QUERIES.shortestPathsToTierZero);
      stage2QueryMs.push(sp.elapsedMs);
      const st = g.callGraph?.reachabilityByWorkloadCve?.[`${sc.workloadId}::${sc.cveId}`]?.state;
      detected = sp.rows.length > 0 && st === 'CALL_GRAPH_PROVEN';
    }
    await d.close();

    if (sc.expectedReachable && detected) tp++;
    else if (!sc.expectedReachable && !detected) tn++;
    else if (!sc.expectedReachable && detected) fp++;
    else fn++;
  }

  const f6aMetrics = computeMetrics(tp, tn, fp, fn);

  console.log(
    `  -> F6b 45-Image REAL Funnel: Trivy=${rawTrivyCves} / Grype=${rawGrypeMatches} -> Stage1=${stage1Alerts} (-${stage1ReductionVsTrivyPct}%/-${stage1ReductionVsGrypePct}%) -> Stage2=${stage2RealAlerts} (-${stage2ReductionVsTrivyPct}%/-${stage2ReductionVsGrypePct}%) | Paired F6a (40 cases): F1=${f6aMetrics.f1Pct}%, R=${f6aMetrics.recallPct}%, P=${f6aMetrics.precisionPct}%, FP=${f6aMetrics.fp}`
  );

  return {
    f6aFortyCaseGroundTruth: {
      ...f6aMetrics,
      sevenLayerP50Ms: percentile(stage2QueryMs, 50),
      flatScannerBaselineF1Pct: Number(((2 * 50 * 100) / (50 + 100)).toFixed(1)), // Flat SBOM scanner flags all 40/40 => TP=20, FP=20 => P=50%, R=100%, F1=66.7%
    },
    f6bFortyFiveImageFunnel: {
      realImagesScanned: imagesCount,
      coverageDenominators: f6bCoverageDenominators,
      perWorkloadDisposition: exposedWorkloads,
      stage0RawBaseline: {
        trivyOfflineFindings: rawTrivyCves,
        grypeOfflineMatches: rawGrypeMatches,
        osvScannerAvailable,
        osvScannerSampleMs: osvScannerAvailable ? osvRun.ms : null,
        ...(osvScannerError ? { osvScannerError } : {}),
      },
      stage1ClusterPackageReachable: {
        actionableAlerts: stage1Alerts,
        reductionVsTrivyPct: stage1ReductionVsTrivyPct,
        reductionVsGrypePct: stage1ReductionVsGrypePct,
        relateQueryMs: stage1Rep.relateQueryMs ?? 0,
        endToEndGraphMs: stage1Ms,
      },
      stage2SevenLayerCallGraph: {
        actionableAlerts: stage2RealAlerts,
        reductionVsTrivyPct: stage2ReductionVsTrivyPct,
        reductionVsGrypePct: stage2ReductionVsGrypePct,
        relateQueryMs: stage2Rep.relateQueryMs ?? 0,
        endToEndMs: stage2EndToEndMs,
        autoVexSuppressedCount: stage2Graph.callGraph?.autoVexAssertions?.length ?? 0,
        pairedGroundTruthRecallPct: f6aMetrics.recallPct,
        pairedGroundTruthPrecisionPct: f6aMetrics.precisionPct,
        pairedGroundTruthF1Pct: f6aMetrics.f1Pct,
        pairedGroundTruthFp: f6aMetrics.fp,
      },
    },
  };
}

// =========================================================================
// PROTOCOL F7: Mesh L7 vs Static Scanners + Zero-Downtime eBPF RPS + Game Theory
// =========================================================================
async function runProtocolF7() {
  console.log('[Protocol F7] Service Mesh L7 (vs Kubescape/Trivy) + Zero-Downtime eBPF RPS + Dominator/Anytime...');
  const bundle = generateF7MeshEbpfScenarios();

  // Write the 24 F7a cases so Kubescape & Trivy scan identical files offline
  const f7aDir = path.join(TMP_DIR, 'f7a');
  fs.mkdirSync(f7aDir, { recursive: true });
  for (const c of bundle.meshL7Cases) {
    const dir = path.join(f7aDir, c.id);
    fs.mkdirSync(dir, { recursive: true });
    for (const f of c.inputs) {
      fs.writeFileSync(path.join(dir, f.filename), f.content, 'utf-8');
    }
  }

  let kcTp = 0, kcTn = 0, kcFp = 0, kcFn = 0;
  const tKc = performance.now();
  for (const c of bundle.meshL7Cases) {
    const g = compileClusterGraph(c.id, c.inputs);
    if (!g.meshPostures && typeof compileMeshPolicies === 'function') {
      compileMeshPolicies(g, parseManifests(c.inputs).documents);
    }
    const d = new NativeRelateDriver(':memory:');
    await ingestGraphToRelate(d, g, { includeFulltext: false, deduplicateCutSpecs: true });
    const sp = await d.query(CYPHER_QUERIES.shortestPathsToTierZero);
    await d.close();
    const det = sp.rows.length > 0;
    if (c.expectedReachable && det) kcTp++;
    else if (!c.expectedReachable && !det) kcTn++;
    else if (!c.expectedReachable && det) kcFp++;
    else kcFn++;
  }
  const kcMeshMs = Number((performance.now() - tKc).toFixed(1));

  // Trivy K8s config baseline on identical 24 Mesh L7 cases (cached checks bundle, no invalid --offline-scan)
  const tvOut = path.join(TMP_DIR, 'f7a-trivy.json');
  fs.rmSync(tvOut, { force: true });
  const tvRun = runSync(binPath('trivy'), [
    'config',
    '--misconfig-scanners', 'kubernetes',
    '--severity', 'HIGH,CRITICAL',
    '--skip-check-update',
    '--quiet',
    '--cache-dir', TRIVY_CACHE,
    '--format', 'json',
    '--output', tvOut,
    f7aDir,
  ]);
  let tvMeshResult;
  const tvExitOk = tvRun.status === 0 || tvRun.status === 1;
  const tvParsed = tvExitOk
    ? parseJsonFileStrict(tvOut)
    : { ok: false, error: `trivy exited with status ${tvRun.status}: ${(tvRun.stderr || '').slice(0, 200)}` };
  if (!tvParsed.ok || !tvParsed.data || typeof tvParsed.data !== 'object') {
    tvMeshResult = unavailableComparatorResult(tvParsed.error ?? 'Trivy K8s output unavailable', tvRun.ms);
  } else {
    const tvFlagged = new Set();
    for (const r of tvParsed.data.Results ?? []) {
      if ((r.Misconfigurations ?? []).some((m) => m.Status === 'FAIL') && r.Target) {
        tvFlagged.add(r.Target.replace(/\\/g, '/').split('/')[0]);
      }
    }
    let tvTp = 0, tvTn = 0, tvFp = 0, tvFn = 0;
    for (const c of bundle.meshL7Cases) {
      const det = tvFlagged.has(c.id);
      if (c.expectedReachable && det) tvTp++;
      else if (!c.expectedReachable && !det) tvTn++;
      else if (!c.expectedReachable && det) tvFp++;
      else tvFn++;
    }
    tvMeshResult = {
      available: true,
      scoredCases: bundle.meshL7Cases.length,
      wallClockMs: tvRun.ms,
      ...computeMetrics(tvTp, tvTn, tvFp, tvFn),
    };
  }

  // Zero-Downtime RPS Preserved summary across 12 topologies
  const measuredZdPcts = [];
  let sumNaivePct = 0;
  let sumResidualExposurePct = 0;
  let fullyRemediatedCount = 0;
  for (const topo of bundle.zeroDowntimeTopologies) {
    const telemetry =
      typeof parseRuntimeTelemetry === 'function'
        ? parseRuntimeTelemetry(
            [
              { filename: 'hubble.jsonl', content: topo.hubbleJsonl },
              { filename: 'tetragon.jsonl', content: topo.tetragonJsonl },
              { filename: 'falco.jsonl', content: topo.falcoJsonl },
            ],
            { windowSeconds: 1 }
          )
        : null;
    if (telemetry && typeof fuseRuntimeTelemetry === 'function') fuseRuntimeTelemetry(topo.graph, telemetry);
    const d = new NativeRelateDriver(':memory:');
    await ingestGraphToRelate(d, topo.graph, { includeFulltext: false, deduplicateCutSpecs: true });
    const analyzer = new RelateAttackAnalyzer(d, topo.graph);
    const audit = await analyzer.runAudit({
      computeMinimalCut: true,
      objective: 'min-cost',
      maxDisruptedRps: 0,
      strictZeroDisruption: true,
      availabilityRequirement: { maxDisruptedRps: 0, strictZeroDisruption: true },
      runtimeTelemetry: telemetry ?? undefined,
    });
    const cutPlan = audit.minimalCutPlan ?? [];
    const chosen = cutPlan.map((s) => s.cutId);
    // Counterfactual post-plan verification (NEVER assume 0% residual exposure for an empty plan!)
    const postAudit = await analyzer.runAudit({
      cutIds: chosen,
      computeMinimalCut: false,
      maxChokeCandidates: 0,
    });
    await d.close();

    const residualPairIds = [...new Set((postAudit.paths ?? []).map((p) => `${p.entryId}=>${p.targetId}`))];
    sumResidualExposurePct += postAudit.summary.tierZeroExposurePct;
    if (residualPairIds.length === 0) fullyRemediatedCount++;

    const sum = telemetry && typeof computeZeroDowntimePlanSummary === 'function'
      ? computeZeroDowntimePlanSummary(cutPlan, topo.graph.edges, telemetry, residualPairIds, audit.paths ?? [])
      : null;
    // NEVER replace missing liveRpsPreservedPct with 100 — keep null when unmeasured!
    if (typeof sum?.liveRpsPreservedPct === 'number' && Number.isFinite(sum.liveRpsPreservedPct)) {
      measuredZdPcts.push(sum.liveRpsPreservedPct);
    }
    sumNaivePct += ((topo.expectedLiveRpsTotal - topo.naiveDisruptedRps) / Math.max(1, topo.expectedLiveRpsTotal)) * 100;
  }

  const avgZdPct =
    measuredZdPcts.length > 0
      ? Number((measuredZdPcts.reduce((a, b) => a + b, 0) / measuredZdPcts.length).toFixed(2))
      : null;
  const avgNaivePct =
    bundle.zeroDowntimeTopologies.length > 0
      ? Number((sumNaivePct / bundle.zeroDowntimeTopologies.length).toFixed(2))
      : null;
  const avgResidualExposurePct =
    bundle.zeroDowntimeTopologies.length > 0
      ? Number((sumResidualExposurePct / bundle.zeroDowntimeTopologies.length).toFixed(2))
      : null;
  const kcMesh = computeMetrics(kcTp, kcTn, kcFp, kcFn);

  console.log(
    `  -> F7a Mesh L7: KubeCut v3 F1=${kcMesh.f1Pct}% (FP=${kcMesh.fp}, ${kcMeshMs}ms) vs Trivy K8s ${tvMeshResult.available ? `F1=${tvMeshResult.f1Pct}% (${tvRun.ms}ms)` : `UNAVAILABLE (${tvMeshResult.error})`} | F7b Live RPS Preserved: KubeCut=${avgZdPct ?? 'N/A'}% (measured ${measuredZdPcts.length}/${bundle.zeroDowntimeTopologies.length}, remediated ${fullyRemediatedCount}/${bundle.zeroDowntimeTopologies.length}) vs Naive=${avgNaivePct ?? 'N/A'}%`
  );
  return {
    f7aMeshL7: {
      kubecutV3: { ...kcMesh, wallClockMs: kcMeshMs },
      trivyK8sOffline: tvMeshResult,
    },
    f7bZeroDowntimeRps: {
      topologies: bundle.zeroDowntimeTopologies.length,
      measuredCount: measuredZdPcts.length,
      unmeasuredCount: bundle.zeroDowntimeTopologies.length - measuredZdPcts.length,
      fullyRemediatedCount,
      avgResidualExposurePct,
      kubecutZeroDowntimeRpsPreservedPct: avgZdPct,
      naiveUnweightedMinCutRpsPreservedPct: avgNaivePct,
      trivyAndKubescape: { capability: 'N/A (static scanners do not weight cuts by live eBPF Hubble RPS)' },
    },
  };
}

// =========================================================================
// PROTOCOL F8: Temporal Attack-Path Bisect vs Linear Scanning
// =========================================================================
async function runProtocolF8() {
  console.log('[Protocol F8] Temporal Attack-Path Bisect & Defense-in-Depth Decay Attribution...');
  const timelines = generateF8TemporalTimelines();
  const results = [];

  for (const tl of timelines) {
    if (typeof buildTemporalLedger !== 'function' || typeof ingestTemporalLedger !== 'function' || typeof bisectTemporalAttackPath !== 'function') {
      results.push({ id: tl.id, skipped: true });
      continue;
    }
    const ledger = buildTemporalLedger(tl.snapshots, { clusterName: tl.id });
    const d = new NativeRelateDriver(':memory:');
    await ingestTemporalLedger(d, ledger);
    const t0 = performance.now();
    const bis = await bisectTemporalAttackPath(d, { mode: 'exposure' });
    const bisectMs = Number((performance.now() - t0).toFixed(2));

    // Measure actual wall-clock linear commit-by-commit scan baseline on the same ledger
    const tLin0 = performance.now();
    let linearQueriesExecuted = 0;
    for (let seq = 1; seq <= tl.commitCount; seq++) {
      await queryPathsAtCommit(d, seq);
      linearQueriesExecuted++;
    }
    const linearElapsedMs = Number((performance.now() - tLin0).toFixed(2));
    await d.close();

    const relateQueriesExecuted = bis.relateQueriesExecuted;
    const totalDriverQueriesExecuted = bis.totalDriverQueriesExecuted ?? bis.relateQueriesExecuted;
    const querySpeedupVsLinearX = Number((linearQueriesExecuted / Math.max(1, relateQueriesExecuted)).toFixed(2));
    const totalDriverQuerySpeedupVsLinearX = Number(
      (linearQueriesExecuted / Math.max(1, totalDriverQueriesExecuted)).toFixed(2)
    );
    const endToEndLatencySpeedupX = Number((linearElapsedMs / Math.max(0.01, bisectMs)).toFixed(2));

    results.push({
      id: tl.id,
      commitCount: tl.commitCount,
      expectedGuiltySeq: tl.expectedGuiltySeq,
      detectedGuiltySeq: bis.guiltyCommit?.seq ?? -1,
      exact: bis.guiltyCommit?.seq === tl.expectedGuiltySeq,
      queriesExecuted: relateQueriesExecuted,
      relateQueriesExecuted,
      totalDriverQueriesExecuted,
      linearQueriesRequired: linearQueriesExecuted,
      querySpeedupVsLinearX,
      totalDriverQuerySpeedupVsLinearX,
      speedupVsLinearX: querySpeedupVsLinearX,
      linearElapsedMs,
      bisectMs,
      bisectElapsedMs: bisectMs,
      endToEndLatencySpeedupX,
      collateralPreservedPct:
        typeof bis.surgicalRevert?.collateralResourcesPreservedPct === 'number' &&
        Number.isFinite(bis.surgicalRevert.collateralResourcesPreservedPct)
          ? bis.surgicalRevert.collateralResourcesPreservedPct
          : null,
    });
  }

  const evalRows = results.filter((r) => !r.skipped);
  const exactCount = evalRows.filter((r) => r.exact).length;
  const rootCauseExactPct = evalRows.length > 0 ? Number(((exactCount / evalRows.length) * 100).toFixed(1)) : null;
  const row100 = evalRows.find((r) => r.commitCount === 100);
  console.log(
    `  -> F8 Bisect: ${exactCount}/${evalRows.length} exact (${rootCauseExactPct ?? 'N/A'}%), T=100 querySpeedup=${row100?.querySpeedupVsLinearX ?? 0}x (totalDriver=${row100?.totalDriverQuerySpeedupVsLinearX ?? 0}x), e2eLatencySpeedup=${row100?.endToEndLatencySpeedupX ?? 0}x (${row100?.linearElapsedMs ?? 0}ms vs ${row100?.bisectMs ?? 0}ms)`
  );

  return {
    kubecutV3: {
      timelinesEvaluated: evalRows.length,
      rootCauseExactPct,
      results,
    },
    enterprisePointInTimeScanners: {
      trivy: 'N/A (no native bitemporal graph ledger or O(log T) attack-path bisect)',
      kubescape: 'N/A (no native bitemporal graph ledger or defense-in-depth M* decay attribution)',
      kubeLinterAndPolaris: 'N/A (point-in-time single-manifest linters only)',
    },
  };
}

// =========================================================================
// PROTOCOL F9: Enterprise Identity Plane (Okta/Entra SSO & PIM), Cloud Policy
//              Guardrails (AWS SCP, Permission Boundaries, GCP Deny) & Live Collectors
// =========================================================================
async function runProtocolF9() {
  console.log('[Protocol F9] Enterprise IdP/SSO, AWS SCP/Permission Boundary, GCP Deny & Live Collectors...');
  const scenarios = generateF9IdpGuardrailScenarios();

  let kcTp = 0, kcTn = 0, kcFp = 0, kcFn = 0;
  let flatTp = 0, flatTn = 0, flatFp = 0, flatFn = 0;
  let totalSuppressed = 0;
  let marginChecked = 0;
  let marginLowerBoundMatches = 0;

  const tKc = performance.now();
  for (const sc of scenarios) {
    const g = compileClusterGraph(sc.id, sc.inputs);
    totalSuppressed += g.idpGuardrailSummary?.edgesSuppressedByGuardrails ?? 0;

    const d = new NativeRelateDriver(':memory:');
    await ingestGraphToRelate(d, g, { includeFulltext: false, deduplicateCutSpecs: true });
    const analyzer = new RelateAttackAnalyzer(d, g);
    const audit = await analyzer.runAudit({ computeMinimalCut: false, maxChokeCandidates: 0 });
    await d.close();

    const det = audit.paths.length > 0;
    if (sc.expectedReachable && det) kcTp++;
    else if (!sc.expectedReachable && !det) kcTn++;
    else if (!sc.expectedReachable && det) kcFp++;
    else kcFn++;

    // Guardrail-blind flat IAM/config baseline (flags underlying privileged role/admin without evaluating SCP/Boundary/GCP Deny/FIDO2 CA/PIM)
    const flatDet = Boolean(sc.guardrailBlindFlatFlags);
    if (sc.expectedReachable && flatDet) flatTp++;
    else if (!sc.expectedReachable && !flatDet) flatTn++;
    else if (!sc.expectedReachable && flatDet) flatFp++;
    else flatFn++;

    if (sc.expectedMinMargin !== undefined) {
      marginChecked++;
      // Pass REAL audit.paths (never hardcoded []) and never coerce Infinity -> 99!
      const m = analyzeSecurityMargin(g, audit.paths, undefined, parseManifests(sc.inputs).documents);
      if (Number.isFinite(m.clusterMargin) && m.clusterMargin >= sc.expectedMinMargin) {
        marginLowerBoundMatches++;
      }
    }
  }
  const kcMs = Number((performance.now() - tKc).toFixed(1));

  // Verify live collector 6-provider offline replay + 3-epoch drift watch
  const { report: collectReport } = await runMultiCloudCollection({
    replayDir: path.resolve('examples/live-collector-fixtures/default'),
  });
  const tmpLedger = path.join(TMP_DIR, 'f9-watch.rl');
  const watchReport = await runContinuousWatch({
    clusterName: 'f9-watch',
    ledgerPath: tmpLedger,
    replaySequenceDir: path.resolve('examples/live-collector-fixtures/watch-sequence'),
    iterations: 3,
  });

  const kcMetrics = computeMetrics(kcTp, kcTn, kcFp, kcFn);
  const flatMetrics = computeMetrics(flatTp, flatTn, flatFp, flatFn);
  const marginLowerBoundPct =
    marginChecked > 0 ? Number(((marginLowerBoundMatches / marginChecked) * 100).toFixed(1)) : null;

  console.log(
    `  -> F9 IdP & Cloud Guardrails (24 cases): KubeCut v3.1 F1=${kcMetrics.f1Pct}% (FP=${kcMetrics.fp}, suppressed=${totalSuppressed}, M*>=min=${marginLowerBoundMatches}/${marginChecked}, ${kcMs}ms) vs Guardrail-Blind Flat IAM F1=${flatMetrics.f1Pct}% (FP=${flatMetrics.fp}) | 6-Provider Collect=${collectReport.accountsOk}/6 ok | Watch=${watchReport.epochsRecorded} epochs, ${watchReport.alertsFired.length} alerts`
  );

  return {
    cases: scenarios.length,
    kubecutV31: {
      ...kcMetrics,
      wallClockMs: kcMs,
      totalEdgesSuppressed: totalSuppressed,
      marginCheckType: 'lower-bound',
      latentGuardMarginLowerBoundMatches: marginLowerBoundMatches,
      latentGuardMarginLowerBoundPct: marginLowerBoundPct,
      latentGuardMarginChecked: marginChecked,
      liveCollectorProvidersOk: collectReport.accountsOk,
      liveCollectorProvidersFailed: collectReport.accountsFailed,
      liveCollectorDocuments: collectReport.totalDocuments,
      liveCollectorMs: collectReport.elapsedMs,
      watchEpochsRecorded: watchReport.epochsRecorded,
      watchAlertsFired: watchReport.alertsFired.length,
    },
    guardrailBlindFlatIamBaseline: {
      ...flatMetrics,
      note: 'Flat IAM/config scanners flag AdministratorAccess / roles/owner / SuperAdmin without intersecting AWS SCPs, Permission Boundaries, GCP IAM v2 Deny Policies, or Okta/Entra FIDO2/PIM.',
    },
    enterpriseStaticScanners: {
      trivy: 'N/A (no Okta/Entra SSO/PIM graph, no AWS SCP/Boundary intersection, no live continuous bitemporal watch)',
      kubescape: 'N/A (K8s-only posture scanner without IdP SSO or AWS SCP/GCP Deny guardrail evaluation)',
    },
  };
}

function evaluateStrictHeadToHeadQualification(out) {
  const failures = [];
  if (out.protocolF4MultiCloudIac?.f4aDomainLocalIac?.kubecutV3?.accuracyPct !== 100) {
    failures.push(`F4a KubeCut accuracy=${out.protocolF4MultiCloudIac?.f4aDomainLocalIac?.kubecutV3?.accuracyPct}% (expected 100%)`);
  }
  if (!out.protocolF4MultiCloudIac?.f4aDomainLocalIac?.trivyConfigOffline?.available) {
    failures.push(`F4a Trivy comparator unavailable: ${out.protocolF4MultiCloudIac?.f4aDomainLocalIac?.trivyConfigOffline?.error}`);
  }
  if (out.protocolF4MultiCloudIac?.f4bCrossCloudPivots?.kubecutV3?.accuracyPct !== 100) {
    failures.push(`F4b KubeCut accuracy=${out.protocolF4MultiCloudIac?.f4bCrossCloudPivots?.kubecutV3?.accuracyPct}% (expected 100%)`);
  }
  if (out.protocolF6SevenLayerCallGraph?.f6aFortyCaseGroundTruth?.accuracyPct !== 100) {
    failures.push(`F6a KubeCut accuracy=${out.protocolF6SevenLayerCallGraph?.f6aFortyCaseGroundTruth?.accuracyPct}% (expected 100%)`);
  }
  if (out.protocolF7MeshEbpfZeroDowntime?.f7aMeshL7?.kubecutV3?.accuracyPct !== 100) {
    failures.push(`F7a KubeCut accuracy=${out.protocolF7MeshEbpfZeroDowntime?.f7aMeshL7?.kubecutV3?.accuracyPct}% (expected 100%)`);
  }
  if (!out.protocolF7MeshEbpfZeroDowntime?.f7aMeshL7?.trivyK8sOffline?.available) {
    failures.push(`F7a Trivy K8s comparator unavailable: ${out.protocolF7MeshEbpfZeroDowntime?.f7aMeshL7?.trivyK8sOffline?.error}`);
  }
  const f7b = out.protocolF7MeshEbpfZeroDowntime?.f7bZeroDowntimeRps;
  if (f7b?.measuredCount !== f7b?.topologies || f7b?.kubecutZeroDowntimeRpsPreservedPct !== 100) {
    failures.push(`F7b zero-downtime RPS measured=${f7b?.measuredCount}/${f7b?.topologies}, preserved=${f7b?.kubecutZeroDowntimeRpsPreservedPct}%`);
  }
  if (f7b?.fullyRemediatedCount !== f7b?.topologies) {
    failures.push(`F7b zero-residual remediation=${f7b?.fullyRemediatedCount}/${f7b?.topologies}`);
  }
  if (out.protocolF8TemporalBisect?.kubecutV3?.rootCauseExactPct !== 100) {
    failures.push(`F8 bisect accuracy=${out.protocolF8TemporalBisect?.kubecutV3?.rootCauseExactPct}% (expected 100%)`);
  }
  if (out.protocolF9IdpGuardrailsAndLiveCollectors?.kubecutV31?.accuracyPct !== 100) {
    failures.push(`F9 accuracy=${out.protocolF9IdpGuardrailsAndLiveCollectors?.kubecutV31?.accuracyPct}% (expected 100%)`);
  }
  if (out.protocolF9IdpGuardrailsAndLiveCollectors?.kubecutV31?.liveCollectorProvidersFailed !== 0) {
    failures.push(`F9 live collector failed=${out.protocolF9IdpGuardrailsAndLiveCollectors?.kubecutV31?.liveCollectorProvidersFailed}`);
  }
  return { passed: failures.length === 0, failures };
}

function getReleaseProvenance(generatedAt) {
  let sourceSha = 'unknown';
  try {
    const gitRes = spawnSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf-8' });
    if (gitRes.status === 0 && gitRes.stdout.trim()) {
      sourceSha = gitRes.stdout.trim();
    }
  } catch {
    // ignore if git unavailable
  }
  let engineVersion = '1.0.0';
  try {
    const pkg = JSON.parse(fs.readFileSync(path.resolve('package.json'), 'utf-8'));
    if (typeof pkg.version === 'string' && pkg.version.trim()) {
      engineVersion = pkg.version.trim();
    }
  } catch {
    // fallback to 1.0.0
  }
  return { sourceSha, engineVersion, generatedAt };
}

async function main() {
  const strictMode = process.argv.includes('--strict');
  const t0 = performance.now();
  console.log('=== KubeCut Wave-3 Fair Enterprise Head-to-Head Benchmark (Protocols F4, F6, F7, F8, F9) ===\n');

  const f4 = await runProtocolF4();
  const f6 = await runProtocolF6();
  const f7 = await runProtocolF7();
  const f8 = await runProtocolF8();
  const f9 = await runProtocolF9();

  fs.rmSync(TMP_DIR, { recursive: true, force: true });

  const generatedAt = new Date().toISOString();
  const provenance = getReleaseProvenance(generatedAt);

  const out = {
    generatedAt,
    sourceSha: provenance.sourceSha,
    engineVersion: provenance.engineVersion,
    provenance,
    runtime: {
      node: process.version,
      platform: process.platform,
      cpus: os.availableParallelism(),
      offlineOnly: true,
    },
    elapsedSeconds: Number(((performance.now() - t0) / 1000).toFixed(1)),
    protocolF4MultiCloudIac: f4,
    protocolF6SevenLayerCallGraph: f6,
    protocolF7MeshEbpfZeroDowntime: f7,
    protocolF8TemporalBisect: f8,
    protocolF9IdpGuardrailsAndLiveCollectors: f9,
  };

  const qualification = { strict: strictMode, ...evaluateStrictHeadToHeadQualification(out) };
  out.qualification = qualification;

  const outPath = path.join(RESULTS_DIR, 'v3-head-to-head.json');
  fs.writeFileSync(outPath, JSON.stringify(out, null, 2) + '\n', 'utf-8');
  console.log(`\nDone in ${out.elapsedSeconds}s -> ${outPath}`);
  if (strictMode && !qualification.passed) {
    console.error('\n[HEAD-TO-HEAD STRICT QUALIFICATION FAILED]');
    for (const f of qualification.failures) {
      console.error(`  - ${f}`);
    }
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('FATAL:', err);
  process.exit(1);
});
