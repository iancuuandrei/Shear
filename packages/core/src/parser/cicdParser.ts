import { LineCounter, isMap, isPair, isScalar, isSeq, parseAllDocuments } from 'yaml';
import type {
  ArgoCdAppProject,
  ArgoCdApplication,
  ArgoCdConfig,
  CicdBundle,
  CicdWorkflow,
  CicdWorkflowJob,
  CicdWorkflowStep,
  FluxReconciler,
  FluxSource,
  GithubOidcTrust,
} from '../model/types.js';
import type { ParsedDocument, SourceInput } from './k8sParser.js';

export type CicdInputFormat =
  | 'github-actions'
  | 'github-oidc-iam'
  | 'argocd'
  | 'flux'
  | 'kustomize-overlay';

/** Enriched step metadata (structurally compatible with CicdWorkflowStep). */
export interface ParsedCicdWorkflowStep extends CicdWorkflowStep {
  id?: string;
  ifExpr?: string;
}

/** Enriched job metadata (structurally compatible with CicdWorkflowJob). */
export interface ParsedCicdWorkflowJob extends CicdWorkflowJob {
  uses?: string;
  ifExpr?: string;
  env?: Record<string, string>;
  secretsInherit?: boolean;
  permissionsDeclared?: boolean;
  steps: ParsedCicdWorkflowStep[];
}

/** Enriched workflow metadata (structurally compatible with CicdWorkflow). */
export interface ParsedCicdWorkflow extends CicdWorkflow {
  workflowName?: string;
  env?: Record<string, string>;
  permissionsDeclared?: boolean;
  triggerBranches?: Record<string, string[]>;
  jobs: ParsedCicdWorkflowJob[];
}

/** Extended bundle with optional Flux controller default SA detection (structurally compatible with CicdBundle). */
export interface ParsedCicdBundle extends CicdBundle {
  workflows: ParsedCicdWorkflow[];
  fluxDefaultServiceAccount?: string;
}

const GHA_WORKFLOW_PATH_RE = /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i;
const ARGOCD_API_RE = /\bargoproj\.io\/v1alpha1\b/;
const ARGOCD_KIND_RE = /^kind:[ \t]*['"]?(Application|ApplicationSet|AppProject)['"]?[ \t]*(?:#.*)?$/m;
const ARGOCD_CM_NAME_RE = /^\s*name:[ \t]*['"]?(argocd-cm|argocd-rbac-cm)['"]?[ \t]*(?:#.*)?$/m;
const FLUX_API_RE = /\b(?:source|kustomize|helm)\.toolkit\.fluxcd\.io\/v[0-9a-z]+\b/;
const FLUX_KIND_RE = /^kind:[ \t]*['"]?(GitRepository|OCIRepository|Kustomization|HelmRelease)['"]?[ \t]*(?:#.*)?$/m;
const KUSTOMIZE_CONFIG_RE = /\bkustomize\.config\.k8s\.io\/v[0-9a-z]+\b/;
const REPO_COMMENT_RE = /#\s*(?:kubecut\.io\/repo|repo)\s*:\s*([^\s#]+)/i;

function asRecord(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
}

function asStringArray(v: unknown): string[] {
  if (Array.isArray(v)) return v.map((x) => String(x));
  if (typeof v === 'string') return [v];
  return [];
}

function safeJsonParse(text: string): unknown {
  const cleaned = text.trim();
  if (!cleaned) return undefined;
  try {
    return JSON.parse(cleaned);
  } catch {
    if (cleaned.startsWith('%7B') || cleaned.startsWith('%7b') || cleaned.startsWith('%5B')) {
      try {
        return JSON.parse(decodeURIComponent(cleaned));
      } catch {
        return undefined;
      }
    }
    return undefined;
  }
}

function stripBom(content: string): string {
  return content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
}

function coerceRunString(rawRun: unknown): string | undefined {
  if (typeof rawRun === 'string') return rawRun;
  const rec = asRecord(rawRun);
  if (rec) {
    // Recover lenient GitHub Actions single-line `run: echo "Label: ${{ ... }}"` parsed as a YAML mapping
    const parts = Object.entries(rec).map(([k, v]) => `${k}: ${v === null || v === undefined ? '' : String(v)}`);
    if (parts.length > 0) return parts.join('\n');
  }
  return undefined;
}

function stringifyRecord(obj: unknown): Record<string, string> | undefined {
  const rec = asRecord(obj);
  if (!rec) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(rec)) {
    if (v === undefined || v === null) continue;
    out[k] = typeof v === 'string' ? v : JSON.stringify(v);
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function normalizePermissions(raw: unknown): {
  perms: Record<string, string>;
  declared: boolean;
} {
  if (raw === undefined || raw === null) {
    return { perms: {}, declared: false };
  }
  if (typeof raw === 'string') {
    const val = raw.trim().toLowerCase();
    if (val === 'write-all') {
      return {
        declared: true,
        perms: {
          '*': 'write',
          contents: 'write',
          packages: 'write',
          'id-token': 'write',
          actions: 'write',
          'pull-requests': 'write',
          issues: 'write',
          'security-events': 'write',
          deployments: 'write',
          statuses: 'write',
        },
      };
    }
    if (val === 'read-all') {
      return {
        declared: true,
        perms: {
          '*': 'read',
          contents: 'read',
          packages: 'read',
          actions: 'read',
          'pull-requests': 'read',
          issues: 'read',
        },
      };
    }
    return { perms: {}, declared: true };
  }
  const rec = asRecord(raw);
  if (!rec) return { perms: {}, declared: false };
  const perms: Record<string, string> = {};
  for (const [k, v] of Object.entries(rec)) {
    if (v === undefined || v === null) continue;
    perms[k.toLowerCase()] = String(v).trim().toLowerCase();
  }
  return { perms, declared: true };
}

function extractTriggers(rawOn: unknown): {
  triggers: string[];
  triggerBranches: Record<string, string[]>;
} {
  const triggers: string[] = [];
  const triggerBranches: Record<string, string[]> = {};
  if (typeof rawOn === 'string') {
    triggers.push(rawOn.trim());
    return { triggers, triggerBranches };
  }
  if (Array.isArray(rawOn)) {
    for (const item of rawOn) {
      if (typeof item === 'string' && item.trim()) {
        triggers.push(item.trim());
      }
    }
    return { triggers, triggerBranches };
  }
  const rec = asRecord(rawOn);
  if (rec) {
    for (const [key, val] of Object.entries(rec)) {
      triggers.push(key);
      const valRec = asRecord(val);
      if (valRec) {
        const branches = asStringArray(valRec.branches);
        if (branches.length > 0) {
          triggerBranches[key] = branches;
        }
      }
    }
  }
  return { triggers, triggerBranches };
}

function extractRunsOn(jobRec: Record<string, unknown>): string[] {
  const rawRunsOn = jobRec['runs-on'];
  const out: string[] = [];

  const pushLabel = (val: string) => {
    const trimmed = val.trim();
    if (trimmed && !out.includes(trimmed)) out.push(trimmed);
  };

  const inspectValue = (v: unknown) => {
    if (typeof v === 'string') {
      pushLabel(v);
    } else if (Array.isArray(v)) {
      for (const item of v) {
        if (typeof item === 'string') pushLabel(item);
      }
    } else {
      const rec = asRecord(v);
      if (rec) {
        if (typeof rec.group === 'string' && rec.group.trim()) {
          pushLabel(`group:${rec.group.trim()}`);
        }
        if (rec.labels !== undefined) {
          for (const lbl of asStringArray(rec.labels)) pushLabel(lbl);
        }
      }
    }
  };

  inspectValue(rawRunsOn);

  // Expand `${{ matrix.<key> }}` references in runs-on when matrix values are static literals
  const joined = out.join(' ');
  const matrixMatches = [...joined.matchAll(/\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}/g)];
  if (matrixMatches.length > 0) {
    const strategy = asRecord(jobRec.strategy);
    const matrix = asRecord(strategy?.matrix);
    if (matrix) {
      const excludedVals = new Set<string>();
      for (const ex of Array.isArray(matrix.exclude) ? matrix.exclude : []) {
        const exRec = asRecord(ex);
        if (!exRec) continue;
        for (const m of matrixMatches) {
          const val = exRec[m[1]];
          if (typeof val === 'string') excludedVals.add(val);
        }
      }
      for (const m of matrixMatches) {
        const key = m[1];
        const dim = matrix[key];
        if (Array.isArray(dim)) {
          for (const d of dim) {
            if (typeof d === 'string' && !excludedVals.has(d)) pushLabel(d);
            else if (Array.isArray(d)) {
              for (const sub of d) if (typeof sub === 'string') pushLabel(sub);
            }
          }
        }
        for (const inc of Array.isArray(matrix.include) ? matrix.include : []) {
          const incRec = asRecord(inc);
          if (!incRec) continue;
          const val = incRec[key];
          if (typeof val === 'string') pushLabel(val);
          else if (Array.isArray(val)) {
            for (const sub of val) if (typeof sub === 'string') pushLabel(sub);
          }
        }
      }
    }
  }

  return out;
}

function inferRepoFromFilenameOrComment(content: string, filename: string): string | undefined {
  const commentM = REPO_COMMENT_RE.exec(content);
  if (commentM) return commentM[1].trim();
  const normPath = filename.replace(/\\/g, '/');
  const idx = normPath.indexOf('/.github/workflows/');
  if (idx > 0) {
    const prefix = normPath.slice(0, idx);
    const parts = prefix.split('/').filter(Boolean);
    if (parts.length >= 2) {
      const org = parts[parts.length - 2];
      const repo = parts[parts.length - 1];
      // Avoid bogus synthetic parent paths like `benchmarks/corpora`
      if (org !== 'corpora' && org !== 'benchmarks' && org !== 'fixtures') {
        return `${org}/${repo}`;
      }
    }
  }
  return undefined;
}

/**
 * Sniffs whether a `SourceInput` contains CI/CD or GitOps manifests/trust policies.
 */
export function sniffCicdFormat(input: SourceInput): CicdInputFormat | null {
  const raw = stripBom(input.content);
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const normFile = input.filename.replace(/\\/g, '/');

  if (GHA_WORKFLOW_PATH_RE.test(normFile)) {
    return 'github-actions';
  }

  if (ARGOCD_API_RE.test(raw) && ARGOCD_KIND_RE.test(raw)) {
    return 'argocd';
  }
  if (/^kind:[ \t]*['"]?ConfigMap['"]?[ \t]*$/m.test(raw) && ARGOCD_CM_NAME_RE.test(raw)) {
    return 'argocd';
  }

  if (FLUX_API_RE.test(raw) && FLUX_KIND_RE.test(raw)) {
    return 'flux';
  }

  if (KUSTOMIZE_CONFIG_RE.test(raw) && /--(?:no-cross-namespace-refs|default-service-account)/.test(raw)) {
    return 'kustomize-overlay';
  }

  if (
    raw.includes('token.actions.githubusercontent.com') ||
    raw.includes('api://AzureADTokenExchange') ||
    (raw.includes('iam.googleapis.com') && raw.includes('attribute.repository'))
  ) {
    return 'github-oidc-iam';
  }

  // Non-K8s YAML heuristic for GitHub Actions workflows placed outside `.github/workflows/`
  if (
    /\.ya?ml$/i.test(normFile) &&
    !/^apiVersion:/m.test(raw) &&
    !/^kind:/m.test(raw) &&
    /^jobs:/m.test(raw) &&
    /^(?:['"]?on['"]?|true):/m.test(raw)
  ) {
    return 'github-actions';
  }

  return null;
}

/**
 * Parses a GitHub Actions workflow YAML file with exact 1-based line tracking
 * for jobs and steps (browser-safe pure TS + `yaml`).
 */
export function parseGithubActionsWorkflow(
  content: string,
  filename: string,
  repoNameHint?: string
): ParsedCicdWorkflow | null {
  const raw = stripBom(content);
  if (!raw.trim()) return null;

  const lineCounter = new LineCounter();
  let docs;
  try {
    docs = parseAllDocuments(raw, { lineCounter, prettyErrors: false });
  } catch {
    return null;
  }

  const doc = docs[0];
  if (!doc || !doc.contents) return null;

  let jsObj: unknown;
  try {
    jsObj = doc.toJS();
  } catch {
    return null;
  }

  const rec = asRecord(jsObj);
  if (!rec) return null;
  // Reject Kubernetes manifests and GitHub composite action.yml files (no `jobs:` block)
  if ('apiVersion' in rec || 'kind' in rec) return null;
  const jobsRec = asRecord(rec.jobs);
  if (!jobsRec) return null;

  // Handle YAML 1.2 `'on'` and YAML 1.1 boolean `'true'` key
  const rawOn = 'on' in rec ? rec.on : 'true' in rec ? rec['true'] : undefined;
  const { triggers, triggerBranches } = extractTriggers(rawOn);
  const wfPerms = normalizePermissions(rec.permissions);
  const wfEnv = stringifyRecord(rec.env);

  // Extract exact line numbers for jobs and steps from the YAML AST
  const jobLineMap = new Map<string, number>();
  const stepLineMap = new Map<string, number[]>();

  if (isMap(doc.contents)) {
    for (const pair of doc.contents.items) {
      if (!isPair(pair) || !isScalar(pair.key) || String(pair.key.value) !== 'jobs') continue;
      if (!isMap(pair.value)) continue;
      for (const jobPair of pair.value.items) {
        if (!isPair(jobPair) || !isScalar(jobPair.key)) continue;
        const jobId = String(jobPair.key.value);
        if (Array.isArray(jobPair.key.range)) {
          jobLineMap.set(jobId, lineCounter.linePos(jobPair.key.range[0]).line);
        }
        if (isMap(jobPair.value)) {
          for (const fieldPair of jobPair.value.items) {
            if (!isPair(fieldPair) || !isScalar(fieldPair.key)) continue;
            if (String(fieldPair.key.value) !== 'steps') continue;
            if (isSeq(fieldPair.value)) {
              const lines: number[] = [];
              for (const item of fieldPair.value.items) {
                const itemNode = item as { range?: [number, number, number?] } | null;
                if (itemNode && Array.isArray(itemNode.range)) {
                  lines.push(lineCounter.linePos(itemNode.range[0]).line);
                } else {
                  lines.push(jobLineMap.get(jobId) ?? 1);
                }
              }
              stepLineMap.set(jobId, lines);
            }
          }
        }
      }
    }
  }

  const jobs: ParsedCicdWorkflowJob[] = [];
  for (const [jobId, rawJob] of Object.entries(jobsRec)) {
    const jobRec = asRecord(rawJob);
    if (!jobRec) continue;

    const jobLine = jobLineMap.get(jobId) ?? 1;
    const jobPerms = normalizePermissions(jobRec.permissions);
    const jobEnv = stringifyRecord(jobRec.env);
    const runsOn = extractRunsOn(jobRec);

    let environment: string | undefined;
    if (typeof jobRec.environment === 'string') {
      environment = jobRec.environment.trim();
    } else {
      const envRec = asRecord(jobRec.environment);
      if (typeof envRec?.name === 'string') environment = envRec.name.trim();
    }

    const rawSteps = Array.isArray(jobRec.steps) ? jobRec.steps : [];
    const astStepLines = stepLineMap.get(jobId) ?? [];
    const steps: ParsedCicdWorkflowStep[] = [];

    for (let i = 0; i < rawSteps.length; i++) {
      const sRec = asRecord(rawSteps[i]);
      if (!sRec) continue;
      steps.push({
        id: typeof sRec.id === 'string' ? sRec.id : undefined,
        name: typeof sRec.name === 'string' ? sRec.name : undefined,
        uses: typeof sRec.uses === 'string' ? sRec.uses.trim() : undefined,
        run: coerceRunString(sRec.run),
        ifExpr: typeof sRec.if === 'string' ? sRec.if : undefined,
        with: stringifyRecord(sRec.with),
        env: stringifyRecord(sRec.env),
        line: astStepLines[i] ?? jobLine,
      });
    }

    jobs.push({
      id: jobId,
      name: typeof jobRec.name === 'string' ? jobRec.name : undefined,
      runsOn,
      permissions: jobPerms.perms,
      permissionsDeclared: jobPerms.declared,
      environment,
      uses: typeof jobRec.uses === 'string' ? jobRec.uses.trim() : undefined,
      ifExpr: typeof jobRec.if === 'string' ? jobRec.if : undefined,
      env: jobEnv,
      secretsInherit: jobRec.secrets === 'inherit',
      steps,
      line: jobLine,
    });
  }

  return {
    sourceFile: filename,
    workflowName: typeof rec.name === 'string' ? rec.name : undefined,
    repoName: repoNameHint ?? inferRepoFromFilenameOrComment(raw, filename),
    triggers,
    triggerBranches,
    workflowPermissions: wfPerms.perms,
    permissionsDeclared: wfPerms.declared,
    env: wfEnv,
    jobs,
  };
}

// =========================================================================
// GitHub Actions OIDC Trust Policy Parser (AWS / GCP / Azure)
// =========================================================================

function isSubPatternMainOrEnvPinned(sub: string): boolean {
  if (!sub || sub.includes('*') || sub.includes('?')) return false;
  if (/:pull_request\b/i.test(sub)) return false;
  if (/:environment:[^:*?]+$/i.test(sub)) return true;
  if (/:ref:refs\/heads\/(?:main|master|prod(?:uction)?|release\/[^:*?]+)$/i.test(sub)) return true;
  if (/:ref:refs\/tags\/[^:*?]+$/i.test(sub)) return true;
  if (/^repo:[^/:*?]+\/[^/:*?]+:job_workflow_ref:[^*?]+$/i.test(sub)) return true;
  return false;
}

function classifyGithubOidcTrust(params: {
  roleArn: string;
  roleName: string;
  subPatterns: string[];
  audValues: string[];
  conditionOperator: 'StringEquals' | 'StringLike' | 'Missing';
  sourceFile: string;
  sourceLine: number;
}): GithubOidcTrust {
  const { subPatterns, conditionOperator } = params;
  const hasWildcardChar = subPatterns.some((p) => p.includes('*') || p.includes('?'));
  const isWildcard =
    conditionOperator === 'Missing' ||
    subPatterns.length === 0 ||
    hasWildcardChar;
  const isMainOrEnvPinned =
    !isWildcard &&
    subPatterns.length > 0 &&
    subPatterns.every((p) => isSubPatternMainOrEnvPinned(p));

  return {
    ...params,
    isWildcard,
    isMainOrEnvPinned,
  };
}

/**
 * Extracts GitHub Actions OIDC trust details from an AWS IAM AssumeRolePolicyDocument.
 * Returns `null` if the trust document does not reference GitHub Actions OIDC.
 */
export function parseGithubOidcFromAwsTrustDoc(
  rawDoc: unknown,
  roleArn: string,
  roleName: string,
  sourceFile: string,
  sourceLine: number
): GithubOidcTrust | null {
  const doc = typeof rawDoc === 'string' ? safeJsonParse(rawDoc) : rawDoc;
  const rec = asRecord(doc);
  if (!rec) return null;

  const stmts = Array.isArray(rec.Statement)
    ? rec.Statement
    : rec.Statement
      ? [rec.Statement]
      : [];

  let isGithubOidc = false;
  const subPatterns: string[] = [];
  const audValues: string[] = [];
  let sawStringEquals = false;
  let sawStringLike = false;

  for (const rawStmt of stmts) {
    const stmt = asRecord(rawStmt);
    if (!stmt || String(stmt.Effect ?? 'Allow') !== 'Allow') continue;

    const principal = asRecord(stmt.Principal);
    const federatedVals = asStringArray(principal?.Federated);
    const cond = asRecord(stmt.Condition);

    const fedGithub = federatedVals.some((f) =>
      f.toLowerCase().includes('token.actions.githubusercontent.com')
    );

    let condGithub = false;
    if (cond) {
      for (const [opName, opVal] of Object.entries(cond)) {
        const opRec = asRecord(opVal);
        if (!opRec) continue;
        const opLow = opName.toLowerCase();
        const isLikeOp = opLow.includes('stringlike');
        const isEqOp = opLow.includes('stringequals');

        for (const [condKey, condVal] of Object.entries(opRec)) {
          const keyLow = condKey.toLowerCase();
          if (keyLow.includes('token.actions.githubusercontent.com')) {
            condGithub = true;
          }
          if (
            keyLow === 'token.actions.githubusercontent.com:sub' ||
            (fedGithub && keyLow.endsWith(':sub'))
          ) {
            if (isLikeOp) sawStringLike = true;
            else if (isEqOp) sawStringEquals = true;
            for (const v of asStringArray(condVal)) {
              if (!subPatterns.includes(v)) subPatterns.push(v);
            }
          } else if (
            keyLow === 'token.actions.githubusercontent.com:aud' ||
            (fedGithub && keyLow.endsWith(':aud'))
          ) {
            for (const v of asStringArray(condVal)) {
              if (!audValues.includes(v)) audValues.push(v);
            }
          }
        }
      }
    }

    if (fedGithub || condGithub) {
      isGithubOidc = true;
    }
  }

  if (!isGithubOidc) return null;

  const conditionOperator: 'StringEquals' | 'StringLike' | 'Missing' =
    subPatterns.length === 0
      ? 'Missing'
      : sawStringLike
        ? 'StringLike'
        : sawStringEquals
          ? 'StringEquals'
          : 'StringLike';

  return classifyGithubOidcTrust({
    roleArn,
    roleName,
    subPatterns,
    audValues,
    conditionOperator,
    sourceFile,
    sourceLine,
  });
}

function extractBalancedBlock(text: string, openBraceIdx: number): string {
  let depth = 0;
  let inStr = false;
  for (let i = openBraceIdx; i < text.length; i++) {
    const ch = text.charCodeAt(i);
    if (inStr) {
      if (ch === 92) {
        i++;
        continue;
      }
      if (ch === 34) inStr = false;
      continue;
    }
    if (ch === 34) {
      inStr = true;
      continue;
    }
    if (ch === 123) depth++;
    else if (ch === 125) {
      depth--;
      if (depth === 0) return text.slice(openBraceIdx + 1, i);
    }
  }
  return text.slice(openBraceIdx + 1);
}

function lineOfOffset(content: string, offset: number): number {
  let ln = 1;
  for (let i = 0; i < offset; i++) if (content.charCodeAt(i) === 10) ln++;
  return ln;
}

function parseTerraformGithubOidc(content: string, filename: string): GithubOidcTrust[] {
  const out: GithubOidcTrust[] = [];

  // Pass 1: Collect `data "aws_iam_policy_document"` blocks that contain GitHub OIDC trust conditions
  const dataTrustDocs = new Map<
    string,
    { subPatterns: string[]; audValues: string[]; op: 'StringEquals' | 'StringLike' | 'Missing'; line: number }
  >();
  const dataRe = /\bdata\s+"aws_iam_policy_document"\s+"([^"]+)"\s*\{/g;
  let dm: RegExpExecArray | null;
  while ((dm = dataRe.exec(content)) !== null) {
    const body = extractBalancedBlock(content, dm.index + dm[0].length - 1);
    if (!body.includes('token.actions.githubusercontent.com')) continue;
    const subPatterns: string[] = [];
    const audValues: string[] = [];
    let sawLike = false;
    let sawEq = false;
    const condRe = /\bcondition\s*\{/g;
    let cm: RegExpExecArray | null;
    while ((cm = condRe.exec(body)) !== null) {
      const cBody = extractBalancedBlock(body, cm.index + cm[0].length - 1);
      const testM = /\btest\s*=\s*"([^"]+)"/.exec(cBody);
      const varM = /\bvariable\s*=\s*"([^"]+)"/.exec(cBody);
      const valsM = /\bvalues\s*=\s*\[([\s\S]*?)\]/.exec(cBody);
      if (!varM || !valsM) continue;
      const variable = varM[1].toLowerCase();
      const testOp = (testM?.[1] ?? '').toLowerCase();
      const vals = [...valsM[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
      if (variable.endsWith(':sub')) {
        if (testOp.includes('like')) sawLike = true;
        else if (testOp.includes('equals')) sawEq = true;
        subPatterns.push(...vals);
      } else if (variable.endsWith(':aud')) {
        audValues.push(...vals);
      }
    }
    dataTrustDocs.set(dm[1], {
      subPatterns,
      audValues,
      op: subPatterns.length === 0 ? 'Missing' : sawLike ? 'StringLike' : sawEq ? 'StringEquals' : 'StringLike',
      line: lineOfOffset(content, dm.index),
    });
  }

  // Pass 2: AWS `aws_iam_role` resources
  const roleRe = /\bresource\s+"aws_iam_role"\s+"([^"]+)"\s*\{/g;
  let rm: RegExpExecArray | null;
  while ((rm = roleRe.exec(content)) !== null) {
    const label = rm[1];
    const line = lineOfOffset(content, rm.index);
    const body = extractBalancedBlock(content, rm.index + rm[0].length - 1);
    const nameM = /\bname\s*=\s*"([^"]+)"/.exec(body);
    const roleName = nameM ? nameM[1] : label;
    const roleArn = `arn:aws:iam::000000000000:role/${roleName}`;

    // 2a. Heredoc assume_role_policy
    const heredocM = /assume_role_policy\s*=\s*<<-?([A-Za-z0-9_]+)\r?\n([\s\S]*?)\r?\n[ \t]*\1\b/.exec(body);
    if (heredocM) {
      const trust = parseGithubOidcFromAwsTrustDoc(heredocM[2], roleArn, roleName, filename, line);
      if (trust) {
        out.push(trust);
        continue;
      }
    }

    // 2b. data.aws_iam_policy_document reference
    const dataRefM = /assume_role_policy\s*=\s*data\.aws_iam_policy_document\.([A-Za-z0-9_-]+)\.json/.exec(body);
    if (dataRefM && dataTrustDocs.has(dataRefM[1])) {
      const d = dataTrustDocs.get(dataRefM[1])!;
      out.push(
        classifyGithubOidcTrust({
          roleArn,
          roleName,
          subPatterns: d.subPatterns,
          audValues: d.audValues,
          conditionOperator: d.op,
          sourceFile: filename,
          sourceLine: line,
        })
      );
      continue;
    }

    // 2c. jsonencode(...) assume_role_policy containing token.actions.githubusercontent.com
    if (body.includes('token.actions.githubusercontent.com')) {
      const subPatterns: string[] = [];
      const audValues: string[] = [];
      const isLike = /\bStringLike\b/i.test(body);
      const isEq = /\bStringEquals\b/i.test(body);
      for (const m of body.matchAll(/"token\.actions\.githubusercontent\.com:sub"\s*[:=]\s*"([^"]+)"/gi)) {
        subPatterns.push(m[1]);
      }
      for (const m of body.matchAll(/"token\.actions\.githubusercontent\.com:sub"\s*[:=]\s*\[([\s\S]*?)\]/gi)) {
        for (const q of m[1].matchAll(/"([^"]+)"/g)) subPatterns.push(q[1]);
      }
      for (const m of body.matchAll(/"token\.actions\.githubusercontent\.com:aud"\s*[:=]\s*"([^"]+)"/gi)) {
        audValues.push(m[1]);
      }
      out.push(
        classifyGithubOidcTrust({
          roleArn,
          roleName,
          subPatterns,
          audValues,
          conditionOperator:
            subPatterns.length === 0 ? 'Missing' : isLike ? 'StringLike' : isEq ? 'StringEquals' : 'StringLike',
          sourceFile: filename,
          sourceLine: line,
        })
      );
    }
  }

  // Pass 3: GCP Workload Identity Pool Provider + Azure Federated Identity Credential
  const gcpRe = /\bresource\s+"google_iam_workload_identity_pool_provider"\s+"([^"]+)"\s*\{/g;
  let gm: RegExpExecArray | null;
  while ((gm = gcpRe.exec(content)) !== null) {
    const body = extractBalancedBlock(content, gm.index + gm[0].length - 1);
    if (!body.includes('token.actions.githubusercontent.com')) continue;
    const line = lineOfOffset(content, gm.index);
    const condM = /\battribute_condition\s*=\s*"([^"]+)"/.exec(body);
    const condStr = condM?.[1] ?? '';
    const subPatterns: string[] = [];
    const repoM = /attribute\.repository\s*==\s*'([^']+)'/.exec(condStr);
    const refM = /assertion\.ref\s*==\s*'([^']+)'/.exec(condStr);
    const ownerM = /attribute\.repository_owner\s*==\s*'([^']+)'/.exec(condStr);
    if (repoM && refM) {
      subPatterns.push(`repo:${repoM[1]}:ref:${refM[1]}`);
    } else if (repoM) {
      subPatterns.push(`repo:${repoM[1]}:*`);
    } else if (ownerM) {
      subPatterns.push(`repo:${ownerM[1]}/*`);
    }
    const name = gm[1];
    out.push(
      classifyGithubOidcTrust({
        roleArn: `gcp-wif:${name}`,
        roleName: name,
        subPatterns,
        audValues: [],
        conditionOperator: subPatterns.length === 0 ? 'Missing' : subPatterns.some((s) => s.includes('*')) ? 'StringLike' : 'StringEquals',
        sourceFile: filename,
        sourceLine: line,
      })
    );
  }

  const azRe = /\bresource\s+"azurerm_federated_identity_credential"\s+"([^"]+)"\s*\{/g;
  let am: RegExpExecArray | null;
  while ((am = azRe.exec(content)) !== null) {
    const body = extractBalancedBlock(content, am.index + am[0].length - 1);
    if (!body.includes('token.actions.githubusercontent.com')) continue;
    const line = lineOfOffset(content, am.index);
    const subM = /\bsubject\s*=\s*"([^"]+)"/.exec(body);
    const audM = /\baudience\s*=\s*\[([\s\S]*?)\]/.exec(body);
    const nameM = /\bname\s*=\s*"([^"]+)"/.exec(body);
    const roleName = nameM?.[1] ?? am[1];
    const subPatterns = subM ? [subM[1]] : [];
    const audValues = audM ? [...audM[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]) : [];
    out.push(
      classifyGithubOidcTrust({
        roleArn: `azure-fic:${roleName}`,
        roleName,
        subPatterns,
        audValues,
        conditionOperator: subPatterns.length === 0 ? 'Missing' : subPatterns.some((s) => s.includes('*')) ? 'StringLike' : 'StringEquals',
        sourceFile: filename,
        sourceLine: line,
      })
    );
  }

  return out;
}

/**
 * Parses GitHub Actions OIDC trust policies from raw JSON, Terraform (.tf),
 * or KubeCut `CloudIAMRole` YAML/JSON documents.
 */
export function parseGithubOidcTrustsFromContent(content: string, filename: string): GithubOidcTrust[] {
  const raw = stripBom(content);
  const trimmed = raw.trim();
  if (!trimmed) return [];

  if (/\.tf$/i.test(filename) || /\b(?:resource|data)\s+"(?:aws_iam_|google_iam_|azurerm_federated_)/.test(trimmed)) {
    return parseTerraformGithubOidc(raw, filename);
  }

  const out: GithubOidcTrust[] = [];

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    const parsed = safeJsonParse(trimmed);
    const items = Array.isArray(parsed) ? parsed : parsed ? [parsed] : [];
    for (const item of items) {
      const rec = asRecord(item);
      if (!rec) continue;
      // AWS get-account-authorization-details JSON
      if (Array.isArray(rec.RoleDetailList)) {
        for (const r of rec.RoleDetailList) {
          const rr = asRecord(r);
          if (!rr?.RoleName) continue;
          const arn = String(rr.Arn ?? `arn:aws:iam::000000000000:role/${rr.RoleName}`);
          const trust = parseGithubOidcFromAwsTrustDoc(
            rr.AssumeRolePolicyDocument,
            arn,
            String(rr.RoleName),
            filename,
            1
          );
          if (trust) out.push(trust);
        }
        continue;
      }
      // Raw AWS IAM trust policy JSON
      if (rec.Statement) {
        const baseName = filename.replace(/^.*[\\/]/, '').replace(/\.[^.]+$/, '');
        const trust = parseGithubOidcFromAwsTrustDoc(
          rec,
          `arn:aws:iam::000000000000:role/${baseName}`,
          baseName,
          filename,
          1
        );
        if (trust) out.push(trust);
        continue;
      }
      // CloudIAMRole JSON
      if (rec.kind === 'CloudIAMRole') {
        const trust = parseCloudIamRoleGithubOidc(rec, filename, 1);
        if (trust) out.push(trust);
      }
    }
    return out;
  }

  // Multi-document YAML containing CloudIAMRole with GitHub OIDC trustPolicy
  if (raw.includes('CloudIAMRole') && raw.includes('token.actions.githubusercontent.com')) {
    const lineCounter = new LineCounter();
    try {
      const docs = parseAllDocuments(raw, { lineCounter, prettyErrors: false });
      for (const doc of docs) {
        const js = asRecord(doc.toJS());
        if (!js || js.kind !== 'CloudIAMRole') continue;
        const line =
          doc.contents && Array.isArray(doc.contents.range)
            ? lineCounter.linePos(doc.contents.range[0]).line
            : 1;
        const trust = parseCloudIamRoleGithubOidc(js, filename, line);
        if (trust) out.push(trust);
      }
    } catch {
      // Ignore malformed YAML handled elsewhere
    }
  }

  return out;
}

function parseCloudIamRoleGithubOidc(
  rec: Record<string, unknown>,
  filename: string,
  line: number
): GithubOidcTrust | null {
  const meta = asRecord(rec.metadata);
  const spec = asRecord(rec.spec);
  const roleName = String(meta?.name ?? '');
  if (!roleName) return null;
  const roleArn = String(rec.arn ?? spec?.arn ?? `arn:aws:iam::000000000000:role/${roleName}`);
  const rawTrust = spec?.trustPolicy ?? rec.trustPolicy;
  const tpRec = asRecord(rawTrust);
  if (!tpRec) return null;

  if (tpRec.Statement) {
    return parseGithubOidcFromAwsTrustDoc(tpRec, roleArn, roleName, filename, line);
  }

  // Structured KubeCut CloudIAMRole trustPolicy shorthand
  const provider = String(tpRec.oidcProvider ?? '').toLowerCase();
  const subPat = tpRec.oidcSubPattern ? String(tpRec.oidcSubPattern) : undefined;
  const githubSubs = asStringArray(tpRec.githubSubPatterns ?? (subPat && subPat.startsWith('repo:') ? subPat : []));
  if (provider === 'github-actions' || provider.includes('token.actions.githubusercontent.com') || githubSubs.length > 0) {
    const opRaw = String(tpRec.conditionOperator ?? '');
    const conditionOperator: 'StringEquals' | 'StringLike' | 'Missing' =
      githubSubs.length === 0
        ? 'Missing'
        : opRaw === 'StringEquals' || opRaw === 'StringLike' || opRaw === 'Missing'
          ? opRaw
          : githubSubs.some((s) => s.includes('*')) || tpRec.wildcardSub === true
            ? 'StringLike'
            : 'StringEquals';
    return classifyGithubOidcTrust({
      roleArn,
      roleName,
      subPatterns: githubSubs,
      audValues: asStringArray(tpRec.audValues ?? tpRec.githubAudValues),
      conditionOperator,
      sourceFile: filename,
      sourceLine: line,
    });
  }

  return null;
}

// =========================================================================
// ArgoCD & Flux CD CRD / ConfigMap Parser
// =========================================================================

function extractArgoApplication(
  rec: Record<string, unknown>,
  sourceFile: string,
  sourceLine: number
): ArgoCdApplication | null {
  const kind = String(rec.kind ?? '');
  if (kind !== 'Application' && kind !== 'ApplicationSet') return null;
  const apiVersion = String(rec.apiVersion ?? '');
  if (apiVersion && !apiVersion.includes('argoproj.io')) return null;

  const meta = asRecord(rec.metadata);
  const name = String(meta?.name ?? '');
  if (!name) return null;
  const namespace = String(meta?.namespace ?? 'argocd');
  const spec = asRecord(rec.spec);
  if (!spec) return null;

  let appSpec = spec;
  let hasPrGenerator = false;
  let prGeneratorTrustedFilter = false;

  if (kind === 'ApplicationSet') {
    const tmpl = asRecord(spec.template);
    const tmplSpec = asRecord(tmpl?.spec);
    if (tmplSpec) appSpec = tmplSpec;

    for (const rawGen of Array.isArray(spec.generators) ? spec.generators : []) {
      const gen = asRecord(rawGen);
      if (!gen) continue;
      const prGen = asRecord(gen.pullRequest);
      if (prGen) {
        hasPrGenerator = true;
        // Maintainer-controlled PR labels (GitHub/GitLab/Gitea) gate untrusted fork PRs
        const gh = asRecord(prGen.github);
        const gl = asRecord(prGen.gitlab);
        const gt = asRecord(prGen.gitea);
        const bb = asRecord(prGen.bitbucketServer);
        const labels = [
          ...asStringArray(gh?.labels),
          ...asStringArray(gl?.labels),
          ...asStringArray(gt?.labels),
          ...asStringArray(bb?.labels),
        ].filter(Boolean);
        if (labels.length > 0) {
          prGeneratorTrustedFilter = true;
        }
      }
    }
  }

  const project = String(appSpec.project ?? 'default').trim() || 'default';
  const repoUrls: string[] = [];

  const singleSrc = asRecord(appSpec.source);
  if (typeof singleSrc?.repoURL === 'string' && singleSrc.repoURL.trim()) {
    repoUrls.push(singleSrc.repoURL.trim());
  }
  for (const rawSrc of Array.isArray(appSpec.sources) ? appSpec.sources : []) {
    const s = asRecord(rawSrc);
    if (typeof s?.repoURL === 'string' && s.repoURL.trim() && !repoUrls.includes(s.repoURL.trim())) {
      repoUrls.push(s.repoURL.trim());
    }
  }

  const dest = asRecord(appSpec.destination);
  const destinationNamespace = typeof dest?.namespace === 'string' ? dest.namespace.trim() : undefined;
  const destinationServer = typeof dest?.server === 'string' ? dest.server.trim() : undefined;
  const syncPolicy = asRecord(appSpec.syncPolicy);
  const automatedSync = syncPolicy !== undefined && syncPolicy.automated !== undefined && syncPolicy.automated !== null && syncPolicy.automated !== false;

  return {
    kind,
    name,
    namespace,
    project,
    repoUrls,
    destinationNamespace,
    destinationServer,
    automatedSync,
    hasPrGenerator,
    prGeneratorTrustedFilter,
    sourceFile,
    sourceLine,
  };
}

function extractArgoProject(
  rec: Record<string, unknown>,
  sourceFile: string,
  sourceLine: number
): ArgoCdAppProject | null {
  if (rec.kind !== 'AppProject') return null;
  const apiVersion = String(rec.apiVersion ?? '');
  if (apiVersion && !apiVersion.includes('argoproj.io')) return null;

  const meta = asRecord(rec.metadata);
  const name = String(meta?.name ?? '');
  if (!name) return null;
  const namespace = String(meta?.namespace ?? 'argocd');
  const spec = asRecord(rec.spec) ?? {};

  const parseResourceList = (raw: unknown): Array<{ group: string; kind: string }> => {
    const out: Array<{ group: string; kind: string }> = [];
    for (const item of Array.isArray(raw) ? raw : []) {
      const r = asRecord(item);
      if (!r) continue;
      out.push({
        group: String(r.group ?? ''),
        kind: String(r.kind ?? ''),
      });
    }
    return out;
  };

  const destinations: Array<{ server?: string; name?: string; namespace?: string }> = [];
  for (const item of Array.isArray(spec.destinations) ? spec.destinations : []) {
    const d = asRecord(item);
    if (!d) continue;
    destinations.push({
      server: typeof d.server === 'string' ? d.server : undefined,
      name: typeof d.name === 'string' ? d.name : undefined,
      namespace: typeof d.namespace === 'string' ? d.namespace : undefined,
    });
  }

  return {
    name,
    namespace,
    sourceRepos: asStringArray(spec.sourceRepos),
    destinations,
    clusterResourceWhitelist: parseResourceList(spec.clusterResourceWhitelist),
    clusterResourceBlacklist: parseResourceList(spec.clusterResourceBlacklist),
    sourceFile,
    sourceLine,
  };
}

function extractFluxSource(
  rec: Record<string, unknown>,
  sourceFile: string,
  sourceLine: number
): FluxSource | null {
  const kind = String(rec.kind ?? '');
  const apiVersion = String(rec.apiVersion ?? '');
  if (kind !== 'GitRepository' && kind !== 'OCIRepository') return null;
  if (!apiVersion.startsWith('source.toolkit.fluxcd.io/')) return null;

  const meta = asRecord(rec.metadata);
  const name = String(meta?.name ?? '');
  const spec = asRecord(rec.spec);
  const url = typeof spec?.url === 'string' ? spec.url.trim() : '';
  if (!name || !url) return null;

  return {
    kind,
    name,
    namespace: String(meta?.namespace ?? 'flux-system'),
    url,
    sourceFile,
    sourceLine,
  };
}

function extractFluxReconciler(
  rec: Record<string, unknown>,
  sourceFile: string,
  sourceLine: number
): FluxReconciler | null {
  const kind = String(rec.kind ?? '');
  const apiVersion = String(rec.apiVersion ?? '');

  // Strict API group check: never misparse plain Kustomize (`kustomize.config.k8s.io/v1beta1`)!
  if (kind === 'Kustomization') {
    if (!apiVersion.startsWith('kustomize.toolkit.fluxcd.io/')) return null;
  } else if (kind === 'HelmRelease') {
    if (!apiVersion.startsWith('helm.toolkit.fluxcd.io/')) return null;
  } else {
    return null;
  }

  const meta = asRecord(rec.metadata);
  const name = String(meta?.name ?? '');
  const spec = asRecord(rec.spec);
  if (!name || !spec) return null;

  const namespace = String(meta?.namespace ?? 'flux-system');
  let sourceRef = asRecord(spec.sourceRef);
  if (!sourceRef && kind === 'HelmRelease') {
    const chartSpec = asRecord(asRecord(spec.chart)?.spec);
    sourceRef = asRecord(chartSpec?.sourceRef) ?? asRecord(spec.chartRef);
  }

  const sourceKind = String(sourceRef?.kind ?? (kind === 'HelmRelease' ? 'HelmRepository' : 'GitRepository'));
  const sourceName = String(sourceRef?.name ?? '');
  const sourceNamespace = String(sourceRef?.namespace ?? namespace);
  const serviceAccountName =
    typeof spec.serviceAccountName === 'string' && spec.serviceAccountName.trim()
      ? spec.serviceAccountName.trim()
      : undefined;
  const targetNamespace =
    typeof spec.targetNamespace === 'string' && spec.targetNamespace.trim()
      ? spec.targetNamespace.trim()
      : undefined;

  return {
    kind,
    name,
    namespace,
    sourceKind,
    sourceName,
    sourceNamespace,
    serviceAccountName,
    targetNamespace,
    sourceFile,
    sourceLine,
  };
}

function inspectDeploymentForFluxFlags(
  rec: Record<string, unknown>
): { noCrossNsRefs: boolean; defaultSa?: string } {
  if (rec.kind !== 'Deployment') return { noCrossNsRefs: false };
  const meta = asRecord(rec.metadata);
  const name = String(meta?.name ?? '').toLowerCase();
  if (!name.includes('kustomize-controller') && !name.includes('helm-controller')) {
    return { noCrossNsRefs: false };
  }
  const spec = asRecord(rec.spec);
  const podSpec = asRecord(asRecord(spec?.template)?.spec);
  const containers = Array.isArray(podSpec?.containers) ? podSpec.containers : [];

  let noCrossNsRefs = false;
  let defaultSa: string | undefined;

  for (const rawC of containers) {
    const c = asRecord(rawC);
    if (!c) continue;
    const args = [...asStringArray(c.args), ...asStringArray(c.command)];
    for (const a of args) {
      const trimmed = a.trim();
      if (trimmed === '--no-cross-namespace-refs' || trimmed === '--no-cross-namespace-refs=true') {
        noCrossNsRefs = true;
      }
      const dsa = /^--default-service-account=(.+)$/.exec(trimmed);
      if (dsa && dsa[1].trim()) {
        defaultSa = dsa[1].trim();
      }
    }
  }
  return { noCrossNsRefs, defaultSa };
}

function inspectKustomizeOverlayForFluxFlags(
  rec: Record<string, unknown>
): { noCrossNsRefs: boolean; defaultSa?: string } {
  const apiVersion = String(rec.apiVersion ?? '');
  if (rec.kind !== 'Kustomization' || !apiVersion.startsWith('kustomize.config.k8s.io/')) {
    return { noCrossNsRefs: false };
  }
  const patches = Array.isArray(rec.patches) ? rec.patches : [];
  let noCrossNsRefs = false;
  let defaultSa: string | undefined;

  for (const p of patches) {
    const pRec = asRecord(p);
    if (!pRec) continue;
    const target = asRecord(pRec.target);
    const targetName = String(target?.name ?? '').toLowerCase();
    const patchText = typeof pRec.patch === 'string' ? pRec.patch : JSON.stringify(pRec);
    if (
      targetName.includes('kustomize-controller') ||
      targetName.includes('helm-controller') ||
      patchText.includes('no-cross-namespace-refs')
    ) {
      if (/--no-cross-namespace-refs(?:=true)?\b/.test(patchText) && !/--no-cross-namespace-refs=false\b/.test(patchText)) {
        noCrossNsRefs = true;
      }
      const dsa = /--default-service-account=([A-Za-z0-9_.-]+)/.exec(patchText);
      if (dsa) defaultSa = dsa[1];
    }
  }

  return { noCrossNsRefs, defaultSa };
}

/**
 * Inspects Kubernetes documents and raw Kustomize overlay inputs to determine whether
 * Flux controllers enforce `--no-cross-namespace-refs=true`.
 */
export function extractFluxCrossNsFlagFromDocs(
  k8sDocs: ParsedDocument[] = [],
  rawInputs: SourceInput[] = []
): boolean {
  for (const doc of k8sDocs) {
    if (inspectDeploymentForFluxFlags(doc as unknown as Record<string, unknown>).noCrossNsRefs) {
      return true;
    }
  }
  for (const input of rawInputs) {
    if (KUSTOMIZE_CONFIG_RE.test(input.content) && /--no-cross-namespace-refs(?:=true)?\b/.test(input.content)) {
      if (!/--no-cross-namespace-refs=false\b/.test(input.content)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Parses all CI/CD & GitOps supply-chain artifacts (GitHub Actions YAML, GitHub OIDC trust
 * policies, ArgoCD CRDs/ConfigMaps, Flux CD CRDs, and Kustomize Flux controller overlays)
 * into a unified `CicdBundle` (100% browser-safe, zero `node:*` imports).
 */
export function parseCicdInputs(
  inputs: SourceInput[],
  k8sDocs: ParsedDocument[] = []
): ParsedCicdBundle {
  const workflows: ParsedCicdWorkflow[] = [];
  const githubOidcTrusts: GithubOidcTrust[] = [];
  const argoApplications: ArgoCdApplication[] = [];
  const argoProjects: ArgoCdAppProject[] = [];
  let argoConfig: ArgoCdConfig | undefined;
  const fluxSources: FluxSource[] = [];
  const fluxReconcilers: FluxReconciler[] = [];
  let fluxNoCrossNamespaceRefs = false;
  let fluxDefaultServiceAccount: string | undefined;
  const warnings: string[] = [];

  const seenOidc = new Set<string>();
  const seenArgoApps = new Set<string>();
  const seenArgoProjects = new Set<string>();
  const seenFluxSources = new Set<string>();
  const seenFluxReconcilers = new Set<string>();

  const addOidc = (trust: GithubOidcTrust | null) => {
    if (!trust) return;
    const key = `${trust.roleArn}|${trust.subPatterns.join(',')}|${trust.conditionOperator}`;
    if (seenOidc.has(key)) return;
    seenOidc.add(key);
    githubOidcTrusts.push(trust);
  };

  const mergeArgoConfig = (rec: Record<string, unknown>, sourceFile: string, sourceLine: number) => {
    if (rec.kind !== 'ConfigMap') return;
    const meta = asRecord(rec.metadata);
    const name = String(meta?.name ?? '');
    if (name !== 'argocd-cm' && name !== 'argocd-rbac-cm') return;
    const data = asRecord(rec.data) ?? {};

    if (!argoConfig) {
      argoConfig = {
        anonymousEnabled: false,
        policyDefault: '',
        policyCsvLines: [],
        sourceFile,
        sourceLine,
      };
    }

    if (name === 'argocd-cm') {
      const anon = String(data['users.anonymous.enabled'] ?? '').trim().toLowerCase();
      if (anon === 'true') {
        argoConfig.anonymousEnabled = true;
        argoConfig.sourceFile = sourceFile;
        argoConfig.sourceLine = sourceLine;
      }
    } else if (name === 'argocd-rbac-cm') {
      if (typeof data['policy.default'] === 'string') {
        argoConfig.policyDefault = data['policy.default'].trim();
      }
      if (typeof data['policy.csv'] === 'string') {
        const csvLines = data['policy.csv']
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l.length > 0 && !l.startsWith('#'));
        argoConfig.policyCsvLines.push(...csvLines);
      }
    }
  };

  const ingestYamlOrJsonResource = (
    raw: unknown,
    sourceFile: string,
    sourceLine: number
  ): void => {
    const rec = asRecord(raw);
    if (!rec) return;

    // Unwrap Kubernetes Lists (e.g. `kubectl get applications,appprojects -A -o json`)
    const kind = typeof rec.kind === 'string' ? rec.kind : '';
    if ((kind === 'List' || kind.endsWith('List')) && Array.isArray(rec.items)) {
      for (const item of rec.items) {
        ingestYamlOrJsonResource(item, sourceFile, sourceLine);
      }
      return;
    }

    // ArgoCD CRDs & ConfigMaps
    const argoApp = extractArgoApplication(rec, sourceFile, sourceLine);
    if (argoApp) {
      const key = `${argoApp.kind}:${argoApp.namespace}/${argoApp.name}`;
      if (!seenArgoApps.has(key)) {
        seenArgoApps.add(key);
        argoApplications.push(argoApp);
      }
      return;
    }

    const argoProj = extractArgoProject(rec, sourceFile, sourceLine);
    if (argoProj) {
      const key = `${argoProj.namespace}/${argoProj.name}`;
      if (!seenArgoProjects.has(key)) {
        seenArgoProjects.add(key);
        argoProjects.push(argoProj);
      }
      return;
    }

    mergeArgoConfig(rec, sourceFile, sourceLine);

    // Flux CD CRDs
    const fluxSrc = extractFluxSource(rec, sourceFile, sourceLine);
    if (fluxSrc) {
      const key = `${fluxSrc.kind}:${fluxSrc.namespace}/${fluxSrc.name}`;
      if (!seenFluxSources.has(key)) {
        seenFluxSources.add(key);
        fluxSources.push(fluxSrc);
      }
      return;
    }

    const fluxRec = extractFluxReconciler(rec, sourceFile, sourceLine);
    if (fluxRec) {
      const key = `${fluxRec.kind}:${fluxRec.namespace}/${fluxRec.name}`;
      if (!seenFluxReconcilers.has(key)) {
        seenFluxReconcilers.add(key);
        fluxReconcilers.push(fluxRec);
      }
      return;
    }

    // Flux controller hardening flags in Deployments or Kustomize overlays
    const depFlags = inspectDeploymentForFluxFlags(rec);
    if (depFlags.noCrossNsRefs) fluxNoCrossNamespaceRefs = true;
    if (depFlags.defaultSa) fluxDefaultServiceAccount = depFlags.defaultSa;

    const kustFlags = inspectKustomizeOverlayForFluxFlags(rec);
    if (kustFlags.noCrossNsRefs) fluxNoCrossNamespaceRefs = true;
    if (kustFlags.defaultSa) fluxDefaultServiceAccount = kustFlags.defaultSa;

    // CloudIAMRole with GitHub OIDC trust
    if (rec.kind === 'CloudIAMRole') {
      addOidc(parseCloudIamRoleGithubOidc(rec, sourceFile, sourceLine));
    }
  };

  // 1. Inspect pre-parsed k8sDocs first (supports Stage 2C / caller-supplied ParsedDocuments)
  for (const doc of k8sDocs) {
    ingestYamlOrJsonResource(doc as unknown as Record<string, unknown>, doc.__sourceFile, doc.__sourceLine);
  }

  // 2. Inspect raw SourceInputs (standalone Mode + GitHub Actions YAML + OIDC JSON/TF + GitOps YAML)
  for (const input of inputs) {
    const raw = stripBom(input.content);
    const trimmed = raw.trim();
    if (!trimmed) continue;

    // GitHub OIDC trust policies can co-exist with other IAM/TF/YAML content
    if (
      raw.includes('token.actions.githubusercontent.com') ||
      raw.includes('api://AzureADTokenExchange') ||
      (raw.includes('iam.googleapis.com') && raw.includes('attribute.repository'))
    ) {
      for (const trust of parseGithubOidcTrustsFromContent(raw, input.filename)) {
        addOidc(trust);
      }
    }

    const fmt = sniffCicdFormat(input);

    if (fmt === 'github-actions') {
      const wf = parseGithubActionsWorkflow(raw, input.filename);
      if (wf) {
        workflows.push(wf);
      } else {
        warnings.push(`${input.filename}: skipped malformed or non-workflow GitHub Actions YAML`);
      }
      continue;
    }

    // Skip Terraform files from YAML/JSON K8s CRD parsing (already parsed for OIDC above)
    if (/\.tf$/i.test(input.filename)) continue;

    // Fast path for JSON bundles containing ArgoCD/Flux/K8s/CloudIAMRole resources
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      if (
        raw.includes('argoproj.io') ||
        raw.includes('toolkit.fluxcd.io') ||
        raw.includes('argocd-cm') ||
        raw.includes('argocd-rbac-cm') ||
        raw.includes('kustomize-controller') ||
        raw.includes('helm-controller')
      ) {
        const parsed = safeJsonParse(trimmed);
        if (Array.isArray(parsed)) {
          for (const item of parsed) ingestYamlOrJsonResource(item, input.filename, 1);
        } else if (parsed) {
          ingestYamlOrJsonResource(parsed, input.filename, 1);
        }
      }
      continue;
    }

    // YAML multi-doc pass for ArgoCD, Flux, Flux controller Deployments, or Kustomize overlays
    const mayContainGitOps =
      fmt === 'argocd' ||
      fmt === 'flux' ||
      fmt === 'kustomize-overlay' ||
      raw.includes('argoproj.io') ||
      raw.includes('toolkit.fluxcd.io') ||
      raw.includes('argocd-cm') ||
      raw.includes('argocd-rbac-cm') ||
      raw.includes('kustomize-controller') ||
      raw.includes('helm-controller');

    if (mayContainGitOps) {
      const lineCounter = new LineCounter();
      try {
        const docs = parseAllDocuments(raw, { lineCounter, prettyErrors: false });
        for (const doc of docs) {
          if (doc.errors && doc.errors.length > 0) continue;
          const jsObj = doc.toJS();
          if (!jsObj) continue;
          let line = 1;
          if (doc.contents && Array.isArray(doc.contents.range)) {
            line = lineCounter.linePos(doc.contents.range[0]).line;
          }
          ingestYamlOrJsonResource(jsObj, input.filename, line);
        }
      } catch (err) {
        warnings.push(
          `${input.filename}: GitOps YAML parse warning (${err instanceof Error ? err.message : String(err)})`
        );
      }
    }
  }

  return {
    workflows,
    githubOidcTrusts,
    argoApplications,
    argoProjects,
    argoConfig,
    fluxSources,
    fluxReconcilers,
    fluxNoCrossNamespaceRefs,
    fluxDefaultServiceAccount,
    warnings,
  };
}
