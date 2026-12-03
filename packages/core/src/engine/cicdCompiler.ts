import type {
  ArgoCdAppProject,
  AttackEdgeKind,
  CicdBundle,
  CicdWorkflow,
  CicdWorkflowJob,
  CicdWorkflowStep,
  CompiledGraph,
  CutCategory,
  EdgeEvidenceProvenance,
  EdgeEvidenceState,
  GraphEdge,
  GraphNode,
  RemediationKind,
  Severity,
} from '../model/types.js';
import { TECHNIQUES } from '../model/techniques.js';
import type { ParsedDocument, PolicyRule } from '../parser/k8sParser.js';
import { normalizeGitRepoUrl, normalizeImageRef } from '../parser/imageRef.js';
import type {
  ParsedCicdBundle,
  ParsedCicdWorkflow,
  ParsedCicdWorkflowJob,
  ParsedCicdWorkflowStep,
} from '../parser/cicdParser.js';

export interface CicdCompileOptions {
  /** Optional default GitHub `owner/repo` or full repo URL for local workflow files. */
  repoName?: string;
}

const TZ_CLUSTER_ADMIN = 'tz:cluster-admin';
const TZ_NODE_ROOT = 'tz:node-root';
const INTERNET_ID = 'entry:internet';
const FORK_PR_ENTRY_ID = 'entry:github-fork-pr';

const WORKLOAD_KINDS = new Set([
  'Pod',
  'Deployment',
  'DaemonSet',
  'StatefulSet',
  'ReplicaSet',
  'ReplicationController',
  'Job',
  'CronJob',
]);

const UNTRUSTED_PR_TRIGGERS = new Set([
  'pull_request',
  'pull_request_target',
  'issue_comment',
  'pull_request_review',
  'pull_request_review_comment',
]);

const TRUSTED_FIRST_PARTY_ACTION_OWNERS = new Set([
  'actions',
  'github',
  'aws-actions',
  'google-github-actions',
  'azure',
]);

const KNOWN_KEV_COMPROMISED_ACTIONS: Record<string, { cveId: string; summary: string }> = {
  'tj-actions/changed-files': {
    cveId: 'CVE-2025-30066',
    summary: 'CISA KEV CVE-2025-30066: compromised tj-actions/changed-files tags dumped runner memory & CI secrets.',
  },
  'tj-actions/eslint-changed-files': {
    cveId: 'CVE-2025-30066',
    summary: 'Linked to CISA KEV CVE-2025-30066 tj-actions supply-chain compromise.',
  },
  'reviewdog/action-setup': {
    cveId: 'CVE-2025-30154',
    summary: 'CISA KEV CVE-2025-30154: compromised reviewdog/action-setup v1 tag exfiltrated CI/CD secrets.',
  },
};

// GitHub Security Lab (GHSL) canonical untrusted event contexts (0-FP against safe contexts like github.sha / base.sha / head.sha / action_path)
const UNTRUSTED_GHA_EXPR_PATTERNS: RegExp[] = [
  /\bgithub\.head_ref\b/i,
  /\bgithub\.event\.issue\.(?:title|body)\b/i,
  /\bgithub\.event\.issue\.labels(?:\[[^\]]*\]|\.\*|\.\d+)\.name\b/i,
  /\bgithub\.event\.pull_request\.(?:title|body)\b/i,
  /\bgithub\.event\.pull_request\.labels(?:\[[^\]]*\]|\.\*|\.\d+)\.name\b/i,
  /\bgithub\.event\.pull_request\.head\.(?:ref|label)\b/i,
  /\bgithub\.event\.pull_request\.head\.repo\.(?:default_branch|full_name)\b/i,
  /\bgithub\.event\.(?:comment|review|review_comment)\.body\b/i,
  /\bgithub\.event\.discussion\.(?:title|body)\b/i,
  /\bgithub\.event\.changes\.new_discussion\.labels(?:\[[^\]]*\]|\.\*|\.\d+)\.name\b/i,
  /\bgithub\.event\.pages(?:\[[^\]]*\]|\.\*|\.\d+)\.page_name\b/i,
  /\bgithub\.event\.commits(?:\[[^\]]*\]|\.[A-Za-z0-9_*-]+)\.(?:message|author\.(?:name|email))\b/i,
  /\bgithub\.event\.head_commit\.(?:message|author\.(?:name|email))\b/i,
  /\bgithub\.event\.workflow_run\.(?:head_branch|head_commit\.message|head_commit\.author\.name|display_title)\b/i,
  /\bgithub\.event\.workflow_run\.pull_requests(?:\[[^\]]*\]|\.\*|\.\d+)\.head\.ref\b/i,
];

const UNTRUSTED_CHECKOUT_REF_RE =
  /github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs\/pull\/[^/\s]+\/(?:head|merge)|github\.event\.pull_request\.number/i;

const SHA40_RE = /^[0-9a-f]{40}$/i;

const CODE_EXEC_ACTION_SINKS: Record<string, string[]> = {
  'actions/github-script': ['script'],
  'mikefarah/yq': ['cmd'],
  'addnab/docker-run-action': ['run'],
  'appleboy/ssh-action': ['script'],
  'jannekem/run-python-script-action': ['script'],
  'amadevus/pwsh-script': ['script'],
  'azure/cli': ['inlinescript'],
  'azure/powershell': ['inlinescript'],
};

const SAFE_LABELER_ONLY_ACTIONS = new Set([
  'actions/labeler',
  'actions/stale',
  'actions/first-interaction',
]);

const DANGEROUS_ARGOCD_CLUSTER_KINDS = new Set([
  '*',
  'clusterrole',
  'clusterrolebinding',
  'mutatingwebhookconfiguration',
  'validatingwebhookconfiguration',
  'customresourcedefinition',
]);

const BUILTIN_ARGOCD_DEFAULT_PROJECT: ArgoCdAppProject = {
  name: 'default',
  namespace: 'argocd',
  sourceRepos: ['*'],
  destinations: [{ server: '*', namespace: '*' }],
  clusterResourceWhitelist: [{ group: '*', kind: '*' }],
  clusterResourceBlacklist: [],
  sourceFile: 'argocd-builtin',
  sourceLine: 0,
};

function asRec(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
}

function asArr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

function matchesWildcard(pattern: string, target: string): boolean {
  if (pattern === '*') return true;
  if (!pattern.includes('*') && !pattern.includes('?')) {
    return pattern.toLowerCase() === target.toLowerCase();
  }
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i').test(target);
}

function extractExprBlocks(text: string): string[] {
  const blocks: string[] = [];
  const re = /\$\{\{([\s\S]*?)\}\}/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    blocks.push(m[1]);
  }
  return blocks;
}

function containsUntrustedGhaExpr(
  exprBody: string,
  changedFilesStepIds: Set<string>
): string | null {
  for (const pat of UNTRUSTED_GHA_EXPR_PATTERNS) {
    const m = pat.exec(exprBody);
    if (m) return m[0];
  }
  // GHSL-2023-271: tj-actions/changed-files outputs contain attacker-controlled filenames
  for (const sid of changedFilesStepIds) {
    const re = new RegExp(
      `\\bsteps\\.${sid.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\.outputs\\.(?:all_changed_files|added_files|modified_files|deleted_files|all_modified_files)\\b`,
      'i'
    );
    const m = re.exec(exprBody);
    if (m) return m[0];
  }
  return null;
}

function parseActionUsesRef(uses: string): {
  isLocal: boolean;
  isDocker: boolean;
  ownerRepo?: string;
  ref?: string;
  isPinned: boolean;
} {
  const trimmed = uses.trim();
  if (trimmed.startsWith('./') || trimmed.startsWith('../')) {
    return { isLocal: true, isDocker: false, isPinned: true };
  }
  if (/^docker:\/\//i.test(trimmed)) {
    return {
      isLocal: false,
      isDocker: true,
      isPinned: /@sha256:[0-9a-f]{64}$/i.test(trimmed),
    };
  }
  const atIdx = trimmed.lastIndexOf('@');
  const pathPart = atIdx >= 0 ? trimmed.slice(0, atIdx) : trimmed;
  const ref = atIdx >= 0 ? trimmed.slice(atIdx + 1).trim() : '';
  const segs = pathPart.split('/').filter(Boolean);
  if (segs.length < 2) {
    return { isLocal: false, isDocker: false, isPinned: false };
  }
  const ownerRepo = `${segs[0]}/${segs[1]}`.toLowerCase();
  return {
    isLocal: false,
    isDocker: false,
    ownerRepo,
    ref,
    isPinned: SHA40_RE.test(ref),
  };
}

function isStandardGithubHostedRunner(label: string): boolean {
  const low = label.trim().toLowerCase();
  if (!low || low.startsWith('${{')) return true;
  if (low === 'self-hosted' || low.startsWith('group:')) return false;
  return /^(?:ubuntu|windows|macos|linux)-?(?:latest|\d[\d.]*|arm|x64|$)/i.test(low);
}

function isSelfHostedRunsOn(runsOn: string[]): boolean {
  if (runsOn.length === 0) return false;
  return runsOn.some((label) => {
    const low = label.trim().toLowerCase();
    return low === 'self-hosted' || low.startsWith('group:') || !isStandardGithubHostedRunner(low);
  });
}

function extractWorkloadImagesFromDocs(k8sDocs: ParsedDocument[]): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const doc of k8sDocs) {
    if (!WORKLOAD_KINDS.has(doc.kind)) continue;
    const ns = doc.metadata.namespace || 'default';
    const wlId = `wl:${ns}/${doc.kind.toLowerCase()}/${doc.metadata.name}`;
    const spec = asRec(doc.spec);
    if (!spec) continue;
    let podSpec: Record<string, unknown> | undefined;
    if (doc.kind === 'Pod') {
      podSpec = spec;
    } else if (doc.kind === 'CronJob') {
      podSpec = asRec(asRec(asRec(spec.jobTemplate)?.spec)?.template)?.spec as Record<string, unknown> | undefined;
    } else {
      podSpec = asRec(asRec(spec.template)?.spec);
    }
    if (!podSpec) continue;
    const imgs: string[] = [];
    for (const cRaw of [
      ...asArr(podSpec.containers),
      ...asArr(podSpec.initContainers),
      ...asArr(podSpec.ephemeralContainers),
    ]) {
      const c = asRec(cRaw);
      if (typeof c?.image === 'string' && c.image.trim()) {
        imgs.push(c.image.trim());
      }
    }
    if (imgs.length > 0) out.set(wlId, imgs);
  }
  return out;
}

function ruleMatches(
  rule: PolicyRule,
  apiGroup: string,
  resource: string,
  verbs: string[]
): boolean {
  const groups = rule.apiGroups ?? [''];
  const resources = rule.resources ?? [];
  const ruleVerbs = rule.verbs ?? [];
  if (!groups.some((g) => g === '*' || g === apiGroup)) return false;
  if (!resources.some((r) => r === '*' || r === resource)) return false;
  if (!ruleVerbs.some((v) => v === '*' || verbs.includes(v))) return false;
  return true;
}

function projectAllowsClusterTakeover(proj: ArgoCdAppProject): boolean {
  const wl = proj.clusterResourceWhitelist ?? [];
  if (wl.length === 0) return false;
  const bl = proj.clusterResourceBlacklist ?? [];

  const isBlacklisted = (group: string, kind: string): boolean =>
    bl.some((b) => {
      const bg = b.group.toLowerCase();
      const bk = b.kind.toLowerCase();
      return (bg === '*' || bg === group.toLowerCase()) && (bk === '*' || bk === kind.toLowerCase());
    });

  for (const entry of wl) {
    const g = entry.group.trim().toLowerCase();
    const k = entry.kind.trim().toLowerCase();
    if (DANGEROUS_ARGOCD_CLUSTER_KINDS.has(k)) {
      if (k === '*') {
        // Wildcard whitelist allows takeover unless ALL dangerous kinds are blacklisted
        const rbacBlocked =
          isBlacklisted('rbac.authorization.k8s.io', 'clusterrolebinding') &&
          isBlacklisted('rbac.authorization.k8s.io', 'clusterrole');
        const webhookBlocked =
          isBlacklisted('admissionregistration.k8s.io', 'mutatingwebhookconfiguration') &&
          isBlacklisted('admissionregistration.k8s.io', 'validatingwebhookconfiguration');
        if (!rbacBlocked || !webhookBlocked) return true;
      } else if (!isBlacklisted(g || '*', k)) {
        return true;
      }
    }
  }
  return false;
}

function argoPolicyGrantsWrite(policyDefault: string, policyCsvLines: string[]): {
  isAdmin: boolean;
  canSyncApps: boolean;
} {
  const def = policyDefault.trim().toLowerCase();
  if (def === 'role:admin') {
    return { isAdmin: true, canSyncApps: true };
  }
  let isAdmin = false;
  let canSyncApps = false;
  for (const rawLine of policyCsvLines) {
    const parts = rawLine.split(',').map((p) => p.trim().toLowerCase());
    if (parts[0] !== 'p' || parts.length < 6) continue;
    const [, subject, resource, action, , effect] = parts;
    if (effect !== 'allow') continue;
    if (def && subject !== def) continue;
    if (!def && subject !== 'role:readonly' && subject !== '*') continue;
    if (resource === '*' && action === '*') {
      isAdmin = true;
      canSyncApps = true;
    } else if (
      (resource === 'applications' || resource === 'applicationsets') &&
      (action === '*' || action === 'create' || action === 'update' || action === 'sync')
    ) {
      canSyncApps = true;
    } else if (resource === 'projects' && (action === '*' || action === 'create' || action === 'update')) {
      isAdmin = true;
    }
  }
  return { isAdmin, canSyncApps };
}

function sanitizeImageRefForPush(raw: string, repoSlug?: string): { ref: string; isDynamicTag: boolean } | null {
  let s = raw.trim().replace(/^['"]|['"]$/g, '');
  if (!s) return null;
  if (repoSlug) {
    s = s.replace(/\$\{\{\s*github\.repository\s*\}\}/gi, repoSlug);
    const owner = repoSlug.split('/')[0];
    if (owner) {
      s = s.replace(/\$\{\{\s*github\.repository_owner\s*\}\}/gi, owner);
    }
  }
  let isDynamicTag = false;
  if (s.includes('${{')) {
    isDynamicTag = true;
    // Strip dynamic tag expressions like `ghcr.io/org/app:${{ github.sha }}` -> `ghcr.io/org/app:latest`
    const colonIdx = s.lastIndexOf(':');
    const slashIdx = s.lastIndexOf('/');
    if (colonIdx > slashIdx && s.slice(colonIdx + 1).includes('${{')) {
      s = `${s.slice(0, colonIdx)}:latest`;
    } else if (s.includes('${{')) {
      return null;
    }
  }
  if (!s || s.startsWith('-')) return null;
  return { ref: s, isDynamicTag };
}

function extractPushedImagesFromJob(
  job: CicdWorkflowJob,
  effectivePerms: Record<string, string>,
  repoSlug?: string
): Array<{ ref: string; isDynamicTag: boolean; line: number }> {
  const out: Array<{ ref: string; isDynamicTag: boolean; line: number }> = [];
  const seen = new Set<string>();

  const pushCandidate = (raw: string, line: number) => {
    const clean = sanitizeImageRefForPush(raw, repoSlug);
    if (!clean) return;
    if (seen.has(clean.ref)) return;
    seen.add(clean.ref);
    out.push({ ...clean, line });
  };

  const metadataImages: Array<{ raw: string; line: number }> = [];
  let hasRegistryLogin = effectivePerms.packages === 'write' || effectivePerms['*'] === 'write';
  let hasDockerBuildPush = false;

  for (const step of job.steps) {
    const usesLow = (step.uses ?? '').toLowerCase();
    if (
      usesLow.startsWith('docker/login-action') ||
      usesLow.startsWith('aws-actions/amazon-ecr-login') ||
      usesLow.startsWith('google-github-actions/auth')
    ) {
      hasRegistryLogin = true;
    }
    if (usesLow.startsWith('docker/metadata-action') && step.with?.images) {
      for (const token of step.with.images.split(/[\r\n,]+/)) {
        const t = token.trim();
        if (t) metadataImages.push({ raw: t, line: step.line });
      }
    }
  }

  for (const step of job.steps) {
    const usesLow = (step.uses ?? '').toLowerCase();

    if (usesLow.startsWith('docker/build-push-action')) {
      const pushVal = (step.with?.push ?? '').trim().toLowerCase();
      const willPush = pushVal === 'true' || (pushVal !== 'false' && hasRegistryLogin && Boolean(step.with?.tags));
      if (willPush) {
        hasDockerBuildPush = true;
        if (step.with?.tags) {
          for (const token of step.with.tags.split(/[\r\n,]+/)) {
            const t = token.trim();
            if (t && !t.includes('steps.')) pushCandidate(t, step.line);
          }
        }
      }
    } else if (usesLow.startsWith('elgohr/publish-docker-github-action')) {
      const reg = (step.with?.registry ?? '').trim().replace(/\/+$/, '');
      const name = (step.with?.name ?? '').trim().replace(/^\/+/, '');
      if (name) {
        pushCandidate(reg ? `${reg}/${name}` : name, step.line);
      }
    } else if (usesLow.startsWith('redhat-actions/push-to-registry')) {
      const reg = (step.with?.registry ?? '').trim().replace(/\/+$/, '');
      const img = (step.with?.image ?? '').trim();
      const tags = (step.with?.tags ?? 'latest').trim().split(/\s+/)[0];
      if (img) {
        const full = reg && !img.includes('/') ? `${reg}/${img}` : reg ? `${reg}/${img}` : img;
        pushCandidate(full.includes(':') ? full : `${full}:${tags}`, step.line);
      }
    }

    if (step.run) {
      for (const m of step.run.matchAll(/\b(?:docker|podman)\s+push\s+(?:--[a-z-]+(?:\s+\S+)?\s+)*([^\s"'`|;&]+)/gi)) {
        pushCandidate(m[1], step.line);
      }
      for (const m of step.run.matchAll(/\bcrane\s+push\s+\S+\s+([^\s"'`|;&]+)/gi)) {
        pushCandidate(m[1], step.line);
      }
      for (const m of step.run.matchAll(/\bskopeo\s+copy\s+\S+\s+docker:\/\/([^\s"'`|;&]+)/gi)) {
        pushCandidate(m[1], step.line);
      }
    }
  }

  if (hasDockerBuildPush && out.length === 0 && metadataImages.length > 0) {
    for (const mi of metadataImages) {
      pushCandidate(mi.raw, mi.line);
    }
  }

  return out;
}

function matchSubPatternToRepo(subPattern: string, repoSlug?: string): boolean {
  if (!subPattern || subPattern === '*') return true;
  if (!repoSlug) return true;
  const normSlug = repoSlug.toLowerCase();
  const lowPat = subPattern.toLowerCase();
  if (!lowPat.startsWith('repo:')) {
    return matchesWildcard(lowPat, `repo:${normSlug}:ref:refs/heads/main`);
  }
  const rest = lowPat.slice('repo:'.length);
  const colonIdx = rest.indexOf(':');
  const patRepo = colonIdx >= 0 ? rest.slice(0, colonIdx) : rest;
  return matchesWildcard(patRepo, normSlug);
}

const UNTRUSTED_OIDC_TRIGGERS = new Set([
  'pull_request',
  'pull_request_target',
  'issue_comment',
  'pull_request_review',
  'pull_request_review_comment',
  'workflow_run',
]);

export interface WorkflowOidcContext {
  event: string;
  ref?: string;
  environment?: string;
  trusted: boolean;
  label: string;
}

export interface WorkflowOidcTrustPolicy {
  isWildcard: boolean;
  isMainOrEnvPinned: boolean;
  subPatterns?: string[];
  scopedRefs?: string[];
  scopedEnvironments?: string[];
  scopedRepos?: string[];
  /** When true (e.g. GCP WIF CEL `&&`), require BOTH scopedRefs and scopedEnvironments when both are non-empty. */
  requireAllScoped?: boolean;
}

export interface WorkflowOidcEvaluation {
  contexts: WorkflowOidcContext[];
  allowedContexts: WorkflowOidcContext[];
  blockedContexts: WorkflowOidcContext[];
  anyAllowed: boolean;
  allBlocked: boolean;
  matchedLabels: string[];
}

function normalizeGitRef(rawBranchOrRef: string): string {
  const s = rawBranchOrRef.trim();
  if (!s) return '';
  if (s.startsWith('refs/')) return s;
  return `refs/heads/${s}`;
}

function gitRefMatches(policyRef: string, contextRef: string | undefined): boolean {
  if (!contextRef) return false;
  const p = normalizeGitRef(policyRef).toLowerCase();
  const c = normalizeGitRef(contextRef).toLowerCase();
  if (!p || !c) return false;
  if (p === c) return true;
  if ((p.includes('*') || p.includes('?')) && matchesWildcard(p, c)) return true;
  if ((c.includes('*') || c.includes('?')) && matchesWildcard(c, p)) return true;
  return false;
}

function enumerateWorkflowOidcContexts(
  triggers: string[],
  triggerBranches: Record<string, string[]> | undefined,
  environment: string | undefined
): WorkflowOidcContext[] {
  const envClean = environment?.trim() || undefined;
  const normTriggers = [
    ...new Set(triggers.map((t) => t.trim().toLowerCase()).filter(Boolean)),
  ];
  const branchLookup = new Map<string, string[]>();
  if (triggerBranches) {
    for (const [k, vals] of Object.entries(triggerBranches)) {
      branchLookup.set(
        k.trim().toLowerCase(),
        vals.map((v) => v.trim()).filter((v) => Boolean(v) && !v.startsWith('!'))
      );
    }
  }

  if (normTriggers.length === 0) {
    return [
      {
        event: 'unknown',
        ref: 'refs/heads/main',
        environment: envClean,
        trusted: true,
        label: envClean ? `default:env:${envClean}` : 'default',
      },
    ];
  }

  const contexts: WorkflowOidcContext[] = [];
  const seen = new Set<string>();
  const pushCtx = (ctx: WorkflowOidcContext) => {
    const key = `${ctx.event}|${ctx.ref ?? ''}|${ctx.environment ?? ''}`;
    if (seen.has(key)) return;
    seen.add(key);
    contexts.push(ctx);
  };

  for (const event of normTriggers) {
    if (UNTRUSTED_OIDC_TRIGGERS.has(event)) {
      pushCtx({
        event,
        environment: envClean,
        trusted: false,
        label: envClean ? `${event}:env:${envClean}` : event,
      });
      continue;
    }

    if (event === 'push') {
      const branches = branchLookup.get('push') ?? [];
      if (branches.length > 0) {
        for (const br of branches) {
          const fullRef = normalizeGitRef(br);
          const shortBr = br.replace(/^refs\/heads\//i, '');
          pushCtx({
            event: 'push',
            ref: fullRef,
            environment: envClean,
            trusted: true,
            label: envClean ? `push:${shortBr}:env:${envClean}` : `push:${shortBr}`,
          });
        }
      } else {
        pushCtx({
          event: 'push',
          ref: 'refs/heads/main',
          environment: envClean,
          trusted: true,
          label: envClean ? `push:main:env:${envClean}` : 'push:main',
        });
        pushCtx({
          event: 'push',
          ref: 'refs/heads/master',
          environment: envClean,
          trusted: true,
          label: envClean ? `push:master:env:${envClean}` : 'push:master',
        });
      }
      continue;
    }

    if (
      event === 'workflow_dispatch' ||
      event === 'schedule' ||
      event === 'merge_group' ||
      event === 'workflow_call'
    ) {
      const branches = branchLookup.get(event) ?? [];
      if (branches.length > 0) {
        for (const br of branches) {
          const fullRef = normalizeGitRef(br);
          const shortBr = br.replace(/^refs\/heads\//i, '');
          pushCtx({
            event,
            ref: fullRef,
            environment: envClean,
            trusted: true,
            label: envClean ? `${event}:${shortBr}:env:${envClean}` : `${event}:${shortBr}`,
          });
        }
      } else {
        pushCtx({
          event,
          ref: 'refs/heads/main',
          environment: envClean,
          trusted: true,
          label: envClean ? `${event}:main:env:${envClean}` : `${event}:main`,
        });
        pushCtx({
          event,
          ref: 'refs/heads/master',
          environment: envClean,
          trusted: true,
          label: envClean ? `${event}:master:env:${envClean}` : `${event}:master`,
        });
      }
      continue;
    }

    if (event === 'release' || event === 'create') {
      pushCtx({
        event,
        ref: 'refs/tags/*',
        environment: envClean,
        trusted: true,
        label: envClean ? `${event}:tags:env:${envClean}` : `${event}:tags`,
      });
      continue;
    }

    pushCtx({
      event,
      environment: envClean,
      trusted: true,
      label: envClean ? `${event}:env:${envClean}` : event,
    });
  }

  return contexts;
}

function subPatternMatchesContext(
  subPattern: string,
  ctx: WorkflowOidcContext,
  repoSlug?: string
): boolean {
  const pat = subPattern.trim();
  if (!pat || pat === '*') return true;
  if (repoSlug && !matchSubPatternToRepo(pat, repoSlug)) return false;

  const envMatch = /:environment:([^:*?]+)$/i.exec(pat);
  if (envMatch) {
    if (!ctx.trusted) return false;
    return Boolean(ctx.environment && ctx.environment.toLowerCase() === envMatch[1].toLowerCase());
  }

  const refMatch = /:ref:(.+)$/i.exec(pat);
  if (refMatch) {
    const pinnedRef = refMatch[1].trim();
    if (!pinnedRef.includes('*') && !pinnedRef.includes('?')) {
      if (!ctx.trusted) return false;
      return gitRefMatches(pinnedRef, ctx.ref);
    }
    return ctx.ref ? gitRefMatches(pinnedRef, ctx.ref) : ctx.trusted;
  }

  if (/:pull_request$/i.test(pat)) {
    return ctx.event === 'pull_request' || ctx.event === 'pull_request_target';
  }

  if (pat.includes('*') || pat.includes('?')) {
    const synthRepo = repoSlug ?? 'org/repo';
    const candidates: string[] = [];
    if (ctx.environment) candidates.push(`repo:${synthRepo}:environment:${ctx.environment}`);
    if (ctx.ref) candidates.push(`repo:${synthRepo}:ref:${ctx.ref}`);
    if (!ctx.trusted) candidates.push(`repo:${synthRepo}:pull_request`);
    if (candidates.length === 0) candidates.push(`repo:${synthRepo}:${ctx.event}`);
    return candidates.some((c) => matchesWildcard(pat, c));
  }

  return true;
}

/**
 * Evaluates EVERY feasible `(event, ref, environment)` combination declared by a GitHub Actions
 * workflow/job independently against a cloud OIDC trust policy.
 *
 * - Keeps active `PROVEN` OIDC linkage whenever AT LEAST ONE feasible combination satisfies `trustPolicy`.
 * - Returns `allBlocked: true` ONLY when EVERY feasible combination is excluded by `trustPolicy`.
 */
export function evaluateWorkflowOidcContexts(
  triggers: string[],
  triggerBranches: Record<string, string[]> | undefined,
  environment: string | undefined,
  trustPolicy: WorkflowOidcTrustPolicy,
  repoSlug?: string
): WorkflowOidcEvaluation {
  const contexts = enumerateWorkflowOidcContexts(triggers, triggerBranches, environment);
  const allowedContexts: WorkflowOidcContext[] = [];
  const blockedContexts: WorkflowOidcContext[] = [];

  const repoOk =
    !repoSlug ||
    !trustPolicy.scopedRepos ||
    trustPolicy.scopedRepos.length === 0 ||
    trustPolicy.scopedRepos.some((r) => matchesWildcard(r, repoSlug));

  const subPatterns = (trustPolicy.subPatterns ?? []).filter(Boolean);
  const scopedRefs = (trustPolicy.scopedRefs ?? []).filter(Boolean);
  const scopedEnvs = (trustPolicy.scopedEnvironments ?? []).filter(Boolean);

  for (const ctx of contexts) {
    if (!repoOk) {
      blockedContexts.push(ctx);
      continue;
    }

    if (trustPolicy.isWildcard && !trustPolicy.isMainOrEnvPinned) {
      const ok =
        subPatterns.length === 0 ||
        subPatterns.some((pat) => matchSubPatternToRepo(pat, repoSlug));
      if (ok) allowedContexts.push(ctx);
      else blockedContexts.push(ctx);
      continue;
    }

    if (trustPolicy.isMainOrEnvPinned) {
      if (!ctx.trusted) {
        blockedContexts.push(ctx);
        continue;
      }

      if (subPatterns.length > 0 && scopedRefs.length === 0 && scopedEnvs.length === 0) {
        const matched = subPatterns.some((pat) => subPatternMatchesContext(pat, ctx, repoSlug));
        if (matched) allowedContexts.push(ctx);
        else blockedContexts.push(ctx);
        continue;
      }

      const hasRefs = scopedRefs.length > 0;
      const hasEnvs = scopedEnvs.length > 0;
      const refMatched = hasRefs && scopedRefs.some((r) => gitRefMatches(r, ctx.ref));
      const envMatched =
        hasEnvs &&
        Boolean(ctx.environment) &&
        scopedEnvs.some((e) => e.toLowerCase() === ctx.environment!.toLowerCase());

      let ok = false;
      if (hasRefs && hasEnvs) {
        ok = trustPolicy.requireAllScoped ? refMatched && envMatched : refMatched || envMatched;
      } else if (hasRefs) {
        ok = refMatched;
      } else if (hasEnvs) {
        ok = envMatched;
      } else if (subPatterns.length > 0) {
        ok = subPatterns.some((pat) => subPatternMatchesContext(pat, ctx, repoSlug));
      } else {
        ok = true;
      }

      if (ok) allowedContexts.push(ctx);
      else blockedContexts.push(ctx);
      continue;
    }

    if (subPatterns.length > 0) {
      const matched = subPatterns.some((pat) => subPatternMatchesContext(pat, ctx, repoSlug));
      if (matched) allowedContexts.push(ctx);
      else blockedContexts.push(ctx);
    } else {
      allowedContexts.push(ctx);
    }
  }

  return {
    contexts,
    allowedContexts,
    blockedContexts,
    anyAllowed: allowedContexts.length > 0,
    allBlocked: allowedContexts.length === 0,
    matchedLabels: allowedContexts.map((c) => c.label),
  };
}

/**
 * Compiles CI/CD (GitHub Actions + GitHub OIDC) and GitOps (ArgoCD + Flux CD)
 * attack paths onto an existing KubeCut `CompiledGraph` (pure TS, zero `node:*` imports).
 *
 * All external unauthenticated entry anchors carry `metadata: { external: true }` per
 * Blueprint Resolution C3. All v2 edges use canonical `TECHNIQUES` entries.
 */
export function compileCicdAndGitOps(
  graph: CompiledGraph,
  cicd: CicdBundle,
  k8sDocs: ParsedDocument[] = [],
  options?: CicdCompileOptions
): CompiledGraph {
  const compileStart = performance.now();
  const parsedCicd = cicd as ParsedCicdBundle;

  const nodeMap = new Map<string, GraphNode>();
  for (const n of graph.nodes) {
    nodeMap.set(n.id, { ...n, metadata: { ...n.metadata } });
  }

  const edgeMap = new Map<string, GraphEdge>();
  for (const e of graph.edges) {
    edgeMap.set(`${e.from}|${e.to}|${e.kind}|${e.cutId}`, e);
  }
  const blockedEdges: GraphEdge[] = [...(graph.blockedEdges ?? [])];
  const blockedEdgeDedup = new Set<string>(
    blockedEdges.map((e) => `${e.from}|${e.to}|${e.kind}|${e.cutId}`)
  );

  const ensureNode = (node: GraphNode): GraphNode => {
    const existing = nodeMap.get(node.id);
    if (existing) {
      if (existing.sourceFile === 'implicit' && node.sourceFile !== 'implicit') {
        existing.sourceFile = node.sourceFile;
        existing.sourceLine = node.sourceLine;
      }
      existing.tierZero = existing.tierZero || node.tierZero;
      existing.isEntryPoint = existing.isEntryPoint || node.isEntryPoint;
      existing.internetExposed = existing.internetExposed || node.internetExposed;
      existing.isPortal = existing.isPortal || node.isPortal;
      existing.riskScore = Math.max(existing.riskScore, node.riskScore);
      existing.metadata = { ...existing.metadata, ...node.metadata };
      if (node.summary && node.summary.length > existing.summary.length) {
        existing.summary = node.summary;
      }
      return existing;
    }
    nodeMap.set(node.id, node);
    return node;
  };

  let cicdEdgeSeq = 0;
  type AddCicdEdgeParams = {
    from: string;
    to: string;
    kind: AttackEdgeKind;
    cutId: string;
    remediable: boolean;
    remediationKind: RemediationKind | 'none';
    remediationTitle: string;
    remediationSummary: string;
    remediationPatch: string;
    reason: string;
    sourceFile: string;
    sourceLine: number;
    resourceRef: string;
    severityOverride?: Severity;
    cutCategory?: CutCategory;
    cveId?: string;
    inKev?: boolean;
    evidenceState?: EdgeEvidenceState;
    evidenceReason?: string;
    evidenceProvenance?: EdgeEvidenceProvenance;
  };

  const buildCicdEdge = (params: AddCicdEdgeParams): GraphEdge => {
    const meta = TECHNIQUES[params.kind];
    return {
      id: `cicd-e${++cicdEdgeSeq}`,
      from: params.from,
      to: params.to,
      kind: params.kind,
      layer: meta.layer,
      technique: meta.technique,
      mitreId: meta.mitreId,
      severity: params.severityOverride ?? meta.severity,
      weight: meta.weight,
      remediable: params.remediable,
      cutId: params.cutId,
      remediationKind: params.remediationKind,
      remediationTitle: params.remediationTitle,
      remediationSummary: params.remediationSummary,
      remediationPatch: params.remediationPatch,
      reason: params.reason,
      sourceFile: params.sourceFile,
      sourceLine: params.sourceLine,
      resourceRef: params.resourceRef,
      cutCategory: params.cutCategory,
      cveId: params.cveId,
      inKev: params.inKev,
      evidenceState: params.evidenceState ?? 'PROVEN',
      ...(params.evidenceReason ? { evidenceReason: params.evidenceReason } : {}),
      ...(params.evidenceProvenance ? { evidenceProvenance: params.evidenceProvenance } : {}),
    };
  };

  const addEdge = (params: AddCicdEdgeParams): void => {
    if (params.from === params.to) return;
    const dedupKey = `${params.from}|${params.to}|${params.kind}|${params.cutId}`;
    if (edgeMap.has(dedupKey)) return;
    edgeMap.set(dedupKey, buildCicdEdge(params));
  };

  const addBlockedEdge = (params: AddCicdEdgeParams): void => {
    if (params.from === params.to) return;
    const dedupKey = `${params.from}|${params.to}|${params.kind}|${params.cutId}`;
    if (blockedEdgeDedup.has(dedupKey)) return;
    blockedEdgeDedup.add(dedupKey);
    blockedEdges.push(buildCicdEdge({ ...params, evidenceState: 'BLOCKED' }));
  };

  const ensureForkPrEntry = (sourceFile: string, sourceLine: number): string => {
    ensureNode({
      id: FORK_PR_ENTRY_ID,
      label: 'EntryPoint',
      kind: 'GitHubForkPR',
      name: 'External Fork Pull Request',
      namespace: 'external',
      tierZero: false,
      isEntryPoint: true,
      internetExposed: true,
      riskScore: 85,
      summary: 'External untrusted contributor submitting a GitHub Pull Request, Issue, or Comment',
      sourceFile,
      sourceLine,
      metadata: { external: true, entryType: 'github-fork-pr' },
    });
    return FORK_PR_ENTRY_ID;
  };

  const ensureInternetEntry = (sourceFile: string, sourceLine: number): string => {
    ensureNode({
      id: INTERNET_ID,
      label: 'EntryPoint',
      kind: 'Internet',
      name: 'Internet (0.0.0.0/0)',
      namespace: 'external',
      tierZero: false,
      isEntryPoint: true,
      internetExposed: true,
      riskScore: 80,
      summary: 'External untrusted internet entry point (0.0.0.0/0)',
      sourceFile,
      sourceLine,
      metadata: { external: true },
    });
    return INTERNET_ID;
  };

  const ensureClusterAdminTz = (): string => {
    ensureNode({
      id: TZ_CLUSTER_ADMIN,
      label: 'CrownJewel',
      kind: 'ClusterAdmin',
      name: 'cluster-admin',
      namespace: 'cluster',
      tierZero: true,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: 100,
      summary: 'Tier Zero: Full Kubernetes API control plane administrative takeover',
      sourceFile: 'tier-zero',
      sourceLine: 0,
      metadata: { tierZeroType: 'control-plane' },
    });
    return TZ_CLUSTER_ADMIN;
  };

  const ensureNodeRootTz = (): string => {
    ensureNode({
      id: TZ_NODE_ROOT,
      label: 'CrownJewel',
      kind: 'NodeRoot',
      name: 'node-root',
      namespace: 'cluster',
      tierZero: true,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: 95,
      summary: 'Tier Zero: Root host execution on Kubernetes cluster nodes',
      sourceFile: 'tier-zero',
      sourceLine: 0,
      metadata: { tierZeroType: 'host-root' },
    });
    return TZ_NODE_ROOT;
  };

  const ensureCloudRoleNode = (
    arnOrName: string,
    provider: 'aws' | 'gcp' | 'azure',
    sourceFile: string,
    sourceLine: number
  ): string => {
    const shortName = arnOrName.includes('/')
      ? arnOrName.split('/').pop()!
      : arnOrName.split('@')[0];
    // Re-use existing cloud role node if already materialized by K8s/IAM compiler (match by exact ARN or role name suffix)
    const exactId = `cloud:${arnOrName}`;
    if (nodeMap.has(exactId)) {
      const n = nodeMap.get(exactId)!;
      n.isPortal = true;
      return exactId;
    }
    for (const existing of nodeMap.values()) {
      if (
        existing.label === 'CloudRole' &&
        (existing.name.toLowerCase() === shortName.toLowerCase() ||
          String(existing.metadata.arn ?? '').toLowerCase() === arnOrName.toLowerCase())
      ) {
        existing.isPortal = true;
        return existing.id;
      }
    }
    ensureNode({
      id: exactId,
      label: 'CloudRole',
      kind: provider === 'aws' ? 'AWSRole' : provider === 'gcp' ? 'GCPServiceAccount' : 'AzureIdentity',
      name: shortName,
      namespace: provider,
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      isPortal: true,
      riskScore: 75,
      summary: `Cloud IAM ${provider.toUpperCase()} role ${shortName} (${arnOrName})`,
      sourceFile,
      sourceLine,
      metadata: { arn: arnOrName, provider },
    });
    return exactId;
  };

  const ensureGitRepoNode = (rawRepo: string, sourceFile: string, sourceLine: number): string => {
    const canonical = normalizeGitRepoUrl(rawRepo);
    const id = `gitrepo:${canonical}`;
    ensureNode({
      id,
      label: 'CodeRepo',
      kind: 'GitRepository',
      name: canonical,
      namespace: 'git',
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      isPortal: true,
      riskScore: 55,
      summary: `Git repository ${canonical}`,
      sourceFile,
      sourceLine,
      metadata: { canonicalRepo: canonical, rawUrl: rawRepo },
    });
    return id;
  };

  const ensureRegistryImageNode = (
    rawImg: string,
    sourceFile: string,
    sourceLine: number
  ): { id: string; norm: ReturnType<typeof normalizeImageRef> } => {
    const norm = normalizeImageRef(rawImg);
    const id = `reg:${norm.canonicalId}`;
    ensureNode({
      id,
      label: 'RegistryImage',
      kind: 'RegistryImage',
      name: norm.canonicalId,
      namespace: 'registry',
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      isPortal: true,
      riskScore: 60,
      summary: `OCI Registry Image ${norm.canonicalId}`,
      sourceFile,
      sourceLine,
      metadata: {
        registry: norm.registry,
        repository: norm.repository,
        repoKey: norm.repoKey,
        tag: norm.tag ?? '',
        digest: norm.digest ?? '',
      },
    });
    return { id, norm };
  };

  const ensureServiceAccountNode = (
    ns: string,
    name: string,
    sourceFile: string,
    sourceLine: number
  ): string => {
    const id = `sa:${ns}/${name}`;
    ensureNode({
      id,
      label: 'Principal',
      kind: 'ServiceAccount',
      name,
      namespace: ns,
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: 25,
      summary: `ServiceAccount ${ns}/${name}`,
      sourceFile,
      sourceLine,
      metadata: { automountServiceAccountToken: true },
    });
    return id;
  };

  // Build normalized workload container image index (from graph.workloadImages + k8sDocs)
  const workloadImagesIndex: Array<{
    workloadId: string;
    norm: ReturnType<typeof normalizeImageRef>;
  }> = [];

  const mergedWlImages = new Map<string, string[]>();
  if (graph.workloadImages) {
    for (const [wlId, imgs] of Object.entries(graph.workloadImages)) {
      mergedWlImages.set(wlId, [...imgs]);
    }
  }
  for (const [wlId, imgs] of extractWorkloadImagesFromDocs(k8sDocs).entries()) {
    const list = mergedWlImages.get(wlId) ?? [];
    for (const img of imgs) {
      if (!list.includes(img)) list.push(img);
    }
    mergedWlImages.set(wlId, list);
  }
  for (const [wlId, imgs] of mergedWlImages.entries()) {
    if (!nodeMap.has(wlId)) continue;
    for (const img of imgs) {
      workloadImagesIndex.push({ workloadId: wlId, norm: normalizeImageRef(img) });
    }
  }

  // Index ServiceAccounts by namespace for ArgoCD namespace-scoped sync
  const serviceAccountsByNs = new Map<string, GraphNode[]>();
  for (const n of nodeMap.values()) {
    if (n.label === 'Principal' && n.kind === 'ServiceAccount') {
      const list = serviceAccountsByNs.get(n.namespace) ?? [];
      list.push(n);
      serviceAccountsByNs.set(n.namespace, list);
    }
  }

  // Track registry image nodes created by CI so Flux OCIRepository can also link to them
  const registryImagesByRepoKey = new Map<string, Array<{ id: string; norm: ReturnType<typeof normalizeImageRef> }>>();
  const trackRegistryImage = (id: string, norm: ReturnType<typeof normalizeImageRef>) => {
    const list = registryImagesByRepoKey.get(norm.repoKey) ?? [];
    if (!list.some((x) => x.id === id)) {
      list.push({ id, norm });
      registryImagesByRepoKey.set(norm.repoKey, list);
    }
  };

  // =========================================================================
  // PHASE 1: GitHub Actions Workflows & GitHub OIDC -> Cloud IAM
  // =========================================================================
  for (const rawWf of cicd.workflows) {
    const wf = rawWf as ParsedCicdWorkflow;
    const triggersLow = wf.triggers.map((t) => t.toLowerCase());
    const hasPullRequestTarget = triggersLow.includes('pull_request_target');
    const hasIssueComment = triggersLow.includes('issue_comment');
    const hasWorkflowRun = triggersLow.includes('workflow_run');
    const hasUntrustedPrTrigger = triggersLow.some((t) => UNTRUSTED_PR_TRIGGERS.has(t));
    const hasTrustedBranchTrigger = triggersLow.some((t) => !UNTRUSTED_OIDC_TRIGGERS.has(t));
    const triggerBranchesJson =
      wf.triggerBranches && Object.keys(wf.triggerBranches).length > 0
        ? JSON.stringify(wf.triggerBranches)
        : '';
    const repoHint = wf.repoName ?? options?.repoName;
    const canonicalRepo = repoHint ? normalizeGitRepoUrl(repoHint) : undefined;
    const repoSlug = canonicalRepo?.startsWith('github.com/')
      ? canonicalRepo.slice('github.com/'.length)
      : canonicalRepo;

    for (const rawJob of wf.jobs) {
      const job = rawJob as ParsedCicdWorkflowJob;
      const jobNodeId = `gha:wf:${wf.sourceFile}:${job.id}`;
      const jobRef = `GitHubWorkflow/${wf.sourceFile}#${job.id}`;

      // Effective job permissions: job-level permissions override workflow-level permissions
      const jobHasOwnPerms =
        job.permissionsDeclared === true || Object.keys(job.permissions).length > 0;
      const effectivePerms: Record<string, string> = jobHasOwnPerms
        ? { ...job.permissions }
        : { ...wf.workflowPermissions };

      const hasIdTokenWrite =
        effectivePerms['id-token'] === 'write' || effectivePerms['*'] === 'write';
      const hasContentsWrite =
        effectivePerms.contents === 'write' || effectivePerms['*'] === 'write';
      const hasPackagesWrite =
        effectivePerms.packages === 'write' || effectivePerms['*'] === 'write';
      const hasAnyWritePerm = Object.values(effectivePerms).some((v) => v === 'write');

      // Inspect secrets & explicit cloud auth steps across job
      const explicitCloudRoles: Array<{
        arnOrId: string;
        provider: 'aws' | 'gcp' | 'azure';
        line: number;
      }> = [];
      let usesNonDefaultSecret = Boolean(job.secretsInherit);
      const crossRepoPushTargets: Array<{ repo: string; line: number }> = [];

      for (const step of job.steps) {
        const usesLow = (step.uses ?? '').toLowerCase();
        const combinedText = [
          step.run ?? '',
          ...Object.values(step.with ?? {}),
          ...Object.values(step.env ?? {}),
        ].join('\n');

        for (const sm of combinedText.matchAll(/\bsecrets\.([A-Za-z0-9_]+)\b/g)) {
          if (sm[1].toUpperCase() !== 'GITHUB_TOKEN') {
            usesNonDefaultSecret = true;
          }
        }
        if (/\btoJSON\s*\(\s*secrets\s*\)/i.test(combinedText)) {
          usesNonDefaultSecret = true;
        }

        if (usesLow.startsWith('aws-actions/configure-aws-credentials') && step.with?.['role-to-assume']) {
          explicitCloudRoles.push({
            arnOrId: step.with['role-to-assume'].trim(),
            provider: 'aws',
            line: step.line,
          });
        } else if (usesLow.startsWith('google-github-actions/auth')) {
          const gcpTarget = step.with?.service_account || step.with?.workload_identity_provider;
          if (gcpTarget) {
            explicitCloudRoles.push({ arnOrId: gcpTarget.trim(), provider: 'gcp', line: step.line });
          }
        } else if (usesLow.startsWith('azure/login') && step.with?.['client-id']) {
          explicitCloudRoles.push({
            arnOrId: step.with['client-id'].trim(),
            provider: 'azure',
            line: step.line,
          });
        }

        // Cross-repo checkout with PAT (e.g., app CI pushing to gitops-infra repo)
        if (usesLow.startsWith('actions/checkout') && step.with?.repository) {
          const tok = step.with.token ?? '';
          if (tok.includes('secrets.') || hasContentsWrite) {
            crossRepoPushTargets.push({ repo: step.with.repository.trim(), line: step.line });
          }
        }
        if (step.run) {
          for (const pm of step.run.matchAll(/\bgit\s+push\s+(?:https?:\/\/[^\s@]+@)?((?:https?:\/\/|git@)[^\s"'`]+)/gi)) {
            crossRepoPushTargets.push({ repo: pm[1], line: step.line });
          }
        }
      }

      const pushedImages = extractPushedImagesFromJob(job, effectivePerms, repoSlug);
      const isSensitiveJob =
        hasAnyWritePerm ||
        usesNonDefaultSecret ||
        explicitCloudRoles.length > 0 ||
        pushedImages.length > 0 ||
        crossRepoPushTargets.length > 0;

      ensureNode({
        id: jobNodeId,
        label: 'Pipeline',
        kind: 'GitHubWorkflowJob',
        name: `${wf.sourceFile}:${job.id}`,
        namespace: 'ci-cd',
        tierZero: false,
        isEntryPoint: false,
        internetExposed: false,
        riskScore: isSensitiveJob ? 70 : 35,
        summary: `GitHub Actions job ${job.id} in ${wf.sourceFile} (triggers: ${wf.triggers.join(', ') || 'none'})`,
        sourceFile: wf.sourceFile,
        sourceLine: job.line,
        metadata: {
          triggers: wf.triggers.join(','),
          ...(triggerBranchesJson ? { triggerBranches: triggerBranchesJson } : {}),
          hasIdTokenWrite,
          hasContentsWrite,
          hasPackagesWrite,
          environment: job.environment ?? '',
          hasTrustedBranchTrigger,
          hasUntrustedPrTrigger,
          ...(repoSlug ? { repoSlug } : {}),
        },
      });

      // ---- Pattern 1: GHA_PWN_REQUEST (pull_request_target / issue_comment + untrusted head checkout + execution) ----
      if (hasPullRequestTarget || hasIssueComment) {
        let checkedOutUntrustedHead = false;
        let checkoutLine = job.line;
        let executedAfterCheckout = false;

        for (const step of job.steps) {
          const usesLow = (step.uses ?? '').toLowerCase();
          const parsedUses = step.uses ? parseActionUsesRef(step.uses) : null;

          if (usesLow.startsWith('actions/checkout')) {
            const ref = step.with?.ref ?? '';
            if (UNTRUSTED_CHECKOUT_REF_RE.test(ref)) {
              checkedOutUntrustedHead = true;
              checkoutLine = step.line;
              continue;
            }
          }

          if (
            step.run &&
            (/\bgh\s+pr\s+checkout\b/i.test(step.run) ||
              /\bgit\s+fetch\b[^\n]*refs\/pull\/[^\n]*\/head/i.test(step.run))
          ) {
            checkedOutUntrustedHead = true;
            checkoutLine = step.line;
            // If the same run block also runs build/script commands after checkout
            if (/\b(?:npm|yarn|pnpm|make|bash|sh|python|node|go|cargo|mvn|gradle|\.\/)/i.test(step.run)) {
              executedAfterCheckout = true;
            }
            continue;
          }

          if (checkedOutUntrustedHead) {
            const isBenignLabeler = parsedUses?.ownerRepo
              ? SAFE_LABELER_ONLY_ACTIONS.has(parsedUses.ownerRepo)
              : false;
            if (step.run || parsedUses?.isLocal || (step.uses && !isBenignLabeler)) {
              executedAfterCheckout = true;
            }
          }
        }

        if (checkedOutUntrustedHead && executedAfterCheckout) {
          const prEntry = ensureForkPrEntry(wf.sourceFile, checkoutLine);
          addEdge({
            from: prEntry,
            to: jobNodeId,
            kind: 'GHA_PWN_REQUEST',
            cutId: `gha:${wf.sourceFile}:${job.id}:pwn-request`,
            remediable: true,
            remediationKind: 'harden-cicd',
            remediationTitle: `Remove untrusted PR head checkout on pull_request_target in ${wf.sourceFile}#${job.id}`,
            remediationSummary: `Checking out fork PR head code under pull_request_target gives external contributors RCE with repository secrets and write permissions.`,
            remediationPatch: `# In ${wf.sourceFile}:${checkoutLine} — switch trigger from pull_request_target to pull_request or remove untrusted actions/checkout with.ref`,
            reason: `Job ${job.id} triggers on ${hasPullRequestTarget ? 'pull_request_target' : 'issue_comment'}, checks out untrusted PR head code, and executes subsequent build/shell steps.`,
            sourceFile: wf.sourceFile,
            sourceLine: checkoutLine,
            resourceRef: jobRef,
            cutCategory: 'cicd',
          });
        }
      }

      // ---- Pattern 2: GHA_ARTIFACT_POISONING (workflow_run + artifact download + execution) ----
      if (hasWorkflowRun) {
        let downloadedArtifact = false;
        let downloadLine = job.line;
        let executedAfterDownload = false;

        for (const step of job.steps) {
          const usesLow = (step.uses ?? '').toLowerCase();
          const parsedUses = step.uses ? parseActionUsesRef(step.uses) : null;

          if (
            usesLow.startsWith('actions/download-artifact') ||
            usesLow.startsWith('dawidd6/action-download-artifact')
          ) {
            downloadedArtifact = true;
            downloadLine = step.line;
            continue;
          }
          if (
            step.run &&
            (/\bgh\s+run\s+download\b/i.test(step.run) ||
              /\/actions\/artifacts\b/i.test(step.run) ||
              /\bworkflow_run\.artifacts_url\b/i.test(step.run))
          ) {
            downloadedArtifact = true;
            downloadLine = step.line;
            if (/\b(?:unzip|tar|bash|sh|source|\.\/|node|python|chmod)\b/i.test(step.run)) {
              executedAfterDownload = true;
            }
            continue;
          }

          if (downloadedArtifact && (step.run || parsedUses?.isLocal)) {
            executedAfterDownload = true;
          }
        }

        if (downloadedArtifact && executedAfterDownload) {
          const prEntry = ensureForkPrEntry(wf.sourceFile, downloadLine);
          addEdge({
            from: prEntry,
            to: jobNodeId,
            kind: 'GHA_ARTIFACT_POISONING',
            cutId: `gha:${wf.sourceFile}:${job.id}:artifact-poison`,
            remediable: true,
            remediationKind: 'harden-cicd',
            remediationTitle: `Eliminate untrusted workflow_run artifact execution in ${wf.sourceFile}#${job.id}`,
            remediationSummary: `Downloading and executing artifacts from an upstream fork PR workflow grants RCE inside the privileged workflow_run context.`,
            remediationPatch: `# In ${wf.sourceFile}:${downloadLine} — isolate downloaded artifacts into a non-executed directory and strictly parse data without shell execution`,
            reason: `Privileged workflow_run job ${job.id} downloads upstream workflow artifacts and executes subsequent shell/local commands.`,
            sourceFile: wf.sourceFile,
            sourceLine: downloadLine,
            resourceRef: jobRef,
            cutCategory: 'cicd',
          });
        }
      }

      // ---- Pattern 3: GHA_SCRIPT_INJECTION (GHSL untrusted expressions, 3-tier env taint, $GITHUB_ENV/$GITHUB_PATH) ----
      const wfAndJobTaintedEnv = new Set<string>();
      const applyEnvLayer = (target: Set<string>, layer?: Record<string, string>, cfIds?: Set<string>) => {
        if (!layer) return;
        const ids = cfIds ?? new Set<string>();
        for (const [k, v] of Object.entries(layer)) {
          const blocks = extractExprBlocks(v);
          const tainted = blocks.some((b) => containsUntrustedGhaExpr(b, ids) !== null);
          if (tainted) {
            target.add(k);
          } else {
            // Static override removes inherited taint (handles zizmor static-env.yml!)
            target.delete(k);
          }
        }
      };

      applyEnvLayer(wfAndJobTaintedEnv, wf.env);
      applyEnvLayer(wfAndJobTaintedEnv, job.env);

      const changedFilesStepIds = new Set<string>();
      let scriptInjectionHit: { expr: string; line: number; detail: string } | null = null;

      for (const rawStep of job.steps) {
        const step = rawStep as ParsedCicdWorkflowStep;
        const parsedUses = step.uses ? parseActionUsesRef(step.uses) : null;
        if (parsedUses?.ownerRepo === 'tj-actions/changed-files' && step.id) {
          changedFilesStepIds.add(step.id);
        }

        // Compute effective tainted env vars for this step (workflow -> job -> step)
        const stepTaintedEnv = new Set<string>(wfAndJobTaintedEnv);
        applyEnvLayer(stepTaintedEnv, step.env, changedFilesStepIds);

        const checkStringForExpressionInjection = (text: string): string | null => {
          for (const block of extractExprBlocks(text)) {
            const direct = containsUntrustedGhaExpr(block, changedFilesStepIds);
            if (direct) return direct;
            // Check `${{ env.<taintedVar> }}` interpolation (unsafe even though bound in env!)
            for (const envMatch of block.matchAll(/\benv\.([A-Za-z0-9_]+)\b/g)) {
              if (stepTaintedEnv.has(envMatch[1])) {
                return `env.${envMatch[1]}`;
              }
            }
          }
          return null;
        };

        // Sink A: `step.run` direct expression injection
        if (step.run && !scriptInjectionHit) {
          const hit = checkStringForExpressionInjection(step.run);
          if (hit) {
            scriptInjectionHit = {
              expr: hit,
              line: step.line,
              detail: `Untrusted expression "${hit}" is interpolated directly inside a shell run block.`,
            };
          }
        }

        // Sink B: `$GITHUB_ENV` / `$GITHUB_PATH` write fed by tainted env var or untrusted expression
        if (step.run && !scriptInjectionHit) {
          const writesGithubEnvOrPath =
            /(?:>>|\|\s*tee\s+-a)\s*["']?\$\{?GITHUB_(?:ENV|PATH)\}?["']?/i.test(step.run);
          if (writesGithubEnvOrPath) {
            const usesTaintedShellVar = [...stepTaintedEnv].some((v) =>
              new RegExp(`\\$\\{?${v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\}?\\b`).test(step.run!)
            );
            const usesDirectUntrusted = checkStringForExpressionInjection(step.run) !== null;
            if (usesTaintedShellVar || usesDirectUntrusted) {
              scriptInjectionHit = {
                expr: 'GITHUB_ENV/GITHUB_PATH',
                line: step.line,
                detail: `Untrusted PR/Issue input flows into $GITHUB_ENV or $GITHUB_PATH, enabling arbitrary environment or PATH command hijacking.`,
              };
            }
          }
        }

        // Sink C: Code-execution action `with:` inputs (`actions/github-script`, `mikefarah/yq`, etc.)
        if (parsedUses?.ownerRepo && step.with && !scriptInjectionHit) {
          const sinkKeys = CODE_EXEC_ACTION_SINKS[parsedUses.ownerRepo];
          if (sinkKeys) {
            for (const [k, v] of Object.entries(step.with)) {
              if (!sinkKeys.includes(k.toLowerCase())) continue;
              const hit = checkStringForExpressionInjection(v);
              if (hit) {
                scriptInjectionHit = {
                  expr: hit,
                  line: step.line,
                  detail: `Untrusted expression "${hit}" is interpolated directly into ${parsedUses.ownerRepo} with.${k}.`,
                };
                break;
              }
            }
          }
        }
      }

      if (scriptInjectionHit) {
        const prEntry = ensureForkPrEntry(wf.sourceFile, scriptInjectionHit.line);
        addEdge({
          from: prEntry,
          to: jobNodeId,
          kind: 'GHA_SCRIPT_INJECTION',
          cutId: `gha:${wf.sourceFile}:${job.id}:script-injection`,
          remediable: true,
          remediationKind: 'harden-cicd',
          remediationTitle: `Bind untrusted expression (${scriptInjectionHit.expr}) via step.env in ${wf.sourceFile}#${job.id}`,
          remediationSummary: `Avoid interpolating untrusted GitHub event expressions directly in shell scripts or writing tainted values to $GITHUB_ENV/$GITHUB_PATH.`,
          remediationPatch: `# In ${wf.sourceFile}:${scriptInjectionHit.line} — bind untrusted \${{ ... }} in step.env and reference safely as "$ENV_VAR" in shell`,
          reason: scriptInjectionHit.detail,
          sourceFile: wf.sourceFile,
          sourceLine: scriptInjectionHit.line,
          resourceRef: jobRef,
          cutCategory: 'cicd',
        });
      }

      // ---- Pattern 4: GHA_UNPINNED_ACTION (sensitive jobs OR known KEV compromised actions CVE-2025-30066/30154) ----
      const usesTargets: Array<{ uses: string; line: number; isReusable: boolean }> = [];
      if (job.uses) {
        usesTargets.push({ uses: job.uses, line: job.line, isReusable: true });
      }
      for (const step of job.steps) {
        if (step.uses) {
          usesTargets.push({ uses: step.uses, line: step.line, isReusable: false });
        }
      }

      for (const target of usesTargets) {
        const parsed = parseActionUsesRef(target.uses);
        if (parsed.isLocal || parsed.isPinned || !parsed.ownerRepo) continue;

        const kevInfo = KNOWN_KEV_COMPROMISED_ACTIONS[parsed.ownerRepo];
        const owner = parsed.ownerRepo.split('/')[0];
        const isFirstParty = TRUSTED_FIRST_PARTY_ACTION_OWNERS.has(owner);

        // Emit for known KEV compromised actions ALWAYS, or for third-party actions in sensitive jobs (0-FP!)
        if (!kevInfo && (isFirstParty || !isSensitiveJob)) {
          continue;
        }

        const actionEntryId = `entry:third-party-action:${parsed.ownerRepo}`;
        ensureNode({
          id: actionEntryId,
          label: 'EntryPoint',
          kind: 'ThirdPartyAction',
          name: `${parsed.ownerRepo}@${parsed.ref || 'unpinned'}`,
          namespace: 'external',
          tierZero: false,
          isEntryPoint: true,
          internetExposed: true,
          riskScore: kevInfo ? 95 : 75,
          summary: kevInfo
            ? `Known KEV compromised GitHub Action ${parsed.ownerRepo} (${kevInfo.cveId})`
            : `Unpinned third-party GitHub Action ${parsed.ownerRepo}@${parsed.ref || 'mutable'}`,
          sourceFile: wf.sourceFile,
          sourceLine: target.line,
          metadata: {
            external: true,
            entryType: 'third-party-action',
            action: parsed.ownerRepo,
            ref: parsed.ref ?? '',
            inKev: Boolean(kevInfo),
            cveId: kevInfo?.cveId ?? '',
          },
        });

        addEdge({
          from: actionEntryId,
          to: jobNodeId,
          kind: 'GHA_UNPINNED_ACTION',
          cutId: `gha:${wf.sourceFile}:${job.id}:pin-action:${parsed.ownerRepo}`,
          remediable: true,
          remediationKind: 'harden-cicd',
          remediationTitle: `Pin ${parsed.ownerRepo} to an immutable 40-char commit SHA in ${wf.sourceFile}#${job.id}`,
          remediationSummary: kevInfo
            ? kevInfo.summary
            : `Mutable tag/branch "${parsed.ref}" on third-party ${target.isReusable ? 'reusable workflow' : 'action'} ${parsed.ownerRepo} allows upstream tag-hijack code execution inside a privileged job.`,
          remediationPatch: `# In ${wf.sourceFile}:${target.line} — replace "${target.uses}" with "${parsed.ownerRepo}@<verified-40-char-commit-sha>"`,
          reason: kevInfo
            ? `${kevInfo.summary} (${target.uses})`
            : `Job ${job.id} references unpinned third-party ${target.isReusable ? 'reusable workflow' : 'action'} "${target.uses}" while holding privileged permissions/secrets.`,
          sourceFile: wf.sourceFile,
          sourceLine: target.line,
          resourceRef: jobRef,
          severityOverride: kevInfo ? 'CRITICAL' : 'HIGH',
          cutCategory: 'cicd',
          cveId: kevInfo?.cveId,
          inKev: Boolean(kevInfo),
        });
      }

      // ---- Pattern 5: GHA_OIDC_CLOUD_ROLE / GHA_OIDC_WILDCARD_TRUST (0-FP on StringEquals main/env pins!) ----
      const trustByArnOrName = new Map<string, (typeof cicd.githubOidcTrusts)[number]>();
      for (const t of cicd.githubOidcTrusts) {
        trustByArnOrName.set(t.roleArn.toLowerCase(), t);
        trustByArnOrName.set(t.roleName.toLowerCase(), t);
      }

      const linkedCloudRoleIds = new Set<string>();

      const evaluateOidcLink = (
        trust: (typeof cicd.githubOidcTrusts)[number],
        stepLine?: number
      ): void => {
        if (!hasIdTokenWrite) return;
        const repoMatches =
          trust.subPatterns.length === 0 ||
          trust.subPatterns.some((p) => matchSubPatternToRepo(p, repoSlug));
        if (!repoMatches && stepLine === undefined) return;

        // Per-context multi-trigger OIDC evaluation:
        // Evaluate EVERY feasible (event, ref, environment) combination independently.
        // Emit BLOCKED ONLY when EVERY feasible combination is excluded by `trust`;
        // keep active PROVEN edge whenever AT LEAST ONE feasible combination satisfies `trust`!
        const oidcEval = evaluateWorkflowOidcContexts(
          wf.triggers,
          wf.triggerBranches,
          job.environment,
          {
            isWildcard: trust.isWildcard,
            isMainOrEnvPinned: trust.isMainOrEnvPinned,
            subPatterns: trust.subPatterns,
          },
          repoSlug
        );

        if (oidcEval.allBlocked) {
          const blockedReason = `Cloud OIDC trust policy on ${trust.roleName} (${trust.subPatterns.join(', ')}) excludes all feasible trigger contexts of job ${job.id} (${oidcEval.contexts.map((c) => c.label).join(', ')}).`;
          if (stepLine !== undefined) {
            const blockedRoleId = ensureCloudRoleNode(trust.roleArn, 'aws', trust.sourceFile, trust.sourceLine);
            addBlockedEdge({
              from: jobNodeId,
              to: blockedRoleId,
              kind: 'GHA_OIDC_CLOUD_ROLE',
              cutId: `gha:${wf.sourceFile}:${job.id}:drop-id-token`,
              remediable: true,
              remediationKind: 'pin-cicd-oidc',
              remediationTitle: `Cloud OIDC trust policy blocks ${wf.sourceFile}#${job.id} -> ${trust.roleName}`,
              remediationSummary: blockedReason,
              remediationPatch: `# Keep StringEquals OIDC pin on ${trust.roleName} (${trust.sourceFile}:${trust.sourceLine}).`,
              reason: blockedReason,
              sourceFile: wf.sourceFile,
              sourceLine: stepLine,
              resourceRef: jobRef,
              cutCategory: 'identity',
              evidenceState: 'BLOCKED',
              evidenceReason: 'oidc-trust-policy-main-or-env-pinned',
              evidenceProvenance: {
                code: 'oidc-trust-policy-main-or-env-pinned',
                detail: blockedReason,
                supportingPolicies: [
                  {
                    kind: 'CloudOidcTrustPolicy',
                    name: trust.roleName,
                    sourceFile: trust.sourceFile,
                    sourceLine: trust.sourceLine,
                  },
                ],
                suppressedByGuardrail: true,
              },
            });
          }
          return;
        }

        const matchedContextStr = oidcEval.matchedLabels.join(', ');
        const roleId = ensureCloudRoleNode(trust.roleArn, 'aws', trust.sourceFile, trust.sourceLine);
        linkedCloudRoleIds.add(roleId);

        if (trust.isWildcard) {
          addEdge({
            from: jobNodeId,
            to: roleId,
            kind: 'GHA_OIDC_WILDCARD_TRUST',
            cutId: `gha-oidc:${trust.roleName}`,
            remediable: true,
            remediationKind: 'pin-cicd-oidc',
            remediationTitle: `Pin GitHub OIDC sub claim with StringEquals on Cloud IAM role ${trust.roleName}`,
            remediationSummary: `Trust policy allows wildcard/missing token.actions.githubusercontent.com:sub (${trust.subPatterns.join(', ') || 'missing :sub'}), letting untrusted repos or PR branches assume ${trust.roleName}.`,
            remediationPatch: `# Tighten AWS IAM trust policy Condition on ${trust.roleName} (${trust.sourceFile}:${trust.sourceLine}):\n"StringEquals": { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:sub": "repo:<org>/<repo>:environment:production" }`,
            reason: `GitHub Actions job ${job.id} has id-token: write and matches wildcard OIDC trust policy on ${trust.roleName} via [${matchedContextStr}] (${trust.subPatterns.join(', ') || 'missing :sub'}).`,
            sourceFile: trust.sourceFile,
            sourceLine: trust.sourceLine,
            resourceRef: `CloudIAMRole/${trust.roleName}`,
            cutCategory: 'identity',
            evidenceState: 'PROVEN',
            evidenceReason: 'oidc-trust-policy-wildcard-confirmed',
            evidenceProvenance: {
              code: 'oidc-trust-policy-wildcard-confirmed',
              detail: `Observed cloud IAM trust policy on ${trust.roleName} permits wildcard/unpinned OIDC subject claims for contexts [${matchedContextStr}] (${trust.subPatterns.join(', ') || 'missing :sub'}).`,
              supportingPolicies: [
                {
                  kind: 'CloudOidcTrustPolicy',
                  name: trust.roleName,
                  sourceFile: trust.sourceFile,
                  sourceLine: trust.sourceLine,
                },
              ],
            },
          });
        } else {
          addEdge({
            from: jobNodeId,
            to: roleId,
            kind: 'GHA_OIDC_CLOUD_ROLE',
            cutId: `gha:${wf.sourceFile}:${job.id}:drop-id-token`,
            remediable: true,
            remediationKind: 'pin-cicd-oidc',
            remediationTitle: `Restrict id-token: write and cloud role assumption in ${wf.sourceFile}#${job.id}`,
            remediationSummary: `Job ${job.id} exchanges its GitHub OIDC token to assume ${trust.roleName} in allowed context(s): ${matchedContextStr}.`,
            remediationPatch: `# Remove id-token: write or restrict ${wf.sourceFile}#${job.id} to protected deployment environments`,
            reason: `GitHub Actions job ${job.id} holds id-token: write and assumes Cloud IAM role ${trust.roleName} under allowed trigger context(s) [${matchedContextStr}].`,
            sourceFile: wf.sourceFile,
            sourceLine: stepLine ?? job.line,
            resourceRef: jobRef,
            cutCategory: 'identity',
            evidenceState: 'PROVEN',
            evidenceReason: 'oidc-trust-policy-confirmed',
            evidenceProvenance: {
              code: 'oidc-trust-policy-confirmed',
              detail: `Observed cloud IAM trust policy on ${trust.roleName} confirms OIDC role assumption for ${wf.sourceFile}#${job.id} in trigger context(s) [${matchedContextStr}].`,
              supportingPolicies: [
                {
                  kind: 'CloudOidcTrustPolicy',
                  name: trust.roleName,
                  sourceFile: trust.sourceFile,
                  sourceLine: trust.sourceLine,
                },
              ],
            },
          });
        }
      };

      if (hasIdTokenWrite) {
        // 5a. Check explicit cloud-auth steps (aws-actions/configure-aws-credentials, gcp, azure)
        for (const cr of explicitCloudRoles) {
          const shortName = cr.arnOrId.includes('/')
            ? cr.arnOrId.split('/').pop()!.toLowerCase()
            : cr.arnOrId.toLowerCase();
          const matchingTrust =
            trustByArnOrName.get(cr.arnOrId.toLowerCase()) ?? trustByArnOrName.get(shortName);

          if (matchingTrust) {
            evaluateOidcLink(matchingTrust, cr.line);
          } else {
            // No trust policy file provided -> keep in G+ upper bound, explicitly tagged as POSSIBLE!
            const roleId = ensureCloudRoleNode(cr.arnOrId, cr.provider, wf.sourceFile, cr.line);
            linkedCloudRoleIds.add(roleId);
            addEdge({
              from: jobNodeId,
              to: roleId,
              kind: 'GHA_OIDC_CLOUD_ROLE',
              cutId: `gha:${wf.sourceFile}:${job.id}:drop-id-token`,
              remediable: true,
              remediationKind: 'pin-cicd-oidc',
              remediationTitle: `Restrict id-token: write / role assumption in ${wf.sourceFile}#${job.id}`,
              remediationSummary: `Job ${job.id} assumes ${cr.arnOrId} via GitHub Actions OIDC.`,
              remediationPatch: `# Scope id-token: write and require protected environment approval on ${wf.sourceFile}#${job.id}`,
              reason: `GitHub Actions job ${job.id} configures OIDC role assumption for ${cr.arnOrId}.`,
              sourceFile: wf.sourceFile,
              sourceLine: cr.line,
              resourceRef: jobRef,
              cutCategory: 'identity',
              evidenceState: 'POSSIBLE',
              evidenceReason: 'missing-cloud-oidc-trust-policy',
              evidenceProvenance: {
                code: 'missing-cloud-oidc-trust-policy',
                detail:
                  'Workflow requests OIDC token for role without an observed cloud IAM trust policy confirming sub/aud claims.',
              },
            });
          }
        }

        // 5b. Evaluate remaining OIDC trusts matching this repo (wildcard OR pinned trusts satisfied by at least one workflow trigger context)
        for (const trust of cicd.githubOidcTrusts) {
          const existingRoleId = `cloud:${trust.roleArn}`;
          if (linkedCloudRoleIds.has(existingRoleId)) continue;
          if (!trust.isWildcard) {
            const explicitRepoMatch =
              Boolean(repoSlug) &&
              trust.subPatterns.some((p) => matchSubPatternToRepo(p, repoSlug));
            if (!explicitRepoMatch) continue;
          }
          evaluateOidcLink(trust);
        }
      }

      // ---- Pattern 6: GHA_REPO_WRITE (contents: write / write-all / PAT cross-repo push -> CodeRepo) ----
      const repoWriteTargets: Array<{ repo: string; line: number }> = [...crossRepoPushTargets];
      if (hasContentsWrite && canonicalRepo) {
        repoWriteTargets.push({ repo: canonicalRepo, line: job.line });
      }
      for (const target of repoWriteTargets) {
        const repoNodeId = ensureGitRepoNode(target.repo, wf.sourceFile, target.line);
        addEdge({
          from: jobNodeId,
          to: repoNodeId,
          kind: 'GHA_REPO_WRITE',
          cutId: `gha:${wf.sourceFile}:${job.id}:readonly-contents`,
          remediable: true,
          remediationKind: 'harden-cicd',
          remediationTitle: `Set permissions: { contents: read } on ${wf.sourceFile}#${job.id}`,
          remediationSummary: `Prevents a compromised workflow job from pushing malicious commits or GitOps manifests to ${target.repo}.`,
          remediationPatch: `# In ${wf.sourceFile}:${target.line} — restrict job permissions to contents: read and remove write PAT tokens`,
          reason: `GitHub Actions job ${job.id} holds write access to Git repository ${target.repo}.`,
          sourceFile: wf.sourceFile,
          sourceLine: target.line,
          resourceRef: jobRef,
          cutCategory: 'cicd',
        });
      }

      // ---- Pattern 7a: GHA_IMAGE_PUSH -> :RegistryImage -> IMAGE_SUPPLY_TO_WORKLOAD -> K8s Workload ----
      for (const pushed of pushedImages) {
        const { id: regId, norm } = ensureRegistryImageNode(pushed.ref, wf.sourceFile, pushed.line);
        trackRegistryImage(regId, norm);

        addEdge({
          from: jobNodeId,
          to: regId,
          kind: 'GHA_IMAGE_PUSH',
          cutId: `gha:${wf.sourceFile}:${job.id}:restrict-image-push`,
          remediable: true,
          remediationKind: 'harden-cicd',
          remediationTitle: `Restrict container image push to ${norm.canonicalId} in ${wf.sourceFile}#${job.id}`,
          remediationSummary: `Compromising ${wf.sourceFile}#${job.id} allows pushing trojanized container images to ${norm.canonicalId}.`,
          remediationPatch: `# In ${wf.sourceFile}:${pushed.line} — restrict packages: write / docker push to signed protected release workflows only`,
          reason: `GitHub Actions job ${job.id} builds and pushes container image ${norm.canonicalId}.`,
          sourceFile: wf.sourceFile,
          sourceLine: pushed.line,
          resourceRef: jobRef,
          cutCategory: 'cicd',
        });

        // Connect RegistryImage -> matching K8s Workloads
        for (const wlImg of workloadImagesIndex) {
          const digestMatch = Boolean(norm.canonicalDigestKey && norm.canonicalDigestKey === wlImg.norm.canonicalDigestKey);
          const exactTagMatch = Boolean(norm.canonicalTagKey && norm.canonicalTagKey === wlImg.norm.canonicalTagKey);
          const repoMatch =
            norm.repoKey === wlImg.norm.repoKey &&
            (pushed.isDynamicTag || norm.tag === 'latest' || wlImg.norm.tag === 'latest');

          if (digestMatch || exactTagMatch || repoMatch) {
            const wlNode = nodeMap.get(wlImg.workloadId);
            addEdge({
              from: regId,
              to: wlImg.workloadId,
              kind: 'IMAGE_SUPPLY_TO_WORKLOAD',
              cutId: `img-pin:${wlImg.workloadId}`,
              remediable: true,
              remediationKind: 'harden-workload',
              remediationTitle: `Pin image digest & enforce Cosign/SLSA admission on ${wlNode?.name ?? wlImg.workloadId}`,
              remediationSummary: `Workload pulls ${wlImg.norm.raw} from registry image ${norm.canonicalId}; pinning immutable digests and verifying build provenance breaks CI-to-workload supply-chain injection.`,
              remediationPatch: `# Pin ${wlNode?.kind ?? 'Workload'}/${wlNode?.name ?? wlImg.workloadId} image to a verified @sha256 digest and require admission signature verification`,
              reason: `Workload ${wlImg.workloadId} runs container image ${wlImg.norm.raw}, matching CI push target ${norm.canonicalId}.`,
              sourceFile: wlNode?.sourceFile ?? wf.sourceFile,
              sourceLine: wlNode?.sourceLine ?? pushed.line,
              resourceRef: wlNode ? `${wlNode.kind}/${wlNode.namespace}/${wlNode.name}` : wlImg.workloadId,
              cutCategory: 'workload',
            });
          }
        }
      }

      // ---- Pattern 7b: GHA_SELF_HOSTED_PR (self-hosted runner on external PR trigger) ----
      if (hasUntrustedPrTrigger && isSelfHostedRunsOn(job.runsOn)) {
        const prEntry = ensureForkPrEntry(wf.sourceFile, job.line);
        const runnerNodeId = 'node:self-hosted-runner';
        ensureNode({
          id: runnerNodeId,
          label: 'Node',
          kind: 'SelfHostedRunner',
          name: 'self-hosted-runner',
          namespace: 'ci-cd',
          tierZero: false,
          isEntryPoint: false,
          internetExposed: false,
          riskScore: 85,
          summary: `Persistent self-hosted GitHub Actions runner executing ${wf.sourceFile}#${job.id}`,
          sourceFile: wf.sourceFile,
          sourceLine: job.line,
          metadata: { runsOn: job.runsOn.join(',') },
        });

        addEdge({
          from: prEntry,
          to: jobNodeId,
          kind: 'GHA_SELF_HOSTED_PR',
          cutId: `gha:${wf.sourceFile}:${job.id}:github-hosted-runner`,
          remediable: true,
          remediationKind: 'harden-cicd',
          remediationTitle: `Move PR workflow ${wf.sourceFile}#${job.id} off self-hosted runners`,
          remediationSummary: `Running external pull requests on persistent self-hosted runners grants attackers host shell execution and internal network pivot.`,
          remediationPatch: `# In ${wf.sourceFile}:${job.line} — change runs-on from [${job.runsOn.join(', ')}] to ubuntu-latest`,
          reason: `PR-triggered job ${job.id} executes on self-hosted runner labels [${job.runsOn.join(', ')}].`,
          sourceFile: wf.sourceFile,
          sourceLine: job.line,
          resourceRef: jobRef,
          cutCategory: 'cicd',
        });

        addEdge({
          from: jobNodeId,
          to: runnerNodeId,
          kind: 'GHA_SELF_HOSTED_PR',
          cutId: `gha:${wf.sourceFile}:${job.id}:github-hosted-runner`,
          remediable: true,
          remediationKind: 'harden-cicd',
          remediationTitle: `Move PR workflow ${wf.sourceFile}#${job.id} off self-hosted runners`,
          remediationSummary: `Prevents arbitrary fork code execution on self-hosted runner host.`,
          remediationPatch: `# Change runs-on in ${wf.sourceFile}:${job.line} to ephemeral GitHub-hosted ubuntu-latest`,
          reason: `Compromising ${wf.sourceFile}#${job.id} grants shell execution on the self-hosted runner host.`,
          sourceFile: wf.sourceFile,
          sourceLine: job.line,
          resourceRef: jobRef,
          cutCategory: 'cicd',
        });

        addEdge({
          from: runnerNodeId,
          to: ensureNodeRootTz(),
          kind: 'NODE_ROOT_TAKEOVER',
          cutId: 'node-iso:self-hosted-runner',
          remediable: false,
          remediationKind: 'none',
          remediationTitle: 'Self-Hosted Runner Host Compromise',
          remediationSummary: 'Compromising a persistent self-hosted runner exposes host credentials and internal cluster/cloud networks.',
          remediationPatch: '# Use ephemeral GitHub-hosted runners for untrusted pull requests.',
          reason: 'Arbitrary execution on self-hosted runner constitutes host takeover.',
          sourceFile: wf.sourceFile,
          sourceLine: job.line,
          resourceRef: 'Node/self-hosted-runner',
        });
      }
    }
  }

  // =========================================================================
  // PHASE 2: ArgoCD GitOps Attack Paths
  // =========================================================================
  const argoProjectMap = new Map<string, ArgoCdAppProject>();
  for (const proj of cicd.argoProjects) {
    argoProjectMap.set(proj.name, proj);
  }

  const argoAppNodes: Array<{ id: string; namespace: string; name: string }> = [];

  for (const app of cicd.argoApplications) {
    const appNodeId = `argocd:app:${app.namespace}/${app.name}`;
    const appRef = `${app.kind}/${app.namespace}/${app.name}`;
    argoAppNodes.push({ id: appNodeId, namespace: app.namespace, name: app.name });

    const proj =
      argoProjectMap.get(app.project) ??
      (app.project === 'default'
        ? BUILTIN_ARGOCD_DEFAULT_PROJECT
        : {
            name: app.project,
            namespace: app.namespace,
            sourceRepos: [],
            destinations: app.destinationNamespace ? [{ namespace: app.destinationNamespace }] : [],
            clusterResourceWhitelist: [],
            clusterResourceBlacklist: [],
            sourceFile: app.sourceFile,
            sourceLine: app.sourceLine,
          });

    const allowsClusterTakeover = projectAllowsClusterTakeover(proj);

    ensureNode({
      id: appNodeId,
      label: 'GitOpsApp',
      kind: app.kind,
      name: app.name,
      namespace: app.namespace,
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: allowsClusterTakeover ? 90 : 50,
      summary: `ArgoCD ${app.kind} ${app.namespace}/${app.name} (project: ${app.project}${allowsClusterTakeover ? ', cluster-scoped sync!' : ''})`,
      sourceFile: app.sourceFile,
      sourceLine: app.sourceLine,
      metadata: {
        project: app.project,
        automatedSync: app.automatedSync,
        allowsClusterTakeover,
        destinationNamespace: app.destinationNamespace ?? '',
      },
    });

    // Inbound: Git Repo(s) -> ArgoCD Application
    for (const repoUrl of app.repoUrls) {
      const repoNodeId = ensureGitRepoNode(repoUrl, app.sourceFile, app.sourceLine);
      addEdge({
        from: repoNodeId,
        to: appNodeId,
        kind: 'GITOPS_SYNC_APP',
        cutId: `argocd:app:${app.namespace}/${app.name}:source-pin`,
        remediable: true,
        remediationKind: 'harden-gitops',
        remediationTitle: `Pin targetRevision & enforce signed commits on ArgoCD ${appRef}`,
        remediationSummary: `ArgoCD ${appRef} reconciles manifests directly from ${repoUrl}.`,
        remediationPatch: `# Pin spec.source.targetRevision to signed release tags and restrict AppProject/${app.project} sourceRepos`,
        reason: `ArgoCD ${appRef} syncs manifests from Git repository ${repoUrl}${app.automatedSync ? ' with automated sync enabled' : ''}.`,
        sourceFile: app.sourceFile,
        sourceLine: app.sourceLine,
        resourceRef: appRef,
        severityOverride: app.automatedSync ? 'CRITICAL' : 'HIGH',
        cutCategory: 'gitops',
      });
    }

    // Inbound: ApplicationSet PullRequest generator without trusted maintainer label filter
    if (app.hasPrGenerator && !app.prGeneratorTrustedFilter) {
      const prEntry = ensureForkPrEntry(app.sourceFile, app.sourceLine);
      addEdge({
        from: prEntry,
        to: appNodeId,
        kind: 'ARGOCD_PR_GENERATOR',
        cutId: `argocd:appset:${app.namespace}/${app.name}:pr-gen`,
        remediable: true,
        remediationKind: 'harden-gitops',
        remediationTitle: `Require maintainer label filter on ArgoCD ApplicationSet ${app.namespace}/${app.name}`,
        remediationSummary: `Unfiltered pullRequest generator creates live cluster Applications from untrusted external PRs.`,
        remediationPatch: `# Add generators[].pullRequest.github.labels: ["ok-to-preview"] on ${appRef} (${app.sourceFile}:${app.sourceLine})`,
        reason: `ArgoCD ApplicationSet ${app.namespace}/${app.name} uses an unfiltered pullRequest generator allowing untrusted PRs to deploy cluster manifests.`,
        sourceFile: app.sourceFile,
        sourceLine: app.sourceLine,
        resourceRef: appRef,
        cutCategory: 'gitops',
      });
    }

    // Outbound: Unrestricted AppProject -> tz:cluster-admin vs Locked AppProject -> namespace SAs only (0-FP!)
    if (allowsClusterTakeover) {
      addEdge({
        from: appNodeId,
        to: ensureClusterAdminTz(),
        kind: 'GITOPS_CLUSTER_SYNC_TAKEOVER',
        cutId: `argocd:project:${proj.name}:cluster-whitelist`,
        remediable: true,
        remediationKind: 'harden-gitops',
        remediationTitle: `Clear clusterResourceWhitelist on ArgoCD AppProject/${proj.name}`,
        remediationSummary: `AppProject "${proj.name}" allows syncing cluster-scoped RBAC/webhook resources via argocd-application-controller, granting effective cluster-admin from Git.`,
        remediationPatch: `# In ${proj.sourceFile}:${proj.sourceLine} — set spec.clusterResourceWhitelist: [] on AppProject/${proj.name} and move Application/${app.name} off the default project`,
        reason: `ArgoCD ${appRef} belongs to AppProject "${proj.name}", whose clusterResourceWhitelist permits syncing ClusterRoleBindings/ClusterRoles/Webhooks.`,
        sourceFile: proj.sourceFile !== 'argocd-builtin' ? proj.sourceFile : app.sourceFile,
        sourceLine: proj.sourceFile !== 'argocd-builtin' ? proj.sourceLine : app.sourceLine,
        resourceRef: `AppProject/${proj.namespace}/${proj.name}`,
        cutCategory: 'gitops',
      });
    } else {
      // Locked AppProject (clusterResourceWhitelist: []) -> scope strictly to destination namespace SAs (0 FP!)
      const destNs = app.destinationNamespace;
      if (destNs && destNs !== '*') {
        const nsSAs = serviceAccountsByNs.get(destNs) ?? [];
        for (const saNode of nsSAs) {
          addEdge({
            from: appNodeId,
            to: saNode.id,
            kind: 'GITOPS_NAMESPACE_SYNC',
            cutId: `argocd:app:${app.namespace}/${app.name}:dest-scope`,
            remediable: true,
            remediationKind: 'harden-gitops',
            remediationTitle: `Restrict namespace sync scope on ArgoCD ${appRef}`,
            remediationSummary: `ArgoCD ${appRef} can deploy workloads mounting ServiceAccount ${destNs}/${saNode.name}.`,
            remediationPatch: `# Restrict namespaceResourceWhitelist and destination scope on AppProject/${proj.name}`,
            reason: `ArgoCD ${appRef} reconciles resources into namespace "${destNs}", allowing workload deployment under ServiceAccount ${destNs}/${saNode.name}.`,
            sourceFile: app.sourceFile,
            sourceLine: app.sourceLine,
            resourceRef: appRef,
            cutCategory: 'gitops',
          });
        }
      }
    }
  }

  // ArgoCD anonymous access + privileged default RBAC (`argocd-cm` + `argocd-rbac-cm`)
  if (cicd.argoConfig?.anonymousEnabled) {
    const { isAdmin, canSyncApps } = argoPolicyGrantsWrite(
      cicd.argoConfig.policyDefault,
      cicd.argoConfig.policyCsvLines
    );
    if (isAdmin || canSyncApps) {
      const inetId = ensureInternetEntry(cicd.argoConfig.sourceFile, cicd.argoConfig.sourceLine);
      if (isAdmin) {
        addEdge({
          from: inetId,
          to: ensureClusterAdminTz(),
          kind: 'ARGOCD_ANON_ADMIN',
          cutId: 'argocd:cm:disable-anonymous',
          remediable: true,
          remediationKind: 'harden-gitops',
          remediationTitle: 'Disable users.anonymous.enabled in argocd-cm & restrict argocd-rbac-cm policy.default',
          remediationSummary: `Anonymous authentication is enabled with default policy "${cicd.argoConfig.policyDefault || 'admin'}", allowing unauthenticated cluster-admin takeover via ArgoCD.`,
          remediationPatch: `kubectl patch configmap argocd-cm -n argocd --type merge -p '{"data":{"users.anonymous.enabled":"false"}}'`,
          reason: `argocd-cm enables users.anonymous.enabled=true while argocd-rbac-cm grants admin privileges to default policy "${cicd.argoConfig.policyDefault}".`,
          sourceFile: cicd.argoConfig.sourceFile,
          sourceLine: cicd.argoConfig.sourceLine,
          resourceRef: 'ConfigMap/argocd/argocd-cm',
          cutCategory: 'gitops',
        });
      }
      for (const appInfo of argoAppNodes) {
        addEdge({
          from: inetId,
          to: appInfo.id,
          kind: 'ARGOCD_ANON_ADMIN',
          cutId: 'argocd:cm:disable-anonymous',
          remediable: true,
          remediationKind: 'harden-gitops',
          remediationTitle: 'Disable users.anonymous.enabled in argocd-cm',
          remediationSummary: `Anonymous users can sync or mutate ArgoCD Application ${appInfo.namespace}/${appInfo.name}.`,
          remediationPatch: `kubectl patch configmap argocd-cm -n argocd --type merge -p '{"data":{"users.anonymous.enabled":"false"}}'`,
          reason: `argocd-cm enables anonymous access with application write/sync privileges.`,
          sourceFile: cicd.argoConfig.sourceFile,
          sourceLine: cicd.argoConfig.sourceLine,
          resourceRef: 'ConfigMap/argocd/argocd-cm',
          cutCategory: 'gitops',
        });
      }
    }
  }

  // In-cluster K8s RBAC -> ArgoCD CRD mutation (`argoproj.io` `applications` / `applicationsets` / `appprojects`)
  for (const doc of k8sDocs) {
    if (doc.kind !== 'Role' && doc.kind !== 'ClusterRole') continue;
    const rules = doc.rules ?? [];
    if (rules.length === 0) continue;

    // Skip cluster-admin wildcard roles (already directly linked to tz:cluster-admin)
    const isWildcardAdmin =
      doc.kind === 'ClusterRole' &&
      (doc.metadata.name === 'cluster-admin' ||
        rules.some(
          (r) =>
            (r.apiGroups ?? ['']).includes('*') &&
            (r.resources ?? []).includes('*') &&
            (r.verbs ?? []).includes('*')
        ));
    if (isWildcardAdmin) continue;

    const matchingRoleNodes = [...nodeMap.values()].filter(
      (n) =>
        n.label === 'Role' &&
        n.metadata.roleKind === doc.kind &&
        n.metadata.roleName === doc.metadata.name &&
        (doc.kind === 'ClusterRole' || n.namespace === (doc.metadata.namespace || 'default'))
    );
    if (matchingRoleNodes.length === 0) continue;

    const roleRef =
      doc.kind === 'ClusterRole'
        ? `ClusterRole/${doc.metadata.name}`
        : `Role/${doc.metadata.namespace || 'default'}/${doc.metadata.name}`;

    for (const rule of rules) {
      if (ruleMatches(rule, 'argoproj.io', 'appprojects', ['create', 'update', 'patch'])) {
        for (const rNode of matchingRoleNodes) {
          addEdge({
            from: rNode.id,
            to: ensureClusterAdminTz(),
            kind: 'GITOPS_CLUSTER_SYNC_TAKEOVER',
            cutId: `rule:${roleRef}:argocd-appprojects`,
            remediable: true,
            remediationKind: 'narrow-role-rule',
            remediationTitle: `Remove write access on argoproj.io/appprojects from ${roleRef}`,
            remediationSummary: `Mutating ArgoCD AppProjects allows expanding clusterResourceWhitelist to sync arbitrary ClusterRoleBindings.`,
            remediationPatch: `# Remove create/update/patch on argoproj.io/appprojects from ${roleRef} (${doc.__sourceFile}:${doc.__sourceLine})`,
            reason: `${roleRef} can create/update/patch ArgoCD AppProjects, enabling cluster-admin escalation via argocd-application-controller.`,
            sourceFile: doc.__sourceFile,
            sourceLine: doc.__sourceLine,
            resourceRef: roleRef,
            cutCategory: 'rbac',
          });
        }
      }

      if (
        ruleMatches(rule, 'argoproj.io', 'applications', ['create', 'update', 'patch']) ||
        ruleMatches(rule, 'argoproj.io', 'applicationsets', ['create', 'update', 'patch'])
      ) {
        for (const rNode of matchingRoleNodes) {
          const scope = String(rNode.metadata.scope ?? '*');
          const targetApps =
            scope === '*'
              ? argoAppNodes
              : argoAppNodes.filter((a) => a.namespace === scope);
          for (const a of targetApps) {
            addEdge({
              from: rNode.id,
              to: a.id,
              kind: 'GITOPS_SYNC_APP',
              cutId: `rule:${roleRef}:argocd-apps`,
              remediable: true,
              remediationKind: 'narrow-role-rule',
              remediationTitle: `Remove write access on argoproj.io/applications from ${roleRef}`,
              remediationSummary: `Mutating ArgoCD Application ${a.namespace}/${a.name} allows pointing it to an attacker-controlled Git repo.`,
              remediationPatch: `# Remove create/update/patch on argoproj.io/applications from ${roleRef} (${doc.__sourceFile}:${doc.__sourceLine})`,
              reason: `${roleRef} can create/update/patch ArgoCD Applications in scope (${scope}), hijacking ${a.namespace}/${a.name}.`,
              sourceFile: doc.__sourceFile,
              sourceLine: doc.__sourceLine,
              resourceRef: roleRef,
              cutCategory: 'rbac',
            });
          }
        }
      }
    }
  }

  // =========================================================================
  // PHASE 3: Flux CD GitOps Attack Paths
  // =========================================================================
  const fluxSourceNodes = new Map<string, { id: string; namespace: string; name: string }>();

  for (const src of cicd.fluxSources) {
    const srcNodeId = `flux:src:${src.namespace}/${src.name}`;
    const srcRef = `${src.kind}/${src.namespace}/${src.name}`;
    fluxSourceNodes.set(`${src.namespace}/${src.name}`, {
      id: srcNodeId,
      namespace: src.namespace,
      name: src.name,
    });

    ensureNode({
      id: srcNodeId,
      label: 'GitOpsApp',
      kind: src.kind,
      name: src.name,
      namespace: src.namespace,
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: 45,
      summary: `Flux ${src.kind} ${src.namespace}/${src.name} (${src.url})`,
      sourceFile: src.sourceFile,
      sourceLine: src.sourceLine,
      metadata: { url: src.url, sourceKind: src.kind },
    });

    if (src.kind === 'GitRepository') {
      const repoNodeId = ensureGitRepoNode(src.url, src.sourceFile, src.sourceLine);
      addEdge({
        from: repoNodeId,
        to: srcNodeId,
        kind: 'FLUX_SOURCE_FETCH',
        cutId: `flux:src:${src.namespace}/${src.name}:verify-source`,
        remediable: true,
        remediationKind: 'harden-gitops',
        remediationTitle: `Require GPG/commit verification on Flux ${srcRef}`,
        remediationSummary: `Flux source-controller fetches manifests from ${src.url}.`,
        remediationPatch: `# Configure spec.verify (GPG/signed tags) on ${srcRef} (${src.sourceFile}:${src.sourceLine})`,
        reason: `Flux ${srcRef} fetches cluster manifests from Git repository ${src.url}.`,
        sourceFile: src.sourceFile,
        sourceLine: src.sourceLine,
        resourceRef: srcRef,
        cutCategory: 'gitops',
      });
    } else if (src.kind === 'OCIRepository') {
      const { id: regId, norm } = ensureRegistryImageNode(src.url, src.sourceFile, src.sourceLine);
      addEdge({
        from: regId,
        to: srcNodeId,
        kind: 'FLUX_SOURCE_FETCH',
        cutId: `flux:src:${src.namespace}/${src.name}:verify-oci`,
        remediable: true,
        remediationKind: 'harden-gitops',
        remediationTitle: `Enforce Cosign/Notation signature verification on Flux ${srcRef}`,
        remediationSummary: `Flux source-controller fetches OCI artifact ${norm.canonicalId}.`,
        remediationPatch: `# Add spec.verify.provider: cosign on ${srcRef} (${src.sourceFile}:${src.sourceLine})`,
        reason: `Flux ${srcRef} pulls manifests from OCI repository ${norm.canonicalId}.`,
        sourceFile: src.sourceFile,
        sourceLine: src.sourceLine,
        resourceRef: srcRef,
        cutCategory: 'gitops',
      });
      // Also link any matching CI-pushed RegistryImage with the same repoKey (e.g. dynamic tag)
      for (const pushed of registryImagesByRepoKey.get(norm.repoKey) ?? []) {
        if (pushed.id === regId) continue;
        addEdge({
          from: pushed.id,
          to: srcNodeId,
          kind: 'FLUX_SOURCE_FETCH',
          cutId: `flux:src:${src.namespace}/${src.name}:verify-oci`,
          remediable: true,
          remediationKind: 'harden-gitops',
          remediationTitle: `Enforce Cosign/Notation signature verification on Flux ${srcRef}`,
          remediationSummary: `CI pipeline pushes to OCI repository ${norm.repoKey} consumed by Flux ${srcRef}.`,
          remediationPatch: `# Add spec.verify.provider: cosign on ${srcRef}`,
          reason: `CI-pushed OCI image ${pushed.norm.canonicalId} feeds Flux ${srcRef}.`,
          sourceFile: src.sourceFile,
          sourceLine: src.sourceLine,
          resourceRef: srcRef,
          cutCategory: 'gitops',
        });
      }
    }
  }

  // Check if flux-system/kustomize-controller SA already has outbound RBAC in the graph
  const controllerSaId = 'sa:flux-system/kustomize-controller';
  const controllerSaHasRbac = [...edgeMap.values()].some((e) => e.from === controllerSaId);

  for (const rec of cicd.fluxReconcilers) {
    const recNodeId = `flux:rec:${rec.namespace}/${rec.name}`;
    const recRef = `${rec.kind}/${rec.namespace}/${rec.name}`;
    const effectiveSaName = rec.serviceAccountName ?? parsedCicd.fluxDefaultServiceAccount;

    ensureNode({
      id: recNodeId,
      label: 'GitOpsApp',
      kind: rec.kind,
      name: rec.name,
      namespace: rec.namespace,
      tierZero: false,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: effectiveSaName ? 40 : 90,
      summary: `Flux ${rec.kind} ${rec.namespace}/${rec.name}${effectiveSaName ? ` (impersonates SA: ${effectiveSaName})` : ' [missing serviceAccountName -> controller admin!]'}`,
      sourceFile: rec.sourceFile,
      sourceLine: rec.sourceLine,
      metadata: {
        sourceKind: rec.sourceKind,
        sourceName: rec.sourceName,
        sourceNamespace: rec.sourceNamespace,
        serviceAccountName: effectiveSaName ?? '',
        targetNamespace: rec.targetNamespace ?? '',
      },
    });

    // Source -> Reconciler link
    if (rec.sourceName) {
      const srcKey = `${rec.sourceNamespace}/${rec.sourceName}`;
      const srcNodeId =
        fluxSourceNodes.get(srcKey)?.id ??
        ensureNode({
          id: `flux:src:${srcKey}`,
          label: 'GitOpsApp',
          kind: rec.sourceKind,
          name: rec.sourceName,
          namespace: rec.sourceNamespace,
          tierZero: false,
          isEntryPoint: false,
          internetExposed: false,
          riskScore: 45,
          summary: `Flux ${rec.sourceKind} ${srcKey}`,
          sourceFile: rec.sourceFile,
          sourceLine: rec.sourceLine,
          metadata: { sourceKind: rec.sourceKind },
        }).id;

      const isCrossNsRef = rec.sourceNamespace !== rec.namespace;
      if (isCrossNsRef && !cicd.fluxNoCrossNamespaceRefs) {
        addEdge({
          from: srcNodeId,
          to: recNodeId,
          kind: 'FLUX_CROSS_NS_REF',
          cutId: 'flux:controller:no-cross-ns-refs',
          remediable: true,
          remediationKind: 'harden-gitops',
          remediationTitle: 'Enable --no-cross-namespace-refs=true on Flux controllers',
          remediationSummary: `Flux ${recRef} references ${rec.sourceKind}/${srcKey} across namespace boundaries without --no-cross-namespace-refs=true.`,
          remediationPatch: `# Add --no-cross-namespace-refs=true to kustomize-controller and helm-controller container args`,
          reason: `Flux ${recRef} (ns/${rec.namespace}) reconciles cross-namespace source ${rec.sourceKind}/${srcKey} while --no-cross-namespace-refs=true is not enabled.`,
          sourceFile: rec.sourceFile,
          sourceLine: rec.sourceLine,
          resourceRef: recRef,
          cutCategory: 'gitops',
        });

        // A tenant identity operating in `rec.namespace` can author/mutate this cross-ns reconciler
        const tenantEntryId = `entry:flux-tenant:${rec.namespace}`;
        ensureNode({
          id: tenantEntryId,
          label: 'EntryPoint',
          kind: 'FluxTenant',
          name: `Tenant (${rec.namespace})`,
          namespace: rec.namespace,
          tierZero: false,
          isEntryPoint: true,
          internetExposed: false,
          riskScore: 70,
          summary: `Tenant principal in namespace "${rec.namespace}" authoring cross-namespace Flux reconcilers`,
          sourceFile: rec.sourceFile,
          sourceLine: rec.sourceLine,
          metadata: { external: false, tenantNamespace: rec.namespace },
        });
        addEdge({
          from: tenantEntryId,
          to: recNodeId,
          kind: 'FLUX_CROSS_NS_REF',
          cutId: 'flux:controller:no-cross-ns-refs',
          remediable: true,
          remediationKind: 'harden-gitops',
          remediationTitle: 'Enable --no-cross-namespace-refs=true on Flux controllers',
          remediationSummary: `Tenant in "${rec.namespace}" can create/modify ${recRef} referencing privileged namespace "${rec.sourceNamespace}" because --no-cross-namespace-refs=true is disabled.`,
          remediationPatch: `# Add --no-cross-namespace-refs=true to kustomize-controller and helm-controller container args`,
          reason: `Tenant principal in "${rec.namespace}" controls cross-namespace Flux ${recRef} referencing ${rec.sourceKind}/${srcKey}.`,
          sourceFile: rec.sourceFile,
          sourceLine: rec.sourceLine,
          resourceRef: recRef,
          cutCategory: 'gitops',
        });
      } else if (!isCrossNsRef) {
        addEdge({
          from: srcNodeId,
          to: recNodeId,
          kind: 'FLUX_RECONCILE',
          cutId: `flux:${rec.kind.toLowerCase()}:${rec.namespace}/${rec.name}:source`,
          remediable: true,
          remediationKind: 'harden-gitops',
          remediationTitle: `Review source binding on Flux ${recRef}`,
          remediationSummary: `Flux ${recRef} reconciles manifests from ${rec.sourceKind}/${srcKey}.`,
          remediationPatch: `# Pin source revision and restrict path/serviceAccountName on ${recRef} (${rec.sourceFile}:${rec.sourceLine})`,
          reason: `Flux ${recRef} applies manifests fetched by ${rec.sourceKind}/${srcKey}.`,
          sourceFile: rec.sourceFile,
          sourceLine: rec.sourceLine,
          resourceRef: recRef,
          cutCategory: 'gitops',
        });
      }
    }

    // Reconciler -> Identity / Impersonation boundary
    if (effectiveSaName) {
      const saId = ensureServiceAccountNode(rec.namespace, effectiveSaName, rec.sourceFile, rec.sourceLine);
      addEdge({
        from: recNodeId,
        to: saId,
        kind: 'FLUX_IMPERSONATE_SA',
        cutId: `flux:${rec.kind.toLowerCase()}:${rec.namespace}/${rec.name}:sa`,
        remediable: true,
        remediationKind: 'harden-gitops',
        remediationTitle: `Verify least-privilege RBAC on Flux impersonated SA ${rec.namespace}/${effectiveSaName}`,
        remediationSummary: `Flux ${recRef} impersonates ServiceAccount ${rec.namespace}/${effectiveSaName} when applying manifests.`,
        remediationPatch: `# Ensure RoleBinding for ServiceAccount/${rec.namespace}/${effectiveSaName} is strictly namespace-scoped`,
        reason: `Flux ${recRef} sets spec.serviceAccountName=${effectiveSaName}, scoping reconciliation to that ServiceAccount's RBAC.`,
        sourceFile: rec.sourceFile,
        sourceLine: rec.sourceLine,
        resourceRef: recRef,
        cutCategory: 'gitops',
      });
    } else {
      // Missing spec.serviceAccountName (and no --default-service-account) -> controller cluster-admin fallback!
      const targetId = controllerSaHasRbac ? controllerSaId : ensureClusterAdminTz();
      addEdge({
        from: recNodeId,
        to: targetId,
        kind: 'FLUX_DEFAULT_CONTROLLER_ADMIN',
        cutId: `flux:${rec.kind.toLowerCase()}:${rec.namespace}/${rec.name}:require-sa`,
        remediable: true,
        remediationKind: 'harden-gitops',
        remediationTitle: `Set spec.serviceAccountName on Flux ${recRef}`,
        remediationSummary: `Omitting spec.serviceAccountName causes Flux's controller to apply manifests with its own cluster-admin ServiceAccount.`,
        remediationPatch: `# In ${rec.sourceFile}:${rec.sourceLine} — set spec.serviceAccountName to a least-privilege tenant ServiceAccount on ${recRef}`,
        reason: `Flux ${recRef} omits spec.serviceAccountName, defaulting to the cluster-admin Flux controller identity.`,
        sourceFile: rec.sourceFile,
        sourceLine: rec.sourceLine,
        resourceRef: recRef,
        cutCategory: 'gitops',
      });
    }
  }

  // Tenant RBAC -> Flux Cross-Namespace Reference Hijack (ONLY when --no-cross-namespace-refs=true is absent!)
  if (!cicd.fluxNoCrossNamespaceRefs && fluxSourceNodes.size > 0) {
    const privilegedSources = [...fluxSourceNodes.values()].filter(
      (s) => s.namespace === 'flux-system'
    );
    if (privilegedSources.length > 0) {
      for (const doc of k8sDocs) {
        if (doc.kind !== 'Role' && doc.kind !== 'ClusterRole') continue;
        const rules = doc.rules ?? [];
        const canWriteFlux = rules.some(
          (r) =>
            ruleMatches(r, 'kustomize.toolkit.fluxcd.io', 'kustomizations', ['create', 'update', 'patch']) ||
            ruleMatches(r, 'helm.toolkit.fluxcd.io', 'helmreleases', ['create', 'update', 'patch'])
        );
        if (!canWriteFlux) continue;

        const roleNodes = [...nodeMap.values()].filter(
          (n) =>
            n.label === 'Role' &&
            n.metadata.roleKind === doc.kind &&
            n.metadata.roleName === doc.metadata.name &&
            n.namespace !== 'flux-system'
        );
        for (const rNode of roleNodes) {
          for (const privSrc of privilegedSources) {
            addEdge({
              from: rNode.id,
              to: privSrc.id,
              kind: 'FLUX_CROSS_NS_REF',
              cutId: 'flux:controller:no-cross-ns-refs',
              remediable: true,
              remediationKind: 'harden-gitops',
              remediationTitle: 'Enable --no-cross-namespace-refs=true on Flux controllers',
              remediationSummary: `Tenant role ${rNode.name} can create Flux reconcilers referencing cross-namespace source ${privSrc.namespace}/${privSrc.name} because --no-cross-namespace-refs=true is disabled.`,
              remediationPatch: `# Add --no-cross-namespace-refs=true to kustomize-controller and helm-controller Deployment args`,
              reason: `Role ${rNode.name} can write Flux reconcilers in namespace "${rNode.namespace}" and pivot to cross-namespace Flux source ${privSrc.namespace}/${privSrc.name}.`,
              sourceFile: doc.__sourceFile,
              sourceLine: doc.__sourceLine,
              resourceRef: `${doc.kind}/${rNode.namespace}/${doc.metadata.name}`,
              cutCategory: 'gitops',
            });
          }
        }
      }
    }
  }

  const nodesArr = [...nodeMap.values()];
  const edgesArr = [...edgeMap.values()];
  const elapsedMs = Number((performance.now() - compileStart).toFixed(2));

  return {
    ...graph,
    nodes: nodesArr,
    edges: edgesArr,
    ...(blockedEdges.length > 0 ? { blockedEdges } : {}),
    stats: {
      ...graph.stats,
      principals: nodesArr.filter((n) => n.label === 'Principal').length,
      roles: nodesArr.filter((n) => n.label === 'Role').length,
      secrets: nodesArr.filter((n) => n.label === 'Secret').length,
      cloudRoles: nodesArr.filter((n) => n.label === 'CloudRole').length,
      tierZeroCount: nodesArr.filter((n) => n.tierZero).length,
      compileMs: Number((graph.stats.compileMs + elapsedMs).toFixed(2)),
    },
    warnings: [...graph.warnings, ...cicd.warnings],
  };
}
