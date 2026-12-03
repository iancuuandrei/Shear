import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parseManifests, type SourceInput } from './parser/k8sParser.js';
import { compileClusterGraph } from './engine/compiler.js';
import {
  parseCicdInputs,
  parseGithubActionsWorkflow,
  parseGithubOidcTrustsFromContent,
  sniffCicdFormat,
} from './parser/cicdParser.js';
import { compileCicdAndGitOps } from './engine/cicdCompiler.js';
import { CICD_CROSS_PLANE_SCENARIOS } from './benchmarks/v2Datasets.js';
import type { CompiledGraph } from './model/types.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../../..');
const CORPORA_DIR = path.join(REPO_ROOT, 'benchmarks', 'corpora');

function readCorpusFile(relPath: string): SourceInput {
  const abs = path.join(CORPORA_DIR, relPath);
  return {
    filename: relPath.replace(/\\/g, '/'),
    content: fs.readFileSync(abs, 'utf-8'),
  };
}

/** Simple in-memory directed BFS helper for verifying exact multi-hop reachability on CompiledGraph. */
function findShortestPath(graph: CompiledGraph, startId: string, targetId: string): string[] | null {
  const adj = new Map<string, string[]>();
  for (const e of graph.edges) {
    const list = adj.get(e.from) ?? [];
    list.push(e.to);
    adj.set(e.from, list);
  }
  const visited = new Set<string>([startId]);
  const parent = new Map<string, string>();
  const queue: string[] = [startId];
  for (let qi = 0; qi < queue.length; qi++) {
    const cur = queue[qi];
    if (cur === targetId) {
      const chain: string[] = [];
      let n: string | undefined = targetId;
      while (n) {
        chain.push(n);
        n = parent.get(n);
      }
      return chain.reverse();
    }
    for (const next of adj.get(cur) ?? []) {
      if (!visited.has(next)) {
        visited.add(next);
        parent.set(next, cur);
        queue.push(next);
      }
    }
  }
  return null;
}

function compileAll(inputs: SourceInput[], options?: { repoName?: string }): CompiledGraph {
  const parsedK8s = parseManifests(inputs);
  const baseGraph = compileClusterGraph('test-cluster', inputs);
  const cicd = parseCicdInputs(inputs, parsedK8s.documents);
  return compileCicdAndGitOps(baseGraph, cicd, parsedK8s.documents, options);
}

describe('Module 2 — Browser-Safety & Pure-TS Contract', () => {
  it('contains ZERO node:* imports in cicdParser.ts and cicdCompiler.ts', () => {
    const parserSrc = fs.readFileSync(path.join(__dirname, 'parser', 'cicdParser.ts'), 'utf-8');
    const compilerSrc = fs.readFileSync(path.join(__dirname, 'engine', 'cicdCompiler.ts'), 'utf-8');
    expect(parserSrc).not.toMatch(/from\s+['"]node:/);
    expect(compilerSrc).not.toMatch(/from\s+['"]node:/);
    expect(parserSrc).not.toMatch(/require\(['"]node:/);
    expect(compilerSrc).not.toMatch(/require\(['"]node:/);
  });
});

describe('Module 2 — Format Sniffing & Parsers (cicdParser.ts)', () => {
  it('sniffs GitHub Actions, ArgoCD, Flux, Kustomize overlay, and GitHub OIDC trust formats accurately', () => {
    expect(
      sniffCicdFormat({
        filename: '.github/workflows/ci.yml',
        content: 'on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok',
      })
    ).toBe('github-actions');

    expect(
      sniffCicdFormat({
        filename: 'apps/prod-app.yaml',
        content: 'apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: prod',
      })
    ).toBe('argocd');

    expect(
      sniffCicdFormat({
        filename: 'flux/sync.yaml',
        content: 'apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: app',
      })
    ).toBe('flux');

    expect(
      sniffCicdFormat({
        filename: 'iam/oidc.tf',
        content: 'resource "aws_iam_role" "ci" { assume_role_policy = "token.actions.githubusercontent.com" }',
      })
    ).toBe('github-oidc-iam');

    expect(
      sniffCicdFormat({
        filename: 'k8s/deployment.yaml',
        content: 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web',
      })
    ).toBeNull();
  });

  it('parses YAML 1.1 boolean "true:" trigger key, exact step line numbers, permissions, and matrix runs-on', () => {
    const wfYaml = `# kubecut.io/repo: acme/payments
name: Build
true:
  pull_request_target:
    branches: [main]
permissions: write-all
jobs:
  build:
    runs-on: \${{ matrix.runner }}
    strategy:
      matrix:
        runner: [ubuntu-latest, self-hosted]
    steps:
      - name: Checkout
        uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - name: Test
        run: npm test
`;
    const wf = parseGithubActionsWorkflow(wfYaml, '.github/workflows/build.yml');
    expect(wf).not.toBeNull();
    expect(wf!.repoName).toBe('acme/payments');
    expect(wf!.triggers).toEqual(['pull_request_target']);
    expect(wf!.workflowPermissions['id-token']).toBe('write');
    expect(wf!.jobs).toHaveLength(1);
    expect(wf!.jobs[0].line).toBe(8);
    expect(wf!.jobs[0].runsOn).toContain('self-hosted');
    expect(wf!.jobs[0].steps[0].line).toBe(14);
    expect(wf!.jobs[0].steps[1].line).toBe(18);
  });

  it('distinguishes wildcard StringLike / missing :sub from hardened StringEquals main & environment OIDC pins', () => {
    const tfContent = `
resource "aws_iam_role" "wildcard_org" {
  name = "ci-wildcard-org"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringLike": { "token.actions.githubusercontent.com:sub": "repo:acme/*" }
    }
  }]
}
EOF
}

resource "aws_iam_role" "missing_sub" {
  name = "ci-missing-sub"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" }
    }
  }]
}
EOF
}

resource "aws_iam_role" "hardened_main" {
  name = "ci-hardened-main"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:acme/payments:ref:refs/heads/main"
      }
    }
  }]
}
EOF
}

resource "aws_iam_role" "hardened_env" {
  name = "ci-hardened-env"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:acme/payments:environment:production"
      }
    }
  }]
}
EOF
}
`;
    const trusts = parseGithubOidcTrustsFromContent(tfContent, 'iam/oidc.tf');
    expect(trusts).toHaveLength(4);

    const byName = new Map(trusts.map((t) => [t.roleName, t]));
    expect(byName.get('ci-wildcard-org')!.isWildcard).toBe(true);
    expect(byName.get('ci-wildcard-org')!.conditionOperator).toBe('StringLike');
    expect(byName.get('ci-wildcard-org')!.isMainOrEnvPinned).toBe(false);

    expect(byName.get('ci-missing-sub')!.isWildcard).toBe(true);
    expect(byName.get('ci-missing-sub')!.conditionOperator).toBe('Missing');

    expect(byName.get('ci-hardened-main')!.isWildcard).toBe(false);
    expect(byName.get('ci-hardened-main')!.conditionOperator).toBe('StringEquals');
    expect(byName.get('ci-hardened-main')!.isMainOrEnvPinned).toBe(true);

    expect(byName.get('ci-hardened-env')!.isWildcard).toBe(false);
    expect(byName.get('ci-hardened-env')!.isMainOrEnvPinned).toBe(true);
  });

  it('strictly ignores plain Kustomize (kustomize.config.k8s.io/v1beta1) while parsing Flux Kustomization (kustomize.toolkit.fluxcd.io/*)', () => {
    const inputs: SourceInput[] = [
      {
        filename: 'base/kustomization.yaml',
        content: `
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - deployment.yaml
`,
      },
      {
        filename: 'flux/app-ks.yaml',
        content: `
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata:
  name: web-app
  namespace: apps
spec:
  serviceAccountName: app-reconciler
  sourceRef:
    kind: GitRepository
    name: web-repo
`,
      },
    ];
    const cicd = parseCicdInputs(inputs);
    expect(cicd.fluxReconcilers).toHaveLength(1);
    expect(cicd.fluxReconcilers[0].name).toBe('web-app');
    expect(cicd.fluxReconcilers[0].serviceAccountName).toBe('app-reconciler');
  });
});

describe('Module 2 — All 7 GitHub Actions Attack Patterns & Zero-FP Controls', () => {
  it('detects Pattern 1: GHA_PWN_REQUEST (pull_request_target + untrusted head checkout + run) with external: true entry', () => {
    const graph = compileAll([
      {
        filename: '.github/workflows/pwn.yml',
        content: `
on: pull_request_target
permissions:
  contents: write
jobs:
  pr-build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: npm ci && npm test
`,
      },
    ]);

    const pwnEdges = graph.edges.filter((e) => e.kind === 'GHA_PWN_REQUEST');
    expect(pwnEdges).toHaveLength(1);
    expect(pwnEdges[0].from).toBe('entry:github-fork-pr');
    expect(pwnEdges[0].to).toBe('gha:wf:.github/workflows/pwn.yml:pr-build');

    // Blueprint Resolution C3: external unauthenticated entry anchor MUST carry metadata.external === true
    const entryNode = graph.nodes.find((n) => n.id === 'entry:github-fork-pr');
    expect(entryNode?.isEntryPoint).toBe(true);
    expect(entryNode?.internetExposed).toBe(true);
    expect(entryNode?.metadata.external).toBe(true);
  });

  it('detects Pattern 2: GHA_ARTIFACT_POISONING (workflow_run + download-artifact + shell execution)', () => {
    const graph = compileAll([
      {
        filename: '.github/workflows/post-ci.yml',
        content: `
on:
  workflow_run:
    workflows: ["PR Build"]
    types: [completed]
permissions:
  contents: write
jobs:
  process:
    runs-on: ubuntu-latest
    steps:
      - uses: dawidd6/action-download-artifact@v3
        with:
          workflow: pr.yml
      - run: ./scripts/publish-comment.sh
`,
      },
    ]);

    const edges = graph.edges.filter((e) => e.kind === 'GHA_ARTIFACT_POISONING');
    expect(edges).toHaveLength(1);
    expect(edges[0].from).toBe('entry:github-fork-pr');
  });

  it('detects Pattern 3: GHA_SCRIPT_INJECTION and produces 0 FP on safe step.env quoted shell usage', () => {
    const vulnGraph = compileAll([
      {
        filename: '.github/workflows/inject.yml',
        content: `
on: pull_request_target
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "PR Title: \${{ github.event.pull_request.title }}"
`,
      },
    ]);
    expect(vulnGraph.edges.filter((e) => e.kind === 'GHA_SCRIPT_INJECTION')).toHaveLength(1);

    // Safe negative control: bound via step.env and quoted in shell (NO ${{ env.PR_TITLE }}!)
    const safeGraph = compileAll([
      {
        filename: '.github/workflows/safe-env.yml',
        content: `
on: pull_request_target
permissions:
  pull-requests: read
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - env:
          PR_TITLE: \${{ github.event.pull_request.title }}
          HEAD_REF: \${{ github.head_ref }}
        run: |
          echo "PR Title: $PR_TITLE"
          echo "Branch: $HEAD_REF"
`,
      },
    ]);
    expect(safeGraph.edges.filter((e) => e.kind === 'GHA_SCRIPT_INJECTION')).toHaveLength(0);
    expect(safeGraph.edges.filter((e) => e.kind === 'GHA_PWN_REQUEST')).toHaveLength(0);
  });

  it('detects Pattern 4: GHA_UNPINNED_ACTION on sensitive jobs & KEV compromised actions (CVE-2025-30066/30154), 0 FP on SHA-pinned or read-only jobs', () => {
    const graph = compileAll([
      {
        filename: '.github/workflows/actions.yml',
        content: `
on: pull_request
jobs:
  kev_readonly:
    runs-on: ubuntu-latest
    permissions:
      pull-requests: read
    steps:
      - uses: tj-actions/changed-files@v45
      - uses: reviewdog/action-setup@v1
  sensitive_unpinned:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - uses: third-party-org/deploy-helper@v2
      - uses: third-party-org/pinned-helper@abcdef1234567890abcdef1234567890abcdef12
  benign_readonly:
    runs-on: ubuntu-latest
    permissions: {}
    steps:
      - uses: some-linter/format-check@v1
`,
      },
    ]);

    const unpinned = graph.edges.filter((e) => e.kind === 'GHA_UNPINNED_ACTION');
    expect(unpinned.map((e) => e.from).sort()).toEqual([
      'entry:third-party-action:reviewdog/action-setup',
      'entry:third-party-action:third-party-org/deploy-helper',
      'entry:third-party-action:tj-actions/changed-files',
    ]);

    const tjEdge = unpinned.find((e) => e.from.includes('tj-actions/changed-files'))!;
    expect(tjEdge.cveId).toBe('CVE-2025-30066');
    expect(tjEdge.inKev).toBe(true);
    expect(tjEdge.severity).toBe('CRITICAL');

    const rdEdge = unpinned.find((e) => e.from.includes('reviewdog/action-setup'))!;
    expect(rdEdge.cveId).toBe('CVE-2025-30154');
    expect(rdEdge.inKev).toBe(true);

    // Resolution C3 check on third-party action entry node
    const thirdPartyEntry = graph.nodes.find((n) => n.id === 'entry:third-party-action:tj-actions/changed-files');
    expect(thirdPartyEntry?.metadata.external).toBe(true);
  });

  it('detects Pattern 5: Wildcard GitHub OIDC -> Cloud Admin, with 0 FP on hardened StringEquals main/environment pins', () => {
    // Vulnerable: Fork PR -> Pwn Request -> Wildcard OIDC -> Cloud Admin
    const vulnGraph = compileAll(
      [
        {
          filename: '.github/workflows/pr-deploy.yml',
          content: `
on: pull_request_target
permissions:
  id-token: write
  contents: read
jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/ci-admin
          aws-region: us-east-1
      - run: npm run deploy-preview
`,
        },
        {
          filename: 'iam/ci-admin.tf',
          content: `
resource "aws_iam_role" "ci_admin" {
  name = "ci-admin"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringLike": { "token.actions.githubusercontent.com:sub": "repo:acme/*" }
    }
  }]
}
EOF
}
resource "aws_iam_role_policy_attachment" "ci_admin_attach" {
  role       = aws_iam_role.ci_admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
`,
        },
      ],
      { repoName: 'acme/payments' }
    );

    const pathToCloudAdmin = findShortestPath(vulnGraph, 'entry:github-fork-pr', 'tz:cloud-admin');
    expect(pathToCloudAdmin).not.toBeNull();
    expect(pathToCloudAdmin!.length).toBe(4); // entry:github-fork-pr -> gha:wf -> cloud:ci-admin -> tz:cloud-admin
    expect(vulnGraph.edges.some((e) => e.kind === 'GHA_OIDC_WILDCARD_TRUST')).toBe(true);

    // Hardened Negative Control: StringEquals pinned to refs/heads/main AND environment: production
    const hardenedGraph = compileAll(
      [
        {
          filename: '.github/workflows/pr-check.yml',
          content: `
on: pull_request
permissions:
  id-token: write
  contents: read
jobs:
  pr-lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c26e071d42e0343502
        with:
          role-to-assume: arn:aws:iam::123456789012:role/prod-deploy
          aws-region: us-east-1
`,
        },
        {
          filename: '.github/workflows/prod-release.yml',
          content: `
on:
  push:
    branches: [main]
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c26e071d42e0343502
        with:
          role-to-assume: arn:aws:iam::123456789012:role/prod-deploy
          aws-region: us-east-1
`,
        },
        {
          filename: 'iam/prod-deploy.tf',
          content: `
resource "aws_iam_role" "prod_deploy" {
  name = "prod-deploy"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:acme/payments:environment:production"
      }
    }
  }]
}
EOF
}
resource "aws_iam_role_policy_attachment" "prod_attach" {
  role       = aws_iam_role.prod_deploy.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
`,
        },
      ],
      { repoName: 'acme/payments' }
    );

    // 0 wildcard OIDC edges, 0 PR-to-cloud OIDC edges, 0 external entry paths to tz:cloud-admin!
    expect(hardenedGraph.edges.filter((e) => e.kind === 'GHA_OIDC_WILDCARD_TRUST')).toHaveLength(0);
    expect(
      hardenedGraph.edges.filter((e) => e.from === 'gha:wf:.github/workflows/pr-check.yml:pr-lint')
    ).toHaveLength(0);
    expect(findShortestPath(hardenedGraph, 'entry:github-fork-pr', 'tz:cloud-admin')).toBeNull();
  });

  it('detects Pattern 7a: End-to-End PR -> Image Push -> RegistryImage -> K8s Workload -> IRSA -> Cloud Admin', () => {
    const graph = compileAll(
      [
        {
          filename: '.github/workflows/release.yml',
          content: `
on: pull_request_target
permissions:
  packages: write
jobs:
  docker:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - uses: docker/build-push-action@v5
        with:
          push: true
          tags: ghcr.io/acme/billing-api:v2.4.1
`,
        },
        {
          filename: 'k8s/billing.yaml',
          content: `
apiVersion: v1
kind: ServiceAccount
metadata:
  name: billing-sa
  namespace: prod
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/billing-cloud-admin
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: billing-api
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: billing
    spec:
      serviceAccountName: billing-sa
      containers:
        - name: api
          image: ghcr.io/acme/billing-api:v2.4.1
---
apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata:
  name: billing-cloud-admin
spec:
  arn: arn:aws:iam::123456789012:role/billing-cloud-admin
  provider: aws
  managedPolicyArns:
    - arn:aws:iam::aws:policy/AdministratorAccess
`,
        },
      ],
      { repoName: 'acme/billing' }
    );

    const chain = findShortestPath(graph, 'entry:github-fork-pr', 'tz:cloud-admin');
    expect(chain).not.toBeNull();
    expect(chain).toEqual([
      'entry:github-fork-pr',
      'gha:wf:.github/workflows/release.yml:docker',
      'reg:ghcr.io/acme/billing-api:v2.4.1',
      'wl:prod/deployment/billing-api',
      'sa:prod/billing-sa',
      'cloud:arn:aws:iam::123456789012:role/billing-cloud-admin',
      'tz:cloud-admin',
    ]);
  });

  it('detects Pattern 7b: GHA_SELF_HOSTED_PR on PR trigger, with 0 FP on push-only self-hosted runner', () => {
    const prRunner = compileAll([
      {
        filename: '.github/workflows/pr-self.yml',
        content: `
on: pull_request
jobs:
  test:
    runs-on: [self-hosted, linux]
    steps:
      - run: make test
`,
      },
    ]);
    expect(findShortestPath(prRunner, 'entry:github-fork-pr', 'tz:node-root')).not.toBeNull();

    const pushOnlyRunner = compileAll([
      {
        filename: '.github/workflows/push-self.yml',
        content: `
on: push
jobs:
  test:
    runs-on: [self-hosted, linux]
    steps:
      - run: make test
`,
      },
    ]);
    expect(pushOnlyRunner.edges.filter((e) => e.kind === 'GHA_SELF_HOSTED_PR')).toHaveLength(0);
  });
});

describe('Module 2 — ArgoCD & Flux CD GitOps Attack Paths & Hardened Negative Controls', () => {
  it('links Fork PR -> GHA Repo Write -> ArgoCD Application (default project) -> cluster-admin', () => {
    const graph = compileAll(
      [
        {
          filename: '.github/workflows/gitops.yml',
          content: `
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
permissions:
  contents: write
jobs:
  bump:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
      - run: ./bump-tag.sh && git push
`,
        },
        {
          filename: 'argocd/platform-app.yaml',
          content: `
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: prod-platform
  namespace: argocd
spec:
  project: default
  source:
    repoURL: https://github.com/Acme/GitOps-Infra.git
    targetRevision: main
    path: clusters/prod
  destination:
    server: https://kubernetes.default.svc
    namespace: prod
  syncPolicy:
    automated: {}
`,
        },
      ],
      { repoName: 'acme/gitops-infra' }
    );

    const chain = findShortestPath(graph, 'entry:github-fork-pr', 'tz:cluster-admin');
    expect(chain).toEqual([
      'entry:github-fork-pr',
      'gha:wf:.github/workflows/gitops.yml:bump',
      'gitrepo:github.com/acme/gitops-infra',
      'argocd:app:argocd/prod-platform',
      'tz:cluster-admin',
    ]);
  });

  it('produces 0 FP on locked ArgoCD AppProject (clusterResourceWhitelist: []) and filtered PR generator', () => {
    const graph = compileAll([
      {
        filename: 'argocd/locked.yaml',
        content: `
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: locked-tenant
  namespace: argocd
spec:
  sourceRepos:
    - https://github.com/acme/tenant-app
  destinations:
    - server: https://kubernetes.default.svc
      namespace: tenant-a
  clusterResourceWhitelist: []
---
apiVersion: argoproj.io/v1alpha1
kind: ApplicationSet
metadata:
  name: tenant-previews
  namespace: argocd
spec:
  generators:
    - pullRequest:
        github:
          owner: acme
          repo: tenant-app
          labels:
            - ok-to-preview
  template:
    spec:
      project: locked-tenant
      source:
        repoURL: https://github.com/acme/tenant-app
      destination:
        server: https://kubernetes.default.svc
        namespace: tenant-a
`,
      },
    ]);

    expect(graph.edges.filter((e) => e.kind === 'GITOPS_CLUSTER_SYNC_TAKEOVER')).toHaveLength(0);
    expect(graph.edges.filter((e) => e.kind === 'ARGOCD_PR_GENERATOR')).toHaveLength(0);
    expect(findShortestPath(graph, 'entry:github-fork-pr', 'tz:cluster-admin')).toBeNull();
  });

  it('detects ArgoCD unfiltered PR generator, anonymous admin ConfigMap, and in-cluster RBAC AppProject escalation', () => {
    const graph = compileAll([
      {
        filename: 'argocd/insecure.yaml',
        content: `
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-cm
  namespace: argocd
data:
  users.anonymous.enabled: "true"
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-rbac-cm
  namespace: argocd
data:
  policy.default: role:admin
---
apiVersion: argoproj.io/v1alpha1
kind: ApplicationSet
metadata:
  name: open-pr-appset
  namespace: argocd
spec:
  generators:
    - pullRequest:
        github:
          owner: acme
          repo: web
  template:
    spec:
      project: default
      source:
        repoURL: https://github.com/acme/web
      destination:
        server: https://kubernetes.default.svc
        namespace: previews
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: dev-sa
  namespace: argocd
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: argocd-proj-editor
  namespace: argocd
rules:
  - apiGroups: ["argoproj.io"]
    resources: ["appprojects"]
    verbs: ["patch", "update"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: dev-argocd-edit
  namespace: argocd
subjects:
  - kind: ServiceAccount
    name: dev-sa
    namespace: argocd
roleRef:
  kind: Role
  name: argocd-proj-editor
  apiGroup: rbac.authorization.k8s.io
`,
      },
    ]);

    expect(graph.edges.some((e) => e.kind === 'ARGOCD_ANON_ADMIN')).toBe(true);
    expect(findShortestPath(graph, 'entry:internet', 'tz:cluster-admin')).not.toBeNull();
    expect(graph.edges.some((e) => e.kind === 'ARGOCD_PR_GENERATOR')).toBe(true);
    expect(findShortestPath(graph, 'entry:github-fork-pr', 'tz:cluster-admin')).not.toBeNull();
    expect(findShortestPath(graph, 'sa:argocd/dev-sa', 'tz:cluster-admin')).not.toBeNull();
  });

  it('detects Flux missing serviceAccountName -> cluster-admin and cross-namespace ref without --no-cross-namespace-refs=true', () => {
    const graph = compileAll(
      [
        {
          filename: '.github/workflows/push.yml',
          content: `
on: pull_request_target
permissions:
  contents: write
jobs:
  sync:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: ./update-manifests.sh
`,
        },
        {
          filename: 'flux/insecure-flux.yaml',
          content: `
apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata:
  name: platform-repo
  namespace: flux-system
spec:
  url: https://github.com/acme/flux-cluster
---
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata:
  name: tenant-cross-ns
  namespace: tenant-a
spec:
  sourceRef:
    kind: GitRepository
    name: platform-repo
    namespace: flux-system
`,
        },
      ],
      { repoName: 'acme/flux-cluster' }
    );

    expect(graph.edges.some((e) => e.kind === 'FLUX_CROSS_NS_REF')).toBe(true);
    expect(graph.edges.some((e) => e.kind === 'FLUX_DEFAULT_CONTROLLER_ADMIN')).toBe(true);
    const chain = findShortestPath(graph, 'entry:github-fork-pr', 'tz:cluster-admin');
    expect(chain).not.toBeNull();
    expect(chain![chain!.length - 1]).toBe('tz:cluster-admin');
  });
});

describe('Module 2 — Real Benchmark Corpora Verification (zizmor-gha, github-actions-goat, flux2-multi-tenancy)', () => {
  it('validates real zizmor-gha fixtures (TP on codeql-sinks, github-path, static-env; 0 FP on false-positive-menagerie, actions-labeler, push self-hosted)', () => {
    // TP: codeql-sinks.yml (mikefarah/yq cmd injection)
    const codeqlGraph = compileAll([readCorpusFile('zizmor-gha/template-injection/codeql-sinks.yml')]);
    expect(codeqlGraph.edges.some((e) => e.kind === 'GHA_SCRIPT_INJECTION')).toBe(true);

    // TP: github-path.yml ($GITHUB_PATH taint via env var)
    const ghPathGraph = compileAll([readCorpusFile('zizmor-gha/github-env/github-path.yml')]);
    expect(ghPathGraph.edges.some((e) => e.kind === 'GHA_SCRIPT_INJECTION')).toBe(true);

    // TP: static-env.yml (step/job/wf tainted ${{ env.* }} caught while static overrides stay safe)
    const staticEnvGraph = compileAll([readCorpusFile('zizmor-gha/template-injection/static-env.yml')]);
    expect(staticEnvGraph.edges.some((e) => e.kind === 'GHA_SCRIPT_INJECTION')).toBe(true);

    // 0 FP: false-positive-menagerie.yml (safe github.* contexts)
    const fpMenagerieGraph = compileAll([
      readCorpusFile('zizmor-gha/template-injection/false-positive-menagerie.yml'),
    ]);
    expect(fpMenagerieGraph.edges.filter((e) => e.kind === 'GHA_SCRIPT_INJECTION')).toHaveLength(0);

    // 0 FP: actions-labeler.yml (safe pull_request_target with SHA-pinned actions/labeler only)
    const labelerGraph = compileAll([readCorpusFile('zizmor-gha/dangerous-triggers/actions-labeler.yml')]);
    expect(labelerGraph.edges.filter((e) => e.kind === 'GHA_PWN_REQUEST')).toHaveLength(0);
    expect(labelerGraph.edges.filter((e) => e.kind === 'GHA_UNPINNED_ACTION')).toHaveLength(0);

    // 0 FP: self-hosted-runner-label.yml (push-only, NOT PR-triggered)
    const pushSelfHosted = compileAll([readCorpusFile('zizmor-gha/self-hosted/self-hosted-runner-label.yml')]);
    expect(pushSelfHosted.edges.filter((e) => e.kind === 'GHA_SELF_HOSTED_PR')).toHaveLength(0);
  });

  it('validates real github-actions-goat fixtures (CVE-2025-30066 tj-actions/changed-files, GHSL-2023-271, publish.yml image push)', () => {
    const tjGraph = compileAll([
      readCorpusFile('github-actions-goat/.github/workflows/tj-actions-changed-files-incident.yaml'),
    ]);
    const tjUnpinned = tjGraph.edges.filter((e) => e.kind === 'GHA_UNPINNED_ACTION');
    expect(tjUnpinned.some((e) => e.cveId === 'CVE-2025-30066' && e.inKev === true)).toBe(true);
    expect(tjGraph.edges.some((e) => e.kind === 'GHA_SCRIPT_INJECTION')).toBe(true);

    const publishGraph = compileAll(
      [readCorpusFile('github-actions-goat/.github/workflows/publish.yml')],
      { repoName: 'step-security/github-actions-goat' }
    );
    expect(publishGraph.edges.some((e) => e.kind === 'GHA_IMAGE_PUSH')).toBe(true);
    expect(
      publishGraph.nodes.some(
        (n) => n.label === 'RegistryImage' && n.id === 'reg:ghcr.io/step-security/github-actions-goat/prod:latest'
      )
    ).toBe(true);
  });

  it('validates real flux2-multi-tenancy (0 FP on scoped serviceAccountName & --no-cross-namespace-refs=true) and flux2-kustomize-helm-example (HelmRelease chartRef missing SA)', () => {
    // Hardened flux2-multi-tenancy: MUST have 0 FP!
    const multiTenantInputs: SourceInput[] = [
      readCorpusFile('gitops-flux/flux2-multi-tenancy/clusters/production/flux-system/kustomization.yaml'),
      readCorpusFile('gitops-flux/flux2-multi-tenancy/clusters/production/tenants.yaml'),
      readCorpusFile('gitops-flux/flux2-multi-tenancy/clusters/production/policies.yaml'),
      readCorpusFile('gitops-flux/flux2-multi-tenancy/tenants/base/dev-team/rbac.yaml'),
      readCorpusFile('gitops-flux/flux2-multi-tenancy/tenants/base/dev-team/sync.yaml'),
    ];
    const cicd = parseCicdInputs(multiTenantInputs);
    expect(cicd.fluxNoCrossNamespaceRefs).toBe(true);
    expect(cicd.fluxReconcilers.map((r) => r.name).sort()).toEqual(['dev-team', 'policies', 'tenants']);

    const hardenedFluxGraph = compileAll(multiTenantInputs);
    expect(hardenedFluxGraph.edges.filter((e) => e.kind === 'FLUX_DEFAULT_CONTROLLER_ADMIN')).toHaveLength(0);
    expect(hardenedFluxGraph.edges.filter((e) => e.kind === 'FLUX_CROSS_NS_REF')).toHaveLength(0);
    expect(
      hardenedFluxGraph.edges.some(
        (e) => e.kind === 'FLUX_IMPERSONATE_SA' && e.from === 'flux:rec:apps/dev-team' && e.to === 'sa:apps/flux'
      )
    ).toBe(true);

    // Real flux2-kustomize-helm-example cert-manager.yaml: OCIRepository + HelmRelease chartRef WITHOUT serviceAccountName
    const certMgrGraph = compileAll([
      readCorpusFile('gitops-flux/flux2-kustomize-helm-example/infrastructure/controllers/cert-manager.yaml'),
    ]);
    expect(certMgrGraph.edges.some((e) => e.kind === 'FLUX_SOURCE_FETCH')).toBe(true);
    expect(certMgrGraph.edges.some((e) => e.kind === 'FLUX_RECONCILE')).toBe(true);
    expect(certMgrGraph.edges.some((e) => e.kind === 'FLUX_DEFAULT_CONTROLLER_ADMIN')).toBe(true);
  });

  it('robustly parses and compiles all real fixtures across zizmor-gha, github-actions-goat, checkov-gha, poutine-gha, and gitops-flux without crashing', () => {
    const collectYamlFiles = (dir: string): SourceInput[] => {
      const out: SourceInput[] = [];
      if (!fs.existsSync(dir)) return out;
      const walk = (d: string) => {
        for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
          const full = path.join(d, entry.name);
          if (entry.isDirectory()) walk(full);
          else if (/\.ya?ml$/i.test(entry.name)) {
            out.push({
              filename: path.relative(CORPORA_DIR, full).replace(/\\/g, '/'),
              content: fs.readFileSync(full, 'utf-8'),
            });
          }
        }
      };
      walk(dir);
      return out;
    };

    const allInputs = [
      ...collectYamlFiles(path.join(CORPORA_DIR, 'zizmor-gha')),
      ...collectYamlFiles(path.join(CORPORA_DIR, 'github-actions-goat')),
      ...collectYamlFiles(path.join(CORPORA_DIR, 'checkov-gha')),
      ...collectYamlFiles(path.join(CORPORA_DIR, 'poutine-gha')),
      ...collectYamlFiles(path.join(CORPORA_DIR, 'gitops-flux')),
    ];
    expect(allInputs.length).toBeGreaterThan(100);

    const cicd = parseCicdInputs(allInputs);
    expect(cicd.workflows.length).toBeGreaterThan(80);
    expect(cicd.fluxSources.length).toBeGreaterThanOrEqual(2);
    expect(cicd.fluxReconcilers.length).toBeGreaterThanOrEqual(4);

    // Ensure compilation completes cleanly across all corpora with zero uncaught exceptions
    const baseGraph = compileClusterGraph('corpora-sweep', []);
    const compiled = compileCicdAndGitOps(baseGraph, cicd, []);
    expect(compiled.edges.length).toBeGreaterThan(20);

    // Additional targeted real TP checks: pwsh-script, patterns, checkov supply_chain
    const pwsh = compileAll([readCorpusFile('zizmor-gha/template-injection/pwsh-script.yml')]);
    expect(pwsh.edges.some((e) => e.kind === 'GHA_SCRIPT_INJECTION')).toBe(true);

    const patterns = compileAll([readCorpusFile('zizmor-gha/template-injection/patterns.yml')]);
    expect(patterns.edges.some((e) => e.kind === 'GHA_SCRIPT_INJECTION')).toBe(true);

    const checkovSupply = compileAll([
      readCorpusFile('checkov-gha/resources/.github/workflows/supply_chain.yaml'),
    ]);
    expect(checkovSupply.edges.some((e) => e.kind === 'GHA_UNPINNED_ACTION')).toBe(true);
  });

  it('achieves 20/20 (100% accuracy, 0 FP, 0 FN) across all paired CICD_CROSS_PLANE_SCENARIOS and 0 GitOps FP on full flux2-multi-tenancy', () => {
    const hasAnyEntryToTierZeroPath = (g: CompiledGraph): boolean => {
      const entries = g.nodes.filter((n) => n.isEntryPoint);
      const tzs = g.nodes.filter((n) => n.tierZero);
      for (const e of entries) {
        for (const tz of tzs) {
          if (e.id === tz.id) continue;
          if (findShortestPath(g, e.id, tz.id)) return true;
        }
      }
      return false;
    };

    const failures: string[] = [];
    for (const sc of CICD_CROSS_PLANE_SCENARIOS) {
      const compiled = compileAll(sc.inputs, { repoName: sc.repoName });
      const detected = hasAnyEntryToTierZeroPath(compiled);
      if (detected !== sc.expectedReachable) {
        failures.push(`${sc.id}: expected=${sc.expectedReachable} got=${detected}`);
      }
    }
    expect(failures).toEqual([]);

    // Verify full 26-file flux2-multi-tenancy corpus produces 0 GitOps takeover paths
    const fluxMtDir = path.join(CORPORA_DIR, 'gitops-flux', 'flux2-multi-tenancy');
    const fluxInputs: SourceInput[] = [];
    const walk = (d: string) => {
      for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
        const full = path.join(d, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (/\.ya?ml$/i.test(entry.name)) {
          fluxInputs.push({
            filename: path.relative(CORPORA_DIR, full).replace(/\\/g, '/'),
            content: fs.readFileSync(full, 'utf-8'),
          });
        }
      }
    };
    walk(fluxMtDir);
    const fullFluxGraph = compileAll(fluxInputs);
    expect(fullFluxGraph.edges.filter((e) => e.kind === 'FLUX_DEFAULT_CONTROLLER_ADMIN')).toHaveLength(0);
    expect(fullFluxGraph.edges.filter((e) => e.kind === 'FLUX_CROSS_NS_REF')).toHaveLength(0);
  });
});
