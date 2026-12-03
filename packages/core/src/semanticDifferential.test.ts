import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import type {
  AwsOrgHierarchy,
  AwsScpPolicy,
  CloudGuardrailBundle,
  CompiledGraph,
  GcpDenyPolicy,
  GraphEdge,
  GraphNode,
  IdpUserRecord,
  AzureConditionalAccessPolicy,
} from './model/types.js';
import {
  evaluateAwsGuardrailsV2,
  evaluateGcpDenyGuardrailV2,
  evaluateConditionalAccessEnforcement,
} from './parser/idpParser.js';
import { compileClusterGraph } from './engine/compiler.js';
import { solveCertifyingOptimalCut } from './engine/certifyingOptimizer.js';
import {
  projectGraphByEvidence,
  computeEvidenceGapAnalysis,
  buildSeparationPartitionCertificate,
  verifySeparationCertificate,
  verifyPathWitness,
  verifySecurityCertificate,
  computeKernelGraphDigest,
} from './engine/verificationKernel.js';
import { PRESET_CLUSTERS } from './benchmarks/datasets.js';

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function wildcardMatchRef(pattern: string, value: string): boolean {
  const esc = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(`^${esc}$`, 'i').test(value);
}

/**
 * Independent reference oracle for AWS Organizations SCP hierarchical evaluation
 * matching official AWS Organizations docs:
 *  - Management account & /aws-service-role/ are exempt from SCPs
 *  - Explicit Deny at ANY level overrides all Allows
 *  - Multiple SCPs at the SAME level UNION (OR) their Allows
 *  - Levels along [Root -> OU* -> Account] INTERSECT (AND) their Allows
 */
function referenceAwsScpOracle(
  action: string,
  roleArn: string,
  scps: AwsScpPolicy[],
  hierarchy: AwsOrgHierarchy
): 'ALLOWED' | 'BLOCKED' | 'UNKNOWN' {
  const acctMatch = roleArn.match(/arn:aws:iam::(\d{12}):/);
  const acct = acctMatch?.[1];
  if (!acct) return 'UNKNOWN';
  if (acct === hierarchy.managementAccountId || roleArn.includes(':role/aws-service-role/')) {
    return 'ALLOWED';
  }
  const levels = hierarchy.accountPaths[acct];
  if (!levels || levels.length === 0) return 'UNKNOWN';

  let hasUnknownDeny = false;
  let hasUnknownAllowLevel = false;

  for (const levelId of levels) {
    const attached = scps.filter(
      (s) =>
        s.attachments?.some((a) => a.targetId === levelId) ||
        (!s.attachments && (s.targetAccounts.includes('*') || s.targetAccounts.includes(levelId)))
    );
    // Explicit Deny pass at this level
    for (const scp of attached) {
      for (const st of scp.statements) {
        if (st.effect !== 'Deny') continue;
        const actMatch =
          st.actions.some((a) => wildcardMatchRef(a, action)) ||
          Boolean(st.notActions?.length && !st.notActions.some((a) => wildcardMatchRef(a, action)));
        if (!actMatch) continue;
        if (st.conditions && Object.keys(st.conditions).length > 0) {
          hasUnknownDeny = true;
        } else {
          return 'BLOCKED';
        }
      }
    }
    // Union of Allows across ALL SCPs at this level
    if (attached.length === 0) {
      if (hierarchy.completeScpExport) return 'BLOCKED';
      continue;
    }
    let levelAllowed = false;
    let levelUnknownAllow = false;
    for (const scp of attached) {
      for (const st of scp.statements) {
        if (st.effect !== 'Allow') continue;
        const actMatch =
          st.actions.some((a) => wildcardMatchRef(a, action)) ||
          Boolean(st.notActions?.length && !st.notActions.some((a) => wildcardMatchRef(a, action)));
        if (!actMatch) continue;
        if (st.conditions && Object.keys(st.conditions).length > 0) {
          levelUnknownAllow = true;
        } else {
          levelAllowed = true;
        }
      }
    }
    if (!levelAllowed) {
      if (levelUnknownAllow) hasUnknownAllowLevel = true;
      else return 'BLOCKED';
    }
  }

  if (hasUnknownDeny || hasUnknownAllowLevel) return 'UNKNOWN';
  return 'ALLOWED';
}

describe('Proof-Carrying Provider Semantics, G-/G+ Evidence Sandwich & Linear-Time Verification Kernel', () => {
  it('Differential AWS Organizations SCP Oracle (120 randomized multi-level trees + exemptions + NotAction + Conditions)', () => {
    const rng = mulberry32(20261202);
    const allActions = ['iam:AttachRolePolicy', 'sts:AssumeRole', 's3:GetObject', 'ec2:RunInstances', 'kms:Decrypt'];
    const hierarchy: AwsOrgHierarchy = {
      rootId: 'r-root',
      managementAccountId: '111111111111',
      accountPaths: {
        '111111111111': ['r-root', '111111111111'],
        '222222222222': ['r-root', 'ou-prod', 'ou-payments', '222222222222'],
        '333333333333': ['r-root', 'ou-sandbox', '333333333333'],
      },
      completeScpExport: true,
    };

    // 1. Explicit counterexample from review: co-attached FullAWSAccess + narrow allowlist at same OU -> UNION -> ALLOWED!
    const coAttached: CloudGuardrailBundle = {
      awsScps: [
        {
          id: 'p-full',
          name: 'FullAWSAccess',
          targetAccounts: ['ou-prod'],
          attachments: [
            { targetId: 'r-root', targetType: 'ROOT' },
            { targetId: 'ou-prod', targetType: 'OU' },
            { targetId: 'ou-payments', targetType: 'OU' },
            { targetId: '222222222222', targetType: 'ACCOUNT' },
          ],
          statements: [{ effect: 'Allow', actions: ['*'], resources: ['*'] }],
          sourceFile: 'scp.json',
          sourceLine: 1,
        },
        {
          id: 'p-s3-only',
          name: 'S3AllowList',
          targetAccounts: ['ou-prod'],
          attachments: [{ targetId: 'ou-prod', targetType: 'OU' }],
          statements: [{ effect: 'Allow', actions: ['s3:*'], resources: ['*'] }],
          sourceFile: 'scp.json',
          sourceLine: 10,
        },
      ],
      awsPermissionBoundaries: [],
      gcpDenyPolicies: [],
      awsOrgHierarchy: hierarchy,
    };
    expect(
      evaluateAwsGuardrailsV2('iam:AttachRolePolicy', 'arn:aws:iam::222222222222:role/app', coAttached).verdict
    ).toBe('ALLOWED');

    // Management account & service-linked role exempt from explicit Deny at Root!
    const denyAllRoot: CloudGuardrailBundle = {
      awsScps: [
        {
          id: 'p-deny-iam',
          name: 'DenyIAM',
          targetAccounts: ['*'],
          attachments: [{ targetId: 'r-root', targetType: 'ROOT' }],
          statements: [
            { effect: 'Allow', actions: ['*'], resources: ['*'] },
            { effect: 'Deny', actions: ['iam:*'], resources: ['*'] },
          ],
          sourceFile: 'scp.json',
          sourceLine: 1,
        },
      ],
      awsPermissionBoundaries: [],
      gcpDenyPolicies: [],
      awsOrgHierarchy: hierarchy,
    };
    expect(
      evaluateAwsGuardrailsV2('iam:AttachRolePolicy', 'arn:aws:iam::111111111111:role/org-admin', denyAllRoot).verdict
    ).toBe('ALLOWED');
    expect(
      evaluateAwsGuardrailsV2(
        'iam:AttachRolePolicy',
        'arn:aws:iam::222222222222:role/aws-service-role/eks.amazonaws.com/AWSServiceRoleForAmazonEKS',
        denyAllRoot
      ).verdict
    ).toBe('ALLOWED');
    expect(
      evaluateAwsGuardrailsV2('iam:AttachRolePolicy', 'arn:aws:iam::222222222222:role/app', denyAllRoot).verdict
    ).toBe('BLOCKED');

    // 2. 120 randomized multi-level AWS SCP combinations vs independent reference oracle
    const targets = ['r-root', 'ou-prod', 'ou-payments', '222222222222'] as const;
    for (let trial = 0; trial < 120; trial++) {
      const scps: AwsScpPolicy[] = [];
      for (let li = 0; li < targets.length; li++) {
        const tgt = targets[li];
        const tType = li === 0 ? 'ROOT' : li === 3 ? 'ACCOUNT' : 'OU';
        const nPolicies = 1 + Math.floor(rng() * 2);
        for (let p = 0; p < nPolicies; p++) {
          const stmts: AwsScpPolicy['statements'] = [];
          const pickAllow = allActions.filter(() => rng() < 0.6);
          if (rng() < 0.45) {
            stmts.push({ effect: 'Allow', actions: ['*'], resources: ['*'] });
          } else if (pickAllow.length > 0) {
            stmts.push({ effect: 'Allow', actions: pickAllow, resources: ['*'] });
          }
          if (rng() < 0.25) {
            const deniedAct = allActions[Math.floor(rng() * allActions.length)];
            const conditional = rng() < 0.35;
            if (rng() < 0.3) {
              // NotAction Deny!
              stmts.push({
                effect: 'Deny',
                actions: [],
                notActions: [deniedAct, 'sts:*'],
                resources: ['*'],
                ...(conditional ? { conditions: { StringNotEquals: { 'aws:RequestedRegion': 'us-east-1' } } } : {}),
              });
            } else {
              stmts.push({
                effect: 'Deny',
                actions: [deniedAct],
                resources: ['*'],
                ...(conditional ? { conditions: { StringNotEquals: { 'aws:RequestedRegion': 'us-east-1' } } } : {}),
              });
            }
          }
          if (stmts.length > 0) {
            scps.push({
              id: `scp-${trial}-${li}-${p}`,
              name: `SCP-${li}-${p}`,
              targetAccounts: [tgt],
              attachments: [{ targetId: tgt, targetType: tType }],
              statements: stmts,
              sourceFile: 'diff.json',
              sourceLine: 1,
            });
          }
        }
      }

      const bundle: CloudGuardrailBundle = {
        awsScps: scps,
        awsPermissionBoundaries: [],
        gcpDenyPolicies: [],
        awsOrgHierarchy: hierarchy,
      };
      const action = allActions[Math.floor(rng() * allActions.length)];
      const roleArn =
        trial % 15 === 0
          ? 'arn:aws:iam::111111111111:role/payer-admin'
          : trial % 17 === 0
            ? 'arn:aws:iam::222222222222:role/aws-service-role/autoscaling/slr'
            : 'arn:aws:iam::222222222222:role/workload';

      const expected = referenceAwsScpOracle(action, roleArn, scps, hierarchy);
      const actual = evaluateAwsGuardrailsV2(action, roleArn, bundle).verdict;
      expect(actual).toBe(expected);
    }
  });

  it('Differential GCP IAM Deny v2 Oracle (80 randomized hierarchy, exceptionPermissions, exceptionPrincipals & CEL denialCondition cases)', () => {
    const rng = mulberry32(998877);
    const hierarchy: Record<string, string[]> = {
      'projects/prod-core': ['organizations/100', 'folders/prod', 'projects/prod-core'],
      'projects/dev-sandbox': ['organizations/100', 'folders/dev', 'projects/dev-sandbox'],
    };
    const tags: Record<string, Record<string, string>> = {
      'projects/prod-core': { '100/env': 'prod' },
      'projects/dev-sandbox': { '100/env': 'dev' },
    };

    // 1. Disjoint project deny MUST NOT block prod; CEL matchTag true blocks, false allows, unmodeled CEL -> UNKNOWN!
    const disjointBundle: CloudGuardrailBundle = {
      awsScps: [],
      awsPermissionBoundaries: [],
      gcpDenyPolicies: [
        {
          id: 'deny-dev',
          displayName: 'DevOnlyDeny',
          targetResource: 'projects/dev-sandbox',
          deniedPrincipals: ['principalSet://goog/public:all'],
          exceptionPrincipals: [],
          deniedPermissions: ['iam.googleapis.com/serviceAccountKeys.create'],
          sourceFile: 'gcp.json',
          sourceLine: 1,
        },
      ],
      gcpResourceHierarchy: hierarchy,
    };
    expect(
      evaluateGcpDenyGuardrailV2(
        'iam.googleapis.com/serviceAccountKeys.create',
        'serviceAccount:app@prod-core.iam.gserviceaccount.com',
        disjointBundle,
        'projects/prod-core'
      ).verdict
    ).toBe('ALLOWED');
    expect(
      evaluateGcpDenyGuardrailV2(
        'iam.googleapis.com/serviceAccountKeys.create',
        'serviceAccount:app@dev-sandbox.iam.gserviceaccount.com',
        disjointBundle,
        'projects/dev-sandbox'
      ).verdict
    ).toBe('BLOCKED');

    // Unmodeled CEL denialCondition -> UNKNOWN (never blindly BLOCKED or silently ALLOWED!)
    const celUnknownBundle: CloudGuardrailBundle = {
      awsScps: [],
      awsPermissionBoundaries: [],
      gcpDenyPolicies: [
        {
          id: 'deny-cel',
          displayName: 'ComplexCelDeny',
          targetResource: 'organizations/100',
          deniedPrincipals: ['principalSet://goog/public:all'],
          exceptionPrincipals: [],
          deniedPermissions: ['iam.googleapis.com/serviceAccountKeys.create'],
          denialCondition: { expression: "resource.matchTag('100/env', 'prod') && resource.matchTag('100/tier', 'gold')" },
          sourceFile: 'gcp.json',
          sourceLine: 1,
        },
      ],
      gcpResourceHierarchy: hierarchy,
      gcpResourceTags: tags,
    };
    expect(
      evaluateGcpDenyGuardrailV2(
        'iam.googleapis.com/serviceAccountKeys.create',
        'serviceAccount:app@prod-core.iam.gserviceaccount.com',
        celUnknownBundle,
        'projects/prod-core'
      ).verdict
    ).toBe('UNKNOWN');

    // 2. 80 randomized GCP Deny trials verifying ancestry, exceptionPermissions, matchTag CEL, and group exceptions
    const resources = ['organizations/100', 'folders/prod', 'folders/dev', 'projects/prod-core', 'projects/dev-sandbox'];
    const perms = ['iam.googleapis.com/serviceAccountKeys.create', 'resourcemanager.googleapis.com/projects.setIamPolicy'];
    for (let i = 0; i < 80; i++) {
      const attachedTo = resources[Math.floor(rng() * resources.length)];
      const perm = perms[Math.floor(rng() * perms.length)];
      const hasExcPerm = rng() < 0.25;
      const hasExcPrincipal = rng() < 0.25;
      const celMode = Math.floor(rng() * 4); // 0=none, 1=matchTag('100/env','prod'), 2=!matchTag('100/env','prod'), 3=complex
      const policy: GcpDenyPolicy = {
        id: `p-${i}`,
        displayName: `Policy-${i}`,
        targetResource: attachedTo,
        deniedPrincipals: ['principalSet://goog/public:all'],
        exceptionPrincipals: hasExcPrincipal ? ['serviceAccount:app@prod-core.iam.gserviceaccount.com'] : [],
        deniedPermissions: [perm],
        ...(hasExcPerm ? { exceptionPermissions: [perm] } : {}),
        ...(celMode === 1
          ? { denialCondition: { expression: "resource.matchTag('100/env', 'prod')" } }
          : celMode === 2
            ? { denialCondition: { expression: "!resource.matchTag('100/env', 'prod')" } }
            : celMode === 3
              ? { denialCondition: { expression: "request.time < timestamp('2030-01-01T00:00:00Z')" } }
              : {}),
        sourceFile: 'gcp.json',
        sourceLine: 1,
      };
      const target = rng() < 0.5 ? 'projects/prod-core' : 'projects/dev-sandbox';
      const inAncestry = hierarchy[target].includes(attachedTo);
      const celVal =
        celMode === 0
          ? 'TRUE'
          : celMode === 1
            ? target === 'projects/prod-core'
              ? 'TRUE'
              : 'FALSE'
            : celMode === 2
              ? target === 'projects/prod-core'
                ? 'FALSE'
                : 'TRUE'
              : 'UNKNOWN';

      let expected: 'ALLOWED' | 'BLOCKED' | 'UNKNOWN' = 'ALLOWED';
      if (inAncestry && !hasExcPerm && !hasExcPrincipal) {
        if (celVal === 'TRUE') expected = 'BLOCKED';
        else if (celVal === 'UNKNOWN') expected = 'UNKNOWN';
      }
      const actual = evaluateGcpDenyGuardrailV2(
        perm,
        'serviceAccount:app@prod-core.iam.gserviceaccount.com',
        {
          awsScps: [],
          awsPermissionBoundaries: [],
          gcpDenyPolicies: [policy],
          gcpResourceHierarchy: hierarchy,
          gcpResourceTags: tags,
        },
        target
      ).verdict;
      expect(actual).toBe(expected);
    }
  });

  it('Entra ID / Okta Phishing-Resistant MFA Enrollment vs. Enforcement & GitHub OIDC G-/G+ Epistemic Sandwich', () => {
    // 1. User enrolled in FIDO2 with ZERO CA policies OR report-only policy -> MUST NOT be ENFORCED_PHISHING_RESISTANT!
    const fidoUser: IdpUserRecord = {
      id: 'u1',
      provider: 'entra-id',
      email: 'alice@acme.io',
      displayName: 'Alice',
      status: 'ACTIVE',
      mfaEnrolled: true,
      phishingResistantMfa: true,
      isSuperAdmin: false,
      groupIds: ['g-eng'],
      hasStaticApiToken: false,
      sourceFile: 'entra.json',
      sourceLine: 1,
    };
    const reportOnlyPolicy: AzureConditionalAccessPolicy = {
      id: 'ca-ro',
      displayName: 'FIDO2 Report-Only',
      state: 'enabledForReportingButNotEnforced',
      includeUsers: ['All'],
      excludeUsers: [],
      includeGroups: [],
      excludeGroups: [],
      includeApplications: ['All'],
      requiresMfa: true,
      requiresPhishingResistantMfa: true,
      sourceFile: 'entra.json',
      sourceLine: 5,
    };
    const enforcedPolicy: AzureConditionalAccessPolicy = {
      ...reportOnlyPolicy,
      id: 'ca-on',
      state: 'enabled',
    };
    expect(evaluateConditionalAccessEnforcement(fidoUser, '*', []).status).toBe('UNENFORCED');
    expect(evaluateConditionalAccessEnforcement(fidoUser, '*', [reportOnlyPolicy]).status).toBe('UNENFORCED');
    expect(evaluateConditionalAccessEnforcement(fidoUser, '*', [enforcedPolicy]).status).toBe(
      'ENFORCED_PHISHING_RESISTANT'
    );
    // Excluded user -> UNENFORCED
    expect(
      evaluateConditionalAccessEnforcement(fidoUser, '*', [{ ...enforcedPolicy, excludeUsers: ['u1'] }]).status
    ).toBe('UNENFORCED');

    // 2. GitHub Actions OIDC missing trust policy -> POSSIBLE (in G+, NOT in G-!) -> epistemic gap detected!
    const ghaWorkflow = `
name: deploy
on:
  pull_request_target:
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: npm test
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::222222222222:role/gha-prod-admin
          aws-region: us-east-1
`;
    const adminRoleOnly = `
resource "aws_iam_role" "gha_prod_admin" {
  name = "gha-prod-admin"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.gha_prod_admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
`;
    const missingTrustCompiled = compileClusterGraph('gha-missing-trust', [
      { filename: '.github/workflows/deploy.yml', content: ghaWorkflow },
      { filename: 'iam.tf', content: adminRoleOnly },
    ]);
    const oidcEdge = missingTrustCompiled.edges.find((e) => e.kind === 'GHA_OIDC_CLOUD_ROLE');
    expect(oidcEdge).toBeDefined();
    expect(oidcEdge!.evidenceState).toBe('POSSIBLE');
    expect(oidcEdge!.evidenceReason).toBe('missing-cloud-oidc-trust-policy');

    // Verify G- <= G_actual <= G+ sandwich!
    const gap = computeEvidenceGapAnalysis(missingTrustCompiled);
    expect(gap.lowerReachablePairs).toBe(0);
    expect(gap.upperReachablePairs).toBeGreaterThan(0);
    expect(gap.gapSize).toBeGreaterThan(0);
    expect(gap.unresolvedGapEdges.some((e) => e.kind === 'GHA_OIDC_CLOUD_ROLE')).toBe(true);

    // Now supply pinned main-only OIDC trust policy -> GHA_OIDC_CLOUD_ROLE moved to blockedEdges (BLOCKED)!
    const pinnedTrustTf = `
resource "aws_iam_role" "gha_prod_admin" {
  name = "gha-prod-admin"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { Federated = "arn:aws:iam::222222222222:oidc-provider/token.actions.githubusercontent.com" }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:acme/app:ref:refs/heads/main"
        }
      }
    }]
  })
}
resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.gha_prod_admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
`;
    const pinnedCompiled = compileClusterGraph('gha-pinned-trust', [
      { filename: '.github/workflows/deploy.yml', content: ghaWorkflow },
      { filename: 'iam.tf', content: pinnedTrustTf },
    ]);
    expect(pinnedCompiled.edges.some((e) => e.kind === 'GHA_OIDC_CLOUD_ROLE')).toBe(false);
    expect(pinnedCompiled.blockedEdges?.some((e) => e.kind === 'GHA_OIDC_CLOUD_ROLE' && e.evidenceState === 'BLOCKED')).toBe(true);
    const pinnedGap = computeEvidenceGapAnalysis(pinnedCompiled);
    expect(pinnedGap.upperReachablePairs).toBe(0);
  });

  it('Isolated Linear-Time Verification Kernel (TCB Purity, O(|V|+|E|) Separation Partition, Tampering Resistance & Preset Certification)', () => {
    // 1. Static TCB purity invariant: verificationKernel.ts MUST have ZERO runtime imports (only `import type`) and ZERO node:* / Buffer.
    const kernelPath = fs.existsSync(path.resolve(process.cwd(), 'src/engine/verificationKernel.ts'))
      ? path.resolve(process.cwd(), 'src/engine/verificationKernel.ts')
      : path.resolve(process.cwd(), 'packages/core/src/engine/verificationKernel.ts');
    const kernelSrc = fs.readFileSync(kernelPath, 'utf8');
    const runtimeImports = kernelSrc
      .split(/\r?\n/)
      .filter((l) => /^\s*import\s+(?!type\b)/.test(l));
    expect(runtimeImports).toHaveLength(0);
    expect(kernelSrc).not.toMatch(/from\s+['"]node:/);
    expect(kernelSrc).not.toMatch(/\bBuffer\./);

    // 2. Certify all 3 real showcase PRESET_CLUSTERS with the standalone verification kernel!
    for (const preset of PRESET_CLUSTERS) {
      const compiled = compileClusterGraph(preset.id, preset.inputs);
      const solved = solveCertifyingOptimalCut(compiled, { projectionMode: 'upper' });
      expect(solved.certificate.separationCertificate).toBeDefined();
      expect(solved.certificate.bindingMetadata).toBeDefined();

      const kv = verifySecurityCertificate(compiled, solved.certificate, {
        projectionMode: 'upper',
        requireSeparationCertificate: true,
      });
      expect(kv.valid).toBe(true);
      expect(kv.separationValid).toBe(true);
      expect(kv.scopeValid).toBe(true);
      expect(kv.optimalityValid).toBe(true);
      expect(kv.bindingValid).toBe(true);
      expect(kv.epistemicVerdict).toBe('CERTIFIED_SAFE_UPPER');

      // Tampering test: moving a TierZero target into S MUST be rejected in O(|V|+|E|)!
      const tzNode = compiled.nodes.find((n) => n.tierZero)!;
      const tamperedSep = {
        ...solved.certificate.separationCertificate!,
        sourceSideNodeIds: [...solved.certificate.separationCertificate!.sourceSideNodeIds, tzNode.id],
      };
      const badSep = verifySeparationCertificate(compiled, solved.selectedCutIds, tamperedSep);
      expect(badSep.valid).toBe(false);

      // Tampering test: dropping a required cut MUST reveal a crossing edge in O(|V|+|E|)!
      if (solved.selectedCutIds.length > 0) {
        const droppedCut = verifySeparationCertificate(
          compiled,
          solved.selectedCutIds.slice(1),
          solved.certificate.separationCertificate!
        );
        expect(droppedCut.valid).toBe(false);
        expect(droppedCut.crossingEdgeIds.length).toBeGreaterThan(0);
      }
    }

    // 3. Cross-mode replay attack: certificate solved on G- ('lower') MUST fail when verified against G+ ('upper')!
    const mkN = (id: string, o: Partial<GraphNode> = {}): GraphNode => ({
      id,
      label: o.tierZero ? 'CrownJewel' : o.isEntryPoint ? 'EntryPoint' : 'Workload',
      kind: o.tierZero ? 'TierZero' : o.isEntryPoint ? 'External' : 'Deployment',
      name: id,
      namespace: 'prod',
      tierZero: Boolean(o.tierZero),
      isEntryPoint: Boolean(o.isEntryPoint),
      internetExposed: Boolean(o.internetExposed),
      riskScore: 50,
      summary: id,
      sourceFile: 'x.yaml',
      sourceLine: 1,
      metadata: {},
      ...o,
    });
    const mkE = (id: string, from: string, to: string, cutId: string, evidenceState: GraphEdge['evidenceState']): GraphEdge => ({
      id,
      from,
      to,
      kind: 'GHA_OIDC_CLOUD_ROLE',
      layer: 'cicd',
      technique: 'OIDC',
      mitreId: 'T1078',
      severity: 'CRITICAL',
      weight: 1,
      remediable: true,
      cutId,
      remediationKind: 'pin-cicd-oidc',
      remediationTitle: cutId,
      remediationSummary: cutId,
      remediationPatch: '# pin',
      reason: cutId,
      sourceFile: 'x.yaml',
      sourceLine: 1,
      resourceRef: cutId,
      evidenceState,
    });
    const hybridGraph: CompiledGraph = {
      name: 'hybrid-ev',
      nodes: [mkN('e', { isEntryPoint: true }), mkN('tz', { tierZero: true })],
      edges: [mkE('e-pos', 'e', 'tz', 'cut:oidc', 'POSSIBLE')],
      stats: {
        resourcesParsed: 2, namespaces: 1, workloads: 0, principals: 0, roles: 0, secrets: 0,
        cloudRoles: 0, tierZeroCount: 1, internetExposedCount: 0, parseMs: 0, compileMs: 0,
      },
      warnings: [],
    };
    const lowerSol = solveCertifyingOptimalCut(hybridGraph, { projectionMode: 'lower' });
    expect(lowerSol.selectedCutIds).toHaveLength(0); // Clean in G-
    const lowerOk = verifySecurityCertificate(hybridGraph, lowerSol.certificate, { projectionMode: 'lower' });
    expect(lowerOk.valid).toBe(true);
    expect(lowerOk.epistemicVerdict).toBe('CERTIFIED_SAFE_LOWER_ONLY');

    // Replaying lowerSol against upper (G+) MUST FAIL!
    const upperReplay = verifySecurityCertificate(hybridGraph, lowerSol.certificate, { projectionMode: 'upper' });
    expect(upperReplay.valid).toBe(false);
    expect(upperReplay.epistemicVerdict).toBe('PARTIAL_OR_UNVERIFIED');

    // Verify independent O(hops) witness check distinguishes lower vs upper!
    const upperWitness = { entryId: 'e', targetId: 'tz', nodeIds: ['e', 'tz'], edgeIds: ['e-pos'], cutIds: ['cut:oidc'] };
    expect(verifyPathWitness(hybridGraph, upperWitness, 'upper').valid).toBe(true);
    expect(verifyPathWitness(hybridGraph, upperWitness, 'lower').valid).toBe(false);
    expect(projectGraphByEvidence(hybridGraph, 'lower').activeEdges).toHaveLength(0);
    expect(projectGraphByEvidence(hybridGraph, 'upper').activeEdges).toHaveLength(1);
    expect(computeKernelGraphDigest(hybridGraph.nodes, hybridGraph.edges, 'lower')).not.toBe(
      computeKernelGraphDigest(hybridGraph.nodes, hybridGraph.edges, 'upper')
    );
    expect(buildSeparationPartitionCertificate(hybridGraph, ['cut:oidc'], 'upper').sourceSideNodeIds).toEqual(['e']);
  });
});
