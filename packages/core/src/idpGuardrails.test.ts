import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { NativeRelateDriver } from '../../cli/src/driver.js';
import {
  ALL_V31_LATENT_GUARD_KINDS,
  analyzeSecurityMargin,
  awsActionMatches,
  compileClusterGraph,
  compileIdpAndGuardrails,
  evaluateAwsGuardrails,
  evaluateGcpDenyGuardrail,
  extractLatentGuards,
  IDP_GUARDRAIL_LATENT_GUARD_KINDS,
  ingestGraphToRelate,
  isUserProtectedByConditionalAccess,
  parseIdpAndGuardrails,
  RelateAttackAnalyzer,
  sniffIdpOrGuardrailInput,
  verifyFragileGuardsWithMvcc,
  type AssetLabel,
  type AzureConditionalAccessPolicy,
  type CloudGuardrailBundle,
  type CompiledGraph,
  type IdpUserRecord,
  type SourceInput,
} from './index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const VALID_ASSET_LABELS = new Set<AssetLabel>([
  'EntryPoint',
  'Workload',
  'Principal',
  'Role',
  'Secret',
  'Node',
  'CloudRole',
  'CrownJewel',
  'ExposureGate',
  'RuntimeGate',
  'CodeRepo',
  'Pipeline',
  'RegistryImage',
  'GitOpsApp',
  'DataAsset',
  'ClusterPortal',
]);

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

describe('KubeCut v3.1 — Enterprise Identity Plane (Okta / Entra ID) & Cloud Policy Guardrails', () => {
  describe('1. Format Sniffing & Pure Policy Evaluation Semantics', () => {
    it('sniffs Okta, Entra ID, AWS SCP, AWS Permission Boundary, and GCP Deny while ignoring K8s/TF/SBOM', () => {
      expect(
        sniffIdpOrGuardrailInput({
          filename: 'okta.json',
          content: JSON.stringify({ kind: 'OktaExport', users: [] }),
        })
      ).toBe('okta');

      expect(
        sniffIdpOrGuardrailInput({
          filename: 'entra.json',
          content: JSON.stringify({
            conditionalAccessPolicies: [],
            roleEligibilitySchedules: [],
          }),
        })
      ).toBe('entra-id');

      expect(
        sniffIdpOrGuardrailInput({
          filename: 'scp.json',
          content: JSON.stringify({
            Policy: {
              PolicySummary: { Id: 'p-1', Name: 'DenyIAM', Type: 'SERVICE_CONTROL_POLICY' },
              Content: JSON.stringify({
                Version: '2012-10-17',
                Statement: [{ Effect: 'Deny', Action: 'iam:*', Resource: '*' }],
              }),
            },
          }),
        })
      ).toBe('aws-scp');

      expect(
        sniffIdpOrGuardrailInput({
          filename: 'boundary.json',
          content: JSON.stringify({
            kind: 'AwsPermissionBoundary',
            roleNameOrArn: 'arn:aws:iam::123456789012:role/app-role',
            policyDocument: { Statement: [{ Effect: 'Allow', Action: 's3:GetObject', Resource: '*' }] },
          }),
        })
      ).toBe('aws-boundary');

      expect(
        sniffIdpOrGuardrailInput({
          filename: 'gcp-deny.json',
          content: JSON.stringify({
            name: 'policies/cloudresourcemanager.googleapis.com%2Fprojects%2Fprod/denypolicies/no-keys',
            rules: [
              {
                denyRule: {
                  deniedPrincipals: ['principalSet://goog/public:all'],
                  deniedPermissions: ['iam.googleapis.com/serviceAccountKeys.create'],
                },
              },
            ],
          }),
        })
      ).toBe('gcp-deny');

      // Non-IdP/Guardrail inputs must return null cleanly
      expect(
        sniffIdpOrGuardrailInput({
          filename: 'deploy.yaml',
          content: 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n',
        })
      ).toBeNull();
      expect(
        sniffIdpOrGuardrailInput({
          filename: 'main.tf',
          content: 'resource "aws_iam_role" "x" {}',
        })
      ).toBeNull();
      expect(
        sniffIdpOrGuardrailInput({
          filename: 'sbom.cdx.json',
          content: JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.5', components: [] }),
        })
      ).toBeNull();
    });

    it('evaluates AWS wildcard actions, SCP explicit Deny, whitelist SCP, and IAM Permission Boundary intersection', () => {
      expect(awsActionMatches('*', 'iam:AttachRolePolicy')).toBe(true);
      expect(awsActionMatches('iam:*', 'iam:AttachRolePolicy')).toBe(true);
      expect(awsActionMatches('iam:Attach*', 'iam:attachrolepolicy')).toBe(true);
      expect(awsActionMatches('sts:AssumeRole', 'sts:assumerole')).toBe(true);
      expect(awsActionMatches('s3:Get*', 'iam:AttachRolePolicy')).toBe(false);

      // Explicit Deny SCP overrides everything (with breakglass exception check)
      const denyScpBundle: CloudGuardrailBundle = {
        awsScps: [
          {
            id: 'p-deny-iam',
            name: 'DenyIAMChanges',
            targetAccounts: ['123456789012'],
            statements: [
              {
                effect: 'Deny',
                actions: ['iam:*'],
                resources: ['*'],
                conditions: {
                  ArnNotLike: {
                    'aws:PrincipalArn': 'arn:aws:iam::123456789012:role/breakglass-admin',
                  },
                },
              },
            ],
            sourceFile: 'scp.json',
            sourceLine: 1,
          },
        ],
        awsPermissionBoundaries: [],
        gcpDenyPolicies: [],
      };

      const blockedScp = evaluateAwsGuardrails(
        'iam:AttachRolePolicy',
        'arn:aws:iam::123456789012:role/app-role',
        denyScpBundle
      );
      expect(blockedScp.allowed).toBe(false);
      expect(blockedScp.blockedBy).toEqual({
        kind: 'CLOUD_SCP_GUARDRAIL',
        policyName: 'DenyIAMChanges',
      });

      // Breakglass role exempted via ArnNotLike condition is allowed
      expect(
        evaluateAwsGuardrails(
          'iam:AttachRolePolicy',
          'arn:aws:iam::123456789012:role/breakglass-admin',
          denyScpBundle
        ).allowed
      ).toBe(true);

      // Different AWS account not in targetAccounts is unaffected
      expect(
        evaluateAwsGuardrails(
          'iam:AttachRolePolicy',
          'arn:aws:iam::999999999999:role/app-role',
          denyScpBundle
        ).allowed
      ).toBe(true);

      // Whitelist-only SCP (Allow s3:* only) implicitly denies iam:*
      const whitelistScpBundle: CloudGuardrailBundle = {
        awsScps: [
          {
            id: 'p-wl',
            name: 'ApprovedServicesOnly',
            targetAccounts: ['*'],
            statements: [{ effect: 'Allow', actions: ['s3:*', 'logs:*'], resources: ['*'] }],
            sourceFile: 'wl-scp.json',
            sourceLine: 1,
          },
        ],
        awsPermissionBoundaries: [],
        gcpDenyPolicies: [],
      };
      expect(evaluateAwsGuardrails('s3:GetObject', 'app-role', whitelistScpBundle).allowed).toBe(true);
      const wlDenied = evaluateAwsGuardrails('iam:PutRolePolicy', 'app-role', whitelistScpBundle);
      expect(wlDenied.allowed).toBe(false);
      expect(wlDenied.blockedBy?.kind).toBe('CLOUD_SCP_GUARDRAIL');

      // Permission Boundary ceiling: action MUST be explicitly Allowed and NOT Denied
      const boundaryBundle: CloudGuardrailBundle = {
        awsScps: [],
        awsPermissionBoundaries: [
          {
            roleNameOrArn: 'arn:aws:iam::123456789012:role/dev-role',
            policyName: 'DevCeilingBoundary',
            statements: [
              { effect: 'Allow', actions: ['s3:*', 'dynamodb:*'], resources: ['*'] },
              { effect: 'Deny', actions: ['s3:DeleteBucket'], resources: ['*'] },
            ],
            sourceFile: 'boundary.json',
            sourceLine: 1,
          },
        ],
        gcpDenyPolicies: [],
      };
      expect(evaluateAwsGuardrails('s3:GetObject', 'dev-role', boundaryBundle).allowed).toBe(true);
      expect(evaluateAwsGuardrails('s3:DeleteBucket', 'dev-role', boundaryBundle)).toEqual({
        allowed: false,
        blockedBy: { kind: 'PERMISSION_BOUNDARY', policyName: 'DevCeilingBoundary' },
      });
      expect(evaluateAwsGuardrails('iam:AttachRolePolicy', 'dev-role', boundaryBundle)).toEqual({
        allowed: false,
        blockedBy: { kind: 'PERMISSION_BOUNDARY', policyName: 'DevCeilingBoundary' },
      });
    });

    it('evaluates GCP IAM v2 Deny Policies (FQDN normalization + exceptionPrincipals) and Entra Conditional Access', () => {
      const gcpBundle: CloudGuardrailBundle = {
        awsScps: [],
        awsPermissionBoundaries: [],
        gcpDenyPolicies: [
          {
            id: 'deny-sa-keys',
            displayName: 'Block SA Key Creation',
            targetResource: 'projects/prod',
            deniedPrincipals: ['principalSet://goog/public:all'],
            exceptionPrincipals: [
              'principal://iam.googleapis.com/projects/-/serviceAccounts/breakglass@prod.iam.gserviceaccount.com',
            ],
            deniedPermissions: ['iam.googleapis.com/serviceAccountKeys.create'],
            sourceFile: 'gcp-deny.json',
            sourceLine: 1,
          },
        ],
      };

      // Missing targetResource must NEVER infer target project from caller SA email -> UNKNOWN!
      const missingTarget = evaluateGcpDenyGuardrail(
        'iam.serviceAccountKeys.create',
        'serviceAccount:dev@prod.iam.gserviceaccount.com',
        gcpBundle
      );
      expect(missingTarget.decision).toBe('UNKNOWN');
      expect(missingTarget.unknown).toBe(true);

      const blocked = evaluateGcpDenyGuardrail(
        'iam.serviceAccountKeys.create',
        'serviceAccount:dev@prod.iam.gserviceaccount.com',
        gcpBundle,
        'projects/prod'
      );
      expect(blocked.allowed).toBe(false);
      expect(blocked.blockedBy).toEqual({
        kind: 'GCP_IAM_DENY',
        policyName: 'Block SA Key Creation',
      });

      // Exempt principal bypasses deny policy
      expect(
        evaluateGcpDenyGuardrail(
          'iam.serviceAccountKeys.create',
          'breakglass@prod.iam.gserviceaccount.com',
          gcpBundle,
          'projects/prod'
        ).allowed
      ).toBe(true);

      // Entra Conditional Access evaluation
      const alice: IdpUserRecord = {
        id: 'u-alice',
        provider: 'entra-id',
        email: 'alice@acme.io',
        displayName: 'Alice',
        status: 'ACTIVE',
        mfaEnrolled: true,
        phishingResistantMfa: true,
        isSuperAdmin: false,
        groupIds: ['grp-eng'],
        sourceFile: 'entra.json',
        sourceLine: 1,
      };
      const policies: AzureConditionalAccessPolicy[] = [
        {
          id: 'ca-report-only',
          displayName: 'Report Only FIDO2',
          state: 'enabledForReportingButNotEnforced',
          includeUsers: ['All'],
          excludeUsers: [],
          includeGroups: [],
          excludeGroups: [],
          includeApplications: ['All'],
          requiresMfa: true,
          requiresPhishingResistantMfa: true,
          sourceFile: 'entra.json',
          sourceLine: 1,
        },
        {
          id: 'ca-enforced',
          displayName: 'Require FIDO2 for Cloud Apps',
          state: 'enabled',
          includeUsers: ['All'],
          excludeUsers: ['breakglass@acme.io'],
          includeGroups: [],
          excludeGroups: [],
          includeApplications: ['All'],
          requiresMfa: true,
          requiresPhishingResistantMfa: true,
          sourceFile: 'entra.json',
          sourceLine: 1,
        },
      ];

      expect(isUserProtectedByConditionalAccess(alice, '*', policies)).toEqual({
        mfaRequired: true,
        phishingResistantRequired: true,
        policyName: 'Require FIDO2 for Cloud Apps',
      });

      const breakglass: IdpUserRecord = { ...alice, id: 'u-bg', email: 'breakglass@acme.io' };
      expect(isUserProtectedByConditionalAccess(breakglass, '*', policies)).toEqual({
        mfaRequired: false,
        phishingResistantRequired: false,
      });
    });
  });

  describe('2. Enterprise Okta & Entra ID End-to-End Attack Chains & Real Relate MVCC Cut', () => {
    it('chains Okta no-MFA user -> Group -> AWS SSO -> CloudRole -> tz:cloud-admin and drops exposure to 0% via enforce-idp-mfa MVCC cut', async () => {
      const awsRoleYaml = `
apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata:
  name: eks-prod-admin
spec:
  arn: arn:aws:iam::123456789012:role/eks-prod-admin
  provider: aws
  managedPolicyArns:
    - arn:aws:iam::aws:policy/AdministratorAccess
`;
      const oktaExport = JSON.stringify({
        kind: 'OktaExport',
        users: [
          {
            id: '00u-alice',
            email: 'alice.contractor@acme.io',
            displayName: 'Alice Contractor',
            status: 'ACTIVE',
            mfaEnrolled: false,
            phishingResistantMfa: false,
            isSuperAdmin: false,
            groupIds: ['00g-cloud-admins'],
          },
        ],
        groups: [
          {
            id: '00g-cloud-admins',
            name: 'AWS-Prod-Admins',
            memberUserIds: ['00u-alice'],
          },
        ],
        apps: [
          {
            id: '0oa-aws-sso',
            appName: 'AWS IAM Identity Center',
            appKind: 'aws-sso',
            assignedGroupIds: ['00g-cloud-admins'],
            assignedUserIds: [],
            targetRoles: ['arn:aws:iam::123456789012:role/eks-prod-admin'],
            requiresMfa: false,
            requiresPhishingResistantMfa: false,
          },
        ],
      });

      const compiled = compileClusterGraph('okta-aws-sso', [
        { filename: 'aws-roles.yaml', content: awsRoleYaml },
        { filename: 'okta-export.json', content: oktaExport },
      ]);

      // Invariants: ZERO new AssetLabels, |:TierZero| <= 5, Resolution C3 metadata.external === true
      for (const n of compiled.nodes) {
        expect(VALID_ASSET_LABELS.has(n.label)).toBe(true);
      }
      expect(compiled.nodes.filter((n) => n.tierZero).length).toBeLessThanOrEqual(5);

      const entryNode = compiled.nodes.find((n) => n.id === 'entry:phishing-or-cred-stuffing');
      expect(entryNode).toBeDefined();
      expect(entryNode?.isEntryPoint).toBe(true);
      expect(entryNode?.metadata.external).toBe(true);

      // Verify full chain snapped cleanly onto existing AWS CloudRole
      const chain = findShortestPath(compiled, 'entry:phishing-or-cred-stuffing', 'tz:cloud-admin');
      expect(chain).not.toBeNull();
      expect(chain).toContain('cloud:arn:aws:iam::123456789012:role/eks-prod-admin');
      expect(compiled.edges.some((e) => e.kind === 'IDP_NO_MFA_LOGIN')).toBe(true);
      expect(compiled.edges.some((e) => e.kind === 'IDP_GROUP_MEMBERSHIP')).toBe(true);
      expect(compiled.edges.some((e) => e.kind === 'IDP_APP_ASSIGNMENT')).toBe(true);
      expect(compiled.edges.some((e) => e.kind === 'IDP_SSO_ASSUME_CLOUD_ROLE')).toBe(true);

      // Verify real Relate 1.5.0 MVCC audit + enforce-idp-mfa cut drops Tier-Zero exposure to 0%!
      const driver = new NativeRelateDriver(':memory:');
      try {
        await ingestGraphToRelate(driver, compiled, { includeFulltext: false });
        const analyzer = new RelateAttackAnalyzer(driver);
        const before = await analyzer.runAudit();
        expect(before.summary.totalAttackPaths).toBeGreaterThan(0);
        expect(before.summary.tierZeroExposurePct).toBe(100);

        const mfaEdge = compiled.edges.find(
          (e) => e.kind === 'IDP_NO_MFA_LOGIN' && e.remediationKind === 'enforce-idp-mfa'
        );
        expect(mfaEdge).toBeDefined();

        const after = await analyzer.runAudit({ cutIds: [mfaEdge!.cutId] });
        expect(after.summary.totalAttackPaths).toBe(0);
        expect(after.summary.tierZeroExposurePct).toBe(0);
      } finally {
        await driver.close();
      }
    });

    it('detects Okta static API token leak bypassing FIDO2 MFA -> IDP_API_TOKEN_LEAK -> IDP_SUPER_ADMIN_TAKEOVER', () => {
      const oktaJson = JSON.stringify({
        kind: 'OktaExport',
        users: [
          {
            id: '00u-super',
            email: 'svc-automation@acme.io',
            status: 'ACTIVE',
            mfaEnrolled: true,
            phishingResistantMfa: true,
            isSuperAdmin: true,
            hasStaticApiToken: true,
            groupIds: [],
          },
          {
            id: '00u-deprov',
            email: 'former-admin@acme.io',
            status: 'DEPROVISIONED',
            mfaEnrolled: false,
            phishingResistantMfa: false,
            isSuperAdmin: true,
            hasStaticApiToken: true,
            groupIds: [],
          },
        ],
        policies: [
          {
            id: 'pol-fido2',
            name: 'Global FIDO2',
            status: 'ACTIVE',
            requiresPhishingResistantMfa: true,
          },
        ],
      });

      const compiled = compileClusterGraph('okta-api-token', [
        { filename: 'okta.json', content: oktaJson },
      ]);

      // Interactive login is protected by FIDO2 -> 0 IDP_NO_MFA_LOGIN edges
      expect(compiled.edges.filter((e) => e.kind === 'IDP_NO_MFA_LOGIN')).toHaveLength(0);
      // Static API token still bypasses interactive MFA!
      expect(compiled.edges.filter((e) => e.kind === 'IDP_API_TOKEN_LEAK')).toHaveLength(1);
      expect(compiled.edges.filter((e) => e.kind === 'IDP_SUPER_ADMIN_TAKEOVER')).toHaveLength(1);
      // Deprovisioned user has 0 edges (0 FP)
      expect(
        compiled.edges.some((e) => e.from.includes('former-admin') || e.to.includes('former-admin'))
      ).toBe(false);

      const chain = findShortestPath(compiled, 'entry:phishing-or-cred-stuffing', 'tz:cloud-admin');
      expect(chain).toEqual([
        'entry:phishing-or-cred-stuffing',
        'idp:okta:user:svc-automation-acme.io',
        'tz:cloud-admin',
      ]);
    });

    it('chains Okta OIDC group -> K8s ClusterRoleBinding Group subject -> tz:cluster-admin', () => {
      const k8sYaml = `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: oidc-platform-admins-binding
subjects:
  - kind: Group
    name: oidc:k8s-platform-admins
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
`;
      const oktaJson = JSON.stringify({
        kind: 'OktaExport',
        users: [
          {
            id: '00u-sre',
            email: 'sre@acme.io',
            status: 'ACTIVE',
            mfaEnrolled: true,
            phishingResistantMfa: false, // SMS/TOTP only -> phishable!
            isSuperAdmin: false,
            groupIds: ['00g-k8s'],
          },
        ],
        groups: [
          {
            id: '00g-k8s',
            name: 'k8s-platform-admins',
            memberUserIds: ['00u-sre'],
            mappedK8sGroup: 'oidc:k8s-platform-admins',
          },
        ],
      });

      const compiled = compileClusterGraph('okta-k8s-oidc', [
        { filename: 'rbac.yaml', content: k8sYaml },
        { filename: 'okta.json', content: oktaJson },
      ]);

      expect(compiled.edges.some((e) => e.kind === 'IDP_SSO_K8S_GROUP')).toBe(true);
      const chain = findShortestPath(
        compiled,
        'entry:phishing-or-cred-stuffing',
        'tz:cluster-admin'
      );
      expect(chain).not.toBeNull();
      expect(chain).toContain('group:oidc:k8s-platform-admins');
    });

    it('chains Okta/Entra GitHub Org Owner -> CI/CD GitRepo -> ArgoCD -> tz:cluster-admin', () => {
      const argocdYaml = `
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: prod-cluster-addons
  namespace: argocd
spec:
  project: default
  source:
    repoURL: https://github.com/acme-corp/platform-gitops.git
    targetRevision: main
    path: manifests
  destination:
    server: https://kubernetes.default.svc
    namespace: default
`;
      const oktaJson = JSON.stringify({
        kind: 'OktaExport',
        users: [
          {
            id: '00u-rel',
            email: 'release-eng@acme.io',
            status: 'ACTIVE',
            mfaEnrolled: false,
            phishingResistantMfa: false,
            isSuperAdmin: false,
            groupIds: ['00g-gh-owners'],
          },
        ],
        groups: [
          {
            id: '00g-gh-owners',
            name: 'GitHub-Org-Owners',
            memberUserIds: ['00u-rel'],
          },
        ],
        apps: [
          {
            id: '0oa-github',
            appName: 'GitHub Enterprise Cloud',
            appKind: 'github-org',
            assignedGroupIds: ['00g-gh-owners'],
            assignedUserIds: [],
            targetRoles: [],
            targetGithubOrg: 'acme-corp',
            requiresMfa: false,
            requiresPhishingResistantMfa: false,
          },
        ],
      });

      const compiled = compileClusterGraph('okta-github-argocd', [
        { filename: 'argocd-app.yaml', content: argocdYaml },
        { filename: 'okta.json', content: oktaJson },
      ]);

      expect(compiled.edges.some((e) => e.kind === 'IDP_SSO_GITHUB_ORG_ADMIN')).toBe(true);
      const chain = findShortestPath(
        compiled,
        'entry:phishing-or-cred-stuffing',
        'tz:cluster-admin'
      );
      expect(chain).not.toBeNull();
      expect(chain).toContain('gitrepo:github.com/acme-corp/platform-gitops');
    });
  });

  describe('3. Zero-False-Positive Controls & Security Margin (M* = 1) Latent Guard Detection', () => {
    it('flags unprotected Entra PIM self-elevation vs 0 FP + AZURE_PIM_APPROVAL latent guard on hardened PIM', () => {
      const unprotectedEntra = JSON.stringify({
        kind: 'EntraIdExport',
        users: [
          {
            id: 'entra-u1',
            userPrincipalName: 'bob@contoso.com',
            displayName: 'Bob Ops',
            accountEnabled: true,
            mfaEnrolled: false,
            phishingResistantMfa: false,
          },
        ],
        roleEligibilitySchedules: [
          {
            principalId: 'entra-u1',
            roleName: 'Global Administrator',
            directoryScopeId: '/',
            requiresMfa: false,
            requiresApproval: false,
          },
        ],
      });

      const unprotGraph = compileClusterGraph('entra-pim-unprotected', [
        { filename: 'entra.json', content: unprotectedEntra },
      ]);
      expect(unprotGraph.edges.some((e) => e.kind === 'IDP_PIM_UNPROTECTED_ELEVATION')).toBe(true);
      expect(
        findShortestPath(unprotGraph, 'entry:phishing-or-cred-stuffing', 'tz:cloud-admin')
      ).not.toBeNull();

      // Now harden PIM with BOTH requiresMfa: true AND requiresApproval: true
      const hardenedEntra = JSON.stringify({
        kind: 'EntraIdExport',
        users: [
          {
            id: 'entra-u1',
            userPrincipalName: 'bob@contoso.com',
            displayName: 'Bob Ops',
            accountEnabled: true,
            mfaEnrolled: false,
            phishingResistantMfa: false,
          },
        ],
        roleEligibilitySchedules: [
          {
            principalId: 'entra-u1',
            roleName: 'Global Administrator',
            directoryScopeId: '/',
            requiresMfa: true,
            requiresApproval: true,
          },
        ],
      });

      const hardGraph = compileClusterGraph('entra-pim-hardened', [
        { filename: 'entra.json', content: hardenedEntra },
      ]);
      expect(hardGraph.edges.filter((e) => e.kind === 'IDP_PIM_UNPROTECTED_ELEVATION')).toHaveLength(
        0
      );
      expect(
        findShortestPath(hardGraph, 'entry:phishing-or-cred-stuffing', 'tz:cloud-admin')
      ).toBeNull();

      const guards = extractLatentGuards(hardGraph);
      expect(guards.some((g) => g.guardKind === 'AZURE_PIM_APPROVAL')).toBe(true);

      const margin = analyzeSecurityMargin(hardGraph, []);
      expect(margin.clusterMargin).toBe(1);
      expect(margin.resilienceGrade).toBe('A-');
      expect(margin.fragileGuards.some((fg) => fg.guard.guardKind === 'AZURE_PIM_APPROVAL')).toBe(
        true
      );
    });

    it('emits 0 FP + IDP_FIDO2_MFA latent guard (M* = 1) for FIDO2/WebAuthn MFA + enabled Conditional Access', async () => {
      const entraHardened = JSON.stringify({
        kind: 'EntraIdExport',
        users: [
          {
            id: 'entra-admin',
            userPrincipalName: 'ciso@contoso.com',
            displayName: 'CISO Admin',
            accountEnabled: true,
            authenticationMethods: [
              { '@odata.type': '#microsoft.graph.fido2AuthenticationMethod' },
            ],
            isGlobalAdmin: true,
          },
        ],
        conditionalAccessPolicies: [
          {
            id: 'ca-phishing-resistant',
            displayName: 'Enforce Phishing-Resistant FIDO2',
            state: 'enabled',
            conditions: {
              users: { includeUsers: ['All'], excludeUsers: [] },
              applications: { includeApplications: ['All'] },
            },
            grantControls: {
              authenticationStrength: {
                id: '00000000-0000-0000-0000-000000000004',
                displayName: 'Phishing-resistant MFA',
              },
            },
          },
        ],
      });

      const compiled = compileClusterGraph('entra-fido2-ca', [
        { filename: 'entra-fido2.json', content: entraHardened },
      ]);

      expect(compiled.edges.filter((e) => e.kind === 'IDP_NO_MFA_LOGIN')).toHaveLength(0);
      expect(
        findShortestPath(compiled, 'entry:phishing-or-cred-stuffing', 'tz:cloud-admin')
      ).toBeNull();

      const guards = extractLatentGuards(compiled);
      expect(guards.some((g) => g.guardKind === 'IDP_FIDO2_MFA')).toBe(true);

      const margin = analyzeSecurityMargin(compiled, []);
      expect(margin.clusterMargin).toBe(1);
      expect(margin.resilienceGrade).toBe('A-');
      expect(margin.fragileGuards[0]?.guard.guardKind).toBe('IDP_FIDO2_MFA');

      // Prove in real Relate 1.5.0 rollback-only MVCC that breaking that single FIDO2 guard opens a Tier-Zero path!
      const driver = new NativeRelateDriver(':memory:');
      try {
        await ingestGraphToRelate(driver, compiled, { includeFulltext: false });
        const verified = await verifyFragileGuardsWithMvcc(driver, margin, 1);
        expect(verified.fragileGuards[0]?.mvccVerified).toBe(true);
      } finally {
        await driver.close();
      }
    });

    it('suppresses AWS CLOUD_IAM_ESCALATE / CLOUD_ADMIN_TAKEOVER under SCP Deny iam:* and yields M* = 1 (CLOUD_SCP_GUARDRAIL)', () => {
      const k8sWithIrsa = `
apiVersion: v1
kind: ServiceAccount
metadata:
  name: payments-sa
  namespace: prod
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/payments-role
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-api
  namespace: prod
spec:
  template:
    metadata:
      labels: { app: payments }
    spec:
      serviceAccountName: payments-sa
      containers:
        - name: api
          image: ghcr.io/acme/payments:1.0
---
apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata:
  name: payments-role
spec:
  arn: arn:aws:iam::123456789012:role/payments-role
  provider: aws
  policies:
    - effect: Allow
      actions: ["iam:AttachRolePolicy"]
      resources: ["*"]
  managedPolicyArns:
    - arn:aws:iam::aws:policy/AdministratorAccess
`;
      const awsScpJson = JSON.stringify({
        Policy: {
          PolicySummary: {
            Id: 'p-deny-iam-all',
            Name: 'OrgDenyIAMMutation',
            Type: 'SERVICE_CONTROL_POLICY',
          },
          Content: JSON.stringify({
            Version: '2012-10-17',
            Statement: [
              {
                Sid: 'BlockAllIAM',
                Effect: 'Deny',
                Action: 'iam:*',
                Resource: '*',
              },
            ],
          }),
        },
        TargetAccounts: ['123456789012'],
      });

      // Baseline WITHOUT SCP has live escalation & admin takeover edges
      const withoutScp = compileClusterGraph('aws-no-scp', [
        { filename: 'cluster.yaml', content: k8sWithIrsa },
      ]);
      expect(
        findShortestPath(withoutScp, 'wl:prod/deployment/payments-api', 'tz:cloud-admin')
      ).not.toBeNull();

      // WITH SCP Deny iam:* -> 0 live paths (0 FP!) + CLOUD_SCP_GUARDRAIL latent guard -> M* = 1!
      const withScp = compileClusterGraph('aws-with-scp', [
        { filename: 'cluster.yaml', content: k8sWithIrsa },
        { filename: 'org-scp.json', content: awsScpJson },
      ]);

      expect(
        withScp.edges.filter(
          (e) => e.kind === 'CLOUD_IAM_ESCALATE' || e.kind === 'CLOUD_ADMIN_TAKEOVER'
        )
      ).toHaveLength(0);
      expect(
        findShortestPath(withScp, 'wl:prod/deployment/payments-api', 'tz:cloud-admin')
      ).toBeNull();
      expect(withScp.idpGuardrailSummary?.edgesSuppressedByGuardrails).toBeGreaterThanOrEqual(2);
      expect(
        withScp.idpGuardrailSummary?.latentGuardsAdded.some(
          (g) => g.guardKind === 'CLOUD_SCP_GUARDRAIL'
        )
      ).toBe(true);

      const margin = analyzeSecurityMargin(withScp, []);
      expect(margin.clusterMargin).toBe(1);
      expect(margin.resilienceGrade).toBe('A-');
      expect(margin.fragileGuards.some((fg) => fg.guard.guardKind === 'CLOUD_SCP_GUARDRAIL')).toBe(
        true
      );
    });

    it('suppresses AWS CLOUD_ADMIN_TAKEOVER under IAM Permission Boundary allow-ceiling (0 live paths, M* = 1) and keeps bypassable boundaries live (0 FN)', () => {
      const k8sPodAndSa = `
apiVersion: v1
kind: ServiceAccount
metadata:
  name: analytics-sa
  namespace: prod
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/analytics-role
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: analytics-worker
  namespace: prod
spec:
  template:
    metadata:
      labels: { app: analytics }
    spec:
      serviceAccountName: analytics-sa
      containers:
        - name: worker
          image: ghcr.io/acme/analytics:1.0
`;
      // Native AWS `iam get-account-authorization-details` payload with PermissionsBoundary!
      const awsAuthDetailsWithRestrictiveBoundary = JSON.stringify({
        RoleDetailList: [
          {
            RoleName: 'analytics-role',
            Arn: 'arn:aws:iam::123456789012:role/analytics-role',
            AssumeRolePolicyDocument: { Statement: [] },
            AttachedManagedPolicies: [
              { PolicyArn: 'arn:aws:iam::aws:policy/AdministratorAccess' },
            ],
            PermissionsBoundary: {
              PermissionsBoundaryType: 'Policy',
              PermissionsBoundaryArn: 'arn:aws:iam::123456789012:policy/S3ReadOnlyBoundary',
            },
          },
        ],
        Policies: [
          {
            PolicyName: 'S3ReadOnlyBoundary',
            Arn: 'arn:aws:iam::123456789012:policy/S3ReadOnlyBoundary',
            PolicyVersionList: [
              {
                VersionId: 'v1',
                IsDefaultVersion: true,
                Document: {
                  Version: '2012-10-17',
                  Statement: [
                    { Effect: 'Allow', Action: ['s3:GetObject', 's3:ListBucket'], Resource: '*' },
                  ],
                },
              },
            ],
          },
        ],
      });

      const bounded = compileClusterGraph('aws-perm-boundary', [
        { filename: 'k8s.yaml', content: k8sPodAndSa },
        { filename: 'iam-auth-details.json', content: awsAuthDetailsWithRestrictiveBoundary },
      ]);

      expect(bounded.edges.filter((e) => e.kind === 'CLOUD_ADMIN_TAKEOVER')).toHaveLength(0);
      expect(
        findShortestPath(bounded, 'wl:prod/deployment/analytics-worker', 'tz:cloud-admin')
      ).toBeNull();
      expect(bounded.idpGuardrailSummary?.awsPermissionBoundariesParsed).toBe(1);

      const margin = analyzeSecurityMargin(bounded, []);
      expect(margin.clusterMargin).toBe(1);
      expect(margin.resilienceGrade).toBe('A-');
      expect(margin.fragileGuards.some((fg) => fg.guard.guardKind === 'PERMISSION_BOUNDARY')).toBe(
        true
      );

      // Negative control (0 FN): overly permissive Permission Boundary allowing `*` must NOT suppress CLOUD_ADMIN_TAKEOVER!
      const permissiveBoundary = JSON.stringify({
        kind: 'AwsPermissionBoundary',
        roleNameOrArn: 'arn:aws:iam::123456789012:role/analytics-role',
        policyName: 'OverlyPermissiveBoundary',
        policyDocument: {
          Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }],
        },
      });
      const unbounded = compileClusterGraph('aws-permissive-boundary', [
        { filename: 'k8s.yaml', content: k8sPodAndSa },
        {
          filename: 'iam-role.yaml',
          content: `
apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata: { name: analytics-role }
spec:
  arn: arn:aws:iam::123456789012:role/analytics-role
  provider: aws
  managedPolicyArns: ["arn:aws:iam::aws:policy/AdministratorAccess"]
`,
        },
        { filename: 'permissive-boundary.json', content: permissiveBoundary },
      ]);
      expect(
        findShortestPath(unbounded, 'wl:prod/deployment/analytics-worker', 'tz:cloud-admin')
      ).not.toBeNull();
    });

    it('blocks GCP iam.serviceAccountKeys.create under GCP IAM v2 Deny Policy (0 live paths, M* = 1) and honors exceptionPrincipals', () => {
      const k8sGkeWi = `
apiVersion: v1
kind: ServiceAccount
metadata:
  name: ci-sa
  namespace: prod
  annotations:
    iam.gke.io/gcp-service-account: ci-runner@prod-proj.iam.gserviceaccount.com
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ci-agent
  namespace: prod
spec:
  template:
    metadata:
      labels: { app: ci-agent }
    spec:
      serviceAccountName: ci-sa
      containers:
        - name: runner
          image: ghcr.io/acme/ci:1.0
`;
      const gcpTf = `
resource "google_service_account" "ci" {
  account_id = "ci-runner"
  project    = "prod-proj"
}

resource "google_service_account" "admin" {
  account_id = "org-admin"
  project    = "prod-proj"
}

resource "google_project_iam_member" "ci_key_admin" {
  project = "prod-proj"
  role    = "roles/iam.serviceAccountKeyAdmin"
  member  = "serviceAccount:ci-runner@prod-proj.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "admin_owner" {
  project = "prod-proj"
  role    = "roles/owner"
  member  = "serviceAccount:org-admin@prod-proj.iam.gserviceaccount.com"
}
`;
      const gcpDenyJson = JSON.stringify({
        name: 'policies/cloudresourcemanager.googleapis.com%2Fprojects%2Fprod-proj/denypolicies/deny-sa-keys',
        displayName: 'Org Deny SA Key Creation',
        rules: [
          {
            denyRule: {
              deniedPrincipals: ['principalSet://goog/public:all'],
              exceptionPrincipals: [],
              deniedPermissions: ['iam.googleapis.com/serviceAccountKeys.create'],
            },
          },
        ],
      });

      // Baseline WITHOUT GCP Deny Policy -> live attack path via GCP_SA_KEY_CREATE -> tz:cloud-admin!
      const withoutDeny = compileClusterGraph('gcp-no-deny', [
        { filename: 'k8s.yaml', content: k8sGkeWi },
        { filename: 'gcp.tf', content: gcpTf },
      ]);
      expect(withoutDeny.edges.some((e) => e.kind === 'GCP_SA_KEY_CREATE')).toBe(true);
      expect(
        findShortestPath(withoutDeny, 'wl:prod/deployment/ci-agent', 'tz:cloud-admin')
      ).not.toBeNull();

      // WITH GCP IAM v2 Deny Policy -> 0 live paths + GCP_IAM_DENY latent guard -> M* = 1!
      const withDeny = compileClusterGraph('gcp-with-deny', [
        { filename: 'k8s.yaml', content: k8sGkeWi },
        { filename: 'gcp.tf', content: gcpTf },
        { filename: 'gcp-deny.json', content: gcpDenyJson },
      ]);
      expect(withDeny.edges.filter((e) => e.kind === 'GCP_SA_KEY_CREATE')).toHaveLength(0);
      expect(
        findShortestPath(withDeny, 'wl:prod/deployment/ci-agent', 'tz:cloud-admin')
      ).toBeNull();
      expect(
        withDeny.idpGuardrailSummary?.latentGuardsAdded.some((g) => g.guardKind === 'GCP_IAM_DENY')
      ).toBe(true);

      const margin = analyzeSecurityMargin(withDeny, []);
      expect(margin.clusterMargin).toBe(1);
      expect(margin.resilienceGrade).toBe('A-');
      expect(margin.fragileGuards.some((fg) => fg.guard.guardKind === 'GCP_IAM_DENY')).toBe(true);

      // Negative control (0 FN): when ci-runner is in exceptionPrincipals, path stays LIVE!
      const gcpDenyExempt = JSON.stringify({
        kind: 'GcpDenyPolicy',
        id: 'deny-sa-keys-exempt',
        displayName: 'Deny SA Keys With CI Exemption',
        deniedPrincipals: ['principalSet://goog/public:all'],
        exceptionPrincipals: [
          'principal://iam.googleapis.com/projects/-/serviceAccounts/ci-runner@prod-proj.iam.gserviceaccount.com',
        ],
        deniedPermissions: ['iam.googleapis.com/serviceAccountKeys.create'],
      });
      const exemptGraph = compileClusterGraph('gcp-deny-exempt', [
        { filename: 'k8s.yaml', content: k8sGkeWi },
        { filename: 'gcp.tf', content: gcpTf },
        { filename: 'gcp-deny-exempt.json', content: gcpDenyExempt },
      ]);
      expect(exemptGraph.edges.some((e) => e.kind === 'GCP_SA_KEY_CREATE')).toBe(true);
      expect(
        findShortestPath(exemptGraph, 'wl:prod/deployment/ci-agent', 'tz:cloud-admin')
      ).not.toBeNull();
    });

    it('registers all 5 new v3.1 LatentGuardKinds in securityMargin exports and deduplicates by id', () => {
      expect(IDP_GUARDRAIL_LATENT_GUARD_KINDS).toEqual([
        'CLOUD_SCP_GUARDRAIL',
        'PERMISSION_BOUNDARY',
        'GCP_IAM_DENY',
        'IDP_FIDO2_MFA',
        'AZURE_PIM_APPROVAL',
      ]);
      expect(ALL_V31_LATENT_GUARD_KINDS).toHaveLength(15);

      const emptyInputs: SourceInput[] = [];
      const { idp, guardrails } = parseIdpAndGuardrails(emptyInputs);
      const baseGraph = compileClusterGraph('noop', []);
      expect(compileIdpAndGuardrails(baseGraph, idp, guardrails)).toBe(baseGraph);
    });
  });

  describe('4. Static Browser-WASM Purity Check', () => {
    it('contains ZERO node:* imports or Node-only APIs in idpParser.ts and idpCompiler.ts', () => {
      const files = [
        path.join(__dirname, 'parser', 'idpParser.ts'),
        path.join(__dirname, 'engine', 'idpCompiler.ts'),
      ];
      for (const filePath of files) {
        const src = fs.readFileSync(filePath, 'utf-8');
        expect(src, `${filePath} must not import node:*`).not.toMatch(/from\s+['"]node:/);
        expect(src, `${filePath} must not call require()`).not.toMatch(/\brequire\s*\(/);
        expect(src, `${filePath} must not access process.env`).not.toMatch(/\bprocess\.env\b/);
      }
    });
  });
});
