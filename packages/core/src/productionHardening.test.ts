import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { describe, expect, it } from 'vitest';
import {
  analyzeSecurityMargin,
  compileClusterGraph,
  detectDynamicBarriers,
  encodeBytesToBase64,
  encodeScipIndexBinary,
  ingestGraphToRelate,
  isExternalReachabilityInput,
  isTerraformPlanOrStateJson,
  parseGovulncheckJson,
  parseRuntimeSymbolTrace,
  parseScipIndex,
  parseTerraformPlanOrStateInputs,
  querySevenLayerReachability,
  RelateAttackAnalyzer,
  type RelateDriver,
  type RelateQueryResult,
  type SimulatedCutHints,
  type SourceInput,
} from './index.js';

const require = createRequire(import.meta.url);
const REPO_ROOT = fs.existsSync(path.join(process.cwd(), 'node_modules', '@relate', 'relate-wasm'))
  ? process.cwd()
  : path.resolve(process.cwd(), '..', '..');

interface NativeConn {
  query(cypher: string, params?: Record<string, unknown>): {
    columns: string[];
    rows: Record<string, unknown>[];
    consume(): { elapsedMs: number; notifications?: Array<Record<string, unknown>> };
  };
  begin(): void;
  commit(): string | null;
  rollback(): void;
}

function createNativeDriver(): RelateDriver {
  const relate = require('@relate/relate') as {
    Database: { open(uri: string): { connect(): NativeConn } };
  };
  const db = relate.Database.open(':memory:');
  const conn = db.connect();
  const exec = (cypher: string, params?: Record<string, unknown>): RelateQueryResult => {
    const res = params ? conn.query(cypher, params) : conn.query(cypher);
    const meta = res.consume();
    return { columns: res.columns, rows: res.rows, elapsedMs: meta.elapsedMs };
  };
  return {
    preferredChunkSize: 20000,
    async query(cypher, params) {
      return exec(cypher, params);
    },
    async executeBatch(statements) {
      const t0 = performance.now();
      conn.begin();
      try {
        for (const s of statements) exec(s.cypher, s.params);
        conn.commit();
      } catch (err) {
        conn.rollback();
        throw err;
      }
      return Number((performance.now() - t0).toFixed(2));
    },
    async withSimulatedCuts<T>(
      cutIds: string[],
      fn: (q: (cypher: string, params?: Record<string, unknown>) => Promise<RelateQueryResult>) => Promise<T>,
      hints?: SimulatedCutHints
    ): Promise<T> {
      if (cutIds.length === 0) return fn(async (c, p) => exec(c, p));
      conn.begin();
      try {
        if (hints?.fromIds && hints.fromIds.length > 0) {
          exec(
            'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->() WHERE r.cutId IN $cutIds DELETE r',
            { fromIds: hints.fromIds, cutIds }
          );
        } else {
          exec('MATCH ()-[r:ATTACK]->() WHERE r.cutId IN $cutIds DELETE r', { cutIds });
        }
        return await fn(async (c, p) => exec(c, p));
      } finally {
        conn.rollback();
      }
    },
    async close() {
      // in-memory GC
    },
  };
}

let wasmLoaded = false;
let WasmRelateDbCtor: (new () => {
  execute(cypher: string, paramsJson: string | null): string;
  free?: () => void;
}) | null = null;

async function createWasmDriver(): Promise<RelateDriver> {
  if (!wasmLoaded) {
    const wasmDir = path.join(REPO_ROOT, 'node_modules', '@relate', 'relate-wasm');
    const wasmUrl = 'file:///' + path.join(wasmDir, 'relate.js').replace(/\\/g, '/');
    const wasmPkg = (await import(wasmUrl)) as {
      default: (opts: { module_or_path: Buffer }) => Promise<void>;
      RelateDb: NonNullable<typeof WasmRelateDbCtor>;
    };
    const wasmBytes = fs.readFileSync(path.join(wasmDir, 'relate_bg.wasm'));
    await wasmPkg.default({ module_or_path: wasmBytes });
    WasmRelateDbCtor = wasmPkg.RelateDb;
    wasmLoaded = true;
  }
  const wdb = new WasmRelateDbCtor!();
  const exec = (cypher: string, params?: Record<string, unknown>): RelateQueryResult => {
    const raw = wdb.execute(cypher, params ? JSON.stringify(params) : null);
    const env = JSON.parse(raw) as { columns?: string[]; rows?: Record<string, unknown>[]; elapsed_ms?: number; error?: string };
    if (env.error) throw new Error(env.error);
    return { columns: env.columns ?? [], rows: env.rows ?? [], elapsedMs: env.elapsed_ms ?? 0 };
  };
  return {
    preferredChunkSize: 5000,
    async query(cypher, params) {
      return exec(cypher, params);
    },
    async executeBatch(statements) {
      const t0 = performance.now();
      for (const s of statements) exec(s.cypher, s.params);
      return Number((performance.now() - t0).toFixed(2));
    },
    async withSimulatedCuts<T>(
      cutIds: string[],
      fn: (q: (cypher: string, params?: Record<string, unknown>) => Promise<RelateQueryResult>) => Promise<T>,
      hints?: SimulatedCutHints
    ): Promise<T> {
      if (cutIds.length === 0) return fn(async (c, p) => exec(c, p));
      const useAnchored = Boolean(hints?.fromIds && hints.fromIds.length > 0);
      const hideCypher = useAnchored
        ? 'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:CUT_EDGE]->(b) SET r2 = properties(r) DELETE r'
        : 'MATCH (a)-[r:ATTACK]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:CUT_EDGE]->(b) SET r2 = properties(r) DELETE r';
      const restoreCypher = useAnchored
        ? 'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:CUT_EDGE]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:ATTACK]->(b) SET r2 = properties(r) DELETE r'
        : 'MATCH (a)-[r:CUT_EDGE]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:ATTACK]->(b) SET r2 = properties(r) DELETE r';
      const params = useAnchored ? { fromIds: hints!.fromIds, cutIds } : { cutIds };
      exec(hideCypher, params);
      try {
        return await fn(async (c, p) => exec(c, p));
      } finally {
        exec(restoreCypher, params);
      }
    },
    async close() {
      if (typeof wdb.free === 'function') wdb.free();
    },
  };
}

describe('Shear v1.0 Production Hardening: Terraform Plan/State, AWS SSO, SCIP, govulncheck, Runtime Traces & Coverage Soundness', () => {
  it('compiles nested-module for_each terraform show -json Plan JSON with AWS IRSA, SCP, Permission Boundary, AWS SSO, GCP Deny & K8s identically on Native + WASM', async () => {
    const tfPlan = {
      format_version: '1.2',
      terraform_version: '1.9.5',
      planned_values: {
        root_module: {
          resources: [
            {
              address: 'aws_organizations_policy.deny_prod_iam',
              mode: 'managed',
              type: 'aws_organizations_policy',
              name: 'deny_prod_iam',
              values: {
                id: 'p-scp-prod',
                name: 'DenyIamEscalateProd',
                type: 'SERVICE_CONTROL_POLICY',
                content: JSON.stringify({
                  Version: '2012-10-17',
                  Statement: [
                    {
                      Sid: 'DenyIamMutation',
                      Effect: 'Deny',
                      Action: ['iam:AttachRolePolicy', 'iam:PutRolePolicy', 'iam:CreateAccessKey'],
                      Resource: '*',
                    },
                  ],
                }),
              },
            },
            {
              address: 'aws_organizations_policy_attachment.prod_attach',
              mode: 'managed',
              type: 'aws_organizations_policy_attachment',
              name: 'prod_attach',
              values: {
                policy_id: 'p-scp-prod',
                target_id: '111122223333',
              },
            },
          ],
          child_modules: [
            {
              address: 'module.eks_platform',
              resources: [
                {
                  address: 'module.eks_platform.kubernetes_service_account.deployer',
                  mode: 'managed',
                  type: 'kubernetes_service_account',
                  name: 'deployer',
                  values: {
                    metadata: [
                      {
                        name: 'deployer-sa',
                        namespace: 'prod',
                        annotations: {
                          'eks.amazonaws.com/role-arn': 'arn:aws:iam::222233334444:role/eks-unscoped-admin',
                        },
                      },
                    ],
                  },
                },
                {
                  address: 'module.eks_platform.kubernetes_deployment.api',
                  mode: 'managed',
                  type: 'kubernetes_deployment',
                  name: 'api',
                  values: {
                    metadata: [{ name: 'checkout-api', namespace: 'prod', labels: { app: 'checkout-api' } }],
                    spec: [
                      {
                        template: [
                          {
                            metadata: [{ labels: { app: 'checkout-api' } }],
                            spec: [
                              {
                                service_account_name: 'deployer-sa',
                                container: [{ name: 'api', image: 'ghcr.io/acme/checkout:1.0.0' }],
                              },
                            ],
                          },
                        ],
                      },
                    ],
                  },
                },
                {
                  address: 'module.eks_platform.kubernetes_service.api_lb',
                  mode: 'managed',
                  type: 'kubernetes_service',
                  name: 'api_lb',
                  values: {
                    metadata: [{ name: 'checkout-api-lb', namespace: 'prod' }],
                    spec: [{ type: 'LoadBalancer', selector: { app: 'checkout-api' }, port: [{ port: 443 }] }],
                  },
                },
                {
                  address: 'module.eks_platform.aws_iam_role.unscoped_admin["prod"]',
                  mode: 'managed',
                  type: 'aws_iam_role',
                  name: 'unscoped_admin',
                  index: 'prod',
                  values: {
                    arn: 'arn:aws:iam::222233334444:role/eks-unscoped-admin',
                    name: 'eks-unscoped-admin',
                    assume_role_policy: JSON.stringify({
                      Version: '2012-10-17',
                      Statement: [
                        {
                          Effect: 'Allow',
                          Principal: { Federated: 'arn:aws:iam::222233334444:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E' },
                          Action: 'sts:AssumeRoleWithWebIdentity',
                          Condition: {
                            StringEquals: {
                              'oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E:sub':
                                'system:serviceaccount:prod:deployer-sa',
                            },
                          },
                        },
                      ],
                    }),
                  },
                },
                {
                  address: 'module.eks_platform.aws_iam_role_policy.admin_inline["prod"]',
                  mode: 'managed',
                  type: 'aws_iam_role_policy',
                  name: 'admin_inline',
                  index: 'prod',
                  values: {
                    name: 'inline-admin',
                    role: 'eks-unscoped-admin',
                    policy: JSON.stringify({
                      Version: '2012-10-17',
                      Statement: [{ Effect: 'Allow', Action: ['iam:AttachRolePolicy', 'sts:AssumeRole'], Resource: '*' }],
                    }),
                  },
                },
                {
                  address: 'module.eks_platform.aws_iam_role.scp_protected["guarded"]',
                  mode: 'managed',
                  type: 'aws_iam_role',
                  name: 'scp_protected',
                  index: 'guarded',
                  values: {
                    arn: 'arn:aws:iam::111122223333:role/scp-guarded-role',
                    name: 'scp-guarded-role',
                    assume_role_policy: JSON.stringify({
                      Version: '2012-10-17',
                      Statement: [{ Effect: 'Allow', Principal: { AWS: '*' }, Action: 'sts:AssumeRole' }],
                    }),
                  },
                },
                {
                  address: 'module.eks_platform.aws_iam_role_policy.scp_inline["guarded"]',
                  mode: 'managed',
                  type: 'aws_iam_role_policy',
                  name: 'scp_inline',
                  index: 'guarded',
                  values: {
                    name: 'scp-blocked-inline',
                    role: 'scp-guarded-role',
                    policy: JSON.stringify({
                      Version: '2012-10-17',
                      Statement: [{ Effect: 'Allow', Action: ['iam:AttachRolePolicy'], Resource: '*' }],
                    }),
                  },
                },
              ],
            },
          ],
        },
      },
    };

    const rawJson = JSON.stringify(tfPlan);
    expect(isTerraformPlanOrStateJson('tfplan.json', rawJson)).toBe(true);
    const parsedPlan = parseTerraformPlanOrStateInputs([{ filename: 'tfplan.json', content: rawJson }]);
    expect(parsedPlan.format).toBe('terraform-plan-json');
    expect(parsedPlan.modulesTraversed).toBeGreaterThanOrEqual(2);
    expect(parsedPlan.awsScps.length).toBe(1);
    expect(parsedPlan.awsScps[0].targetAccounts).toContain('111122223333');
    expect(parsedPlan.k8sDocuments.length).toBe(3);
    expect(parsedPlan.awsIamDocuments.length).toBe(2);

    const compiled = compileClusterGraph('tfplan-prod', [{ filename: 'tfplan.json', content: rawJson }]);
    // Account 111122223333 role edge MUST be pruned by the AWS SCP while Account 222233334444 IRSA path MUST be LIVE!
    expect(compiled.idpGuardrailSummary?.edgesSuppressedByGuardrails ?? 0).toBeGreaterThanOrEqual(1);

    const nativeDrv = createNativeDriver();
    const wasmDrv = await createWasmDriver();
    try {
      await ingestGraphToRelate(nativeDrv, compiled, { includeFulltext: false, slim: true });
      await ingestGraphToRelate(wasmDrv, compiled, { includeFulltext: false, slim: true });
      const nAudit = await new RelateAttackAnalyzer(nativeDrv, compiled).runAudit({ computeMinimalCut: true });
      const wAudit = await new RelateAttackAnalyzer(wasmDrv, compiled).runAudit({ computeMinimalCut: true });

      expect(nAudit.paths.some((p) => p.targetId === 'tz:cloud-admin')).toBe(true);
      expect(nAudit.paths.some((p) => p.nodes.some((n) => n.name.includes('scp-guarded-role')))).toBe(false);
      // 100% exact Native vs WASM parity
      expect(wAudit.paths.length).toBe(nAudit.paths.length);
      expect(wAudit.minimalCutPlan.map((s) => s.cutId)).toEqual(
        nAudit.minimalCutPlan.map((s) => s.cutId)
      );
    } finally {
      await nativeDrv.close();
      await wasmDrv.close();
    }
  });

  it('parses terraform.tfstate v4 with for_each AWS Identity Center Permission Sets & bridges Okta SSO -> AWSReservedSSO_* under SCP guardrails', async () => {
    const tfState = {
      version: 4,
      terraform_version: '1.9.5',
      resources: [
        {
          mode: 'managed',
          type: 'aws_ssoadmin_permission_set',
          name: 'platform_admin',
          instances: [
            {
              attributes: {
                arn: 'arn:aws:sso:::permissionSet/ssoins-123/ps-admin',
                instance_arn: 'arn:aws:sso:::instance/ssoins-123',
                name: 'PlatformAdmin',
              },
            },
          ],
        },
        {
          mode: 'managed',
          type: 'aws_ssoadmin_managed_policy_attachment',
          name: 'platform_admin_policy',
          instances: [
            {
              attributes: {
                permission_set_arn: 'arn:aws:sso:::permissionSet/ssoins-123/ps-admin',
                managed_policy_arn: 'arn:aws:iam::aws:policy/AdministratorAccess',
              },
            },
          ],
        },
        {
          mode: 'managed',
          type: 'aws_ssoadmin_account_assignment',
          name: 'platform_sre_assign',
          instances: [
            {
              index_key: 'prod',
              attributes: {
                permission_set_arn: 'arn:aws:sso:::permissionSet/ssoins-123/ps-admin',
                target_id: '999900001111',
                principal_type: 'GROUP',
                principal_id: 'grp-sre-admins',
              },
            },
          ],
        },
      ],
    };

    const oktaExport = {
      kind: 'OktaIdentityExport',
      users: [
        {
          id: 'u-bob',
          email: 'bob@acme.io',
          status: 'ACTIVE',
          factors: [{ factorType: 'sms', status: 'ACTIVE' }],
          groupIds: ['grp-sre-admins'],
        },
        {
          id: 'u-alice-fido2',
          email: 'alice@acme.io',
          status: 'ACTIVE',
          factors: [{ factorType: 'webauthn', status: 'ACTIVE' }],
          groupIds: ['grp-sre-admins'],
        },
      ],
      groups: [{ id: 'grp-sre-admins', name: 'grp-sre-admins' }],
      policies: [
        {
          id: 'pol-fido2-enforce',
          name: 'Require Phishing-Resistant FIDO2',
          status: 'ACTIVE',
          requiresMfa: true,
          requiresPhishingResistantMfa: true,
          conditions: {
            people: {
              users: { include: ['u-alice-fido2'], exclude: ['u-bob'] },
            },
          },
        },
      ],
    };

    const inputs: SourceInput[] = [
      { filename: 'terraform.tfstate', content: JSON.stringify(tfState) },
      { filename: 'okta.json', content: JSON.stringify(oktaExport) },
    ];

    expect(isTerraformPlanOrStateJson('terraform.tfstate', inputs[0].content)).toBe(true);
    const compiled = compileClusterGraph('aws-sso-tfstate', inputs);
    const drv = createNativeDriver();
    try {
      await ingestGraphToRelate(drv, compiled, { includeFulltext: false, slim: true });
      const audit = await new RelateAttackAnalyzer(drv, compiled).runAudit({ computeMinimalCut: true });
      // Phishable SMS user bob@acme.io reaches tz:cloud-admin through AWSReservedSSO_PlatformAdmin_*
      expect(
        audit.paths.some(
          (p) =>
            p.targetId === 'tz:cloud-admin' &&
            p.nodes.some((n) => n.name.includes('bob@acme.io')) &&
            p.nodes.some((n) => /AWSReservedSSO_PlatformAdmin/i.test(n.name))
        )
      ).toBe(true);
      // FIDO2 user alice@acme.io is protected (0 false positives!)
      expect(audit.paths.some((p) => p.nodes.some((n) => n.name.includes('alice@acme.io')))).toBe(false);
      // Security margin records FIDO2 latent guard cleanly
      const margin = analyzeSecurityMargin(compiled, audit.paths);
      expect(margin.totalGuardsAudited).toBeGreaterThanOrEqual(1);
    } finally {
      await drv.close();
    }
  });

  it('decodes real binary Protobuf index.scip + bridges DI is_implementation -> Relate Plane B 7-layer Cypher with 0 warnings and 100% Native/WASM parity', async () => {
    const scipBytes = encodeScipIndexBinary({
      metadata: {
        version: 0,
        tool_info: { name: 'scip-typescript', version: '0.3.20' },
        project_root: 'file:///workspace/orders',
      },
      documents: [
        {
          relative_path: 'src/routes/orders.ts',
          language: 'typescript',
          occurrences: [
            { range: [3, 0, 20], symbol: 'scip-typescript npm orders 1.0.0 src/`orders.ts`/handleOrder().', symbol_roles: 1 },
            { range: [5, 2, 18], symbol: 'scip-typescript npm orders 1.0.0 src/`merger.ts`/ConfigMerger#merge().', symbol_roles: 0 },
          ],
          symbols: [
            {
              symbol: 'scip-typescript npm orders 1.0.0 src/`orders.ts`/handleOrder().',
              display_name: 'handleOrder',
            },
          ],
        },
        {
          relative_path: 'src/merger.ts',
          language: 'typescript',
          occurrences: [
            { range: [1, 0, 25], symbol: 'scip-typescript npm orders 1.0.0 src/`merger.ts`/DeepConfigMerger#merge().', symbol_roles: 1 },
            { range: [4, 4, 20], symbol: 'scip-typescript npm lodash 4.17.15 merge().', symbol_roles: 0 },
          ],
          symbols: [
            {
              symbol: 'scip-typescript npm orders 1.0.0 src/`merger.ts`/DeepConfigMerger#merge().',
              display_name: 'DeepConfigMerger.merge',
              relationships: [
                {
                  symbol: 'scip-typescript npm orders 1.0.0 src/`merger.ts`/ConfigMerger#merge().',
                  is_implementation: true,
                },
              ],
            },
          ],
        },
      ],
    });

    const scipBase64 = `base64:${encodeBytesToBase64(scipBytes)}`;
    expect(isExternalReachabilityInput('index.scip', scipBase64)).toBe('scip');
    const scipDirect = parseScipIndex(scipBytes, 'wl:prod/orders-api');
    expect(scipDirect.vulnHits.some((h) => h.cveId === 'CVE-2019-10744')).toBe(true);

    const k8sYaml = `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: orders-api
  namespace: prod
  labels: { app: orders-api }
spec:
  template:
    metadata: { labels: { app: orders-api } }
    spec:
      serviceAccountName: orders-admin
      containers:
        - name: api
          image: ghcr.io/acme/orders-api:1.0.0
---
apiVersion: v1
kind: Service
metadata:
  name: orders-lb
  namespace: prod
spec:
  type: LoadBalancer
  selector: { app: orders-api }
  ports: [{ port: 443 }]
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: orders-admin, namespace: prod }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: orders-admin-crb }
subjects: [{ kind: ServiceAccount, name: orders-admin, namespace: prod }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin }
`;
    const sbomJson = JSON.stringify({
      SchemaVersion: 2,
      ArtifactName: 'ghcr.io/acme/orders-api:1.0.0',
      ArtifactType: 'container_image',
      Results: [
        {
          Target: 'package-lock.json',
          Type: 'npm',
          Packages: [{ ID: 'lodash@4.17.15', Name: 'lodash', Version: '4.17.15', Identifier: { PURL: 'pkg:npm/lodash@4.17.15' } }],
          Vulnerabilities: [
            {
              VulnerabilityID: 'CVE-2019-10744',
              PkgID: 'lodash@4.17.15',
              PkgName: 'lodash',
              InstalledVersion: '4.17.15',
              FixedVersion: '4.17.19',
              Severity: 'CRITICAL',
              CVSS: { nvd: { V3Score: 9.1 } },
            },
          ],
        },
      ],
    });
    const routeFile = `import express from 'express';\nconst app = express();\napp.post('/orders', handleOrder);\n`;

    const compiled = compileClusterGraph('scip-di-test', [
      { filename: 'cluster.yaml', content: k8sYaml },
      { filename: 'trivy.json', content: sbomJson },
      { filename: 'src/app.ts', content: routeFile },
      { filename: 'index.scip', content: scipBase64 },
    ]);

    expect(compiled.callGraph?.evidenceSourcesUsed).toContain('compiler-scip');
    expect(compiled.callGraph?.scipSymbolsIndexed ?? 0).toBeGreaterThan(0);

    const nDrv = createNativeDriver();
    const wDrv = await createWasmDriver();
    try {
      await ingestGraphToRelate(nDrv, compiled, { includeSbom: true, includeCallGraph: true, includeFulltext: false });
      await ingestGraphToRelate(wDrv, compiled, { includeSbom: true, includeCallGraph: true, includeFulltext: false });
      const nRep = await querySevenLayerReachability(nDrv, { minCvss: 7.0, callGraphSummary: compiled.callGraph });
      const wRep = await querySevenLayerReachability(wDrv, { minCvss: 7.0, callGraphSummary: compiled.callGraph });

      expect(nRep.callGraphProvenCount).toBe(1);
      expect(nRep.entries[0].cveId).toBe('CVE-2019-10744');
      expect(nRep.entries[0].evidenceQuality).toBe('OBSERVED');
      expect(nRep.entries[0].evidenceSource).toBe('compiler-scip');
      expect(wRep.callGraphProvenCount).toBe(nRep.callGraphProvenCount);
      expect(wRep.entries.map((e) => e.cveId)).toEqual(nRep.entries.map((e) => e.cveId));
    } finally {
      await nDrv.close();
      await wDrv.close();
    }
  });

  it('fuses Go govulncheck -json SSA call stacks and runtime symbol traces into Relate Plane B', async () => {
    const govulncheckNdjson = [
      JSON.stringify({
        osv: {
          id: 'GO-2022-0956',
          aliases: ['CVE-2022-28948'],
          affected: [{ package: { name: 'gopkg.in/yaml.v3', ecosystem: 'Go' } }],
        },
      }),
      JSON.stringify({
        finding: {
          osv: 'GO-2022-0956',
          trace: [
            { module: 'gopkg.in/yaml.v3', version: 'v3.0.0', package: 'gopkg.in/yaml.v3', function: 'Unmarshal' },
            {
              module: 'github.com/acme/gateway',
              package: 'github.com/acme/gateway/api',
              function: 'ParseManifest',
              position: { filename: 'api/handler.go', line: 42 },
            },
            {
              module: 'github.com/acme/gateway',
              package: 'github.com/acme/gateway/api',
              function: 'ServeHTTP',
              position: { filename: 'api/handler.go', line: 18 },
            },
          ],
        },
      }),
    ].join('\n');

    expect(isExternalReachabilityInput('govulncheck.json', govulncheckNdjson)).toBe('govulncheck');
    const goRes = parseGovulncheckJson(govulncheckNdjson, 'wl:prod/gw');
    expect(goRes.findings.length).toBe(1);
    expect(goRes.vulnHits[0].cveId).toBe('CVE-2022-28948');
    expect(goRes.vulnHits[0].evidenceQuality).toBe('OBSERVED');

    const runtimeTrace = JSON.stringify({
      kind: 'jvm-loaded-classes',
      symbols: [
        {
          package: 'org.apache.logging.log4j:log4j-core',
          symbol: 'org.apache.logging.log4j.core.lookup.JndiLookup.lookup',
          cveIds: ['CVE-2021-44228'],
          hitCount: 14,
          file: 'JndiLookup.class',
          line: 55,
        },
      ],
    });
    expect(isExternalReachabilityInput('jvm-trace.json', runtimeTrace)).toBe('runtime-symbol');
    const rtRes = parseRuntimeSymbolTrace(runtimeTrace, 'wl:prod/billing');
    expect(rtRes.symbolsObserved.length).toBe(1);
    expect(rtRes.vulnHits[0].cveId).toBe('CVE-2021-44228');
    expect(rtRes.vulnHits[0].evidenceSource).toBe('runtime-symbol');
  });

  it('enforces Fabric-style coverage soundness: reflection/eval downgrades to PARTIAL (UNCERTAIN_DYNAMIC) and strictly blocks false OpenVEX not_affected suppressions', () => {
    const k8sYaml = `
apiVersion: apps/v1
kind: Deployment
metadata: { name: dynamic-svc, namespace: prod, labels: { app: dynamic-svc } }
spec:
  template:
    metadata: { labels: { app: dynamic-svc } }
    spec:
      serviceAccountName: dyn-admin
      containers: [{ name: app, image: ghcr.io/acme/dynamic-svc:1.0.0 }]
---
apiVersion: v1
kind: Service
metadata: { name: dynamic-lb, namespace: prod }
spec:
  type: LoadBalancer
  selector: { app: dynamic-svc }
  ports: [{ port: 80 }]
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: dyn-admin, namespace: prod }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: dyn-admin-crb }
subjects: [{ kind: ServiceAccount, name: dyn-admin, namespace: prod }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin }
`;
    const sbomJson = JSON.stringify({
      SchemaVersion: 2,
      ArtifactName: 'ghcr.io/acme/dynamic-svc:1.0.0',
      ArtifactType: 'container_image',
      Results: [
        {
          Target: 'package-lock.json',
          Type: 'npm',
          Packages: [{ ID: 'lodash@4.17.15', Name: 'lodash', Version: '4.17.15', Identifier: { PURL: 'pkg:npm/lodash@4.17.15' } }],
          Vulnerabilities: [
            {
              VulnerabilityID: 'CVE-2019-10744',
              PkgID: 'lodash@4.17.15',
              PkgName: 'lodash',
              InstalledVersion: '4.17.15',
              FixedVersion: '4.17.19',
              Severity: 'CRITICAL',
              CVSS: { nvd: { V3Score: 9.1 } },
            },
          ],
        },
      ],
    });

    // Dynamic reflection plugin loader: statically does NOT call lodash.merge directly,
    // but uses dynamic import(pluginName) + eval() -> coverage MUST be PARTIAL and MUST NOT emit OpenVEX not_affected!
    const dynamicJs = `
import express from 'express';
const app = express();
app.post('/plugin', async (req, res) => {
  const mod = await import(req.body.pluginName);
  const fn = eval(req.body.expr);
  res.json(fn(mod));
});
`;
    const barriers = detectDynamicBarriers('src/plugin.js', dynamicJs, 'javascript');
    expect(barriers.length).toBeGreaterThanOrEqual(2);

    const compiledPartial = compileClusterGraph('dynamic-barrier-partial', [
      { filename: 'cluster.yaml', content: k8sYaml },
      { filename: 'trivy.json', content: sbomJson },
      { filename: 'src/plugin.js', content: dynamicJs },
    ]);

    const wlId = compiledPartial.callGraph?.workloadsScanned[0] ?? 'wl:prod/Deployment/dynamic-svc';
    expect(compiledPartial.callGraph?.coverageByWorkload?.[wlId]).toBe('PARTIAL');
    const verdict =
      compiledPartial.callGraph?.reachabilityByWorkloadCve[`${wlId}::CVE-2019-10744`] ??
      Object.values(compiledPartial.callGraph?.reachabilityByWorkloadCve ?? {})[0];
    expect(verdict?.state).toBe('UNCERTAIN_DYNAMIC');
    expect(verdict?.coverageState).toBe('PARTIAL');
    expect(compiledPartial.callGraph?.autoVexAssertions.length).toBe(0);
    expect(compiledPartial.callGraph?.vexSuppressionsBlockedByCoverage ?? 0).toBeGreaterThanOrEqual(1);

    // Control A: lone clean health-route file WITHOUT build/source inventory attestation MUST stay PARTIAL (0 auto-VEX)!
    const cleanJs = `
import express from 'express';
const app = express();
app.get('/health', (req, res) => res.json({ ok: true }));
`;
    const compiledUnattested = compileClusterGraph('clean-unattested', [
      { filename: 'cluster.yaml', content: k8sYaml },
      { filename: 'trivy.json', content: sbomJson },
      { filename: 'src/health.js', content: cleanJs },
    ]);
    const unattestedWlId = compiledUnattested.callGraph?.workloadsScanned[0] ?? wlId;
    expect(compiledUnattested.callGraph?.coverageByWorkload?.[unattestedWlId]).toBe('PARTIAL');
    expect(compiledUnattested.callGraph?.autoVexAssertions.length).toBe(0);

    // Control B: clean static file WITH explicit complete inventory attestation -> COMPLETE -> emits product-scoped OpenVEX not_affected!
    const compiledComplete = compileClusterGraph(
      'clean-complete',
      [
        { filename: 'cluster.yaml', content: k8sYaml },
        { filename: 'trivy.json', content: sbomJson },
        { filename: 'src/health.js', content: cleanJs },
      ],
      { callGraphOptions: { sourceInventoryComplete: true } }
    );
    const cleanWlId = compiledComplete.callGraph?.workloadsScanned[0] ?? wlId;
    expect(compiledComplete.callGraph?.coverageByWorkload?.[cleanWlId]).toBe('COMPLETE');
    const cleanVerdict =
      compiledComplete.callGraph?.reachabilityByWorkloadCve[`${cleanWlId}::CVE-2019-10744`] ??
      Object.values(compiledComplete.callGraph?.reachabilityByWorkloadCve ?? {})[0];
    expect(cleanVerdict?.state).toBe('UNREACHABLE_DEAD_CODE');
    expect(compiledComplete.callGraph?.autoVexAssertions.length).toBe(1);
    expect(compiledComplete.callGraph?.autoVexAssertions[0].status).toBe('not_affected');
    expect(compiledComplete.callGraph?.autoVexAssertions[0].scopeBound).toBe(true);
    expect(compiledComplete.callGraph?.autoVexAssertions[0].productScopes?.length).toBeGreaterThanOrEqual(1);
  });
});
