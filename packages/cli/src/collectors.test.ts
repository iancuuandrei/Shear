import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  bisectTemporalAttackPath,
  compileClusterGraph,
  queryHistoryTimeline,
  type BisectResult,
  type TemporalLedgerSummary,
} from '@shear/core';
import {
  runContinuousWatch,
  runMultiCloudCollection,
  type WatchEpochCallbackEvent,
} from './collectors/orchestrator.js';
import {
  CollectorTransport,
  parseKubeconfigYaml,
  parseRetryAfterMs,
  resolveFixturePath,
  runWithConcurrency,
  signAwsV4,
  signGcpServiceAccountJwt,
} from './collectors/transport.js';
import { collectAwsAccount } from './collectors/providers.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../../..');
const FIXTURES_DEFAULT_DIR = path.join(REPO_ROOT, 'examples', 'live-collector-fixtures', 'default');
const FIXTURES_WATCH_DIR = path.join(REPO_ROOT, 'examples', 'live-collector-fixtures', 'watch-sequence');
const ONBOARDING_TF_DIR = path.join(REPO_ROOT, 'examples', 'readonly-collectors');

const tempDirsToClean: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `kubecut-${prefix}-`));
  tempDirsToClean.push(dir);
  return dir;
}

function getTotalDirectoryBytes(dir: string): number {
  let total = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) total += getTotalDirectoryBytes(full);
    else total += fs.statSync(full).size;
  }
  return total;
}

afterEach(() => {
  while (tempDirsToClean.length > 0) {
    const dir = tempDirsToClean.pop()!;
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // On Windows, native Relate handles may hold a temp .rl until process exit
    }
  }
});

describe('KubeCut v3.1 Live Collector Transport (SigV4, GCP RS256 JWT, Retries, Concurrency, Kubeconfig)', () => {
  it('matches the official AWS Signature Version 4 (IAM ListUsers) test vector bit-for-bit', () => {
    const signed = signAwsV4({
      method: 'GET',
      url: 'https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08',
      region: 'us-east-1',
      service: 'iam',
      credentials: {
        accessKeyId: 'AKIDEXAMPLE',
        secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY',
      },
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8',
      },
      body: '',
      amzDate: '20150830T123600Z',
    });

    expect(signed.canonicalRequestHash).toBe(
      'f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59'
    );
    expect(signed.signedHeaders).toBe('content-type;host;x-amz-date');
    expect(signed.signature).toBe(
      '5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7'
    );
    expect(signed.authorization).toBe(
      'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, ' +
        'SignedHeaders=content-type;host;x-amz-date, ' +
        'Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7'
    );
  });

  it('signs verifiable RS256 GCP Service Account JWT assertions via node:crypto', () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    const res = signGcpServiceAccountJwt({
      clientEmail: 'kubecut-readonly@acme-prod-gcp.iam.gserviceaccount.com',
      privateKey,
      scope: 'https://www.googleapis.com/auth/cloud-platform.read-only',
      nowSeconds: 1700000000,
      lifetimeSeconds: 1800,
    });

    const parts = res.assertion.split('.');
    expect(parts).toHaveLength(3);
    const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    expect(header).toEqual({ alg: 'RS256', typ: 'JWT' });
    expect(claims.iss).toBe('kubecut-readonly@acme-prod-gcp.iam.gserviceaccount.com');
    expect(claims.iat).toBe(1700000000);
    expect(claims.exp).toBe(1700001800);

    const verifier = crypto.createVerify('RSA-SHA256');
    verifier.update(`${parts[0]}.${parts[1]}`, 'utf8');
    verifier.end();
    expect(verifier.verify(publicKey, Buffer.from(parts[2], 'base64url'))).toBe(true);
  });

  it('parses kubeconfig YAML with base64 CA, mTLS client certs, and bearer tokens', () => {
    const fakeCa = Buffer.from(['-----BEGIN ', 'CERTIFICATE-----\nCA\n-----END ', 'CERTIFICATE-----'].join('')).toString('base64');
    const fakeCert = Buffer.from(['-----BEGIN ', 'CERTIFICATE-----\nCERT\n-----END ', 'CERTIFICATE-----'].join('')).toString('base64');
    const fakeKey = Buffer.from(['-----BEGIN ', 'PRIVATE KEY-----\nKEY\n-----END ', 'PRIVATE KEY-----'].join('')).toString('base64');

    const yaml = `
apiVersion: v1
kind: Config
current-context: prod-mtls
clusters:
  - name: eks-prod
    cluster:
      server: https://eks.acme.internal:6443/
      certificate-authority-data: ${fakeCa}
contexts:
  - name: prod-mtls
    context:
      cluster: eks-prod
      user: readonly-bot
users:
  - name: readonly-bot
    user:
      token: k8s-readonly-jwt
      client-certificate-data: ${fakeCert}
      client-key-data: ${fakeKey}
`;
    const cfg = parseKubeconfigYaml(yaml);
    expect(cfg.contextName).toBe('prod-mtls');
    expect(cfg.server).toBe('https://eks.acme.internal:6443');
    expect(cfg.token).toBe('k8s-readonly-jwt');
    expect(cfg.caPem).toContain('BEGIN CERTIFICATE');
    expect(cfg.certPem).toContain('CERT');
    expect(cfg.keyPem).toContain('KEY');
  });

  it('recovers from HTTP 429 (honoring Retry-After) and 503 using exponential backoff + jitter', async () => {
    const replayDir = makeTempDir('retry-replay');
    const fixturePath = resolveFixturePath(replayDir, 'aws', '111122223333', 'fault-test');
    fs.mkdirSync(path.dirname(fixturePath), { recursive: true });
    fs.writeFileSync(
      fixturePath,
      JSON.stringify({
        __kubecutFixture: true,
        sequence: [
          { status: 429, headers: { 'retry-after': '0.07' }, body: { message: 'Throttled' } },
          { status: 503, headers: {}, body: { message: 'ServiceUnavailable' } },
          { status: 200, headers: { 'content-type': 'application/json' }, body: { recovered: true } },
        ],
      }),
      'utf8'
    );

    const recordedDelays: number[] = [];
    const transport = new CollectorTransport({
      replayDir,
      maxRetries: 3,
      baseBackoffMs: 25,
      jitterFn: () => 0.5,
      sleepFn: async (ms) => {
        recordedDelays.push(ms);
      },
      fetchFn: async () => {
        throw new Error('Replay transport must never hit network');
      },
    });

    const resp = await transport.request<{ recovered: boolean }>({
      provider: 'aws',
      targetId: '111122223333',
      endpointKey: 'fault-test',
      url: 'https://iam.amazonaws.com/',
    });

    expect(resp.ok).toBe(true);
    expect(resp.status).toBe(200);
    expect(resp.retries).toBe(2);
    expect(resp.fromReplay).toBe(true);
    expect(resp.data).toEqual({ recovered: true });
    expect(transport.networkCallCount).toBe(0);
    // Attempt 0 hit 429 with Retry-After: 0.07 -> 70ms; Attempt 1 hit 503 -> 25 * 2^1 * 0.75 = 38ms
    expect(recordedDelays).toEqual([70, 38]);
    expect(parseRetryAfterMs('2')).toBe(2000);
  });

  it('strictly bounds in-flight worker concurrency (maxInFlight <= limit) while preserving order', async () => {
    const items = Array.from({ length: 18 }, (_, i) => i + 1);
    let inFlight = 0;
    let maxInFlight = 0;

    const results = await runWithConcurrency(items, 3, async (item) => {
      inFlight++;
      if (inFlight > maxInFlight) maxInFlight = inFlight;
      await new Promise((resolve) => setTimeout(resolve, 4 + (item % 3) * 2));
      inFlight--;
      return item * 10;
    });

    expect(maxInFlight).toBeLessThanOrEqual(3);
    expect(maxInFlight).toBe(3);
    expect(results).toEqual(items.map((n) => n * 10));
  });

  it('records live HTTP responses while stripping sensitive Authorization headers and replays offline with 0 network calls', async () => {
    const recDir = makeTempDir('rec-replay');
    const recTransport = new CollectorTransport({
      recordDir: recDir,
      fetchFn: async () =>
        new Response(JSON.stringify({ ok: true, items: ['a', 'b'] }), {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            'Set-Cookie': 'session=super-secret',
            'X-RateLimit-Remaining': '4999',
          },
        }),
    });

    const liveRes = await recTransport.request<{ ok: boolean; items: string[] }>({
      provider: 'github',
      targetId: 'acme-corp',
      endpointKey: 'org-repos',
      url: 'https://api.github.com/orgs/acme-corp/repos',
      headers: { Authorization: 'Bearer mock_bearer_token_fixture' },
    });
    expect(liveRes.ok).toBe(true);
    expect(liveRes.fromReplay).toBe(false);
    expect(recTransport.networkCallCount).toBe(1);

    const fixturePath = resolveFixturePath(recDir, 'github', 'acme-corp', 'org-repos');
    const savedRaw = fs.readFileSync(fixturePath, 'utf8');
    expect(savedRaw).not.toContain('mock_bearer_token_fixture');
    expect(savedRaw).not.toContain('super-secret');

    const replayTransport = new CollectorTransport({
      replayDir: recDir,
      fetchFn: async () => {
        throw new Error('Replay must not hit network');
      },
    });
    const replayRes = await replayTransport.request<{ ok: boolean; items: string[] }>({
      provider: 'github',
      targetId: 'acme-corp',
      endpointKey: 'org-repos',
      url: 'https://api.github.com/orgs/acme-corp/repos',
    });
    expect(replayRes.ok).toBe(true);
    expect(replayRes.fromReplay).toBe(true);
    expect(replayRes.data).toEqual({ ok: true, items: ['a', 'b'] });
    expect(replayTransport.networkCallCount).toBe(0);
  });

  it('signs STS AssumeRole (with ExternalId) and switches to assumed temporary credentials for multi-account AWS fan-out', async () => {
    const seenAuthHeaders: Array<{ url: string; auth: string; token?: string; body?: string }> = [];
    const transport = new CollectorTransport({
      fetchFn: async (input, init) => {
        const url = String(input);
        const hdrs = (init?.headers ?? {}) as Record<string, string>;
        const body = typeof init?.body === 'string' ? init.body : '';
        seenAuthHeaders.push({
          url,
          auth: hdrs.Authorization ?? '',
          token: hdrs['X-Amz-Security-Token'],
          body,
        });

        if (url.includes('sts.')) {
          return new Response(
            `<AssumeRoleResponse><AssumeRoleResult><Credentials>` +
              `<AccessKeyId>ASIATEMPEXAMPLE123</AccessKeyId>` +
              `<SecretAccessKey>temp-secret-key</SecretAccessKey>` +
              `<SessionToken>temp-session-token-xyz</SessionToken>` +
              `</Credentials></AssumeRoleResult></AssumeRoleResponse>`,
            { status: 200, headers: { 'Content-Type': 'text/xml' } }
          );
        }
        if (url.includes('iam.amazonaws.com')) {
          return new Response(
            JSON.stringify({ IsTruncated: false, RoleDetailList: [], Policies: [] }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response('', { status: 403 });
      },
    });

    const res = await collectAwsAccount(
      transport,
      {
        accountId: '999988887777',
        roleArn: 'arn:aws:iam::999988887777:role/kubecut-readonly-audit-role',
        externalId: 'kubecut-ext-id-42',
        region: 'us-west-2',
      },
      {
        credentials: { accessKeyId: 'AKIABASE123', secretAccessKey: 'base-secret-key' },
      }
    );

    expect(res.inputs.some((i) => i.filename === 'aws-iam-999988887777.json')).toBe(true);
    const stsCall = seenAuthHeaders.find((c) => c.url.includes('sts.us-west-2.amazonaws.com'));
    expect(stsCall).toBeDefined();
    expect(stsCall!.body).toContain('ExternalId=kubecut-ext-id-42');
    expect(stsCall!.auth).toContain('Credential=AKIABASE123/');
    const iamCall = seenAuthHeaders.find((c) => c.url.includes('iam.amazonaws.com'));
    expect(iamCall).toBeDefined();
    expect(iamCall!.auth).toContain('Credential=ASIATEMPEXAMPLE123/');
    expect(iamCall!.token).toBe('temp-session-token-xyz');
  });
});

describe('KubeCut v3.1 Multi-Cloud Orchestrator, LKG Caching & 6-Provider Offline Replay', () => {
  it('replays all 6 providers (k8s, aws, gcp, azure, github, okta) with 0 network calls and compiles cleanly', async () => {
    // Fixture corpus compactness guard (< 200 KB total across both default/ and watch-sequence/)
    const totalFixtureBytes = getTotalDirectoryBytes(path.join(REPO_ROOT, 'examples', 'live-collector-fixtures'));
    expect(totalFixtureBytes).toBeLessThan(200 * 1024);

    const transport = new CollectorTransport({
      replayDir: FIXTURES_DEFAULT_DIR,
      fetchFn: async () => {
        throw new Error('Network call forbidden during offline replay!');
      },
      k8sGetFn: async () => {
        throw new Error('K8s HTTPS call forbidden during offline replay!');
      },
    });

    const { inputs, report } = await runMultiCloudCollection({
      replayDir: FIXTURES_DEFAULT_DIR,
      transport,
      concurrency: 4,
    });

    expect(transport.networkCallCount).toBe(0);
    expect(report.mode).toBe('replay');
    expect(report.providers).toEqual(['k8s', 'aws', 'gcp', 'azure', 'github', 'okta']);
    expect(report.accountsOk).toBe(6);
    expect(report.accountsDegradedCached).toBe(0);
    expect(report.accountsFailed).toBe(0);
    expect(report.totalDocuments).toBeGreaterThan(15);

    const filenames = inputs.map((i) => i.filename);
    expect(filenames).toContain('k8s-prod-eks.json');
    expect(filenames).toContain('aws-iam-111122223333.json');
    expect(filenames).toContain('aws-scp-111122223333.json');
    expect(filenames).toContain('aws-s3-111122223333.tf');
    expect(filenames).toContain('gcp-assets-acme-prod-gcp.tf');
    expect(filenames).toContain('gcp-deny-acme-prod-gcp.json');
    expect(filenames).toContain('azure-graph-sub-prod-001.tf');
    expect(filenames).toContain('entra-id-sub-prod-001.json');
    expect(filenames).toContain('.github/workflows/payments-api-deploy.yml');
    expect(filenames).toContain('github-org-acme-corp.json');
    expect(filenames).toContain('okta-acme.okta.com.json');

    // Verify AWS SCP + PermissionsBoundary payload
    const scpJson = JSON.parse(inputs.find((i) => i.filename === 'aws-scp-111122223333.json')!.content);
    expect(scpJson.awsScps).toHaveLength(1);
    expect(scpJson.awsScps[0].name).toBe('DenyIamEscalationSCP');
    expect(scpJson.awsPermissionBoundaries).toHaveLength(1);
    expect(scpJson.awsPermissionBoundaries[0].policyName).toBe('DeveloperGuardrailBoundary');

    // Verify OktaExport payload
    const oktaJson = JSON.parse(inputs.find((i) => i.filename === 'okta-acme.okta.com.json')!.content);
    expect(oktaJson.kind).toBe('OktaExport');
    expect(oktaJson.users).toHaveLength(2);
    expect(oktaJson.apps).toHaveLength(2);

    // Verify full graph compilation directly from collected SourceInput[]
    const compiled = compileClusterGraph('replay-all-6', inputs);
    expect(compiled.nodes.length).toBeGreaterThan(15);
    expect(compiled.edges.length).toBeGreaterThan(10);
    // Multi-cloud, GitHub Actions, Argo CD, and Cloud Data surfaces all compiled cleanly
    expect(compiled.nodes.some((n) => n.label === 'DataAsset')).toBe(true);
    expect(compiled.nodes.some((n) => n.label === 'CloudRole')).toBe(true);
    expect(compiled.nodes.some((n) => n.label === 'GitOpsApp')).toBe(true);
  });

  it('isolates multi-account partial failure by serving degraded-cached LKG snapshot with 0 lost edges', async () => {
    const cacheDir = makeTempDir('lkg-cache');
    const tick1Dir = makeTempDir('lkg-tick1');
    const tick2Dir = makeTempDir('lkg-tick2');

    // Copy Account A + create Account B for tick 1 (both healthy)
    const accADst1 = path.join(tick1Dir, 'aws', '111122223333');
    const accBDst1 = path.join(tick1Dir, 'aws', '222233334444');
    fs.mkdirSync(accADst1, { recursive: true });
    fs.mkdirSync(accBDst1, { recursive: true });

    const baseIam = JSON.parse(
      fs.readFileSync(path.join(FIXTURES_DEFAULT_DIR, 'aws', '111122223333', 'iam-auth-details.json'), 'utf8')
    );
    fs.writeFileSync(path.join(accADst1, 'iam-auth-details.json'), JSON.stringify(baseIam), 'utf8');

    const accBIam = {
      __kubecutFixture: true,
      provider: 'aws',
      targetId: '222233334444',
      endpointKey: 'iam-auth-details',
      status: 200,
      body: {
        IsTruncated: false,
        RoleDetailList: [
          {
            RoleName: 'analytics-admin-role',
            Arn: 'arn:aws:iam::222233334444:role/analytics-admin-role',
            AssumeRolePolicyDocument: {
              Version: '2012-10-17',
              Statement: [{ Effect: 'Allow', Principal: { AWS: '*' }, Action: 'sts:AssumeRole' }],
            },
            RolePolicyList: [],
            AttachedManagedPolicies: [
              { PolicyName: 'AdministratorAccess', PolicyArn: 'arn:aws:iam::aws:policy/AdministratorAccess' },
            ],
          },
        ],
        Policies: [],
      },
    };
    fs.writeFileSync(path.join(accBDst1, 'iam-auth-details.json'), JSON.stringify(accBIam), 'utf8');

    // Tick 1: both accounts succeed and populate cacheDir
    const tick1 = await runMultiCloudCollection({
      providers: ['aws'],
      replayDir: tick1Dir,
      cacheDir,
      transportOptions: { maxRetries: 1, baseBackoffMs: 1 },
    });
    expect(tick1.report.accountsOk).toBe(2);
    expect(tick1.report.accountsDegradedCached).toBe(0);
    expect(tick1.report.accountsFailed).toBe(0);
    const graphTick1 = compileClusterGraph('multi-aws-t1', tick1.inputs);

    // Tick 2: Account A succeeds, Account B suffers persistent HTTP 503 outage!
    const accADst2 = path.join(tick2Dir, 'aws', '111122223333');
    const accBDst2 = path.join(tick2Dir, 'aws', '222233334444');
    fs.mkdirSync(accADst2, { recursive: true });
    fs.mkdirSync(accBDst2, { recursive: true });
    fs.writeFileSync(path.join(accADst2, 'iam-auth-details.json'), JSON.stringify(baseIam), 'utf8');
    fs.writeFileSync(
      path.join(accBDst2, 'iam-auth-details.json'),
      JSON.stringify({
        __kubecutFixture: true,
        status: 503,
        body: { error: 'ServiceUnavailable' },
      }),
      'utf8'
    );

    const tick2 = await runMultiCloudCollection({
      providers: ['aws'],
      replayDir: tick2Dir,
      cacheDir,
      transportOptions: { maxRetries: 1, baseBackoffMs: 1, sleepFn: async () => {} },
    });

    expect(tick2.report.accountsOk).toBe(1);
    expect(tick2.report.accountsDegradedCached).toBe(1);
    expect(tick2.report.accountsFailed).toBe(0);
    const accBStatus = tick2.report.statuses.find((s) => s.targetId === '222233334444');
    expect(accBStatus?.status).toBe('degraded-cached');
    expect(accBStatus?.retries).toBe(1);

    // 0 edges lost despite Account B's API outage!
    const graphTick2 = compileClusterGraph('multi-aws-t2', tick2.inputs);
    expect(graphTick2.edges.length).toBe(graphTick1.edges.length);
    expect(graphTick2.nodes.some((n) => n.name === 'analytics-admin-role')).toBe(true);
  });
});

describe('KubeCut v3.1 Continuous Drift Watch Daemon & Bitemporal Bisect Integration', () => {
  it('detects M*=2 -> M*=1 (MARGIN_DECAY) -> M*=0 (NEW_TIER_ZERO_PATH), fires webhooks, and builds bisect-ready .rl ledger', async () => {
    const tmpDir = makeTempDir('watch-ledger');
    const ledgerPath = path.join(tmpDir, 'live-watch.rl');
    const epochEvents: WatchEpochCallbackEvent[] = [];
    const webhookPayloads: Array<Record<string, unknown>> = [];
    let timeline: TemporalLedgerSummary | null = null;
    let bisect: BisectResult | null = null;

    const summary = await runContinuousWatch({
      clusterName: 'prod-eks-watch',
      ledgerPath,
      replaySequenceDir: FIXTURES_WATCH_DIR,
      webhookUrl: 'https://alerts.acme.internal/kubecut',
      webhookFetchFn: async (_url, init) => {
        webhookPayloads.push(JSON.parse(String(init?.body ?? '{}')));
        return new Response('ok', { status: 200 });
      },
      onEpoch: (evt) => epochEvents.push(evt),
      onLedgerReady: async (ledgerDriver) => {
        timeline = await queryHistoryTimeline(ledgerDriver);
        bisect = await bisectTemporalAttackPath(ledgerDriver, {
          mode: 'path',
          computeSurgicalRevert: true,
        });
      },
    });

    expect(summary.epochsRecorded).toBe(3);
    expect(summary.ledgerPath).toBe(ledgerPath);
    expect(fs.existsSync(ledgerPath)).toBe(true);
    expect(fs.statSync(ledgerPath).size).toBeGreaterThan(4096);

    // Epoch 1: Hardened M* = 2, 0% exposure, 0 alerts
    expect(epochEvents[0].exposurePct).toBe(0);
    expect(epochEvents[0].securityMargin).toBe(2);
    expect(epochEvents[0].resilienceGrade).toBe('A');
    expect(epochEvents[0].alerts).toHaveLength(0);

    // Epoch 2: PSA restricted dropped -> M* decays 2 -> 1 (MARGIN_DECAY alert, still 0% live exposure!)
    expect(epochEvents[1].exposurePct).toBe(0);
    expect(epochEvents[1].securityMargin).toBe(1);
    expect(epochEvents[1].resilienceGrade).toBe('A-');
    expect(epochEvents[1].alerts.some((a) => a.kind === 'MARGIN_DECAY')).toBe(true);

    // Epoch 3: automountServiceAccountToken flipped true -> live Tier-Zero breach (NEW_TIER_ZERO_PATH!)
    expect(epochEvents[2].exposurePct).toBeGreaterThan(0);
    expect(epochEvents[2].securityMargin).toBe(0);
    expect(epochEvents[2].resilienceGrade).toBe('F');
    expect(epochEvents[2].alerts.some((a) => a.kind === 'NEW_TIER_ZERO_PATH')).toBe(true);

    expect(summary.latestSecurityMargin).toBe(0);
    expect(summary.latestExposurePct).toBeGreaterThan(0);
    expect(summary.alertsFired.map((a) => a.kind)).toEqual(['MARGIN_DECAY', 'NEW_TIER_ZERO_PATH']);
    expect(webhookPayloads).toHaveLength(2);

    // Verify persisted on-disk bitemporal .rl ledger history + O(log T) temporal bisect + MVCC surgical revert!
    expect(timeline!.commitCount).toBe(3);
    expect(timeline!.commits.map((c) => c.securityMargin)).toEqual([2, 1, 0]);
    expect(bisect!.found).toBe(true);
    expect(bisect!.guiltyCommit?.seq).toBe(3);
    expect(bisect!.guiltyCommit?.sha).toBe('watch-e03');
    expect(bisect!.marginDecayCommit?.seq).toBe(2);
    expect(bisect!.marginDecayCommit?.sha).toBe('watch-e02');
    expect(bisect!.surgicalRevert?.verifiedViaRelateMvcc).toBe(true);
  });
});

describe('KubeCut v3.1 Least-Privilege Read-Only Onboarding Terraform Guard', () => {
  it('enforces strictly read-only permissions with 0 write actions and 0 admin wildcards across split aws, gcp, azure modules', () => {
    // 1. AWS module: must require sts:ExternalId, use shear-readonly-audit-role, include all 11 Identity Center read actions, and grant ONLY read/list/describe metadata actions
    const awsTf = fs.readFileSync(path.join(ONBOARDING_TF_DIR, 'aws', 'main.tf'), 'utf8');
    expect(awsTf).toContain('sts:ExternalId');
    expect(awsTf).toContain('shear-readonly-audit-role');
    for (const ssoAction of [
      'sso:ListInstances',
      'sso:ListPermissionSets',
      'sso:DescribePermissionSet',
      'sso:ListAccountAssignments',
      'sso:ListAccountsForProvisionedPermissionSet',
      'sso:ListManagedPoliciesInPermissionSet',
      'sso:ListCustomerManagedPolicyReferencesInPermissionSet',
      'sso:GetInlinePolicyForPermissionSet',
      'identitystore:ListUsers',
      'identitystore:ListGroups',
      'identitystore:ListGroupMemberships',
    ]) {
      expect(awsTf).toContain(ssoAction);
    }
    const awsPolicyBlock = awsTf.slice(awsTf.indexOf('readonly_metadata'));
    const awsActions = [...awsPolicyBlock.matchAll(/"([a-z0-9-]+:[A-Za-z0-9*]+)"/g)].map((m) => m[1]);
    expect(awsActions.length).toBeGreaterThanOrEqual(20);
    for (const act of awsActions) {
      expect(act).not.toContain('*');
      expect(act).not.toMatch(/:(?:Put|Create|Delete|Update|Attach|Detach|Pass|Write|Modify|Set|Invoke|Run)/i);
      expect(act).not.toMatch(/^s3:GetObject$|^secretsmanager:GetSecretValue$/i);
      expect(act).toMatch(/:(?:Get|List|Describe)/);
    }

    // 2. GCP module: strictly read-only Cloud Asset Inventory / IAM Deny / GKE metadata permissions
    const gcpTf = fs.readFileSync(path.join(ONBOARDING_TF_DIR, 'gcp', 'main.tf'), 'utf8');
    const gcpPermsBlock = /permissions\s*=\s*\[([\s\S]*?)\]/.exec(gcpTf)?.[1] ?? '';
    const gcpPerms = [...gcpPermsBlock.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
    expect(gcpPerms.length).toBeGreaterThanOrEqual(6);
    for (const perm of gcpPerms) {
      expect(perm).not.toContain('*');
      expect(perm).toMatch(/\.(?:get|getIamPolicy|list|searchAllIamPolicies|searchAllResources)$/);
      expect(perm).not.toMatch(/\.access$|\.create$|\.delete$|\.update$|\.setIamPolicy$/i);
    }

    // 3. Azure module: every ARM action MUST end with /read and data_actions MUST be empty
    const azureTf = fs.readFileSync(path.join(ONBOARDING_TF_DIR, 'azure', 'main.tf'), 'utf8');
    const azActionsBlock = /actions\s*=\s*\[([\s\S]*?)\]/.exec(azureTf)?.[1] ?? '';
    const azActions = [...azActionsBlock.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
    expect(azActions.length).toBeGreaterThanOrEqual(6);
    for (const act of azActions) {
      expect(act).not.toContain('*');
      expect(act.toLowerCase().endsWith('/read')).toBe(true);
    }
    expect(azureTf).toMatch(/data_actions\s*=\s*\[\s*\]/);

    // 4. Root directory must NOT contain conflicting multi-provider .tf files
    expect(fs.existsSync(path.join(ONBOARDING_TF_DIR, 'aws.tf'))).toBe(false);
    expect(fs.existsSync(path.join(ONBOARDING_TF_DIR, 'gcp.tf'))).toBe(false);
    expect(fs.existsSync(path.join(ONBOARDING_TF_DIR, 'azure.tf'))).toBe(false);
  });
});
