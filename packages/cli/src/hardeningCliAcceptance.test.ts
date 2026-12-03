import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { afterEach, describe, expect, it } from 'vitest';
import {
  CollectorTransport,
  resolveFixturePath,
  sanitizePayloadForPersistence,
  paginateWithRetry,
} from './collectors/transport.js';
import { collectAzureSubscription } from './collectors/providers.js';
import { runMultiCloudCollection, runContinuousWatch } from './collectors/orchestrator.js';
import { readStdinUtf8Bounded, loadManifestInputs } from './fsLoader.js';
import { validateCollectSnapshotAuthority } from './mcpServer.js';
import { NativeRelateDriver } from './driver.js';
import { queryHistoryTimeline } from '@shear/core';

const tempDirs: string[] = [];

function mkTmp(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `shear-accept-${prefix}-`));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()!;
    try {
      fs.rmSync(d, { recursive: true, force: true });
    } catch {
      // ignore Windows handle release delay
    }
  }
});

describe('Shear Hardening Review — CLI, Collector, Persistence & MCP Acceptance Suite (Pages 11–18)', () => {
  it('P0 Secret Recording: redacts K8s Secret data & last-applied-configuration BEFORE writing replay fixtures (p.11)', async () => {
    const MARKER = 'HARMLESS_SENTINEL_SECRET_MARKER_991827';
    const recDir = mkTmp('secret-record');
    const transport = new CollectorTransport({
      recordDir: recDir,
      fetchFn: async () =>
        new Response(
          JSON.stringify({
            apiVersion: 'v1',
            kind: 'SecretList',
            items: [
              {
                apiVersion: 'v1',
                kind: 'Secret',
                metadata: {
                  name: 'db-creds',
                  namespace: 'prod',
                  annotations: {
                    'kubectl.kubernetes.io/last-applied-configuration': `{"data":{"pw":"${MARKER}"}}`,
                    'app.kubernetes.io/managed-by': 'helm',
                  },
                },
                type: 'Opaque',
                data: { password: Buffer.from(MARKER).toString('base64') },
                stringData: { api_token: MARKER },
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        ),
    });

    await transport.request({
      provider: 'k8s',
      targetId: 'eks-prod',
      endpointKey: 'secrets',
      url: 'https://k8s.local/api/v1/secrets',
      sensitiveMetadataOnly: true,
    });

    const fixturePath = resolveFixturePath(recDir, 'k8s', 'eks-prod', 'secrets');
    const savedText = fs.readFileSync(fixturePath, 'utf8');
    expect(savedText).not.toContain(MARKER);
    expect(savedText).not.toContain(Buffer.from(MARKER).toString('base64'));
    expect(savedText).not.toContain('last-applied-configuration');
    expect(savedText).toContain('db-creds');

    // Direct sanitizer check for PEM keys & token fields
    const scrubbed = JSON.stringify(
      sanitizePayloadForPersistence({
        token: MARKER,
        pem: ['-----BEGIN ', 'PRIVATE KEY-----\n', MARKER, '\n-----END ', 'PRIVATE KEY-----'].join(''),
      })
    );
    expect(scrubbed).not.toContain(MARKER);
  });

  it('P0 Watch Restart Preservation: running watch twice against the same .rl ledger appends epochs without erasing prior history (p.12)', async () => {
    const tmp = mkTmp('watch-restart');
    const ledgerPath = path.join(tmp, 'drift.rl');
    const seqDir = path.resolve(process.cwd(), '../../examples/live-collector-fixtures/watch-sequence');
    const resolvedSeqDir = fs.existsSync(seqDir)
      ? seqDir
      : path.resolve(process.cwd(), 'examples/live-collector-fixtures/watch-sequence');

    const run1 = await runContinuousWatch({
      replaySequenceDir: resolvedSeqDir,
      ledgerPath,
      iterations: 2,
      intervalSeconds: 0.001,
    });
    expect(run1.epochsRecorded).toBe(2);

    const run2 = await runContinuousWatch({
      replaySequenceDir: resolvedSeqDir,
      ledgerPath,
      iterations: 2,
      intervalSeconds: 0.001,
    });
    expect(run2.epochsRecorded).toBe(4);

    const drv = new NativeRelateDriver(ledgerPath, { readOnly: true });
    try {
      const history = await queryHistoryTimeline(drv);
      expect(history.commitCount).toBe(4);
      expect(history.commits.map((c) => c.seq)).toEqual([1, 2, 3, 4]);
    } finally {
      await drv.close();
    }
  });

  it('P1 Pagination Truncation, Microsoft Graph nextLink + SSRF Block & LKG v2 Digest / Expiry (p.11)', async () => {
    // 1. Repeated cursor MUST mark truncated=true & completionReason='repeated-cursor'
    const paged = await paginateWithRetry<{ id: number }, string>({
      baseEndpointKey: 'pods',
      maxPages: 10,
      fetchPage: async () => ({
        items: [{ id: 1 }],
        nextCursor: 'stuck-token',
        retries: 0,
      }),
    });
    expect(paged.truncated).toBe(true);
    expect(paged.completionReason).toBe('repeated-cursor');

    // 2. Microsoft Graph @odata.nextLink 2-page pagination + cross-origin SSRF block
    const calls: string[] = [];
    const azTransport = new CollectorTransport({
      maxRetries: 0,
      fetchFn: async (input) => {
        const u = String(input);
        calls.push(u);
        if (u.includes('evil.attacker.invalid')) {
          throw new Error('SSRF: cross-origin nextLink must never be requested!');
        }
        if (u.includes('management.azure.com')) {
          return new Response(JSON.stringify({ data: [] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (u.includes('/v1.0/users') && !u.includes('page=2')) {
          return new Response(
            JSON.stringify({
              value: [{ id: 'u1', userPrincipalName: 'alice@acme.io', displayName: 'Alice' }],
              '@odata.nextLink': 'https://graph.microsoft.com/v1.0/users?page=2',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        if (u.includes('page=2')) {
          return new Response(
            JSON.stringify({
              value: [{ id: 'u2', userPrincipalName: 'bob@acme.io', displayName: 'Bob' }],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response(JSON.stringify({ value: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      },
    });
    const azRes = await collectAzureSubscription(azTransport, 'sub-0001', {
      armAccessToken: 'arm-token',
      graphAccessToken: 'graph-token',
    });
    expect(calls.some((u) => u.includes('page=2'))).toBe(true);
    expect(azRes.inputs.some((f) => f.content.includes('bob@acme.io'))).toBe(true);

    // Cross-origin SSRF nextLink MUST be rejected with CollectorTransportError!
    const ssrfTransport = new CollectorTransport({
      maxRetries: 0,
      fetchFn: async (input) => {
        const u = String(input);
        if (u.includes('management.azure.com')) {
          return new Response(JSON.stringify({ data: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
        }
        return new Response(
          JSON.stringify({
            value: [{ id: 'u1', userPrincipalName: 'alice@acme.io' }],
            '@odata.nextLink': 'https://evil.attacker.invalid/steal-token',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      },
    });
    await expect(
      collectAzureSubscription(ssrfTransport, 'sub-0001', {
        armAccessToken: 'arm-token',
        graphAccessToken: 'graph-token',
      })
    ).rejects.toThrow(/cross-origin/i);

    // 3. LKG v2 unsigned digest rejection
    const cacheDir = mkTmp('lkg-v2');
    const unsignedPath = path.join(cacheDir, 'okta__acme.json');
    fs.writeFileSync(
      unsignedPath,
      JSON.stringify({ schemaVersion: 2, capturedAt: new Date().toISOString(), payload: { files: [] } }),
      'utf8'
    );
    const unsignedRun = await runMultiCloudCollection({
      providers: ['okta'],
      okta: { domain: 'unreachable.invalid', apiToken: 'mock-token' },
      cacheDir,
      accountTimeoutMs: 500,
      transportOptions: {
        maxRetries: 0,
        fetchFn: async () => {
          throw new Error('simulated network outage');
        },
      },
    });
    expect(unsignedRun.report.accountsDegradedCached).toBe(0);
    expect(unsignedRun.report.accountsFailed).toBe(1);
  });

  it('P0/P1 CLI Strict Flags, fix --zero-downtime --format json, Gzip Bomb Guard & MCP Read-Only Authority (p.7-8, 12, 14)', async () => {
    const cliDist = fs.existsSync(path.resolve(process.cwd(), 'dist/index.js'))
      ? path.resolve(process.cwd(), 'dist/index.js')
      : path.resolve(process.cwd(), 'packages/cli/dist/index.js');
    const storePath = fs.existsSync(path.resolve(process.cwd(), '../../stores/acme-prod-eks.rl'))
      ? path.resolve(process.cwd(), '../../stores/acme-prod-eks.rl')
      : path.resolve(process.cwd(), 'stores/acme-prod-eks.rl');

    // 1. Unknown CLI flag & missing value on --fail-on-exposure MUST exit 1 (never silently pass!)
    let unknownExit = 0;
    try {
      execFileSync(process.execPath, [cliDist, 'summary', storePath, '--typo-flag'], { stdio: 'pipe' });
    } catch (err: unknown) {
      unknownExit = (err as { status?: number }).status ?? 1;
    }
    expect(unknownExit).toBe(1);

    let missingValExit = 0;
    try {
      execFileSync(process.execPath, [cliDist, 'scan', storePath, '--fail-on-exposure'], { stdio: 'pipe' });
    } catch (err: unknown) {
      missingValExit = (err as { status?: number }).status ?? 1;
    }
    expect(missingValExit).toBe(1);

    // 2. fix --zero-downtime --format json WITHOUT telemetry emits explicit UNVERIFIED summary & residual exposure (never falls through to shell text!)
    const fixJsonRaw = execFileSync(
      process.execPath,
      [cliDist, 'fix', storePath, '--zero-downtime', '--format', 'json'],
      { encoding: 'utf8' }
    );
    const fixJson = JSON.parse(fixJsonRaw);
    expect(typeof fixJson).toBe('object');
    expect(fixJson.availabilityRequirement?.strictZeroDisruption).toBe(true);
    expect(fixJson.zeroDowntimeSummary).not.toBeNull();
    expect(fixJson.zeroDowntimeSummary.availabilityStatus).toBe('UNVERIFIED');
    expect(fixJson.zeroDowntimeSummary.zeroDowntimeVerified).toBe(false);
    expect(fixJson.zeroDowntimeSummary.telemetryCoverage).toBe('UNOBSERVED');
    expect(fixJson.zeroDowntimeSummary.liveRpsPreservedPct).toBeNull();
    expect(fixJson.report?.minimalCutPlan).toHaveLength(0);
    expect(fixJson.report?.planFeasibility?.feasible).toBe(false);
    expect(fixJson.report?.planFeasibility?.stopReason).toBe('infeasible-availability');
    expect(fixJson.residualPairs.length).toBeGreaterThan(0);
    expect(fixJson.unremediablePairIds.length).toBeGreaterThan(0);

    // 3. Gzip bomb byte budget guard in fsLoader
    const tmp = mkTmp('gz-bomb');
    const gzPath = path.join(tmp, 'big.yaml.gz');
    fs.writeFileSync(gzPath, zlib.gzipSync(Buffer.alloc(256 * 1024, 'a')));
    expect(() => loadManifestInputs([gzPath], { maxExpandedBytes: 1024 })).toThrow(/limit|budget|size/i);
    expect(typeof readStdinUtf8Bounded).toBe('function');

    // 4. MCP Read-Only default authority rejects live egress & writable outStorePath
    const liveDenied = validateCollectSnapshotAuthority(
      {},
      { allowLiveCollect: false, allowWriteExport: false, workspaceRoot: tmp, allowedOutputRoots: [tmp] }
    );
    expect(liveDenied.allowed).toBe(false);

    const writeDenied = validateCollectSnapshotAuthority(
      { replayFixturesDir: tmp, outStorePath: path.join(tmp, 'out.rl') },
      { allowLiveCollect: false, allowWriteExport: false, workspaceRoot: tmp, allowedOutputRoots: [tmp] }
    );
    expect(writeDenied.allowed).toBe(false);
  });
});
