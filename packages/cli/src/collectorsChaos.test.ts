import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import {
  AccountCircuitBreaker,
  readLkgShardCache,
  resolveLkgShardPath,
  runMultiCloudCollection,
} from './collectors/orchestrator.js';
import { collectAwsAccount } from './collectors/providers.js';
import {
  CollectorTransport,
  CollectorTransportError,
  shouldBypassProxy,
  type AwsCredentials,
} from './collectors/transport.js';

// ============================================================================
// Pure Node.js X.509 v3 DER/ASN.1 Ephemeral Enterprise CA + Leaf Cert Generator
// Zero external dependencies and zero `openssl` CLI invocations (Windows + Linux CI)
// ============================================================================

function derEncodeLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let rem = len;
  while (rem > 0) {
    bytes.unshift(rem & 0xff);
    rem >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derEncodeLength(content.length), content]);
}

function derSequence(...items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(...items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

function derInteger(buf: Buffer): Buffer {
  let start = 0;
  while (start < buf.length - 1 && buf[start] === 0) start++;
  let trimmed = buf.subarray(start);
  if (trimmed[0] & 0x80) {
    trimmed = Buffer.concat([Buffer.from([0x00]), trimmed]);
  }
  return derTag(0x02, trimmed);
}

function derOid(oid: string): Buffer {
  const arcs = oid.split('.').map((n) => Number(n));
  const out: number[] = [40 * arcs[0] + arcs[1]];
  for (let i = 2; i < arcs.length; i++) {
    let val = arcs[i];
    const encoded: number[] = [val & 0x7f];
    val >>>= 7;
    while (val > 0) {
      encoded.unshift((val & 0x7f) | 0x80);
      val >>>= 7;
    }
    out.push(...encoded);
  }
  return derTag(0x06, Buffer.from(out));
}

function derBitString(bytes: Buffer, unusedBits = 0): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([unusedBits]), bytes]));
}

function derOctetString(bytes: Buffer): Buffer {
  return derTag(0x04, bytes);
}

function derUtf8String(text: string): Buffer {
  return derTag(0x0c, Buffer.from(text, 'utf8'));
}

function derUtcTime(date: Date): Buffer {
  const yy = String(date.getUTCFullYear() % 100).padStart(2, '0');
  const mm = String(date.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(date.getUTCDate()).padStart(2, '0');
  const hh = String(date.getUTCHours()).padStart(2, '0');
  const mi = String(date.getUTCMinutes()).padStart(2, '0');
  const ss = String(date.getUTCSeconds()).padStart(2, '0');
  return derTag(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
}

function derCnName(commonName: string): Buffer {
  return derSequence(derSet(derSequence(derOid('2.5.4.3'), derUtf8String(commonName))));
}

function derExtension(oid: string, critical: boolean, extValueDer: Buffer): Buffer {
  const parts = [derOid(oid)];
  if (critical) parts.push(derTag(0x01, Buffer.from([0xff])));
  parts.push(derOctetString(extValueDer));
  return derSequence(...parts);
}

function derToPem(label: string, der: Buffer): string {
  const b64 = der.toString('base64');
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

const OID_ECDSA_WITH_SHA256 = '1.2.840.10045.4.3.2';

function signX509V3Cert(params: {
  subjectCn: string;
  issuerCn: string;
  subjectPublicKey: crypto.KeyObject;
  issuerPrivateKey: crypto.KeyObject;
  isCa: boolean;
  dnsNames?: string[];
  ipv4Addresses?: string[];
}): string {
  const now = Date.now();
  const notBefore = new Date(now - 60 * 60 * 1000);
  const notAfter = new Date(now + 24 * 60 * 60 * 1000);

  const serial = crypto.randomBytes(8);
  serial[0] = (serial[0] & 0x7f) | 0x01;

  const sigAlg = derSequence(derOid(OID_ECDSA_WITH_SHA256));
  const spkiDer = params.subjectPublicKey.export({ type: 'spki', format: 'der' }) as Buffer;

  const extensions: Buffer[] = [];

  // BasicConstraints (2.5.29.19)
  extensions.push(
    derExtension(
      '2.5.29.19',
      true,
      params.isCa ? derSequence(derTag(0x01, Buffer.from([0xff]))) : derSequence()
    )
  );

  // KeyUsage (2.5.29.15)
  extensions.push(
    derExtension(
      '2.5.29.15',
      true,
      params.isCa
        ? derBitString(Buffer.from([0x06]), 1) // keyCertSign (bit 5) + cRLSign (bit 6)
        : derBitString(Buffer.from([0xa0]), 5) // digitalSignature (bit 0) + keyEncipherment (bit 2)
    )
  );

  if (!params.isCa) {
    // ExtendedKeyUsage: id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
    extensions.push(
      derExtension('2.5.29.37', false, derSequence(derOid('1.3.6.1.5.5.7.3.1')))
    );

    // SubjectAlternativeName (2.5.29.17)
    const sanEntries: Buffer[] = [];
    for (const dns of params.dnsNames ?? []) {
      sanEntries.push(derTag(0x82, Buffer.from(dns, 'ascii')));
    }
    for (const ip of params.ipv4Addresses ?? []) {
      const octets = ip.split('.').map((n) => Number(n));
      sanEntries.push(derTag(0x87, Buffer.from(octets)));
    }
    if (sanEntries.length > 0) {
      extensions.push(derExtension('2.5.29.17', false, derSequence(...sanEntries)));
    }
  }

  const tbsCert = derSequence(
    derTag(0xa0, derInteger(Buffer.from([0x02]))), // version v3 (2)
    derInteger(serial),
    sigAlg,
    derCnName(params.issuerCn),
    derSequence(derUtcTime(notBefore), derUtcTime(notAfter)),
    derCnName(params.subjectCn),
    spkiDer,
    derTag(0xa3, derSequence(...extensions))
  );

  const signature = crypto.sign('sha256', tbsCert, params.issuerPrivateKey);
  const fullCert = derSequence(tbsCert, sigAlg, derBitString(signature, 0));
  return derToPem('CERTIFICATE', fullCert);
}

function generateEphemeralTlsPki(): {
  caCertPem: string;
  caPublicKey: crypto.KeyObject;
  leafCertPem: string;
  leafKeyPem: string;
} {
  const caKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const leafKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

  const caCertPem = signX509V3Cert({
    subjectCn: 'Shear-Test-Enterprise-Root-CA',
    issuerCn: 'Shear-Test-Enterprise-Root-CA',
    subjectPublicKey: caKeys.publicKey,
    issuerPrivateKey: caKeys.privateKey,
    isCa: true,
  });

  const leafCertPem = signX509V3Cert({
    subjectCn: 'localhost',
    issuerCn: 'Shear-Test-Enterprise-Root-CA',
    subjectPublicKey: leafKeys.publicKey,
    issuerPrivateKey: caKeys.privateKey,
    isCa: false,
    dnsNames: ['localhost'],
    ipv4Addresses: ['127.0.0.1'],
  });

  const leafKeyPem = leafKeys.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
  return { caCertPem, caPublicKey: caKeys.publicKey, leafCertPem, leafKeyPem };
}

// ============================================================================
// Server Lifecycle & Test Utilities
// ============================================================================

const TEST_AWS_CREDS: AwsCredentials = {
  accessKeyId: 'CHAOS_TEST_PLACEHOLDER_ID',
  secretAccessKey: 'chaos-test-placeholder-not-real',
};

const activeServers: Array<http.Server | https.Server> = [];
const activeSockets = new Set<net.Socket>();
const tempDirsToClean: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `shear-chaos-${prefix}-`));
  tempDirsToClean.push(dir);
  return dir;
}

function trackServer<T extends http.Server | https.Server>(server: T): T {
  activeServers.push(server);
  server.on('connection', (socket) => {
    activeSockets.add(socket);
    socket.on('close', () => activeSockets.delete(socket));
  });
  return server;
}

async function listenLocal<T extends http.Server | https.Server>(
  server: T
): Promise<{ server: T; port: number; origin: string }> {
  trackServer(server);
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });
  const addr = server.address() as AddressInfo;
  const proto = server instanceof https.Server ? 'https' : 'http';
  return { server, port: addr.port, origin: `${proto}://127.0.0.1:${addr.port}` };
}

function readRequestBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer | string) => {
      chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

afterEach(async () => {
  for (const sock of activeSockets) {
    try {
      sock.destroy();
    } catch {
      // ignore
    }
  }
  activeSockets.clear();

  while (activeServers.length > 0) {
    const srv = activeServers.pop()!;
    await new Promise<void>((resolve) => {
      try {
        if (typeof srv.closeAllConnections === 'function') {
          srv.closeAllConnections();
        }
        srv.close(() => resolve());
      } catch {
        resolve();
      }
    });
  }

  while (tempDirsToClean.length > 0) {
    const dir = tempDirsToClean.pop()!;
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // ignore Windows transient locks
    }
  }
});

// ============================================================================
// Real Local HTTP/HTTPS Chaos Test Suite
// ============================================================================

describe('Shear Production Hardening Track B — Real Local HTTP/HTTPS Chaos Suite', () => {
  it('Test 1 — enforces fail-closed TLS on custom Enterprise CA and succeeds with caPem, caBundlePath, SSL_CERT_FILE, and HTTP CONNECT proxy', async () => {
    const pki = generateEphemeralTlsPki();
    // Self-check that our pure-Node DER X.509 leaf cert verifies cleanly against the ephemeral root CA
    const x509Leaf = new crypto.X509Certificate(pki.leafCertPem);
    expect(x509Leaf.verify(pki.caPublicKey)).toBe(true);

    let tlsRequestCount = 0;
    const { origin: httpsOrigin } = await listenLocal(
      https.createServer({ key: pki.leafKeyPem, cert: pki.leafCertPem }, async (req, res) => {
        tlsRequestCount++;
        const body = await readRequestBody(req);
        if (body.includes('Action=GetAccountAuthorizationDetails')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              IsTruncated: false,
              RoleDetailList: [
                {
                  RoleName: 'enterprise-tls-verified-role',
                  Arn: 'arn:aws:iam::111122223333:role/enterprise-tls-verified-role',
                  AssumeRolePolicyDocument: {
                    Version: '2012-10-17',
                    Statement: [{ Effect: 'Allow', Principal: { AWS: '*' }, Action: 'sts:AssumeRole' }],
                  },
                  RolePolicyList: [],
                  AttachedManagedPolicies: [],
                },
              ],
              Policies: [],
            })
          );
          return;
        }
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ message: 'NotFound' }));
      })
    );

    const baseUrlOverrides = {
      'https://iam.amazonaws.com': httpsOrigin,
      'https://organizations.us-east-1.amazonaws.com': httpsOrigin,
      'https://eks.us-east-1.amazonaws.com': httpsOrigin,
      'https://s3.amazonaws.com': httpsOrigin,
      'https://sso.us-east-1.amazonaws.com': httpsOrigin,
    };

    // 1a. WITHOUT caPem/caBundlePath -> MUST fail closed on untrusted custom Enterprise CA (0 retries!)
    const untrustedTransport = new CollectorTransport({
      baseUrlOverrides,
      maxRetries: 2,
      baseBackoffMs: 5,
      timeoutMs: 3_000,
    });
    let rejectedErr: unknown;
    try {
      await collectAwsAccount(
        untrustedTransport,
        { accountId: '111122223333', region: 'us-east-1' },
        { credentials: TEST_AWS_CREDS, includeIdentityCenter: false }
      );
    } catch (err) {
      rejectedErr = err;
    }
    expect(rejectedErr).toBeInstanceOf(CollectorTransportError);
    expect((rejectedErr as CollectorTransportError).code).toBe('TLS_ERROR');
    expect((rejectedErr as CollectorTransportError).retries).toBe(0);

    // 1b. WITH explicit caPem -> connects cleanly over TLS and collects valid IAM data
    const caPemTransport = new CollectorTransport({
      caPem: pki.caCertPem,
      baseUrlOverrides,
      maxRetries: 1,
      timeoutMs: 5_000,
    });
    const resFromPem = await collectAwsAccount(
      caPemTransport,
      { accountId: '111122223333', region: 'us-east-1' },
      { credentials: TEST_AWS_CREDS, includeIdentityCenter: false }
    );
    expect(caPemTransport.networkCallCount).toBeGreaterThanOrEqual(1);
    const iamDocPem = JSON.parse(
      resFromPem.inputs.find((i) => i.filename === 'aws-iam-111122223333.json')!.content
    );
    expect(iamDocPem.RoleDetailList).toHaveLength(1);
    expect(iamDocPem.RoleDetailList[0].RoleName).toBe('enterprise-tls-verified-role');

    // 1c. WITH caBundlePath on disk -> connects cleanly over TLS
    const caDir = makeTempDir('ca-bundle');
    const caBundlePath = path.join(caDir, 'enterprise-root-ca.pem');
    fs.writeFileSync(caBundlePath, pki.caCertPem, 'utf8');

    const caFileTransport = new CollectorTransport({
      caBundlePath,
      baseUrlOverrides,
      maxRetries: 1,
      timeoutMs: 5_000,
    });
    const resFromFile = await collectAwsAccount(
      caFileTransport,
      { accountId: '111122223333', region: 'us-east-1' },
      { credentials: TEST_AWS_CREDS, includeIdentityCenter: false }
    );
    const iamDocFile = JSON.parse(
      resFromFile.inputs.find((i) => i.filename === 'aws-iam-111122223333.json')!.content
    );
    expect(iamDocFile.RoleDetailList[0].RoleName).toBe('enterprise-tls-verified-role');

    // 1d. WITH ambient SSL_CERT_FILE env var -> picked up automatically by transport
    const prevSslCertFile = process.env.SSL_CERT_FILE;
    try {
      process.env.SSL_CERT_FILE = caBundlePath;
      const envCaTransport = new CollectorTransport({
        baseUrlOverrides,
        maxRetries: 1,
        timeoutMs: 5_000,
      });
      const envResp = await envCaTransport.request<Record<string, unknown>>({
        provider: 'aws',
        targetId: '111122223333',
        endpointKey: 'iam-auth-details',
        url: 'https://iam.amazonaws.com/',
        method: 'POST',
        body: 'Action=GetAccountAuthorizationDetails',
      });
      expect(envResp.ok).toBe(true);
      expect(envResp.status).toBe(200);
    } finally {
      if (prevSslCertFile === undefined) delete process.env.SSL_CERT_FILE;
      else process.env.SSL_CERT_FILE = prevSslCertFile;
    }

    // 1e. NO_PROXY matching rules + Real local HTTP CONNECT proxy tunnel over TLS with Enterprise CA
    expect(shouldBypassProxy('https://api.corp.internal/v1', '.corp.internal,10.0.0.0/8')).toBe(true);
    expect(shouldBypassProxy('https://10.42.8.19:6443/api', '10.0.0.0/8')).toBe(true);
    expect(shouldBypassProxy('https://169.254.169.254/latest', '169.254.169.254/32')).toBe(true);
    expect(shouldBypassProxy('https://eks.us-east-1.amazonaws.com/', '.corp.internal,10.0.0.0/8')).toBe(false);
    expect(shouldBypassProxy('https://internal.acme.io:8443/', 'internal.acme.io:8443')).toBe(true);
    expect(shouldBypassProxy('https://internal.acme.io:9443/', 'internal.acme.io:8443')).toBe(false);

    let connectTunnelCount = 0;
    const proxyServer = http.createServer((_req, res) => {
      res.writeHead(405);
      res.end();
    });
    proxyServer.on('connect', (req, clientSocket, head) => {
      connectTunnelCount++;
      const [host, portStr] = (req.url ?? '').split(':');
      const targetSocket = net.connect(Number(portStr), host, () => {
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head && head.length > 0) targetSocket.write(head);
        targetSocket.pipe(clientSocket);
        clientSocket.pipe(targetSocket);
      });
      activeSockets.add(targetSocket);
      targetSocket.on('close', () => activeSockets.delete(targetSocket));
      targetSocket.on('error', () => clientSocket.destroy());
      clientSocket.on('error', () => targetSocket.destroy());
    });
    const { origin: proxyOrigin } = await listenLocal(proxyServer);

    const proxiedTransport = new CollectorTransport({
      caPem: pki.caCertPem,
      proxyUrl: proxyOrigin,
      noProxy: '',
      baseUrlOverrides,
      maxRetries: 1,
      timeoutMs: 5_000,
    });
    const proxiedResp = await proxiedTransport.request<Record<string, unknown>>({
      provider: 'aws',
      targetId: '111122223333',
      endpointKey: 'iam-auth-details',
      url: 'https://iam.amazonaws.com/',
      method: 'POST',
      body: 'Action=GetAccountAuthorizationDetails',
    });
    expect(proxiedResp.ok).toBe(true);
    expect(connectTunnelCount).toBe(1);
    expect(tlsRequestCount).toBeGreaterThanOrEqual(4);
  });

  it('Test 2 — stitches 5 paginated pages with 0 lost records across mid-stream 429 Retry-After, 503, and TCP socket reset', async () => {
    const pageAttempts = new Map<number, number>();
    let chaosEnabled = true;

    const makeRole = (idx: number) => ({
      RoleName: `chaos-paginated-role-${String(idx).padStart(2, '0')}`,
      Arn: `arn:aws:iam::222233334444:role/chaos-paginated-role-${String(idx).padStart(2, '0')}`,
      AssumeRolePolicyDocument: {
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }],
      },
      RolePolicyList: [],
      AttachedManagedPolicies: [],
    });

    const pages = [
      { markerIn: '', nextMarker: 'cursor-p2', roles: [1, 2, 3, 4].map(makeRole) },
      { markerIn: 'cursor-p2', nextMarker: 'cursor-p3', roles: [5, 6, 7, 8].map(makeRole) },
      { markerIn: 'cursor-p3', nextMarker: 'cursor-p4', roles: [9, 10, 11, 12].map(makeRole) },
      { markerIn: 'cursor-p4', nextMarker: 'cursor-p5', roles: [13, 14, 15, 16].map(makeRole) },
      { markerIn: 'cursor-p5', nextMarker: '', roles: [17, 18, 19, 20].map(makeRole) },
    ];

    const { origin } = await listenLocal(
      http.createServer(async (req, res) => {
        if (req.url === '/html-wall') {
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          res.end('<!DOCTYPE html><html><body>Corporate Proxy Login Required</body></html>');
          return;
        }
        if (req.url === '/corrupt-json') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end('{ "Roles": [');
          return;
        }

        const body = await readRequestBody(req);
        const params = new URLSearchParams(body);
        if (params.get('Action') !== 'GetAccountAuthorizationDetails') {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ message: 'NotFound' }));
          return;
        }

        const marker = params.get('Marker') ?? '';
        const pageIdx = pages.findIndex((p) => p.markerIn === marker);
        if (pageIdx < 0) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: `Unknown marker ${marker}` }));
          return;
        }

        const attempt = (pageAttempts.get(pageIdx) ?? 0) + 1;
        pageAttempts.set(pageIdx, attempt);

        if (chaosEnabled && attempt === 1) {
          // Page 2 (index 1): HTTP 429 with Retry-After: 0
          if (pageIdx === 1) {
            res.writeHead(429, {
              'Content-Type': 'application/json',
              'Retry-After': '0',
            });
            res.end(JSON.stringify({ message: 'Rate exceeded' }));
            return;
          }
          // Page 3 (index 2): HTTP 503 Service Unavailable
          if (pageIdx === 2) {
            res.writeHead(503, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ message: 'ServiceUnavailable' }));
            return;
          }
          // Page 4 (index 3): hard TCP socket reset mid-stream!
          if (pageIdx === 3) {
            req.socket.destroy();
            return;
          }
        }

        const pageData = pages[pageIdx];
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            IsTruncated: Boolean(pageData.nextMarker),
            ...(pageData.nextMarker ? { Marker: pageData.nextMarker } : {}),
            RoleDetailList: pageData.roles,
            Policies: [],
          })
        );
      })
    );

    const transport = new CollectorTransport({
      baseUrlOverrides: {
        'https://iam.amazonaws.com': origin,
        'https://organizations.us-east-1.amazonaws.com': origin,
        'https://eks.us-east-1.amazonaws.com': origin,
        'https://s3.amazonaws.com': origin,
        'https://sso.us-east-1.amazonaws.com': origin,
      },
      maxRetries: 3,
      baseBackoffMs: 5,
      maxBackoffMs: 25,
      timeoutMs: 3_000,
    });

    const chaosRes = await collectAwsAccount(
      transport,
      { accountId: '222233334444', region: 'us-east-1' },
      { credentials: TEST_AWS_CREDS, includeIdentityCenter: false }
    );

    // Exact retry accounting: 1 (429 on page 2) + 1 (503 on page 3) + 1 (TCP reset on page 4) = 3
    expect(chaosRes.retries).toBe(3);
    expect(pageAttempts.get(0)).toBe(1);
    expect(pageAttempts.get(1)).toBe(2);
    expect(pageAttempts.get(2)).toBe(2);
    expect(pageAttempts.get(3)).toBe(2);
    expect(pageAttempts.get(4)).toBe(1);

    const iamFileChaos = chaosRes.inputs.find((i) => i.filename === 'aws-iam-222233334444.json')!;
    const parsedChaos = JSON.parse(iamFileChaos.content) as {
      RoleDetailList: Array<{ RoleName: string }>;
    };
    const roleNames = parsedChaos.RoleDetailList.map((r) => r.RoleName);
    expect(roleNames).toHaveLength(20);
    expect(roleNames).toEqual(
      Array.from({ length: 20 }, (_, i) => `chaos-paginated-role-${String(i + 1).padStart(2, '0')}`)
    );

    // Deterministic output check: clean run without chaos must produce byte-for-byte identical JSON
    chaosEnabled = false;
    const cleanRes = await collectAwsAccount(
      transport,
      { accountId: '222233334444', region: 'us-east-1' },
      { credentials: TEST_AWS_CREDS, includeIdentityCenter: false }
    );
    expect(cleanRes.retries).toBe(0);
    const iamFileClean = cleanRes.inputs.find((i) => i.filename === 'aws-iam-222233334444.json')!;
    expect(iamFileChaos.content).toBe(iamFileClean.content);

    // Strict payload validation checks against real HTTP server (HTML login wall & truncated JSON)
    await expect(
      transport.request({
        provider: 'aws',
        targetId: '222233334444',
        endpointKey: 'html-wall-check',
        url: `${origin}/html-wall`,
        maxRetries: 0,
      })
    ).rejects.toMatchObject({ name: 'CollectorTransportError', code: 'UNEXPECTED_HTML' });

    await expect(
      transport.request({
        provider: 'aws',
        targetId: '222233334444',
        endpointKey: 'corrupt-json-check',
        url: `${origin}/corrupt-json`,
        maxRetries: 0,
      })
    ).rejects.toMatchObject({ name: 'CollectorTransportError', code: 'INVALID_JSON' });
  });

  it('Test 3 — isolates 15% failing accounts in a 100-account real HTTP fan-out with bounded concurrency, LKG checksum preservation, 0 unhandled rejections, and circuit breaker', async () => {
    const accountIds = Array.from({ length: 100 }, (_, i) => String(100000000001 + i));
    const accessDeniedSet = new Set(accountIds.slice(0, 5)); // 1..5 -> 403 AccessDenied
    const gatewayTimeoutSet = new Set(accountIds.slice(5, 8)); // 6..8 -> 504 Gateway Timeout
    const hangTimeoutSet = new Set(accountIds.slice(8, 10)); // 9..10 -> hanging socket timeout
    const corruptJsonSet = new Set(accountIds.slice(10, 15)); // 11..15 -> truncated corrupt JSON `{ "Roles": [`

    let chaosMode = false;
    let inFlight = 0;
    let maxInFlight = 0;
    const perAccountHits = new Map<string, number>();

    const { origin } = await listenLocal(
      http.createServer(async (req, res) => {
        const urlPath = (req.url ?? '/').split('?')[0];
        const parts = urlPath.split('/').filter(Boolean); // [provider, targetId, endpointKey]
        const targetId = parts[1] ?? '';
        const endpointKey = parts[2] ?? '';

        // Drain body cleanly
        await readRequestBody(req);

        // Non-IAM endpoints are optional; return 404 immediately so concurrency focuses on IAM fan-out
        if (endpointKey !== 'iam-auth-details') {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ message: 'NotFound' }));
          return;
        }

        perAccountHits.set(targetId, (perAccountHits.get(targetId) ?? 0) + 1);
        inFlight++;
        if (inFlight > maxInFlight) maxInFlight = inFlight;

        let decremented = false;
        const release = () => {
          if (!decremented) {
            decremented = true;
            inFlight = Math.max(0, inFlight - 1);
          }
        };
        res.once('close', release);
        res.once('finish', release);

        if (chaosMode) {
          if (accessDeniedSet.has(targetId)) {
            res.writeHead(403, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ Error: { Code: 'AccessDenied', Message: 'Not authorized' } }));
            return;
          }
          if (gatewayTimeoutSet.has(targetId)) {
            res.writeHead(504, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ message: 'Gateway Timeout' }));
            return;
          }
          if (hangTimeoutSet.has(targetId)) {
            // Intentionally never respond so per-request/per-account timeout isolation fires cleanly
            return;
          }
          if (corruptJsonSet.has(targetId)) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end('{ "Roles": [');
            return;
          }
        }

        // Tiny async stagger so concurrent workers overlap and prove bounded concurrency <= 8
        await new Promise((resolve) => setTimeout(resolve, 4));
        if (res.writableEnded || req.socket.destroyed) return;

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            IsTruncated: false,
            RoleDetailList: [
              {
                RoleName: `prod-workload-role-${targetId}`,
                Arn: `arn:aws:iam::${targetId}:role/prod-workload-role-${targetId}`,
                AssumeRolePolicyDocument: {
                  Version: '2012-10-17',
                  Statement: [{ Effect: 'Allow', Principal: { Service: 'eks.amazonaws.com' }, Action: 'sts:AssumeRole' }],
                },
                RolePolicyList: [],
                AttachedManagedPolicies: [],
              },
            ],
            Policies: [],
          })
        );
      })
    );

    const cacheDir = makeTempDir('fanout-100-lkg');
    const endpointOverride = (_url: string, meta: { provider: string; targetId: string; endpointKey: string }) =>
      `${origin}/${meta.provider}/${meta.targetId}/${meta.endpointKey}`;
    const accounts = accountIds.map((accountId) => ({ accountId, region: 'us-east-1' }));

    const unhandledRejections: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandledRejections.push(reason);
    };
    process.on('unhandledRejection', onUnhandled);

    try {
      // Epoch 1: All 100 accounts healthy -> populates SHA-256 verified LKG cache on disk
      const epoch1 = await runMultiCloudCollection({
        providers: ['aws'],
        concurrency: 8,
        accountTimeoutMs: 2_000,
        cacheDir,
        aws: {
          accounts,
          credentials: TEST_AWS_CREDS,
          includeIdentityCenter: false,
        },
        transportOptions: {
          endpointOverride,
          maxRetries: 1,
          baseBackoffMs: 5,
          timeoutMs: 1_000,
        },
      });

      expect(epoch1.report.accountsOk).toBe(100);
      expect(epoch1.report.accountsDegradedCached).toBe(0);
      expect(epoch1.report.accountsFailed).toBe(0);
      expect(epoch1.inputs).toHaveLength(100);
      expect(maxInFlight).toBeLessThanOrEqual(8);
      expect(maxInFlight).toBeGreaterThanOrEqual(2);

      // Snapshot raw LKG cache files for the 5 accounts about to emit corrupt JSON
      const preChaosCacheSnapshot = new Map<string, string>();
      for (const accId of corruptJsonSet) {
        const shardPath = resolveLkgShardPath(cacheDir, 'aws', accId);
        const raw = fs.readFileSync(shardPath, 'utf8');
        const parsed = JSON.parse(raw) as { schemaVersion?: number; sha256?: string };
        expect(parsed.schemaVersion).toBe(2);
        expect(parsed.sha256).toMatch(/^[0-9a-f]{64}$/);
        preChaosCacheSnapshot.set(accId, raw);
      }

      // Epoch 2: Inject 15% chaos (5x 403, 3x 504, 2x hanging timeout, 5x truncated corrupt JSON)
      chaosMode = true;
      maxInFlight = 0;
      const sharedBreaker = new AccountCircuitBreaker({ failureThreshold: 2, cooldownMs: 60_000 });

      const epoch2 = await runMultiCloudCollection({
        providers: ['aws'],
        concurrency: 8,
        accountTimeoutMs: 350,
        circuitBreaker: sharedBreaker,
        cacheDir,
        aws: {
          accounts,
          credentials: TEST_AWS_CREDS,
          includeIdentityCenter: false,
        },
        transportOptions: {
          endpointOverride,
          maxRetries: 1,
          baseBackoffMs: 5,
          timeoutMs: 120,
        },
      });

      expect(maxInFlight).toBeLessThanOrEqual(8);
      expect(epoch2.report.accountsOk).toBe(85);
      expect(epoch2.report.accountsDegradedCached).toBe(15);
      expect(epoch2.report.accountsFailed).toBe(0);
      expect(epoch2.inputs).toHaveLength(100);

      // Every single one of the 100 accounts' roles must be intact in the final snapshot!
      const emittedRoleNames = new Set<string>();
      for (const inp of epoch2.inputs) {
        const doc = JSON.parse(inp.content) as { RoleDetailList: Array<{ RoleName: string }> };
        for (const r of doc.RoleDetailList) emittedRoleNames.add(r.RoleName);
      }
      expect(emittedRoleNames.size).toBe(100);
      for (const accId of accountIds) {
        expect(emittedRoleNames.has(`prod-workload-role-${accId}`)).toBe(true);
      }

      // Prove corrupt JSON NEVER overwrote valid LKG cache on disk!
      for (const accId of corruptJsonSet) {
        const shardPath = resolveLkgShardPath(cacheDir, 'aws', accId);
        const postRaw = fs.readFileSync(shardPath, 'utf8');
        expect(postRaw).toBe(preChaosCacheSnapshot.get(accId));
        expect(postRaw).not.toContain('{ "Roles": [');
        const verified = readLkgShardCache(cacheDir, 'aws', accId);
        expect(verified).not.toBeNull();
      }

      // Epoch 3 (2nd consecutive failure trips per-account circuit breaker open) + Epoch 4 (0 network hits on tripped account!)
      const failingSample = accountIds[0]; // 403 account
      const epoch3 = await runMultiCloudCollection({
        providers: ['aws'],
        concurrency: 4,
        accountTimeoutMs: 350,
        circuitBreaker: sharedBreaker,
        cacheDir,
        aws: {
          accounts: [{ accountId: failingSample, region: 'us-east-1' }],
          credentials: TEST_AWS_CREDS,
          includeIdentityCenter: false,
        },
        transportOptions: {
          endpointOverride,
          maxRetries: 0,
          timeoutMs: 120,
        },
      });
      expect(epoch3.report.accountsDegradedCached).toBe(1);
      expect(sharedBreaker.getState(`aws:${failingSample}`).state).toBe('open');

      const hitsBeforeOpenRun = perAccountHits.get(failingSample) ?? 0;
      const epoch4 = await runMultiCloudCollection({
        providers: ['aws'],
        concurrency: 4,
        accountTimeoutMs: 350,
        circuitBreaker: sharedBreaker,
        cacheDir,
        aws: {
          accounts: [{ accountId: failingSample, region: 'us-east-1' }],
          credentials: TEST_AWS_CREDS,
          includeIdentityCenter: false,
        },
        transportOptions: {
          endpointOverride,
          maxRetries: 0,
          timeoutMs: 120,
        },
      });
      expect(epoch4.report.accountsDegradedCached).toBe(1);
      expect(epoch4.report.statuses[0].error).toContain('Circuit breaker open');
      // Circuit open -> ZERO live network calls made for the tripped account!
      expect(perAccountHits.get(failingSample)).toBe(hitsBeforeOpenRun);

      // LKG SHA-256 tamper-resistance guard: corrupting cached data on disk must be rejected
      const tamperPath = resolveLkgShardPath(cacheDir, 'aws', failingSample);
      const tampered = fs.readFileSync(tamperPath, 'utf8').replace('prod-workload-role-', 'tampered-role-');
      fs.writeFileSync(tamperPath, tampered, 'utf8');
      expect(readLkgShardCache(cacheDir, 'aws', failingSample)).toBeNull();

      // Give event loop a tick to verify zero late unhandled rejections from timed-out sockets
      await new Promise((resolve) => setTimeout(resolve, 50));
      expect(unhandledRejections).toHaveLength(0);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });

  it('Test 4 — collects AWS IAM Identity Center (AWSReservedSSO_*) permission sets over real HTTP, replays offline with 0 network calls, and skips gracefully when absent', async () => {
    const instanceArn = 'arn:aws:sso:::instance/ssoins-7223abc12345def0';
    const psAdminArn = 'arn:aws:sso:::permissionSet/ssoins-7223abc12345def0/ps-admin001';
    const psOpsArn = 'arn:aws:sso:::permissionSet/ssoins-7223abc12345def0/ps-ops002';

    const { origin } = await listenLocal(
      http.createServer(async (req, res) => {
        const body = await readRequestBody(req);
        const amzTarget = String(req.headers['x-amz-target'] ?? '');

        // IAM GetAccountAuthorizationDetails
        if (body.includes('Action=GetAccountAuthorizationDetails')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              IsTruncated: false,
              RoleDetailList: [
                {
                  RoleName: 'AWSReservedSSO_PlatformAdmin_9f8e7d6c5b4a3210',
                  Arn: 'arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_PlatformAdmin_9f8e7d6c5b4a3210',
                  AssumeRolePolicyDocument: {
                    Version: '2012-10-17',
                    Statement: [{ Effect: 'Allow', Principal: { Federated: 'arn:aws:iam::111122223333:saml-provider/AWSSSO' }, Action: 'sts:AssumeRoleWithSAML' }],
                  },
                  RolePolicyList: [],
                  AttachedManagedPolicies: [
                    { PolicyName: 'AdministratorAccess', PolicyArn: 'arn:aws:iam::aws:policy/AdministratorAccess' },
                  ],
                },
              ],
              Policies: [],
            })
          );
          return;
        }

        // AWS IAM Identity Center (sso-admin JSON-RPC 1.1)
        if (amzTarget.startsWith('SWBExternalService.')) {
          const action = amzTarget.slice('SWBExternalService.'.length);
          const payload = body ? (JSON.parse(body) as Record<string, unknown>) : {};
          res.writeHead(200, { 'Content-Type': 'application/x-amz-json-1.1' });

          if (action === 'ListInstances') {
            res.end(
              JSON.stringify({
                Instances: [
                  {
                    InstanceArn: instanceArn,
                    IdentityStoreId: 'd-9067123456',
                    Name: 'acme-enterprise-sso',
                  },
                ],
              })
            );
            return;
          }
          if (action === 'ListPermissionSets') {
            // Paginated across 2 pages!
            if (!payload.NextToken) {
              res.end(JSON.stringify({ PermissionSets: [psAdminArn], NextToken: 'sso-ps-page2' }));
            } else {
              res.end(JSON.stringify({ PermissionSets: [psOpsArn] }));
            }
            return;
          }
          if (action === 'DescribePermissionSet') {
            if (payload.PermissionSetArn === psAdminArn) {
              res.end(
                JSON.stringify({
                  PermissionSet: {
                    Name: 'PlatformAdmin',
                    PermissionSetArn: psAdminArn,
                    SessionDuration: 'PT4H',
                  },
                })
              );
            } else {
              res.end(
                JSON.stringify({
                  PermissionSet: {
                    Name: 'ReadOnlyOps',
                    PermissionSetArn: psOpsArn,
                    SessionDuration: 'PT8H',
                  },
                })
              );
            }
            return;
          }
          if (action === 'ListManagedPoliciesInPermissionSet') {
            if (payload.PermissionSetArn === psAdminArn) {
              res.end(
                JSON.stringify({
                  AttachedManagedPolicies: [
                    { Name: 'AdministratorAccess', Arn: 'arn:aws:iam::aws:policy/AdministratorAccess' },
                  ],
                })
              );
            } else {
              res.end(
                JSON.stringify({
                  AttachedManagedPolicies: [
                    { Name: 'ReadOnlyAccess', Arn: 'arn:aws:iam::aws:policy/ReadOnlyAccess' },
                  ],
                })
              );
            }
            return;
          }
          if (action === 'GetInlinePolicyForPermissionSet') {
            if (payload.PermissionSetArn === psOpsArn) {
              res.end(
                JSON.stringify({
                  InlinePolicy: JSON.stringify({
                    Version: '2012-10-17',
                    Statement: [
                      {
                        Effect: 'Allow',
                        Action: ['eks:DescribeCluster', 's3:GetObject'],
                        Resource: '*',
                      },
                    ],
                  }),
                })
              );
            } else {
              res.end(JSON.stringify({ InlinePolicy: '' }));
            }
            return;
          }
          if (action === 'ListAccountAssignments') {
            if (payload.PermissionSetArn === psAdminArn) {
              res.end(
                JSON.stringify({
                  AccountAssignments: [
                    {
                      AccountId: '111122223333',
                      PermissionSetArn: psAdminArn,
                      PrincipalType: 'GROUP',
                      PrincipalId: '9067123456-grp-platform-admins',
                      PrincipalDisplayName: 'PlatformAdmins',
                    },
                  ],
                })
              );
            } else {
              res.end(
                JSON.stringify({
                  AccountAssignments: [
                    {
                      AccountId: '111122223333',
                      PermissionSetArn: psOpsArn,
                      PrincipalType: 'USER',
                      PrincipalId: '9067123456-usr-bob',
                      PrincipalDisplayName: 'bob@acme.io',
                    },
                  ],
                })
              );
            }
            return;
          }
        }

        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ message: 'NotFound' }));
      })
    );

    const recordDir = makeTempDir('aws-sso-record');
    const baseUrlOverrides = {
      'https://iam.amazonaws.com': origin,
      'https://organizations.us-east-1.amazonaws.com': origin,
      'https://eks.us-east-1.amazonaws.com': origin,
      'https://s3.amazonaws.com': origin,
      'https://sso.us-east-1.amazonaws.com': origin,
    };

    // 4a. Live collection against real local HTTP server + recording fixtures
    const liveTransport = new CollectorTransport({
      recordDir,
      baseUrlOverrides,
      maxRetries: 1,
      timeoutMs: 3_000,
    });
    const liveRes = await collectAwsAccount(
      liveTransport,
      { accountId: '111122223333', region: 'us-east-1' },
      { credentials: TEST_AWS_CREDS }
    );
    expect(liveTransport.networkCallCount).toBeGreaterThan(5);

    const ssoInput = liveRes.inputs.find((i) => i.filename === 'aws-sso-permission-sets.json');
    expect(ssoInput).toBeDefined();
    const ssoDoc = JSON.parse(ssoInput!.content) as {
      kind: string;
      accountId: string;
      permissionSets: Array<{
        permissionSetName: string;
        principalType: string;
        principalIdOrName: string;
        reservedRolePrefix: string;
        roleArnPattern: string;
        managedPolicyArns: string[];
        inlinePolicyStatements: Array<{ effect: string; actions: string[] }>;
      }>;
      awsSsoPermissionSets: unknown[];
    };

    expect(ssoDoc.kind).toBe('AWSIdentityCenterPermissionSets');
    expect(ssoDoc.accountId).toBe('111122223333');
    expect(ssoDoc.permissionSets).toHaveLength(2);
    expect(ssoDoc.awsSsoPermissionSets).toHaveLength(2);

    const adminBinding = ssoDoc.permissionSets.find((p) => p.permissionSetName === 'PlatformAdmin')!;
    expect(adminBinding.principalType).toBe('GROUP');
    expect(adminBinding.principalIdOrName).toBe('PlatformAdmins');
    expect(adminBinding.reservedRolePrefix).toBe('AWSReservedSSO_PlatformAdmin_');
    expect(adminBinding.roleArnPattern).toContain('AWSReservedSSO_PlatformAdmin_*');
    expect(adminBinding.managedPolicyArns).toContain('arn:aws:iam::aws:policy/AdministratorAccess');

    const opsBinding = ssoDoc.permissionSets.find((p) => p.permissionSetName === 'ReadOnlyOps')!;
    expect(opsBinding.principalType).toBe('USER');
    expect(opsBinding.principalIdOrName).toBe('bob@acme.io');
    expect(opsBinding.inlinePolicyStatements).toHaveLength(1);
    expect(opsBinding.inlinePolicyStatements[0].actions).toEqual(['eks:DescribeCluster', 's3:GetObject']);

    // 4b. Offline deterministic replay from recorded fixtures with 0 network calls!
    const replayTransport = new CollectorTransport({
      replayDir: recordDir,
      fetchFn: async () => {
        throw new Error('Offline replay must never perform network calls');
      },
    });
    const replayRes = await collectAwsAccount(
      replayTransport,
      { accountId: '111122223333', region: 'us-east-1' },
      { credentials: TEST_AWS_CREDS }
    );
    expect(replayTransport.networkCallCount).toBe(0);
    const replaySsoInput = replayRes.inputs.find((i) => i.filename === 'aws-sso-permission-sets.json');
    expect(replaySsoInput).toBeDefined();
    expect(replaySsoInput!.content).toBe(ssoInput!.content);

    // 4c. Graceful optionality: account without Identity Center (403/404 on sso-admin) succeeds cleanly
    const { origin: noSsoOrigin } = await listenLocal(
      http.createServer(async (req, res) => {
        const body = await readRequestBody(req);
        if (body.includes('Action=GetAccountAuthorizationDetails')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ IsTruncated: false, RoleDetailList: [], Policies: [] }));
          return;
        }
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ __type: 'AccessDeniedException', message: 'SSO not enabled' }));
      })
    );
    const noSsoTransport = new CollectorTransport({
      baseUrlOverrides: {
        'https://iam.amazonaws.com': noSsoOrigin,
        'https://organizations.us-east-1.amazonaws.com': noSsoOrigin,
        'https://eks.us-east-1.amazonaws.com': noSsoOrigin,
        'https://s3.amazonaws.com': noSsoOrigin,
        'https://sso.us-east-1.amazonaws.com': noSsoOrigin,
      },
      maxRetries: 0,
      timeoutMs: 3_000,
    });
    const noSsoRes = await collectAwsAccount(
      noSsoTransport,
      { accountId: '555566667777', region: 'us-east-1' },
      { credentials: TEST_AWS_CREDS }
    );
    expect(noSsoRes.inputs.some((i) => i.filename === 'aws-sso-permission-sets.json')).toBe(false);
    expect(noSsoRes.inputs.some((i) => i.filename === 'aws-iam-555566667777.json')).toBe(true);
  });
});
