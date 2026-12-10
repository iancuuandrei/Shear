#!/usr/bin/env node
// Offline once the prebuilt project and Kubernetes envtest binaries are present.
// Usage: node scripts/check-rbac-kubernetes.mjs /path/to/controller-tools/envtest
// The v1.32.0 Linux/amd64 upstream archive used for this check is documented
// in docs/rbac-kubernetes-oracle.md. No kubeconfig or existing cluster is used.
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { parseAllDocuments } from 'yaml';
import {
  runRbacRepair,
  runRbacRepairFromStrings,
  verifyRbacRepair,
  verifyRbacRepairFromStrings,
} from '../packages/cli/dist/rbacRepair.js';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
if (process.argv.length !== 3) throw new Error('Provide the directory of the local envtest kube-apiserver and etcd binaries');
const bin = path.resolve(process.argv[2]);
const version = (exe, args) => execFileSync(path.join(bin, exe), args, { encoding: 'utf8' }).trim().split('\n')[0];
const versions = { apiserver: version('kube-apiserver', ['--version']), etcd: version('etcd', ['--version']) };
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'shear-isolated-apiserver-'));
const children = [];
const log = fs.openSync(path.join(tmp, 'process.log'), 'w');
const listen = '127.0.0.1';
const RBAC_KINDS = new Set(['Role', 'RoleBinding', 'ClusterRole', 'ClusterRoleBinding']);
let agent;

async function freePort() {
  const sock = net.createServer();
  await new Promise((resolve, reject) => sock.once('error', reject).listen(0, listen, resolve));
  const port = sock.address().port;
  await new Promise((resolve) => sock.close(resolve));
  return port;
}
function launch(exe, args) {
  const child = spawn(path.join(bin, exe), args, { cwd: tmp, stdio: ['ignore', log, log] });
  children.push(child);
}
async function eventually(fn, ms) {
  const end = Date.now() + ms;
  let error;
  do {
    if (children.some((c) => c.exitCode !== null || c.signalCode !== null)) throw new Error('Local control plane stopped');
    try {
      return await fn();
    } catch (e) {
      error = e;
    }
    await delay(75);
  } while (Date.now() < end);
  throw error;
}

try {
  const ports = new Set();
  while (ports.size < 3) ports.add(await freePort());
  const [apiPort, clientPort, peerPort] = ports;
  const localUrl = (port) => 'http://' + listen + ':' + port;
  const token = randomBytes(32).toString('hex');
  fs.writeFileSync(path.join(tmp, 'tokens.csv'), token + ',shear-oracle,1,"system:masters"\n', { mode: 0o600 });
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-days',
      '1',
      '-subj',
      '/CN=localhost',
      '-addext',
      'subjectAltName=IP:' + listen,
      '-keyout',
      'tls.key',
      '-out',
      'tls.crt',
    ],
    { cwd: tmp, stdio: 'ignore' }
  );
  const ca = fs.readFileSync(path.join(tmp, 'tls.crt'));
  agent = new https.Agent({ keepAlive: true, ca });
  function api(method, url, object) {
    return new Promise((resolve, reject) => {
      const body = object ? JSON.stringify(object) : '';
      const req = https.request(
        {
          hostname: listen,
          port: apiPort,
          path: url,
          agent,
          method,
          timeout: 2500,
          headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
        },
        (res) => {
          let raw = '';
          res.setEncoding('utf8');
          res.on('data', (d) => (raw += d));
          res.on('end', () =>
            res.statusCode >= 200 && res.statusCode < 300
              ? resolve(raw)
              : reject(new Error(method + ' ' + url + ' returned ' + res.statusCode + ' ' + raw.slice(0, 400)))
          );
        }
      );
      req.on('error', reject).on('timeout', () => req.destroy(new Error('API timeout'))).end(body);
    });
  }
  launch('etcd', [
    '--name=oracle',
    '--data-dir=etcd',
    '--listen-client-urls=' + localUrl(clientPort),
    '--advertise-client-urls=' + localUrl(clientPort),
    '--listen-peer-urls=' + localUrl(peerPort),
    '--initial-advertise-peer-urls=' + localUrl(peerPort),
    '--initial-cluster=oracle=' + localUrl(peerPort),
  ]);
  launch('kube-apiserver', [
    '--bind-address=' + listen,
    '--advertise-address=' + listen,
    '--secure-port=' + apiPort,
    '--etcd-servers=' + localUrl(clientPort),
    '--authorization-mode=RBAC',
    '--anonymous-auth=false',
    '--token-auth-file=tokens.csv',
    '--tls-cert-file=tls.crt',
    '--tls-private-key-file=tls.key',
    '--cert-dir=.',
    '--service-account-key-file=tls.key',
    '--service-account-signing-key-file=tls.key',
    '--service-account-issuer=https://kubernetes.default.svc',
    '--service-cluster-ip-range=10.231.0.0/24',
    '--endpoint-reconciler-type=none',
  ]);
  await eventually(() => api('GET', '/readyz'), 30000);
  for (const name of ['payments', 'operations']) {
    await api('POST', '/api/v1/namespaces', { apiVersion: 'v1', kind: 'Namespace', metadata: { name } });
  }

  function sarIdentity(q) {
    if (q.subject) {
      if (q.subject.kind === 'ServiceAccount') {
        return {
          user: 'system:serviceaccount:' + q.subject.namespace + ':' + q.subject.name,
          groups: ['system:authenticated', 'system:serviceaccounts', 'system:serviceaccounts:' + q.subject.namespace],
        };
      }
      if (q.subject.kind === 'User') {
        return {
          user: q.subject.name,
          groups: q.subject.name === 'system:anonymous' ? ['system:unauthenticated'] : ['system:authenticated'],
        };
      }
      return { user: '', groups: [q.subject.name] };
    }
    return {
      user: 'system:serviceaccount:' + q.serviceAccount.namespace + ':' + q.serviceAccount.name,
      groups: ['system:authenticated', 'system:serviceaccounts', 'system:serviceaccounts:' + q.serviceAccount.namespace],
    };
  }

  async function allowed(q) {
    const id = sarIdentity(q);
    const sarSpec = q.nonResourceURL
      ? { ...id, nonResourceAttributes: { path: q.nonResourceURL, verb: q.verb } }
      : (() => {
          const slash = q.resource.indexOf('/');
          const resource = slash >= 0 ? q.resource.slice(0, slash) : q.resource;
          const subresource = slash >= 0 ? q.resource.slice(slash + 1) : undefined;
          return {
            ...id,
            resourceAttributes: {
              ...(q.namespace ? { namespace: q.namespace } : {}),
              verb: q.verb,
              group: q.apiGroup,
              resource,
              ...(subresource ? { subresource } : {}),
              ...(q.name ? { name: q.name } : {}),
            },
          };
        })();
    const res = JSON.parse(
      await api('POST', '/apis/authorization.k8s.io/v1/subjectaccessreviews', {
        apiVersion: 'authorization.k8s.io/v1',
        kind: 'SubjectAccessReview',
        spec: sarSpec,
      })
    );
    if (res.status.evaluationError) throw new Error(res.status.evaluationError);
    return res.status.allowed;
  }

  function rbacEndpoint(object) {
    const plural = object.kind.toLowerCase() + 's';
    if (object.kind === 'ClusterRole' || object.kind === 'ClusterRoleBinding') {
      return '/apis/rbac.authorization.k8s.io/v1/' + plural;
    }
    return '/apis/rbac.authorization.k8s.io/v1/namespaces/' + object.metadata.namespace + '/' + plural;
  }

  const appliedObjects = new Map();
  async function syncRbacManifest(yamlSource) {
    const desired = new Map();
    for (const doc of parseAllDocuments(yamlSource)) {
      const obj = doc.toJS();
      if (!obj || !RBAC_KINDS.has(obj.kind)) continue;
      const base = rbacEndpoint(obj);
      const itemUrl = base + '/' + encodeURIComponent(obj.metadata.name);
      desired.set(itemUrl, { base, obj });
    }
    // Delete previously applied RBAC objects absent from the new stage.
    for (const itemUrl of [...appliedObjects.keys()]) {
      if (!desired.has(itemUrl)) {
        await api('DELETE', itemUrl);
        appliedObjects.delete(itemUrl);
      }
    }
    // Create or update desired RBAC objects.
    for (const [itemUrl, { base, obj }] of desired.entries()) {
      if (!appliedObjects.has(itemUrl)) {
        await api('POST', base, obj);
        appliedObjects.set(itemUrl, obj.kind);
      } else {
        const current = JSON.parse(await api('GET', itemUrl));
        const next = { ...obj, metadata: { ...obj.metadata, resourceVersion: current.metadata.resourceVersion } };
        await api('PUT', itemUrl, next);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Part 1: Original 7 stages (scope: supplied-namespaced-rbac, 1,008 queries)
  // -------------------------------------------------------------------------
  const source = path.join(root, 'examples/rbac-repair/access.yaml');
  const contract = path.join(root, 'examples/rbac-repair/contract.json');
  const receipt = runRbacRepair(source, contract);
  assert.equal(verifyRbacRepair(source, contract, receipt).valid, true);
  assert.deepEqual(receipt.plan.selectedCutIds, ['remove-update-grant']);
  const post = path.join(tmp, 'patched.yaml');
  fs.writeFileSync(post, receipt.patchedSource);
  const spec = JSON.parse(fs.readFileSync(contract, 'utf8'));
  const probeContract = path.join(tmp, 'query.json');
  const queries = [];
  for (const serviceAccount of [
    { name: 'release-bot', namespace: 'operations' },
    { name: 'release-bot', namespace: 'payments' },
    { name: 'other', namespace: 'operations' },
  ])
    for (const namespace of ['payments', 'operations'])
      for (const verb of ['get', 'update', 'patch', 'delete'])
        for (const [apiGroup, resource] of [
          ['', 'configmaps'],
          ['', 'secrets'],
          ['apps', 'deployments'],
        ])
          for (const name of ['release-info', 'other'])
            queries.push({ serviceAccount, namespace, verb, apiGroup, resource, name });

  const stages = [
    [source, 'before'],
    [post, 'after'],
  ];
  const variants = [
    ['wildcard-verbs', [{ apiGroups: [''], resources: ['configmaps'], verbs: ['*'], resourceNames: ['release-info'] }]],
    ['wildcard-groups-resources', [{ apiGroups: ['*'], resources: ['*'], verbs: ['get', 'patch'], resourceNames: [] }]],
    [
      'additive-overlap',
      [
        { apiGroups: [''], resources: ['configmaps', 'secrets'], verbs: ['get', 'update'] },
        { apiGroups: ['*'], resources: ['configmaps', 'deployments'], verbs: ['update', 'delete'], resourceNames: ['other'] },
      ],
    ],
  ];
  const afterDocs = parseAllDocuments(receipt.patchedSource).map((doc) => doc.toJS());
  for (const [label, rules] of variants) {
    const file = path.join(tmp, label + '.yaml');
    fs.writeFileSync(
      file,
      afterDocs.map((doc) => JSON.stringify(doc.kind === 'Role' ? { ...doc, rules } : doc)).join('\n---\n')
    );
    stages.push([file, label]);
  }
  const [sharedRole, sharedBinding] = parseAllDocuments(fs.readFileSync(source, 'utf8')).map((doc) => doc.toJS());
  const readRole = { ...sharedRole, metadata: { ...sharedRole.metadata, name: 'read-only' }, rules: [sharedRole.rules[0]] };
  const readBinding = {
    ...sharedBinding,
    metadata: { ...sharedBinding.metadata, name: 'independent-read' },
    roleRef: { ...sharedBinding.roleRef, name: 'read-only' },
  };
  sharedBinding.subjects = [...sharedBinding.subjects, { ...sharedBinding.subjects[0], name: 'other' }];
  const sharedSource = path.join(tmp, 'shared.yaml');
  const sharedPost = path.join(tmp, 'shared-patched.yaml');
  const sharedContract = path.join(tmp, 'preserve.json');
  fs.writeFileSync(sharedSource, [sharedRole, sharedBinding, readRole, readBinding].map((d) => JSON.stringify(d)).join('\n---\n'));
  const preserve = {
    ...spec,
    required: [],
    preserveOtherSupportedAccess: true,
    edits: spec.edits.map((e) => ({ ...e, cost: e.op === 'remove-binding-subject' ? 7 : 1 })),
  };
  fs.writeFileSync(sharedContract, JSON.stringify(preserve));
  const relational = runRbacRepair(sharedSource, sharedContract);
  assert.equal(verifyRbacRepair(sharedSource, sharedContract, relational).valid, true);
  assert.equal(relational.plan.cost, 7);
  assert.deepEqual(relational.plan.selectedCutIds, ['unbind-release-bot']);
  fs.writeFileSync(sharedPost, relational.patchedSource);
  stages.push([sharedSource, 'relational-before'], [sharedPost, 'relational-after']);

  const liveBefore = new Map();
  const result = [];
  for (const [file, stage] of stages) {
    await syncRbacManifest(fs.readFileSync(file, 'utf8'));
    const canUpdate = ['before', 'wildcard-verbs', 'additive-overlap', 'relational-before'].includes(stage);
    await eventually(async () => assert.equal(await allowed(spec.forbidden[0]), canUpdate), 5000);
    let permitted = 0;
    for (const q of queries) {
      fs.writeFileSync(probeContract, JSON.stringify({ ...spec, edits: [], forbidden: [q], required: [] }));
      const decision = runRbacRepair(file, probeContract).plan.status;
      assert.ok(decision === 'optimal' || decision === 'infeasible');
      const reference = await allowed(q);
      assert.equal(decision === 'infeasible', reference, JSON.stringify({ stage, query: q }));
      const requestKey = JSON.stringify(q);
      if (stage === 'relational-before') liveBefore.set(requestKey, reference);
      if (stage === 'relational-after') {
        const target = spec.forbidden[0];
        const removed =
          q.serviceAccount.name === target.serviceAccount.name &&
          q.serviceAccount.namespace === target.serviceAccount.namespace &&
          q.namespace === target.namespace &&
          q.verb === target.verb &&
          q.apiGroup === target.apiGroup &&
          q.resource === target.resource &&
          q.name === target.name;
        assert.equal(reference, removed ? false : liveBefore.get(requestKey), 'Unexpected collateral change: ' + requestKey);
      }
      if (reference) permitted++;
    }
    result.push({ stage, scope: 'supplied-namespaced-rbac', queries: queries.length, allowed: permitted, denied: queries.length - permitted, mismatches: 0 });
  }

  // -------------------------------------------------------------------------
  // Part 2: 4 full-Kubernetes stages (scope: supplied-kubernetes-rbac)
  // Exercises mixed manifests, ClusterRole/ClusterRoleBinding shadowing a Role,
  // RoleBinding -> ClusterRole namespace isolation, subresources (pods/exec,
  // */status), nonResourceURLs, User/Group/SA implicit groups,
  // remove-rule-resource, and data-driven preserveOtherSupportedAccess.
  // -------------------------------------------------------------------------
  const shadowManifest = `# Mixed non-RBAC + Cluster/Namespaced RBAC bundle
apiVersion: v1
kind: ConfigMap
metadata:
  name: release-info
  namespace: payments
data:
  channel: stable
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: platform:shadow-runner
rules:
  - apiGroups: [""]
    resources: [configmaps, secrets]
    verbs: [get, update]
  - apiGroups: [""]
    resources: [pods/exec]
    verbs: [create]
  - apiGroups: ["apps"]
    resources: ["*/status"]
    verbs: [get]
  - nonResourceURLs: ["/metrics", "/livez/*"]
    verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: platform:shadow-runner
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: platform:shadow-runner
subjects:
  - kind: ServiceAccount
    name: release-bot
    namespace: operations
  - kind: User
    name: alice
    apiGroup: rbac.authorization.k8s.io
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: payments:local-secrets
  namespace: payments
rules:
  - apiGroups: [""]
    resources: [secrets]
    verbs: [get, update]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: payments:local-secrets
  namespace: payments
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: payments:local-secrets
subjects:
  - kind: ServiceAccount
    name: release-bot
    namespace: operations
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: payments:tenant-status
  namespace: payments
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: platform:shadow-runner
subjects:
  - kind: Group
    name: system:serviceaccounts:payments
    apiGroup: rbac.authorization.k8s.io
`;

  const shadowContract = JSON.stringify({
    version: 1,
    scope: 'supplied-kubernetes-rbac',
    forbidden: [
      {
        serviceAccount: { namespace: 'operations', name: 'release-bot' },
        namespace: 'payments',
        apiGroup: '',
        resource: 'secrets',
        verb: 'update',
        name: 'db-creds',
      },
    ],
    required: [
      {
        serviceAccount: { namespace: 'operations', name: 'release-bot' },
        namespace: 'payments',
        apiGroup: '',
        resource: 'configmaps',
        verb: 'update',
        name: 'release-info',
      },
      {
        serviceAccount: { namespace: 'operations', name: 'release-bot' },
        namespace: 'payments',
        apiGroup: '',
        resource: 'secrets',
        verb: 'get',
        name: 'db-creds',
      },
      {
        serviceAccount: { namespace: 'operations', name: 'release-bot' },
        namespace: 'payments',
        apiGroup: '',
        resource: 'pods/exec',
        verb: 'create',
        name: 'api-0',
      },
      {
        serviceAccount: { namespace: 'operations', name: 'release-bot' },
        nonResourceURL: '/livez/ping',
        verb: 'get',
      },
      {
        subject: { kind: 'User', name: 'alice' },
        namespace: 'operations',
        apiGroup: 'apps',
        resource: 'deployments/status',
        verb: 'get',
        name: 'web',
      },
    ],
  });

  const shadowRepair = runRbacRepairFromStrings(shadowManifest, shadowContract);
  assert.equal(verifyRbacRepairFromStrings(shadowManifest, shadowContract, shadowRepair).valid, true);
  assert.equal(shadowRepair.plan.status, 'optimal');
  assert.equal(shadowRepair.plan.cost, 2);
  assert.deepEqual(
    shadowRepair.plan.selectedCutIds.map((id) => JSON.parse(id)[0]).sort(),
    ['resource', 'verb']
  );

  const k8sRelManifest = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: platform:shared-leases
rules:
  - apiGroups: ["coordination.k8s.io"]
    resources: [leases]
    verbs: [get, watch]
  - apiGroups: [""]
    resources: [secrets]
    verbs: [update]
    resourceNames: [release-token]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: payments:shared-ops
  namespace: payments
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: platform:shared-leases
subjects:
  - kind: ServiceAccount
    name: release-bot
    namespace: operations
  - kind: ServiceAccount
    name: restore-bot
    namespace: operations
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: payments:bot-leases
  namespace: payments
rules:
  - apiGroups: ["coordination.k8s.io"]
    resources: [leases]
    verbs: [get, watch]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: payments:bot-leases
  namespace: payments
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: payments:bot-leases
subjects:
  - kind: ServiceAccount
    name: release-bot
    namespace: operations
`;

  const k8sRelTarget = {
    serviceAccount: { namespace: 'operations', name: 'release-bot' },
    namespace: 'payments',
    apiGroup: '',
    resource: 'secrets',
    verb: 'update',
    name: 'release-token',
  };
  const k8sRelContract = JSON.stringify({
    version: 1,
    scope: 'supplied-kubernetes-rbac',
    forbidden: [k8sRelTarget],
    required: [],
    preserveOtherSupportedAccess: true,
    editCosts: {
      'remove-rule-verb': 1,
      'remove-rule-resource': 1,
      'remove-role-rule': 2,
      'remove-binding-subject': 7,
    },
  });
  const k8sRelRepair = runRbacRepairFromStrings(k8sRelManifest, k8sRelContract);
  assert.equal(verifyRbacRepairFromStrings(k8sRelManifest, k8sRelContract, k8sRelRepair).valid, true);
  assert.equal(k8sRelRepair.plan.status, 'optimal');
  assert.equal(k8sRelRepair.plan.cost, 7);

  const k8sSubjects = [
    { kind: 'ServiceAccount', namespace: 'operations', name: 'release-bot' },
    { kind: 'ServiceAccount', namespace: 'payments', name: 'worker' },
    { kind: 'ServiceAccount', namespace: 'operations', name: 'restore-bot' },
    { kind: 'User', name: 'alice' },
    { kind: 'Group', name: 'devs' },
  ];
  const k8sQueries = [];
  for (const subject of k8sSubjects) {
    for (const ns of ['payments', 'operations', '']) {
      for (const [apiGroup, resource, verb, objName] of [
        ['', 'configmaps', 'update', 'release-info'],
        ['', 'secrets', 'get', 'db-creds'],
        ['', 'secrets', 'update', 'db-creds'],
        ['', 'secrets', 'update', 'release-token'],
        ['', 'pods', 'create', 'api-0'],
        ['', 'pods/exec', 'create', 'api-0'],
        ['apps', 'deployments/status', 'get', 'web'],
        ['coordination.k8s.io', 'leases', 'watch', ''],
      ]) {
        k8sQueries.push({ subject, namespace: ns, apiGroup, resource, verb, name: objName });
      }
    }
    for (const nonResourceURL of ['/metrics', '/livez/ping', '/debug/pprof']) {
      for (const verb of ['get', 'post']) {
        k8sQueries.push({ subject, nonResourceURL, verb });
      }
    }
  }

  const k8sStages = [
    {
      stage: 'k8s-cluster-shadow-before',
      yaml: shadowManifest,
      sentinel: {
        subject: { kind: 'ServiceAccount', namespace: 'operations', name: 'release-bot' },
        namespace: 'payments',
        apiGroup: '',
        resource: 'secrets',
        verb: 'update',
        name: 'db-creds',
      },
      sentinelAllowed: true,
    },
    {
      stage: 'k8s-cluster-shadow-after',
      yaml: shadowRepair.patchedSource,
      sentinel: {
        subject: { kind: 'ServiceAccount', namespace: 'operations', name: 'release-bot' },
        namespace: 'payments',
        apiGroup: '',
        resource: 'secrets',
        verb: 'update',
        name: 'db-creds',
      },
      sentinelAllowed: false,
    },
    {
      stage: 'k8s-relational-before',
      yaml: k8sRelManifest,
      sentinel: {
        subject: { kind: 'ServiceAccount', namespace: 'operations', name: 'release-bot' },
        namespace: 'payments',
        apiGroup: '',
        resource: 'secrets',
        verb: 'update',
        name: 'release-token',
      },
      sentinelAllowed: true,
    },
    {
      stage: 'k8s-relational-after',
      yaml: k8sRelRepair.patchedSource,
      sentinel: {
        subject: { kind: 'ServiceAccount', namespace: 'operations', name: 'release-bot' },
        namespace: 'payments',
        apiGroup: '',
        resource: 'secrets',
        verb: 'update',
        name: 'release-token',
      },
      sentinelAllowed: false,
    },
  ];

  const k8sRelLiveBefore = new Map();
  for (const { stage, yaml, sentinel, sentinelAllowed } of k8sStages) {
    await syncRbacManifest(yaml);
    await eventually(async () => assert.equal(await allowed(sentinel), sentinelAllowed), 5000);
    let permitted = 0;
    for (const q of k8sQueries) {
      const decision = runRbacRepairFromStrings(
        yaml,
        JSON.stringify({ version: 1, scope: 'supplied-kubernetes-rbac', forbidden: [q], required: [], edits: [] })
      ).plan.status;
      assert.ok(decision === 'optimal' || decision === 'infeasible');
      const reference = await allowed(q);
      assert.equal(decision === 'infeasible', reference, JSON.stringify({ stage, query: q }));
      const rk = JSON.stringify(q);
      if (stage === 'k8s-relational-before') k8sRelLiveBefore.set(rk, reference);
      if (stage === 'k8s-relational-after') {
        const isTarget =
          !q.nonResourceURL &&
          q.subject.kind === 'ServiceAccount' &&
          q.subject.namespace === k8sRelTarget.serviceAccount.namespace &&
          q.subject.name === k8sRelTarget.serviceAccount.name &&
          q.namespace === k8sRelTarget.namespace &&
          q.apiGroup === k8sRelTarget.apiGroup &&
          q.resource === k8sRelTarget.resource &&
          q.verb === k8sRelTarget.verb &&
          q.name === k8sRelTarget.name;
        assert.equal(reference, isTarget ? false : k8sRelLiveBefore.get(rk), 'Unexpected collateral change: ' + rk);
      }
      if (reference) permitted++;
    }
    result.push({
      stage,
      scope: 'supplied-kubernetes-rbac',
      queries: k8sQueries.length,
      allowed: permitted,
      denied: k8sQueries.length - permitted,
      mismatches: 0,
    });
  }

  console.log(
    JSON.stringify(
      {
        versions,
        ...Object.fromEntries(
          ['etcd', 'kube-apiserver'].map((name) => [
            name + 'Sha256',
            createHash('sha256').update(fs.readFileSync(path.join(bin, name))).digest('hex'),
          ])
        ),
        result,
      },
      null,
      2
    )
  );
} catch (error) {
  // Keep only the last log lines, and never emit auth tokens or key material.
  console.error(fs.readFileSync(path.join(tmp, 'process.log'), 'utf8').split('\n').slice(-8).join('\n'));
  throw error;
} finally {
  agent?.destroy();
  const stops = children.map(
    (child) =>
      new Promise((resolve) => {
        if (child.exitCode !== null || child.signalCode !== null) return resolve();
        child.once('exit', resolve);
        child.kill('SIGTERM');
        const timer = setTimeout(() => child.kill('SIGKILL'), 4000);
        timer.unref();
      })
  );
  await Promise.all(stops);
  fs.closeSync(log);
  fs.rmSync(tmp, { recursive: true, force: true });
}
