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
import { runRbacRepair, verifyRbacRepair } from '../packages/cli/dist/rbacRepair.js';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
if (process.argv.length !== 3) throw new Error('Provide the directory of the local envtest kube-apiserver and etcd binaries');
const bin = path.resolve(process.argv[2]);
const version = (exe, args) => execFileSync(path.join(bin,exe),args,{ encoding:'utf8' }).trim().split('\n')[0];
const versions = { apiserver:version('kube-apiserver',['--version']), etcd:version('etcd',['--version']) };
const tmp = fs.mkdtempSync(path.join(os.tmpdir(),'shear-isolated-apiserver-'));
const children = [];
const log = fs.openSync(path.join(tmp,'process.log'),'w');
const listen = '127.0.0.1';
let agent;
async function freePort() {
  const sock = net.createServer();
  await new Promise((resolve,reject) => sock.once('error',reject).listen(0,listen,resolve));
  const port = sock.address().port;
  await new Promise(resolve => sock.close(resolve));
  return port;
}
function launch(exe, args) {
  const child = spawn(path.join(bin,exe),args,{ cwd:tmp,stdio:['ignore',log,log] });
  children.push(child);
}
async function eventually(fn, ms) {
  const end = Date.now()+ms;
  let error;
  do {
    if (children.some(c=>c.exitCode!==null || c.signalCode!==null)) throw new Error('Local control plane stopped');
    try { return await fn(); } catch (e) { error=e; }
    await delay(75);
  } while (Date.now()<end);
  throw error;
}

try {
  const ports = new Set();
  while (ports.size < 3) ports.add(await freePort());
  const [apiPort, clientPort, peerPort] = ports;
  const localUrl = port => 'http://'+listen+':'+port;
  const token = randomBytes(32).toString('hex');
  fs.writeFileSync(path.join(tmp,'tokens.csv'),token+',shear-oracle,1,"system:masters"\n',{mode:0o600});
  execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1',
    '-subj','/CN=localhost','-addext','subjectAltName=IP:'+listen,
    '-keyout','tls.key','-out','tls.crt'],{cwd:tmp,stdio:'ignore'});
  const ca = fs.readFileSync(path.join(tmp,'tls.crt'));
  agent = new https.Agent({ keepAlive:true, ca });
  function api(method, url, object) {
    return new Promise((resolve,reject) => {
      const body = object ? JSON.stringify(object) : '';
      const req = https.request({ hostname:listen, port:apiPort, path:url, agent, method,
        timeout:2500, headers:{ Authorization:'Bearer '+token, 'Content-Type':'application/json' } },res => {
        let raw=''; res.setEncoding('utf8'); res.on('data',d=>raw+=d);
        res.on('end',()=>res.statusCode>=200 && res.statusCode<300 ? resolve(raw) :
          reject(new Error(method+' '+url+' returned '+res.statusCode+' '+raw.slice(0,400))));
      });
      req.on('error',reject).on('timeout',()=>req.destroy(new Error('API timeout'))).end(body);
    });
  }
  launch('etcd',['--name=oracle','--data-dir=etcd',
    '--listen-client-urls='+localUrl(clientPort),'--advertise-client-urls='+localUrl(clientPort),
    '--listen-peer-urls='+localUrl(peerPort),'--initial-advertise-peer-urls='+localUrl(peerPort),
    '--initial-cluster=oracle='+localUrl(peerPort)]);
  launch('kube-apiserver',[
    '--bind-address='+listen,'--advertise-address='+listen,'--secure-port='+apiPort,
    '--etcd-servers='+localUrl(clientPort),'--authorization-mode=RBAC','--anonymous-auth=false',
    '--token-auth-file=tokens.csv','--tls-cert-file=tls.crt','--tls-private-key-file=tls.key','--cert-dir=.',
    '--service-account-key-file=tls.key','--service-account-signing-key-file=tls.key',
    '--service-account-issuer=https://kubernetes.default.svc','--service-cluster-ip-range=10.231.0.0/24',
    '--endpoint-reconciler-type=none',
  ]);
  await eventually(()=>api('GET','/readyz'),30000);
  for (const name of ['payments','operations']) await api('POST','/api/v1/namespaces',{apiVersion:'v1',kind:'Namespace',metadata:{name}});
  const source = path.join(root,'examples/rbac-repair/access.yaml');
  const contract = path.join(root,'examples/rbac-repair/contract.json');
  const receipt = runRbacRepair(source,contract);
  assert.equal(verifyRbacRepair(source,contract,receipt).valid,true);
  assert.deepEqual(receipt.plan.selectedCutIds,['remove-update-grant']);
  const post = path.join(tmp,'patched.yaml');
  fs.writeFileSync(post,receipt.patchedSource);
  const spec = JSON.parse(fs.readFileSync(contract,'utf8'));
  const probeContract = path.join(tmp,'query.json');
  const queries=[];
  for (const serviceAccount of [{name:'release-bot',namespace:'operations'},{name:'release-bot',namespace:'payments'},{name:'other',namespace:'operations'}])
    for (const namespace of ['payments','operations'])
      for (const verb of ['get','update','patch','delete'])
        for (const [apiGroup,resource] of [['','configmaps'],['','secrets'],['apps','deployments']])
          for (const name of ['release-info','other'])
            queries.push({serviceAccount,namespace,verb,apiGroup,resource,name});
  async function allowed(q) {
    const user='system:serviceaccount:'+q.serviceAccount.namespace+':'+q.serviceAccount.name;
    const res = JSON.parse(await api('POST','/apis/authorization.k8s.io/v1/subjectaccessreviews',{
      apiVersion:'authorization.k8s.io/v1',kind:'SubjectAccessReview',spec:{user,groups:[
        'system:authenticated','system:serviceaccounts','system:serviceaccounts:'+q.serviceAccount.namespace],
        resourceAttributes:{namespace:q.namespace,verb:q.verb,group:q.apiGroup,resource:q.resource,name:q.name}},
    }));
    if (res.status.evaluationError) throw new Error(res.status.evaluationError);
    return res.status.allowed;
  }
  // Exercise additional supported policy shapes on the same matrix. Write
  // JSON documents separated by YAML markers so the bytes have no YAML
  // implicit type ambiguity.
  const stages = [[source,'before'],[post,'after']];
  const variants = [
    ['wildcard-verbs', [{ apiGroups:[''], resources:['configmaps'], verbs:['*'], resourceNames:['release-info'] }]],
    ['wildcard-groups-resources', [{ apiGroups:['*'], resources:['*'], verbs:['get','patch'], resourceNames:[] }]],
    ['additive-overlap', [
      { apiGroups:[''], resources:['configmaps','secrets'], verbs:['get','update'] },
      { apiGroups:['*'], resources:['configmaps','deployments'], verbs:['update','delete'], resourceNames:['other'] },
    ]],
  ];
  const afterDocs=parseAllDocuments(receipt.patchedSource).map(doc=>doc.toJS());
  for (const [label,rules] of variants) {
    const file=path.join(tmp,label+'.yaml');
    fs.writeFileSync(file,afterDocs.map(doc=>JSON.stringify(doc.kind==='Role' ? {...doc,rules} : doc)).join('\n---\n'));
    stages.push([file,label]);
  }
  const [sharedRole,sharedBinding]=parseAllDocuments(fs.readFileSync(source,'utf8')).map(doc=>doc.toJS());
  const readRole={...sharedRole,metadata:{...sharedRole.metadata,name:'read-only'},rules:[sharedRole.rules[0]]};
  const readBinding={...sharedBinding,metadata:{...sharedBinding.metadata,name:'independent-read'},roleRef:{...sharedBinding.roleRef,name:'read-only'}};
  sharedBinding.subjects=[...sharedBinding.subjects,{...sharedBinding.subjects[0],name:'other'}];
  const sharedSource=path.join(tmp,'shared.yaml'), sharedPost=path.join(tmp,'shared-patched.yaml');
  const sharedContract=path.join(tmp,'preserve.json');
  fs.writeFileSync(sharedSource,[sharedRole,sharedBinding,readRole,readBinding].map(d=>JSON.stringify(d)).join('\n---\n'));
  const preserve={...spec,required:[],preserveOtherSupportedAccess:true,
    edits:spec.edits.map(e=>({...e,cost:e.op==='remove-binding-subject'?7:1}))};
  fs.writeFileSync(sharedContract,JSON.stringify(preserve));
  const relational=runRbacRepair(sharedSource,sharedContract);
  assert.equal(verifyRbacRepair(sharedSource,sharedContract,relational).valid,true);
  assert.equal(relational.plan.cost,7);
  assert.deepEqual(relational.plan.selectedCutIds,['unbind-release-bot']);
  fs.writeFileSync(sharedPost,relational.patchedSource);
  stages.push([sharedSource,'relational-before'],[sharedPost,'relational-after']);
  const liveBefore = new Map();
  const result=[];
  for (const [file, stage] of stages) {
    for (const doc of parseAllDocuments(fs.readFileSync(file,'utf8'))) {
      const object=doc.toJS();
      const base='/apis/rbac.authorization.k8s.io/v1/namespaces/'+object.metadata.namespace+'/'+object.kind.toLowerCase()+'s';
      const newObject = stage==='before' || (stage==='relational-before' &&
        ['read-only','independent-read'].includes(object.metadata.name));
      if (newObject) await api('POST',base,object);
      else {
        const item=base+'/'+object.metadata.name;
        object.metadata.resourceVersion=JSON.parse(await api('GET',item)).metadata.resourceVersion;
        await api('PUT',item,object);
      }
    }
    // RBAC authorizer watches are asynchronous. Await the fixture's changed
    // operation. A wrong final decision times out and fails the comparison.
    const canUpdate = ['before','wildcard-verbs','additive-overlap','relational-before'].includes(stage);
    await eventually(async()=>assert.equal(await allowed(spec.forbidden[0]),canUpdate),5000);
    let permitted=0;
    for (const q of queries) {
      fs.writeFileSync(probeContract,JSON.stringify({...spec, edits:[], forbidden:[q], required:[]}));
      const decision=runRbacRepair(file,probeContract).plan.status;
      assert.ok(decision==='optimal' || decision==='infeasible');
      const reference=await allowed(q);
      assert.equal(decision==='infeasible',reference,JSON.stringify({stage,query:q}));
      const requestKey=JSON.stringify(q);
      if (stage==='relational-before') liveBefore.set(requestKey,reference);
      if (stage==='relational-after') {
        const target=spec.forbidden[0];
        const removed=q.serviceAccount.name===target.serviceAccount.name && q.serviceAccount.namespace===target.serviceAccount.namespace &&
          q.namespace===target.namespace && q.verb===target.verb && q.apiGroup===target.apiGroup &&
          q.resource===target.resource && q.name===target.name;
        assert.equal(reference,removed ? false : liveBefore.get(requestKey),'Unexpected collateral change: '+requestKey);
      }
      if (reference) permitted++;
    }
    result.push({stage,queries:queries.length,allowed:permitted,denied:queries.length-permitted,mismatches:0});
  }
  console.log(JSON.stringify({versions, ...Object.fromEntries(['etcd','kube-apiserver'].map(name=>
    [name+'Sha256',createHash('sha256').update(fs.readFileSync(path.join(bin,name))).digest('hex')])), result},null,2));
} catch(error) {
  // Keep only the last log lines, and never emit auth tokens or key material.
  console.error(fs.readFileSync(path.join(tmp,'process.log'),'utf8').split('\n').slice(-8).join('\n'));
  throw error;
} finally {
  agent?.destroy();
  const stops=children.map(child=>new Promise(resolve=>{
    if (child.exitCode!==null || child.signalCode!==null) return resolve();
    child.once('exit',resolve);
    child.kill('SIGTERM');
    const timer=setTimeout(()=>child.kill('SIGKILL'),4000); timer.unref();
  }));
  await Promise.all(stops);
  fs.closeSync(log);
  fs.rmSync(tmp,{recursive:true,force:true});
}
