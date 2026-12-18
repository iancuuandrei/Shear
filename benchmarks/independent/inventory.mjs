import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { sha256 } from './score.mjs';
import { csv, writeReports } from './report.mjs';

export function inventory() {
  const root = 'benchmarks/corpora/';
  const files = readdirSync(root, { recursive: true }).map(name => name.replaceAll('\\', '/'))
    .filter(name => statSync(root + name).isFile()).sort();
  const hashes = Object.fromEntries(files.map(name => [name, sha256(readFileSync(root + name))]));
  const sources = JSON.parse(readFileSync(root + 'SOURCES.json')).sources.map(source => {
    let path = source.corpus.replace(/^temporal-/, 'temporal-histories/');
    if (path === 'juice-shop-k8s-helm') path = 'juice-shop/helm';
    if (path === 'juice-shop') path += '/Dockerfile';
    const members = files.filter(name => name === path || name.startsWith(path + '/'));
    return { source: source.corpus, path, declared: source.fileCount, present: members.length,
      revision: source.commitSha ?? source.ref ?? null,
      status: !members.length ? 'missing' : members.length === source.fileCount ? 'count matches' : 'verify packaging',
      inventorySha256: sha256(JSON.stringify(members.map(name => [name, hashes[name]]))) };
  });
  const dir = root + 'sbom-snapshots/';
  const snapshots = JSON.parse(readFileSync(dir + 'manifest.json')).snapshots;
  const images = snapshots.map(item => {
    const row = { slug: item.slug, image: item.image };
    for (const [type, name] of Object.entries(item.files)) {
      if (!existsSync(dir + name)) { row[type] = null; continue; }
      const payload = JSON.parse(gunzipSync(readFileSync(dir + name)));
      if (type === 'cyclonedx') row.packages = payload.components?.length ?? null;
      if (type === 'trivy') row.findings = payload.Results?.reduce((n,r) => n + (r.Vulnerabilities?.length ?? 0), 0) ?? null;
      if (type === 'grype') row.matches = payload.matches?.length ?? null;
      row[type] = hashes['sbom-snapshots/' + name];
    }
    return row;
  });
  return { hashes, sources, images };
}

export function recordInventory(outputDir) {
  const data = inventory();
  writeReports(outputDir, {
    'inventory.json': JSON.stringify(data,null,2),
    'corpora.csv': csv(data.sources, Object.keys(data.sources[0])),
    'images.csv': csv(data.images, ['slug','image','packages','findings','matches','cyclonedx','trivy','grype','spdx']),
  });
  console.table(data.sources.filter(s => s.status !== 'count matches'));
  for (const key of ['packages','findings','matches']) {
    const rows = data.images.filter(row => Number.isInteger(row[key]));
    console.log(key, rows.length, 'of', data.images.length, rows.reduce((n,r) => n+r[key],0));
  }
  if (data.sources.some(s => s.status === 'missing')) process.exitCode = 1;
}
