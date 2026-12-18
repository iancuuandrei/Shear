#!/usr/bin/env node
// Builds publish-ready copies of the engine and CLI under their npm names.
// The workspaces stay @shear/core and @shear/cli; npm has no free @shear scope,
// so they publish as shear-core and shear-cli (command: shear).
//
//   npm run stage:npm
//   npm publish .npm-stage/shear-core
//   npm publish .npm-stage/shear-cli
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const staging = path.join(root, '.npm-stage');
const read = (p) => JSON.parse(fs.readFileSync(path.join(root, p), 'utf8'));

// The consumer test uses an isolated destination and already-built artifacts.
const isolated = process.argv.includes('--isolated');
const out = isolated ? fs.realpathSync(process.cwd()) : staging;
if (isolated) {
  if (path.dirname(out) !== fs.realpathSync(staging) || fs.readdirSync(out).length)
    throw new Error('Expected an empty temporary directory directly under .npm-stage');
} else {
  execSync('npm run build:core && npm run build:cli', { cwd: root, stdio: 'inherit' });
}

const coreSrc = read('packages/core/package.json');
const cliSrc = read('packages/cli/package.json');
const version = coreSrc.version;
const common = {
  version,
  license: 'MIT',
  homepage: 'https://iancuuandrei.github.io/Shear/',
  repository: { type: 'git', url: 'git+https://github.com/iancuuandrei/Shear.git' },
  bugs: { url: 'https://github.com/iancuuandrei/Shear/issues' },
  engines: { node: '>=20' },
  type: 'module',
};

const skip = (name) => /\.test\.(js|d\.ts)$/.test(name) || name.endsWith('.map');

function copyDist(from, to, rewrite) {
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const s = path.join(from, entry.name);
    const d = path.join(to, entry.name);
    if (entry.isDirectory()) {
      fs.mkdirSync(d, { recursive: true });
      copyDist(s, d, rewrite);
    } else if (!skip(entry.name)) {
      if (rewrite && /\.(js|d\.ts)$/.test(entry.name)) {
        fs.writeFileSync(d, rewrite(fs.readFileSync(s, 'utf8')));
        if (entry.name === 'index.js') fs.chmodSync(d, 0o755);
      } else {
        fs.copyFileSync(s, d);
      }
    }
  }
}

function stage(dir, pkg, distFrom, readme, rewrite) {
  const target = path.join(out, dir);
  fs.rmSync(target, { recursive: true, force: true });
  fs.mkdirSync(path.join(target, 'dist'), { recursive: true });
  copyDist(path.join(root, distFrom), path.join(target, 'dist'), rewrite);
  fs.copyFileSync(path.join(root, 'LICENSE'), path.join(target, 'LICENSE'));
  fs.writeFileSync(path.join(target, 'README.md'), readme);
  fs.writeFileSync(path.join(target, 'package.json'), JSON.stringify(pkg, null, 2) + '\n');
  console.log(`staged ${pkg.name}@${pkg.version} -> ${path.relative(root, target)}`);
}

stage(
  'shear-core',
  {
    name: 'shear-core',
    description:
      'Offline Kubernetes RBAC repair and change review with weighted edits, required access and replayable proofs.',
    keywords: ['kubernetes', 'security', 'iam', 'rbac', 'policy', 'repair'],
    ...common,
    main: './dist/index.js',
    types: './dist/index.d.ts',
    exports: coreSrc.exports,
    dependencies: coreSrc.dependencies,
  },
  'packages/core/dist',
  `# shear-core

[Shear](https://github.com/iancuuandrei/Shear) computes minimum-cost edits to supplied Kubernetes RBAC YAML while preserving required requests. Review alternatives and replay the proof locally. This models the supplied policies and eligible edits only.

~~~js
import { reviewRbacRepairFromStrings, verifyRbacReviewFromStrings } from 'shear-core';
import { readFileSync } from 'node:fs';

const source = readFileSync('access.yaml', 'utf8');
const contract = readFileSync('contract.json', 'utf8');
const review = reviewRbacRepairFromStrings(source, contract);
const check = verifyRbacReviewFromStrings(source, contract, review);
if (!check.valid || review.bundle.plan.status !== 'optimal' || review.choices.status !== 'optimal')
  throw new Error('No verified optimum with a complete review');
console.log(review.choices.count, review.bundle.patchedSource);
~~~

Try the [rule splitting example](https://github.com/iancuuandrei/Shear/tree/main/examples/rbac-split). A valid receipt alone may describe an infeasible or interrupted run.
`
);

const cliDeps = { ...cliSrc.dependencies };
delete cliDeps['@shear/core'];
cliDeps['shear-core'] = `^${version}`;

stage(
  'shear-cli',
  {
    name: 'shear-cli',
    description:
      'Offline Kubernetes RBAC repair, review and receipt verification. CLI and MCP server with 32 tools.',
    keywords: ['kubernetes', 'security', 'mcp', 'mcp-server', 'cli', 'iam', 'rbac', 'repair'],
    ...common,
    bin: { shear: 'dist/index.js' },
    dependencies: Object.fromEntries(Object.entries(cliDeps).sort(([a], [b]) => a.localeCompare(b))),
  },
  'packages/cli/dist',
  `# shear-cli

Review changes to supplied Kubernetes RBAC YAML offline. Shear can find a minimum-cost repair, check required access and report alternative optimal edit sets. The MCP server exposes 32 tools.

Use the [example inputs](https://github.com/iancuuandrei/Shear/tree/main/examples/rbac-split) in a directory with fresh output paths.

~~~sh
npx shear-cli rbac-review access.yaml contract.json --out review.json --patched-out candidate.yaml
npx shear-cli verify-rbac-review access.yaml contract.json review.json candidate.yaml --require-optimal
npx shear-cli review-record reviews.rl access.yaml contract.json review.json
npx shear-cli review-history reviews.rl
~~~

The local Relate graph stores verified decision summaries and names. Keep the original inputs and receipts for independent replay.

Inspect the candidate before applying any changes. Verification binds its bytes to the supplied source and contract. The model cannot establish live cluster state, admission or workload success.

See the [repair guide](https://github.com/iancuuandrei/Shear/blob/main/docs/protected-repair.md).
`,
  (src) => src.replace(/(['"])@shear\/core(?=['"/])/g, '$1shear-core')
);
