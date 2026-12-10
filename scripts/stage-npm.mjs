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
const out = path.join(root, '.npm-stage');
const read = (p) => JSON.parse(fs.readFileSync(path.join(root, p), 'utf8'));

execSync('npm run build:core && npm run build:cli', { cwd: root, stdio: 'inherit' });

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
      'Shear engine: compiles Kubernetes, cloud IAM, identity and CI config into an attack graph and finds the fewest changes that close every path to Tier Zero.',
    keywords: ['kubernetes', 'security', 'attack-path', 'iam', 'rbac', 'graph', 'relate', 'neo4j'],
    ...common,
    main: './dist/index.js',
    types: './dist/index.d.ts',
    exports: coreSrc.exports,
    dependencies: coreSrc.dependencies,
  },
  'packages/core/dist',
  `# shear-core

The engine behind [Shear](https://github.com/iancuuandrei/Shear): it turns Kubernetes, Terraform, cloud IAM, identity and CI config into an attack graph and finds the fewest changes that close every path to Tier Zero. Most people want [\`shear-cli\`](https://www.npmjs.com/package/shear-cli) instead.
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
      'Find every attack path to Tier Zero in Kubernetes and cloud IAM, and the fewest changes that close them. CLI and MCP server with 29 tools for coding agents.',
    keywords: ['kubernetes', 'security', 'attack-path', 'mcp', 'mcp-server', 'cli', 'iam', 'rbac', 'relate', 'neo4j'],
    ...common,
    bin: { shear: 'dist/index.js' },
    dependencies: Object.fromEntries(Object.entries(cliDeps).sort(([a], [b]) => a.localeCompare(b))),
  },
  'packages/cli/dist',
  `# shear-cli

Find every attack path to Tier Zero (cluster-admin, node-root, cloud-admin, cluster-secrets, cloud-data) across Kubernetes, Terraform, cloud IAM, identity providers and CI, and the fewest changes that close them all. Runs locally on Relate by Neo4j. No servers, no API keys.

## Use it from your coding agent

\`\`\`bash
claude mcp add shear -- npx -y shear-cli mcp
codex mcp add shear -- npx -y shear-cli mcp
\`\`\`

Cursor: add \`{ "command": "npx", "args": ["-y", "shear-cli", "mcp"] }\` under \`mcpServers.shear\` in \`~/.cursor/mcp.json\`. Append a store (\`mcp cluster.rl\`) to unlock the tools that need a saved cluster.

## Use it from the shell

\`\`\`bash
npx shear-cli scan ./k8s --audit --format json
npx shear-cli diff base.yaml head.yaml --fail-on-new
\`\`\`

Exit codes: 0 pass, 1 error or a new path, 2 policy gate breached. Try it in the browser at https://iancuuandrei.github.io/Shear/ and see the [repository](https://github.com/iancuuandrei/Shear) for everything else.
`,
  (src) => src.replaceAll("'@shear/core'", "'shear-core'").replaceAll('"@shear/core"', '"shear-core"')
);
