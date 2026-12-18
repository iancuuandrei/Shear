import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { CallToolResultSchema } from '@modelcontextprotocol/sdk/types.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const yaml = readFileSync(join(root, 'examples/rbac-repair/access.yaml'), 'utf8').replace(/\r?\n/g, '\r\n');
const contract = readFileSync(join(root, 'examples/rbac-repair/contract.json'), 'utf8') + ' \r\n';
const digest = (text: string) => 'sha256:' + createHash('sha256').update(text).digest('hex');
const client = new Client({ name: 'shear-review-test', version: '1' });

async function call(name: string, args: Record<string, unknown> = {}) {
  return CallToolResultSchema.parse(await client.callTool({ name, arguments: { yaml, contract, ...args } }));
}

async function result(name: string, args: Record<string, unknown> = {}) {
  const response = await call(name, args);
  const block = response.content[0];
  if (block.type !== 'text' || response.isError) throw new Error(JSON.stringify(response.content));
  return JSON.parse(block.text);
}

describe('offline RBAC review over MCP stdio', () => {
  let cwd: string;
  beforeAll(async () => {
    cwd = mkdtempSync(join(tmpdir(), 'shear-mcp-review-'));
    await client.connect(new StdioClientTransport({
      command: process.execPath, args: [join(root, 'packages/cli/dist/index.js'), 'mcp'], cwd,
    }));
  }, 30_000);

  afterAll(async () => {
    try {
      await client.close();
      expect(readdirSync(cwd)).toEqual([]);
    } finally {
      rmSync(cwd, { force: true, recursive: true });
    }
  });

  it('binds original strings and checks the primary candidate, evidence and contract exactly', async () => {
    const { tools } = await client.listTools();
    expect(tools).toHaveLength(32);
    expect(tools.map(t => t.name)).toEqual(expect.arrayContaining([
      'rbac_review', 'verify_rbac_review', 'compare_rbac_change',
    ]));
    const output = await result('rbac_review');
    expect(output).toMatchObject({ status: 'optimal', planStatus: 'optimal', hasCandidate: true });
    const { review } = output;
    expect(review.bundle).toMatchObject({ sourceDigest: digest(yaml), contractDigest: digest(contract) });
    const candidateYaml = review.bundle.patchedSource;
    expect(await result('verify_rbac_review', { review: JSON.stringify(review), candidateYaml }))
      .toMatchObject({ valid: true, candidateCompared: true, optimalCandidate: true });
    for (const change of [
      { candidateYaml: candidateYaml + '\n' },
      { contract: contract.trimEnd() },
      { review: { ...review, protectedRequests: review.protectedRequests + 1 } },
    ]) {
      expect(await result('verify_rbac_review', { review, ...change }))
        .toMatchObject({ valid: false, status: null, optimalCandidate: false });
    }
  });

  it('distinguishes infeasible reviews from incomplete choice analysis', async () => {
    const spec = JSON.parse(contract);
    spec.required.push(spec.forbidden[0]);
    const impossible = JSON.stringify(spec);
    const output = await result('rbac_review', { contract: impossible });
    expect(output).toMatchObject({ status: 'infeasible', hasCandidate: false });
    const args = { review: output.review, contract: impossible };
    expect(await result('verify_rbac_review', args))
      .toMatchObject({ valid: true, status: 'infeasible', hasCandidate: false, candidateCompared: false });
    expect((await result('verify_rbac_review', { ...args, candidateYaml: yaml })).valid).toBe(false);
    const limited = await result('rbac_review', { maxStates: 0 });
    expect(limited).toMatchObject({ status: 'budget', review: { choices: { status: 'budget' } } });
    expect((await result('verify_rbac_review', { review: limited.review })).valid).toBe(false);
  });

  it('compares proposed YAML independently of a review receipt', async () => {
    const { review } = await result('rbac_review');
    expect((await result('compare_rbac_change', { candidateYaml: review.bundle.patchedSource })).status).toBe('pass');
    const unchanged = await result('compare_rbac_change', { candidateYaml: yaml });
    expect(unchanged.status).toBe('fail');
    expect(unchanged.stillForbidden).toHaveLength(1);
  });

  it('rejects malformed inline input and refuses automatic contract reserialization', async () => {
    expect((await call('rbac_review', { contract: '{' })).isError).toBe(true);
    expect((await call('rbac_review', { contract: JSON.parse(contract) })).isError).toBe(true);
    expect((await call('verify_rbac_review', { review: '{' })).isError).toBe(true);
    expect((await call('compare_rbac_change', { candidateYaml: 'kind: [' })).isError).toBe(true);
  });
});
