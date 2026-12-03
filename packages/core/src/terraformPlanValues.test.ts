import { describe, expect, it } from 'vitest';
import { compileClusterGraph } from './engine/compiler.js';
import { parseTerraformPlanOrStateInputs } from './parser/terraformPlanParser.js';

const role = { address: 'aws_iam_role.report', type: 'aws_iam_role', name: 'report', mode: 'managed' };
const before = { name: 'report', description: 'previous value' };

function inputs(plan: object) {
  return [{ filename: 'plan.json', content: JSON.stringify({ format_version: '1.2', ...plan }) }];
}

describe('Terraform plan after values', () => {
  it('retains known values and nulls, omits unknown object keys and preserves list indices', () => {
    const after = {
      name: 'report', description: null, members: ['first', null, 'last'],
      settings: [{ label: 'keep', unknown: null }, { label: null }],
    };
    const planInputs = inputs({
      prior_state: { values: { root_module: { resources: [{ ...role, values: before }] } } },
      planned_values: { root_module: { resources: [{ ...role, values: { ...after, 'a/b~c': null } }] } },
      resource_changes: [{
        ...role, change: { actions: ['update'], before, after,
          after_unknown: { 'a/b~c': true, members: [false, true, false], settings: [{ unknown: true }, {}] },
        },
      }],
    });
    const parsed = parseTerraformPlanOrStateInputs(planInputs);
    expect(parsed.blocks[0].attributes).toEqual({
      name: 'report', description: null, members: ['first', null, 'last'],
      settings: [{ label: 'keep' }, { label: null }],
    });
    expect(parsed.unknownValues).toEqual([{
      sourceFile: 'plan.json', address: role.address, paths: ['/a~1b~0c', '/members/1', '/settings/0/unknown'],
    }]);
    const graph = compileClusterGraph('terraform-unknown', planInputs);
    expect(graph.parseCoverage?.complete).toBe(false);
    expect(graph.parseCoverage?.warnings.join('\n')).toContain('/settings/0/unknown');
    expect(graph.warnings).toContain(graph.parseCoverage?.warnings.at(-1));
  });

  it('uses planned and change values together, without inheriting changed attributes from prior state', () => {
    const planInputs = inputs({
      prior_state: { values: { root_module: { resources: [{ ...role, values: before }] } } },
      planned_values: { root_module: { resources: [{ ...role, values: { name: 'report', id: 'planned-id' } }] } },
      resource_changes: [{ ...role, change: {
        actions: ['delete', 'create'], before, after: { name: 'renamed' }, after_unknown: { description: true },
      } }, { ...role, deposed: 'old', change: { actions: ['delete'], before } }],
    });
    const parsed = parseTerraformPlanOrStateInputs(planInputs);
    expect(parsed.blocks.map((b) => b.attributes)).toEqual([{ name: 'renamed', id: 'planned-id' }]);
    expect(parsed.unknownValues[0].paths).toEqual(['/description']);
  });

  it('preserves unchanged resources in a change-only export and reports a completely unknown update', () => {
    const current = { ...role, name: 'current', address: 'aws_iam_role.current' };
    const parsed = parseTerraformPlanOrStateInputs(inputs({
      prior_state: { values: { root_module: { resources: [{ ...role, values: before }, { ...current, values: before }] } } },
      resource_changes: [{ ...role, change: { actions: ['update'], before } }],
    }));
    expect(parsed.blocks.find((b) => b.name === current.name)?.attributes).toEqual(before);
    expect(parsed.blocks.find((b) => b.name === role.name)?.attributes).toEqual({});
    expect(parsed.unknownValues).toEqual([{ sourceFile: 'plan.json', address: role.address, paths: [''] }]);
  });

  it('respects a plan-wide mask without treating known nulls or false markers as unknown', () => {
    const proposed = { name: 'report', description: null };
    const makePlan = (mask: object) => inputs({
      planned_values: { root_module: { resources: [{ ...role, values: proposed }] } },
      proposed_unknown: { root_module: { resources: [{ ...role, values: mask }] } },
    });
    const known = makePlan({ name: false, description: false });
    expect(parseTerraformPlanOrStateInputs(known).unknownValues).toEqual([]);
    expect(compileClusterGraph('terraform-known', known).parseCoverage?.complete).toBe(true);
    const unknown = parseTerraformPlanOrStateInputs(makePlan({ description: true }));
    expect(unknown.blocks[0].attributes).toEqual({ name: 'report' });
    expect(unknown.unknownValues[0].paths).toEqual(['/description']);
  });
});
