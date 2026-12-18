import { describe, expect, it } from 'vitest';
import { analyzeRepairChoices, type RepairChoiceInput } from './engine/repairChoices.js';

function enumerate({ edits, forbidden, required }: RepairChoiceInput) {
  const feasible: { ids: string[]; cost: number }[] = [];
  for (let mask = 0; mask < 2 ** edits.length; mask++) {
    const selected = edits.filter((_, i) => mask & (1 << i));
    const ids = selected.map(e => e.id);
    const hit = (grant: readonly string[]) => grant.some(id => ids.includes(id));
    if (forbidden.every(hit) && required.every(op => op.some(g => !hit(g)))) {
      feasible.push({ ids, cost: selected.reduce((sum, e) => sum + e.cost, 0) });
    }
  }
  feasible.sort((a, b) => a.cost - b.cost);
  return feasible;
}

describe('weighted repair choices', () => {
  it('reuses frontier slots without losing positive, negative or contradictory units', () => {
    const edits = Array.from({ length: 12 }, (_, i) => ({ id: String(i), cost: i % 4 + 1 }));
    const path = edits.slice(1).map(({ id }, i) => [String(i), id]);
    // Both signs on an edge require exactly one endpoint. A triangle of
    // such edges has no solution. Other cases release and reuse bit slots.
    for (let k = 0; k < 12; k++) {
      const forbidden = [...path, ['0', '2'], ['2', '5'], ['5', '7'], ['1', '8']];
      const required = forbidden.filter((_, i) => !k || (i * 3 + k) % 7 < 3)
        .map(([a, b]) => [[a], [b]]);
      const input = { edits, forbidden, required };
      const feasible = enumerate(input);
      const optimum = feasible.filter(f => f.cost === feasible[0].cost);
      const result = analyzeRepairChoices(input);
      expect(result.status).toBe(feasible.length ? 'optimal' : 'infeasible');
      if (result.status !== 'optimal') continue;
      expect(result.count).toBe(String(optimum.length));
      expect(optimum.map(f => f.ids)).toContainEqual(result.witness);
      for (const { id, forcedCost, excludedCost } of result.choices) {
        expect(forcedCost).toBe(feasible.find(f => f.ids.includes(id))?.cost ?? null);
        expect(excludedCost).toBe(feasible.find(f => !f.ids.includes(id))?.cost ?? null);
      }
    }
  });

  it('sweeps a shuffled connected chain with multi-grant preservation and exact state limits', () => {
    const ids = Array.from({ length: 12 }, (_, i) => 'edit-' + i);
    const edits = ids.map((_, i) => ({ id: ids[(i * 5) % ids.length], cost: 1 + i % 3 }));
    const forbidden = ids.slice(1).map((id, i) => [ids[i], id]);
    const required = [
      [[ids[0], ids[2]], [ids[1], ids[3]]],
      [[ids[5], ids[7]], [ids[6]]],
      [[ids[10]], [ids[11]]],
    ];
    const input = { edits, forbidden, required };
    const feasible = enumerate(input);
    const best = feasible.filter(f => f.cost === feasible[0].cost);
    const result = analyzeRepairChoices(input);
    expect(result.status).toBe('optimal');
    if (result.status !== 'optimal') return;
    expect(result.cost).toBe(best[0].cost);
    expect(result.count).toBe(String(best.length));
    expect(best.map(f => f.ids)).toContainEqual(result.witness);
    for (const { id, forcedCost, excludedCost } of result.choices) {
      expect(forcedCost).toBe(feasible.find(f => f.ids.includes(id))?.cost ?? null);
      expect(excludedCost).toBe(feasible.find(f => !f.ids.includes(id))?.cost ?? null);
    }
    expect(analyzeRepairChoices({ ...input, maxStates: result.stats.states })).toEqual(result);
    expect(analyzeRepairChoices({ ...input, maxStates: result.stats.states - 1 }).status).toBe('budget');
    expect(analyzeRepairChoices({ ...input, required: [...required, [[ids[0], ids[1]]]] }).status)
      .toBe('infeasible');
  });

  it('counts coupled optimal sets on a 256-rung comb by the Fibonacci recurrence', () => {
    const rungs = Array.from({ length: 256 }, (_, i) => ['top-' + i, 'bottom-' + i]);
    const edits = rungs.flat().map(id => ({ id, cost: 1 }));
    const rail = rungs.slice(1).map(([top], i) => [rungs[i][0], top]);
    const knownOptimum = rungs.map(([top]) => top);
    const result = analyzeRepairChoices({
      edits, forbidden: [...rungs, ...rail], required: [], knownOptimum, maxStates: 1100,
    });
    let a = 1n, b = 1n;
    for (let i = 0; i < rungs.length; i++) [a, b] = [b, a + b];
    expect(result).toMatchObject({
      status: 'optimal', cost: 256, count: String(b), stats: { components: 1 },
    });
    if (result.status !== 'optimal') return;
    expect(result.witness).not.toEqual(knownOptimum);
    expect(result.witness).toHaveLength(256);
    expect(result.choices.every(c => c.forcedCost === 256 && c.excludedCost === 256)).toBe(true);
  });

  it('matches exhaustive conditional minima, multiplicity and witnesses on generated formulas', () => {
    let seed = 0x8065;
    function draw(bound: number) {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return Math.floor(seed / 2 ** 32 * bound);
    }
    const names = ['__proto__', 'a,b', 'a', 'b', '', '\u0000', 'constructor', '[]'];
    for (let i = 0; i < 600; i++) {
      const edits = names.slice(0, draw(9)).map(id => ({ id, cost: 1 + draw(3) }));
      const grant = () => Array.from({ length: edits.length ? draw(4) + (i % 3 ? 1 : 0) : 0 },
        () => edits[draw(edits.length)].id);
      const forbidden = Array.from({ length: draw(6) }, grant);
      const required = Array.from({ length: draw(4) },
        () => Array.from({ length: draw(4) + (i % 5 ? 1 : 0) }, grant));
      const input = { edits, forbidden, required };
      const feasible = enumerate(input);
      const optima = feasible.filter(f => f.cost === feasible[0].cost);
      const knownOptimum = optima[0]?.ids;
      const result = analyzeRepairChoices({ ...input, knownOptimum });
      expect(result.status, JSON.stringify(input)).toBe(feasible.length ? 'optimal' : 'infeasible');
      if (result.status !== 'optimal') continue;
      expect(result.cost).toBe(feasible[0].cost);
      expect(result.count).toBe(String(optima.length));
      expect(result.choices).toEqual(edits.map(({ id }) => ({
        id,
        frequency: optima.every(o => o.ids.includes(id)) ? 'always'
          : optima.some(o => o.ids.includes(id)) ? 'sometimes' : 'never',
        forcedCost: feasible.find(f => f.ids.includes(id))?.cost ?? null,
        excludedCost: feasible.find(f => !f.ids.includes(id))?.cost ?? null,
      })));
      if (optima.length === 1) expect(result.witness).toBeNull();
      else expect(optima.slice(1).map(o => o.ids)).toContainEqual(result.witness);
    }
  });

  it('factors after a shared decision and counts 2^80 independent optima exactly', () => {
    const pairs = Array.from({ length: 80 }, (_, i) => ['a' + i, 'b' + i]);
    const edits = [{ id: 'shared', cost: 100 }, ...pairs.flat().map(id => ({ id, cost: 1 }))];
    const result = analyzeRepairChoices({
      edits, forbidden: pairs.map(p => [...p, 'shared']), required: [],
      knownOptimum: pairs.map(([a]) => a), maxStates: 500,
    });
    expect(result.status).toBe('optimal');
    if (result.status !== 'optimal') return;
    expect(result.stats.components).toBe(1);
    expect(result.stats.cacheHits).toBeGreaterThan(0);
    expect(result.count).toBe('1208925819614629174706176');
    expect(result.cost).toBe(80);
    expect(result.witness).toEqual(pairs.map(([, b]) => b));
    expect(result.choices[0]).toEqual({
      id: 'shared', frequency: 'never', forcedCost: 100, excludedCost: 80,
    });
    expect(result.choices.slice(1).every(c => c.frequency === 'sometimes')).toBe(true);
  });

  it('does not count duplicate grants or discard costs of free edits', () => {
    const result = analyzeRepairChoices({
      edits: ['x', 'y', 'z'].map(id => ({ id, cost: 2 })),
      forbidden: [['x', 'y'], ['x', 'x', 'y']],
      required: [[['x'], ['x']], [[], ['z']]],
    });
    expect(result).toMatchObject({
      status: 'optimal', count: '1', cost: 2, witness: ['y'], stats: { components: 2 },
      choices: [
        { id: 'x', frequency: 'never', forcedCost: null, excludedCost: 2 },
        { id: 'y', frequency: 'always', forcedCost: 2, excludedCost: null },
        { id: 'z', frequency: 'never', forcedCost: 4, excludedCost: 2 },
      ],
    });
  });

  it('returns no partial answers on exhaustion and handles the empty optimum', () => {
    const input = { edits: [{ id: 'x', cost: 1 }], forbidden: [], required: [] };
    for (const limit of [{ maxStates: 0 }, { deadlineMs: Date.now() - 1 }]) {
      expect(analyzeRepairChoices({ ...input, ...limit })).toEqual({
        status: 'budget', stats: expect.any(Object),
      });
    }
    expect(analyzeRepairChoices({ ...input, edits: [] })).toMatchObject({
      status: 'optimal', cost: 0, count: '1', witness: [], choices: [],
    });
  });

  it('rejects unknown IDs, duplicates and unsafe arithmetic', () => {
    const edit = { id: 'a', cost: 1 };
    const input = { edits: [edit], forbidden: [], required: [] };
    expect(() => analyzeRepairChoices({ ...input, required: [[['unknown']]] })).toThrow(/Unknown/);
    expect(() => analyzeRepairChoices({ ...input, edits: [edit, edit] })).toThrow(/Duplicate/);
    for (const cost of [0, -1, 0.1, NaN, Infinity, Number.MAX_SAFE_INTEGER]) {
      expect(() => analyzeRepairChoices({ ...input, edits: [edit, { id: 'b', cost }] })).toThrow(RangeError);
    }
  });
});
