export interface RepairChoiceInput {
  /** Unique IDs, positive safe integer weights, safe integer total. */
  edits: readonly { id: string; cost: number }[];
  /** Every clause must intersect the selected edits. */
  forbidden: readonly (readonly string[])[];
  /** Each operation must retain at least one grant disjoint from the edits. */
  required: readonly (readonly (readonly string[])[])[];
  /** If supplied, return a witness differing from this set when possible. */
  knownOptimum?: readonly string[];
  /** Maximum unique nonterminal residuals. Defaults to 100,000. */
  maxStates?: number;
  /** Absolute deadline in Date.now() milliseconds. */
  deadlineMs?: number;
}

export interface RepairChoiceStats {
  states: number;
  cacheHits: number;
  /** Number of independent components at the root, including free edits. */
  components: number;
}

export interface RepairChoice {
  id: string;
  frequency: 'always' | 'sometimes' | 'never';
  /** Global minimum with the edit selected, or null if impossible. */
  forcedCost: number | null;
  /** Global minimum with the edit omitted, or null if impossible. */
  excludedCost: number | null;
}

export type RepairChoiceResult =
  | { status: 'budget' | 'infeasible'; stats: RepairChoiceStats }
  | {
      status: 'optimal';
      stats: RepairChoiceStats;
      cost: number;
      /** Decimal count of distinct optimal sets, independent of surviving grant multiplicity. */
      count: string;
      choices: RepairChoice[];
      /** In catalog order. Null only when the supplied set is the unique optimum. */
      witness: string[] | null;
    };

type Factor = { hit: boolean; grants: number[][]; id: number };
type Residual = { vars: number[]; factors: Factor[] };
type Node = {
  // A product has disjoint children. A decision has [omit, select] children.
  decision?: number;
  children: Node[];
  cost: number;
  count: bigint;
  outside: number;
};

const ascending = (a: number, b: number) => a - b;
const finite = (n: number) => Number.isFinite(n) ? n : null;

function distinct<T>(items: T[]): T[] {
  const values = new Map(items.map(item => [JSON.stringify(item), item]));
  return [...values.keys()].sort().map(key => values.get(key)!);
}

/** Substitute one Boolean assignment. Reuse unchanged constraints and sort
 * by interned identity instead of serializing each whole residual formula. */
function restrict(factors: Factor[], v: number, selected: boolean,
  internFactor: (hit: boolean, grants: number[][]) => Factor): Factor[] | null {
  const next: Factor[] = [];
  for (const factor of factors) {
    if (factor.hit) {
      const [clause] = factor.grants;
      if (!clause.includes(v)) next.push(factor);
      else if (!selected) {
        if (clause.length === 1) return null;
        next.push(internFactor(true, [clause.filter(x => x !== v)]));
      }
    } else if (!factor.grants.some(g => g.includes(v))) {
      next.push(factor);
    } else {
      const grants = selected
        ? factor.grants.filter(g => !g.includes(v))
        : factor.grants.map(g => g.filter(x => x !== v));
      if (!grants.length) return null;
      if (!grants.some(g => !g.length)) next.push(internFactor(false, selected ? grants : distinct(grants)));
    }
  }
  next.sort((a, b) => a.id - b.id);
  let length = 0;
  for (const f of next) if (!length || next[length - 1] !== f) next[length++] = f;
  next.length = length;
  return next;
}

/** Connect every variable of one operation, including across alternative grants. */
function split({ vars, factors }: Residual, parent: number[], degree: number[]): { parts: Residual[]; pivot: number } {
  for (const v of vars) {
    parent[v] = v;
    degree[v] = 0;
  }
  function find(v: number): number {
    while (parent[v] !== v) {
      parent[v] = parent[parent[v]];
      v = parent[v];
    }
    return v;
  }
  for (const { grants } of factors) {
    const root = find(grants[0][0]);
    for (const grant of grants) {
      for (const v of grant) {
        parent[find(v)] = root;
        degree[v]++;
      }
    }
  }
  const groups = new Map<number, Residual>();
  let pivot = vars[0];
  for (const v of vars) {
    if (degree[v] > degree[pivot]) pivot = v;
    const root = find(v);
    if (!groups.has(root)) groups.set(root, { vars: [], factors: [] });
    groups.get(root)!.vars.push(v);
  }
  for (const factor of factors) groups.get(find(factor.grants[0][0]))!.factors.push(factor);
  return { parts: [...groups.values()], pivot };
}

/**
 * Estimate the number of constraints crossing a linear sweep. Try catalog
 * order and two breadth-first sweeps through the incidence graph. Walk
 * each factor once per sweep, including multi-grant operations as a unit.
 */
function narrowOrder({ vars, factors }: Residual): number[] | undefined {
  if (vars.length < 12) return;
  const incident = new Map(vars.map(v => [v, [] as number[]]));
  const scopes = factors.map(({ grants }, i) => {
    const scope = [...new Set(grants.flat())];
    for (const v of scope) incident.get(v)!.push(i);
    return scope;
  });
  function sweep(start: number) {
    const order = [start];
    const visited = new Set(order);
    const expanded = new Set<number>();
    for (const v of order) {
      for (const i of incident.get(v)!) {
        if (expanded.has(i)) continue;
        expanded.add(i);
        for (const u of scopes[i]) {
          if (visited.has(u)) continue;
          visited.add(u);
          order.push(u);
        }
      }
    }
    return order;
  }
  function width(order: number[]) {
    const remaining = scopes.map(s => s.length);
    let active = 0, peak = 0;
    for (const v of order) {
      for (const i of incident.get(v)!) {
        if (remaining[i] === scopes[i].length) active++;
        if (--remaining[i] === 0) active--;
      }
      peak = Math.max(peak, active);
    }
    return peak;
  }
  const start = vars.reduce((a, b) => incident.get(a)!.length <= incident.get(b)!.length ? a : b);
  const first = sweep(start);
  let best: number[] | undefined;
  let limit = 13;
  for (const order of [vars, first, sweep(first[first.length - 1])]) {
    const peak = width(order);
    if (peak < limit) {
      best = order;
      limit = peak;
    }
  }
  return best;
}

/**
 * Compile a memoized AND/OR decision diagram. Each complete assignment has
 * exactly one derivation. Even unconstrained variables stay in the diagram
 * because their forced costs matter. Both passes are iterative.
 */
export function analyzeRepairChoices(input: RepairChoiceInput): RepairChoiceResult {
  const { edits, maxStates = 100_000, deadlineMs = Infinity } = input;
  const stats: RepairChoiceStats = { states: 0, cacheHits: 0, components: 0 };
  const budget = Symbol('budget');
  function checkTime() {
    if (Date.now() >= deadlineMs) throw budget;
  }
  if (!Number.isSafeInteger(maxStates) || maxStates < 0 || Number.isNaN(deadlineMs)) {
    throw new RangeError('Invalid repair choice budget');
  }
  try {
    checkTime();
    const ids = new Map<string, number>();
    let total = 0;
    for (const { id, cost } of edits) {
      if (ids.has(id)) throw new Error('Duplicate edit ID: ' + id);
      total += cost;
      if (!Number.isSafeInteger(cost) || cost <= 0 || !Number.isSafeInteger(total)) {
        throw new RangeError('Expected positive safe integer costs and safe integer total');
      }
      ids.set(id, ids.size);
    }
    function encode(grant: readonly string[]): number[] {
      checkTime();
      return [...new Set(grant.map(id => {
        const index = ids.get(id);
        if (index === undefined) throw new Error('Unknown edit ID: ' + id);
        return index;
      }))].sort(ascending);
    }
    const factors = input.forbidden.map(g => ({ hit: true, grants: [encode(g)] }));
    for (const operation of input.required) {
      const grants = distinct(operation.map(encode));
      if (!grants.some(g => !g.length)) factors.push({ hit: false, grants });
    }
    if (factors.some(f => !f.grants.length || !f.grants[0].length)) {
      return { status: 'infeasible', stats };
    }

    // The alphabet contains only nonnegative catalog indices. Separators
    // distinguish hits, grants and grant boundaries even for arbitrary IDs.
    const pool = new Map<string, Factor>();
    function internFactor(hit: boolean, grants: number[][]): Factor {
      const key = hit ? '+' + grants[0].join(',') : '-' + grants.map(g => g.join(',')).join('/');
      let factor = pool.get(key);
      if (!factor) {
        factor = { hit, grants, id: pool.size };
        pool.set(key, factor);
      }
      return factor;
    }

    const reject: Node = { children: [], cost: Infinity, count: 0n, outside: Infinity };
    const accept: Node = { children: [], cost: 0, count: 1n, outside: Infinity };
    const cache = new Map<string, Node>();
    const pending: [Node, Residual, boolean][] = [];
    const levels: Node[][] = [];
    function allocate(size: number): Node {
      if (stats.states >= maxStates) throw budget;
      const node: Node = { ...reject, children: [] };
      stats.states++;
      (levels[size] ??= []).push(node);
      return node;
    }
    function intern(vars: number[], factors: Factor[] | null, initial = false): Node {
      checkTime();
      if (!factors) return reject;
      if (!vars.length) return accept;
      const key = vars.join(',') + ':' + factors.map(f => f.id).join(',');
      const shared = cache.get(key);
      if (shared) {
        stats.cacheHits++;
        return shared;
      }
      const node = allocate(vars.length);
      cache.set(key, node);
      pending.push([node, { vars, factors }, initial]);
      return node;
    }

    // A crossing pair can only leave a unit constraint on its later
    // endpoint. Represent these units with two bits per live variable.
    // At most 12 constraints cross a boundary in a narrow sweep, so all
    // units fit in 24 bits. Keep contradictory units until their decision
    // just as ordinary substitution does, preserving the state budget.
    function compilePairs(start: Node, order: number[], rank: Map<number, number>, factors: Factor[]) {
      const later = order.map(() => [] as { target: number; hit: boolean }[]);
      for (const { hit, grants } of factors) {
        const a = rank.get(grants[0][0])!;
        const b = rank.get(hit ? grants[0][1] : grants[1][0])!;
        later[Math.min(a, b)].push({ target: Math.max(a, b), hit });
      }
      const slots = new Int32Array(order.length);
      let available = 0x555555;
      let layer = new Map([[0, start]]);
      for (const [i, v] of order.entries()) {
        const current = slots[i];
        available |= current;
        let onOmit = 0, onTake = 0;
        for (const { target, hit } of later[i]) {
          if (!slots[target]) {
            slots[target] = available & -available;
            available ^= slots[target];
          }
          if (hit) onOmit |= slots[target];
          else onTake |= slots[target] << 1;
        }
        const remaining = order.length - i - 1;
        const next = new Map<number, Node>();
        function child(mask: number) {
          if (!remaining) return accept;
          const shared = next.get(mask);
          if (shared) {
            stats.cacheHits++;
            return shared;
          }
          const fresh = allocate(remaining);
          next.set(mask, fresh);
          return fresh;
        }
        for (const [mask, node] of layer) {
          checkTime();
          node.decision = v;
          const rest = mask & ~(current | (current << 1));
          node.children = [
            mask & current ? reject : child(rest | onOmit),
            mask & (current << 1) ? reject : child(rest | onTake),
          ];
        }
        if (!next.size) break;
        layer = next;
      }
    }

    // At a fixed depth all suffix variables and not-yet-started constraints
    // are identical. Only store the residuals of the crossing constraints.
    // The local hash table is discarded after each layer. The nodes remain
    // available for the same cost/count and outside passes as ordinary splits.
    function compileSweep(start: Node, order: number[], factors: Factor[]) {
      const rank = new Map(order.map((v, i) => [v, i]));
      if (factors.every(f => f.hit ? f.grants[0].length === 2
        : f.grants.length === 2 && f.grants.every(g => g.length === 1))) {
        return compilePairs(start, order, rank, factors);
      }
      const starts = order.map(() => [] as Factor[]);
      for (const factor of factors) {
        let first = order.length;
        for (const grant of factor.grants) {
          for (const v of grant) first = Math.min(first, rank.get(v)!);
        }
        starts[first].push(factor);
      }
      type Entry = { node: Node; active: Factor[] };
      let layer: Iterable<Entry> = [{ node: start, active: [] }];
      for (const [i, v] of order.entries()) {
        const next = new Map<string, Entry>();
        const remaining = order.length - i - 1;
        for (const { node, active } of layer) {
          checkTime();
          node.decision = v;
          const current = active.concat(starts[i]);
          node.children = [false, true].map(selected => {
            const residual = restrict(current, v, selected, internFactor);
            if (!residual) return reject;
            if (!remaining) return accept;
            const key = residual.map(f => f.id).join(',');
            const shared = next.get(key);
            if (shared) {
              stats.cacheHits++;
              return shared.node;
            }
            const child = allocate(remaining);
            next.set(key, { node: child, active: residual });
            return child;
          });
        }
        if (!next.size) break;
        layer = next.values();
      }
    }

    const parent: number[] = [];
    const degree: number[] = [];
    const root = intern([...ids.values()], distinct(factors).map(f => internFactor(f.hit, f.grants)), true);
    while (pending.length) {
      checkTime();
      const [node, residual, initial] = pending.pop()!;
      const { parts, pivot } = split(residual, parent, degree);
      if (node === root) stats.components = parts.length;
      if (parts.length > 1) {
        node.children = parts.map(p => intern(p.vars, p.factors, node === root));
      } else {
        const sweep = initial && narrowOrder(residual);
        if (sweep) {
          compileSweep(node, sweep, residual.factors);
          continue;
        }
        node.decision = pivot;
        const rest = residual.vars.filter(v => v !== pivot);
        node.children = [false, true].map(selected =>
          intern(rest, restrict(residual.factors, pivot, selected, internFactor)));
      }
    }

    // Child scopes are strictly smaller. Sum counts over tied decisions,
    // multiply across independently chosen components.
    const order = levels.flat();
    for (const node of order) {
      checkTime();
      const v = node.decision;
      if (v === undefined) {
        node.cost = 0;
        node.count = 1n;
        for (const child of node.children) {
          node.cost += child.cost;
          node.count *= child.count;
        }
      } else {
        const [omit, take] = node.children;
        const selected = take.cost + edits[v].cost;
        node.cost = Math.min(omit.cost, selected);
        node.count = (omit.cost <= selected ? omit.count : 0n)
          + (selected <= omit.cost ? take.count : 0n);
      }
    }
    if (!root.count) return { status: 'infeasible', stats };

    // Outside cost is the cheapest context reaching a residual. Propagate
    // through suboptimal branches too, since a forced edit may need one.
    const forced = edits.map(() => Infinity);
    const excluded = edits.map(() => Infinity);
    root.outside = 0;
    for (const node of order.reverse()) {
      checkTime();
      if (!node.count || !Number.isFinite(node.outside)) continue;
      const v = node.decision;
      if (v === undefined) {
        for (const child of node.children) {
          child.outside = Math.min(child.outside, node.outside + node.cost - child.cost);
        }
      } else {
        const [omit, take] = node.children;
        const selected = node.outside + edits[v].cost;
        omit.outside = Math.min(omit.outside, node.outside);
        take.outside = Math.min(take.outside, selected);
        excluded[v] = Math.min(excluded[v], node.outside + omit.cost);
        forced[v] = Math.min(forced[v], selected + take.cost);
      }
    }

    // A tie on any visited decision lets us differ from the supplied set.
    const known = new Set(input.knownOptimum);
    const chosen = new Set<string>();
    const path = [root];
    while (path.length) {
      checkTime();
      const node = path.pop()!;
      const v = node.decision;
      if (v === undefined) {
        for (const child of node.children) path.push(child);
      } else {
        const [omit, take] = node.children;
        const { id, cost } = edits[v];
        if (take.cost + cost === node.cost && (omit.cost !== node.cost || !known.has(id))) {
          chosen.add(id);
          path.push(take);
        } else path.push(omit);
      }
    }
    const witness = edits.filter(e => chosen.has(e.id)).map(e => e.id);
    const same = input.knownOptimum !== undefined && known.size === chosen.size
      && witness.every(id => known.has(id));
    const choices = edits.map(({ id }, i): RepairChoice => ({
      id,
      frequency: forced[i] !== root.cost ? 'never' : excluded[i] === root.cost ? 'sometimes' : 'always',
      forcedCost: finite(forced[i]),
      excludedCost: finite(excluded[i]),
    }));
    checkTime();
    return { status: 'optimal', stats, cost: root.cost, count: root.count.toString(),
      choices, witness: same ? null : witness };
  } catch (error) {
    if (error === budget) return { status: 'budget', stats };
    throw error;
  }
}
