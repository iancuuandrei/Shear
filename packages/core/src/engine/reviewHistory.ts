import { declaredReviewRequests, verifyRbacReviewFromStrings, type RbacReview, type RbacReviewRequest } from './rbacRepair.js';
import { kernelSha256Hex } from './verificationKernel.js';

type Row = Record<string, unknown>;
type Statement = { cypher: string; params?: Row };
interface ReviewDriver {
  query(cypher: string, params?: Row): Promise<{ rows: Row[]; error?: string | null }>;
  executeBatch(statements: Statement[]): Promise<number | void>;
}

export interface ReviewSummary {
  id: string;
  seq: number;
  status: 'optimal' | 'infeasible';
  sourceDigest: string;
  contractDigest: string;
  candidateDigest: string | null;
  cost: number | null;
  optimalSets: string | null;
  required: number;
  forbidden: number;
  selected: number;
  edits: number;
}
export interface ChoiceState { selected: boolean; frequency: string; cost: number; breaks: number }
type Change<T> = { key: string; label: string; before: T | null; after: T | null };
export interface ReviewComparison {
  left: ReviewSummary;
  right: ReviewSummary;
  costDelta: number | null;
  sameSource: boolean;
  sameContract: boolean;
  changes: Change<ChoiceState>[];
  operations: Change<string>[];
}

const format = 'shear-review-store-v1';
const hash = (fields: unknown[]) => 'sha256:' + kernelSha256Hex(JSON.stringify(fields));
const identity = (source: string, contract: string) => hash([source, contract]);
const fields = ['id', 'seq', 'status', 'sourceDigest', 'contractDigest', 'candidateDigest',
  'cost', 'optimalSets', 'required', 'forbidden', 'selected', 'edits'] as const;
const projection = fields.map(f => 'r.' + f + ' AS ' + f).join(', ');
const properties = fields.map(f => f + ': $' + f).join(', ');

function decode(row: Row): ReviewSummary {
  const r = row as unknown as ReviewSummary;
  if (!['optimal', 'infeasible'].includes(r.status) || !Number.isSafeInteger(r.seq) || r.seq < 1 ||
      r.id !== identity(r.sourceDigest, r.contractDigest) ||
      ![r.required, r.forbidden, r.selected, r.edits].every(n => Number.isSafeInteger(n) && n >= 0) ||
      r.selected > r.edits || (r.status === 'optimal'
        ? !Number.isSafeInteger(r.cost) || r.cost! < 0 || !r.candidateDigest || !/^[1-9]\d*$/.test(r.optimalSets ?? '')
        : r.cost !== -1 || r.optimalSets !== '' || r.candidateDigest !== '' || r.selected !== 0)) {
    throw new Error('Invalid review summary in Relate');
  }
  return { ...r, candidateDigest: r.candidateDigest || null, optimalSets: r.optimalSets || null,
    cost: r.status === 'infeasible' ? null : r.cost };
}

function operation(q: RbacReviewRequest) {
  const s = q.subject;
  const namespace = s.kind === 'ServiceAccount' ? s.namespace : '';
  const subject = s.kind + ' ' + (namespace ? namespace + '/' : '') + s.name;
  const target = q.kind === 'resource' ? [q.namespace, q.apiGroup, q.resource, q.name] : [q.nonResourceURL];
  const key = hash([s.kind, namespace, s.name, q.verb, q.kind, ...target]);
  const label = subject + ' · ' + q.verb + ' ' + (q.kind === 'resource'
    ? (q.namespace ? q.namespace + '/' : '') + q.resource + (q.apiGroup ? '.' + q.apiGroup : '') +
      (q.name ? '/' + q.name : '') : q.nonResourceURL);
  return { key, label };
}

function prepare(source: string, contract: string, input: unknown) {
  const replay = verifyRbacReviewFromStrings(source, contract, input);
  if (!replay.valid) throw new Error('Review replay failed. ' + replay.errors.join(' '));
  const { bundle, choices, catalog, protectedRequests, forbiddenRequests } = input as RbacReview;
  if (choices.status === 'budget' || bundle.plan.status !== choices.status) throw new Error('Review incomplete');
  const { sourceDigest, contractDigest, patchedDigest } = bundle;
  const id = identity(sourceDigest, contractDigest);
  const selected = new Set(bundle.plan.selectedCutIds);
  const frequency = new Map(choices.status === 'optimal' ? choices.choices.map(c => [c.id, c.frequency]) : []);
  const declared = declaredReviewRequests(contract);
  const operations = new Map<string, { key: string; label: string; intent: string }>();
  for (const intent of ['required', 'forbidden'] as const) {
    for (const request of declared[intent]) {
      const op = operation(request);
      const old = operations.get(op.key);
      operations.set(op.key, { ...op, intent: old && old.intent !== intent ? 'conflict' : intent });
    }
  }
  const blocks: Row[] = [];
  const edits = catalog.map(e => {
    // IDs and weights are editable in the contract. Positions only identify edits within the same source.
    const key = hash([sourceDigest, e.op, e.targetKind, e.namespace, e.name, e.field, e.index, e.verb, e.resource]);
    const label = e.targetKind + ' ' + (e.namespace ? e.namespace + '/' : '') + e.name + ' · ' +
      e.field + '[' + e.index + '] ' + [e.op, e.verb, e.resource].filter(Boolean).join(' ');
    const linked = new Set<string>();
    for (const impact of e.breaks) {
      const op = operation(impact.request);
      if (linked.has(op.key)) continue;
      linked.add(op.key);
      blocks.push({ edit: key, ...op });
    }
    return { key, label, cost: e.cost, selected: selected.has(e.id), breaks: e.breaks.length,
      frequency: frequency.get(e.id) ?? 'infeasible' };
  });
  const summary: Omit<ReviewSummary, 'seq'> = {
    id, status: choices.status, sourceDigest, contractDigest, candidateDigest: patchedDigest,
    cost: choices.status === 'optimal' ? choices.cost : null,
    optimalSets: choices.status === 'optimal' ? choices.count : null,
    required: protectedRequests, forbidden: forbiddenRequests, selected: selected.size, edits: edits.length,
  };
  return { summary, edits, operations: [...operations.values()], blocks };
}

function statements(review: ReviewSummary, data: ReturnType<typeof prepare>) {
  const { id, sourceDigest, candidateDigest } = review;
  const batch: Statement[] = [{
    cypher: 'CREATE (:ShearReview {' + properties + '})',
    params: { ...review, cost: review.cost ?? -1, optimalSets: review.optimalSets ?? '', candidateDigest: candidateDigest ?? '' },
  }];
  for (const [edge, digest] of [['USES_SOURCE', sourceDigest], ['PRODUCES', candidateDigest]]) {
    if (digest) batch.push({
      cypher: 'MATCH (r:ShearReview {id:$id}) MERGE (m:ReviewManifest {digest:$digest}) CREATE (r)-[:' + edge + ']->(m)',
      params: { id, digest },
    });
  }
  function append(items: Row[], cypher: string) {
    for (let i = 0; i < items.length; i += 256) batch.push({ cypher, params: { id, items: items.slice(i, i + 256) } });
  }
  append(data.edits, `MATCH (r:ShearReview {id:$id}) UNWIND $items AS item
    MERGE (e:ShearEdit {key:item.key}) ON CREATE SET e.label = item.label
    CREATE (r)-[:WEIGHS {selected:item.selected, frequency:item.frequency, cost:item.cost, breaks:item.breaks}]->(e)`);
  append(data.operations, `MATCH (r:ShearReview {id:$id}) UNWIND $items AS item
    MERGE (o:ShearOperation {key:item.key}) ON CREATE SET o.label = item.label
    CREATE (r)-[:DECIDES {intent:item.intent}]->(o)`);
  // In preservation mode an impact can refer to an inferred obligation outside the declared list.
  append(data.blocks, `UNWIND $items AS item MATCH (e:ShearEdit {key:item.edit})
    MERGE (o:ShearOperation {key:item.key}) ON CREATE SET o.label = item.label
    CREATE (e)-[:BLOCKS {reviewId:$id}]->(o)`);
  return batch;
}

function changes<T>(rows: Row[], left: string, read: (r: Row) => T): Change<T>[] {
  const map = new Map<string, Change<T>>();
  for (const row of rows) {
    const key = String(row.k);
    const change = map.get(key) ?? { key, label: String(row.label), before: null, after: null };
    const part = row.rid === left ? 'before' : 'after';
    if (change[part] !== null) throw new Error('Duplicate decision in review graph');
    change[part] = read(row);
    map.set(key, change);
  }
  return [...map.values()].filter(c => JSON.stringify(c.before) !== JSON.stringify(c.after))
    .sort((a, b) => a.key < b.key ? -1 : 1);
}

/** One writer per store. A failed non-transactional WASM batch requires discarding the worker. */
export class ReviewHistory {
  private ready = false;
  private failed = false;
  private pending = Promise.resolve();
  constructor(private readonly db: ReviewDriver) {}

  private async rows(cypher: string, params?: Row) {
    if (this.failed) throw new Error('Review store write failed. Reopen or discard this session.');
    const result = await this.db.query(cypher, params);
    if (result.error) throw new Error(result.error);
    return result.rows;
  }
  private async write(batch: Statement[]) {
    try { await this.db.executeBatch(batch); }
    catch (error) { this.failed = true; throw error; }
  }
  async assertStore() {
    const markers = await this.rows('MATCH (n:ShearReviewStore) RETURN n.format AS fmt LIMIT 2');
    this.ready = markers.length === 1 && markers[0].fmt === format;
    if (!this.ready) throw new Error('Expected a dedicated Shear v1 review history store');
  }
  async initialize() {
    if (!(await this.rows('MATCH (n) RETURN 1 AS present LIMIT 1')).length) {
      await this.write([
        { cypher: 'CREATE INDEX shear_review_id IF NOT EXISTS FOR (n:ShearReview) ON (n.id)' },
        { cypher: 'CREATE INDEX shear_manifest_digest IF NOT EXISTS FOR (n:ReviewManifest) ON (n.digest)' },
        { cypher: 'CREATE INDEX shear_edit_key IF NOT EXISTS FOR (n:ShearEdit) ON (n.key)' },
        { cypher: 'CREATE INDEX shear_op_key IF NOT EXISTS FOR (n:ShearOperation) ON (n.key)' },
        { cypher: 'CREATE (:ShearReviewStore {format:$format})', params: { format } },
      ]);
    }
    await this.assertStore();
  }
  private async find(id: string) {
    const found = await this.rows('MATCH (r:ShearReview {id:$id}) RETURN ' + projection, { id });
    if (found.length > 1) throw new Error('Ambiguous review ID');
    return found.length ? decode(found[0]) : null;
  }
  private async get(id: string) {
    const result = await this.find(id);
    if (!result) throw new Error('Unknown review ID');
    return result;
  }

  async record(source: string, contract: string, report: unknown) {
    // Capture only replayed values before yielding, including when a duplicate already exists.
    const data = prepare(source, contract, report);
    const task = this.pending.then(async () => {
      if (!this.ready) await this.assertStore();
      const existing = await this.find(data.summary.id);
      if (existing) {
        if (fields.some(k => k !== 'seq' && existing[k] !== data.summary[k])) {
          throw new Error('Conflicting review for the same source and contract');
        }
        return { inserted: false, review: existing };
      }
      const [last] = await this.rows('MATCH (r:ShearReview) RETURN max(r.seq) AS n');
      const seq = Number(last?.n ?? 0) + 1;
      if (!Number.isSafeInteger(seq) || seq < 1) throw new Error('Invalid review sequence');
      const review = { ...data.summary, seq };
      await this.write(statements(review, data));
      return { inserted: true, review };
    });
    this.pending = task.then(() => undefined, () => undefined);
    return task;
  }

  async list() {
    await this.pending;
    if (!this.ready) await this.assertStore();
    return (await this.rows('MATCH (r:ShearReview) RETURN ' + projection + ' ORDER BY seq DESC')).map(decode);
  }

  async compare(leftId: string, rightId: string): Promise<ReviewComparison> {
    await this.pending;
    if (!this.ready) await this.assertStore();
    const left = await this.get(leftId);
    const right = leftId === rightId ? left : await this.get(rightId);
    const result: ReviewComparison = {
      left, right, sameSource: left.sourceDigest === right.sourceDigest,
      sameContract: left.contractDigest === right.contractDigest,
      costDelta: left.cost === null || right.cost === null ? null : right.cost - left.cost,
      changes: [], operations: [],
    };
    if (leftId === rightId) return result;
    const params = { ids: [leftId, rightId] };
    const edits = await this.rows(`UNWIND $ids AS rid MATCH (r:ShearReview {id:rid})-[c:WEIGHS]->(e:ShearEdit)
      RETURN r.id AS rid, e.key AS k, e.label AS label, c.selected AS sel, c.frequency AS freq,
        c.cost AS cost, c.breaks AS breaks`, params);
    if (edits.length !== left.edits + right.edits) throw new Error('Missing review decisions');
    result.changes = changes(edits, leftId, row => ({
      selected: row.sel === true, frequency: String(row.freq), cost: Number(row.cost), breaks: Number(row.breaks),
    }));
    const decisions = await this.rows(`UNWIND $ids AS rid MATCH (r:ShearReview {id:rid})-[d:DECIDES]->(o:ShearOperation)
      RETURN r.id AS rid, o.key AS k, o.label AS label, d.intent AS intent`, params);
    result.operations = changes(decisions, leftId, row => String(row.intent));
    return result;
  }

  async trace(id: string) {
    await this.pending;
    if (!this.ready) await this.assertStore();
    await this.get(id);
    const ids = (rows: Row[]) => [...new Set(rows.map(r => String(r.id)))].sort();
    const parents = ids(await this.rows(`MATCH (r:ShearReview {id:$id})-[:USES_SOURCE]->(m:ReviewManifest)<-[:PRODUCES]-(p:ShearReview)
      WHERE p.seq < r.seq RETURN p.id AS id`, { id }));
    const children = ids(await this.rows(`MATCH (r:ShearReview {id:$id})-[:PRODUCES]->(m:ReviewManifest)<-[:USES_SOURCE]-(p:ShearReview)
      WHERE p.seq > r.seq RETURN p.id AS id`, { id }));
    const impacts = await this.rows(`MATCH (r:ShearReview {id:$id})-[:WEIGHS]->(e:ShearEdit)-[b:BLOCKS]->(o:ShearOperation)
      WHERE b.reviewId = $id RETURN e.label AS edit, o.label AS operation ORDER BY edit, operation`, { id });
    return { parents, children, impacts: impacts.map(r => ({ edit: String(r.edit), operation: String(r.operation) })) };
  }
}
