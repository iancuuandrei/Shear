import { initSync, RelateDb } from '@relate/relate-wasm';
import { isWasmTrap } from '@relate/relate-wasm/trap.js';
import { ReviewHistory, type ReviewSummary, type ReviewComparison, type RbacReview } from '@shear/core';

export type HistoryJob =
  | { action: 'record'; source: string; contract: string; report: RbacReview; wasm?: string }
  | { action: 'trace'; id: string }
  | { action: 'compare'; left: string; right: string };
export type HistoryTrace = Awaited<ReturnType<ReviewHistory['trace']>>;
export type HistoryReply =
  | { action: 'record'; inserted: boolean; review: ReviewSummary; rows: ReviewSummary[] }
  | { action: 'trace'; id: string; result: HistoryTrace }
  | { action: 'compare'; result: ReviewComparison }
  | { action: 'error'; message: string; discard: boolean };

// Only this worker owns the in-memory database. A partial batch or a WASM trap
// makes the whole session unusable. Never continue with a partially written graph.
let history: ReviewHistory | undefined;
let discard = false;

function fromBase64(encoded: string) {
  const typed = Uint8Array as typeof Uint8Array & { fromBase64?(s: string): Uint8Array<ArrayBuffer> };
  if (typed.fromBase64) return typed.fromBase64(encoded);
  const bytes = atob(encoded);
  const data = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) data[i] = bytes.charCodeAt(i);
  return data;
}

async function openHistory(wasm: string) {
  let response: Response;
  if (wasm.startsWith('gzip:')) {
    const data = fromBase64(wasm.slice(5));
    const stream = new Blob([data]).stream().pipeThrough(new DecompressionStream('gzip'));
    response = new Response(stream, { headers: { 'Content-Type': 'application/wasm' } });
  } else {
    response = await fetch(wasm);
    if (!response.ok) throw new Error('Relate could not load its WebAssembly module.');
  }
  // Compile as the bytes arrive, including the offline decompression stream.
  const module = typeof WebAssembly.compileStreaming === 'function' &&
    response.headers.get('Content-Type') === 'application/wasm'
    ? await WebAssembly.compileStreaming(response) : await response.arrayBuffer();
  initSync({ module });
  const db = new RelateDb();
  async function query(cypher: string, params?: Record<string, unknown>) {
    const result = JSON.parse(db.execute(cypher, params ? JSON.stringify(params) : null));
    if (result.error) throw new Error(result.error);
    return { rows: (result.rows ?? []) as Record<string, unknown>[], error: null };
  }
  const store = new ReviewHistory({
    query,
    async executeBatch(statements) {
      try {
        for (const statement of statements) await query(statement.cypher, statement.params);
      } catch (error) {
        discard = true;
        throw error;
      }
    },
  });
  await store.initialize();
  return store;
}

async function handle(job: HistoryJob): Promise<HistoryReply> {
  if (job.action === 'record') {
    if (!history) {
      if (!job.wasm) throw new Error('Missing Relate WebAssembly module.');
      history = await openHistory(job.wasm);
    }
    // record independently verifies the full review against both exact inputs.
    // Never keep a second copy of the input strings or receipt in this worker.
    const saved = await history.record(job.source, job.contract, job.report);
    try {
      return { action: 'record', ...saved, rows: await history.list() };
    } catch (error) {
      discard = true;
      throw error;
    }
  }
  if (!history) throw new Error('No recorded reviews in this session.');
  if (job.action === 'trace') return { action: 'trace', id: job.id, result: await history.trace(job.id) };
  return { action: 'compare', result: await history.compare(job.left, job.right) };
}

self.onmessage = async ({ data }: MessageEvent<HistoryJob>) => {
  try {
    self.postMessage(await handle(data));
  } catch (error) {
    self.postMessage({
      action: 'error', message: error instanceof Error ? error.message : String(error),
      discard: discard || !history || isWasmTrap(error),
    } satisfies HistoryReply);
  }
};
