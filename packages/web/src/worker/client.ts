import type { WorkerRequest, WorkerResponse } from './relateWorker.js';

type ExtractData<K extends string> = Extract<
  Extract<WorkerResponse, { ok: true }>['data'],
  { kind: K }
>;

type WorkerPayload = WorkerRequest extends infer U
  ? U extends WorkerRequest
    ? Omit<U, 'id'>
    : never
  : never;

export class RelateWorkerClient {
  private worker: Worker;
  private nextId = 1;
  private pending = new Map<
    number,
    { resolve: (value: unknown) => void; reject: (err: Error) => void }
  >();

  constructor() {
    this.worker = new Worker(new URL('./relateWorker.ts', import.meta.url), {
      type: 'module',
    });
    this.worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
      const resp = event.data;
      const entry = this.pending.get(resp.id);
      if (!entry) return;
      this.pending.delete(resp.id);
      if (resp.ok) {
        entry.resolve(resp.data);
      } else {
        entry.reject(new Error(resp.error));
      }
    };
    this.worker.onerror = (err) => {
      for (const [, entry] of this.pending) {
        entry.reject(new Error(err.message || 'Relate WASM worker crashed'));
      }
      this.pending.clear();
    };
  }

  private call<K extends string>(payload: WorkerPayload): Promise<ExtractData<K>> {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
      });
      this.worker.postMessage({ ...payload, id });
    });
  }

  loadPreset(presetId: string) {
    return this.call<'loaded'>({ type: 'loadPreset', presetId });
  }

  loadEnterprise(namespaces = 16, servicesPerNs = 10) {
    return this.call<'loaded'>({ type: 'loadEnterprise', namespaces, servicesPerNs });
  }

  loadCustom(clusterName: string, inputs: Array<{ filename: string; content: string }>) {
    return this.call<'loaded'>({ type: 'loadCustom', clusterName, inputs });
  }

  audit(cutIds: string[], computeMinimalCut = true) {
    return this.call<'audit'>({ type: 'audit', cutIds, computeMinimalCut });
  }

  explainCut(cutId: string, existingCutIds: string[] = []) {
    return this.call<'explainCut'>({ type: 'explainCut', cutId, existingCutIds });
  }

  blastRadius(sourceId: string, cutIds: string[]) {
    return this.call<'blastRadius'>({ type: 'blastRadius', sourceId, cutIds });
  }

  search(term: string) {
    return this.call<'search'>({ type: 'search', term });
  }

  cypher(query: string) {
    return this.call<'cypher'>({ type: 'cypher', query });
  }

  diff(baseYaml: string, headYaml: string) {
    return this.call<'diff'>({ type: 'diff', baseYaml, headYaml });
  }

  benchmark() {
    return this.call<'benchmark'>({ type: 'benchmark' });
  }

  benchAccuracy() {
    return this.call<'benchAccuracy'>({ type: 'benchAccuracy' });
  }

  benchScale(namespaces = 16, servicesPerNs = 10) {
    return this.call<'benchScale'>({ type: 'benchScale', namespaces, servicesPerNs });
  }

  benchFederation() {
    return this.call<'benchFederation'>({ type: 'benchFederation' });
  }

  benchKernel() {
    return this.call<'benchKernel'>({ type: 'benchKernel' });
  }

  dispose() {
    this.worker.terminate();
  }
}
