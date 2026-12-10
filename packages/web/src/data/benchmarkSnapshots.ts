import enterpriseV1 from '../../../../benchmarks/results/enterprise-head-to-head.json';
import v2Latest from '../../../../benchmarks/results/v2-latest.json';
import v2HeadToHead from '../../../../benchmarks/results/v2-head-to-head.json';
import v3Latest from '../../../../benchmarks/results/v3-latest.json';
import v3HeadToHead from '../../../../benchmarks/results/v3-head-to-head.json';
import v3WasmParity from '../../../../benchmarks/results/v3-wasm-parity.json';
import corporaSources from '../../../../benchmarks/corpora/SOURCES.json';

export const BENCHMARK_SNAPSHOTS = {
  enterpriseV1,
  v2Latest,
  v2HeadToHead,
  v3Latest,
  v3HeadToHead,
  v3WasmParity,
  corporaSources,
} as const;
