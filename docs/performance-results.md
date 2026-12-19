# Recorded policy review timings

See [methods and reproduction](performance.md). Each pair of times is **median / p95 in milliseconds** unless stated otherwise. A dash means the sample is too small to report p95.

AMD Ryzen 9 9955HX 16-Core Processor, win32 x64, Node v25.9.0, Chrome 158.0.8127.108. The reference is the saved local prototype. All results are machine-specific.

## Cold command line

Fresh Node processes including I/O and exit. The empty process is a control. CPU and peak RSS are medians from a separate four-pair run.

| Task | Pairs | Earlier ms | Current ms | CPU ms earlier → current | Peak MiB earlier → current |
| --- | --- | --- | --- | --- | --- |
| bootstrap | 20 | 99.24 / 115.70 | 99.74 / 123.90 | 61.50 → 84.50 | 49.82 → 49.76 |
| review | 20 | 802.57 / 923.77 | 227.61 / 310.22 | 804.00 → 210.50 | 87.60 → 60.18 |
| verify | 20 | 759.46 / 926.56 | 225.04 / 259.82 | 749.00 → 256.50 | 83.76 → 59.71 |
| compare | 20 | 732.66 / 898.17 | 203.03 / 241.90 | 647.50 → 155.50 | 82.15 → 58.26 |
| review-130-documents | 4 | 1004.23 / — | 356.02 / — | 1179.00 → 546.00 | 111.37 → 77.49 |

## Warm policy API

24 pairs per row. The first four operations are stateless on both sides. Remaining rows compare earlier stateless calls with the current review session. The last column gives the median of paired earlier/current time ratios and the paired bootstrap 95% interval. A value above one favors the current version. This can differ from a ratio of column medians.

### Small example · 688 bytes

| Operation | Earlier ms | Current ms | Paired ratio [95% interval] |
| --- | --- | --- | --- |
| Review | 7.11 / 10.06 | 6.78 / 9.70 | 1.07× [0.98, 1.13] |
| Compare | 4.49 / 5.71 | 3.17 / 4.88 | 1.38× [1.23, 1.51] |
| Verify proof | 5.17 / 6.06 | 4.54 / 5.31 | 1.17× [1.09, 1.25] |
| Verify review | 5.15 / 7.41 | 4.60 / 5.49 | 1.15× [1.07, 1.24] |
| Change contract | 6.32 / 7.37 | 2.57 / 3.79 | 2.36× [2.24, 2.55] |
| Change candidate | 2.91 / 5.11 | 1.37 / 1.83 | 2.58× [2.28, 2.76] |
| Repeat review | 5.45 / 7.56 | 2.26 / 3.76 | 2.19× [1.98, 2.34] |
| Repeat comparison | 2.06 / 3.01 | 0.13 / 0.20 | 15.66× [14.47, 20.22] |
| Change source | 3.89 / 6.96 | 4.13 / 10.60 | 1.15× [1.08, 1.32] |

### Kubernetes Dashboard release · 7621 bytes

| Operation | Earlier ms | Current ms | Paired ratio [95% interval] |
| --- | --- | --- | --- |
| Review | 37.84 / 54.23 | 27.63 / 38.79 | 1.27× [1.13, 1.67] |
| Compare | 31.20 / 48.20 | 22.09 / 28.09 | 1.48× [1.37, 1.60] |
| Verify proof | 25.30 / 37.32 | 19.28 / 30.70 | 1.35× [1.20, 1.47] |
| Verify review | 23.60 / 31.29 | 17.74 / 30.36 | 1.39× [1.20, 1.52] |
| Change contract | 23.00 / 29.15 | 2.19 / 3.19 | 10.13× [9.13, 11.23] |
| Change candidate | 24.56 / 33.09 | 9.62 / 11.09 | 2.62× [2.48, 2.78] |
| Repeat review | 21.19 / 28.16 | 1.99 / 2.58 | 10.58× [10.25, 11.26] |
| Repeat comparison | 18.54 / 25.27 | 0.63 / 1.01 | 29.59× [27.86, 32.34] |
| Change source | 13.72 / 19.31 | 9.24 / 13.64 | 1.46× [1.43, 1.53] |

### Generated 48-document manifest · 17904 bytes

| Operation | Earlier ms | Current ms | Paired ratio [95% interval] |
| --- | --- | --- | --- |
| Review | 56.37 / 117.51 | 39.42 / 56.83 | 1.32× [1.23, 1.52] |
| Compare | 58.88 / 71.63 | 38.69 / 49.89 | 1.51× [1.41, 1.63] |
| Verify proof | 46.46 / 65.57 | 31.46 / 41.72 | 1.46× [1.38, 1.55] |
| Verify review | 43.86 / 53.04 | 30.77 / 34.43 | 1.44× [1.39, 1.49] |
| Change contract | 58.92 / 75.86 | 6.04 / 9.90 | 10.10× [8.85, 10.84] |
| Change candidate | 44.92 / 60.94 | 15.24 / 24.37 | 3.00× [2.72, 3.13] |
| Repeat review | 43.05 / 49.93 | 4.17 / 4.66 | 10.38× [10.00, 10.85] |
| Repeat comparison | 46.16 / 51.77 | 1.56 / 2.62 | 27.38× [26.23, 29.97] |
| Change source | 38.04 / 53.73 | 25.83 / 41.46 | 1.44× [1.34, 1.47] |

## Standalone browser

Twenty paired offline Chrome contexts. The earlier file was 911102 bytes and the current file is 4895688 bytes. The latter includes compressed Relate WASM. The frame proxy waits for the second animation frame after the result DOM appears.

| Action | Earlier DOM | Current DOM | Earlier frame proxy | Current frame proxy |
| --- | --- | --- | --- | --- |
| Navigation to initial result | 377.20 / 448.70 | 373.30 / 530.60 | 381.10 / 453.30 | 376.20 / 534.40 |
| Small review | 95.30 / 113.40 | 16.90 / 22.50 | 99.00 / 118.10 | 19.80 / 26.40 |
| Small replay | 76.30 / 95.70 | 11.20 / 14.60 | 82.40 / 99.20 | 19.00 / 20.80 |
| Small comparison | 70.50 / 89.90 | 16.10 / 21.70 | 73.20 / 96.00 | 20.10 / 24.30 |
| Ingress first review | 173.00 / 194.40 | 67.70 / 98.30 | 181.80 / 205.10 | 73.80 / 107.30 |
| Ingress repeated review | 163.20 / 188.60 | 26.20 / 34.10 | 170.50 / 197.70 | 32.20 / 43.40 |
| Ingress replay | 130.60 / 153.10 | 31.30 / 42.20 | 135.80 / 159.70 | 38.30 / 48.10 |
| Ingress comparison | 135.20 / 180.30 | 30.50 / 41.00 | 141.20 / 189.60 | 36.20 / 48.50 |

## Relate review history

Native 1.5.0 and WASM 1.5.0 in Node. Each insert includes independent replay. Each query has 30 warm samples per engine. Result equality and graph cardinalities were checked at every depth.

| Action | Reviews | Native ms | WASM ms |
| --- | --- | --- | --- |
| Record including replay | 64 | 12.12 / 22.27 | 15.14 / 30.63 |
| List | 1 | 0.81 / 1.51 | 1.14 / 2.41 |
| Trace first review | 1 | 2.84 / 3.79 | 3.28 / 4.29 |
| List | 16 | 2.79 / 4.32 | 2.25 / 3.09 |
| Trace first review | 16 | 2.78 / 3.37 | 3.01 / 4.52 |
| Compare | 16 | 4.45 / 5.26 | 4.59 / 5.16 |
| List | 64 | 6.96 / 9.31 | 3.78 / 4.65 |
| Trace first review | 64 | 2.23 / 2.95 | 2.10 / 3.27 |
| Compare | 64 | 3.35 / 4.18 | 3.11 / 4.84 |
| Trace last review | 64 | 2.42 / 2.86 | 2.23 / 2.92 |

The last graph had 76 nodes and 509 relationships. A separate native file measured 90112 bytes. Inserts with checkpoint took 37.82 / 44.44 ms. Read-only reopen and query replay left the file digest unchanged.

### Real browser actions

Click to result DOM in 20 offline Chrome contexts. First record includes worker creation, decompression, WebAssembly initialization, proof replay and the first graph write. Later actions use that worker.

| Action | Median ms | p95 ms |
| --- | --- | --- |
| First record | 274.00 | 311.90 |
| Duplicate replay | 18.80 | 19.70 |
| Record next revision | 30.80 | 39.40 |
| Compare reviews | 26.40 | 31.00 |
| Trace review | 15.10 | 18.20 |

## Correctness controls

The paired suite covered 79 cases, with 60 verified reports, 19 matched review rejections and 21 matched proposal rejections. Mismatches across builds totaled 0. The rejection counts can overlap.

Session endurance covered 180 cycles. These observations cannot establish production capacity, availability or worst-case latency.
