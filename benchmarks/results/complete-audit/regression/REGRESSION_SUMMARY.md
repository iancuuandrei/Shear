# Regression results (2026-12-18, after the DEF-DOM-01 fix and documentation update)

Raw logs are written next to this file as `*.log`. They are not committed because the repository ignores `*.log`.

| Command | Result |
|---|---|
| `npm run build` (core, CLI, web) | Pass |
| `npm run benchmark:audit` (investigations, comparative statistics, math verification, DEF-DOM-01 validation, claims map, charts, master table) | Exit 0 |
| `npm run test:benchmark` (scoring, pipeline, statistics, math properties, DEF-DOM-01 regression) | 75/75 pass, 0 todo |
| `npm run test:audit` (findings regression, registry integrity, headline-claim binding, withdrawn-claim scan, evidence integrity) | 20/20 pass |
| `npm run evidence:check` | Pass |
| `npm run test:evidence` | 21/21 pass |
| `npm run test:readiness` | 28/28 pass |
| Vitest, `@shear/core` | 219/220. The single failure is the Cyclonus strict gate (expects 243/243 decided). It is kept as a known failure rather than weakened ([root cause](../../../../docs/BENCHMARK_ROOT_CAUSES.md#1-cyclonus-80-unverified-outcomes)). Identical before and after the fix. |
| Vitest, `@shear/cli` (run separately; `npm test` stops after the core failure) | 65/66. The failure is Gate 9 (`reassessmentCliReleaseGates.test.ts`): Vitest cannot import `scripts/sanitize-corpora.mjs`, whose shebang line ends in CRLF in this Windows checkout. The file is unchanged since checkout, and Node imports it correctly, so this is an environment issue. |
| `npm run verify:repairs` (earlier run) | 20/21 checks. `isolated npm consumer` failed offline (npm `ENOTCACHED`). |
| DEF-DOM-01 validation | Pre-fix: 502/8,251 violating graphs. Post-fix: 0/8,251. All 5 regression tests fail on the unfixed build and pass on the fixed build. |
| Original evidence (`evidence-manifest.sha256`, 1,496 files) | Byte-identical |
| Pre-fix math evidence (`def-dom-01/pre-fix-math-evidence.sha256`) | Byte-identical |
| Documentation links and anchors | All resolve |
| Committed files scanned for local absolute paths and credential patterns | None found |
