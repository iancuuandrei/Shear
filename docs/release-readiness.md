# Release evidence inventory

Run `node scripts/check-release-readiness.mjs` from the repository root with Node.js 20 or later. It writes one JSON document to stdout. The command reads the files currently in [benchmarks/results](../benchmarks/results), including local replacements. It never runs a benchmark, installs tools, queries a cluster or updates a report.

| Check | Meaning |
| --- | --- |
| Default | Exit 0 means the required files exist, the selected consistency checks succeeded and known candidate revisions agree. Always inspect `ready`. |
| `--source-sha <40 lowercase hex digits>` | Every required record must identify that candidate commit. An absent SHA fails this check. |
| `--strict` | Require `ready: true`, including qualification of every required group and common source provenance. Combine with `--source-sha` to bind the review to a specific build. |

A failed check exits 1 and still emits the inventory. Invalid options exit 2. Run `node --test scripts/check-release-readiness.test.mjs` for the regression tests.

## Interpret the results

Each group names its file, required flag, source SHA (null when absent) and status.

- **recorded** means the selected fields agree. These older or narrow records lack a supported release qualification. Required records with this status remain blockers even when every reported case succeeded. Adding a commit or a success flag alone cannot qualify them.
- **qualified** means a supported runner's criteria passed or every parity dimension ran and matched. **failed** identifies an observed failure, such as a runner qualification failure or a Kubernetes decision mismatch. **partial** identifies incomplete coverage or budget stops.
- **missing** identifies an absent file. **invalid** identifies unreadable or inconsistent evidence, including dependent v3 reports that cannot be checked together. **unassessed** identifies an extra report with no supported interpretation.
- `missingOrInvalid` includes missing required files and malformed inputs. `unqualified`, `unversioned` and `revisionMismatch` describe required groups. The optional coupled-choice, proposal and proposal-oracle records can be absent. Their presence cannot satisfy a required group.

## What is checked

| Family | Evidence and limits |
| --- | --- |
| Wave 1 | Native scenario rows, WASM totals, selected fixture scores, scale tier count and the combined five-tool confusion matrices. Individual historical comparison predictions are unavailable here. |
| Wave 2 | Selected labeled scores, residual exposure rows, cross-plane outcomes, tier counts, snapshot denominators and comparator coverage. Unsupported comparisons are listed separately. |
| Wave 3 | Reuses the [v3 evidence checks](benchmarks.md) and reports suite and comparison failures separately. A parity tier needs BFS, cut and CVE comparisons to qualify. A skipped dimension cannot earn a pass. |
| Repair | Checks seeded outcome totals, independent optimization comparisons, timing sample counts and medians for reuse and packing, primary receipt and patch totals, and rule-splitting outcomes. A budget stop leaves the answer unresolved. Infeasibility can be a valid answer. |
| Kubernetes | Checks decision totals, mismatches and distinct stages in recorded API server comparisons. Applicability counts come from file and task rows with synthetic access requirements. Abbreviated upstream revisions are distinguished from full hashes. Neither is the candidate build revision. |

### Supplementary records

The inventory checks these reports when present. Each has a separate status and a null candidate SHA unless the report identifies a build. Malformed files fail the consistency check. A valid report describing a negative outcome remains readable.

- [Coupled choices](../benchmarks/results/coupled-choices.json) counts trials separately from distinct fixtures. Repeated state limits for the same fixture must agree on oracle data. Only trials with a recorded baseline count as comparisons. The checker validates budget stops and module digest format. The file lacks individual solver outputs needed to independently reconstruct the oracle comparison.
- [Proposal checks](../benchmarks/results/rbac-proposals.json) reconciles fixture hashes, upstream revisions, unsupported inputs and binding coverage with [applicability](../benchmarks/results/rbac-applicability.json). It derives expected acceptance and rejection counts from the protocol and reconciles each group with the combined totals. An expected rejection counts as a match. The report retains expected and observed decisions, input identifiers and result hashes. The inventory validates these against the group totals. Recompute the decision hashes with `npm run benchmark:proposals -- --check`.
- [Proposal decisions](../benchmarks/results/rbac-proposal-oracle.json) covers a baseline and eight proposals with 108 decisions each, for 972 comparisons. The checker validates allowed and denied totals and recomputes proposed verdicts from the reported differences. Expected denials differ from API server mismatches. The recorded digests identify the server and etcd binaries. Individual API responses are unavailable.

## Local reproduction and limitations

Local checks such as `npm run benchmark:repairs` and `npm run benchmark:splits` exercise the current build with their own prerequisites. Run those separately when measuring changes. The inventory reads archived records and cannot establish whether a local rerun occurred, whether the working tree was clean or whether the original data was authentic. Module and fixture digests have narrower scope than a Git revision.

Some timings are single observations. Recorded medians depend on hardware, warmup and the operations included. The inventory does not test statistical significance or establish production latency, production coverage or service availability. Review raw records for the exact protocol. A status applies only to the listed checks, never to an entire product feature.
